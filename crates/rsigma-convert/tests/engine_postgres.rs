//! Runs the PostgreSQL backend's SQL in a real PostgreSQL server.
//!
//! Each case runs in both storage modes the backend supports: events in one
//! JSONB column (`json_field`), and events spread over typed columns, one per
//! field: `bigint` for integers, `double precision` for other numbers,
//! `boolean`, `text`, and `jsonb` for arrays, objects, and fields whose
//! values differ in type, which the backend reads through the
//! `array_fields` option. The generated
//! query runs unmodified as a subquery, and the matched rows are compared with
//! the case expectations. A second test runs SigmaHQ rules whose conditions
//! need grouping against eval; it reads the checkout in `RSIGMA_SIGMA_CORPUS`.
//! Run with
//! `RSIGMA_SIGMA_CORPUS=<sigma checkout> cargo test -p rsigma-convert --test engine_postgres -- --ignored`.

mod engines;

use std::collections::{BTreeMap, HashMap};

use engines::{Case, IDX_FIELD, Outcome};
use rsigma_convert::backends::postgres::PostgresBackend;
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, ImageExt};
use testcontainers_modules::postgres::Postgres;
use tokio_postgres::NoTls;

const POSTGRES_TAG: &str =
    "18-alpine@sha256:77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873";

#[derive(Clone, Copy)]
enum Mode {
    Jsonb,
    Columns,
}

fn backend_for(table: &str, mode: Mode, array_fields: &[String]) -> PostgresBackend {
    let mut opts = HashMap::from([
        ("table".to_string(), table.to_string()),
        ("timestamp_field".to_string(), "time".to_string()),
    ]);
    match mode {
        Mode::Jsonb => {
            opts.insert("json_field".to_string(), "data".to_string());
        }
        Mode::Columns => {
            opts.insert("array_fields".to_string(), array_fields.join(","));
        }
    }
    PostgresBackend::from_options(&opts)
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The column type that holds every non-null value of a field.
fn column_type(values: &[&serde_json::Value]) -> &'static str {
    use serde_json::Value;
    let kind = |v: &Value| match v {
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() => "bigint",
        Value::Number(_) => "double precision",
        Value::String(_) => "text",
        _ => "jsonb",
    };
    let mut kinds = values.iter().filter(|v| !v.is_null()).map(|v| kind(v));
    match kinds.next() {
        None => "text",
        Some(first) if kinds.all(|k| k == first) => first,
        Some(_) => "jsonb",
    }
}

/// Each field of the case's events with its column type, in name order.
fn columns(case: &Case) -> BTreeMap<String, &'static str> {
    let events = case.indexed_events();
    let mut values: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for event in &events {
        for (k, v) in event.as_object().unwrap() {
            values.entry(k.clone()).or_default().push(v.clone());
        }
    }
    values
        .into_iter()
        .map(|(k, vs)| {
            let ty = column_type(&vs.iter().collect::<Vec<_>>());
            (k, ty)
        })
        .collect()
}

/// The columns of type `jsonb`, which the backend must read as JSON values.
fn array_fields(case: &Case) -> Vec<String> {
    columns(case)
        .into_iter()
        .filter(|(_, ty)| *ty == "jsonb")
        .map(|(k, _)| k)
        .collect()
}

async fn create_and_load(
    client: &tokio_postgres::Client,
    table: &str,
    mode: Mode,
    case: &Case,
) -> Result<(), tokio_postgres::Error> {
    let events = case.indexed_event_texts();
    match mode {
        Mode::Jsonb => {
            client
                .batch_execute(&format!(
                    "CREATE TABLE {table} (time TIMESTAMPTZ NOT NULL DEFAULT now(), data JSONB NOT NULL)"
                ))
                .await?;
            for event in events {
                client
                    .execute(
                        &format!("INSERT INTO {table} (data) VALUES ($1::text::jsonb)"),
                        &[&event],
                    )
                    .await?;
            }
        }
        Mode::Columns => {
            let defs: Vec<String> = columns(case)
                .iter()
                .map(|(k, ty)| format!("{} {ty}", quote_ident(k)))
                .collect();
            client
                .batch_execute(&format!(
                    "CREATE TABLE {table} (time TIMESTAMPTZ NOT NULL DEFAULT now(), {})",
                    defs.join(", ")
                ))
                .await?;
            for event in events {
                // jsonb_populate_record casts each JSON value to its column type
                // and leaves absent keys NULL.
                client
                    .execute(
                        &format!(
                            "INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table}, $1::text::jsonb || '{{\"time\": \"2026-01-01T00:00:00Z\"}}')"
                        ),
                        &[&event],
                    )
                    .await?;
            }
        }
    }
    // Without statistics the planner assumes a large table, and the value
    // walks then cost enough to JIT-compile every query.
    client.batch_execute(&format!("ANALYZE {table}")).await
}

async fn run_case(
    client: &tokio_postgres::Client,
    table: &str,
    mode: Mode,
    case: &Case,
) -> Result<Outcome, String> {
    let backend = backend_for(table, mode, &array_fields(case));
    let queries = match engines::convert(&backend, case, &[], "default") {
        Ok(q) => q,
        Err(e) => return Ok(Outcome::ConversionRejected(e)),
    };
    create_and_load(client, table, mode, case)
        .await
        .map_err(|e| e.to_string())?;
    let idx = match mode {
        Mode::Jsonb => format!("(q.data->>'{IDX_FIELD}')::int"),
        Mode::Columns => format!("q.{IDX_FIELD}::int"),
    };
    let mut matched = Vec::new();
    for query in queries {
        let sql = format!(
            "SELECT {idx} FROM ({}) AS q",
            query.trim().trim_end_matches(';')
        );
        let rows = client
            .query(&sql, &[])
            .await
            .map_err(|e| format!("{}\n    query: {query}", db_error(&e)))?;
        matched.extend(rows.iter().map(|r| r.get::<_, i32>(0) as usize));
    }
    Ok(Outcome::Matched(matched))
}

fn db_error(e: &tokio_postgres::Error) -> String {
    e.as_db_error()
        .map(|d| d.message().to_string())
        .unwrap_or_else(|| e.to_string())
}

async fn start_postgres() -> (ContainerAsync<Postgres>, tokio_postgres::Client) {
    start_postgres_tag(POSTGRES_TAG).await
}

async fn start_postgres_tag(tag: &str) -> (ContainerAsync<Postgres>, tokio_postgres::Client) {
    engines::require_docker();
    let container = Postgres::default()
        .with_tag(tag)
        .start()
        .await
        .unwrap_or_else(|e| panic!("failed to start PostgreSQL {tag}: {e}"));
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    let (client, connection) = tokio_postgres::connect(
        &format!("host=127.0.0.1 port={port} user=postgres password=postgres dbname=postgres"),
        NoTls,
    )
    .await
    .expect("failed to connect to PostgreSQL");
    tokio::spawn(connection);
    (container, client)
}

/// Run every case in both storage modes, once with `standard_conforming_strings`
/// on and once with it off, and return the failures. The expectations are the
/// same for both settings, so the generated SQL must match the same rows.
async fn run_cases(client: &tokio_postgres::Client, prefix: &str, cases: &[Case]) -> Vec<String> {
    let mut failures = Vec::new();
    for setting in ["on", "off"] {
        client
            .batch_execute(&format!("SET standard_conforming_strings = {setting}"))
            .await
            .unwrap();
        for (mode, label) in [
            (Mode::Jsonb, "postgres-jsonb"),
            (Mode::Columns, "postgres-columns"),
        ] {
            let mut results = Vec::new();
            for (i, case) in cases.iter().enumerate() {
                if case.is_unrepresentable(label) {
                    continue;
                }
                let table = format!("{prefix}_scs_{setting}_{}_{i}", label.replace('-', "_"));
                results.push((case.clone(), run_case(client, &table, mode, case).await));
            }
            failures.extend(
                engines::check_outcomes(label, &results)
                    .into_iter()
                    .map(|f| format!("standard_conforming_strings = {setting}: {f}")),
            );
        }
    }
    failures
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn postgres_executes_cases() {
    let (_container, client) = start_postgres().await;
    let failures = run_cases(&client, "case", &engines::load_cases()).await;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Correlation and template queries put rule names and titles holding
/// backslashes and quotes in string constants, which must match the same
/// rows with `standard_conforming_strings` on and off.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn postgres_constants_read_the_same_under_both_string_settings() {
    let names = [r"quote\' OR 1=1 --", r"trailing\", "plain"];
    let rules = format!(
        r#"
title: one
name: '{0}'
logsource: {{category: test}}
detection: {{sel: {{E: a}}, condition: sel}}
---
title: two
name: '{1}'
logsource: {{category: test}}
detection: {{sel: {{E: b}}, condition: sel}}
---
title: ordered
correlation:
  type: temporal_ordered
  rules: ['{0}', '{1}']
  group-by: [User]
  timespan: 1h
"#,
        names[0].replace('\'', "''"),
        names[1].replace('\'', "''"),
    );
    let collection = rsigma_parser::parse_sigma_yaml(&rules).unwrap();
    let (_container, client) = start_postgres().await;
    client
        .batch_execute(
            r#"CREATE TABLE named (time TIMESTAMPTZ NOT NULL, rule_name TEXT, "User" TEXT)"#,
        )
        .await
        .unwrap();
    for (i, (name, user)) in [
        (names[0], "in_order"),
        (names[1], "in_order"),
        (names[2], "decoy"),
        (names[1], "decoy"),
    ]
    .iter()
    .enumerate()
    {
        client
            .execute(
                "INSERT INTO named VALUES (now() - make_interval(secs => $1), $2, $3)",
                &[&(60.0 - i as f64), name, user],
            )
            .await
            .unwrap();
    }
    let backend =
        PostgresBackend::from_options(&HashMap::from([("table".to_string(), "named".to_string())]));
    let output = rsigma_convert::convert_collection(&backend, &collection, &[], "default").unwrap();
    assert!(output.errors.is_empty(), "{:?}", output.errors);
    let correlation = output.queries[0].queries[0].clone();

    let mut rule = collection.rules[0].clone();
    rule.title = r"C:\Temp\' OR 1=1 --".to_string();
    let mut state = rsigma_eval::pipeline::state::PipelineState::default();
    state.set_state(
        "query_expression_template".to_string(),
        serde_json::json!("SELECT E'{rule.title}' AS title"),
    );
    let template =
        rsigma_convert::backend::Backend::convert_rule(&backend, &rule, "default", &state)
            .unwrap()
            .remove(0);

    for setting in ["on", "off"] {
        client
            .batch_execute(&format!("SET standard_conforming_strings = {setting}"))
            .await
            .unwrap();
        let rows = client
            .query(correlation.as_str(), &[])
            .await
            .unwrap_or_else(|e| panic!("{setting}: {}\n{correlation}", db_error(&e)));
        let users: Vec<String> = rows.iter().map(|r| r.get("User")).collect();
        assert_eq!(users, ["in_order"], "{setting}: {correlation}");

        let title: String = client
            .query_one(template.as_str(), &[])
            .await
            .unwrap_or_else(|e| panic!("{setting}: {}\n{template}", db_error(&e)))
            .get("title");
        assert_eq!(title, rule.title, "{setting}: {template}");
    }
}

const TEMPORAL_ORDERED_RULES: &str = r#"
title: a
name: a
logsource: {category: test}
detection: {sel: {E: a}, condition: sel}
---
title: b
name: b
logsource: {category: test}
detection: {sel: {E: b}, condition: sel}
---
title: c
name: c
logsource: {category: test}
detection: {sel: {E: c}, condition: sel}
---
title: ordered
correlation:
  type: temporal_ordered
  rules: [a, b, c]
  group-by: [User]
  timespan: 1h
"#;

/// Per group, the rule hits as `(rule, seconds after the window start)`.
const TEMPORAL_ORDERED_HITS: &[(&str, &[(&str, i64)])] = &[
    ("in_order", &[("a", 10), ("b", 20), ("c", 30)]),
    ("reversed", &[("c", 10), ("b", 20), ("a", 30)]),
    ("interleaved", &[("b", 3), ("a", 5), ("b", 10), ("c", 11)]),
    ("tied", &[("a", 5), ("b", 5), ("c", 5)]),
    ("incomplete", &[("a", 5), ("b", 6)]),
    ("swapped_start", &[("b", 5), ("a", 6), ("c", 7)]),
];

/// `temporal_ordered` matches a group only when its rules hit in `rules`
/// order, in every window mode, and agrees with eval on which groups fire.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn postgres_temporal_ordered_agrees_with_eval() {
    use rsigma_eval::{CorrelationConfig, CorrelationEngine, JsonEvent};
    use std::collections::BTreeSet;

    let collection = rsigma_parser::parse_sigma_yaml(TEMPORAL_ORDERED_RULES).unwrap();
    let mut hits: Vec<(i64, &str, &str)> = TEMPORAL_ORDERED_HITS
        .iter()
        .flat_map(|(group, hits)| hits.iter().map(move |(rule, t)| (*t, *rule, *group)))
        .collect();
    hits.sort();

    let mut engine = CorrelationEngine::new(CorrelationConfig::default());
    engine.add_collection(&collection).unwrap();
    let mut eval_groups = BTreeSet::new();
    for (t, rule, group) in &hits {
        let event = serde_json::json!({"E": rule, "User": group});
        for result in engine.process_event_at(&JsonEvent::borrow(&event), 1_000_000 + t) {
            if let Some(c) = result.as_correlation() {
                eval_groups.extend(c.group_key.iter().map(|(_, v)| v.clone()));
            }
        }
    }
    let expected: BTreeSet<String> = ["in_order", "interleaved", "tied"].map(String::from).into();
    assert_eq!(eval_groups, expected, "eval");

    let (_container, client) = start_postgres().await;
    client
        .batch_execute(
            r#"CREATE TABLE ordered (time TIMESTAMPTZ NOT NULL, rule_name TEXT, "User" TEXT)"#,
        )
        .await
        .unwrap();
    for (t, rule, group) in &hits {
        client
            .execute(
                "INSERT INTO ordered VALUES \
                 (date_bin('3600 seconds', now(), TIMESTAMPTZ 'epoch') + make_interval(secs => $1), $2, $3)",
                &[&(*t as f64), rule, group],
            )
            .await
            .unwrap();
    }
    for method in ["sliding", "tumbling", "session"] {
        let backend = PostgresBackend::from_options(&HashMap::from([
            ("table".to_string(), "ordered".to_string()),
            ("correlation_method".to_string(), method.to_string()),
            ("gap".to_string(), "1h".to_string()),
        ]));
        let output =
            rsigma_convert::convert_collection(&backend, &collection, &[], "default").unwrap();
        assert!(output.errors.is_empty(), "{method}: {:?}", output.errors);
        let queries: Vec<&String> = output.queries.iter().flat_map(|r| &r.queries).collect();
        assert_eq!(queries.len(), 1, "{method}: {queries:?}");
        let rows = client
            .query(queries[0].as_str(), &[])
            .await
            .unwrap_or_else(|e| panic!("{method}: {}\n{}", db_error(&e), queries[0]));
        let groups: BTreeSet<String> = rows.iter().map(|r| r.get("User")).collect();
        assert_eq!(groups, expected, "{method}: {}", queries[0]);
    }
}

/// A detection rule and correlations over columns named with reserved words,
/// with `fields` that select columns, aliases, and aggregates.
const RESERVED_RULES: &str = r#"
title: Reserved
id: reserved-words
logsource: {category: test}
detection:
  selection:
    user: alice
    group: admins
    order|startswith: '42'
    current_user: postgres
  condition: selection
fields:
  - user
  - group AS grp
  - CommandLine as cmd
  - c-uri
  - order
---
title: Totals
id: totals
logsource: {category: test}
detection:
  selection:
    group: admins
  condition: selection
fields:
  - count(*) AS hits
  - max(EventID) AS top
  - sum(bytes) AS total
  - min(user)
---
title: Per user
generate: true
correlation:
  type: event_count
  rules: [reserved-words]
  group-by: [user]
  timespan: 1h
  condition: {gte: 3}
---
title: Distinct orders
correlation:
  type: value_count
  rules: [reserved-words]
  group-by: [user, group]
  timespan: 1h
  condition: {gte: 3, field: order}
---
title: Bytes
correlation:
  type: value_sum
  rules: [totals]
  group-by: [user]
  timespan: 1h
  condition: {gte: 30, field: bytes}
---
title: Average
correlation:
  type: value_avg
  rules: [totals]
  group-by: [user]
  timespan: 1h
  condition: {gte: 10, field: bytes}
---
title: Median
correlation:
  type: value_median
  rules: [totals]
  group-by: [user]
  timespan: 1h
  condition: {gte: 10, field: bytes}
"#;

/// `(user, group, order, current_user, CommandLine, c-uri, EventID, bytes)`.
type ReservedRow = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    i64,
    i64,
);

const RESERVED_ROWS: &[ReservedRow] = &[
    ("alice", "admins", "42a", "postgres", "a1", "/a", 1, 10),
    ("alice", "admins", "42b", "postgres", "a2", "/b", 2, 10),
    ("alice", "admins", "42c", "postgres", "a3", "/c", 3, 15),
    ("bob", "admins", "17", "postgres", "b1", "/d", 9, 1),
];

/// Create a reserved schema and table holding [`RESERVED_ROWS`] in columns,
/// and a reserved table holding them in a reserved JSONB column with a
/// mixed-case timestamp column. Every row falls in the current hour.
async fn load_reserved(client: &tokio_postgres::Client, hypertables: bool) {
    client
        .batch_execute(
            r#"
            CREATE SCHEMA "select";
            CREATE TABLE "select"."user" (
                time TIMESTAMPTZ NOT NULL, "user" text, "group" text, "order" text,
                "current_user" text, "CommandLine" text, "c-uri" text, "EventID" bigint, bytes bigint
            );
            CREATE TABLE "order" ("EventTime" TIMESTAMPTZ NOT NULL, "user" jsonb);
            "#,
        )
        .await
        .unwrap();
    if hypertables {
        client
            .batch_execute(
                r#"
                SELECT create_hypertable('"select"."user"', 'time');
                SELECT create_hypertable('"order"', 'EventTime');
                "#,
            )
            .await
            .unwrap();
    }
    for (i, (user, group, order, current_user, cmd, uri, event_id, bytes)) in
        RESERVED_ROWS.iter().enumerate()
    {
        let at = "date_bin('3600 seconds', now(), TIMESTAMPTZ 'epoch') + make_interval(secs => $1)";
        client
            .execute(
                &format!(
                    r#"INSERT INTO "select"."user" VALUES ({at}, $2, $3, $4, $5, $6, $7, $8, $9)"#
                ),
                &[
                    &(i as f64 / 1e6),
                    user,
                    group,
                    order,
                    current_user,
                    cmd,
                    uri,
                    event_id,
                    bytes,
                ],
            )
            .await
            .unwrap();
        let event = serde_json::json!({
            "user": user, "group": group, "order": order, "current_user": current_user,
            "CommandLine": cmd, "c-uri": uri, "EventID": event_id, "bytes": bytes,
        });
        client
            .execute(
                &format!(r#"INSERT INTO "order" VALUES ({at}, $2::text::jsonb)"#),
                &[&(i as f64 / 1e6), &event.to_string()],
            )
            .await
            .unwrap();
    }
}

/// The two storage modes of [`load_reserved`], each as `(label, backend)`.
fn reserved_backends() -> [(&'static str, PostgresBackend); 2] {
    [
        (
            "columns",
            PostgresBackend::from_options(&HashMap::from([
                ("schema".to_string(), "select".to_string()),
                ("table".to_string(), "User".to_string()),
            ])),
        ),
        (
            "jsonb",
            PostgresBackend::from_options(&HashMap::from([
                ("table".to_string(), "order".to_string()),
                ("json_field".to_string(), "user".to_string()),
                ("timestamp_field".to_string(), "EventTime".to_string()),
            ])),
        ),
    ]
}

/// Run a generated query and return its rows. A view is created and read; a
/// continuous aggregate is created with its helper functions, refreshed, and
/// read.
async fn run_generated(
    client: &tokio_postgres::Client,
    context: &str,
    sql: &str,
) -> Vec<tokio_postgres::Row> {
    let fail = |e: tokio_postgres::Error| -> ! { panic!("{context}: {}\n{sql}", db_error(&e)) };
    let continuous = sql.contains("CREATE MATERIALIZED VIEW ");
    let view = sql
        .strip_prefix("CREATE OR REPLACE VIEW ")
        .or_else(|| {
            sql.split_once("CREATE MATERIALIZED VIEW ")
                .map(|(_, rest)| rest)
        })
        .map(|rest| rest.split_once(' ').unwrap().0);
    let query = match view {
        Some(name) => {
            client.batch_execute(sql).await.unwrap_or_else(|e| fail(e));
            if continuous {
                client
                    .batch_execute(&format!(
                        "CALL refresh_continuous_aggregate('{name}', NULL, NULL)"
                    ))
                    .await
                    .unwrap_or_else(|e| fail(e));
            }
            format!("SELECT * FROM {name}")
        }
        None => sql.to_string(),
    };
    client
        .query(query.as_str(), &[])
        .await
        .unwrap_or_else(|e| fail(e))
}

/// Run [`RESERVED_RULES`] in `formats` against the tables of
/// [`load_reserved`] and check every query's rows.
async fn check_reserved(client: &tokio_postgres::Client, formats: &[&str]) {
    use std::collections::BTreeSet;

    let collection = rsigma_parser::parse_sigma_yaml(RESERVED_RULES).unwrap();
    for (label, backend) in reserved_backends() {
        for format in formats {
            let output =
                rsigma_convert::convert_collection(&backend, &collection, &[], format).unwrap();
            let errors: Vec<_> = output
                .errors
                .iter()
                .filter(|(_, e)| !e.to_string().contains("unknown output format"))
                .collect();
            assert!(errors.is_empty(), "{label} {format}: {errors:?}");
            let query = |title: &str| {
                output
                    .queries
                    .iter()
                    .find(|r| r.rule_title == title)
                    .map(|r| r.queries[0].replace(" sigma_", &format!(" sigma_{label}_")))
            };
            let context = |title: &str| format!("{label} {format} {title}");

            if let Some(sql) = query("Reserved") {
                let rows = run_generated(client, &context("Reserved"), &sql).await;
                let seen: BTreeSet<(String, String, String, String, String)> = rows
                    .iter()
                    .map(|r| {
                        (
                            r.get("user"),
                            r.get("grp"),
                            r.get("cmd"),
                            r.get("c-uri"),
                            r.get("order"),
                        )
                    })
                    .collect();
                let expected: BTreeSet<_> = [
                    ("a1", "/a", "42a"),
                    ("a2", "/b", "42b"),
                    ("a3", "/c", "42c"),
                ]
                .map(|(cmd, uri, order)| {
                    (
                        "alice".to_string(),
                        "admins".to_string(),
                        cmd.to_string(),
                        uri.to_string(),
                        order.to_string(),
                    )
                })
                .into();
                assert_eq!(seen, expected, "{}", context("Reserved"));
            }

            if let Some(sql) = query("Totals") {
                let rows = run_generated(client, &context("Totals"), &sql).await;
                assert_eq!(rows.len(), 1, "{}", context("Totals"));
                let hits: i64 = rows[0].get("hits");
                let min_user: String = rows[0].get("min");
                assert_eq!(
                    (hits, min_user.as_str()),
                    (4, "alice"),
                    "{}",
                    context("Totals")
                );
                if label == "columns" {
                    let top: i64 = rows[0].get("top");
                    assert_eq!(top, 9, "{}", context("Totals"));
                }
            }

            let sql = query("Per user").expect("Per user");
            let rows = run_generated(client, &context("Per user"), &sql).await;
            if *format == "sliding_window" && label == "jsonb" {
                assert_eq!(rows.len(), 1, "{}", context("Per user"));
            } else {
                let users: BTreeSet<String> = rows.iter().map(|r| r.get("user")).collect();
                assert_eq!(
                    users,
                    ["alice".to_string()].into(),
                    "{}",
                    context("Per user")
                );
            }

            for title in ["Distinct orders", "Bytes", "Average", "Median"] {
                let sql = query(title).expect(title);
                let rows = run_generated(client, &context(title), &sql).await;
                let users: Vec<String> = rows.iter().map(|r| r.get("user")).collect();
                assert_eq!(users, ["alice"], "{}", context(title));
                if title == "Distinct orders" {
                    let group: String = rows[0].get("group");
                    assert_eq!(group, "admins", "{}", context(title));
                }
            }
        }
    }
}

/// Columns named with reserved words, a reserved schema and table, aliased
/// and aggregated `fields`, and correlations grouping by them run in
/// PostgreSQL, in columns mode and in JSONB mode with a reserved JSONB column
/// and a mixed-case timestamp column. The projected `user` column must hold
/// the event's value, not the session user.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn postgres_runs_reserved_words_and_select_fields() {
    let (_container, client) = start_postgres().await;
    load_reserved(&client, false).await;
    check_reserved(&client, &["default", "view", "sliding_window"]).await;
}

const TIMESCALEDB_TAG: &str =
    "2.24.0-pg18@sha256:5ab97a9fd9d7708f4c7472efcc771c34d6dfb0cf40ca278cae1c397c606ff5b6";

/// The `timescaledb` and `continuous_aggregate` formats run in TimescaleDB
/// over hypertables: every continuous aggregate is created, refreshed, and
/// read.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn timescaledb_runs_reserved_words_and_select_fields() {
    engines::require_docker();
    let container = Postgres::default()
        .with_name("timescale/timescaledb")
        .with_tag(TIMESCALEDB_TAG)
        .start()
        .await
        .expect("failed to start TimescaleDB");
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    let (client, connection) = tokio_postgres::connect(
        &format!("host=127.0.0.1 port={port} user=postgres password=postgres dbname=postgres"),
        NoTls,
    )
    .await
    .expect("failed to connect to TimescaleDB");
    tokio::spawn(connection);
    load_reserved(&client, true).await;
    check_reserved(&client, &["timescaledb", "continuous_aggregate"]).await;

    // A rule without `fields` becomes an hourly event count.
    let rule = rsigma_parser::parse_sigma_yaml(
        "title: Admins\nlogsource: {category: test}\ndetection:\n  sel: {group: admins}\n  condition: sel\n",
    )
    .unwrap();
    for (label, backend) in reserved_backends() {
        let output =
            rsigma_convert::convert_collection(&backend, &rule, &[], "continuous_aggregate")
                .unwrap();
        let sql = output.queries[0].queries[0].replace(" sigma_", &format!(" sigma_{label}_"));
        let rows = run_generated(&client, label, &sql).await;
        let counts: Vec<i64> = rows.iter().map(|r| r.get("event_count")).collect();
        assert_eq!(counts, [4], "{label}: {sql}");
    }
}

/// The oldest PostgreSQL the JSONB mode supports, which has no `numeric`
/// infinity, and a release between it and [`POSTGRES_TAG`].
const EXTREME_NUMBER_TAGS: [&str; 3] = [
    "12-alpine@sha256:7c8f4870583184ebadf7f17a6513620aac5f365a7938dc6a6911c1d5df2f481a",
    "16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
    POSTGRES_TAG,
];

/// JSONB numbers near the `numeric` limits: about 10^131072 and 10^-16383,
/// both signs, alone, in arrays, under a dotted path, and compared with
/// another field. JSON parsing in Rust reads them as an infinity or zero.
const EXTREME_EVENTS: &[&str] = &[
    r#"{"N": 9.99e131071}"#,
    r#"{"N": -9.99e131071}"#,
    r#"{"N": 9.99e130000}"#,
    r#"{"N": 1e-16383}"#,
    r#"{"N": -1e-16383}"#,
    r#"{"N": [9.99e131071, -1e-16383]}"#,
    r#"{"a": {"N": 9.99e131071}}"#,
    r#"{"a": [{"N": -1e-16383}]}"#,
    r#"{"N": 9.99e131071, "M": 9.99e131071}"#,
    r#"{"N": 1e-16383, "M": "0"}"#,
    r#"{"N": 5}"#,
];

/// A detection on [`EXTREME_EVENTS`] and the events it matches.
const EXTREME_DETECTIONS: &[(&str, &[usize])] = &[
    ("N|gt: 1", &[0, 2, 5, 8, 10]),
    ("N|lt: 0.5", &[1, 3, 4, 5, 9]),
    ("N: 0", &[3, 4, 5, 9]),
    ("N: '0'", &[3, 4, 5, 9]),
    ("N: false", &[3, 4, 5, 9]),
    ("N|re: '^0$'", &[3, 4, 5, 9]),
    ("N|re: 'Infinity'", &[0, 1, 2, 5, 8]),
    ("a.N|gt: 1", &[6]),
    ("a.N: 0", &[7]),
    ("N|fieldref: M", &[8, 9]),
    ("N|fieldref|contains: M", &[8, 9]),
];

/// Numeric, regex, numeric-string, dotted-path, and field-reference
/// predicates read numbers past the `float8` range as an infinity or zero,
/// without the overflow errors that would fail the whole query, on every
/// supported PostgreSQL release.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn jsonb_extreme_numbers_do_not_error() {
    let backend = PostgresBackend::from_options(&HashMap::from([
        ("table".to_string(), "extreme".to_string()),
        ("json_field".to_string(), "data".to_string()),
    ]));
    let mut queries = Vec::new();
    for (detection, matches) in EXTREME_DETECTIONS {
        let yaml = format!(
            "title: extreme\nlogsource: {{category: test}}\ndetection:\n  sel:\n    {detection}\n  condition: sel\n"
        );
        let collection = rsigma_parser::parse_sigma_yaml(&yaml).unwrap();
        let output =
            rsigma_convert::convert_collection(&backend, &collection, &[], "default").unwrap();
        assert!(output.errors.is_empty(), "{detection}: {:?}", output.errors);
        queries.push((*detection, *matches, output.queries[0].queries[0].clone()));
    }
    for tag in EXTREME_NUMBER_TAGS {
        let (_container, client) = start_postgres_tag(tag).await;
        client
            .batch_execute("CREATE TABLE extreme (time TIMESTAMPTZ NOT NULL DEFAULT now(), idx int, data JSONB NOT NULL)")
            .await
            .unwrap();
        for (i, event) in EXTREME_EVENTS.iter().enumerate() {
            client
                .execute(
                    "INSERT INTO extreme (idx, data) VALUES ($1, $2::text::jsonb)",
                    &[&(i as i32), event],
                )
                .await
                .unwrap();
        }
        for (detection, expected, query) in &queries {
            let sql = format!(
                "SELECT q.idx FROM ({}) AS q ORDER BY q.idx",
                query.trim_end_matches(';')
            );
            let rows = client
                .query(&sql, &[])
                .await
                .unwrap_or_else(|e| panic!("{tag} {detection}: {}\n{query}", db_error(&e)));
            let matched: Vec<usize> = rows.iter().map(|r| r.get::<_, i32>(0) as usize).collect();
            assert_eq!(matched, *expected, "{tag} {detection}\n{query}");
        }
    }
}

/// The rows every node of an `EXPLAIN (ANALYZE, FORMAT JSON)` plan read or
/// discarded, over all its loops: the work the query did.
fn plan_rows(node: &serde_json::Value) -> f64 {
    let num = |key: &str| {
        node.get(key)
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0)
    };
    let loops = num("Actual Loops").max(1.0);
    let own =
        (num("Actual Rows") + num("Rows Removed by Filter") + num("Rows Removed by Join Filter"))
            * loops;
    let children: f64 = node
        .get("Plans")
        .and_then(serde_json::Value::as_array)
        .map_or(0.0, |plans| plans.iter().map(plan_rows).sum());
    own + children
}

/// A field reference compares every value of one array field with every
/// value of another: equality through a set intersection, whose work grows
/// with the number of values rather than the number of pairs, and a
/// substring operator pair by pair up to 1024 values of each side, matching
/// a row with more without comparing them.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn fieldref_work_does_not_grow_with_value_pairs() {
    const VALUES: usize = 3000;
    const CAP: usize = 1024;
    let (_container, client) = start_postgres().await;
    client
        .batch_execute(
            "CREATE TABLE refs (time TIMESTAMPTZ NOT NULL DEFAULT now(), idx int, data JSONB NOT NULL)",
        )
        .await
        .unwrap();
    let side =
        |prefix: &str| -> Vec<String> { (0..VALUES).map(|i| format!("{prefix}{i}")).collect() };
    let rows = [
        serde_json::json!({"N": side("a"), "M": side("b")}),
        serde_json::json!({"N": side("a"), "M": [[format!("a{}", VALUES - 1)]]}),
        serde_json::json!({"N": [7, "x"], "M": "7"}),
        serde_json::json!({"P": [side("a")], "Q": format!("a{}", VALUES - 1)}),
        serde_json::json!({
            "X": side("a").into_iter().map(|y| serde_json::json!({"Y": y})).collect::<Vec<_>>(),
            "Z": format!("a{}", VALUES - 1),
        }),
    ];
    for (i, row) in rows.iter().enumerate() {
        client
            .execute(
                "INSERT INTO refs (idx, data) VALUES ($1, $2::text::jsonb)",
                &[&(i as i32), &row.to_string()],
            )
            .await
            .unwrap();
    }
    client.batch_execute("ANALYZE refs").await.unwrap();
    let backend = PostgresBackend::from_options(&HashMap::from([
        ("table".to_string(), "refs".to_string()),
        ("json_field".to_string(), "data".to_string()),
    ]));
    let cases: [(&str, usize, &[usize]); 6] = [
        ("N|fieldref: M", 20 * 2 * VALUES * rows.len(), &[1, 2]),
        ("N|fieldref|cased: M", 20 * 2 * VALUES * rows.len(), &[1, 2]),
        // N has more than 1024 values in rows 0 and 1, so they match without
        // their pairs being compared.
        (
            "N|fieldref|endswith: M",
            2 * CAP * CAP + 20 * 2 * VALUES * rows.len(),
            &[0, 1, 2],
        ),
        (
            "N|fieldref|contains: M",
            2 * CAP * CAP + 20 * 2 * VALUES * rows.len(),
            &[0, 1, 2],
        ),
        (
            "P|fieldref|endswith: Q",
            2 * CAP * CAP + 20 * 2 * VALUES * rows.len(),
            &[3],
        ),
        (
            "X.Y|fieldref|contains: Z",
            2 * CAP * CAP + 20 * 2 * VALUES * rows.len(),
            &[4],
        ),
    ];
    for (detection, budget, expected) in cases {
        let yaml = format!(
            "title: refs\nlogsource: {{category: test}}\ndetection:\n  sel:\n    {detection}\n  condition: sel\n"
        );
        let collection = rsigma_parser::parse_sigma_yaml(&yaml).unwrap();
        let output =
            rsigma_convert::convert_collection(&backend, &collection, &[], "default").unwrap();
        let query = output.queries[0].queries[0]
            .trim_end_matches(';')
            .to_string();
        let explained = client
            .simple_query(&format!("EXPLAIN (ANALYZE, FORMAT JSON) {query}"))
            .await
            .unwrap_or_else(|e| panic!("{detection}: {}\n{query}", db_error(&e)));
        let plan: serde_json::Value = explained
            .iter()
            .find_map(|m| match m {
                tokio_postgres::SimpleQueryMessage::Row(row) => row.get(0),
                _ => None,
            })
            .map(|text| serde_json::from_str(text).unwrap())
            .expect("EXPLAIN returns a plan");
        let work = plan_rows(&plan[0]["Plan"]);
        assert!(
            work <= budget as f64,
            "{detection}: the plan handled {work} rows, more than {budget}\n{query}\n{plan:#}"
        );
        let matched: Vec<usize> = client
            .query(
                &format!("SELECT q.idx FROM ({query}) AS q ORDER BY q.idx"),
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get::<_, i32>(0) as usize)
            .collect();
        assert_eq!(matched, expected, "{detection}\n{query}");
    }
}

/// Substring field references under negation, `|neq`, and array blocks,
/// each as `(name, detection item, condition, matched rows)` over the rows
/// of [`over_cap_row_returned_under`]. Row 0 has more than 1024 values and
/// no match, row 1 a match, and row 2 no match.
const OVER_CAP_CASES: &[(&str, &str, &str, &[usize])] = &[
    ("positive", "N|fieldref|contains: M", "sel", &[0, 1]),
    ("neq", "N|fieldref|contains|neq: M", "sel", &[0, 2]),
    ("not", "N|fieldref|contains: M", "not sel", &[0, 2]),
    (
        "not 1 of",
        "N|fieldref|contains: M",
        "not 1 of sel*",
        &[0, 2],
    ),
    (
        "double not",
        "N|fieldref|contains: M",
        "not (not sel)",
        &[0, 1],
    ),
    (
        "none",
        "R[none]:\n      Y|fieldref|contains: M",
        "sel",
        &[0, 2],
    ),
    (
        "all",
        "R[all]:\n      Y|fieldref|contains: M",
        "sel",
        &[0, 1],
    ),
    (
        "all with a sibling",
        "S[all]:\n      Y|fieldref|contains: M",
        "sel",
        &[0],
    ),
];

/// A row whose substring field reference has more than 1024 values is
/// returned by its rule in every output format and storage mode, however
/// the condition negates the reference or an array block quantifies it.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn over_cap_row_returned_under() {
    engines::require_docker();
    let container = Postgres::default()
        .with_name("timescale/timescaledb")
        .with_tag(TIMESCALEDB_TAG)
        .start()
        .await
        .expect("failed to start TimescaleDB");
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    let (client, connection) = tokio_postgres::connect(
        &format!("host=127.0.0.1 port={port} user=postgres password=postgres dbname=postgres"),
        NoTls,
    )
    .await
    .expect("failed to connect to TimescaleDB");
    tokio::spawn(connection);
    client
        .batch_execute(
            r#"
            CREATE TABLE cap_columns (time TIMESTAMPTZ NOT NULL, idx int, "N" jsonb, "M" text, "R" jsonb, "S" jsonb);
            CREATE TABLE cap_jsonb (time TIMESTAMPTZ NOT NULL, data jsonb NOT NULL);
            SELECT create_hypertable('cap_columns', 'time');
            SELECT create_hypertable('cap_jsonb', 'time');
            "#,
        )
        .await
        .unwrap();
    let over: Vec<String> = (0..1100).map(|i| format!("a{i}")).collect();
    for (i, n) in [
        serde_json::json!(over),
        serde_json::json!(["x", "a needle here"]),
        serde_json::json!(["x", "y"]),
    ]
    .into_iter()
    .enumerate()
    {
        let r = serde_json::json!([{"Y": n}]);
        let s = serde_json::json!([{"Y": n}, {"Y": "other"}]);
        let event = serde_json::json!({"idx": i, "N": n, "M": "needle", "R": r, "S": s});
        client
            .execute(
                "INSERT INTO cap_columns VALUES (now(), $1, $2::text::jsonb, 'needle', $3::text::jsonb, $4::text::jsonb)",
                &[&(i as i32), &n.to_string(), &r.to_string(), &s.to_string()],
            )
            .await
            .unwrap();
        client
            .execute(
                "INSERT INTO cap_jsonb VALUES (now(), $1::text::jsonb)",
                &[&event.to_string()],
            )
            .await
            .unwrap();
    }
    let backends = [
        (
            "columns",
            PostgresBackend::from_options(&HashMap::from([
                ("table".to_string(), "cap_columns".to_string()),
                ("array_fields".to_string(), "N,R,S".to_string()),
            ])),
        ),
        (
            "jsonb",
            PostgresBackend::from_options(&HashMap::from([
                ("table".to_string(), "cap_jsonb".to_string()),
                ("json_field".to_string(), "data".to_string()),
            ])),
        ),
    ];
    let mut failures = Vec::new();
    for format in ["default", "view", "timescaledb", "continuous_aggregate"] {
        for (label, backend) in &backends {
            for (i, (name, item, condition, expected)) in OVER_CAP_CASES.iter().enumerate() {
                let yaml = format!(
                    "title: cap {format} {label} {i}\nsigma-version: 3\nlogsource: {{category: test}}\n\
                     detection:\n  sel:\n    {item}\n  condition: {condition}\nfields: [idx]\n"
                );
                let collection = rsigma_parser::parse_sigma_yaml(&yaml).unwrap();
                let output =
                    rsigma_convert::convert_collection(backend, &collection, &[], format).unwrap();
                assert!(output.errors.is_empty(), "{name}: {:?}", output.errors);
                let sql = output.queries[0].queries[0]
                    .trim_end_matches(';')
                    .to_string();
                let context = format!("{format} {label} {name}");
                let mut matched: Vec<usize> = run_generated(&client, &context, &sql)
                    .await
                    .iter()
                    .map(|r| match r.try_get::<_, i32>("idx") {
                        Ok(idx) => idx as usize,
                        Err(_) => r.get::<_, String>("idx").parse().unwrap(),
                    })
                    .collect();
                matched.sort_unstable();
                if matched != *expected {
                    failures.push(format!(
                        "{context}: matched {matched:?}, expected {expected:?}\n{sql}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Differential test against eval over the SigmaHQ rules whose conditions
/// need grouping (see `engines::corpus`).
#[tokio::test]
#[ignore = "engine test: needs Docker and a SigmaHQ checkout in RSIGMA_SIGMA_CORPUS; run by the PostgreSQL engine workflow"]
async fn postgres_agrees_with_eval_on_sigma_corpus() {
    let Some(corpus) = std::env::var_os("RSIGMA_SIGMA_CORPUS") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "set RSIGMA_SIGMA_CORPUS to a SigmaHQ checkout"
        );
        eprintln!("skipping: RSIGMA_SIGMA_CORPUS is not set");
        return;
    };
    let sample = engines::corpus::grouping_cases(std::path::Path::new(&corpus), |case| {
        engines::convert(&backend_for("t", Mode::Jsonb, &[]), case, &[], "default")
            .is_ok_and(|q| q.len() == 1)
    });
    let with_both = sample
        .cases
        .iter()
        .filter(|c| !c.matches.is_empty() && c.matches.len() < c.events.len())
        .count();
    eprintln!(
        "{} rule files, {} need grouping, {} use only plain string values, {} convert; {} have matching and non-matching events",
        sample.files,
        sample.needs_grouping,
        sample.plain_values,
        sample.cases.len(),
        with_both,
    );
    assert!(
        with_both >= 1000,
        "only {with_both} corpus rules have both matching and non-matching events"
    );

    let (_container, client) = start_postgres().await;
    let failures = run_cases(&client, "corpus", &sample.cases).await;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
