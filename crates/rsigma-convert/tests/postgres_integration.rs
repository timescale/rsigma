//! Integration tests that convert Sigma rules to SQL and execute the
//! generated queries against a real PostgreSQL instance via testcontainers.
//!
//! Uses the Okta detection scenario from the detection-layer-on-postgres
//! companion project: JSONB schema, 6 sample Okta System Log events, and
//! SigmaHQ rules for the cross-tenant impersonation attack chain. Run with
//! `cargo test -p rsigma-convert --test postgres_integration -- --ignored`.

mod engines;

use std::collections::HashMap;

use rsigma_convert::backends::postgres::PostgresBackend;
use rsigma_convert::convert_collection;
use rsigma_parser::parse_sigma_yaml;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::postgres::Postgres;
use tokio_postgres::NoTls;

/// JSONB mode needs PostgreSQL 12 or later for SQL/JSON path predicates.
const POSTGRES_TAG: &str =
    "18-alpine@sha256:77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873";

const SCHEMA: &str = r#"
CREATE TABLE okta_events (
    time  TIMESTAMPTZ NOT NULL,
    data  JSONB NOT NULL
);
CREATE INDEX ON okta_events USING GIN (data jsonb_path_ops);
"#;

const EVENTS: &[(&str, &str)] = &[
    // 1. Bob's normal login (noise, no detection)
    (
        "2023-08-15T13:55:00Z",
        r#"{"eventType":"user.session.start","actor":{"alternateId":"bob@acme.com","displayName":"Bob Smith","type":"User"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"192.168.1.100"},"securityContext":{"isProxy":false}}"#,
    ),
    // 2. Attacker proxy session (detection: proxy rule)
    (
        "2023-08-15T14:05:00Z",
        r#"{"eventType":"user.session.start","actor":{"alternateId":"superadmin@acme.com","displayName":"IT Admin","type":"User"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"198.51.100.23"},"securityContext":{"isProxy":true}}"#,
    ),
    // 3. MFA deactivation (detection: MFA rule)
    (
        "2023-08-15T14:12:00Z",
        r#"{"eventType":"user.mfa.factor.deactivate","actor":{"alternateId":"superadmin@acme.com","displayName":"IT Admin","type":"User"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"198.51.100.23"},"securityContext":{"isProxy":true}}"#,
    ),
    // 4. Ops team app update (noise, no detection)
    (
        "2023-08-15T14:15:00Z",
        r#"{"eventType":"application.lifecycle.update","actor":{"alternateId":"ops@acme.com","displayName":"Ops Team","type":"User"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"10.0.0.50"},"securityContext":{"isProxy":false}}"#,
    ),
    // 5. Admin privilege grant (detection: admin role rule)
    (
        "2023-08-15T14:18:00Z",
        r#"{"eventType":"user.account.privilege.grant","actor":{"alternateId":"superadmin@acme.com","displayName":"IT Admin","type":"User"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"198.51.100.23"},"securityContext":{"isProxy":true}}"#,
    ),
    // 6. Rogue IdP created (detection: IdP rule)
    (
        "2023-08-15T14:25:00Z",
        r#"{"eventType":"system.idp.lifecycle.create","actor":{"alternateId":"superadmin@acme.com","displayName":"IT Admin","type":"User"},"outcome":{"result":"SUCCESS"},"client":{"ipAddress":"198.51.100.23"},"securityContext":{"isProxy":true}}"#,
    ),
];

const RULE_PROXY_SESSION: &str = r#"
title: Okta User Session Start Via An Anonymising Proxy Service
id: bde30855-5c53-4c18-ae90-1ff79ebc9578
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventType: 'user.session.start'
        securityContext.isProxy: 'true'
    condition: selection
level: high
"#;

const RULE_MFA_DEACTIVATED: &str = r#"
title: Okta MFA Reset or Deactivated
id: 50e068d7-1e6b-4054-87e5-0a592c40c7e0
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventType:
            - user.mfa.factor.deactivate
            - user.mfa.factor.reset_all
    condition: selection
level: medium
"#;

const RULE_ADMIN_ROLE: &str = r#"
title: Okta Admin Role Assigned to an User or Group
id: 413d4a81-6c98-4479-9863-014785fd579c
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventType:
            - group.privilege.grant
            - user.account.privilege.grant
    condition: selection
level: medium
"#;

const RULE_IDP_CREATED: &str = r#"
title: Okta Identity Provider Created
id: 969c7590-8c19-4797-8c1b-23155de6e7ac
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventType: 'system.idp.lifecycle.create'
    condition: selection
level: medium
"#;

const CORRELATION_EVENT_COUNT: &str = r#"
title: Okta Proxy Session Brute Force
id: f1a2b3c4-d5e6-7890-abcd-ef1234567891
correlation:
    type: event_count
    rules:
        - bde30855-5c53-4c18-ae90-1ff79ebc9578
    group-by:
        - actor
    timespan: 5m
    condition:
        gte: 1
level: high
"#;

fn okta_backend() -> PostgresBackend {
    let mut opts = HashMap::new();
    opts.insert("table".to_string(), "okta_events".to_string());
    opts.insert("json_field".to_string(), "data".to_string());
    opts.insert("timestamp_field".to_string(), "time".to_string());
    PostgresBackend::from_options(&opts)
}

async fn setup_db() -> (
    testcontainers::ContainerAsync<Postgres>,
    tokio_postgres::Client,
) {
    let container = Postgres::default()
        .with_init_sql(SCHEMA.to_string().into_bytes())
        .with_tag(POSTGRES_TAG)
        .start()
        .await
        .expect("Failed to start Postgres container");

    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("Failed to get Postgres port");
    let conn_str =
        format!("host=127.0.0.1 port={port} user=postgres password=postgres dbname=postgres");

    let (client, connection) = tokio_postgres::connect(&conn_str, NoTls)
        .await
        .expect("Failed to connect to Postgres");
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("Postgres connection error: {e}");
        }
    });

    for (ts, json) in EVENTS {
        client
            .execute(
                &format!("INSERT INTO okta_events (time, data) VALUES ('{ts}'::timestamptz, '{}'::jsonb)", json.replace('\'', "''")),
                &[],
            )
            .await
            .expect("Failed to insert event");
    }

    (container, client)
}

/// Convert a single Sigma rule and run the generated SQL against Postgres.
/// Returns the number of rows each query returned.
async fn convert_and_query(
    client: &tokio_postgres::Client,
    yaml: &str,
    format: &str,
) -> Vec<(String, u64)> {
    let collection = parse_sigma_yaml(yaml).expect("parse rule");
    let backend = okta_backend();
    let output = convert_collection(&backend, &collection, &[], format).expect("convert");

    let mut results = Vec::new();
    for result in &output.queries {
        for query in &result.queries {
            let rows = client
                .execute(query.as_str(), &[])
                .await
                .unwrap_or_else(|e| panic!("Query failed: {e}\nSQL: {query}"));
            results.push((result.rule_title.clone(), rows));
        }
    }
    results
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn proxy_session_default_format() {
    engines::require_docker();
    let (_container, client) = setup_db().await;
    let results = convert_and_query(&client, RULE_PROXY_SESSION, "default").await;
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].1, 1,
        "only the attacker proxy session should match"
    );
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn mfa_deactivated_default_format() {
    engines::require_docker();
    let (_container, client) = setup_db().await;
    let results = convert_and_query(&client, RULE_MFA_DEACTIVATED, "default").await;
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].1, 1,
        "only the MFA deactivation event should match"
    );
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn admin_role_default_format() {
    engines::require_docker();
    let (_container, client) = setup_db().await;
    let results = convert_and_query(&client, RULE_ADMIN_ROLE, "default").await;
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].1, 1,
        "only the privilege grant event should match"
    );
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn idp_created_default_format() {
    engines::require_docker();
    let (_container, client) = setup_db().await;
    let results = convert_and_query(&client, RULE_IDP_CREATED, "default").await;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1, 1, "only the IdP creation event should match");
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn view_format_creates_queryable_view() {
    engines::require_docker();
    let (_container, client) = setup_db().await;
    let collection = parse_sigma_yaml(RULE_PROXY_SESSION).expect("parse");
    let backend = okta_backend();
    let output = convert_collection(&backend, &collection, &[], "view").expect("convert");

    let create_view_sql = &output.queries[0].queries[0];
    client
        .execute(create_view_sql.as_str(), &[])
        .await
        .unwrap_or_else(|e| panic!("CREATE VIEW failed: {e}\nSQL: {create_view_sql}"));

    let rows = client
        .execute(
            "SELECT * FROM sigma_bde30855_5c53_4c18_ae90_1ff79ebc9578",
            &[],
        )
        .await
        .expect("SELECT from view failed");
    assert_eq!(rows, 1, "view should return 1 matching row");
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn all_four_rules_together() {
    engines::require_docker();
    let (_container, client) = setup_db().await;

    let combined = format!(
        "{RULE_PROXY_SESSION}\n---\n{RULE_MFA_DEACTIVATED}\n---\n{RULE_ADMIN_ROLE}\n---\n{RULE_IDP_CREATED}"
    );
    let results = convert_and_query(&client, &combined, "default").await;
    assert_eq!(results.len(), 4);
    let total: u64 = results.iter().map(|(_, n)| n).sum();
    assert_eq!(
        total, 4,
        "4 events should match across 4 rules (2 noise events ignored)"
    );
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn correlation_event_count_against_postgres() {
    engines::require_docker();
    let (_container, client) = setup_db().await;

    let combined = format!("{RULE_PROXY_SESSION}\n---\n{CORRELATION_EVENT_COUNT}");
    let results = convert_and_query(&client, &combined, "default").await;

    assert_eq!(results.len(), 1, "only the correlation query is standalone");
    assert_eq!(
        results[0].1, 1,
        "correlation should find the group meeting its threshold"
    );
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn correlation_generate_true_keeps_a_standalone_detection_query() {
    engines::require_docker();
    let (_container, client) = setup_db().await;

    let generated =
        CORRELATION_EVENT_COUNT.replacen("correlation:", "generate: true\ncorrelation:", 1);
    let combined = format!("{RULE_PROXY_SESSION}\n---\n{generated}");
    let results = convert_and_query(&client, &combined, "default").await;

    assert_eq!(results.len(), 2);
    assert_eq!(results[0].1, 1, "standalone detection should match");
    assert!(
        results[1].1 >= 1,
        "correlation should find at least 1 group meeting threshold (gte: 1)"
    );
}

const TIMESCALEDB_TAG: &str =
    "2.24.0-pg18@sha256:5ab97a9fd9d7708f4c7472efcc771c34d6dfb0cf40ca278cae1c397c606ff5b6";

/// Events with arrays, nested objects, numbers, and fields to compare, for
/// rules that need the array-aware SQL.
const ARRAY_EVENTS: &[&str] = &[
    r#"{"User":"alice","Tags":["ops","MALWARE.x"],"actor":[{"role":"user"},{"role":"admin"}],"Image":"a.exe","ParentImage":["b.exe","A.EXE"],"Count":"12","conns":[{"proto":"tcp","port":443}]}"#,
    r#"{"User":"bob","Tags":"clean","actor":{"role":"user"},"Image":"a.exe","ParentImage":"b.exe","Count":3,"conns":{"proto":"tcp","port":22}}"#,
    r#"{"User":"alice","Tags":[["malware.y"]],"actor":{"role":"ADMIN"},"Image":["x","y"],"ParentImage":"y","Count":[1,20.5],"conns":[]}"#,
    r#"{"User":"carol","Tags":[{"name":"malware"}],"Count":null,"conns":[{"proto":"udp","port":53},{"proto":"tcp","port":8080}]}"#,
];

const ARRAY_RULES: &str = r#"
title: Tagged
id: 00000000-0000-4000-8000-000000000001
logsource: {category: test}
detection:
    sel:
        Tags|contains: malware
    condition: sel
fields: [User]
---
title: Admin actor
id: 00000000-0000-4000-8000-000000000002
logsource: {category: test}
detection:
    sel:
        actor.role: admin
    condition: sel
---
title: Parent image
id: 00000000-0000-4000-8000-000000000003
logsource: {category: test}
detection:
    sel:
        Image|fieldref: ParentImage
    condition: sel
fields: [User]
---
title: Big count
id: 00000000-0000-4000-8000-000000000004
logsource: {category: test}
detection:
    sel:
        Count|gt: 10
    filter:
        User: carol
    condition: sel and not filter
---
title: TCP web
id: 00000000-0000-4000-8000-000000000005
sigma-version: 3
logsource: {category: test}
detection:
    sel:
        conns[any]:
            proto: tcp
            port|gte: 443
    condition: sel
---
title: No role
id: 00000000-0000-4000-8000-000000000006
logsource: {category: test}
detection:
    sel:
        actor.role|exists: false
    condition: sel
"#;

/// Rule title to the number of [`ARRAY_EVENTS`] rsigma's evaluator matches.
fn eval_counts(rules: &rsigma_parser::SigmaCollection) -> HashMap<String, i64> {
    let mut counts = HashMap::new();
    for rule in &rules.rules {
        let mut engine = rsigma_eval::Engine::new();
        engine.add_rule(rule).expect("rule compiles");
        let n = ARRAY_EVENTS
            .iter()
            .map(|e| rsigma_eval::event::parse_json(e).unwrap())
            .filter(|e| {
                !engine
                    .evaluate(&rsigma_eval::JsonEvent::borrow(e))
                    .is_empty()
            })
            .count();
        counts.insert(rule.title.clone(), n as i64);
    }
    counts
}

/// Run every rule of [`ARRAY_RULES`] in every output format against
/// `table` and check each result against eval: queries and views return
/// one row per matched event, and continuous aggregates, once refreshed,
/// count them.
async fn check_formats(client: &tokio_postgres::Client, backend: &PostgresBackend, label: &str) {
    let collection = parse_sigma_yaml(ARRAY_RULES).expect("parse rules");
    let expected = eval_counts(&collection);
    for (n, format) in ["default", "view", "timescaledb", "continuous_aggregate"]
        .into_iter()
        .enumerate()
    {
        let output = convert_collection(backend, &collection, &[], format).expect("convert");
        assert!(
            output.errors.is_empty(),
            "{label} {format}: {:?}",
            output.errors
        );
        for result in &output.queries {
            let prefix = format!(" sigma_{}{n}_", &label[..1]);
            let sql = result.queries[0].replace(" sigma_", &prefix);
            let context = format!("{label} {format} {}", result.rule_title);
            let fail = |e: tokio_postgres::Error| -> ! { panic!("{context}: {e:?}\n{sql}") };
            let count: i64 = match format {
                "default" | "timescaledb" => {
                    let query = format!("SELECT count(*) FROM ({sql}) AS q");
                    client
                        .query_one(&query, &[])
                        .await
                        .unwrap_or_else(|e| fail(e))
                        .get(0)
                }
                _ => {
                    client.batch_execute(&sql).await.unwrap_or_else(|e| fail(e));
                    let view = sql
                        .split_once(" VIEW ")
                        .and_then(|(_, rest)| rest.split_whitespace().next())
                        .expect("view name");
                    let query = if format == "view" {
                        format!("SELECT count(*) FROM {view}")
                    } else {
                        client
                            .batch_execute(&format!(
                                "CALL refresh_continuous_aggregate('{view}', NULL, NULL)"
                            ))
                            .await
                            .unwrap_or_else(|e| fail(e));
                        format!("SELECT COALESCE(sum(event_count), 0)::bigint FROM {view}")
                    };
                    client
                        .query_one(&query, &[])
                        .await
                        .unwrap_or_else(|e| fail(e))
                        .get(0)
                }
            };
            assert_eq!(count, expected[&result.rule_title], "{context}\n{sql}");
        }
    }
}

/// Every output format creates and runs on TimescaleDB for rules that match
/// arrays, nested paths, field references, and array blocks: in JSONB mode,
/// and in column mode with the array columns declared in `array_fields`.
/// Each continuous aggregate is created with its helper functions and
/// refreshed.
#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn every_format_runs_on_timescaledb() {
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
            CREATE TABLE jsonb_events (time TIMESTAMPTZ NOT NULL, data JSONB NOT NULL);
            SELECT create_hypertable('jsonb_events', 'time');
            CREATE TABLE column_events (
                time TIMESTAMPTZ NOT NULL, "User" text, "Tags" jsonb, actor jsonb, "Image" jsonb,
                "ParentImage" jsonb, "Count" jsonb, conns jsonb
            );
            SELECT create_hypertable('column_events', 'time');
            "#,
        )
        .await
        .unwrap();
    for (i, event) in ARRAY_EVENTS.iter().enumerate() {
        let at = "date_bin('3600 seconds', now(), TIMESTAMPTZ 'epoch') + make_interval(secs => $1)";
        client
            .execute(
                &format!("INSERT INTO jsonb_events VALUES ({at}, $2::text::jsonb)"),
                &[&(i as f64), event],
            )
            .await
            .unwrap();
        client
            .execute(
                &format!(
                    "INSERT INTO column_events SELECT * FROM jsonb_populate_record(NULL::column_events, \
                     $2::text::jsonb || jsonb_build_object('time', {at}))"
                ),
                &[&(i as f64), event],
            )
            .await
            .unwrap();
    }

    let jsonb = PostgresBackend::from_options(&HashMap::from([
        ("table".to_string(), "jsonb_events".to_string()),
        ("json_field".to_string(), "data".to_string()),
    ]));
    check_formats(&client, &jsonb, "jsonb").await;
    let columns = PostgresBackend::from_options(&HashMap::from([
        ("table".to_string(), "column_events".to_string()),
        (
            "array_fields".to_string(),
            "Tags,actor,Image,ParentImage,Count,conns".to_string(),
        ),
    ]));
    check_formats(&client, &columns, "columns").await;
}

#[tokio::test]
#[ignore = "engine test: needs Docker; run by the PostgreSQL engine workflow"]
async fn no_match_returns_zero_rows() {
    engines::require_docker();
    let (_container, client) = setup_db().await;

    let rule = r#"
title: Nonexistent Event Type
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventType: 'does.not.exist'
    condition: selection
level: low
"#;
    let results = convert_and_query(&client, rule, "default").await;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1, 0, "non-matching rule should return 0 rows");
}
