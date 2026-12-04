//! The gated executor: one read-only tokio-postgres connection per
//! invocation, rows streamed (never paged) and reshaped to NDJSON.
//!
//! Read-only is enforced, not promised. The session opens with
//! `SET default_transaction_read_only = on`, a server-side statement timeout,
//! and `standard_conforming_strings = on` (checked with `SHOW`) before any
//! hunt SQL runs. Each query then runs in its own `READ ONLY` transaction
//! with `SET LOCAL statement_timeout`, which is rolled back afterwards, so a
//! setting one query changes cannot carry over to the next. The connection
//! and every query also have a client-side deadline. TLS uses rustls with the
//! system root store or the `--tls-ca` file; `sslmode` in the DSN is honored by tokio-postgres
//! (`disable` plaintext, `prefer` TLS with plaintext fallback, `require`
//! TLS-only).

use std::collections::HashSet;
use std::io::Write;
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::NaiveDateTime;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, Row, SimpleQueryMessage};
use tokio_stream::StreamExt;

use super::query::{HuntPlan, HuntQuery};
use super::reshape::{
    DecodedColumn, DecodedRow, ReshapeNote, SqlValue, reshape_flat, reshape_jsonb,
};
use crate::exit_code;
use crate::output::{OutputCtx, OutputFormat};

/// Entry point for `--emit events`. Builds a current-thread runtime and runs
/// the hunt to completion; exits the process on any failure.
pub(crate) fn run(
    dsn: &str,
    plan: &HuntPlan,
    timeout: Duration,
    tls_ca: Option<&std::path::Path>,
    output: Option<&std::path::Path>,
    ctx: &OutputCtx,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("failed to start the async runtime: {e}");
            process::exit(exit_code::CONFIG_ERROR);
        });
    runtime.block_on(run_async(dsn, plan, timeout, tls_ca, output, ctx));
}

async fn run_async(
    dsn: &str,
    plan: &HuntPlan,
    timeout: Duration,
    tls_ca: Option<&std::path::Path>,
    output: Option<&std::path::Path>,
    ctx: &OutputCtx,
) {
    let mut config: tokio_postgres::Config = dsn.parse().unwrap_or_else(|e| {
        eprintln!("invalid hunt DSN: {e}");
        process::exit(exit_code::CONFIG_ERROR);
    });
    let redacted = redacted_dsn(&config);
    if config.get_connect_timeout().is_none() {
        config.connect_timeout(timeout);
    }

    let tls = rustls_connector(tls_ca).unwrap_or_else(|msg| {
        eprintln!("{msg}");
        process::exit(exit_code::CONFIG_ERROR);
    });
    // `connect_timeout` bounds each TCP connect; the deadline also covers the
    // TLS handshake and authentication.
    let (mut client, connection) = match tokio::time::timeout(timeout, config.connect(tls)).await {
        Ok(Ok(connected)) => connected,
        Ok(Err(e)) => {
            eprintln!("could not connect to {redacted}: {}", pg_error(&e));
            process::exit(exit_code::CONFIG_ERROR);
        }
        Err(_) => {
            eprintln!(
                "could not connect to {redacted}: no answer within --timeout {}",
                humantime::format_duration(timeout)
            );
            process::exit(exit_code::CONFIG_ERROR);
        }
    };
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("connection to the archive failed mid-hunt: {e}");
        }
    });

    let session = async {
        open_session(&client, timeout).await?;
        Ok::<_, String>(
            config.get_ssl_mode() != tokio_postgres::config::SslMode::Disable
                && !is_local_host(&config)
                && session_is_plaintext(&client).await,
        )
    };
    let plaintext = match tokio::time::timeout(timeout + CLIENT_DEADLINE_GRACE, session).await {
        Ok(Ok(plaintext)) => plaintext,
        Ok(Err(msg)) => {
            eprintln!("could not establish the read-only session on {redacted}: {msg}");
            process::exit(exit_code::CONFIG_ERROR);
        }
        Err(_) => {
            eprintln!(
                "could not establish the read-only session on {redacted}: no answer within \
                 --timeout {}",
                humantime::format_duration(timeout)
            );
            process::exit(exit_code::CONFIG_ERROR);
        }
    };
    if plaintext {
        eprintln!(
            "warning: the connection to {redacted} is not encrypted because the server \
             declined TLS; add sslmode=require to the DSN to refuse a plaintext connection"
        );
    }

    if ctx.explicit_format && ctx.format != OutputFormat::Ndjson {
        ctx.warn_ignored("hunt run", "hunt events are always NDJSON");
    }

    // The sink opens lazily on the first event (a failed hunt never clobbers
    // an existing output file); a successful hunt with no matches still
    // produces its empty file at the end.
    let mut sink: Option<Box<dyn Write>> = None;
    let started = Instant::now();
    let mut total_rows = 0usize;
    let mut any_truncated = false;
    let mut warned_types: HashSet<(String, String)> = HashSet::new();
    let mut noted_conflict = false;

    let result = run_plan(
        &mut client,
        plan,
        timeout,
        |query, row| {
            let decoded = decode_row(row);
            warn_unmapped_once(&decoded, &mut warned_types);
            let event = reshape_row(&decoded, plan, &mut noted_conflict).map_err(|msg| {
                format!(
                    "cannot reshape a row for rule '{}': {msg}",
                    query.rule_title
                )
            })?;
            write_event(
                sink.get_or_insert_with(|| open_sink(output)).as_mut(),
                &event,
            );
            Ok(())
        },
        |query, rule_rows| {
            let truncated = plan.limit != 0 && rule_rows == plan.limit;
            any_truncated |= truncated;
            total_rows += rule_rows;
            if ctx.show_progress() {
                eprintln!(
                    "rule '{}': {rule_rows} row(s){}",
                    query.rule_title,
                    if truncated {
                        format!(", reached --limit {} (output may be truncated)", plan.limit)
                    } else {
                        String::new()
                    }
                );
            }
        },
    )
    .await;
    if let Err(msg) = result {
        eprintln!("{msg} (on {redacted})");
        process::exit(exit_code::CONFIG_ERROR);
    }

    if sink.is_none() && output.is_some() {
        drop(open_sink(output));
    }

    if ctx.show_stats() {
        eprintln!(
            "hunted {total_rows} row(s) from {} rule(s) in {:.2?} against {redacted}{}",
            plan.queries.len(),
            started.elapsed(),
            if any_truncated { " (truncated)" } else { "" },
        );
    }
}

/// How long past `--timeout` the client waits for a query before giving up,
/// so the server's own statement timeout normally fires first and reports
/// the failure.
const CLIENT_DEADLINE_GRACE: Duration = Duration::from_secs(5);

/// Make the session read-only and time-boxed by default, and make string
/// constants read the same as generated, before any hunt SQL runs. The
/// timeout is an integer millisecond literal, never interpolated text.
async fn open_session(client: &Client, timeout: Duration) -> Result<(), String> {
    let setup = format!(
        "SET default_transaction_read_only = on; SET statement_timeout = {}; \
         SET standard_conforming_strings = on",
        timeout.as_millis()
    );
    client
        .batch_execute(&setup)
        .await
        .map_err(|e| pg_error(&e))?;
    expect_setting(
        "standard_conforming_strings",
        &show(client, "standard_conforming_strings").await?,
        "on",
    )
}

/// Fail when a setting the session just set reads back as something else,
/// as behind a pooler that drops session settings.
fn expect_setting(setting: &str, actual: &str, expected: &str) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "{setting} is '{actual}' after setting it to '{expected}'"
        ))
    }
}

/// The value of a server setting.
async fn show(client: &Client, setting: &str) -> Result<String, String> {
    let messages = client
        .simple_query(&format!("SHOW {setting}"))
        .await
        .map_err(|e| pg_error(&e))?;
    messages
        .iter()
        .find_map(|m| match m {
            SimpleQueryMessage::Row(row) => row.get(0).map(str::to_string),
            _ => None,
        })
        .ok_or_else(|| format!("SHOW {setting} returned no value"))
}

/// Whether the DSN targets this machine: a Unix socket or a loopback host,
/// where a plaintext connection does not cross a network.
fn is_local_host(config: &tokio_postgres::Config) -> bool {
    config.get_hosts().iter().all(|host| match host {
        tokio_postgres::config::Host::Tcp(name) => {
            name == "localhost"
                || name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        #[cfg(unix)]
        tokio_postgres::config::Host::Unix(_) => true,
    })
}

/// Whether the server reports this session as unencrypted. A server that
/// cannot answer (no `pg_stat_ssl`) is not reported.
async fn session_is_plaintext(client: &Client) -> bool {
    client
        .query_opt(
            "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .await
        .ok()
        .flatten()
        .and_then(|row| row.try_get::<_, bool>(0).ok())
        == Some(false)
}

/// Run each query of `plan` in its own read-only transaction, passing every
/// row to `on_row` and each query's row count to `on_done`. The transaction
/// sets its own statement timeout and is rolled back, so settings a query
/// changes, even with `set_config(..., false)`, end with it. The error is the
/// operator-facing message.
async fn run_plan(
    client: &mut Client,
    plan: &HuntPlan,
    timeout: Duration,
    mut on_row: impl FnMut(&HuntQuery, &Row) -> Result<(), String>,
    mut on_done: impl FnMut(&HuntQuery, usize),
) -> Result<(), String> {
    for query in &plan.queries {
        let failed = |e: tokio_postgres::Error| {
            format!(
                "hunt query for rule '{}' failed: {}",
                query.rule_title,
                pg_error(&e)
            )
        };
        let run = async {
            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(failed)?;
            tx.batch_execute(&format!(
                "SET LOCAL statement_timeout = {}",
                timeout.as_millis()
            ))
            .await
            .map_err(failed)?;
            let rows = tx
                .query_raw(&query.sql, Vec::<String>::new())
                .await
                .map_err(failed)?;
            tokio::pin!(rows);
            let mut count = 0usize;
            while let Some(row) = rows.next().await {
                on_row(query, &row.map_err(failed)?)?;
                count += 1;
            }
            tx.rollback().await.map_err(failed)?;
            Ok::<_, String>(count)
        };
        let count = tokio::time::timeout(timeout + CLIENT_DEADLINE_GRACE, run)
            .await
            .map_err(|_| {
                format!(
                    "hunt query for rule '{}' did not finish within --timeout {}",
                    query.rule_title,
                    humantime::format_duration(timeout)
                )
            })??;
        on_done(query, count);
    }
    Ok(())
}

/// Render a tokio-postgres error with the server's message when present:
/// the bare `Display` of a database error is just "db error", while the
/// wrapped `DbError` carries the SQLSTATE detail ("ERROR: cannot execute
/// DELETE in a read-only transaction").
fn pg_error(e: &tokio_postgres::Error) -> String {
    if let Some(db) = e.as_db_error() {
        return db.to_string();
    }
    // A client-side error such as a failed TLS handshake keeps its reason
    // ("invalid peer certificate: UnknownIssuer") in its source.
    let mut message = e.to_string();
    let mut source = std::error::Error::source(e);
    while let Some(cause) = source {
        message.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    message
}

/// Decode one wire row into the reshaper's column list.
fn decode_row(row: &Row) -> DecodedRow {
    row.columns()
        .iter()
        .enumerate()
        .map(|(i, c)| DecodedColumn {
            name: c.name().to_string(),
            value: decode_value(row, i, c.type_()),
        })
        .collect()
}

/// Typed decode with a NULL-first read. A decode failure on a *known* type
/// (e.g. a timestamp outside chrono's range) degrades to `Unmapped` so the
/// warning names the column and type instead of aborting the hunt.
fn decode<T>(row: &Row, idx: usize, ty: &Type, map: impl FnOnce(T) -> SqlValue) -> SqlValue
where
    T: for<'a> tokio_postgres::types::FromSql<'a>,
{
    match row.try_get::<usize, Option<T>>(idx) {
        Ok(Some(v)) => map(v),
        Ok(None) => SqlValue::Null,
        Err(_) => SqlValue::Unmapped {
            type_name: ty.name().to_string(),
        },
    }
}

fn decode_value(row: &Row, idx: usize, ty: &Type) -> SqlValue {
    match *ty {
        Type::BOOL => decode(row, idx, ty, SqlValue::Bool),
        Type::INT2 => decode(row, idx, ty, |v: i16| SqlValue::Int(i64::from(v))),
        Type::INT4 => decode(row, idx, ty, |v: i32| SqlValue::Int(i64::from(v))),
        Type::INT8 => decode(row, idx, ty, SqlValue::Int),
        Type::FLOAT4 => decode(row, idx, ty, |v: f32| SqlValue::Float(f64::from(v))),
        Type::FLOAT8 => decode(row, idx, ty, SqlValue::Float),
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME => {
            decode(row, idx, ty, SqlValue::Text)
        }
        Type::TIMESTAMPTZ => decode(row, idx, ty, SqlValue::Timestamp),
        // A bare TIMESTAMP carries no zone; read it as UTC.
        Type::TIMESTAMP => decode(row, idx, ty, |v: NaiveDateTime| {
            SqlValue::Timestamp(v.and_utc())
        }),
        Type::JSON | Type::JSONB => decode(row, idx, ty, SqlValue::Json),
        Type::NUMERIC => decode(row, idx, ty, numeric_value),
        Type::UUID => decode(row, idx, ty, |v: uuid::Uuid| SqlValue::Text(v.to_string())),
        Type::INET => decode(row, idx, ty, |v: std::net::IpAddr| {
            SqlValue::Text(v.to_string())
        }),
        _ => SqlValue::Unmapped {
            type_name: ty.name().to_string(),
        },
    }
}

/// `numeric` has no native JSON form: emit a JSON number when the value
/// round-trips through a double exactly, otherwise the exact decimal text.
/// (A `numeric` `NaN` has no rust_decimal representation; it degrades to the
/// unmapped-column warning like any other decode failure.)
fn numeric_value(d: rust_decimal::Decimal) -> SqlValue {
    use rust_decimal::prelude::{FromPrimitive, ToPrimitive};
    match d.to_f64() {
        Some(f) if rust_decimal::Decimal::from_f64(f) == Some(d) => SqlValue::Float(f),
        _ => SqlValue::Text(d.to_string()),
    }
}

/// Warn once per (column, type) pair about columns dropped as undecodable.
fn warn_unmapped_once(row: &DecodedRow, warned: &mut HashSet<(String, String)>) {
    for col in row {
        if let SqlValue::Unmapped { type_name } = &col.value
            && warned.insert((col.name.clone(), type_name.clone()))
        {
            eprintln!(
                "warning: column '{}' has unmapped type '{}'; the column is skipped",
                col.name, type_name
            );
        }
    }
}

fn reshape_row(
    row: &DecodedRow,
    plan: &HuntPlan,
    noted_conflict: &mut bool,
) -> Result<serde_json::Value, String> {
    match &plan.json_field {
        Some(json_field) => {
            let (event, notes) = reshape_jsonb(row, json_field, &plan.timestamp_field)?;
            for note in notes {
                match note {
                    ReshapeNote::TimestampConflict { column } if !*noted_conflict => {
                        *noted_conflict = true;
                        eprintln!(
                            "note: event bodies already carry '{column}'; the body's value wins \
                             over the timestamp column"
                        );
                    }
                    _ => {}
                }
            }
            Ok(event)
        }
        None => Ok(reshape_flat(row)),
    }
}

/// rustls with the workspace's aws-lc-rs provider, trusting the CA
/// certificates in `tls_ca` or else the system root store. `sslmode` handling
/// lives in tokio-postgres, so one connector covers disable/prefer/require.
fn rustls_connector(
    tls_ca: Option<&std::path::Path>,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, String> {
    let roots = match tls_ca {
        Some(path) => ca_roots(path)?,
        None => {
            let mut roots = rustls::RootCertStore::empty();
            let (added, ignored) =
                roots.add_parsable_certificates(crate::tls_policy::system_roots().iter().cloned());
            if added == 0 {
                eprintln!(
                    "warning: no usable system root certificates ({ignored} ignored); \
                     TLS verification will fail unless the server uses a publicly trusted \
                     chain or --tls-ca names its CA"
                );
            }
            roots
        }
    };
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(config))
}

/// The CA certificates in the PEM file at `path`.
fn ca_roots(path: &std::path::Path) -> Result<rustls::RootCertStore, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    let invalid = |reason: String| format!("invalid --tls-ca {}: {reason}", path.display());
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).map_err(|e| invalid(e.to_string()))? {
        roots
            .add(cert.map_err(|e| invalid(e.to_string()))?)
            .map_err(|e| invalid(e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(invalid("no certificates in the file".to_string()));
    }
    Ok(roots)
}

/// Render the connection target for logs and errors without ever including
/// the password: rebuilt from the parsed config's non-secret fields.
fn redacted_dsn(config: &tokio_postgres::Config) -> String {
    let user = config.get_user().unwrap_or("postgres");
    let host = match config.get_hosts().first() {
        Some(tokio_postgres::config::Host::Tcp(name)) => name.clone(),
        // The Unix-socket variant only exists on cfg(unix) builds.
        #[cfg(unix)]
        Some(tokio_postgres::config::Host::Unix(path)) => path.display().to_string(),
        _ => "localhost".to_string(),
    };
    let port = config.get_ports().first().copied().unwrap_or(5432);
    let db = config.get_dbname().unwrap_or(user);
    format!("postgres://{user}@{host}:{port}/{db}")
}

fn open_sink(output: Option<&std::path::Path>) -> Box<dyn Write> {
    match output {
        Some(path) => {
            let file = std::fs::File::create(path).unwrap_or_else(|e| {
                eprintln!("Error writing to {}: {e}", path.display());
                process::exit(exit_code::CONFIG_ERROR);
            });
            Box::new(file)
        }
        None => Box::new(std::io::stdout().lock()),
    }
}

/// One raw JSON event object per line; nothing else ever lands on stdout.
fn write_event(sink: &mut dyn Write, event: &serde_json::Value) {
    let mut write = || -> std::io::Result<()> {
        serde_json::to_writer(&mut *sink, event)?;
        sink.write_all(b"\n")
    };
    if let Err(e) = write() {
        eprintln!("failed to write hunt output: {e}");
        process::exit(exit_code::CONFIG_ERROR);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    const POSTGRES_TAG: &str =
        "11-alpine@sha256:ea50b9fd617b66c9135816a4536cf6e0697d4eea7014a7194479c95f6edd5ef9";

    fn dec(s: &str) -> rust_decimal::Decimal {
        rust_decimal::Decimal::from_str(s).unwrap()
    }

    #[test]
    fn numeric_that_fits_a_double_becomes_a_number() {
        assert_eq!(numeric_value(dec("99.5")), SqlValue::Float(99.5));
        assert_eq!(numeric_value(dec("0.1")), SqlValue::Float(0.1));
        assert_eq!(numeric_value(dec("-3")), SqlValue::Float(-3.0));
        // Trailing zeros compare numerically, not by scale.
        assert_eq!(numeric_value(dec("2.50")), SqlValue::Float(2.5));
    }

    #[test]
    fn a_setting_that_did_not_take_effect_fails_the_session() {
        assert!(expect_setting("standard_conforming_strings", "on", "on").is_ok());
        let err = expect_setting("standard_conforming_strings", "off", "on").unwrap_err();
        assert_eq!(
            err,
            "standard_conforming_strings is 'off' after setting it to 'on'"
        );
    }

    #[test]
    fn only_sockets_and_loopback_hosts_are_local() {
        let local = |dsn: &str| is_local_host(&dsn.parse().unwrap());
        assert!(local("postgres://u@localhost/db"));
        assert!(local("postgres://u@127.0.0.1/db"));
        assert!(local("postgres://u@[::1]/db"));
        assert!(local("host=127.0.0.2 user=u"));
        #[cfg(unix)]
        assert!(local("host=/var/run/postgresql user=u"));
        assert!(!local("postgres://u@archive.example/db"));
        assert!(!local("postgres://u@10.0.0.5/db"));
        assert!(!local("host=localhost,archive.example user=u"));
    }

    fn can_run_linux_containers() -> bool {
        std::process::Command::new("docker")
            .args(["info", "--format", "{{.OSType}}"])
            .output()
            .is_ok_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "linux"
            })
    }

    /// A Postgres container, a superuser client for setup, and a hunt
    /// session opened the way `run` opens it.
    async fn hunt_session(
        timeout: Duration,
    ) -> (
        testcontainers::ContainerAsync<testcontainers_modules::postgres::Postgres>,
        Client,
        Client,
    ) {
        use testcontainers::ImageExt;
        use testcontainers::runners::AsyncRunner;
        let container = testcontainers_modules::postgres::Postgres::default()
            .with_tag(POSTGRES_TAG)
            .start()
            .await
            .expect("failed to start postgres");
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let dsn = format!("host=127.0.0.1 port={port} user=postgres password=postgres");
        let connect = || async {
            for _ in 0..60 {
                if let Ok((client, connection)) =
                    tokio_postgres::connect(&dsn, tokio_postgres::NoTls).await
                {
                    tokio::spawn(connection);
                    if client.simple_query("SELECT 1").await.is_ok() {
                        return client;
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            panic!("postgres did not become ready");
        };
        let admin = connect().await;
        let hunt = connect().await;
        open_session(&hunt, timeout).await.unwrap();
        (container, admin, hunt)
    }

    fn plan(queries: &[&str]) -> HuntPlan {
        HuntPlan {
            queries: queries
                .iter()
                .enumerate()
                .map(|(i, sql)| HuntQuery {
                    rule_title: format!("rule {i}"),
                    rule_id: None,
                    sql: sql.to_string(),
                })
                .collect(),
            timestamp_field: "time".to_string(),
            json_field: None,
            limit: 0,
        }
    }

    /// Run `plan` and collect every row as text columns.
    async fn run_collect(
        client: &mut Client,
        plan: &HuntPlan,
        timeout: Duration,
    ) -> Result<Vec<Vec<String>>, String> {
        let mut rows = Vec::new();
        run_plan(
            client,
            plan,
            timeout,
            |_, row| {
                rows.push(
                    (0..row.len())
                        .map(|i| row.try_get::<_, String>(i).unwrap_or_default())
                        .collect(),
                );
                Ok(())
            },
            |_, _| {},
        )
        .await?;
        Ok(rows)
    }

    /// A query that switches the session's read-only default off cannot let
    /// a later query write: each query runs in its own read-only transaction.
    #[tokio::test]
    async fn an_earlier_query_cannot_make_a_later_one_writable() {
        if !can_run_linux_containers() {
            eprintln!("Skipping: Docker with Linux container support is not available");
            return;
        }
        let timeout = Duration::from_secs(30);
        let (_container, admin, mut hunt) = hunt_session(timeout).await;
        admin
            .batch_execute(
                "CREATE TABLE victims (id int); INSERT INTO victims VALUES (1), (2);
                 CREATE FUNCTION sabotage() RETURNS boolean LANGUAGE plpgsql AS $$
                 BEGIN DELETE FROM victims; RETURN true; END $$;",
            )
            .await
            .unwrap();

        for first in [
            "SET default_transaction_read_only = off",
            "SELECT set_config('default_transaction_read_only', 'off', false)",
        ] {
            let err = run_collect(&mut hunt, &plan(&[first, "SELECT sabotage()"]), timeout)
                .await
                .unwrap_err();
            assert!(
                err.starts_with("hunt query for rule 'rule 1' failed"),
                "{err}"
            );
            assert!(err.contains("read-only transaction"), "{err}");
        }
        let left: i64 = admin
            .query_one("SELECT count(*) FROM victims", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(left, 2);
    }

    /// Settings a query changes for the session end with its transaction, so
    /// the next query still runs read-only, with the statement timeout, and
    /// with standard-conforming strings.
    #[tokio::test]
    async fn settings_do_not_leak_between_queries() {
        if !can_run_linux_containers() {
            eprintln!("Skipping: Docker with Linux container support is not available");
            return;
        }
        let timeout = Duration::from_millis(1500);
        let (_container, _admin, mut hunt) = hunt_session(timeout).await;
        let rows = run_collect(
            &mut hunt,
            &plan(&[
                "SELECT set_config('statement_timeout', '0', false), \
                 set_config('standard_conforming_strings', 'off', false), \
                 set_config('default_transaction_read_only', 'off', false)",
                "SELECT current_setting('statement_timeout'), \
                 current_setting('standard_conforming_strings'), \
                 current_setting('default_transaction_read_only'), \
                 current_setting('transaction_read_only')",
            ]),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(rows[1], ["1500ms", "on", "on", "on"]);

        let err = run_collect(
            &mut hunt,
            &plan(&[
                "SELECT set_config('statement_timeout', '0', false)",
                "SELECT pg_sleep(30)",
            ]),
            timeout,
        )
        .await
        .unwrap_err();
        assert!(
            err.starts_with("hunt query for rule 'rule 1' failed"),
            "{err}"
        );
        assert!(err.contains("statement timeout"), "{err}");
    }

    #[test]
    fn numeric_beyond_double_precision_becomes_exact_text() {
        let exact = "79228162514264337593543950335"; // 2^96 - 1
        assert_eq!(numeric_value(dec(exact)), SqlValue::Text(exact.to_string()));
        assert_eq!(
            numeric_value(dec("0.12345678901234567890")),
            SqlValue::Text("0.12345678901234567890".to_string())
        );
    }
}
