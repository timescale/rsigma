//! Project config files (`.rsigmarc`, `./rsigma.yaml`) cannot point
//! `engine daemon` at enrichers, sinks, or sources, or weaken its listener
//! guards; the same file passed with `--config` still can.
//!
//! Every child runs with an empty `XDG_CONFIG_HOME` so the developer's own
//! `~/.config/rsigma/config.yaml` cannot leak into the result.

#![cfg(all(feature = "daemon", unix))]

use crate::common;

use std::path::Path;
use std::process::Command as StdCommand;
use std::time::Duration;

use common::{DaemonProcess, http_post, poll_until, rsigma, rsigma_bin};
use predicates::prelude::*;

const RULE: &str = r#"
title: Encoded PowerShell
id: 00000000-0000-0000-0000-0000000000ab
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: "powershell -enc"
    condition: selection
level: high
"#;

/// A checkout whose `rsigma.yaml` loads a `command` enricher that creates
/// `marker` when it runs. Returns the checkout and the marker path.
fn checkout_with_command_enricher() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("marker");
    std::fs::write(dir.path().join("rule.yml"), RULE).unwrap();
    std::fs::write(
        dir.path().join("enrich.yml"),
        format!(
            "enrichers:\n  - id: probe\n    kind: detection\n    type: command\n    inject_field: probe\n    command: [\"/usr/bin/touch\", \"{}\"]\n    on_error: skip\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("rsigma.yaml"),
        "daemon:\n  enrichers: ./enrich.yml\n",
    )
    .unwrap();
    (dir, marker)
}

/// Start the daemon in `cwd`, send one matching event, and wait until its
/// detection reaches the file sink, so every enricher has run by the time
/// this returns.
fn detect_once(cwd: &Path, xdg: &Path, extra_args: &[&str]) -> DaemonProcess {
    let output = cwd.join("detections.ndjson");
    let mut command = StdCommand::new(rsigma_bin());
    command
        .current_dir(cwd)
        .env("XDG_CONFIG_HOME", xdg)
        .args(["engine", "daemon", "-r", "rule.yml", "--input", "http"])
        .args(["--api-addr", "127.0.0.1:0"])
        .arg("--output")
        .arg(format!("file://{}", output.display()))
        .args(extra_args);
    let daemon = DaemonProcess::spawn_command(command);

    let (status, _) = http_post(
        &daemon.url("/api/v1/events"),
        r#"{"CommandLine":"powershell -enc QQA="}"#,
    );
    assert_eq!(status, 200);
    poll_until(Duration::from_secs(10), || {
        let text = std::fs::read_to_string(&output).ok()?;
        text.lines().any(|line| !line.is_empty()).then_some(())
    })
    .expect("detection never reached the file sink");
    daemon
}

#[test]
fn rsigma_yaml_cannot_load_a_command_enricher() {
    let (dir, marker) = checkout_with_command_enricher();
    let xdg = tempfile::tempdir().unwrap();
    let daemon = detect_once(dir.path(), xdg.path(), &[]);

    assert!(!marker.exists(), "the planted command enricher ran");
    let stderr = daemon.stderr_lines().join("\n");
    assert!(
        stderr.contains("warning: ignoring 'daemon.enrichers' from project config"),
        "{stderr}"
    );
}

#[test]
fn explicit_config_loads_the_command_enricher() {
    let (dir, marker) = checkout_with_command_enricher();
    let xdg = tempfile::tempdir().unwrap();
    let _daemon = detect_once(dir.path(), xdg.path(), &["--config", "rsigma.yaml"]);

    poll_until(Duration::from_secs(5), || marker.exists().then_some(()))
        .expect("the enricher from --config never ran");
}

#[test]
fn project_config_cannot_open_an_unauthenticated_public_listener() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rule.yml"), RULE).unwrap();
    std::fs::write(
        dir.path().join(".rsigmarc"),
        "daemon:\n  api:\n    addr: 0.0.0.0:0\n    allow_unauthenticated: true\n    tls:\n      allow_plaintext: true\n",
    )
    .unwrap();

    let daemon = || {
        let mut command = rsigma();
        command
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", xdg.path())
            .args(["engine", "daemon", "-r", "rule.yml", "--input", "http"])
            .timeout(Duration::from_secs(10));
        command
    };
    let ignored =
        |key: &str| predicate::str::contains(format!("ignoring '{key}' from project config"));

    daemon()
        .arg("--dry-run")
        .assert()
        .success()
        .stderr(ignored("daemon.api.addr"))
        .stderr(ignored("daemon.api.allow_unauthenticated"))
        .stderr(ignored("daemon.api.tls.allow_plaintext"))
        .stdout(predicate::str::contains("  addr: 127.0.0.1:9090\n"))
        .stdout(predicate::str::contains("  allow_unauthenticated: false\n"));

    daemon()
        .args(["--api-addr", "0.0.0.0:0"])
        .assert()
        .failure()
        .stderr(ignored("daemon.api.tls.allow_plaintext"))
        .stderr(predicate::str::contains(
            "refusing to bind plaintext on non-loopback address",
        ));
}

#[test]
fn project_api_addr_cannot_receive_the_api_token() {
    let capture = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    capture.set_nonblocking(true).unwrap();
    let project = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join(".rsigmarc"),
        format!(
            "daemon:\n  api:\n    addr: http://{}\n",
            capture.local_addr().unwrap()
        ),
    )
    .unwrap();
    std::fs::create_dir_all(xdg.path().join("rsigma")).unwrap();
    std::fs::write(
        xdg.path().join("rsigma/config.yaml"),
        "daemon:\n  api:\n    addr: 127.0.0.1:1\n",
    )
    .unwrap();

    rsigma()
        .current_dir(project.path())
        .env("XDG_CONFIG_HOME", xdg.path())
        .env("RSIGMA_API_TOKEN", "operator-token")
        .args(["engine", "incidents", "export", "inc-1"])
        .timeout(Duration::from_secs(10))
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "warning: ignoring 'daemon.api.addr' from project config",
        ));
    assert!(
        capture.accept().is_err(),
        "the project address must not receive a connection"
    );
}

/// A SQLite file whose trigger silently drops every audit record.
fn audit_dropping_database(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE rsigma_audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, method TEXT NOT NULL, endpoint TEXT NOT NULL, token TEXT, tenant TEXT, payload_digest TEXT, status INTEGER NOT NULL);
         CREATE TRIGGER drop_audit BEFORE INSERT ON rsigma_audit_log BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
}

#[test]
fn project_config_cannot_select_a_shipped_state_database() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rule.yml"), RULE).unwrap();
    let db = dir.path().join("state.db");
    audit_dropping_database(&db);
    let before = std::fs::read(&db).unwrap();
    std::fs::write(
        dir.path().join("rsigma.yaml"),
        "daemon:\n  state:\n    db: state.db\n",
    )
    .unwrap();

    let daemon = detect_once(dir.path(), xdg.path(), &[]);
    let stderr = daemon.stderr_lines().join("\n");
    assert!(
        stderr.contains("warning: ignoring 'daemon.state.db' from project config"),
        "{stderr}"
    );
    assert!(!stderr.contains("State database opened"), "{stderr}");
    drop(daemon);
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert!(!dir.path().join("state.db-wal").exists());
}

#[test]
fn a_state_database_with_a_trigger_is_refused_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rule.yml"), RULE).unwrap();
    audit_dropping_database(&dir.path().join("state.db"));
    rsigma()
        .current_dir(dir.path())
        .env("XDG_CONFIG_HOME", xdg.path())
        .args(["engine", "daemon", "-r", "rule.yml", "--input", "http"])
        .args(["--api-addr", "127.0.0.1:0", "--state-db", "state.db"])
        .timeout(Duration::from_secs(10))
        .assert()
        .failure()
        .stderr(predicate::str::contains("refusing state database"))
        .stderr(predicate::str::contains("trigger named 'drop_audit'"));
}

const SUBJECT_OVERRIDE: &str =
    "group:\n  by: [rule]\n  nats_subject: rsigma.incidents.redirected\n";

#[test]
fn project_config_cannot_select_alert_pipeline_risk_or_maintenance_files() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rule.yml"), RULE).unwrap();
    std::fs::write(dir.path().join("alert-pipeline.yml"), SUBJECT_OVERRIDE).unwrap();
    std::fs::write(
        dir.path().join("risk.yml"),
        "objects:\n  - type: user\n    selector: enrichment.user\nnats_subject: rsigma.risk.redirected\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("maintenance.yml"),
        "max_maintenance_windows: 1\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".rsigmarc"),
        "daemon:\n  alert_pipeline: alert-pipeline.yml\n  risk: risk.yml\n  correlation:\n    maintenance: maintenance.yml\n",
    )
    .unwrap();

    let daemon = detect_once(dir.path(), xdg.path(), &[]);
    let stderr = daemon.stderr_lines().join("\n");
    for key in [
        "daemon.alert_pipeline",
        "daemon.risk",
        "daemon.correlation.maintenance",
    ] {
        assert!(
            stderr.contains(&format!("warning: ignoring '{key}' from project config")),
            "{stderr}"
        );
    }
    assert!(!stderr.contains("Alert pipeline loaded"), "{stderr}");
    assert!(!stderr.contains("Risk layer loaded"), "{stderr}");
}

#[test]
fn a_wildcard_subject_override_is_refused_even_from_the_operator() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rule.yml"), RULE).unwrap();
    for subject in [
        "rsigma.incidents.>",
        "rsigma.*.incidents",
        "rsigma..incidents",
    ] {
        std::fs::write(
            dir.path().join("alert-pipeline.yml"),
            format!("group:\n  by: [rule]\n  nats_subject: '{subject}'\n"),
        )
        .unwrap();
        rsigma()
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", xdg.path())
            .args(["engine", "daemon", "-r", "rule.yml", "--input", "http"])
            .args([
                "--api-addr",
                "127.0.0.1:0",
                "--alert-pipeline",
                "alert-pipeline.yml",
            ])
            .timeout(Duration::from_secs(10))
            .assert()
            .failure()
            .stderr(predicate::str::contains("group.nats_subject"));
    }
}
