//! Integration tests for `engine eval --dump-correlation-state`.

use crate::common;

use common::{rsigma, temp_file};
use predicates::prelude::*;

const CORR_RULES: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: Many Logins
correlation:
    type: event_count
    rules:
        - login-rule
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 3
level: high
"#;

#[test]
fn dump_shows_gap_for_near_miss_event_count() {
    let rule = temp_file(".yml", CORR_RULES);
    let stdin = concat!(
        r#"{"EventType":"login","User":"admin","@timestamp":"2026-01-01T00:00:00Z"}"#,
        "\n",
        r#"{"EventType":"login","User":"admin","@timestamp":"2026-01-01T00:00:10Z"}"#,
        "\n",
    );
    rsigma()
        .args([
            "engine",
            "eval",
            "-r",
            rule.path().to_str().unwrap(),
            "--dump-correlation-state",
            "--no-stats",
        ])
        .write_stdin(stdin)
        .assert()
        .success()
        // The snapshot goes to stderr to keep stdout machine-consumable.
        .stderr(predicate::str::contains("correlation state snapshot"))
        .stderr(predicate::str::contains("\"got\": 2.0"))
        .stderr(predicate::str::contains("\"threshold\": \">= 3\""))
        .stderr(predicate::str::contains("\"met\": false"))
        .stderr(predicate::str::contains(
            "\"group_key_display\": \"User=admin\"",
        ));
}

#[test]
fn dump_marks_met_when_threshold_reached() {
    let rule = temp_file(".yml", CORR_RULES);
    let stdin = concat!(
        r#"{"EventType":"login","User":"admin","@timestamp":"2026-01-01T00:00:00Z"}"#,
        "\n",
        r#"{"EventType":"login","User":"admin","@timestamp":"2026-01-01T00:00:10Z"}"#,
        "\n",
        r#"{"EventType":"login","User":"admin","@timestamp":"2026-01-01T00:00:20Z"}"#,
        "\n",
    );
    rsigma()
        .args([
            "engine",
            "eval",
            "-r",
            rule.path().to_str().unwrap(),
            "--dump-correlation-state",
            "--no-stats",
        ])
        .write_stdin(stdin)
        .assert()
        .success()
        .stderr(predicate::str::contains("\"met\": true"));
}

#[test]
fn dump_warns_when_no_correlations() {
    let rule = temp_file(
        ".yml",
        r#"
title: Detection Only
id: det-1
logsource:
    category: test
detection:
    selection:
        A: 1
    condition: selection
"#,
    );
    rsigma()
        .args([
            "engine",
            "eval",
            "-r",
            rule.path().to_str().unwrap(),
            "--dump-correlation-state",
            "--no-stats",
            "-e",
            r#"{"A":1}"#,
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "--dump-correlation-state needs correlation rules",
        ));
}

#[test]
fn dump_shows_an_armed_deadman() {
    let rule = temp_file(
        ".yml",
        r#"
title: Heartbeat
id: heartbeat-rule
logsource:
    category: test
detection:
    selection:
        EventType: heartbeat
    condition: selection
---
title: Host stopped sending heartbeats
correlation:
    type: temporal
    group-by: [Host]
    timespan: 10m
    condition: not heartbeat-rule
"#,
    );
    rsigma()
        .args([
            "engine",
            "eval",
            "-r",
            rule.path().to_str().unwrap(),
            "--dump-correlation-state",
            "--no-stats",
        ])
        .write_stdin(
            r#"{"EventType":"heartbeat","Host":"h1","@timestamp":"2026-01-01T00:00:00Z"}
"#,
        )
        .assert()
        .success()
        .stderr(predicate::str::contains("correlation state snapshot"))
        .stderr(predicate::str::contains("\"absence\""))
        .stderr(predicate::str::contains("\"pending\": 0"))
        .stderr(predicate::str::contains("\"deadman_deadline\""));
}

const LOGIN_WITHOUT_MFA: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: mfa-rule
logsource:
    category: mfa
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
id: login-without-mfa
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and not mfa-rule
"#;

#[test]
fn dump_shows_source_clocks_fired_records_and_maintenance() {
    let rule = temp_file(".yml", LOGIN_WITHOUT_MFA);
    let maintenance = temp_file(
        ".yml",
        r#"
windows:
  - id: patch-tuesday
    rules: ["Login without MFA"]
    group: { User: bob }
    starts_at: 2026-01-01T00:00:00Z
    ends_at: 2026-01-02T00:00:00Z
    comment: patching
"#,
    );
    // erin arrives after dave, inside the reorder window.
    let stdin = concat!(
        r#"{"EventType":"login","User":"alice","@timestamp":"2026-01-01T00:00:00Z"}"#,
        "\n",
        r#"{"EventType":"login","User":"bob","@timestamp":"2026-01-01T00:00:10Z"}"#,
        "\n",
        r#"{"EventType":"mfa","User":"carol","@timestamp":"2026-01-01T00:00:30Z"}"#,
        "\n",
        r#"{"EventType":"login","User":"dave","@timestamp":"2026-01-01T00:01:00Z"}"#,
        "\n",
        r#"{"EventType":"login","User":"erin","@timestamp":"2026-01-01T00:00:50Z"}"#,
        "\n",
    );
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "-r",
            rule.path().to_str().unwrap(),
            "--maintenance",
            maintenance.path().to_str().unwrap(),
            "--reorder-window",
            "30s",
            "--absence-max-lag",
            "10m",
            "--absence-retract",
            "1h",
            "--dump-correlation-state",
            "--no-stats",
        ])
        .write_stdin(stdin)
        .assert()
        .success()
        .get_output()
        .clone();
    let stdout = String::from_utf8(output.stdout).unwrap();
    for user in ["alice", "dave", "erin"] {
        assert!(stdout.contains(&format!("\"{user}\"")), "{stdout}");
    }
    assert!(!stdout.contains("\"bob\""), "{stdout}");

    let stderr = String::from_utf8(output.stderr).unwrap();
    let (_, snapshot) = stderr
        .split_once("--- correlation state snapshot ---\n")
        .unwrap_or_else(|| panic!("no snapshot in {stderr}"));
    common::assert_json_golden("dump_correlation_state_absence.json", snapshot);
}
