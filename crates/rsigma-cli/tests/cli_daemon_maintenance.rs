//! E2E tests for maintenance windows over the daemon API and for the input
//! stall watch.

#![cfg(feature = "daemon")]

use crate::common;

use std::time::Duration;

use common::{DaemonProcess, SIMPLE_RULE, http_delete, http_get, http_post, poll_until, temp_file};

const ABSENCE_RULE: &str = r#"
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
    category: auth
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

const DEADMAN_RULE: &str = r#"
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
    timespan: 3s
    condition: not heartbeat-rule
"#;

fn in_one_hour() -> String {
    (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339()
}

fn window(id: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "rules": ["Login without MFA"],
        "group": { "User": "alice" },
        "starts_at": "1970-01-01T00:00:00Z",
        "ends_at": in_one_hour(),
    })
}

fn post_raw(daemon: &DaemonProcess, body: &str) -> (u16, serde_json::Value) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let response = agent
        .post(daemon.url("/api/v1/maintenance"))
        .send(body)
        .expect("HTTP POST failed");
    let status = response.status().as_u16();
    let text = response.into_body().read_to_string().unwrap();
    let value = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
    (status, value)
}

fn post(daemon: &DaemonProcess, body: &serde_json::Value) -> (u16, serde_json::Value) {
    post_raw(daemon, &body.to_string())
}

fn list(daemon: &DaemonProcess) -> serde_json::Value {
    let (status, body) = http_get(&daemon.url("/api/v1/maintenance"));
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

fn metric(daemon: &DaemonProcess, line_prefix: &str) -> Option<f64> {
    let (status, body) = http_get(&daemon.url("/metrics"));
    if status != 200 {
        return None;
    }
    body.lines()
        .find(|line| line.starts_with(line_prefix))
        .and_then(|line| line.rsplit(' ').next())
        .and_then(|value| value.parse().ok())
}

fn post_event(daemon: &DaemonProcess, event: serde_json::Value) {
    assert_eq!(
        http_post(&daemon.url("/api/v1/events"), &event.to_string()).0,
        200
    );
}

#[test]
fn maintenance_windows_are_created_listed_and_deleted() {
    let rule = temp_file(".yml", ABSENCE_RULE);
    let daemon = DaemonProcess::spawn_http(rule.path().to_str().unwrap());

    let (status, body) = post(&daemon, &window("alice-maintenance"));
    assert_eq!(status, 201, "{body}");
    let mut recurring = window("nightly");
    recurring["schedule"] =
        serde_json::json!({ "cron": "0 2 * * *", "duration": "1h", "timezone": "Europe/Berlin" });
    let (status, body) = post(&daemon, &recurring);
    assert_eq!(status, 201, "{body}");

    let listed = list(&daemon);
    assert_eq!(listed["count"], 2, "{listed}");

    let (status, body) = post(&daemon, &window("alice-maintenance"));
    assert_eq!(status, 409, "a duplicate id is refused: {body}");

    let (status, _) = http_delete(&daemon.url("/api/v1/maintenance/alice-maintenance"));
    assert_eq!(status, 200);
    let (status, _) = http_delete(&daemon.url("/api/v1/maintenance/alice-maintenance"));
    assert_eq!(status, 404);
    assert_eq!(list(&daemon)["count"], 1);
}

#[test]
fn maintenance_requests_are_bounded() {
    let rule = temp_file(".yml", ABSENCE_RULE);
    let file = temp_file(
        ".yml",
        "max_maintenance_duration: 2h\nmax_maintenance_windows: 1\nwindows: []\n",
    );
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--maintenance", file.path().to_str().unwrap()],
    );

    let mut no_end = window("no-end");
    no_end.as_object_mut().unwrap().remove("ends_at");
    let (status, body) = post(&daemon, &no_end);
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("ends_at")),
        "{body}"
    );

    let mut too_long = window("too-long");
    too_long["ends_at"] = (chrono::Utc::now() + chrono::Duration::hours(3))
        .to_rfc3339()
        .into();
    let (status, body) = post(&daemon, &too_long);
    assert_eq!(status, 400, "{body}");
    assert!(
        body["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("max_maintenance_duration")),
        "{body}"
    );

    let mut long_schedule = window("long-schedule");
    long_schedule["schedule"] = serde_json::json!({ "cron": "0 2 * * *", "duration": "3h" });
    let (status, body) = post(&daemon, &long_schedule);
    assert_eq!(status, 400, "{body}");
    assert!(
        body["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("max_maintenance_duration")),
        "{body}"
    );

    let mut no_selector = window("no-selector");
    no_selector["rules"] = serde_json::json!([]);
    no_selector["group"] = serde_json::json!({});
    let (status, body) = post(&daemon, &no_selector);
    assert_eq!(status, 400, "{body}");

    let mut many_rules = window("many-rules");
    many_rules["rules"] = (0..33).map(|i| format!("rule-{i}")).collect();
    let (status, body) = post(&daemon, &many_rules);
    assert_eq!(status, 400, "{body}");

    let mut bad_cron = window("bad-cron");
    bad_cron["schedule"] = serde_json::json!({ "cron": "not a cron", "duration": "1h" });
    let (status, body) = post(&daemon, &bad_cron);
    assert_eq!(status, 400, "{body}");

    let mut bad_zone = window("bad-zone");
    bad_zone["schedule"] =
        serde_json::json!({ "cron": "0 2 * * *", "duration": "1h", "timezone": "Mars/Olympus" });
    let (status, body) = post(&daemon, &bad_zone);
    assert_eq!(status, 400, "{body}");

    let mut unknown = window("unknown");
    unknown["color"] = "red".into();
    let (status, body) = post(&daemon, &unknown);
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("color")),
        "{body}"
    );

    let huge = format!(r#"{{"comment": "{}"}}"#, "x".repeat(70_000));
    let (status, body) = post_raw(&daemon, &huge);
    assert_eq!(status, 413, "{body}");

    assert_eq!(list(&daemon)["count"], 0, "no rejected window was stored");
    let (status, body) = post(&daemon, &window("first"));
    assert_eq!(status, 201, "{body}");
    let (status, body) = post(&daemon, &window("second"));
    assert_eq!(status, 429, "{body}");
    assert!(
        body["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("max_maintenance_windows")),
        "{body}"
    );
}

#[test]
fn a_zero_max_duration_lifts_the_limit() {
    let rule = temp_file(".yml", ABSENCE_RULE);
    let file = temp_file(".yml", "max_maintenance_duration: 0s\n");
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--maintenance", file.path().to_str().unwrap()],
    );
    let mut far = window("far");
    far["ends_at"] = (chrono::Utc::now() + chrono::Duration::days(400))
        .to_rfc3339()
        .into();
    far["schedule"] = serde_json::json!({ "cron": "0 2 * * *", "duration": "48h" });
    let (status, body) = post(&daemon, &far);
    assert_eq!(status, 201, "{body}");
}

#[test]
fn a_zero_stall_after_is_refused() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let stderr = common::spawn_expect_failure(
        &[
            "engine",
            "daemon",
            "-r",
            rule.path().to_str().unwrap(),
            "--input",
            "http",
            "--api-addr",
            "127.0.0.1:0",
            "--stall-after",
            "0s",
        ],
        Duration::from_secs(10),
    );
    assert!(stderr.contains("must be greater than zero"), "{stderr}");
}

#[test]
fn maintenance_needs_a_correlation_and_static_windows_cannot_be_deleted() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http(rule.path().to_str().unwrap());
    let (status, body) = post(&daemon, &window("w"));
    assert_eq!(status, 409, "{body}");
    drop(daemon);

    let rule = temp_file(".yml", ABSENCE_RULE);
    let file = temp_file(
        ".yml",
        "windows:\n  - id: static-window\n    rules: [\"Login without MFA\"]\n    starts_at: 2026-01-01T00:00:00Z\n    ends_at: 2026-01-02T00:00:00Z\n",
    );
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--maintenance", file.path().to_str().unwrap()],
    );
    assert_eq!(list(&daemon)["windows"][0]["id"], "static-window");
    let (status, _) = http_delete(&daemon.url("/api/v1/maintenance/static-window"));
    assert_eq!(status, 404);
    assert_eq!(list(&daemon)["count"], 1);
}

#[test]
fn an_api_window_drops_an_obligation_and_survives_a_restart() {
    let rule = temp_file(".yml", ABSENCE_RULE);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let args = [
        "--state-db",
        db.to_str().unwrap(),
        "--state-save-interval",
        "1",
    ];
    let daemon = DaemonProcess::spawn_http_with_args(rule.path().to_str().unwrap(), &args);

    let (status, body) = post(&daemon, &window("alice-maintenance"));
    assert_eq!(status, 201, "{body}");
    post_event(
        &daemon,
        serde_json::json!({"EventType": "login", "User": "alice", "@timestamp": 1000}),
    );
    post_event(
        &daemon,
        serde_json::json!({"EventType": "login", "User": "bob", "@timestamp": 5000}),
    );
    let dropped = poll_until(Duration::from_secs(10), || {
        metric(
            &daemon,
            "rsigma_correlation_maintenance_total{kind=\"obligation_dropped\"}",
        )
        .filter(|value| *value >= 1.0)
    });
    assert!(dropped.is_some(), "the window did not drop the obligation");
    assert_eq!(
        metric(&daemon, "rsigma_correlation_absence_fired_total "),
        Some(0.0)
    );
    // Windows has no graceful shutdown in the harness, so wait for a periodic save.
    std::thread::sleep(Duration::from_secs(2));
    drop(daemon);

    let daemon = DaemonProcess::spawn_http_with_args(rule.path().to_str().unwrap(), &args);
    let listed = list(&daemon);
    assert_eq!(listed["count"], 1, "{listed}");
    assert_eq!(listed["windows"][0]["id"], "alice-maintenance");

    let (status, body) = http_get(&daemon.url("/api/v1/audit"));
    assert_eq!(status, 200, "{body}");
    let audit: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        audit["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["endpoint"] == "/api/v1/maintenance" && row["status"] == 201),
        "the window creation is audited: {audit}"
    );
}

#[test]
fn every_new_metric_family_is_on_the_first_scrape() {
    let rule = temp_file(".yml", ABSENCE_RULE);
    let daemon = DaemonProcess::spawn_http(rule.path().to_str().unwrap());
    let (status, body) = http_get(&daemon.url("/metrics"));
    assert_eq!(status, 200);
    for family in [
        "rsigma_correlation_absence_held_total",
        "rsigma_correlation_absence_retracted_total",
        "rsigma_correlation_absence_restored_total",
        "rsigma_correlation_maintenance_total",
        "rsigma_correlation_maintenance_windows",
        "rsigma_correlation_reorder_held",
        "rsigma_correlation_reorder_late_total",
        "rsigma_correlation_reorder_forced_total",
        "rsigma_input_stalls_total",
        "rsigma_input_stalled_tenants",
        "rsigma_alert_retraction_resolutions_total",
        "rsigma_risk_retractions_total",
    ] {
        assert!(
            body.contains(family),
            "missing {family} on the first scrape"
        );
    }
}

#[test]
fn a_silent_daemon_stalls_once_and_resumes_when_input_returns() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--stall-after", "1s"],
    );
    let stalled = poll_until(Duration::from_secs(10), || {
        metric(&daemon, "rsigma_input_stalled_tenants ").filter(|value| *value >= 1.0)
    });
    assert!(stalled.is_some(), "a detection-only daemon did not stall");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(metric(&daemon, "rsigma_input_stalls_total "), Some(1.0));

    post_event(&daemon, serde_json::json!({"EventType": "anything"}));
    let resumed = poll_until(Duration::from_secs(10), || {
        metric(&daemon, "rsigma_input_stalled_tenants ").filter(|value| *value == 0.0)
    });
    assert!(resumed.is_some(), "the tenant did not resume");
}

#[test]
fn a_whole_tenant_silence_stalls_instead_of_firing_deadmen() {
    let rule = temp_file(".yml", DEADMAN_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--stall-after", "1s"],
    );
    post_event(
        &daemon,
        serde_json::json!({"EventType": "heartbeat", "Host": "h1"}),
    );
    let stalled = poll_until(Duration::from_secs(10), || {
        metric(&daemon, "rsigma_input_stalls_total ").filter(|value| *value >= 1.0)
    });
    assert!(stalled.is_some(), "the daemon did not stall");
    // The deadman's 3s timespan passes, but the absence clock stopped 1s after
    // the last event.
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(
        metric(&daemon, "rsigma_correlation_absence_fired_total "),
        Some(0.0)
    );
    assert_eq!(metric(&daemon, "rsigma_input_stalls_total "), Some(1.0));
}

#[test]
fn input_after_a_stall_moves_the_wall_clock_again() {
    let rule = temp_file(
        ".yml",
        &DEADMAN_RULE.replace("timespan: 3s", "timespan: 1s"),
    );
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--stall-after", "3s"],
    );
    let fired = |count: f64| {
        poll_until(Duration::from_secs(10), || {
            metric(&daemon, "rsigma_correlation_absence_fired_total ")
                .filter(|value| *value >= count)
        })
    };
    post_event(
        &daemon,
        serde_json::json!({"EventType": "heartbeat", "Host": "h0"}),
    );
    assert!(fired(1.0).is_some(), "h0 did not fire within the limit");
    let stalled = poll_until(Duration::from_secs(10), || {
        metric(&daemon, "rsigma_input_stalled_tenants ").filter(|value| *value >= 1.0)
    });
    assert!(stalled.is_some(), "the daemon did not stall");

    // The wall-clock idle reference restarts with this batch, so h1's
    // deadline, inside the limit of the latest input, still fires.
    post_event(
        &daemon,
        serde_json::json!({"EventType": "heartbeat", "Host": "h1"}),
    );
    assert!(fired(2.0).is_some(), "h1 did not fire after input resumed");
}

#[test]
fn a_restored_stall_is_not_signalled_again() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let args = [
        "--stall-after",
        "1s",
        "--state-db",
        db.to_str().unwrap(),
        "--state-save-interval",
        "1",
    ];
    let daemon = DaemonProcess::spawn_http_with_args(rule.path().to_str().unwrap(), &args);
    let stalled = poll_until(Duration::from_secs(10), || {
        metric(&daemon, "rsigma_input_stalls_total ").filter(|value| *value >= 1.0)
    });
    assert!(stalled.is_some(), "the daemon did not stall");
    std::thread::sleep(Duration::from_millis(1500));
    drop(daemon);

    let daemon = DaemonProcess::spawn_http_with_args(rule.path().to_str().unwrap(), &args);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(metric(&daemon, "rsigma_input_stalls_total "), Some(0.0));
    assert_eq!(metric(&daemon, "rsigma_input_stalled_tenants "), Some(1.0));
}
