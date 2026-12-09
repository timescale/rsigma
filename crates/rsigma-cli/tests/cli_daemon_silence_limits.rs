//! E2E tests for the limits on API silences (`max_silence_duration`,
//! `allow_broad_silences`) and for `POST /api/v1/silences` without an alert
//! pipeline.

#![cfg(feature = "daemon")]

use crate::common;

use common::{DaemonProcess, SIMPLE_RULE, SIMPLE_RULE_ID, bounded_silence, http_post, temp_file};

fn spawn_with_pipeline(pipeline_yaml: &str) -> (DaemonProcess, [tempfile::NamedTempFile; 2]) {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let pipeline = temp_file(".yml", pipeline_yaml);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--alert-pipeline", pipeline.path().to_str().unwrap()],
    );
    (daemon, [rule, pipeline])
}

/// POST a silence and return the status with the JSON body, including the
/// body of a 4xx response.
fn post_silence(daemon: &DaemonProcess, body: serde_json::Value) -> (u16, serde_json::Value) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .post(daemon.url("/api/v1/silences"))
        .send(body.to_string())
        .expect("POST /api/v1/silences failed");
    let status = resp.status().as_u16();
    let text = resp.into_body().read_to_string().unwrap();
    let value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("non-JSON body: {text}"));
    (status, value)
}

fn in_one_hour() -> String {
    (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339()
}

fn scoped() -> serde_json::Value {
    serde_json::json!([{ "selector": "rule", "op": "=", "value": SIMPLE_RULE_ID }])
}

#[test]
fn default_limits_refuse_catch_all_and_unbounded_silences() {
    let (daemon, _files) = spawn_with_pipeline("{}\n");

    let (status, body) = post_silence(
        &daemon,
        serde_json::json!({
            "matchers": [{ "selector": "rule", "op": "=~", "value": ".*" }],
            "ends_at": in_one_hour(),
        }),
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("`=` matcher"),
        "{body}"
    );
    assert!(
        body["hint"]
            .as_str()
            .unwrap()
            .contains("allow_broad_silences"),
        "{body}"
    );

    let (status, body) = post_silence(
        &daemon,
        serde_json::json!({
            "matchers": [{ "selector": "level", "op": "=", "value": "high" }],
            "ends_at": in_one_hour(),
        }),
    );
    assert_eq!(status, 400, "level alone mutes a whole severity: {body}");

    let (status, body) = post_silence(
        &daemon,
        serde_json::json!({ "matchers": scoped(), "ends_at": "9999-12-31T23:59:59Z" }),
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("max_silence_duration"),
        "{body}"
    );

    let (status, body) = post_silence(&daemon, serde_json::json!({ "matchers": scoped() }));
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("needs ends_at"),
        "{body}"
    );
}

#[test]
fn default_limits_accept_a_scoped_bounded_silence() {
    let (daemon, _files) = spawn_with_pipeline("{}\n");
    let (status, text) = http_post(
        &daemon.url("/api/v1/silences"),
        &bounded_silence("maintenance"),
    );
    assert_eq!(status, 201, "{text}");
}

#[test]
fn limits_can_be_lifted_in_the_alert_pipeline_config() {
    let (daemon, _files) =
        spawn_with_pipeline("max_silence_duration: 0\nallow_broad_silences: true\n");
    let (status, body) = post_silence(
        &daemon,
        serde_json::json!({ "matchers": [{ "selector": "rule", "op": "=~", "value": ".*" }] }),
    );
    assert_eq!(status, 201, "{body}");
}

#[test]
fn silences_without_an_alert_pipeline_are_refused() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http(rule.path().to_str().unwrap());
    let (status, body) = post_silence(
        &daemon,
        serde_json::json!({ "matchers": scoped(), "ends_at": in_one_hour() }),
    );
    assert_eq!(status, 409, "{body}");
    assert!(
        body["hint"].as_str().unwrap().contains("--alert-pipeline"),
        "{body}"
    );
}

#[test]
fn restored_silences_over_the_limits_are_kept_and_logged() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let open = temp_file(
        ".yml",
        "max_silence_duration: 0\nallow_broad_silences: true\n",
    );
    let strict = temp_file(".yml", "{}\n");
    let dir = tempfile::tempdir().unwrap();
    let state_db = dir.path().join("state.db");
    let state_db = state_db.to_str().unwrap();
    let spawn = |pipeline: &tempfile::NamedTempFile, extra: &[&str]| {
        let mut args = vec![
            "--alert-pipeline",
            pipeline.path().to_str().unwrap(),
            "--state-db",
            state_db,
            "--state-save-interval",
            "1",
        ];
        args.extend_from_slice(extra);
        DaemonProcess::spawn_http_with_args(rule.path().to_str().unwrap(), &args)
    };

    {
        let daemon = spawn(&open, &[]);
        let (status, body) = post_silence(
            &daemon,
            serde_json::json!({
                "id": "legacy-catch-all",
                "matchers": [{ "selector": "rule", "op": "=~", "value": ".*" }],
            }),
        );
        assert_eq!(status, 201, "{body}");
        std::thread::sleep(std::time::Duration::from_secs(2));
    }

    let daemon = spawn(&strict, &["--keep-state"]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let warned = loop {
        let found = daemon
            .stderr_lines()
            .into_iter()
            .find(|l| l.contains("API silences exceed") && l.contains("legacy-catch-all"));
        if found.is_some() || std::time::Instant::now() > deadline {
            break found;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(
        warned.is_some(),
        "restore should log the over-limit silence: {:?}",
        daemon.stderr_lines()
    );

    let (_, text) = common::http_get(&daemon.url("/api/v1/silences"));
    assert!(
        text.contains("legacy-catch-all"),
        "the restored silence stays in effect: {text}"
    );
}

fn scoped_with(extra: Vec<serde_json::Value>) -> serde_json::Value {
    let mut matchers = vec![serde_json::json!({
        "selector": "rule", "op": "=", "value": SIMPLE_RULE_ID
    })];
    matchers.extend(extra);
    serde_json::json!({ "matchers": matchers, "ends_at": in_one_hour() })
}

#[test]
fn oversized_silences_are_refused_before_compiling() {
    let (daemon, _files) = spawn_with_pipeline("{}\n");

    let matcher = serde_json::json!({ "selector": "match.User", "op": "=~", "value": "u.*" });
    let (status, body) = post_silence(&daemon, scoped_with(vec![matcher.clone(); 32]));
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("at most 32 matchers"),
        "{body}"
    );

    let (status, body) = post_silence(
        &daemon,
        scoped_with(vec![serde_json::json!({
            "selector": "match.User", "op": "=", "value": "x".repeat(1025)
        })]),
    );
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("longer than 1024 bytes"),
        "{body}"
    );

    let (status, body) = post_silence(
        &daemon,
        scoped_with(vec![serde_json::json!({
            "selector": "match.User", "op": "=~", "value": "a{5000}"
        })]),
    );
    assert_eq!(status, 400, "a large regex is refused: {body}");
    assert!(
        body["error"].as_str().unwrap().contains("size limit"),
        "{body}"
    );

    // A body one byte over the request limit is refused before parsing, so
    // the matcher count never gets checked. Overshooting by more makes the
    // daemon reply and close while the client is still writing, which fails
    // the POST with a broken pipe instead of returning the 413.
    let limit = rsigma_runtime::MAX_SILENCE_REQUEST_BYTES;
    let mut oversized = scoped_with(vec![matcher; 1000]).to_string();
    assert!(oversized.len() < limit);
    oversized.extend(std::iter::repeat_n(' ', limit + 1 - oversized.len()));
    let (status, text) = http_post(&daemon.url("/api/v1/silences"), &oversized);
    assert_eq!(status, 413, "{text}");

    let (_, listed) = common::http_get(&daemon.url("/api/v1/silences"));
    assert!(
        listed.contains("\"count\":0"),
        "nothing was stored: {listed}"
    );
}

#[test]
fn a_restored_silence_over_the_size_limits_is_skipped() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let pipeline = temp_file(".yml", "{}\n");
    let dir = tempfile::tempdir().unwrap();
    let state_db = dir.path().join("state.db");
    let spawn = |extra: &[&str]| {
        let mut args = vec![
            "--alert-pipeline",
            pipeline.path().to_str().unwrap(),
            "--state-db",
            state_db.to_str().unwrap(),
            "--state-save-interval",
            "1",
        ];
        args.extend_from_slice(extra);
        DaemonProcess::spawn_http_with_args(rule.path().to_str().unwrap(), &args)
    };

    {
        let daemon = spawn(&[]);
        let mut keep = scoped_with(vec![]);
        keep["id"] = "keep".into();
        let (status, body) = post_silence(&daemon, keep);
        assert_eq!(status, 201, "{body}");
        std::thread::sleep(std::time::Duration::from_secs(2));
    }

    let conn = rusqlite::Connection::open(&state_db).unwrap();
    let text: String = conn
        .query_row(
            "SELECT snapshot FROM rsigma_alert_pipeline_state WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let mut snapshot: serde_json::Value = serde_json::from_str(&text).unwrap();
    let silences = snapshot["silences"].as_array_mut().unwrap();
    assert_eq!(silences.len(), 1, "{text}");
    let mut oversize = silences[0].clone();
    oversize["id"] = "oversize".into();
    oversize["matchers"] = serde_json::json!(vec![oversize["matchers"][0].clone(); 40]);
    silences.push(oversize);
    conn.execute(
        "UPDATE rsigma_alert_pipeline_state SET snapshot = ?1 WHERE id = 1",
        rusqlite::params![snapshot.to_string()],
    )
    .unwrap();
    drop(conn);

    let daemon = spawn(&["--keep-state"]);
    let (_, listed) = common::http_get(&daemon.url("/api/v1/silences"));
    assert!(listed.contains("\"keep\""), "{listed}");
    assert!(!listed.contains("oversize"), "{listed}");
    let (_, metrics) = common::http_get(&daemon.url("/metrics"));
    assert!(
        metrics.contains(
            "rsigma_alert_pipeline_restore_skipped_total{kind=\"silence\",reason=\"over_limit\"} 1"
        ),
        "{metrics}"
    );
}
