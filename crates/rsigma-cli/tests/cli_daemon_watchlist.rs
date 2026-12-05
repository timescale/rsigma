//! End-to-end watchlist pushes: a changed indicator set rebuilds rules,
//! a lookup enricher reads the same set, and the state database keeps it.

#![cfg(feature = "daemon")]

use crate::common;

use std::time::{Duration, Instant};

use common::{
    DaemonProcess, http_get, http_get_bearer, http_post, http_post_bearer, poll_until,
    retry_reload, temp_file,
};

const RULE: &str = include_str!("fixtures/watchlist/rule.yml");
const PIPELINE: &str = include_str!("fixtures/watchlist/pipeline.yml");
const SOURCES: &str = include_str!("fixtures/watchlist/sources.yml");
const ENRICHERS: &str = include_str!("fixtures/watchlist/enrichers.yml");
const STATIC_RULE: &str = include_str!("fixtures/watchlist/static-rule.yml");

const AUTH_CONFIG: &str = r#"
daemon:
  api:
    auth:
      tokens:
        - name: op
          role: operator
          token_env: TEST_TOKEN_OPERATOR
        - name: reader
          role: reader
          token_env: TEST_TOKEN_READER
"#;

fn http_body(method: &str, url: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let req = match method {
        "POST" => agent.post(url),
        "PUT" => agent.put(url),
        other => panic!("unsupported method {other}"),
    };
    let req = match token {
        Some(token) => req.header("authorization", format!("Bearer {token}")),
        None => req,
    };
    let resp = req.send(body).expect("HTTP request failed");
    let status = resp.status().as_u16();
    let body = resp.into_body().read_to_string().unwrap();
    (status, body)
}

fn http_delete_body(url: &str, body: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let rest = url.strip_prefix("http://").expect("http url");
    let (addr, path) = rest.split_once('/').expect("url path");
    let mut stream = std::net::TcpStream::connect(addr).expect("connect");
    let request = format!(
        "DELETE /{path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn status_counter(daemon: &DaemonProcess, field: &str) -> u64 {
    let (_, body) = http_get(&daemon.url("/api/v1/status"));
    let value: serde_json::Value = serde_json::from_str(&body).expect("status json");
    value[field].as_u64().unwrap_or(0)
}

/// Posts events and reads `detection_matches` only once every posted event
/// has been evaluated: the HTTP input queues events, so a count read right
/// after a post can still be missing earlier events.
struct Events<'a> {
    daemon: &'a DaemonProcess,
    posted: u64,
}

impl<'a> Events<'a> {
    fn new(daemon: &'a DaemonProcess) -> Self {
        Self { daemon, posted: 0 }
    }

    /// Posts `event` and returns the settled detection count.
    fn send(&mut self, event: &str) -> u64 {
        let (status, body) = http_post(&self.daemon.url("/api/v1/events"), event);
        assert_eq!(status, 200, "{body}");
        self.posted += 1;
        self.detections()
    }

    fn detections(&self) -> u64 {
        let drained = poll_until(Duration::from_secs(10), || {
            (status_counter(self.daemon, "events_processed") >= self.posted).then_some(())
        });
        assert!(
            drained.is_some(),
            "the daemon did not process {} events",
            self.posted
        );
        status_counter(self.daemon, "detection_matches")
    }
}

fn metric(body: &str, prefix: &str) -> u64 {
    body.lines()
        .find(|line| line.starts_with(prefix))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn spawn_matching() -> (
    DaemonProcess,
    tempfile::NamedTempFile,
    tempfile::NamedTempFile,
    tempfile::NamedTempFile,
) {
    let rule = temp_file(".yml", RULE);
    let pipeline = temp_file(".yml", PIPELINE);
    let sources = temp_file(".yml", SOURCES);
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "-p",
        pipeline.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ]);
    (daemon, rule, pipeline, sources)
}

fn push(daemon: &DaemonProcess, body: &str) -> (u16, String) {
    http_body(
        "POST",
        &daemon.url("/api/v1/sources/c2_ips/indicators"),
        None,
        body,
    )
}

/// Posts `event` until it matches, so the rebuild triggered by a watchlist
/// change has landed.
fn wait_for_match(events: &mut Events, event: &str) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let before = events.detections();
        if events.send(event) > before {
            return;
        }
        if Instant::now() >= end {
            panic!("{event} did not start matching");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn push_then_delete_and_replace_change_what_matches() {
    let (daemon, _rule, _pipeline, _sources) = spawn_matching();
    let mut events = Events::new(&daemon);
    assert_eq!(
        events.send(r#"{"DestinationIp":"198.51.100.7"}"#),
        0,
        "an empty watchlist must not match"
    );

    let (status, body) = push(&daemon, r#"{"indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200, "{body}");
    wait_for_match(&mut events, r#"{"DestinationIp":"198.51.100.7"}"#);

    let (status, body) = http_body(
        "PUT",
        &daemon.url("/api/v1/sources/c2_ips/indicators"),
        None,
        r#"{"indicators":["203.0.113.9"]}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"removed\":1"), "{body}");
    wait_for_match(&mut events, r#"{"DestinationIp":"203.0.113.9"}"#);
    let after_replace = events.detections();
    assert_eq!(
        events.send(r#"{"DestinationIp":"198.51.100.7"}"#),
        after_replace,
        "the replaced indicator must stop matching"
    );

    let (status, body) = http_delete_body(
        &daemon.url("/api/v1/sources/c2_ips/indicators"),
        r#"{"indicators":["203.0.113.9"]}"#,
    );
    assert_eq!(status, 200, "{body}");
    let end = Instant::now() + Duration::from_secs(10);
    let mut stable = 0;
    loop {
        let before = events.detections();
        if events.send(r#"{"DestinationIp":"203.0.113.9"}"#) == before {
            stable += 1;
            if stable >= 3 {
                break;
            }
        } else {
            stable = 0;
        }
        if Instant::now() >= end {
            panic!("deleted indicator kept matching");
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let metrics = http_get(&daemon.url("/metrics")).1;
    assert_eq!(
        metric(
            &metrics,
            "rsigma_watchlist_indicators{source_id=\"c2_ips\"}"
        ),
        0,
        "{metrics}"
    );
    assert!(
        metric(
            &metrics,
            "rsigma_watchlist_changes_total{op=\"add\",source_id=\"c2_ips\"}"
        ) >= 1,
        "{metrics}"
    );
}

#[test]
fn a_watchlist_added_and_removed_at_runtime_expires_and_is_forgotten() {
    let rule = temp_file(".yml", STATIC_RULE);
    let sources = temp_file(".yml", "sources: []\n");
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ]);

    std::fs::write(
        sources.path(),
        "sources:\n  - id: c2_ips\n    type: watchlist\n    max_indicators: 10\n",
    )
    .unwrap();
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        let (_, body) = http_get(&daemon.url("/api/v1/sources"));
        body.contains("c2_ips").then_some(())
    })
    .expect("the runtime watchlist is declared");

    let (status, body) = push(
        &daemon,
        r#"{"indicators":[{"value":"198.51.100.7","ttl":"1s"}]}"#,
    );
    assert_eq!(status, 200, "{body}");

    // The sweeper runs without a watchlist at startup, so the short ttl is
    // applied.
    poll_until(Duration::from_secs(30), || {
        let (_, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        (value["total"].as_u64() == Some(0)).then_some(())
    })
    .expect("the short-lived indicator expired");

    std::fs::write(sources.path(), "sources: []\n").unwrap();
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        let (status, _) = push(&daemon, r#"{"indicators":["203.0.113.9"]}"#);
        (status == 404).then_some(())
    })
    .expect("the removed watchlist rejects pushes");

    let (_, metrics) = http_get(&daemon.url("/metrics"));
    assert!(
        !metrics.contains(r#"rsigma_watchlist_indicators{source_id="c2_ips"}"#),
        "the removed watchlist's metric is gone"
    );
}

fn watchlist_sources() -> &'static str {
    "sources:\n  - id: c2_ips\n    type: watchlist\n    max_indicators: 1000\n"
}

fn spawn_watchlist_state(
    rule: &std::path::Path,
    sources: &std::path::Path,
    state_db: &std::path::Path,
    extra: &[&str],
) -> DaemonProcess {
    let mut args = vec![
        "engine",
        "daemon",
        "-r",
        rule.to_str().unwrap(),
        "--source",
        sources.to_str().unwrap(),
        "--state-db",
        state_db.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ];
    args.extend_from_slice(extra);
    DaemonProcess::spawn(&args)
}

fn indicators_total(daemon: &DaemonProcess) -> u64 {
    let (_, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    value["total"].as_u64().unwrap_or(0)
}

fn archived_value_rows(db: &std::path::Path, value: &str) -> u64 {
    let conn = rusqlite::Connection::open(db).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM rsigma_watchlist_removed_indicators
             WHERE value = ?1 AND removed_at IS NOT NULL",
            [value],
            |row| row.get(0),
        )
        .unwrap();
    count as u64
}

fn archived_rows(db: &std::path::Path) -> u64 {
    let conn = rusqlite::Connection::open(db).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM rsigma_watchlist_removed_indicators",
            [],
            |row| row.get(0),
        )
        .unwrap();
    count as u64
}

#[test]
fn removing_and_re_adding_a_watchlist_starts_it_empty_and_archives_its_rows() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let sources = dir.path().join("sources.yml");
    let db = dir.path().join("state.db");
    std::fs::write(&rule, STATIC_RULE).unwrap();
    std::fs::write(&sources, watchlist_sources()).unwrap();

    let daemon = spawn_watchlist_state(&rule, &sources, &db, &[]);
    let (status, body) = push(
        &daemon,
        r#"{"indicators":[{"value":"198.51.100.7","ttl":"1h"}]}"#,
    );
    assert_eq!(status, 200, "{body}");

    std::fs::write(&sources, "sources: []\n").unwrap();
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        let (status, _) = push(&daemon, r#"{"indicators":["203.0.113.9"]}"#);
        (status == 404).then_some(())
    })
    .expect("the watchlist is removed");

    std::fs::write(&sources, watchlist_sources()).unwrap();
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        indicators_total(&daemon).eq(&0).then_some(())
    })
    .expect("the re-added watchlist starts empty");
    drop(daemon);

    assert_eq!(archived_value_rows(&db, "198.51.100.7"), 1);
}

#[test]
fn a_watchlist_undeclared_at_startup_is_archived() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let sources = dir.path().join("sources.yml");
    let db = dir.path().join("state.db");
    std::fs::write(&rule, STATIC_RULE).unwrap();
    std::fs::write(&sources, watchlist_sources()).unwrap();

    let daemon = spawn_watchlist_state(&rule, &sources, &db, &[]);
    let (status, _) = push(&daemon, r#"{"indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200);
    drop(daemon);

    std::fs::write(&sources, "sources: []\n").unwrap();
    let daemon = spawn_watchlist_state(&rule, &sources, &db, &[]);
    drop(daemon);
    assert_eq!(archived_rows(&db), 1);

    std::fs::write(&sources, watchlist_sources()).unwrap();
    let daemon = spawn_watchlist_state(&rule, &sources, &db, &[]);
    poll_until(Duration::from_secs(10), || {
        indicators_total(&daemon).eq(&0).then_some(())
    })
    .expect("the re-added watchlist starts empty");
    drop(daemon);
}

#[test]
fn the_watchlist_archive_is_pruned_after_its_max_age() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let sources = dir.path().join("sources.yml");
    let db = dir.path().join("state.db");
    let config = dir.path().join("config.yml");
    std::fs::write(&rule, STATIC_RULE).unwrap();
    std::fs::write(&sources, watchlist_sources()).unwrap();

    let daemon = spawn_watchlist_state(&rule, &sources, &db, &[]);
    let (status, _) = push(&daemon, r#"{"indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200);
    drop(daemon);

    std::fs::write(&sources, "sources: []\n").unwrap();
    let daemon = spawn_watchlist_state(&rule, &sources, &db, &[]);
    drop(daemon);
    assert_eq!(archived_rows(&db), 1);

    std::thread::sleep(Duration::from_secs(2));
    std::fs::write(
        &config,
        "daemon:\n  state:\n    watchlist_archive_max_age: 1s\n",
    )
    .unwrap();
    let config_arg = config.to_str().unwrap();
    let daemon = spawn_watchlist_state(&rule, &sources, &db, &["--config", config_arg]);
    drop(daemon);
    assert_eq!(archived_rows(&db), 0);
}

#[test]
fn short_ttl_stops_matching() {
    let (daemon, _rule, _pipeline, _sources) = spawn_matching();
    let (status, body) = push(&daemon, r#"{"ttl":"2s","indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200, "{body}");
    let mut events = Events::new(&daemon);
    wait_for_match(&mut events, r#"{"DestinationIp":"198.51.100.7"}"#);

    let end = Instant::now() + Duration::from_secs(20);
    let mut stable = 0;
    loop {
        let before = events.detections();
        if events.send(r#"{"DestinationIp":"198.51.100.7"}"#) > before {
            stable = 0;
        } else {
            stable += 1;
            if stable >= 2 {
                return;
            }
        }
        if Instant::now() >= end {
            panic!("indicator still matched after its ttl");
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

#[test]
fn an_expired_indicator_stops_matching_when_another_watchlist_expires_too() {
    let rule = temp_file(".yml", RULE);
    let pipeline = temp_file(".yml", PIPELINE);
    let sources = temp_file(
        ".yml",
        r#"
sources:
  - id: c2_ips
    type: watchlist
  - id: zz_other
    type: watchlist
"#,
    );
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "-p",
        pipeline.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ]);
    let (status, response) = push(&daemon, r#"{"ttl":"4s","indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200, "{response}");
    let (status, response) = http_body(
        "POST",
        &daemon.url("/api/v1/sources/zz_other/indicators"),
        None,
        r#"{"ttl":"4s","indicators":["203.0.113.9"]}"#,
    );
    assert_eq!(status, 200, "{response}");
    let mut events = Events::new(&daemon);
    wait_for_match(&mut events, r#"{"DestinationIp":"198.51.100.7"}"#);

    let end = Instant::now() + Duration::from_secs(20);
    let mut stable = 0;
    loop {
        let before = events.detections();
        if events.send(r#"{"DestinationIp":"198.51.100.7"}"#) > before {
            stable = 0;
        } else {
            stable += 1;
            if stable >= 2 {
                return;
            }
        }
        if Instant::now() >= end {
            panic!("expired indicator kept matching after the other watchlist expired");
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

#[test]
fn clearing_the_cache_of_a_watchlist_keeps_its_indicators_matching() {
    let rule = temp_file(".yml", RULE);
    let pipeline = temp_file(".yml", PIPELINE);
    let sources = temp_file(
        ".yml",
        "sources:\n  - id: c2_ips\n    type: watchlist\n    required: false\n",
    );
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "-p",
        pipeline.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ]);
    let (status, body) = push(&daemon, r#"{"indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200, "{body}");
    let mut events = Events::new(&daemon);
    wait_for_match(&mut events, r#"{"DestinationIp":"198.51.100.7"}"#);

    let (status, body) = common::http_delete(&daemon.url("/api/v1/sources/cache/c2_ips"));
    assert_eq!(status, 200, "{body}");
    let applied = poll_until(Duration::from_secs(10), || {
        let (_, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
        let listed: serde_json::Value = serde_json::from_str(&body).ok()?;
        (listed["pending"] == false && listed["applied_revision"] == listed["revision"])
            .then_some(())
    });
    assert!(applied.is_some(), "the watchlist was not stored again");

    let (status, _) = http_post(&daemon.url("/api/v1/reload"), "");
    assert!(status == 200 || status == 429, "{status}");
    let reloads = poll_until(Duration::from_secs(10), || {
        let metrics = http_get(&daemon.url("/metrics")).1;
        (metric(&metrics, "rsigma_reloads_total") >= 1).then_some(())
    });
    assert!(reloads.is_some(), "the reload did not run");
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        let before = events.detections();
        assert!(
            events.send(r#"{"DestinationIp":"198.51.100.7"}"#) > before,
            "the indicator stopped matching after its cache was cleared"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn lookup_enricher_reads_a_pushed_indicator() {
    let rule = temp_file(".yml", STATIC_RULE);
    let sources = temp_file(".yml", SOURCES);
    let enrichers = temp_file(".yml", ENRICHERS);
    let output = tempfile::NamedTempFile::new().unwrap();
    let output_path = output.path().to_str().unwrap().to_string();
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--enrichers",
        enrichers.path().to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
        "--output",
        &format!("file://{output_path}"),
    ]);

    let (status, body) = push(&daemon, r#"{"indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200, "{body}");
    let event = r#"{"CommandLine":"malware.exe","DestinationIp":"198.51.100.7"}"#;
    let found = poll_until(Duration::from_secs(10), || {
        let _ = http_post(&daemon.url("/api/v1/events"), event);
        let text = std::fs::read_to_string(&output_path).ok()?;
        text.lines().find_map(|line| {
            let parsed: serde_json::Value = serde_json::from_str(line).ok()?;
            (parsed["enrichments"]["c2_indicator"] == serde_json::json!(["198.51.100.7"]))
                .then_some(true)
        })
    });
    assert!(
        found.is_some(),
        "lookup did not see the pushed indicator:\n{}",
        std::fs::read_to_string(&output_path).unwrap_or_default()
    );
}

#[test]
fn reader_is_forbidden_and_errors_are_audited() {
    let dir = tempfile::tempdir().unwrap();
    let feed = dir.path().join("feed.txt");
    std::fs::write(&feed, "one\n").unwrap();
    let sources = temp_file(
        ".yml",
        &format!(
            r#"
sources:
  - id: c2_ips
    type: watchlist
    max_indicators: 1
  - id: feeds
    type: file
    path: {}
    format: lines
    refresh: once
"#,
            feed.display()
        ),
    );
    let rule = temp_file(".yml", STATIC_RULE);
    let config = temp_file(".yaml", AUTH_CONFIG);
    let db = dir.path().join("state.db");
    let daemon = DaemonProcess::spawn_with_env(
        &[
            "engine",
            "daemon",
            "-r",
            rule.path().to_str().unwrap(),
            "--source",
            sources.path().to_str().unwrap(),
            "--config",
            config.path().to_str().unwrap(),
            "--state-db",
            db.to_str().unwrap(),
            "--input",
            "http",
            "--api-addr",
            "127.0.0.1:0",
        ],
        &[
            ("TEST_TOKEN_OPERATOR", "tok-operator"),
            ("TEST_TOKEN_READER", "tok-reader"),
        ],
    );

    let (status, _) = http_post_bearer(
        &daemon.url("/api/v1/sources/c2_ips/indicators"),
        "tok-reader",
        r#"{"indicators":["198.51.100.7"]}"#,
    );
    assert_eq!(status, 403);

    let (status, body) = http_body(
        "POST",
        &daemon.url("/api/v1/sources/c2_ips/indicators"),
        Some("tok-operator"),
        r#"{"indicators":["198.51.100.7"]}"#,
    );
    assert_eq!(status, 200, "{body}");

    let (status, _) = http_get_bearer(
        &daemon.url("/api/v1/sources/c2_ips/indicators"),
        "tok-reader",
    );
    assert_eq!(status, 200);

    let (status, _) = http_body(
        "POST",
        &daemon.url("/api/v1/sources/missing/indicators"),
        Some("tok-operator"),
        r#"{"indicators":["a"]}"#,
    );
    assert_eq!(status, 404);
    let (status, _) = http_body(
        "POST",
        &daemon.url("/api/v1/sources/feeds/indicators"),
        Some("tok-operator"),
        r#"{"indicators":["a"]}"#,
    );
    assert_eq!(status, 409);
    let (status, _) = http_body(
        "POST",
        &daemon.url("/api/v1/sources/c2_ips/indicators"),
        Some("tok-operator"),
        r#"{"indicators":["203.0.113.9","198.51.100.8"]}"#,
    );
    assert_eq!(status, 422);

    std::thread::sleep(Duration::from_millis(300));
    let (status, body) = http_get_bearer(&daemon.url("/api/v1/audit"), "tok-reader");
    assert_eq!(status, 200, "{body}");
    let audit: serde_json::Value = serde_json::from_str(&body).unwrap();
    let endpoints: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["endpoint"].as_str())
        .collect();
    assert!(
        endpoints.contains(&"/api/v1/sources/{source_id}/indicators"),
        "{body}"
    );
}

#[test]
fn delete_with_state_db_removes_the_stored_indicator() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let rule = temp_file(".yml", STATIC_RULE);
    let sources = temp_file(".yml", SOURCES);
    let args = [
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--state-db",
        db.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ];
    {
        let daemon = DaemonProcess::spawn(&args);
        let (status, response) = push(&daemon, r#"{"indicators":["198.51.100.7"]}"#);
        assert_eq!(status, 200, "{response}");
        let (status, body) = http_delete_body(
            &daemon.url("/api/v1/sources/c2_ips/indicators"),
            r#"{"indicators":["198.51.100.7"]}"#,
        );
        assert_eq!(status, 200, "{body}");
        let deleted: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(deleted["removed"], 1, "{body}");
        assert_eq!(deleted["total"], 0, "{body}");
        let (status, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
        assert_eq!(status, 200, "{body}");
        let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(listed["total"], 0, "{body}");
    }
    let daemon = DaemonProcess::spawn(&args);
    let (status, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
    assert_eq!(status, 200, "{body}");
    let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(listed["total"], 0, "{body}");
}

const STATIC_PIPELINE: &str = r#"
name: watchlist-test
priority: 10
vars:
  c2_ips:
    - "203.0.113.9"
transformations:
  - type: value_placeholders
"#;

fn reload_count(daemon: &DaemonProcess) -> usize {
    daemon
        .stderr_lines()
        .iter()
        .filter(|line| line.contains("Rules and pipelines reloaded"))
        .count()
}

fn wait_for_another_reload(daemon: &DaemonProcess, before: usize) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if reload_count(daemon) > before {
            return;
        }
        if Instant::now() >= end {
            panic!(
                "timed out waiting for a reload; stderr: {:?}",
                daemon.stderr_lines()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn many_indicators(count: usize) -> String {
    let mut body = String::from("{\"indicators\":[");
    for index in 0..count {
        if index > 0 {
            body.push(',');
        }
        body.push('"');
        body.push_str(&index.to_string());
        body.push('"');
    }
    body.push_str("]}");
    body
}

#[test]
fn a_reload_changes_the_cap_when_a_watchlist_becomes_referenced() {
    let rule = temp_file(".yml", RULE);
    let pipeline = temp_file(".yml", STATIC_PIPELINE);
    let sources = temp_file(
        ".yml",
        r#"
sources:
  - id: c2_ips
    type: watchlist
    max_indicators: 5000
"#,
    );
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "-p",
        pipeline.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ]);

    let before = reload_count(&daemon);
    std::fs::write(pipeline.path(), PIPELINE).unwrap();
    wait_for_another_reload(&daemon, before);
    let (status, body) = push(&daemon, &many_indicators(4097));
    assert_eq!(status, 422, "{body}");
    assert!(
        body.contains("4096"),
        "the referenced cap must be the placeholder limit, got {body}"
    );
    let (status, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
    assert_eq!(status, 200, "{body}");
    let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(listed["total"], 0, "{body}");

    let before = reload_count(&daemon);
    std::fs::write(pipeline.path(), STATIC_PIPELINE).unwrap();
    wait_for_another_reload(&daemon, before);
    let (status, body) = push(&daemon, &many_indicators(4097));
    assert_eq!(status, 200, "{body}");
}

#[test]
fn restart_keeps_unexpired_indicators() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let rule = temp_file(".yml", STATIC_RULE);
    let sources = temp_file(".yml", SOURCES);
    let args = [
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "--source",
        sources.path().to_str().unwrap(),
        "--state-db",
        db.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ];
    {
        let daemon = DaemonProcess::spawn(&args);
        let (status, response) = push(
            &daemon,
            r#"{"indicators":["198.51.100.7",{"value":"203.0.113.9","ttl":"1s"}]}"#,
        );
        assert_eq!(status, 200, "{response}");
        std::thread::sleep(Duration::from_secs(2));
    }
    let daemon = DaemonProcess::spawn(&args);
    let (status, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
    assert_eq!(status, 200, "{body}");
    let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(listed["total"], 1, "{body}");
    assert_eq!(listed["indicators"][0]["value"], "198.51.100.7");
}

/// An HTTP server that fails every request until `stall` is set, then accepts
/// each request and never answers it.
fn spawn_stalling_server(stall: std::sync::Arc<std::sync::atomic::AtomicBool>) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            if stall.load(std::sync::atomic::Ordering::SeqCst) {
                held.push(stream);
                continue;
            }
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    format!("http://{addr}")
}

#[test]
fn sources_that_stop_answering_do_not_hold_up_watchlist_pushes() {
    let stall = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = spawn_stalling_server(stall.clone());
    let mut sources = String::from(SOURCES);
    // More stalled sources than the scheduler resolves at once.
    for i in 0..9 {
        sources.push_str(&format!(
            "  - id: stalled_{i}\n    type: http\n    url: {server}/s{i}\n    format: json\n    refresh: 1s\n    timeout: 1h\n    required: false\n"
        ));
    }
    // A directory of its own, so the hot-reload watcher sees only these files.
    let dir = tempfile::TempDir::new().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    };
    let rule = write("rule.yml", RULE);
    let pipeline = write("pipeline.yml", PIPELINE);
    let sources = write("sources.yml", &sources);
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        &rule,
        "-p",
        &pipeline,
        "--source",
        &sources,
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ]);
    // From now on every refresh of a stalled source waits forever.
    stall.store(true, std::sync::atomic::Ordering::SeqCst);
    std::thread::sleep(Duration::from_secs(3));
    // A full reload re-fetches sources in the background, so it cannot hold
    // the rebuild below either.
    let (status, body) = http_post(&daemon.url("/api/v1/reload"), "");
    assert_eq!(status, 200, "{body}");

    let mut events = Events::new(&daemon);
    let (status, body) = push(&daemon, r#"{"indicators":["198.51.100.7"]}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"revision\":1"), "{body}");
    wait_for_match(&mut events, r#"{"DestinationIp":"198.51.100.7"}"#);

    let listed = poll_until(Duration::from_secs(10), || {
        let (_, body) = http_get(&daemon.url("/api/v1/sources/c2_ips/indicators"));
        body.contains("\"pending\":false").then_some(body)
    })
    .expect("the change never showed as applied");
    assert!(listed.contains("\"applied_revision\":1"), "{listed}");
    let (_, metrics) = http_get(&daemon.url("/metrics"));
    assert!(
        metrics.contains("rsigma_watchlist_refresh_pending{source_id=\"c2_ips\"} 0"),
        "{metrics}"
    );
    assert!(
        metric(
            &metrics,
            "rsigma_watchlist_refresh_delay_seconds_count{source_id=\"c2_ips\"}"
        ) >= 1,
        "{metrics}"
    );
}
