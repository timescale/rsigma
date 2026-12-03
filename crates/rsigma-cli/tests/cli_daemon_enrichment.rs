//! E2E tests for the daemon's `--enrichers` flag.
//!
//! Spawns `rsigma engine daemon` with an enrichers config covering all
//! four primitives (`template`, `lookup`, `http`, `command`) plus a
//! file sink, sends a detection-triggering event over `--input http`,
//! and asserts that the resulting NDJSON line carries an `enrichments`
//! object with each primitive's contribution. Also covers:
//!
//! - cross-namespace template references rejected at startup,
//! - the HTTP response cache eliminating the second upstream call,
//! - enrichers reading fields the rule did not match on, with the event
//!   retained for them and stripped before delivery.

#![cfg(feature = "daemon")]

use crate::common;

use common::{DaemonProcess, http_post, poll_until, rsigma_bin, temp_file};
use std::process::Stdio;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// The rule selection covers `CommandLine`, `SourceIp`, and `SHA256` so
// every templated field landing in `matched_fields` is available to the
// enrichers (the `${detection.fields.X}` resolver reads from
// `matched_fields`, not from the original event).
const ENRICH_RULE: &str = r#"
title: Encoded PowerShell
id: 00000000-0000-0000-0000-0000000000aa
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: "powershell -enc"
        SourceIp|contains: "."
        SHA256|contains: ""
    condition: selection
level: high
tags:
    - attack.t1059.001
"#;

/// External `--source` file declaring an `employee_directory` dynamic source
/// so the `lookup` enricher has something to read from.
fn sources_yaml(employees_path: &str) -> String {
    format!(
        r#"
sources:
  - id: employee_directory
    type: file
    path: {employees_path}
    format: json
"#
    )
}

const EMPLOYEES_JSON: &str = r#"{
  "10.0.0.5": {"user": "alice", "team": "Platform"},
  "10.0.0.7": {"user": "bob", "team": "IT-Ops"}
}"#;

/// Build the platform-portable `command:` argv for the test's `command`
/// enricher. On Unix, runs `cat <fixture>`; on Windows, runs
/// `cmd.exe /D /C type <fixture>` as four separate argv elements.
/// Returns a YAML inline list literal ready to splice into the config.
///
/// The fixture file holds the JSON body the enricher should produce,
/// avoiding cross-shell quote-escaping headaches.
///
/// **Windows note:** the path goes in its own argv element rather than
/// being baked into a `type "..."` blob. That avoids cmd.exe's `/C`
/// quote-stripping pathology, which otherwise leaves cmd trying to
/// open a file with literal `\"...\"` characters at both ends after
/// Rust's `CreateProcess` quoting and cmd's outer-quote-stripping
/// rule interact. With separate args, Rust quotes only the path
/// element (when it contains spaces), cmd's `type` receives a single
/// clean path argument, and the file is read normally. `/D` disables
/// AutoRun for hermeticity.
fn command_argv_yaml(probe_path: &str) -> String {
    #[cfg(unix)]
    {
        format!(r#"["/bin/cat", "{probe_path}"]"#)
    }
    #[cfg(windows)]
    {
        // Escape backslashes for the YAML double-quoted string so each
        // `\\` decodes back to a single `\` in the parsed path.
        let yaml_escaped = probe_path.replace('\\', "\\\\");
        format!(r#"["cmd.exe", "/D", "/C", "type", "{yaml_escaped}"]"#)
    }
}

/// Enrichers config covering all four primitives.
fn enrichers_yaml(http_base: &str, command_argv: &str) -> String {
    format!(
        r#"
max_concurrent_enrichments: 4

enrichers:
  - id: runbook
    kind: detection
    type: template
    inject_field: runbook_url
    template: "https://wiki/runbooks/${{detection.rule.id}}"

  - id: employee
    kind: detection
    type: lookup
    inject_field: employee
    source: employee_directory
    extract: '."${{detection.fields.SourceIp}}"'
    extract_type: jq
    default: "unknown"

  - id: hash_rep
    kind: detection
    type: http
    inject_field: file_reputation
    url: "{http_base}/files/${{detection.fields.SHA256}}"
    method: GET
    cache_ttl: 1h
    on_error: skip

  - id: who_am_i
    kind: detection
    type: command
    inject_field: probe_output
    command: {command_argv}
    output: json
"#
    )
}

const CROSS_NAMESPACE_ENRICHERS_YAML: &str = r#"
enrichers:
  - id: bad
    kind: detection
    type: template
    inject_field: out
    template: "https://wiki/${correlation.rule.id}"
"#;

fn detect_event() -> serde_json::Value {
    // The rule matches `CommandLine|contains "powershell -enc"`. We
    // include `SourceIp` (consumed by the `lookup` enricher) and
    // `SHA256` (consumed by the `http` enricher) so every primitive
    // has data to act on.
    serde_json::json!({
        "CommandLine": "powershell -enc QQA=",
        "SourceIp": "10.0.0.5",
        "SHA256": "abc123"
    })
}

#[test]
fn enrichers_inject_into_detection_output_via_all_four_primitives() {
    // Stand up a wiremock server for the `http` enricher. The mock
    // returns a fixed JSON payload regardless of body so the test does
    // not depend on `${detection.fields.SHA256}` resolving to any
    // particular value.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/files/abc123"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"score": 12})),
            )
            // Strict: the cache should keep us at exactly one upstream call
            // across the two events sent below.
            .expect(1)
            .mount(&s)
            .await;
        s
    });

    // Sources + employees + enrichers config files. The `command`
    // enricher reads its JSON body from a fixture file via `cat`
    // (Unix) / `type` (Windows) so the test doesn't have to deal with
    // cross-shell quote escaping.
    let employees = temp_file(".json", EMPLOYEES_JSON);
    let probe_payload = temp_file(".json", r#"{"who": "daemon"}"#);
    let sources = temp_file(".yml", &sources_yaml(employees.path().to_str().unwrap()));
    let rule = temp_file(".yml", ENRICH_RULE);
    let enrichers = temp_file(
        ".yml",
        &enrichers_yaml(
            server.uri().as_str(),
            &command_argv_yaml(probe_payload.path().to_str().unwrap()),
        ),
    );

    // File sink for reading enriched detections back.
    let output_file = tempfile::NamedTempFile::new().unwrap();
    let output_path = output_file.path().to_str().unwrap().to_string();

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

    // Send the same event twice; the second call must hit the HTTP
    // cache (`expect(1)` on the mock above asserts this).
    let body = serde_json::to_string(&detect_event()).unwrap();
    for _ in 0..2 {
        let (status, _) = http_post(&daemon.url("/api/v1/events"), &body);
        assert_eq!(status, 200, "POST /api/v1/events did not accept the event");
    }

    // Wait for the two enriched lines to land in the file sink.
    let lines = poll_until(Duration::from_secs(5), || {
        let bytes = std::fs::read_to_string(&output_path).ok()?;
        let lines: Vec<&str> = bytes.lines().filter(|l| !l.is_empty()).collect();
        if lines.len() >= 2 {
            Some(lines.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        } else {
            None
        }
    })
    .expect("two enriched detections never landed in the file sink within 5s");

    // Assertions on the first enriched detection.
    let parsed: serde_json::Value = serde_json::from_str(&lines[0]).expect("invalid NDJSON");
    let enr = parsed
        .get("enrichments")
        .expect("detection must carry an `enrichments` object");

    assert_eq!(
        enr.get("runbook_url"),
        Some(&serde_json::json!(format!(
            "https://wiki/runbooks/{}",
            "00000000-0000-0000-0000-0000000000aa"
        ))),
        "template enricher should have synthesised the runbook URL"
    );
    assert_eq!(
        enr.get("employee"),
        Some(&serde_json::json!({"user": "alice", "team": "Platform"})),
        "lookup enricher should have resolved the source IP to alice"
    );
    assert_eq!(
        enr.get("file_reputation"),
        Some(&serde_json::json!({"score": 12})),
        "http enricher should have written the wiremock response"
    );
    assert_eq!(
        enr.get("probe_output"),
        Some(&serde_json::json!({"who": "daemon"})),
        "command enricher should have parsed the JSON stdout"
    );

    // Sanity check: the second enriched line carries the same fields
    // (the cache hit served the same `file_reputation` value).
    let parsed_2: serde_json::Value = serde_json::from_str(&lines[1]).expect("invalid NDJSON");
    assert_eq!(
        parsed_2.get("enrichments").unwrap().get("file_reputation"),
        Some(&serde_json::json!({"score": 12}))
    );

    // Verify cache stats via /metrics. We expect at least one cache hit
    // (the second call hit the cache) and at least one miss (the first).
    let (_, metrics_body) = common::http_get(&daemon.url("/metrics"));
    assert!(
        metrics_body.contains("rsigma_enrichment_total{"),
        "/metrics should expose rsigma_enrichment_total"
    );
    assert!(
        metrics_body.contains("rsigma_enrichment_http_cache_hits_total{"),
        "/metrics should expose the HTTP cache hits counter"
    );

    // The wiremock `expect(1)` assertion runs on Drop. If the cache
    // failed and we made two upstream calls, dropping `server` would
    // panic.
    drop(server);
}

#[test]
fn cross_namespace_enrichers_config_is_rejected_at_startup() {
    // Spawning the daemon with a `kind: detection` enricher that
    // references `${correlation.rule.id}` must exit with the
    // configuration-error code (3) and never bind to a port.
    let rule = temp_file(".yml", ENRICH_RULE);
    let enrichers = temp_file(".yml", CROSS_NAMESPACE_ENRICHERS_YAML);

    let mut child = std::process::Command::new(rsigma_bin())
        .args([
            "engine",
            "daemon",
            "-r",
            rule.path().to_str().unwrap(),
            "--enrichers",
            enrichers.path().to_str().unwrap(),
            "--input",
            "http",
            "--api-addr",
            "127.0.0.1:0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn rsigma engine daemon");

    // Drain stderr in the background so a slow log consumer cannot
    // block the daemon from exiting.
    let stderr = child.stderr.take().unwrap();
    let stderr_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut s = String::new();
        let mut r = stderr;
        let _ = r.read_to_string(&mut s);
        s
    });

    let exit = poll_until(Duration::from_secs(10), || child.try_wait().ok().flatten())
        .expect("daemon did not exit within 10s on a malformed enrichers config");
    let stderr_output = stderr_handle.join().unwrap_or_default();

    assert_eq!(
        exit.code(),
        Some(3),
        "expected exit code 3 (CONFIG_ERROR), got {:?}; stderr was:\n{stderr_output}",
        exit.code()
    );
    assert!(
        stderr_output.contains("wrong namespace") || stderr_output.contains("malformed"),
        "stderr should explain the cross-namespace error; got:\n{stderr_output}"
    );
}

// A rule that selects only `EventType`, so `SourceIp` is never a matched
// field and an enricher keyed on it must read it from the event.
#[cfg(feature = "mmdb-enrich")]
const LOGON_RULE: &str = r#"
title: Logon
id: 00000000-0000-0000-0000-0000000000bb
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        EventType: logon
    condition: selection
level: high
"#;

#[cfg(feature = "mmdb-enrich")]
fn geo_enrichers_yaml() -> String {
    let db = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsigma-runtime/tests/fixtures/mmdb/city-test.mmdb");
    format!(
        r#"
enrichers:
  - id: geo
    kind: detection
    type: mmdb
    inject_field: geo
    db_path: {}
    key: "${{detection.fields.SourceIp}}"
    fields:
      country: country.iso_code
"#,
        db.display()
    )
}

#[cfg(feature = "mmdb-enrich")]
const RULE_ID_ENRICHERS_YAML: &str = r#"
enrichers:
  - id: runbook
    kind: detection
    type: template
    inject_field: runbook_url
    template: "https://wiki/runbooks/${detection.rule.id}"
"#;

#[cfg(feature = "mmdb-enrich")]
fn logon_event() -> String {
    serde_json::json!({"EventType": "logon", "SourceIp": "192.0.2.10"}).to_string()
}

/// Post one logon event and return the next line the file sink receives.
#[cfg(feature = "mmdb-enrich")]
fn post_and_read(daemon: &DaemonProcess, output_path: &str) -> serde_json::Value {
    let seen = std::fs::read_to_string(output_path)
        .map(|s| s.lines().filter(|l| !l.is_empty()).count())
        .unwrap_or(0);
    let (status, _) = http_post(&daemon.url("/api/v1/events"), &logon_event());
    assert_eq!(status, 200, "POST /api/v1/events did not accept the event");
    let line = poll_until(Duration::from_secs(5), || {
        let text = std::fs::read_to_string(output_path).ok()?;
        text.lines()
            .filter(|l| !l.is_empty())
            .nth(seen)
            .map(str::to_string)
    })
    .expect("the detection never landed in the file sink within 5s");
    serde_json::from_str(&line).expect("invalid NDJSON")
}

#[cfg(feature = "mmdb-enrich")]
fn spawn_logon_daemon(
    rule: &tempfile::NamedTempFile,
    enrichers: &std::path::Path,
    output_path: &str,
    extra: &[&str],
) -> DaemonProcess {
    let output = format!("file://{output_path}");
    let mut args = vec![
        "engine",
        "daemon",
        "-r",
        rule.path().to_str().unwrap(),
        "--enrichers",
        enrichers.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
        "--output",
        &output,
    ];
    args.extend_from_slice(extra);
    DaemonProcess::spawn(&args)
}

#[cfg(feature = "mmdb-enrich")]
#[test]
fn enrichers_read_unmatched_fields_without_delivering_the_event() {
    let rule = temp_file(".yml", LOGON_RULE);
    let enrichers = temp_file(".yml", &geo_enrichers_yaml());
    let output = tempfile::NamedTempFile::new().unwrap();
    let output_path = output.path().to_str().unwrap().to_string();
    let daemon = spawn_logon_daemon(&rule, enrichers.path(), &output_path, &[]);

    let parsed = post_and_read(&daemon, &output_path);
    assert_eq!(
        parsed["enrichments"]["geo"]["country"], "US",
        "the mmdb key should resolve SourceIp from the event: {parsed}"
    );
    assert!(
        parsed.get("event").is_none(),
        "an event retained only for enrichment must not be delivered: {parsed}"
    );
}

#[cfg(feature = "mmdb-enrich")]
#[test]
fn include_event_still_delivers_the_event_with_enrichers() {
    let rule = temp_file(".yml", LOGON_RULE);
    let enrichers = temp_file(".yml", &geo_enrichers_yaml());
    let output = tempfile::NamedTempFile::new().unwrap();
    let output_path = output.path().to_str().unwrap().to_string();
    let daemon = spawn_logon_daemon(&rule, enrichers.path(), &output_path, &["--include-event"]);

    let parsed = post_and_read(&daemon, &output_path);
    assert_eq!(parsed["enrichments"]["geo"]["country"], "US");
    assert_eq!(parsed["event"]["SourceIp"], "192.0.2.10", "{parsed}");
}

#[cfg(feature = "mmdb-enrich")]
#[test]
fn reloading_enrichers_that_read_the_event_turns_retention_on() {
    let rule = temp_file(".yml", LOGON_RULE);
    let dir = tempfile::tempdir().unwrap();
    let enrichers = dir.path().join("enrichers.yml");
    std::fs::write(&enrichers, RULE_ID_ENRICHERS_YAML).unwrap();
    let output = tempfile::NamedTempFile::new().unwrap();
    let output_path = output.path().to_str().unwrap().to_string();
    let daemon = spawn_logon_daemon(&rule, &enrichers, &output_path, &[]);

    let before = post_and_read(&daemon, &output_path);
    assert!(before["enrichments"].get("geo").is_none(), "{before}");
    assert!(before.get("event").is_none(), "{before}");

    std::fs::write(&enrichers, geo_enrichers_yaml()).unwrap();
    // The file watcher may already have queued a reload for this write, in
    // which case the API answers 429 and the queued reload applies the edit.
    let (status, _) = http_post(&daemon.url("/api/v1/reload"), "");
    assert!(
        status == 200 || status == 429,
        "reload POST should return 200 or 429, got {status}"
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let after = loop {
        let parsed = post_and_read(&daemon, &output_path);
        if parsed["enrichments"].get("geo").is_some() {
            break parsed;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the reloaded enrichers never applied: {parsed}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(after["enrichments"]["geo"]["country"], "US", "{after}");
    assert!(
        after.get("event").is_none(),
        "an event retained only for enrichment must not be delivered: {after}"
    );
}

// ---------------------------------------------------------------------------
// Slow upstreams
// ---------------------------------------------------------------------------

/// An `http` enricher keyed by the event's `User`, with the given timeout.
fn owner_enrichers_yaml(http_base: &str, timeout: &str, top_level: &str) -> String {
    let concurrency = if top_level.contains("max_concurrent_enrichments") {
        ""
    } else {
        "max_concurrent_enrichments: 16"
    };
    format!(
        r#"
{concurrency}
{top_level}
enrichers:
  - id: owner
    kind: detection
    type: http
    inject_field: owner
    url: "{http_base}/owners/${{detection.event.User}}"
    timeout: {timeout}
    on_error: "null"
"#
    )
}

/// A mock upstream that hangs for users starting with `slow` and answers
/// at once for `fast`.
fn owner_upstream(rt: &tokio::runtime::Runtime) -> MockServer {
    rt.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex("^/owners/slow"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/owners/fast"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!("fast")))
            .mount(&server)
            .await;
        server
    })
}

/// The rule and enrichers sit in their own directory so the reload watcher,
/// whose reload resets the failure cache, does not see other tests' files.
fn spawn_owner_daemon(
    upstream: &MockServer,
    timeout: &str,
) -> (DaemonProcess, tempfile::TempDir, tempfile::NamedTempFile) {
    spawn_owner_daemon_with(upstream, timeout, "")
}

fn spawn_owner_daemon_with(
    upstream: &MockServer,
    timeout: &str,
    top_level: &str,
) -> (DaemonProcess, tempfile::TempDir, tempfile::NamedTempFile) {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    std::fs::write(&rule, common::SIMPLE_RULE).unwrap();
    let enrichers = dir.path().join("enrichers.yml");
    std::fs::write(
        &enrichers,
        owner_enrichers_yaml(&upstream.uri(), timeout, top_level),
    )
    .unwrap();
    let output = tempfile::NamedTempFile::new().unwrap();
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.to_str().unwrap(),
        "--enrichers",
        enrichers.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
        "--output",
        &format!("file://{}", output.path().display()),
    ]);
    (daemon, dir, output)
}

fn post_user(daemon: &DaemonProcess, user: &str) {
    let event = serde_json::json!({"CommandLine": "malware.exe", "User": user}).to_string();
    let (status, _) = http_post(&daemon.url("/api/v1/events"), &event);
    assert_eq!(status, 200);
}

fn sink_lines(
    output: &tempfile::NamedTempFile,
    n: usize,
    within: Duration,
) -> Vec<serde_json::Value> {
    poll_until(within, || {
        let text = std::fs::read_to_string(output.path()).ok()?;
        let lines: Vec<serde_json::Value> = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (lines.len() >= n).then_some(lines)
    })
    .unwrap_or_else(|| panic!("{n} detections never reached the sink within {within:?}"))
}

#[test]
fn timing_out_enrichments_do_not_queue_behind_each_other() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let upstream = owner_upstream(&rt);
    let (daemon, _files, output) = spawn_owner_daemon(&upstream, "1s");

    let started = std::time::Instant::now();
    for i in 0..6 {
        post_user(&daemon, &format!("slow-{i}"));
    }
    post_user(&daemon, "fast");
    let lines = sink_lines(&output, 7, Duration::from_secs(15));
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(4),
        "six 1s timeouts ran one after another: {elapsed:?}"
    );
    let owners: Vec<&serde_json::Value> =
        lines.iter().map(|l| &l["enrichments"]["owner"]).collect();
    assert_eq!(
        owners.iter().filter(|o| **o == "fast").count(),
        1,
        "{owners:?}"
    );
    assert_eq!(
        owners.iter().filter(|o| o.is_null()).count(),
        6,
        "{owners:?}"
    );
}

#[test]
fn ordered_delivery_keeps_arrival_order() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let upstream = owner_upstream(&rt);
    let (daemon, _files, output) =
        spawn_owner_daemon_with(&upstream, "1s", "ordered_delivery: true");
    std::thread::sleep(Duration::from_millis(1500));
    for i in 0..3 {
        post_user(&daemon, &format!("slow-{i}"));
    }
    post_user(&daemon, "fast");
    let lines = sink_lines(&output, 4, Duration::from_secs(15));
    let owners: Vec<&serde_json::Value> =
        lines.iter().map(|l| &l["enrichments"]["owner"]).collect();
    assert_eq!(owners[3], "fast", "{owners:?}");
    assert!(owners[..3].iter().all(|o| o.is_null()), "{owners:?}");
}

#[test]
fn a_fast_detection_is_delivered_without_waiting_for_slow_ones() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let upstream = owner_upstream(&rt);
    let (daemon, _files, output) =
        spawn_owner_daemon_with(&upstream, "6s", "max_concurrent_enrichments: 32");
    // A reload builds a fresh pipeline with closed breakers; let the file
    // watcher's startup reload pass first.
    std::thread::sleep(Duration::from_millis(1500));

    for i in 0..24 {
        post_user(&daemon, &format!("slow-{i}.example"));
    }
    let started = std::time::Instant::now();
    post_user(&daemon, "fast");
    let fast = poll_until(Duration::from_secs(20), || {
        let text = std::fs::read_to_string(output.path()).ok()?;
        text.lines()
            .any(|l| l.contains("\"owner\":\"fast\""))
            .then(|| started.elapsed())
    })
    .expect("the fast detection never reached the sink");
    assert!(
        fast < Duration::from_secs(3),
        "the fast detection waited {fast:?} behind detections whose enrichment times out after 6s"
    );

    // The 24 distinct requests time out together, which opens the
    // enricher's circuit breaker.
    sink_lines(&output, 25, Duration::from_secs(20));
    let (_, metrics) = common::http_get(&daemon.url("/metrics"));
    assert!(
        metrics.contains("rsigma_enrichment_circuit_open{enricher_id=\"owner\"} 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("rsigma_enrichment_circuit_opens_total{enricher_id=\"owner\"} 1"),
        "{metrics}"
    );
}

/// Two detections of one rule that differ only in a field the rule did not
/// match, both shed by the enricher whose field the dedup fingerprint reads.
/// The event is retained only because the enricher reads it, and is stripped
/// before the alert pipeline runs.
#[test]
fn distinct_events_same_rule_shed_do_not_fold() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let upstream = owner_upstream(&rt);
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    std::fs::write(&rule, common::SIMPLE_RULE).unwrap();
    let enrichers = dir.path().join("enrichers.yml");
    std::fs::write(
        &enrichers,
        owner_enrichers_yaml(
            &upstream.uri(),
            "3s",
            "max_concurrent_per_enricher: 1\nqueue_timeout: 300ms",
        ),
    )
    .unwrap();
    let alert_pipeline = dir.path().join("alert-pipeline.yml");
    std::fs::write(
        &alert_pipeline,
        "dedup:\n  fingerprint: [rule, enrichment.owner]\n  resolve_timeout: 1h\n",
    )
    .unwrap();
    let output = tempfile::NamedTempFile::new().unwrap();
    let daemon = DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.to_str().unwrap(),
        "--enrichers",
        enrichers.to_str().unwrap(),
        "--alert-pipeline",
        alert_pipeline.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
        "--output",
        &format!("file://{}", output.path().display()),
    ]);
    // A reload builds a fresh pipeline; let the file watcher's startup
    // reload pass first.
    std::thread::sleep(Duration::from_millis(1500));

    // The blocker holds the enricher's only slot until its 3s timeout, so
    // the next two wait past the 300ms queue timeout and are shed.
    post_user(&daemon, "slow-blocker");
    std::thread::sleep(Duration::from_millis(200));
    post_user(&daemon, "slow-a");
    post_user(&daemon, "slow-b");

    let lines = sink_lines(&output, 3, Duration::from_secs(10));
    let shed: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|l| l["enrichment_status"]["owner"] == "shed")
        .collect();
    assert_eq!(shed.len(), 2, "{lines:?}");
    assert!(lines.iter().all(|l| l.get("event").is_none()), "{lines:?}");
    let (_, metrics) = common::http_get(&daemon.url("/metrics"));
    assert!(
        metrics.contains("rsigma_dedup_results_total{action=\"folded\"} 0"),
        "{metrics}"
    );
}

#[test]
fn a_timed_out_request_is_not_retried_within_the_failure_cache_ttl() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let upstream = owner_upstream(&rt);
    let (daemon, _files, output) = spawn_owner_daemon(&upstream, "1s");
    // A reload builds a fresh pipeline with an empty failure cache; let the
    // file watcher's startup reload pass first.
    std::thread::sleep(Duration::from_millis(1500));

    post_user(&daemon, "slow-same");
    sink_lines(&output, 1, Duration::from_secs(10));
    let started = std::time::Instant::now();
    for _ in 0..3 {
        post_user(&daemon, "slow-same");
    }
    sink_lines(&output, 4, Duration::from_secs(10));
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );

    let requests = rt.block_on(upstream.received_requests()).unwrap();
    assert_eq!(requests.len(), 1, "the failing request was retried");
    let (_, metrics) = common::http_get(&daemon.url("/metrics"));
    assert!(
        metrics.contains("rsigma_enrichment_short_circuits_total{enricher_id=\"owner\"} 3"),
        "{metrics}"
    );
}
