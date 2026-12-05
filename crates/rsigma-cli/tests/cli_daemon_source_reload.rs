//! E2E tests for reloading `--source` declarations on a running daemon.

#![cfg(feature = "daemon")]

use crate::common;

use common::{
    DaemonProcess, http_get, http_post, poll_until, retry_reload, wait_for_detections,
    wait_for_status, write_source_file,
};
use std::path::Path;
use std::time::Duration;

const RULE: &str = r#"
title: Source Rule
id: 00000000-0000-0000-0000-0000000000c1
status: test
logsource:
    category: test
detection:
    selection:
        CommandLine|contains|expand: "%feed%"
    condition: selection
level: high
"#;

fn rule_yaml(field: &str, value: &str) -> String {
    format!(
        r#"
title: Source Rule
id: 00000000-0000-0000-0000-0000000000c1
status: test
logsource:
    category: test
detection:
    selection:
        {field}|contains: "{value}"
    condition: selection
level: high
"#
    )
}

fn pipeline_yaml(source_id: &str) -> String {
    format!(
        r#"
name: dynamic-test
priority: 10
vars:
  feed:
    - "${{source.{source_id}}}"
transformations:
  - type: value_placeholders
"#
    )
}

fn sources_yaml(entries: &[(&str, &Path)]) -> String {
    let mut out = String::from("sources:\n");
    for (id, path) in entries {
        out.push_str(&format!(
            "  - id: {id}\n    type: file\n    path: {}\n    format: json\n    refresh: on_demand\n    required: true\n    on_error: fail\n",
            path.display()
        ));
    }
    out
}

fn spawn_daemon(rule: &Path, pipeline: &Path, sources: &Path) -> DaemonProcess {
    DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.to_str().unwrap(),
        "-p",
        pipeline.to_str().unwrap(),
        "--source",
        sources.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
    ])
}

fn list_sources(daemon: &DaemonProcess) -> Vec<String> {
    let (_, body) = http_get(&daemon.url("/api/v1/sources"));
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    value["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["source_id"].as_str().unwrap().to_string())
        .collect()
}

fn metric_line(daemon: &DaemonProcess, needle: &str) -> Option<String> {
    let (_, body) = http_get(&daemon.url("/metrics"));
    body.lines()
        .find(|line| line.starts_with(needle))
        .map(str::to_string)
}

#[test]
fn adding_a_source_and_switching_the_pipeline_in_one_write_applies() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let pipeline = dir.path().join("pipeline.yml");
    let sources = dir.path().join("sources.yml");
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    write_source_file(&rule, RULE);
    write_source_file(&pipeline, &pipeline_yaml("feed"));
    write_source_file(&sources, &sources_yaml(&[("feed", &a)]));
    write_source_file(&a, r#"["198.51.100.7"]"#);
    write_source_file(&b, r#"["5.6.7.8"]"#);

    let daemon = spawn_daemon(&rule, &pipeline, &sources);
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"198.51.100.7"}"#,
        1,
        Duration::from_secs(10),
    );

    // Write the sources first, then the pipeline, and reload once.
    write_source_file(&sources, &sources_yaml(&[("feed", &a), ("feed2", &b)]));
    write_source_file(&pipeline, &pipeline_yaml("feed2"));
    retry_reload(&daemon);

    poll_until(Duration::from_secs(10), || {
        list_sources(&daemon)
            .contains(&"feed2".to_string())
            .then_some(())
    })
    .expect("feed2 is listed");
    let (status, _) = http_post(&daemon.url("/api/v1/sources/resolve/feed2"), "");
    assert_eq!(status, 200);
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"5.6.7.8"}"#,
        2,
        Duration::from_secs(10),
    );
}

#[test]
fn a_sources_file_change_alone_applies() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let pipeline = dir.path().join("pipeline.yml");
    let sources = dir.path().join("sources.yml");
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    write_source_file(&rule, RULE);
    write_source_file(&pipeline, &pipeline_yaml("feed"));
    write_source_file(&sources, &sources_yaml(&[("feed", &a)]));
    write_source_file(&a, r#"["198.51.100.7"]"#);
    write_source_file(&b, r#"["5.6.7.8"]"#);

    let daemon = spawn_daemon(&rule, &pipeline, &sources);
    write_source_file(&sources, &sources_yaml(&[("feed", &a), ("feed2", &b)]));

    poll_until(Duration::from_secs(10), || {
        list_sources(&daemon)
            .contains(&"feed2".to_string())
            .then_some(())
    })
    .expect("the file watcher applied the added source");
}

#[test]
fn removing_a_source_that_is_still_used_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let pipeline = dir.path().join("pipeline.yml");
    let sources = dir.path().join("sources.yml");
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    write_source_file(&rule, RULE);
    write_source_file(&pipeline, &pipeline_yaml("feed"));
    write_source_file(&sources, &sources_yaml(&[("feed", &a)]));
    write_source_file(&a, r#"["198.51.100.7"]"#);
    write_source_file(&b, r#"["5.6.7.8"]"#);

    let daemon = spawn_daemon(&rule, &pipeline, &sources);
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"198.51.100.7"}"#,
        1,
        Duration::from_secs(10),
    );

    write_source_file(&sources, &sources_yaml(&[("feed2", &b)]));
    retry_reload(&daemon);

    poll_until(Duration::from_secs(10), || {
        metric_line(&daemon, r#"rsigma_source_reloads_total{result="error"}"#)
            .filter(|line| line.ends_with(" 1"))
    })
    .expect("the rejected reload is counted");
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"198.51.100.7"}"#,
        2,
        Duration::from_secs(10),
    );
    let log = daemon.stderr_lines().join("\n");
    assert!(
        log.contains("Source reload rejected"),
        "the rejection is logged: {log}"
    );
}

#[test]
fn removing_a_source_after_the_pipeline_stopped_using_it_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let pipeline = dir.path().join("pipeline.yml");
    let sources = dir.path().join("sources.yml");
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    write_source_file(&rule, RULE);
    write_source_file(&pipeline, &pipeline_yaml("feed"));
    write_source_file(&sources, &sources_yaml(&[("feed", &a), ("feed2", &b)]));
    write_source_file(&a, r#"["198.51.100.7"]"#);
    write_source_file(&b, r#"["5.6.7.8"]"#);

    let daemon = spawn_daemon(&rule, &pipeline, &sources);
    let before = wait_for_status(&daemon, Duration::from_secs(10), |v| {
        v["dynamic_sources"]["total"].as_u64() == Some(2)
    });
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"198.51.100.7"}"#,
        1,
        Duration::from_secs(10),
    );

    write_source_file(&sources, &sources_yaml(&[("feed2", &b)]));
    write_source_file(&pipeline, &pipeline_yaml("feed2"));
    retry_reload(&daemon);
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"5.6.7.8"}"#,
        2,
        Duration::from_secs(10),
    );

    poll_until(Duration::from_secs(10), || {
        (!list_sources(&daemon).contains(&"feed".to_string())).then_some(())
    })
    .expect("feed is gone");
    assert!(
        metric_line(
            &daemon,
            r#"rsigma_source_last_resolved_timestamp{source_id="feed"}"#
        )
        .is_none(),
        "the removed source's series is gone"
    );
    wait_for_status(&daemon, Duration::from_secs(10), |v| {
        v["dynamic_sources"]["total"].as_u64() == Some(1)
    });
    assert_eq!(before["dynamic_sources"]["total"].as_u64(), Some(2));
}

#[test]
fn changing_a_sources_path_follows_the_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let pipeline = dir.path().join("pipeline.yml");
    let sources = dir.path().join("sources.yml");
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    write_source_file(&rule, RULE);
    write_source_file(&pipeline, &pipeline_yaml("feed"));
    write_source_file(&sources, &sources_yaml(&[("feed", &a)]));
    write_source_file(&a, r#"["198.51.100.7"]"#);
    write_source_file(&b, r#"["5.6.7.8"]"#);

    let daemon = spawn_daemon(&rule, &pipeline, &sources);
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"198.51.100.7"}"#,
        1,
        Duration::from_secs(10),
    );

    write_source_file(&sources, &sources_yaml(&[("feed", &b)]));
    retry_reload(&daemon);
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"5.6.7.8"}"#,
        2,
        Duration::from_secs(10),
    );
}

#[test]
fn a_broken_sources_file_is_rejected_while_a_rule_edit_applies() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let pipeline = dir.path().join("pipeline.yml");
    let sources = dir.path().join("sources.yml");
    let a = dir.path().join("a.json");
    write_source_file(&rule, RULE);
    write_source_file(&pipeline, &pipeline_yaml("feed"));
    write_source_file(&sources, &sources_yaml(&[("feed", &a)]));
    write_source_file(&a, r#"["198.51.100.7"]"#);

    let daemon = spawn_daemon(&rule, &pipeline, &sources);
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"198.51.100.7"}"#,
        1,
        Duration::from_secs(10),
    );

    write_source_file(&sources, "sources: [unclosed\n");
    write_source_file(&rule, &rule_yaml("Image", "evil.exe"));
    retry_reload(&daemon);

    poll_until(Duration::from_secs(10), || {
        metric_line(&daemon, r#"rsigma_source_reloads_total{result="error"}"#)
            .filter(|line| line.ends_with(" 1"))
    })
    .expect("the unreadable file is counted as an error");
    wait_for_detections(
        &daemon,
        r#"{"Image":"evil.exe"}"#,
        2,
        Duration::from_secs(10),
    );
}

#[test]
fn a_duplicate_source_id_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let pipeline = dir.path().join("pipeline.yml");
    let sources = dir.path().join("sources.yml");
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    write_source_file(&rule, RULE);
    write_source_file(&pipeline, &pipeline_yaml("feed"));
    write_source_file(&sources, &sources_yaml(&[("feed", &a)]));
    write_source_file(&a, r#"["198.51.100.7"]"#);
    write_source_file(&b, r#"["5.6.7.8"]"#);

    let daemon = spawn_daemon(&rule, &pipeline, &sources);
    write_source_file(&sources, &sources_yaml(&[("feed", &a), ("feed", &b)]));
    retry_reload(&daemon);

    poll_until(Duration::from_secs(10), || {
        metric_line(&daemon, r#"rsigma_source_reloads_total{result="error"}"#)
            .filter(|line| line.ends_with(" 1"))
    })
    .expect("the collision is counted as an error");
    wait_for_detections(
        &daemon,
        r#"{"CommandLine":"198.51.100.7"}"#,
        1,
        Duration::from_secs(10),
    );
}

const LOOKUP_RULE: &str = r#"
title: Lookup Rule
id: 00000000-0000-0000-0000-0000000000c2
status: test
logsource:
    category: test
detection:
    selection:
        SourceIp|contains: "10."
    condition: selection
level: high
"#;

const LOOKUP_ENRICHERS: &str = r#"
enrichers:
  - id: employee
    kind: detection
    type: lookup
    inject_field: employee
    source: feed
    extract: '."${detection.fields.SourceIp}"'
    extract_type: jq
    default: "unknown"
"#;

fn lookup_enrichers(source_id: &str) -> String {
    format!(
        r#"
enrichers:
  - id: employee
    kind: detection
    type: lookup
    inject_field: employee
    source: {source_id}
    extract: '."${{detection.fields.SourceIp}}"'
    extract_type: jq
    default: "unknown"
"#
    )
}

fn spawn_with_enrichers(
    rule: &Path,
    sources: &Path,
    enrichers: &Path,
    output: &Path,
) -> DaemonProcess {
    DaemonProcess::spawn(&[
        "engine",
        "daemon",
        "-r",
        rule.to_str().unwrap(),
        "--source",
        sources.to_str().unwrap(),
        "--enrichers",
        enrichers.to_str().unwrap(),
        "--input",
        "http",
        "--api-addr",
        "127.0.0.1:0",
        "--output",
        &format!("file://{}", output.display()),
    ])
}

fn enriched_lines(output: &Path, user: &str) -> usize {
    std::fs::read_to_string(output)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|value| value["enrichments"]["employee"]["user"] == user)
        .count()
}

fn wait_for_enrichment(daemon: &DaemonProcess, output: &Path, user: &str, target: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        http_post(&daemon.url("/api/v1/events"), r#"{"SourceIp":"10.0.0.5"}"#);
        std::thread::sleep(Duration::from_millis(100));
        if enriched_lines(output, user) >= target {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "enrichment {user} did not reach {target}"
        );
    }
}

#[test]
fn removing_a_source_a_lookup_enricher_uses_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let sources = dir.path().join("sources.yml");
    let enrichers = dir.path().join("enrichers.yml");
    let employees = dir.path().join("employees.json");
    let output = dir.path().join("detections.ndjson");
    write_source_file(&rule, LOOKUP_RULE);
    write_source_file(&sources, &sources_yaml(&[("feed", &employees)]));
    write_source_file(&enrichers, &lookup_enrichers("feed"));
    write_source_file(
        &employees,
        r#"{"10.0.0.5": {"user": "alice", "team": "Platform"}}"#,
    );

    let daemon = spawn_with_enrichers(&rule, &sources, &enrichers, &output);
    wait_for_enrichment(&daemon, &output, "alice", 1);

    write_source_file(
        &sources,
        "sources: []
",
    );
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        metric_line(&daemon, r#"rsigma_source_reloads_total{result="error"}"#)
            .filter(|line| line.ends_with(" 1"))
    })
    .expect("the removal is rejected");
    wait_for_enrichment(&daemon, &output, "alice", 2);

    let log = daemon.stderr_lines().join(
        "
",
    );
    assert!(
        log.contains("still used by lookup enricher"),
        "the rejection names the enricher: {log}"
    );
}

#[test]
fn removing_a_source_and_its_lookup_enricher_in_one_write_applies() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let sources = dir.path().join("sources.yml");
    let enrichers = dir.path().join("enrichers.yml");
    let employees = dir.path().join("employees.json");
    let output = dir.path().join("detections.ndjson");
    write_source_file(&rule, LOOKUP_RULE);
    write_source_file(&sources, &sources_yaml(&[("feed", &employees)]));
    write_source_file(&enrichers, &lookup_enrichers("feed"));
    write_source_file(
        &employees,
        r#"{"10.0.0.5": {"user": "alice", "team": "Platform"}}"#,
    );

    let daemon = spawn_with_enrichers(&rule, &sources, &enrichers, &output);
    wait_for_enrichment(&daemon, &output, "alice", 1);

    write_source_file(
        &sources,
        "sources: []
",
    );
    write_source_file(
        &enrichers,
        "enrichers: []
",
    );
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        (!list_sources(&daemon).contains(&"feed".to_string())).then_some(())
    })
    .expect("the source and its enricher are removed together");
    assert_eq!(
        metric_line(&daemon, r#"rsigma_source_reloads_total{result="error"}"#).and_then(|line| {
            line.rsplit(' ')
                .next()
                .and_then(|value| value.parse::<u64>().ok())
        }),
        Some(0),
        "the removal is not rejected"
    );
}

#[test]
fn an_enrichers_reload_naming_an_undeclared_source_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let sources = dir.path().join("sources.yml");
    let enrichers = dir.path().join("enrichers.yml");
    let employees = dir.path().join("employees.json");
    let output = dir.path().join("detections.ndjson");
    write_source_file(&rule, LOOKUP_RULE);
    write_source_file(&sources, &sources_yaml(&[("feed", &employees)]));
    write_source_file(&enrichers, &lookup_enrichers("feed"));
    write_source_file(
        &employees,
        r#"{"10.0.0.5": {"user": "alice", "team": "Platform"}}"#,
    );

    let daemon = spawn_with_enrichers(&rule, &sources, &enrichers, &output);
    wait_for_enrichment(&daemon, &output, "alice", 1);

    write_source_file(&enrichers, &lookup_enrichers("missing"));
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        metric_line(&daemon, "rsigma_reloads_failed_total")
            .and_then(|line| {
                line.rsplit(' ')
                    .next()
                    .and_then(|value| value.parse::<u64>().ok())
            })
            .filter(|value| *value >= 1)
    })
    .expect("the enrichers reload is rejected");
    wait_for_enrichment(&daemon, &output, "alice", 2);

    let log = daemon.stderr_lines().join(
        "
",
    );
    assert!(
        log.contains("lookup enricher names an undeclared source"),
        "the rejection is logged: {log}"
    );
}

#[test]
fn adding_a_source_used_by_a_lookup_enricher_makes_it_appear() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("rule.yml");
    let sources = dir.path().join("sources.yml");
    let enrichers = dir.path().join("enrichers.yml");
    let employees = dir.path().join("employees.json");
    let output = dir.path().join("detections.ndjson");
    write_source_file(&rule, LOOKUP_RULE);
    write_source_file(&sources, "sources: []\n");
    write_source_file(&enrichers, LOOKUP_ENRICHERS);
    write_source_file(
        &employees,
        r#"{"10.0.0.5": {"user": "alice", "team": "Platform"}}"#,
    );

    let daemon = spawn_with_enrichers(&rule, &sources, &enrichers, &output);
    let log = daemon.stderr_lines().join("\n");
    assert!(
        log.contains("lookup enricher names a source that is not declared"),
        "startup warns about the undeclared lookup source: {log}"
    );

    write_source_file(&sources, &sources_yaml(&[("feed", &employees)]));
    retry_reload(&daemon);
    poll_until(Duration::from_secs(10), || {
        list_sources(&daemon)
            .contains(&"feed".to_string())
            .then_some(())
    })
    .expect("feed is declared");

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        http_post(&daemon.url("/api/v1/events"), r#"{"SourceIp":"10.0.0.5"}"#);
        std::thread::sleep(Duration::from_millis(100));
        let text = std::fs::read_to_string(&output).unwrap_or_default();
        if text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .any(|value| value["enrichments"]["employee"]["user"] == "alice")
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the lookup enrichment did not appear: {text}"
        );
    }
}
