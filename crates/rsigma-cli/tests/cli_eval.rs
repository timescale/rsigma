//! Integration tests for the eval subcommand (detection, pipeline,
//! jq/jsonpath, correlation, filter, timestamp) and CLI edge cases.

use crate::common;

use common::{PIPELINE_YAML, SIMPLE_RULE, assert_golden, rsigma, temp_file};
use predicates::prelude::*;

/// Multi-document YAML: a detection rule + an event_count correlation.
const CORRELATION_RULES: &str = r#"
title: Detection
id: 00000000-0000-0000-0000-000000000010
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        EventType: login_failure
    condition: selection
level: low
---
title: Brute Force
correlation:
    type: event_count
    rules:
        - 00000000-0000-0000-0000-000000000010
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 3
level: high
"#;

const FILTER_RULES: &str = r#"
title: Base Rule
id: 00000000-0000-0000-0000-000000000020
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        TargetFilename|endswith: ".exe"
    condition: selection
level: medium
---
title: Filter FP
logsource:
    category: test
    product: test
filter:
    rules:
        - 00000000-0000-0000-0000-000000000020
    selection:
        TargetFilename|endswith: "\\trusted.exe"
    condition: not selection
"#;

// ---------------------------------------------------------------------------
// eval subcommand — detection-only
// ---------------------------------------------------------------------------

#[test]
fn eval_single_event_match() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine": "download malware.exe"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test Rule"));
}

#[test]
fn eval_bloom_prefilter_flag_is_accepted() {
    // Smoke test: --bloom-prefilter must be accepted and produce the same
    // match output as the default path. Bloom is purely an optimization;
    // results must be identical.
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--bloom-prefilter",
            "--event",
            r#"{"CommandLine": "download malware.exe"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test Rule"));
}

#[test]
fn eval_match_detail_full_emits_matcher_and_pattern() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--match-detail",
            "full",
            "--event",
            r#"{"CommandLine": "malware"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""matcher":"contains""#))
        .stdout(predicate::str::contains(r#""pattern":"malware""#));
}

#[test]
fn eval_match_detail_off_is_default_shape() {
    // Without --match-detail (or with off), the enrichment keys must not
    // appear, preserving the historical wire shape.
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine": "malware"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("CommandLine"))
        .stdout(predicate::str::contains(r#""matcher""#).not());
}

#[test]
fn eval_bloom_prefilter_with_max_bytes() {
    // --bloom-max-bytes pairs with --bloom-prefilter; both must be accepted.
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--bloom-prefilter",
            "--bloom-max-bytes",
            "131072", // 128 KB
            "--event",
            r#"{"CommandLine": "download malware.exe"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test Rule"));
}

#[test]
fn eval_bloom_prefilter_rejects_non_matching_event() {
    // Pure-digit event cannot share trigrams with the alphabetical needles
    // in the test rule. Bloom rejects, --bloom-prefilter must produce
    // identical (no-match) output.
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--bloom-prefilter",
            "--event",
            r#"{"CommandLine": "0123456789"}"#,
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("No matches"));
}

#[test]
fn eval_single_event_no_match() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine": "notepad.exe"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("No matches"));
}

#[test]
fn eval_invalid_json_event() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            "{not valid json}",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Invalid JSON"));
}

#[test]
fn eval_ndjson_stdin() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let events = r#"{"CommandLine": "run malware.exe"}
{"CommandLine": "notepad.exe"}
{"CommandLine": "inject malware payload"}
"#;
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(events)
        .assert()
        .success()
        .stderr(predicate::str::contains("2 matches"));
}

#[test]
fn eval_ndjson_skips_blank_lines() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let events = r#"{"CommandLine": "malware"}

{"CommandLine": "clean"}

"#;
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(events)
        .assert()
        .success()
        .stderr(predicate::str::contains("Processed"));
}

#[test]
fn eval_stdin_evaluates_the_lines_around_invalid_utf8() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(
            b"{\"CommandLine\": \"run malware.exe\"}\n{\"x\": \"\xff\"}\n{\"CommandLine\": \"malware again\"}\n"
                .to_vec(),
        )
        .assert()
        .success()
        .stderr(predicate::str::contains("Processed 3 events"))
        .stderr(predicate::str::contains("2 matches"))
        .stderr(predicate::str::contains("Line 2 is not valid UTF-8"));
}

#[test]
fn eval_stdin_skips_an_over_long_line() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let mut input = b"{\"CommandLine\": \"run malware.exe\"}\n".to_vec();
    input.extend(std::iter::repeat_n(b'x', 2 * 1024 * 1024));
    input.extend_from_slice(b"\n{\"CommandLine\": \"malware again\"}\n");
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(input)
        .assert()
        .success()
        .stderr(predicate::str::contains("Skipping line 2: longer than"))
        .stderr(predicate::str::contains("2 matches"));
}

#[cfg(unix)]
#[test]
fn eval_stdin_stops_on_a_read_error() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dir = tempfile::TempDir::new().unwrap();
    let output = std::process::Command::new(common::rsigma_bin())
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .stdin(std::fs::File::open(dir.path()).unwrap())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Error reading input after line 0"),
        "a read error must end the stream, got: {stderr}"
    );
    assert_eq!(stderr.matches("Error reading input").count(), 1, "{stderr}");
}

#[test]
fn eval_at_file_single_event() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let events = temp_file(".json", r#"{"CommandLine": "download malware.exe"}"#);
    let at_path = format!("@{}", events.path().to_str().unwrap());
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            &at_path,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test Rule"))
        .stderr(predicate::str::contains("1 events"));
}

#[test]
fn eval_at_file_ndjson() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let events = temp_file(
        ".ndjson",
        r#"{"CommandLine": "run malware.exe"}
{"CommandLine": "notepad.exe"}
{"CommandLine": "inject malware payload"}
"#,
    );
    let at_path = format!("@{}", events.path().to_str().unwrap());
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            &at_path,
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("2 matches"));
}

#[test]
fn eval_at_file_not_found() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            "@/tmp/nonexistent_rsigma_events.json",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Event file not found"));
}

#[test]
fn eval_pretty_output() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine": "malware"}"#,
            "--pretty",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("  "));
}

#[test]
fn eval_include_event() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine": "malware"}"#,
            "--include-event",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("CommandLine"));
}

// ---------------------------------------------------------------------------
// eval subcommand — with pipeline
// ---------------------------------------------------------------------------

#[test]
fn eval_with_pipeline() {
    let pipeline = temp_file(".yml", PIPELINE_YAML);
    let rule = temp_file(".yml", SIMPLE_RULE);

    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "-p",
            pipeline.path().to_str().unwrap(),
            "--event",
            r#"{"process.command_line": "malware"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test Rule"));
}

// ---------------------------------------------------------------------------
// eval subcommand — jq / jsonpath filters
// ---------------------------------------------------------------------------

#[test]
fn eval_jq_filter() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let event = r#"{"wrapper": {"CommandLine": "malware"}}"#;
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            event,
            "--jq",
            ".wrapper",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test Rule"));
}

#[test]
fn eval_jq_filter_cannot_read_the_environment() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    for filter in ["env", "env.HOME", "{CommandLine: env.HOME}"] {
        rsigma()
            .args([
                "engine",
                "eval",
                "--rules",
                rule.path().to_str().unwrap(),
                "--event",
                "{}",
                "--jq",
                filter,
            ])
            .assert()
            .code(3)
            .stderr(predicate::str::contains("jq compilation errors"));
    }
}

#[test]
fn eval_jq_filter_cannot_halt_the_process() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    for filter in [
        "halt",
        "halt_error",
        "halt_error(0)",
        "if .CommandLine == \"stop\" then halt else . end",
    ] {
        rsigma()
            .args([
                "engine",
                "eval",
                "--rules",
                rule.path().to_str().unwrap(),
                "--event",
                r#"{"CommandLine": "stop"}"#,
                "--jq",
                filter,
            ])
            .assert()
            .code(3)
            .stderr(predicate::str::contains("jq compilation errors"));
    }
}

#[test]
fn eval_jsonpath_filter() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let event = r#"{"data": {"CommandLine": "malware"}}"#;
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            event,
            "--jsonpath",
            "$.data",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test Rule"));
}

#[test]
fn eval_jq_and_jsonpath_conflict() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            "{}",
            "--jq",
            ".",
            "--jsonpath",
            "$",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));
}

// ---------------------------------------------------------------------------
// eval subcommand — correlation
// ---------------------------------------------------------------------------

#[test]
fn eval_correlation_fires() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:03Z"}
"#;
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(events)
        .assert()
        .success()
        .stderr(predicate::str::contains("correlation"))
        .stdout(predicate::str::contains("Brute Force"));
}

#[test]
fn eval_correlation_below_threshold() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
"#;
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(events)
        .assert()
        .success()
        .stderr(predicate::str::contains("0 correlation"));
}

#[test]
fn eval_correlation_with_suppress() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:03Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:04Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:05Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:06Z"}
"#;
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--suppress",
            "5m",
        ])
        .write_stdin(events)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let stdout_str = String::from_utf8(output).unwrap();
    let brute_force_count = stdout_str.matches("Brute Force").count();
    assert_eq!(
        brute_force_count, 1,
        "expected 1 correlation alert with suppress, got {brute_force_count}"
    );
}

#[test]
fn eval_correlation_skips_far_future_events() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "9999-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:03Z"}
"#;
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(events)
        .assert()
        .success()
        .stderr(predicate::str::contains("0 correlation"));

    let current = events.replace("9999-01-01", "2025-01-01");
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--max-future-skew",
            "1h",
        ])
        .write_stdin(current)
        .assert()
        .success()
        .stdout(predicate::str::contains("Brute Force"));
}

#[test]
fn eval_rejects_an_invalid_max_future_skew() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--max-future-skew",
            "soon",
        ])
        .write_stdin("")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Invalid max-future-skew duration"));
}

#[test]
fn eval_correlation_action_reset() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:03Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:04Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:05Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:06Z"}
"#;
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--action",
            "reset",
        ])
        .write_stdin(events)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let stdout_str = String::from_utf8(output).unwrap();
    let brute_force_count = stdout_str.matches("Brute Force").count();
    assert_eq!(
        brute_force_count, 2,
        "expected 2 correlation alerts with reset action, got {brute_force_count}"
    );
}

#[test]
fn eval_suppresses_referenced_rule_output_by_default() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:03Z"}
"#;
    rsigma()
        .args(["engine", "eval", "--rules", rule.path().to_str().unwrap()])
        .write_stdin(events)
        .assert()
        .success()
        .stdout(predicate::str::contains("Brute Force"))
        .stdout(predicate::str::contains("\"rule_title\":\"Detection\"").not());
}

#[test]
fn eval_no_detections_flag() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:03Z"}
"#;
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--no-detections",
        ])
        .write_stdin(events)
        .assert()
        .success()
        .stderr(predicate::str::contains("--no-detections is deprecated"))
        .get_output()
        .stdout
        .clone();

    let stdout_str = String::from_utf8(output).unwrap();
    assert!(
        stdout_str.contains("Brute Force"),
        "correlation should still fire"
    );
    assert!(
        !stdout_str.contains("\"rule_title\":\"Detection\""),
        "detection-level output should be suppressed"
    );
}

#[test]
fn eval_emit_detections_flag_restores_referenced_rule_output() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
"#;
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--emit-detections",
        ])
        .write_stdin(events)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"rule_title\":\"Detection\""));
}

// ---------------------------------------------------------------------------
// eval subcommand — filter rules
// ---------------------------------------------------------------------------

#[test]
fn eval_filter_excludes_match() {
    let rule = temp_file(".yml", FILTER_RULES);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"TargetFilename": "C:\\Windows\\trusted.exe"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("No matches"));
}

#[test]
fn eval_filter_allows_match() {
    let rule = temp_file(".yml", FILTER_RULES);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"TargetFilename": "C:\\Users\\evil.exe"}"#,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Base Rule"));
}

// ---------------------------------------------------------------------------
// eval subcommand — timestamp fields
// ---------------------------------------------------------------------------

#[test]
fn eval_custom_timestamp_field() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let events = r#"{"EventType": "login_failure", "User": "admin", "my_ts": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "my_ts": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "my_ts": "2025-01-01T00:00:03Z"}
"#;
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--timestamp-field",
            "my_ts",
        ])
        .write_stdin(events)
        .assert()
        .success()
        .stdout(predicate::str::contains("Brute Force"));
}

// ---------------------------------------------------------------------------
// eval subcommand — input formats
// ---------------------------------------------------------------------------

#[test]
fn eval_syslog_input_format() {
    let syslog_rule = temp_file(
        ".yml",
        r#"
title: Sudo Usage
id: 00000000-0000-0000-0000-000000000099
status: test
logsource:
    product: linux
    service: auth
detection:
    keywords:
        - 'sudo'
    condition: keywords
level: low
"#,
    );
    let events = "<38>Apr 25 14:30:00 web01 sudo: admin : TTY=pts/0 ; COMMAND=/bin/bash\n";
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            syslog_rule.path().to_str().unwrap(),
            "--input-format",
            "syslog",
        ])
        .write_stdin(events)
        .output()
        .unwrap();
    assert!(output.status.success());
    insta::assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"{"rule_title":"Sudo Usage","rule_id":"00000000-0000-0000-0000-000000000099","level":"low","tags":[],"matched_selections":["keywords"],"matched_fields":[]}"#);
}

#[test]
fn eval_plain_input_format() {
    let plain_rule = temp_file(
        ".yml",
        r#"
title: Error Detected
id: 00000000-0000-0000-0000-000000000097
status: test
logsource:
    category: application
detection:
    keywords:
        - 'CRITICAL ERROR'
    condition: keywords
level: high
"#,
    );
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            plain_rule.path().to_str().unwrap(),
            "--input-format",
            "plain",
        ])
        .write_stdin("CRITICAL ERROR in module X\n")
        .output()
        .unwrap();
    assert!(output.status.success());
    insta::assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"{"rule_title":"Error Detected","rule_id":"00000000-0000-0000-0000-000000000097","level":"high","tags":[],"matched_selections":["keywords"],"matched_fields":[]}"#);
}

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

#[test]
fn no_subcommand_shows_help() {
    rsigma()
        .assert()
        .failure()
        .stderr(predicate::str::contains("Usage"));
}

#[test]
fn eval_missing_rules_arg() {
    rsigma()
        .args(["engine", "eval", "--event", "{}"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--rules"));
}

#[test]
fn eval_nonexistent_rules_path() {
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            "/tmp/nonexistent_rsigma_rules.yml",
            "--event",
            "{}",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Error"));
}

#[test]
fn version_flag() {
    rsigma()
        .args(["--version"])
        .assert()
        .success()
        .stdout(predicate::str::contains("rsigma"))
        .stdout(predicate::str::contains("features:"))
        .stdout(predicate::str::contains("rsigma rsigma").not());
}

#[test]
fn help_flag() {
    rsigma()
        .args(["--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Parse, validate, and evaluate"))
        .stdout(predicate::str::contains("--features"))
        .stdout(predicate::str::contains("Compiled-in features:"));
}

#[test]
fn features_flag_prints_sorted_compiled_in_features() {
    let output = rsigma().args(["--features"]).output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().filter(|line| !line.is_empty()).collect();
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    assert_eq!(lines, sorted);
    for name in &lines {
        assert!(
            name.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "unexpected feature name {name}"
        );
    }
    #[cfg(feature = "daemon")]
    assert!(lines.contains(&"daemon"));
    #[cfg(feature = "mcp")]
    assert!(lines.contains(&"mcp"));
}

// ---------------------------------------------------------------------------
// eval subcommand — field observability (--observe-fields)
// ---------------------------------------------------------------------------

/// Helper: run `engine eval` with `--observe-fields --observe-fields-report
/// <path>` against an inline event, and return the parsed report JSON.
fn run_eval_with_observation(
    rule_yaml: &str,
    event_json: &str,
    extra_flags: &[&str],
) -> serde_json::Value {
    let rule = temp_file(".yml", rule_yaml);
    let report_file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    let mut args: Vec<&str> = vec![
        "engine",
        "eval",
        "--rules",
        rule.path().to_str().unwrap(),
        "--event",
        event_json,
        "--observe-fields",
        "--observe-fields-report",
        report_file.path().to_str().unwrap(),
    ];
    args.extend_from_slice(extra_flags);
    rsigma().args(&args).assert().success();
    let body = std::fs::read_to_string(report_file.path()).unwrap();
    serde_json::from_str(&body).expect("report file should be valid JSON")
}

#[test]
fn observe_fields_emits_full_report_to_file() {
    let report = run_eval_with_observation(
        SIMPLE_RULE,
        r#"{"CommandLine":"malware","User":"alice","src_ip":"10.0.0.1"}"#,
        &[],
    );
    let summary = &report["summary"];
    assert_eq!(summary["events_observed"].as_u64().unwrap(), 1);
    assert_eq!(summary["unique_keys_observed"].as_u64().unwrap(), 3);
    assert_eq!(summary["overflow_dropped"].as_u64().unwrap(), 0);
    assert!(summary["rule_fields_loaded"].as_u64().unwrap() >= 1);
    assert_eq!(summary["intersection_count"].as_u64().unwrap(), 1); // CommandLine
    assert_eq!(summary["unknown_count"].as_u64().unwrap(), 2); // User + src_ip
}

#[test]
fn observe_fields_unknown_lists_event_fields_no_rule_references() {
    let report = run_eval_with_observation(
        SIMPLE_RULE,
        r#"{"CommandLine":"malware","User":"alice","src_ip":"10.0.0.1"}"#,
        &[],
    );
    let names: Vec<&str> = report["unknown"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["field"].as_str())
        .collect();
    assert!(names.contains(&"User"));
    assert!(names.contains(&"src_ip"));
    assert!(!names.contains(&"CommandLine"));
}

#[test]
fn observe_fields_missing_lists_rule_fields_never_observed() {
    // No CommandLine in the event => rule's CommandLine field is "missing".
    let report = run_eval_with_observation(SIMPLE_RULE, r#"{"User":"alice"}"#, &[]);
    let items = report["missing"].as_array().unwrap();
    let cmd_entry = items
        .iter()
        .find(|e| e["field"] == "CommandLine")
        .expect("CommandLine should be flagged missing");
    assert!(cmd_entry["rule_count"].as_u64().unwrap() >= 1);
    let sources: Vec<&str> = cmd_entry["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert!(sources.contains(&"detection"));
}

#[test]
fn observe_fields_max_keys_caps_distinct_fields() {
    let report = run_eval_with_observation(
        SIMPLE_RULE,
        r#"{"a":1,"b":2,"c":3,"d":4,"e":5}"#,
        &["--observe-fields-max-keys", "2"],
    );
    let summary = &report["summary"];
    assert_eq!(summary["unique_keys_observed"].as_u64().unwrap(), 2);
    assert_eq!(summary["overflow_dropped"].as_u64().unwrap(), 3);
    assert_eq!(summary["max_keys"].as_u64().unwrap(), 2);
}

#[test]
fn observe_fields_writes_to_stderr_when_no_report_path() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine":"malware","extra":"hello"}"#,
            "--observe-fields",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The report is JSON on stderr; check for stable summary fields.
    assert!(stderr.contains("\"events_observed\""));
    assert!(stderr.contains("\"unknown\""));
    assert!(stderr.contains("\"missing\""));
    // And detections stay on stdout (rule fires on the matching event).
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Test Rule"));
}

#[test]
fn observe_fields_report_without_observe_flag_is_rejected() {
    // clap `requires` should refuse `--observe-fields-report` when
    // `--observe-fields` is not also supplied, so a typo at the CLI
    // surface fails fast instead of silently producing no report.
    let rule = temp_file(".yml", SIMPLE_RULE);
    let report_file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine":"malware"}"#,
            "--observe-fields-report",
            report_file.path().to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--observe-fields"));
}

#[test]
fn observe_fields_max_keys_zero_is_rejected() {
    // NonZeroUsize value parser refuses 0; otherwise every observation
    // would count as overflow with no useful tracking.
    let rule = temp_file(".yml", SIMPLE_RULE);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine":"malware"}"#,
            "--observe-fields",
            "--observe-fields-max-keys",
            "0",
        ])
        .assert()
        .failure();
}

#[test]
fn observe_fields_off_by_default_emits_no_report() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            r#"{"CommandLine":"malware","extra":"hello"}"#,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("\"events_observed\""));
    assert!(!stderr.contains("\"unknown\""));
}

/// Run `engine eval` over the chained-correlation fixtures with `extra` flags
/// and return stdout.
fn eval_chained_events(extra: &[&str]) -> String {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chained_events");
    let output = rsigma()
        .current_dir(fixtures)
        .args(["engine", "eval", "-r", "rules.yml", "-e", "@events.ndjson"])
        .args(extra)
        .output()
        .expect("run rsigma");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn eval_chained_correlation_carries_child_events_in_full_mode() {
    let text = eval_chained_events(&["--correlation-event-mode", "full"]);
    assert_golden("eval_chained_events/full.ndjson", &text);
}

#[test]
fn eval_chained_correlation_carries_capped_refs() {
    let text = eval_chained_events(&[
        "--correlation-event-mode",
        "refs",
        "--max-correlation-events",
        "2",
    ]);
    assert_golden("eval_chained_events/refs.ndjson", &text);
}

#[test]
fn eval_chained_correlation_with_every_hop_emitted() {
    let text = eval_chained_events(&["--correlation-event-mode", "full", "--emit-detections"]);
    assert_golden("eval_chained_events/emit_all.ndjson", &text);
}

#[test]
fn eval_chained_correlation_without_event_mode_has_no_events() {
    let text = eval_chained_events(&[]);
    assert!(text.contains("Repeated brute force bursts"), "{text}");
    assert!(!text.contains("\"events\""), "{text}");
    assert!(!text.contains("\"event_sources\""), "{text}");
}

// ---------------------------------------------------------------------------
// eval subcommand - absence correlations
// ---------------------------------------------------------------------------

const ABSENCE_RULES: &str = r#"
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
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and not mfa-rule
"#;

const DEADMAN_RULES: &str = r#"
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
"#;

fn eval_absence_stdin(rules: &str, events: &str) -> String {
    let rule = temp_file(".yml", rules);
    let output = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--output-format",
            "ndjson",
        ])
        .write_stdin(events)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(output).unwrap()
}

#[test]
fn eval_absence_fires_at_the_end_of_input_with_event_time() {
    let events = r#"{"EventType": "login", "User": "alice", "@timestamp": 1735689600}
"#;
    let first = eval_absence_stdin(ABSENCE_RULES, events);
    assert!(first.contains("Login without MFA"), "{first}");
    assert!(first.contains("\"missing\":[\"mfa-rule\"]"), "{first}");
    assert!(first.contains("\"deadline\":1735689900"), "{first}");
    let second = eval_absence_stdin(ABSENCE_RULES, events);
    assert_eq!(first, second, "absence output must be deterministic");
}

#[test]
fn eval_deadman_fires_for_a_host_that_went_silent_mid_file() {
    let events = r#"{"EventType": "heartbeat", "Host": "h1", "@timestamp": 1000}
{"EventType": "heartbeat", "Host": "h2", "@timestamp": 2000}
"#;
    let output = eval_absence_stdin(DEADMAN_RULES, events);
    assert!(
        output.contains("Host stopped sending heartbeats"),
        "{output}"
    );
    assert!(output.contains("\"h1\""), "{output}");
    assert!(!output.contains("\"h2\""), "{output}");
}

#[test]
fn eval_deadman_does_not_fire_for_a_host_alive_at_the_end() {
    let events = r#"{"EventType": "heartbeat", "Host": "h1", "@timestamp": 1000}
{"EventType": "heartbeat", "Host": "h1", "@timestamp": 1500}
"#;
    let output = eval_absence_stdin(DEADMAN_RULES, events);
    assert!(
        !output.contains("Host stopped sending heartbeats"),
        "{output}"
    );
}

#[test]
fn eval_refuses_an_absence_cap_above_the_state_cap() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--max-state-entries",
            "1000",
            "--max-absence-entries",
            "1001",
        ])
        .write_stdin("{}\n")
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "max_absence_entries (1001) must not be larger than max_state_entries (1000)",
        ));
}

fn eval_stdin_with(rules: &str, events: &str, extra: &[&str]) -> String {
    let rule = temp_file(".yml", rules);
    let mut args = vec![
        "engine",
        "eval",
        "--rules",
        rule.path().to_str().unwrap(),
        "--output-format",
        "ndjson",
    ];
    args.extend_from_slice(extra);
    let output = rsigma()
        .args(&args)
        .write_stdin(events)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(output).unwrap()
}

#[test]
fn eval_late_negated_event_retracts_the_fired_alert() {
    let events = r#"{"EventType": "login", "User": "alice", "@timestamp": 1000}
{"EventType": "login", "User": "bob", "@timestamp": 2000}
{"EventType": "mfa", "User": "alice", "@timestamp": 1100}
"#;
    let without = eval_stdin_with(ABSENCE_RULES, events, &[]);
    assert!(!without.contains("\"status\":\"retracted\""), "{without}");

    let output = eval_stdin_with(ABSENCE_RULES, events, &["--absence-retract", "1h"]);
    let retractions: Vec<&str> = output
        .lines()
        .filter(|line| line.contains("\"status\":\"retracted\""))
        .collect();
    assert_eq!(retractions.len(), 1, "{output}");
    assert!(retractions[0].contains("\"alice\""), "{output}");
    assert!(retractions[0].contains("\"deadline\":1300"), "{output}");
}

const SPLIT_SOURCE_ABSENCE_RULES: &str = r#"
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
    product: idp
    category: mfa
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and not mfa-rule
"#;

#[test]
fn eval_max_lag_holds_a_backlog_obligation_until_its_source_catches_up() {
    // The MFA source lags the login source: alice's login arrives after the
    // clock passed her deadline, and her MFA follows later in the backlog.
    // Without a max lag, the late login fires at once.
    let events = r#"{"EventType": "login", "User": "bob", "@timestamp": 5000}
{"EventType": "login", "User": "alice", "@timestamp": 1000}
{"EventType": "mfa", "User": "alice", "@timestamp": 1030}
{"EventType": "mfa", "User": "bob", "@timestamp": 5010}
"#;
    let immediate = eval_stdin_with(SPLIT_SOURCE_ABSENCE_RULES, events, &[]);
    assert!(immediate.contains("\"alice\""), "{immediate}");

    let args = ["--absence-max-lag", "2h"];
    let held = eval_stdin_with(SPLIT_SOURCE_ABSENCE_RULES, events, &args);
    assert!(!held.contains("Login without MFA"), "{held}");
    let again = eval_stdin_with(SPLIT_SOURCE_ABSENCE_RULES, events, &args);
    assert_eq!(held, again, "max lag output must be deterministic");
}

#[test]
fn eval_reorder_window_orders_a_shuffled_absence_file() {
    // Alice's MFA is delivered after a later event moved the clock past her
    // deadline, so without reordering her login fires first.
    let events = r#"{"EventType": "login", "User": "alice", "@timestamp": 1000}
{"EventType": "login", "User": "bob", "@timestamp": 1320}
{"EventType": "mfa", "User": "alice", "@timestamp": 1100}
{"EventType": "mfa", "User": "bob", "@timestamp": 1330}
"#;
    let immediate = eval_stdin_with(ABSENCE_RULES, events, &[]);
    assert!(immediate.contains("\"alice\""), "{immediate}");

    let reordered = eval_stdin_with(ABSENCE_RULES, events, &["--reorder-window", "10m"]);
    assert!(!reordered.contains("Login without MFA"), "{reordered}");
}

#[test]
fn eval_rejects_an_invalid_reorder_window() {
    let rule = temp_file(".yml", ABSENCE_RULES);
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--reorder-window",
            "soon",
        ])
        .write_stdin("{}\n")
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "Invalid --reorder-window duration",
        ));
}

const THRESHOLD_RULES: &str = r#"
title: Failure
id: failure-rule
logsource:
    category: auth
detection:
    selection:
        EventType: failure
    condition: selection
---
title: Many failures
correlation:
    type: event_count
    rules: [failure-rule]
    group-by: [User]
    timespan: 5m
    condition:
        gte: 2
"#;

#[test]
fn eval_maintenance_file_applies_past_windows_in_a_replay() {
    let maintenance = temp_file(
        ".yml",
        r#"
windows:
  - id: login-maintenance
    rules: ["Login without MFA"]
    group:
      User: alice
    starts_at: 1970-01-01T00:10:00Z
    ends_at: 1970-01-01T00:30:00Z
  - id: heartbeat-maintenance
    group:
      Host: h1
    starts_at: 1970-01-01T00:20:00Z
    ends_at: 1970-01-01T00:23:20Z
  - id: failures-maintenance
    rules: ["Many failures"]
    starts_at: 1970-01-01T00:00:00Z
    ends_at: 1970-01-01T01:00:00Z
"#,
    );
    let path = maintenance.path().to_str().unwrap();

    let login = r#"{"EventType": "login", "User": "alice", "@timestamp": 1000}
"#;
    assert!(eval_stdin_with(ABSENCE_RULES, login, &[]).contains("Login without MFA"));
    let dropped = eval_stdin_with(ABSENCE_RULES, login, &["--maintenance", path]);
    assert!(!dropped.contains("Login without MFA"), "{dropped}");
    // The window names alice, so bob's obligation of the same rule still fires.
    let logins = r#"{"EventType": "login", "User": "alice", "@timestamp": 1000}
{"EventType": "login", "User": "bob", "@timestamp": 1000}
"#;
    let only_bob = eval_stdin_with(ABSENCE_RULES, logins, &["--maintenance", path]);
    assert!(only_bob.contains("\"bob\""), "{only_bob}");
    assert!(!only_bob.contains("\"alice\""), "{only_bob}");

    // h1's deadline (1600) overlaps the window ending at 1400, so it is
    // re-armed to 1400 + 600 = 2000, which the clock (1900) has not passed.
    let heartbeats = r#"{"EventType": "heartbeat", "Host": "h1", "@timestamp": 1000}
{"EventType": "heartbeat", "Host": "h2", "@timestamp": 1900}
"#;
    assert!(eval_stdin_with(DEADMAN_RULES, heartbeats, &[]).contains("\"h1\""));
    let extended = eval_stdin_with(DEADMAN_RULES, heartbeats, &["--maintenance", path]);
    assert!(!extended.contains("\"h1\""), "{extended}");

    let failures = r#"{"EventType": "failure", "User": "carol", "@timestamp": 100}
{"EventType": "failure", "User": "carol", "@timestamp": 110}
"#;
    assert!(eval_stdin_with(THRESHOLD_RULES, failures, &[]).contains("Many failures"));
    let suppressed = eval_stdin_with(THRESHOLD_RULES, failures, &["--maintenance", path]);
    assert!(!suppressed.contains("Many failures"), "{suppressed}");
}

#[test]
fn eval_maintenance_file_applies_a_recurring_window() {
    // Every day from 00:10 to 00:30 UTC.
    let maintenance = temp_file(
        ".yml",
        r#"
windows:
  - id: nightly
    rules: ["Login without MFA"]
    schedule:
      cron: "10 0 * * *"
      duration: 20m
      timezone: UTC
"#,
    );
    let path = maintenance.path().to_str().unwrap();
    // 1000 is 00:16:40 on day 0; 87400 is 00:16:40 on day 1; 50000 is midday.
    let inside = r#"{"EventType": "login", "User": "alice", "@timestamp": 87400}
"#;
    let outside = r#"{"EventType": "login", "User": "alice", "@timestamp": 50000}
"#;
    let dropped = eval_stdin_with(ABSENCE_RULES, inside, &["--maintenance", path]);
    assert!(!dropped.contains("Login without MFA"), "{dropped}");
    let fired = eval_stdin_with(ABSENCE_RULES, outside, &["--maintenance", path]);
    assert!(fired.contains("Login without MFA"), "{fired}");
}

#[test]
fn eval_rejects_a_maintenance_file_with_unknown_keys() {
    let rule = temp_file(".yml", ABSENCE_RULES);
    let maintenance = temp_file(
        ".yml",
        "windows:\n  - id: w\n    rules: [x]\n    starts_at: 2026-01-01T00:00:00Z\n    ends_at: 2026-01-02T00:00:00Z\n    color: red\n",
    );
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--maintenance",
            maintenance.path().to_str().unwrap(),
        ])
        .write_stdin("{}\n")
        .assert()
        .code(3)
        .stderr(predicate::str::contains("unknown field `color`"));
}

#[test]
fn eval_rejects_a_maintenance_window_without_a_selector() {
    let rule = temp_file(".yml", ABSENCE_RULES);
    let maintenance = temp_file(
        ".yml",
        "windows:\n  - id: w\n    starts_at: 2026-01-01T00:00:00Z\n    ends_at: 2026-01-02T00:00:00Z\n",
    );
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--maintenance",
            maintenance.path().to_str().unwrap(),
        ])
        .write_stdin("{}\n")
        .assert()
        .code(3)
        .stderr(predicate::str::contains("invalid maintenance window 'w'"));
}
