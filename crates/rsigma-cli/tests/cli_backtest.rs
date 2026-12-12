//! Integration tests for `rsigma rule backtest`: the golden JSON report and
//! JUnit XML, plus boundary and error paths (exit codes, per-file scoping,
//! correlation expectations, config-file layering). Per-rule diff and
//! expectations-parsing logic is unit-tested in the command module; these
//! tests cover the end-to-end CLI surface only.

use crate::common;

use std::path::{Path, PathBuf};

use common::{rsigma, temp_file};
use predicates::prelude::*;

const REPORT_GOLDEN: &str = include_str!("golden/backtest_report.json");
const JUNIT_GOLDEN: &str = include_str!("golden/backtest_junit.xml");

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/backtest")
}

fn fixture(name: &str) -> String {
    fixtures().join(name).to_string_lossy().into_owned()
}

/// Normalize line endings (CRLF -> LF) so the committed goldens compare equal
/// regardless of checkout: on Windows, git may rewrite the LF golden files to
/// CRLF, which `include_str!` then embeds, while the binary always writes LF.
fn normalize_eol(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Replace the volatile `duration_ms` value with 0 so the timing-free report
/// can be compared byte-for-byte against the committed golden. Splitting on
/// `lines()` also normalizes CRLF to LF.
fn normalize_duration(s: &str) -> String {
    s.lines()
        .map(|line| match line.find("\"duration_ms\":") {
            Some(idx) => format!("{}\"duration_ms\": 0", &line[..idx]),
            None => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn backtest_report_and_junit_match_golden() {
    let report = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    let junit = tempfile::Builder::new().suffix(".xml").tempfile().unwrap();

    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--expectations",
            &fixture("expectations.yml"),
            "--unexpected",
            "fail",
            "--report",
            report.path().to_str().unwrap(),
            "--junit",
            junit.path().to_str().unwrap(),
            "--output-format",
            "json",
        ])
        .assert()
        // A failed expectation (netstat exactly 0) yields exit code 1.
        .code(1);

    let actual_report = std::fs::read_to_string(report.path()).unwrap();
    assert_eq!(
        normalize_duration(&actual_report).trim_end(),
        normalize_duration(REPORT_GOLDEN).trim_end(),
        "JSON report drifted from golden"
    );

    let actual_junit = std::fs::read_to_string(junit.path()).unwrap();
    assert_eq!(
        normalize_eol(&actual_junit).trim_end(),
        normalize_eol(JUNIT_GOLDEN).trim_end(),
        "JUnit XML drifted from golden"
    );
}

#[test]
fn backtest_all_expectations_pass_is_exit_zero() {
    // whoami fires twice, netstat once; both satisfied, ping is unexpected but
    // the default policy is warn, so the run still succeeds.
    let exp = temp_file(
        ".yml",
        "expectations:\n  - rule: 11111111-1111-1111-1111-111111111111\n    at_least: 1\n  - rule: 22222222-2222-2222-2222-222222222222\n    at_least: 1\n",
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--expectations",
            exp.path().to_str().unwrap(),
        ])
        .assert()
        .success();
}

#[test]
fn backtest_unexpected_fail_policy_fails_the_run() {
    // Only whoami is expected; ping and netstat fire unexpectedly. Under the
    // fail policy that is exit code 1 even though the whoami expectation passes.
    let exp = temp_file(
        ".yml",
        "expectations:\n  - rule: 11111111-1111-1111-1111-111111111111\n    at_least: 1\n",
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--expectations",
            exp.path().to_str().unwrap(),
            "--unexpected",
            "fail",
        ])
        .assert()
        .code(1);
}

#[test]
fn backtest_per_file_scoping() {
    // whoami fires once in b.ndjson; scoped exactly:1 must pass even though the
    // corpus-wide count is 2.
    let exp = temp_file(
        ".yml",
        "expectations:\n  - rule: 11111111-1111-1111-1111-111111111111\n    corpus: b.ndjson\n    exactly: 1\n",
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--expectations",
            exp.path().to_str().unwrap(),
            "--unexpected",
            "ignore",
        ])
        .assert()
        .success();
}

#[test]
fn backtest_unknown_rule_in_expectations_is_config_error() {
    let exp = temp_file(
        ".yml",
        "expectations:\n  - rule: Nonexistent Rule\n    at_least: 1\n",
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--expectations",
            exp.path().to_str().unwrap(),
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("not in the loaded ruleset"));
}

#[test]
fn backtest_missing_corpus_path_is_config_error() {
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            "/tmp/nonexistent_rsigma_corpus_dir",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("corpus path not found"));
}

#[test]
fn backtest_missing_rules_is_config_error() {
    rsigma()
        .args(["rule", "backtest", "--corpus", &fixture("corpus")])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("no rules path"));
}

#[test]
fn backtest_finding_format_ocsf_writes_findings_and_keeps_the_report() {
    let findings = temp_file(".ndjson", "");
    let out = rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--output-format",
            "json",
            "--finding-format",
            "ocsf",
            "--findings",
            findings.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = std::fs::read_to_string(findings.path()).unwrap();
    let mut fires = 0;
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        let finding: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
        assert_eq!(finding["class_uid"], 2004);
        fires += 1;
    }
    assert!(fires > 0, "expected one finding per fire, got: {body}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"duration_ms\""),
        "stdout must stay the JSON report, got: {stdout}"
    );
    assert!(
        !stdout.contains("class_uid"),
        "findings must not replace the report"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Backtest:"),
        "expected summary on stderr, got: {stderr}"
    );
}

#[test]
fn backtest_finding_format_ocsf_requires_findings() {
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--finding-format",
            "ocsf",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--findings"));
}

#[test]
fn backtest_findings_dot_slash_does_not_truncate_the_corpus() {
    let dir = tempfile::tempdir().unwrap();
    let corpus = dir.path().join("ev2.ndjson");
    let original = "{\"CommandLine\":\"malware\"}\n";
    std::fs::write(&corpus, original).unwrap();
    rsigma()
        .current_dir(dir.path())
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            "ev2.ndjson",
            "--findings",
            "./ev2.ndjson",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("same path"));
    let after = std::fs::read_to_string(&corpus).unwrap();
    assert_eq!(
        after, original,
        "refusing the path must not truncate the corpus"
    );
}

#[test]
fn backtest_findings_inside_the_corpus_directory_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let corpus = dir.path().join("c");
    std::fs::create_dir(&corpus).unwrap();
    std::fs::write(corpus.join("events.ndjson"), "{}\n").unwrap();
    rsigma()
        .current_dir(dir.path())
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            "c",
            "--findings",
            "c/out.ndjson",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("inside the corpus"));
    assert!(
        !corpus.join("out.ndjson").exists(),
        "the findings file must not be created inside the corpus"
    );
}

#[test]
fn backtest_native_findings_line_count_matches_report_fires() {
    let findings = temp_file(".ndjson", "");
    let out = rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--output-format",
            "json",
            "--findings",
            findings.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON report");
    let fires: u64 = report["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|rule| rule["fires"].as_u64().unwrap_or(0))
        .sum();
    let lines = std::fs::read_to_string(findings.path())
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count() as u64;
    assert!(fires > 0);
    assert_eq!(lines, fires);
}

#[test]
fn backtest_without_expectations_reports_stats_and_exits_zero() {
    // No expectations file: stats-only mode. Every rule fired, but nothing is
    // diffed and nothing is unexpected, so the run succeeds.
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--output-format",
            "ndjson",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Whoami Execution"));
}

#[test]
fn backtest_correlation_rule_expectation() {
    let rules = temp_file(
        ".yml",
        r#"
title: Login Failure
id: 00000000-0000-0000-0000-0000000000a1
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
id: 00000000-0000-0000-0000-0000000000a2
correlation:
    type: event_count
    rules:
        - 00000000-0000-0000-0000-0000000000a1
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 3
level: high
"#,
    );
    let corpus = temp_file(
        ".ndjson",
        r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:03Z"}
"#,
    );
    let exp = temp_file(
        ".yml",
        "expectations:\n  - rule: 00000000-0000-0000-0000-0000000000a2\n    at_least: 1\n",
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            rules.path().to_str().unwrap(),
            "--corpus",
            corpus.path().to_str().unwrap(),
            "--expectations",
            exp.path().to_str().unwrap(),
            "--unexpected",
            "ignore",
            "--output-format",
            "ndjson",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Brute Force"));
}

#[test]
fn backtest_counts_fires_of_correlation_referenced_rules() {
    let rules = temp_file(
        ".yml",
        r#"
title: Login Failure
name: login_failure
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
name: brute_force
correlation:
    type: event_count
    rules:
        - login_failure
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
level: high
"#,
    );
    let corpus = temp_file(
        ".ndjson",
        r#"{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login_failure", "User": "admin", "@timestamp": "2025-01-01T00:00:02Z"}
"#,
    );
    let output = rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            rules.path().to_str().unwrap(),
            "--corpus",
            corpus.path().to_str().unwrap(),
            "--output-format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let doc: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let fires = |title: &str| {
        doc["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["rule_title"] == title)
            .map(|rule| rule["fires"].as_u64().unwrap())
            .unwrap_or(0)
    };
    assert_eq!(fires("Login Failure"), 2);
    assert_eq!(fires("Brute Force"), 1);
}

#[test]
fn backtest_config_file_layering() {
    // rules and corpus come from the config file; only --config is passed.
    let cfg = temp_file(
        ".yaml",
        &format!(
            "backtest:\n  rules: {}\n  corpus:\n    - {}\n",
            fixture("rules.yml"),
            fixture("corpus"),
        ),
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--config",
            cfg.path().to_str().unwrap(),
            "--output-format",
            "ndjson",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Whoami Execution"));
}

#[test]
fn backtest_table_output_is_human_readable() {
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--expectations",
            &fixture("expectations.yml"),
            "--output-format",
            "table",
        ])
        .assert()
        // netstat exactly:0 fails, so exit code 1 under the default warn policy.
        .code(1)
        .stdout(predicate::str::contains("Backtest summary"))
        .stdout(predicate::str::contains("PASS"))
        .stdout(predicate::str::contains("FAIL"));
}

#[cfg(feature = "evtx")]
#[test]
fn backtest_evtx_corpus() {
    // Reuse the runtime crate's committed EVTX fixture. A `.evtx` corpus path
    // routes through the feature-gated adapter.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsigma-runtime/tests/fixtures/security.evtx");
    let rule = temp_file(
        ".yml",
        r#"
title: Windows Logon
id: 00000000-0000-0000-0000-000000004624
logsource:
    product: windows
    service: security
detection:
    selection:
        Event.System.EventID: 4624
    condition: selection
level: medium
"#,
    );
    let exp = temp_file(
        ".yml",
        "expectations:\n  - rule: 00000000-0000-0000-0000-000000004624\n    at_least: 1\n",
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            rule.path().to_str().unwrap(),
            "--corpus",
            fixture.to_str().unwrap(),
            "--evtx-shape",
            "nested",
            "--expectations",
            exp.path().to_str().unwrap(),
            "--unexpected",
            "ignore",
            "--output-format",
            "ndjson",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("--evtx-shape").not())
        .stdout(predicate::str::contains("Windows Logon"));
}

#[test]
fn backtest_dry_run_prints_config() {
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            &fixture("rules.yml"),
            "--corpus",
            &fixture("corpus"),
            "--dry-run",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("input_format"));
}

#[test]
fn backtest_counts_an_absence_fire_at_end_of_input() {
    let rules = temp_file(
        ".yml",
        r#"
title: Login
id: 00000000-0000-0000-0000-0000000000b1
status: test
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: 00000000-0000-0000-0000-0000000000b2
status: test
logsource:
    category: auth
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
id: 00000000-0000-0000-0000-0000000000b3
correlation:
    type: temporal_ordered
    rules:
        - 00000000-0000-0000-0000-0000000000b1
        - 00000000-0000-0000-0000-0000000000b2
    group-by:
        - User
    timespan: 5m
    condition: 00000000-0000-0000-0000-0000000000b1 and not 00000000-0000-0000-0000-0000000000b2
level: high
"#,
    );
    let corpus = temp_file(
        ".ndjson",
        r#"{"EventType": "login", "User": "admin", "@timestamp": "2025-01-01T00:00:01Z"}
"#,
    );
    let exp = temp_file(
        ".yml",
        "expectations:\n  - rule: 00000000-0000-0000-0000-0000000000b3\n    at_least: 1\n",
    );
    rsigma()
        .args([
            "rule",
            "backtest",
            "--rules",
            rules.path().to_str().unwrap(),
            "--corpus",
            corpus.path().to_str().unwrap(),
            "--expectations",
            exp.path().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Login without MFA"));
}

const LAGGING_MFA_RULES: &str = r#"
title: Login
id: 00000000-0000-0000-0000-0000000000c1
status: test
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: 00000000-0000-0000-0000-0000000000c2
status: test
logsource:
    category: mfa
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
id: 00000000-0000-0000-0000-0000000000c3
correlation:
    type: temporal_ordered
    rules:
        - 00000000-0000-0000-0000-0000000000c1
        - 00000000-0000-0000-0000-0000000000c2
    group-by:
        - User
    timespan: 5m
    condition: 00000000-0000-0000-0000-0000000000c1 and not 00000000-0000-0000-0000-0000000000c2
level: high
"#;

#[test]
fn backtest_honors_absence_max_lag_like_engine_eval() {
    // Bob's login moves the clock past alice's deadline while the MFA source
    // still lags, and alice's MFA arrives after it.
    let corpus = temp_file(
        ".ndjson",
        r#"{"EventType": "mfa", "User": "carol", "@timestamp": "2025-01-01T00:00:00Z"}
{"EventType": "login", "User": "alice", "@timestamp": "2025-01-01T00:00:01Z"}
{"EventType": "login", "User": "bob", "@timestamp": "2025-01-01T00:06:40Z"}
{"EventType": "mfa", "User": "alice", "@timestamp": "2025-01-01T00:01:40Z"}
"#,
    );
    let corpus_path = corpus.path().to_str().unwrap();
    let mut counts = Vec::new();
    for attribute in ["", "rsigma.absence_max_lag: 10m\n"] {
        let rules = temp_file(".yml", &format!("{LAGGING_MFA_RULES}{attribute}"));
        let rules_path = rules.path().to_str().unwrap();
        let eval = rsigma()
            .args(["engine", "eval", "-r", rules_path, "--no-stats"])
            .pipe_stdin(corpus.path())
            .unwrap()
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let fires = String::from_utf8(eval)
            .unwrap()
            .lines()
            .filter(|line| line.contains("\"Login without MFA\""))
            .count();
        let exp = temp_file(
            ".yml",
            &format!(
                "expectations:\n  - rule: 00000000-0000-0000-0000-0000000000c3\n    exactly: {fires}\n"
            ),
        );
        rsigma()
            .args([
                "rule",
                "backtest",
                "--rules",
                rules_path,
                "--corpus",
                corpus_path,
            ])
            .args(["--expectations", exp.path().to_str().unwrap()])
            .assert()
            .success();
        counts.push(fires);
    }
    assert_eq!(
        counts,
        [2, 1],
        "the max lag holds alice's deadline for her MFA"
    );
}
