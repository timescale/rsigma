//! Rules whose `expand` placeholders are filled from event fields at match
//! time: the warning, `--runtime-placeholders`, and its config keys.

use crate::common;

use common::{rsigma_isolated, temp_file};
use predicates::prelude::*;
use tempfile::TempDir;

const PLACEHOLDER_RULE: &str = r#"
title: Known DCs
id: 6b1b0a52-0000-4000-8000-000000000001
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4886
    filter_main:
        Attributes|contains|expand: '%known_cdcs%'
    condition: selection and not 1 of filter_main*
"#;

const PLAIN_RULE: &str = r#"
title: Plain
logsource:
    product: windows
detection:
    selection:
        EventID: 4886
    condition: selection
"#;

const EVENT: &str = r#"{"EventID": 4886, "Attributes": "cdc:DC01.lab.local"}"#;

const WARNING: &str = "warning: rule 'Known DCs' (6b1b0a52-0000-4000-8000-000000000001) fills %known_cdcs% from event fields at match time; an event without those fields does not match the item. Define them with a value_placeholders pipeline to use fixed values, or pass --runtime-placeholders allow to silence this.";

fn rules_dir() -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("placeholder.yml"), PLACEHOLDER_RULE).unwrap();
    std::fs::write(dir.path().join("plain.yml"), PLAIN_RULE).unwrap();
    dir
}

fn resolving_pipeline() -> tempfile::NamedTempFile {
    temp_file(
        ".yml",
        "name: dcs\nvars:\n  known_cdcs: [DC01.lab.local]\ntransformations:\n  - type: value_placeholders\n",
    )
}

#[test]
fn eval_warns_once_per_rule_and_still_matches() {
    let dir = rules_dir();
    let output = rsigma_isolated()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["-e", EVENT])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.matches(WARNING).count(), 1, "{stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Known DCs"), "{stdout}");
    assert!(stdout.contains("\"Plain\""), "{stdout}");
}

#[test]
fn eval_quiet_allow_and_resolving_pipelines_silence_the_warning() {
    let dir = rules_dir();
    let pipeline = resolving_pipeline();
    for extra in [
        vec!["-q".to_string()],
        vec!["--runtime-placeholders".to_string(), "allow".to_string()],
        vec![
            "-p".to_string(),
            pipeline.path().to_string_lossy().into_owned(),
        ],
    ] {
        let mut command = rsigma_isolated();
        command.args(["engine", "eval", "-r"]).arg(dir.path());
        if extra[0] == "-q" {
            command.arg("-q");
        } else {
            command.args(&extra);
        }
        command
            .args(["-e", EVENT])
            .assert()
            .success()
            .stderr(predicate::str::contains("fills %known_cdcs%").not());
    }
}

#[test]
fn eval_reject_exits_2_naming_the_rule() {
    let dir = rules_dir();
    rsigma_isolated()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["--runtime-placeholders", "reject", "-e", EVENT])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "Error compiling rules: rule 'Known DCs' fills %known_cdcs% from event fields at match time",
        ));
    let pipeline = resolving_pipeline();
    rsigma_isolated()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .arg("-p")
        .arg(pipeline.path())
        .args(["--runtime-placeholders", "reject", "-e", EVENT])
        .assert()
        .success();
}

#[test]
fn eval_reject_from_config_file_and_environment() {
    let dir = rules_dir();
    let config_dir = TempDir::new().unwrap();
    let config = config_dir.path().join("rsigma.yaml");
    std::fs::write(&config, "eval:\n  runtime_placeholders: reject\n").unwrap();
    rsigma_isolated()
        .args(["engine", "eval", "--config"])
        .arg(&config)
        .arg("-r")
        .arg(dir.path())
        .args(["-e", EVENT])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "rule 'Known DCs' fills %known_cdcs%",
        ));
    rsigma_isolated()
        .env("RSIGMA_EVAL__RUNTIME_PLACEHOLDERS", "reject")
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["-e", EVENT])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "rule 'Known DCs' fills %known_cdcs%",
        ));
    // The flag wins over the file.
    rsigma_isolated()
        .args(["engine", "eval", "--config"])
        .arg(&config)
        .arg("-r")
        .arg(dir.path())
        .args(["--runtime-placeholders", "allow", "-e", EVENT])
        .assert()
        .success();
    std::fs::write(&config, "eval:\n  runtime_placeholders: strict\n").unwrap();
    rsigma_isolated()
        .args(["engine", "eval", "--config"])
        .arg(&config)
        .arg("-r")
        .arg(dir.path())
        .args(["-e", EVENT])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "invalid runtime placeholder policy 'strict'",
        ));
}

#[test]
fn eval_correlation_path_warns_too() {
    let dir = rules_dir();
    std::fs::write(
        dir.path().join("correlation.yml"),
        "title: Many\ncorrelation:\n  type: event_count\n  rules:\n    - 6b1b0a52-0000-4000-8000-000000000001\n  group-by:\n    - Computer\n  timespan: 5m\n  condition:\n    gte: 2\n",
    )
    .unwrap();
    let output = rsigma_isolated()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["-e", EVENT])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.matches(WARNING).count(), 1, "{stderr}");
}

#[test]
fn validate_counts_runtime_placeholders() {
    let dir = rules_dir();
    rsigma_isolated()
        .args(["rule", "validate"])
        .arg(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("  Runtime placeholders: 1"))
        .stdout(predicate::str::contains("  Compile errors:    0"));
    rsigma_isolated()
        .args(["rule", "validate", "-v"])
        .arg(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "  - Known DCs (6b1b0a52-0000-4000-8000-000000000001): %known_cdcs%",
        ));
    let pipeline = resolving_pipeline();
    rsigma_isolated()
        .args(["rule", "validate"])
        .arg(dir.path())
        .arg("-p")
        .arg(pipeline.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("  Runtime placeholders: 0"));
    rsigma_isolated()
        .args(["rule", "validate", "--runtime-placeholders", "reject"])
        .arg(dir.path())
        .assert()
        .code(2)
        .stdout(predicate::str::contains("  Compile errors:    1"));
    let output = rsigma_isolated()
        .args(["rule", "validate", "--output-format", "json"])
        .arg(dir.path())
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["summary"]["runtime_placeholders"], 1);
    assert_eq!(report["runtime_placeholders"][0]["title"], "Known DCs");
}

#[cfg(feature = "daemon")]
#[test]
fn daemon_reject_refuses_startup() {
    let dir = rules_dir();
    rsigma_isolated()
        .args(["engine", "daemon", "-r"])
        .arg(dir.path())
        .args([
            "--api-addr",
            "127.0.0.1:0",
            "--runtime-placeholders",
            "reject",
        ])
        .write_stdin("")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("%known_cdcs%"));
    let config_dir = TempDir::new().unwrap();
    let config = config_dir.path().join("rsigma.yaml");
    std::fs::write(
        &config,
        "daemon:\n  engine:\n    runtime_placeholders: reject\n",
    )
    .unwrap();
    rsigma_isolated()
        .args(["engine", "daemon", "--config"])
        .arg(&config)
        .arg("-r")
        .arg(dir.path())
        .args(["--api-addr", "127.0.0.1:0"])
        .write_stdin("")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("%known_cdcs%"));
}

#[cfg(feature = "daemon")]
#[test]
fn daemon_warns_and_reports_the_metric() {
    let dir = rules_dir();
    let daemon = common::DaemonProcess::spawn_http(dir.path().to_str().unwrap());
    let (_, body) = common::http_get(&daemon.url("/metrics"));
    assert!(
        body.lines()
            .any(|line| line == "rsigma_runtime_placeholder_rules 1"),
        "{body}"
    );
    let logs = daemon.stderr_lines().join("\n");
    assert!(logs.contains("known_cdcs"), "{logs}");
}

/// The filter's `known_cdcs` holds 16 values, which a budget of 5 steps
/// cannot read, so the filter fails open and the rule fires.
const ARRAY_EVENT: &str = r#"{"EventID": 4886, "Attributes": "cdc:DC07.lab.local", "known_cdcs": ["DC00.lab.local", "DC01.lab.local", "DC02.lab.local", "DC03.lab.local", "DC04.lab.local", "DC05.lab.local", "DC06.lab.local", "DC07.lab.local", "DC08.lab.local", "DC09.lab.local", "DC10.lab.local", "DC11.lab.local", "DC12.lab.local", "DC13.lab.local", "DC14.lab.local", "DC15.lab.local"]}"#;

const BUDGET_WARNING: &str = "rule 'Known DCs' (6b1b0a52-0000-4000-8000-000000000001) ran out of its runtime placeholder budget of 5 steps";

#[test]
fn eval_budget_fails_the_filter_open_and_warns_naming_the_rule() {
    let dir = rules_dir();
    let output = rsigma_isolated()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["--runtime-placeholders", "allow", "-e", ARRAY_EVENT])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("Known DCs"), "{stdout}");

    let output = rsigma_isolated()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["--runtime-placeholders", "allow"])
        .args(["--runtime-placeholder-budget", "5", "-e", ARRAY_EVENT])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Known DCs"), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(BUDGET_WARNING), "{stderr}");

    let config_dir = TempDir::new().unwrap();
    let config = config_dir.path().join("rsigma.yaml");
    std::fs::write(&config, "eval:\n  runtime_placeholder_budget: 5\n").unwrap();
    let output = rsigma_isolated()
        .args(["engine", "eval", "--config"])
        .arg(&config)
        .arg("-r")
        .arg(dir.path())
        .args(["--runtime-placeholders", "allow", "-e", ARRAY_EVENT])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("Known DCs"));
    rsigma_isolated()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["--runtime-placeholder-budget", "0", "-e", ARRAY_EVENT])
        .assert()
        .failure();
}

#[cfg(feature = "daemon")]
#[test]
fn daemon_budget_run_outs_move_the_metric() {
    let dir = rules_dir();
    let daemon = common::DaemonProcess::spawn_http_with_args(
        dir.path().to_str().unwrap(),
        &["--runtime-placeholder-budget", "5"],
    );
    let (_, body) = common::http_get(&daemon.url("/metrics"));
    assert!(
        body.lines()
            .any(|line| line == "rsigma_runtime_placeholder_budget_exceeded_total 0"),
        "{body}"
    );
    let (status, _) = common::http_post(&daemon.url("/api/v1/events"), ARRAY_EVENT);
    assert_eq!(status, 200);
    let wait = std::time::Duration::from_secs(10);
    common::poll_until(wait, || {
        let (_, body) = common::http_get(&daemon.url("/metrics"));
        body.lines()
            .any(|line| line == "rsigma_runtime_placeholder_budget_exceeded_total 1")
            .then_some(())
    })
    .expect("the budget run-out was not counted");
    common::poll_until(wait, || {
        daemon
            .stderr_lines()
            .join("\n")
            .contains(BUDGET_WARNING)
            .then_some(())
    })
    .expect("the budget run-out was not logged");
}
