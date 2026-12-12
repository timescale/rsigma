//! EVTX shape selection at the CLI boundaries.
#![cfg(feature = "evtx")]

use crate::common::{rsigma_isolated, temp_file};
use rsigma_runtime::{EvtxFileReader, EvtxShape};
use serde_json::Value;
use std::process::Output;

const SECURITY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../rsigma-runtime/tests/fixtures/security.evtx"
);

const LOGONS: &str = r#"
title: Flat logon
id: flat-logon
logsource: {product: windows}
detection:
    selection:
        EventID: 4624
        TargetUserName|exists: true
    condition: selection
---
title: Nested logon
id: nested-logon
logsource: {product: windows}
detection:
    selection:
        Event.System.EventID: 4624
        Event.EventData.TargetUserName|exists: true
    condition: selection
"#;

fn run(args: &[&str]) -> Output {
    let output = rsigma_isolated().args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn check_warning(output: &Output, expected: bool) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let warnings: Vec<_> = stderr
        .lines()
        .filter(|s| s.contains("--evtx-shape"))
        .collect();
    assert_eq!(warnings.len(), usize::from(expected), "{stderr}");
    if expected {
        assert!(warnings[0].contains("--evtx-shape nested"), "{stderr}");
        assert!(warnings[0].contains("both"), "{stderr}");
    }
}

#[test]
fn eval_defaults_to_flat_and_cli_overrides_config_including_explicit_flat() {
    let rules = temp_file(".yml", LOGONS);
    let config = temp_file(".yml", "eval:\n  evtx_shape: nested\n");
    let path = config.path().to_str().unwrap();
    let event = format!("@{SECURITY}");
    let cases: &[(&[&str], bool, bool)] = &[
        (&[], true, false),
        (&["--config", path], false, true),
        (&["--config", path, "--evtx-shape", "flat"], true, false),
        (&["--config", path, "--evtx-shape", "both"], true, true),
    ];
    for &(extra, flat, nested) in cases {
        let mut args = vec![
            "engine",
            "eval",
            "-r",
            rules.path().to_str().unwrap(),
            "-e",
            &event,
            "--output-format",
            "ndjson",
        ];
        args.extend_from_slice(extra);
        let output = run(&args);
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        assert_eq!(stdout.contains("flat-logon"), flat, "{extra:?}");
        assert_eq!(stdout.contains("nested-logon"), nested, "{extra:?}");
        check_warning(&output, !nested);
    }
}

#[test]
fn eval_warns_only_for_nested_fields_after_pipelines_on_flat_evtx() {
    let event = format!("@{SECURITY}");
    for (source, target, warn) in [
        ("EventID", "Event.System.EventID", true),
        ("Event.System.EventID", "EventID", false),
    ] {
        let rule = temp_file(
            ".yml",
            &format!(
                "title: Logon\nlogsource: {{product: windows}}\ndetection:\n    selection:\n        {source}: 4624\n    condition: selection\n"
            ),
        );
        let pipeline = temp_file(
            ".yml",
            &format!(
                "name: remap\npriority: 10\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      {source}: {target}\n"
            ),
        );
        let output = run(&[
            "engine",
            "eval",
            "-r",
            rule.path().to_str().unwrap(),
            "-p",
            pipeline.path().to_str().unwrap(),
            "-e",
            &event,
            "--output-format",
            "ndjson",
        ]);
        check_warning(&output, warn);
        assert_eq!(output.stdout.is_empty(), warn);
    }

    let rules = temp_file(".yml", LOGONS);
    let output = run(&[
        "engine",
        "eval",
        "-r",
        rules.path().to_str().unwrap(),
        "-e",
        r#"{"Event":{"System":{"EventID":4624},"EventData":{"TargetUserName":"alice"}}}"#,
        "--output-format",
        "ndjson",
    ]);
    check_warning(&output, false);
    assert!(String::from_utf8_lossy(&output.stdout).contains("nested-logon"));
}

#[test]
fn backtest_warns_once_for_flat_and_counts_both_rule_styles_in_both() {
    let rules = temp_file(".yml", LOGONS);
    for both in [false, true] {
        let mut args = vec![
            "rule",
            "backtest",
            "-r",
            rules.path().to_str().unwrap(),
            "--corpus",
            SECURITY,
            "--output-format",
            "json",
        ];
        if both {
            args.extend(["--evtx-shape", "both"]);
        }
        let output = run(&args);
        check_warning(&output, !both);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let fires = |id: &str| {
            report["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|rule| rule["rule_id"] == id)
                .map_or(0, |rule| rule["fires"].as_u64().unwrap())
        };
        let flat = fires("flat-logon");
        assert!(flat > 0);
        assert_eq!(fires("nested-logon"), if both { flat } else { 0 });
    }
}

#[test]
fn draft_uses_both_shapes_for_exemplars_and_baseline() {
    let event = format!("@{SECURITY}");
    let output = run(&[
        "rule",
        "draft",
        "-e",
        &event,
        "--baseline",
        &event,
        "--evtx-shape",
        "both",
        "--include-field",
        "Channel",
        "--include-field",
        "Event.System.Channel",
        "--max-fields",
        "2",
        "--emit",
        "report",
        "--output-format",
        "json",
    ]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let fields = report["fields"].as_array().unwrap();
    for name in ["Channel", "Event.System.Channel"] {
        assert!(
            fields
                .iter()
                .any(|f| f["field"] == name && f["selected"] == true),
            "{name}"
        );
    }
    let summary = &report["summary"];
    assert!(summary["exemplar_total"].as_u64().unwrap() > 0);
    assert_eq!(summary["baseline_total"], summary["exemplar_total"]);
    assert_eq!(summary["baseline_hits"], summary["baseline_total"]);
}

#[test]
fn tune_applies_nested_shape_to_each_labeled_corpus() {
    let rule = temp_file(
        ".yml",
        r#"
title: Windows channel
id: 00000000-0000-0000-0000-000000000001
logsource: {product: windows}
detection:
    selection:
        Event.System.Channel|exists: true
    condition: selection
"#,
    );
    let event = format!("@{SECURITY}");
    let other = r#"{"Event":{"System":{"Channel":"Synthetic"}}}"#;
    // The migration hint should precede the error when flat events cannot
    // satisfy the nested rule, even if only the true positives are EVTX.
    let rejected = rsigma_isolated()
        .args([
            "rule",
            "tune",
            "-r",
            rule.path().to_str().unwrap(),
            "--fp",
            other,
            "--tp",
            &event,
        ])
        .assert()
        .failure()
        .stderr(predicates::str::contains("labeled exemplars do not fire"));
    check_warning(rejected.get_output(), true);

    for (fp, tp) in [(event.as_str(), other), (other, event.as_str())] {
        let output = run(&[
            "rule",
            "tune",
            "-r",
            rule.path().to_str().unwrap(),
            "--fp",
            fp,
            "--tp",
            tp,
            "--evtx-shape",
            "nested",
            "--min-fields",
            "1",
            "--min-cluster-support",
            "1",
            "--emit",
            "report",
            "--output-format",
            "json",
        ]);
        check_warning(&output, false);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let verification = &report["verification"];
        assert_eq!(verification["false_positives_after"], 0);
        assert!(verification["true_positives_before"].as_u64().unwrap() > 0);
        assert_eq!(
            verification["true_positives_after"],
            verification["true_positives_before"]
        );
    }
}

// An absence fire at EOF exposes the actual event time through window_start,
// including in backtest findings where event references are not enabled.
const ABSENCE: &str = r#"
title: Security event
id: observed
logsource: {product: windows}
detection:
    selection: {Channel: Security}
    condition: selection
---
title: Missing counterpart
id: counterpart
logsource: {product: windows}
detection:
    selection: {Channel: Other}
    condition: selection
---
title: Unpaired security event
id: unpaired
correlation:
    type: temporal_ordered
    rules: [observed, counterpart]
    group-by: [Channel]
    timespan: 5m
    condition: observed and not counterpart
"#;

fn window_start(ndjson: &[u8]) -> i64 {
    let finding = serde_json::Deserializer::from_slice(ndjson)
        .into_iter::<Value>()
        .map(Result::unwrap)
        .find(|v| v["rule_id"] == "unpaired")
        .expect("expected an absence correlation at EOF");
    finding["absence"]["window_start"].as_i64().unwrap()
}

#[test]
fn eval_and_backtest_prefer_system_time_only_for_flattened_evtx() {
    let mut reader = EvtxFileReader::open_with_shape(SECURITY, EvtxShape::Nested).unwrap();
    let record = reader.records().next().unwrap().unwrap();
    let system = &record["Event"]["System"];
    let expected = chrono::DateTime::parse_from_rfc3339(
        system["TimeCreated"]["#attributes"]["SystemTime"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .timestamp();
    let generic = 946_684_800;
    assert_ne!(expected, generic);

    // Keep the real EVTX clock and inject a conflicting generic clock on one record.
    assert!(!system["EventRecordID"].is_null());
    let jq = format!(
        r#"select(.EventRecordID == {}) | . + {{"@timestamp": {generic}}}"#,
        system["EventRecordID"]
    );
    let rules = temp_file(".yml", ABSENCE);
    let path = rules.path().to_str().unwrap();
    let event = format!("@{SECURITY}");
    let eval = |input: &str, filter: &str, extra: &[&str]| {
        let mut args = vec![
            "engine",
            "eval",
            "-r",
            path,
            "-e",
            input,
            "--jq",
            filter,
            "--output-format",
            "ndjson",
        ];
        args.extend_from_slice(extra);
        window_start(&run(&args).stdout)
    };
    assert_eq!(eval(&event, &jq, &[]), expected);
    assert_eq!(eval(&event, &jq, &["--evtx-shape", "both"]), expected);
    assert_eq!(
        eval(&event, &jq, &["--timestamp-field", "@timestamp"]),
        generic
    );
    assert_eq!(
        eval(&event, &format!("{jq} | del(.TimeCreated)"), &[]),
        generic
    );

    // With no timestamp at all, offline eval uses its wall-clock fallback.
    let before = chrono::Utc::now().timestamp();
    let fallback = eval(&event, &format!("{jq} | {{Channel: .Channel}}"), &[]);
    assert!((before..=chrono::Utc::now().timestamp()).contains(&fallback));

    let findings = temp_file(".ndjson", "");
    run(&[
        "rule",
        "backtest",
        "-r",
        path,
        "--corpus",
        SECURITY,
        "--jq",
        &jq,
        "--findings",
        findings.path().to_str().unwrap(),
    ]);
    assert_eq!(
        window_start(&std::fs::read(findings.path()).unwrap()),
        expected
    );

    // Supply the same flat fields downstream of the reader for both controls.
    let project = r##".Event.System | .TimeCreated = .TimeCreated["#attributes"].SystemTime"##;
    let control = format!("{project} | {jq}");
    assert_eq!(eval(&event, &control, &["--evtx-shape", "nested"]), generic);
    let json = temp_file(".ndjson", &record.to_string());
    assert_eq!(
        eval(&format!("@{}", json.path().display()), &control, &[]),
        generic
    );
}
