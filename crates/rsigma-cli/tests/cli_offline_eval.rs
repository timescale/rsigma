//! Compare regular-file evaluation with the one-event-at-a-time stdin path.

use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::common::{
    PIPELINE_YAML, SIMPLE_RULE, SIMPLE_RULE_ID, rsigma_bin, rsigma_isolated, temp_file,
};

fn findings(bytes: &[u8]) -> Vec<Value> {
    std::str::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn assert_ordered(actual: &[Value], expected: &[Value]) {
    assert_eq!(actual.len(), expected.len());
    for (i, (actual, expected)) in actual.iter().zip(expected).enumerate() {
        assert_eq!(actual, expected, "finding {i}");
    }
}

fn eval(args: &[&str], threads: &str, stdin: Option<&str>) -> (Vec<Value>, Vec<String>) {
    let mut cmd = rsigma_isolated();
    // Named ruleset sources and pipelines in the fixtures are relative to cwd.
    if let Some(pair) = args.windows(2).find(|pair| pair[0] == "--config") {
        cmd.current_dir(Path::new(pair[1]).parent().unwrap());
    }
    cmd.args([
        "engine",
        "eval",
        "--detect-threads",
        threads,
        "--input-format",
        "json",
        "--output-format",
        "ndjson",
        "--emit-detections",
        "--fail-on-detection",
    ])
    .args(args);
    if let Some(input) = stdin {
        cmd.write_stdin(input);
    }
    let run = cmd.assert().code(1);
    let output = run.get_output();
    let stats = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|line| {
            line.starts_with("Processed ")
                || line.starts_with("ruleset ")
                || line.starts_with("Skipping line ")
        })
        .map(|line| line.replace("EVTX records", "events"))
        .collect();
    (findings(&output.stdout), stats)
}

fn eval_parity(args: &[&str], path: &Path, stdin: &str) -> (Vec<Value>, Vec<String>) {
    let (expected, stats) = eval(args, "1", Some(stdin));
    assert!(!expected.is_empty());
    assert!(!stats.is_empty());
    let file = format!("@{}", path.display());
    let mut file_args = args.to_vec();
    file_args.extend(["-e", &file]);
    for threads in ["1", "4"] {
        let (actual, summary) = eval(&file_args, threads, None);
        assert_eq!(summary, stats, "{threads} threads");
        assert_ordered(&actual, &expected);
    }
    (expected, stats)
}

// Backtest has no stdin mode. Its native findings should be identical to
// `engine eval --emit-detections`, including detections used by correlations.
fn backtest_parity(args: &[&str], path: &Path, events: usize, expected: &[Value]) {
    let mut reference = None;
    for threads in ["1", "4"] {
        let out = temp_file(".ndjson", "");
        let run = rsigma_isolated()
            .args(["rule", "backtest", "--detect-threads", threads])
            .args(args)
            .arg("--corpus")
            .arg(path)
            .arg("--findings")
            .arg(out.path())
            .args(["--output-format", "json"])
            .assert()
            .success();
        assert_ordered(&findings(&fs::read(out.path()).unwrap()), expected);
        let mut report: Value = serde_json::from_slice(&run.get_output().stdout).unwrap();
        assert_eq!(report["summary"]["events_processed"], events);
        let mut total = 0;
        for rule in report["rules"].as_array().unwrap() {
            let count = expected
                .iter()
                .filter(|m| m["rule_id"] == rule["rule_id"])
                .count();
            assert_eq!(rule["fires"], count, "{}", rule["rule_title"]);
            total += count;
        }
        assert_eq!(total, expected.len());
        report["summary"]
            .as_object_mut()
            .unwrap()
            .remove("duration_ms");
        if let Some(first) = &reference {
            assert_eq!(&report, first);
        } else {
            reference = Some(report);
        }
    }
}

#[test]
fn detection_skips_bad_records_and_drains_the_unterminated_tail() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let args = ["-r", rule.path().to_str().unwrap()];
    let mut input = String::from("{\"CommandLine\":\"malware first\"}\r\n\nnot json\n");
    input.push_str(&"x".repeat(1024 * 1024 + 1));
    input.push('\n');
    input.push_str(&"{\"CommandLine\":\"benign\"}\n".repeat(4095));
    input.push_str(r#"{"CommandLine":"malware last"}"#);
    let corpus = temp_file(".ndjson", &input);
    let (results, stats) = eval_parity(&args, corpus.path(), &input);
    assert_eq!(
        stats,
        [
            "Skipping line 4: longer than 1048576 bytes",
            "Processed 4100 events, 2 matches."
        ]
    );
    assert_eq!(results[0]["matched_fields"][0]["value"], "malware first");
    assert_eq!(results[1]["matched_fields"][0]["value"], "malware last");
    backtest_parity(&args, corpus.path(), 4100, &results);
}

#[test]
fn a_single_record_expands_across_batches_and_empty_arrays_emit_nothing() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let mut payloads: Vec<_> = (0..4097)
        .map(|i| json!({"CommandLine": format!("malware {i}")}))
        .collect();
    // With two observer slots only the first extra field should survive.
    payloads[0]["early"] = json!(true);
    payloads[4096]["late"] = json!(true);
    let input = format!("{{\"events\":[]}}\n{}\n", json!({"events": payloads}));
    let corpus = temp_file(".ndjson", &input);
    for (flag, query) in [("--jq", ".events[]"), ("--jsonpath", "$.events[*]")] {
        let args = ["-r", rule.path().to_str().unwrap(), flag, query];
        let report = temp_file(".json", "");
        let mut eval_args = args.to_vec();
        eval_args.extend([
            "--observe-fields",
            "--observe-fields-max-keys",
            "2",
            "--observe-fields-report",
            report.path().to_str().unwrap(),
        ]);
        let (results, stats) = eval_parity(&eval_args, corpus.path(), &input);
        assert_eq!(stats, ["Processed 2 events, 4097 matches."]);
        let observation: Value = serde_json::from_slice(&fs::read(report.path()).unwrap()).unwrap();
        assert_eq!(observation["summary"]["events_observed"], 4097);
        assert_eq!(
            observation["unknown"],
            json!([{"field":"early", "count":1}])
        );
        for (i, result) in results.iter().enumerate() {
            assert_eq!(result["matched_fields"][0]["value"], format!("malware {i}"));
        }
        backtest_parity(&args, corpus.path(), 2, &results);
    }
}

#[test]
fn correlations_span_batches_and_finalize_only_after_the_partial_batch() {
    let rule = temp_file(
        ".yml",
        r#"
title: Login
id: login-rule
logsource: {category: auth}
detection:
    selection: {EventType: login}
    condition: selection
---
title: MFA
id: mfa-rule
logsource: {category: auth}
detection:
    selection: {EventType: mfa}
    condition: selection
---
title: Repeated login
id: repeated-login
correlation:
    type: event_count
    rules: [login-rule]
    group-by: [User]
    timespan: 5m
    condition: {gte: 2}
---
title: Login without MFA
id: missing-mfa
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and not mfa-rule
"#,
    );
    let args = ["-r", rule.path().to_str().unwrap()];
    let input = format!(
        r#"{{"EventType":"login","User":"alice","@timestamp":1735689600}}
{}{{"EventType":"login","User":"alice","@timestamp":1735689602}}
{{"EventType":"mfa","User":"alice","@timestamp":1735689603}}
{{"EventType":"login","User":"bob","@timestamp":1735689604}}
"#,
        "{\"EventType\":\"idle\",\"@timestamp\":1735689601}\n".repeat(4095)
    );
    let corpus = temp_file(".ndjson", &input);
    let (results, stats) = eval_parity(&args, corpus.path(), &input);
    assert_eq!(
        stats,
        ["Processed 4099 events, 4 detection matches, 2 correlation matches."]
    );
    assert_eq!(results[2]["rule_id"], "repeated-login");
    assert_eq!(results[2]["aggregated_value"], 2.0);
    assert_eq!(results[5]["rule_id"], "missing-mfa");
    assert_eq!(results[5]["group_key"], json!([["User", "bob"]]));
    backtest_parity(&args, corpus.path(), 4099, &results);
}

#[test]
fn direct_and_named_routes_count_outcomes_even_without_matches() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("rule.yml"), SIMPLE_RULE).unwrap();
    let config = dir.path().join("config.yml");
    fs::write(&config, "rulesets:\n  local:\n    sources: [rules]\n").unwrap();
    let pipeline = temp_file(".yml", PIPELINE_YAML);
    let schema = temp_file(
        ".yml",
        &format!(
            "routing:\n  bindings:\n    - schema: ecs\n      pipelines: ['{}']\n",
            pipeline.path().display()
        ),
    );
    // Include entire batches without results. Only empty objects are unknown;
    // a structured no-match is generic_json.
    let input = format!(
        r#"{{"CommandLine":"malware first"}}
{}{{"ecs.version":"8.0","process.command_line":"malware last"}}
{{}}
"#,
        "{}\n{\"CommandLine\":\"benign\"}\n".repeat(1024)
    );
    let corpus = temp_file(".ndjson", &input);
    for named in [false, true] {
        for (policy, unknown, dropped) in [("warn", 1025, 0), ("drop", 0, 1025), ("error", 0, 1025)]
        {
            let mut args = vec![
                "--schema-routing",
                "--schema-config",
                schema.path().to_str().unwrap(),
                "--on-unknown",
                policy,
            ];
            if named {
                args.extend(["--config", config.to_str().unwrap(), "--ruleset", "local"]);
            } else {
                args.extend(["-r", rules.to_str().unwrap()]);
            }
            let (results, stats) = eval_parity(&args, corpus.path(), &input);
            // Both routing paths fold errored outcomes into the displayed drop count.
            assert_eq!(
                stats[0],
                format!(
                    "Processed 2051 events, 2 detection matches, 0 correlation matches, {unknown} unknown schema, {dropped} dropped."
                )
            );
            assert_eq!(results[0]["matched_fields"][0]["value"], "malware first");
            assert_eq!(results[1]["matched_fields"][0]["value"], "malware last");
            if named {
                assert_eq!(
                    stats[1],
                    "ruleset local: 2 detection matches, 0 correlation matches"
                );
                assert!(results.iter().all(|m| m["ruleset"] == "local"));
            }
        }
    }
}

#[test]
fn named_units_keep_per_event_order_and_when_skips() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rulesets_eval");
    let config = root.join("rsigma.yaml");
    let args = ["--config", config.to_str().unwrap()];
    let mut input = String::new();
    for (i, mut event) in findings(include_bytes!("fixtures/rulesets_eval/events.ndjson"))
        .into_iter()
        .enumerate()
    {
        event["@timestamp"] = json!(1735689600 + i);
        input.push_str(&event.to_string());
        input.push('\n');
    }
    let corpus = temp_file(".ndjson", &input);
    let (results, stats) = eval_parity(&args, corpus.path(), &input);
    let units: Vec<_> = results
        .iter()
        .map(|m| m["ruleset"].as_str().unwrap())
        .collect();
    assert_eq!(
        units,
        [
            "win_a", "win_b", "win_a", "win_a", "win_b", "win_b", "cloud"
        ]
    );
    assert!(stats[3].ends_with("1 events skipped by when"));
}

#[tokio::test]
async fn stdin_emits_the_first_match_before_eof() {
    let rule = temp_file(".yml", SIMPLE_RULE);
    let mut child = tokio::process::Command::new(rsigma_bin())
        .args(["engine", "eval", "-r"])
        .arg(rule.path())
        .args(["--detect-threads", "4", "--output-format", "ndjson"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::time::timeout(Duration::from_secs(10), async {
        input
            .write_all(b"{\"CommandLine\":\"malware\"}\n")
            .await
            .unwrap();
        let line = lines.next_line().await.unwrap().expect("match before EOF");
        let result: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(result["rule_id"], SIMPLE_RULE_ID);
        drop(input);
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .expect("stdin should stream without waiting for a full batch or EOF");
}

#[cfg(feature = "evtx")]
#[test]
fn native_evtx_matches_the_ordered_decoded_stream() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsigma-runtime/tests/fixtures/security.evtx");
    // Match every record and retain the whole event, independent of its field layout.
    let rule = temp_file(
        ".yml",
        r#"
title: All security records
id: all-security
logsource: {product: windows}
detection:
    selection:
        AbsentTestMarker|exists: false
    condition: selection
rsigma.include_event: "true"
"#,
    );
    let args = ["-r", rule.path().to_str().unwrap()];
    let mut input = String::new();
    let mut count = 0;
    let mut reader = rsigma_runtime::EvtxFileReader::open(&path).unwrap();
    for record in reader.records() {
        // Preserve the input ordinal for skipped records as a blank line.
        if let Ok(value) = record {
            input.push_str(&value.to_string());
            count += 1;
        }
        input.push('\n');
    }
    let (results, _) = eval_parity(&args, &path, &input);
    assert_eq!(results.len(), count);
    assert!(results.iter().all(|m| m["event"].is_object()));
    backtest_parity(&args, &path, input.lines().count(), &results);
}
