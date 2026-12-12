//! File boundaries, argument order and output safety for `engine eval -e @path`.

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use serde_json::Value;

use crate::common::{SIMPLE_RULE, rsigma_isolated};

const DIRECT: &[&str] = &["-r", "rules"];
const NAMED: &[&str] = &["--config", "config.yml", "--ruleset", "local"];
const ENGINES: &[&[&str]] = &[
    DIRECT,
    &["-r", "rules", "--schema-routing"],
    NAMED,
    &[
        "--config",
        "config.yml",
        "--ruleset",
        "local",
        "--schema-routing",
    ],
];

fn fixture(rules: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("rules")).unwrap();
    fs::write(dir.path().join("rules/test.yml"), rules).unwrap();
    fs::write(
        dir.path().join("config.yml"),
        "rulesets:\n  local:\n    sources: [rules]\n",
    )
    .unwrap();
    dir
}

fn eval(root: &Path, engine: &[&str], inputs: &[&str]) -> Command {
    let mut cmd = rsigma_isolated();
    cmd.current_dir(root)
        .env("RAYON_NUM_THREADS", "2")
        .args(["engine", "eval", "--output-format", "ndjson"])
        .args(engine);
    for &input in inputs {
        cmd.args(["-e", input]);
    }
    cmd
}

fn findings(bytes: &[u8]) -> Vec<Value> {
    std::str::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn run(root: &Path, engine: &[&str], inputs: &[&str], extra: &[&str]) -> Vec<Value> {
    let result = eval(root, engine, inputs).args(extra).assert().success();
    findings(&result.get_output().stdout)
}

#[test]
fn roots_keep_argument_order_and_each_directory_sorts_by_relative_path() {
    let dir = fixture(SIMPLE_RULE);
    let root = dir.path();
    fs::create_dir_all(root.join("z/b")).unwrap();
    fs::create_dir(root.join("a")).unwrap();
    fs::write(root.join("z/c.jsonl"), r#"{"CommandLine":"malware third"}"#).unwrap();
    fs::write(
        root.join("z/b/a.ndjson"),
        r#"{"CommandLine":"malware second"}"#,
    )
    .unwrap();
    fs::write(root.join("z/b/empty.jsonl"), "").unwrap();
    // The first file ends just short of a batch, without a final newline.
    fs::write(
        root.join("z/a.ndjson"),
        format!(
            "{}{}",
            "{\"CommandLine\":\"clean\"}\n".repeat(254),
            r#"{"CommandLine":"malware first"}"#
        ),
    )
    .unwrap();
    fs::write(root.join("m.jsonl"), r#"{"CommandLine":"malware fourth"}"#).unwrap();
    fs::write(
        root.join("a/a.ndjson"),
        r#"{"CommandLine":"malware fifth"}"#,
    )
    .unwrap();
    fs::write(root.join("a/b.jsonl"), r#"{"CommandLine":"clean"}"#).unwrap();

    let files = [
        "@z/a.ndjson",
        "@z/b/a.ndjson",
        "@z/b/empty.jsonl",
        "@z/c.jsonl",
        "@m.jsonl",
        "@a/a.ndjson",
        "@a/b.jsonl",
    ];
    for engine in [DIRECT, NAMED] {
        let expected: Vec<_> = files
            .into_iter()
            .flat_map(|path| run(root, engine, &[path], &[]))
            .collect();
        let values: Vec<_> = expected
            .iter()
            .map(|m| m["matched_fields"][0]["value"].as_str().unwrap())
            .collect();
        assert_eq!(
            values,
            [
                "malware first",
                "malware second",
                "malware third",
                "malware fourth",
                "malware fifth"
            ]
        );
        for threads in ["1", "4"] {
            eval(root, engine, &["@z", "@m.jsonl", "@a"])
                .args([
                    "--detect-threads",
                    threads,
                    "--fail-on-detection",
                    "-o",
                    "out.ndjson",
                    "--observe-fields",
                    "--observe-fields-report",
                    "report.json",
                ])
                .assert()
                .code(1)
                .stdout(predicates::str::is_empty());
            assert_eq!(
                findings(&fs::read(root.join("out.ndjson")).unwrap()),
                expected
            );
            let report: Value =
                serde_json::from_slice(&fs::read(root.join("report.json")).unwrap()).unwrap();
            assert_eq!(report["summary"]["events_observed"], 260);
        }
    }
}

#[test]
fn skipped_records_are_identified_by_file_and_local_line_number() {
    let dir = fixture(SIMPLE_RULE);
    let root = dir.path();
    fs::write(
        root.join("first.ndjson"),
        "{\"CommandLine\":\"malware\"}\nbad\n",
    )
    .unwrap();
    fs::write(
        root.join("second.jsonl"),
        "{}\n{}\nbad\n{\"CommandLine\":\"malware\"}",
    )
    .unwrap();
    let result = eval(root, DIRECT, &["@first.ndjson", "@second.jsonl"])
        .assert()
        .success();
    let output = result.get_output();
    assert_eq!(findings(&output.stdout).len(), 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for (file, number) in [("first.ndjson", "2"), ("second.jsonl", "3")] {
        assert!(
            stderr.lines().any(|line| {
                line.contains(file)
                    && line
                        .split(|c: char| !c.is_ascii_digit())
                        .any(|n| n == number)
            }),
            "{stderr}"
        );
    }
}

#[cfg(feature = "daemon")]
#[test]
fn json_extensions_force_json_while_other_files_use_the_requested_format() {
    let plain = r#"
title: Plain marker
id: plain
logsource: {category: test}
detection:
    keywords: ['plain-marker']
    condition: keywords
"#;
    let dir = fixture(&format!("{SIMPLE_RULE}\n---\n{plain}"));
    let root = dir.path();
    fs::create_dir(root.join("logs")).unwrap();
    let event = r#"{"CommandLine":"malware"}"#;
    fs::write(root.join("logs/1.JSONL"), event).unwrap();
    fs::write(root.join("logs/2.log"), format!("{event}\nplain-marker")).unwrap();
    fs::write(root.join("logs/3.ndjson"), event).unwrap();
    let rows = run(root, DIRECT, &["@logs"], &["--input-format", "plain"]);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["rule_id"], crate::common::SIMPLE_RULE_ID);
    assert_eq!(rows[1]["rule_id"], "plain");
    assert_eq!(rows[2]["rule_id"], crate::common::SIMPLE_RULE_ID);
}

const CORRELATIONS: &str = r#"
title: Security record
id: observed
logsource: {product: windows}
detection:
    selection: {Channel: Security}
    condition: selection
---
title: Acknowledgment
id: ack
logsource: {product: windows}
detection:
    selection: {Channel: Ack}
    condition: selection
---
title: Repeated record
id: repeated
correlation:
    type: event_count
    rules: [observed]
    group-by: [Computer]
    timespan: 5m
    condition: {gte: 2}
---
title: Unacknowledged record
id: unpaired
correlation:
    type: temporal_ordered
    rules: [observed, ack]
    group-by: [Computer]
    timespan: 5m
    condition: observed and not ack
"#;

#[test]
fn each_file_drains_once_and_starts_with_fresh_correlation_windows() {
    let dir = fixture(CORRELATIONS);
    let root = dir.path();
    fs::create_dir(root.join("logs")).unwrap();
    for n in [1, 2] {
        fs::write(
            root.join(format!("logs/{n}.ndjson")),
            format!(r#"{{"Channel":"Security","Computer":"host","@timestamp":173568960{n}}}"#),
        )
        .unwrap();
    }
    // Same group and timespan in all three files. Only this one has a pair.
    fs::write(
        root.join("last.jsonl"),
        r#"{"Channel":"Security","Computer":"host","@timestamp":1735689603}
{"Channel":"Security","Computer":"host","@timestamp":1735689604}
{"Channel":"Ack","Computer":"host","@timestamp":1735689605}"#,
    )
    .unwrap();
    for &engine in ENGINES {
        let extra = ["--reorder-window", "30s"];
        let rows = run(root, engine, &["@logs", "@last.jsonl"], &extra);
        assert_eq!(rows.len(), 3, "{engine:?}: {rows:?}");
        for (row, start) in rows[..2].iter().zip([1735689601, 1735689602]) {
            assert_eq!(row["rule_id"], "unpaired");
            assert_eq!(row["absence"]["window_start"], start);
        }
        assert_eq!(rows[2]["rule_id"], "repeated");
        assert_eq!(rows[2]["aggregated_value"], 2.0);
        if engine.contains(&"--ruleset") {
            assert!(rows.iter().all(|row| row["ruleset"] == "local"));
        }
        let expected: Vec<_> = ["@logs/1.ndjson", "@logs/2.ndjson", "@last.jsonl"]
            .into_iter()
            .flat_map(|path| run(root, engine, &[path], &extra))
            .collect();
        assert_eq!(rows, expected, "{engine:?}");
    }
}

#[test]
fn inline_json_is_single_valued_and_cannot_be_mixed_with_paths() {
    let dir = fixture(SIMPLE_RULE);
    let event = r#"{"CommandLine":"malware"}"#;
    fs::write(dir.path().join("events.ndjson"), event).unwrap();
    for engine in [DIRECT, NAMED] {
        assert_eq!(run(dir.path(), engine, &[event], &[]).len(), 1);
        for inputs in [
            [event, event],
            [event, "@events.ndjson"],
            ["@events.ndjson", event],
        ] {
            eval(dir.path(), engine, &inputs)
                .assert()
                .failure()
                .stdout(predicates::str::is_empty());
        }
    }
}

#[test]
fn invalid_later_inputs_leave_both_outputs_untouched() {
    let dir = fixture(SIMPLE_RULE);
    let root = dir.path();
    fs::write(root.join("first.ndjson"), r#"{"CommandLine":"malware"}"#).unwrap();
    fs::create_dir(root.join("logs")).unwrap();
    fs::write(root.join("logs/bad.evtx"), "not an EVTX header").unwrap();
    fs::write(root.join("out.ndjson"), "previous findings").unwrap();
    fs::write(root.join("report.json"), "previous report").unwrap();
    for engine in [DIRECT, NAMED] {
        for later in ["@missing.ndjson", "@logs"] {
            eval(root, engine, &["@first.ndjson", later])
                .args([
                    "-o",
                    "out.ndjson",
                    "--observe-fields",
                    "--observe-fields-report",
                    "report.json",
                ])
                .assert()
                .failure();
            assert_eq!(
                fs::read_to_string(root.join("out.ndjson")).unwrap(),
                "previous findings"
            );
            assert_eq!(
                fs::read_to_string(root.join("report.json")).unwrap(),
                "previous report"
            );
        }
    }
}

#[test]
fn neither_output_can_alias_a_later_input_or_create_a_directory_member() {
    let dir = fixture(SIMPLE_RULE);
    let root = dir.path();
    fs::create_dir_all(root.join("logs/sub")).unwrap();
    let input = root.join("logs/sub/later.ndjson");
    let event = r#"{"CommandLine":"malware sentinel"}"#;
    fs::write(root.join("first.ndjson"), "{}").unwrap();
    fs::write(&input, event).unwrap();
    fs::hard_link(&input, root.join("hardlink")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&input, root.join("symlink")).unwrap();
    fs::write(root.join("safe"), "unchanged").unwrap();
    fs::hard_link(root.join("safe"), root.join("safe-alias")).unwrap();
    for engine in [DIRECT, NAMED] {
        for (later, collision) in [
            ("@logs/sub/later.ndjson", "logs/sub/later.ndjson"),
            ("@logs", "hardlink"),
            #[cfg(unix)]
            ("@logs/sub/later.ndjson", "symlink"),
            ("@logs", "logs/sub/new.json"),
            // The two outputs also must not overwrite one another.
            ("@logs", "safe-alias"),
        ] {
            for (output, report) in [(collision, "safe"), ("safe", collision)] {
                eval(root, engine, &["@first.ndjson", later])
                    .args([
                        "-o",
                        output,
                        "--observe-fields",
                        "--observe-fields-report",
                        report,
                    ])
                    .assert()
                    .failure();
                assert_eq!(fs::read_to_string(&input).unwrap(), event);
                assert_eq!(fs::read_to_string(root.join("safe")).unwrap(), "unchanged");
                assert!(!root.join("logs/sub/new.json").exists());
            }
        }
    }
}

#[cfg(feature = "evtx")]
mod mixed {
    use super::*;
    use rsigma_runtime::{EvtxFileReader, EvtxShape};

    const SECURITY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../rsigma-runtime/tests/fixtures/security.evtx"
    );
    // The directory sorts EVTX first. Explicit roots replay the same files in reverse.
    const ORDERS: &[&[&str]] = &[&["@logs"], &["@logs/b.ndjson", "@logs/a.EVTX"]];

    // Replay the same record through both readers, with conflicting clocks and
    // no product field. Selecting on the nested ID and matching on flat Channel
    // also requires --evtx-shape both to reach the directory's EVTX reader.
    fn inputs(root: &Path) -> (String, i64) {
        fs::create_dir(root.join("logs")).unwrap();
        fs::copy(SECURITY, root.join("logs/a.EVTX")).unwrap();
        let mut reader = EvtxFileReader::open_with_shape(SECURITY, EvtxShape::Both).unwrap();
        let mut record = reader.records().next().unwrap().unwrap();
        let time = chrono::DateTime::parse_from_rfc3339(record["TimeCreated"].as_str().unwrap())
            .unwrap()
            .timestamp();
        let filter = format!(
            r#"select(.Event.System.EventRecordID == {}) | . + {{"@timestamp": 946684800}}"#,
            record["EventRecordID"]
        );
        record["Computer"] = "json".into();
        fs::write(root.join("logs/b.ndjson"), record.to_string()).unwrap();
        (filter, time)
    }

    #[test]
    fn timestamp_precedence_is_per_file_unless_explicitly_overridden() {
        let dir = fixture(CORRELATIONS);
        let root = dir.path();
        let (filter, system_time) = inputs(root);
        let generic = 946_684_800;
        assert_ne!(system_time, generic);
        for &engine in ENGINES {
            for &order in ORDERS {
                let mut args = vec!["--evtx-shape", "both", "--jq", filter.as_str()];
                let rows = run(root, engine, order, &args);
                assert_eq!(rows.len(), 2, "{engine:?} {order:?}");
                let expected = if order == ORDERS[0] {
                    [system_time, generic]
                } else {
                    [generic, system_time]
                };
                for (row, time) in rows.iter().zip(expected) {
                    assert_eq!(row["rule_id"], "unpaired");
                    assert_eq!(row["absence"]["window_start"], time, "{engine:?} {order:?}");
                }
                args.extend(["--timestamp-field", "@timestamp"]);
                let rows = run(root, engine, order, &args);
                assert_eq!(rows.len(), 2);
                assert!(
                    rows.iter()
                        .all(|row| row["absence"]["window_start"] == generic)
                );
            }
        }
    }

    #[test]
    fn directory_applies_the_selected_shape_to_evtx_files_on_both_sides_of_json() {
        let dir = fixture(CORRELATIONS);
        let root = dir.path();
        let (filter, system_time) = inputs(root);
        fs::create_dir(root.join("logs/sub")).unwrap();
        fs::copy(SECURITY, root.join("logs/sub/c.evtx")).unwrap();
        let rows = run(
            root,
            DIRECT,
            &["@logs"],
            &["--evtx-shape", "both", "--jq", &filter],
        );
        let times: Vec<_> = rows
            .iter()
            .map(|row| row["absence"]["window_start"].as_i64().unwrap())
            .collect();
        assert_eq!(times, [system_time, 946_684_800, system_time]);
    }

    #[test]
    fn windows_fallback_is_evtx_only_opt_in_and_weaker_than_static_product() {
        let dir = fixture(
            r#"
title: Windows record
id: win
logsource: {product: windows}
detection:
    selection: {Channel: Security}
    condition: selection
---
title: Linux record
id: linux
logsource: {product: linux}
detection:
    selection: {Channel: Security}
    condition: selection
"#,
        );
        let root = dir.path();
        let (filter, _) = inputs(root);
        // Project both records to generic JSON. Otherwise the schema router
        // independently infers Windows from Event.System or EventID + Channel,
        // masking the input-specific fallback this test isolates.
        let filter = format!("{filter} | {{Channel: .Channel, Computer: .Computer}}");
        for &engine in ENGINES {
            for &order in ORDERS {
                let cases: &[(&[&str], usize, usize)] = &[
                    (&[], 2, 2),
                    (&["--logsource-routing"], 2, 1),
                    (
                        &["--logsource-routing", "--event-logsource", "product=linux"],
                        0,
                        2,
                    ),
                ];
                for &(flags, windows, linux) in cases {
                    let mut args = vec![
                        "--evtx-shape",
                        "both",
                        "--jq",
                        filter.as_str(),
                        "--include-event",
                    ];
                    args.extend_from_slice(flags);
                    let rows = run(root, engine, order, &args);
                    let count = |id: &str| rows.iter().filter(|m| m["rule_id"] == id).count();
                    assert_eq!(count("win"), windows, "{engine:?} {order:?} {args:?}");
                    assert_eq!(count("linux"), linux, "{engine:?} {order:?} {args:?}");
                    if linux == 1 {
                        let row = rows.iter().find(|m| m["rule_id"] == "linux").unwrap();
                        assert_eq!(row["event"]["Computer"], "json");
                    }
                }
            }
        }
    }
}
