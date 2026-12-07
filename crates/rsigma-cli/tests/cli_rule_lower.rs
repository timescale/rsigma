//! `rsigma rule lower` goldens and behavior.

use std::path::{Path, PathBuf};

use crate::common::{assert_golden, rsigma};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rule_lower")
}

fn fixture(name: &str) -> PathBuf {
    fixtures().join(name)
}

fn normalize_producer(output: &str) -> String {
    let version = env!("CARGO_PKG_VERSION");
    output.replace(
        &format!("\"producer\":\"rsigma {version}\""),
        "\"producer\":\"rsigma VERSION\"",
    )
}

fn lower(args: &[&str]) -> std::process::Output {
    rsigma()
        .args(["rule", "lower"])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn lower_goldens() {
    let cases: &[(&str, &[&str])] = &[
        ("whoami", &[]),
        ("keywords", &[]),
        ("selectors", &[]),
        ("regex_flags", &[]),
        ("numeric_and_cidr", &[]),
        ("fieldref", &[]),
        ("expand", &[]),
        ("neq", &[]),
        ("event_count", &[]),
        ("temporal_extended", &[]),
        ("session_window", &[]),
        ("array_scope", &[]),
        ("array_paths", &[]),
        ("n_of_selector", &[]),
        ("filter_applied", &[]),
    ];
    for (name, extra) in cases {
        let path = fixture(&format!("{name}.yml"));
        let mut args = vec![path.to_str().unwrap(), "--output-format", "ndjson"];
        args.extend_from_slice(extra);
        let output = lower(&args);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!(
                "\"producer\":\"rsigma {}\"",
                env!("CARGO_PKG_VERSION")
            )),
            "{name}: producer missing: {stdout}"
        );
        let normalized = normalize_producer(stdout.trim_end());
        assert_golden(&format!("rule_lower/{name}.json"), &normalized);
    }

    let pipeline = fixture("field_mapping.yml");
    let path = fixture("field_mapping_pipeline.yml");
    let output = lower(&[
        path.to_str().unwrap(),
        "--output-format",
        "ndjson",
        "-p",
        pipeline.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let normalized = normalize_producer(stdout.trim_end());
    assert_golden("rule_lower/field_mapping_pipeline.json", &normalized);
}

#[test]
fn ndjson_is_one_compact_line() {
    let path = fixture("whoami.yml");
    let output = lower(&[path.to_str().unwrap(), "--output-format", "ndjson"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.trim_end().lines().count(), 1, "{stdout}");
    let value: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(value["format"], "rsigma-ir");
}

#[test]
fn ruleset_input_matches_paths() {
    let path = fixture("whoami.yml");
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        config.path(),
        format!(
            "rulesets:\n  local:\n    sources:\n      - {}\n",
            path.display()
        ),
    )
    .unwrap();

    let by_path = lower(&[path.to_str().unwrap(), "--output-format", "ndjson"]);
    assert!(
        by_path.status.success(),
        "{}",
        String::from_utf8_lossy(&by_path.stderr)
    );

    let by_ruleset = lower(&[
        "--ruleset",
        "local",
        "--config",
        config.path().to_str().unwrap(),
        "--output-format",
        "ndjson",
    ]);
    assert!(
        by_ruleset.status.success(),
        "{}",
        String::from_utf8_lossy(&by_ruleset.stderr)
    );
    assert_eq!(
        normalize_producer(String::from_utf8_lossy(&by_path.stdout).trim_end()),
        normalize_producer(String::from_utf8_lossy(&by_ruleset.stdout).trim_end())
    );
}

const BAD_RULE: &str = "title: Bad rule\nid: bad-rule\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Field|expand: 'a*b%x%'\n    condition: selection\n";

const GOOD_RULE: &str = "title: Good rule\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";

#[test]
fn lowering_error_is_strict() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.yml"), BAD_RULE).unwrap();
    let output = lower(&[dir.path().to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("error: rule '"), "{stderr}");
}

const UNPARSABLE_RULE: &str = "title: Unparsable\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: missing\n";

#[test]
fn parse_error_is_strict() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("good.yml"), GOOD_RULE).unwrap();
    std::fs::write(dir.path().join("broken.yml"), UNPARSABLE_RULE).unwrap();
    std::fs::write(
        dir.path().join("broken.json"),
        r#"{"format":"rsigma-ir","ir_schema_version":3,"rules":[]}"#,
    )
    .unwrap();
    let output = lower(&[dir.path().to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    let broken_yaml = dir.path().join("broken.yml");
    assert!(
        stderr.contains(&format!(
            "error: {}: Invalid detection: condition references unknown detection identifier 'missing'",
            broken_yaml.display()
        )),
        "{stderr}"
    );
    assert!(
        stderr.lines().any(|line| line.starts_with("error: ")
            && line.contains("IR schema version 3 is not supported")),
        "{stderr}"
    );
    assert!(
        !stderr.contains("parse errors while loading rules"),
        "{stderr}"
    );
}

#[test]
fn parse_error_in_the_only_rule_is_strict() {
    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().join("broken.yml");
    std::fs::write(&broken, UNPARSABLE_RULE).unwrap();
    let output = lower(&[broken.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(
        stderr.contains(&format!("error: {}: ", broken.display())),
        "{stderr}"
    );
}

#[test]
fn skip_unsupported_skips_parse_errors() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("good.yml"), GOOD_RULE).unwrap();
    std::fs::write(dir.path().join("broken.yml"), UNPARSABLE_RULE).unwrap();
    let output = lower(&[
        dir.path().to_str().unwrap(),
        "--skip-unsupported",
        "--output-format",
        "ndjson",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let document: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim_end()).unwrap();
    assert_eq!(document["rules"].as_array().unwrap().len(), 1);
    assert_eq!(document["rules"][0]["metadata"]["title"], "Good rule");
    assert!(
        stderr.contains(&format!(
            "warning: skipping {}: ",
            dir.path().join("broken.yml").display()
        )),
        "{stderr}"
    );
}

#[test]
fn skip_unsupported_keeps_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.yml"), BAD_RULE).unwrap();
    std::fs::write(dir.path().join("good.yml"), GOOD_RULE).unwrap();
    let output = lower(&[
        dir.path().to_str().unwrap(),
        "--skip-unsupported",
        "--output-format",
        "ndjson",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let document: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(document["rules"].as_array().unwrap().len(), 1);
    assert_eq!(document["rules"][0]["metadata"]["title"], "Good rule");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning: skipping rule 'Bad rule'"),
        "{stderr}"
    );
}

#[test]
fn skip_unsupported_drops_dependent_correlation() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.yml"), BAD_RULE).unwrap();
    std::fs::write(
        dir.path().join("correlation.yml"),
        "title: Depends on bad\nid: depends\ncorrelation:\n    type: event_count\n    rules: [bad-rule]\n    group-by: [User]\n    timespan: 5m\n    condition:\n        gte: 2\n",
    )
    .unwrap();
    let output = lower(&[
        dir.path().to_str().unwrap(),
        "--skip-unsupported",
        "--output-format",
        "ndjson",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let document: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert!(document["correlations"].as_array().unwrap().is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning: skipping correlation 'Depends on bad'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("it references skipped rule 'bad-rule'"),
        "{stderr}"
    );
}

#[test]
fn multiple_paths_merge() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.yml");
    let second = dir.path().join("second.yml");
    std::fs::write(
        &first,
        "title: First\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n",
    )
    .unwrap();
    std::fs::write(
        &second,
        "title: Second\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 2\n    condition: selection\n",
    )
    .unwrap();
    let output = lower(&[
        first.to_str().unwrap(),
        second.to_str().unwrap(),
        "--output-format",
        "ndjson",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let document: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    let titles: Vec<&str> = document["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["metadata"]["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["First", "Second"]);
}
