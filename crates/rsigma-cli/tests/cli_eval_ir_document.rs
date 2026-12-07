//! Evaluating IR documents through every rule-loading path.

use std::path::{Path, PathBuf};
use std::process::Output;

use crate::common::rsigma;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn rule_lower_fixture(name: &str) -> PathBuf {
    fixtures().join("rule_lower").join(name)
}

fn lower_to_file(yaml: &Path) -> tempfile::NamedTempFile {
    let output = rsigma()
        .args([
            "rule",
            "lower",
            yaml.to_str().unwrap(),
            "--output-format",
            "ndjson",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::io::Write::write_all(&mut file, &output.stdout).unwrap();
    file
}

fn assert_same_matches(yaml_output: &Output, document_output: &Output) {
    assert!(
        yaml_output.status.success(),
        "{}",
        String::from_utf8_lossy(&yaml_output.stderr)
    );
    assert!(
        document_output.status.success(),
        "{}",
        String::from_utf8_lossy(&document_output.stderr)
    );
    assert!(
        !yaml_output.stdout.is_empty(),
        "the YAML rules match: {}",
        String::from_utf8_lossy(&yaml_output.stderr)
    );
    assert_eq!(yaml_output.stdout, document_output.stdout);
}

fn eval(rules: &Path, event: &str) -> Output {
    rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rules.to_str().unwrap(),
            "--event",
            event,
            "--output-format",
            "ndjson",
        ])
        .output()
        .unwrap()
}

#[test]
fn detections_match_yaml() {
    let yaml = rule_lower_fixture("whoami.yml");
    let document = lower_to_file(&yaml);
    let event = r#"{"Image":"C:\\whoami.exe","product":"windows","category":"process_creation"}"#;
    let yaml_output = eval(&yaml, event);
    let document_output = eval(document.path(), event);
    assert_same_matches(&yaml_output, &document_output);
}

#[test]
fn correlations_match_yaml() {
    let yaml = rule_lower_fixture("event_count.yml");
    let document = lower_to_file(&yaml);
    let events = fixtures().join("ir_documents/correlation_events.ndjson");
    let event_arg = format!("@{}", events.display());
    let yaml_output = eval(&yaml, &event_arg);
    let document_output = eval(document.path(), &event_arg);
    assert_same_matches(&yaml_output, &document_output);
}

#[test]
fn directory_of_documents_matches_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let yaml_dir = dir.path().join("yaml");
    let document_dir = dir.path().join("documents");
    std::fs::create_dir_all(&yaml_dir).unwrap();
    std::fs::create_dir_all(&document_dir).unwrap();
    let first = "title: First\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\a.exe'\n    condition: selection\n";
    let second = "title: Second\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\b.exe'\n    condition: selection\n";
    std::fs::write(yaml_dir.join("first.yml"), first).unwrap();
    std::fs::write(yaml_dir.join("second.yml"), second).unwrap();
    let first_doc = lower_to_file(&yaml_dir.join("first.yml"));
    let second_doc = lower_to_file(&yaml_dir.join("second.yml"));
    std::fs::copy(first_doc.path(), document_dir.join("first.json")).unwrap();
    std::fs::copy(second_doc.path(), document_dir.join("second.json")).unwrap();
    std::fs::write(document_dir.join("third.yml"), "title: Third\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\c.exe'\n    condition: selection\n").unwrap();

    let event = r#"{"Image":"C:\\a.exe","product":"windows"}"#;
    let yaml_output = eval(&yaml_dir, event);
    let document_output = eval(&document_dir, event);
    assert_same_matches(&yaml_output, &document_output);
}

#[test]
fn ruleset_with_document_source_matches_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let yaml_dir = dir.path().join("yaml");
    let document_dir = dir.path().join("documents");
    std::fs::create_dir_all(&yaml_dir).unwrap();
    std::fs::create_dir_all(&document_dir).unwrap();
    let rule = "title: Selected\nid: 11111111-1111-4111-8111-111111111111\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\whoami.exe'\n    condition: selection\nlevel: low\n";
    std::fs::write(yaml_dir.join("rule.yml"), rule).unwrap();
    let document = lower_to_file(&yaml_dir.join("rule.yml"));
    std::fs::copy(document.path(), document_dir.join("rule.json")).unwrap();

    let config = |source: &str| {
        format!(
            "rulesets:\n  local:\n    sources:\n      - {source}\n    include:\n      - id: [11111111-1111-4111-8111-111111111111]\n    overlays:\n      - id: 11111111-1111-4111-8111-111111111111\n        set:\n          level: high\n"
        )
    };
    let yaml_config = dir.path().join("yaml.yaml");
    let document_config = dir.path().join("documents.yaml");
    std::fs::write(&yaml_config, config(&yaml_dir.display().to_string())).unwrap();
    std::fs::write(
        &document_config,
        config(&document_dir.display().to_string()),
    )
    .unwrap();

    let event = r#"{"Image":"C:\\whoami.exe","product":"windows"}"#;
    let run = |config: &Path| {
        rsigma()
            .args([
                "engine",
                "eval",
                "--config",
                config.to_str().unwrap(),
                "--ruleset",
                "local",
                "--event",
                event,
                "--output-format",
                "ndjson",
            ])
            .output()
            .unwrap()
    };
    let yaml_output = run(&yaml_config);
    let document_output = run(&document_config);
    assert_same_matches(&yaml_output, &document_output);
}

fn document_text() -> String {
    let yaml = rule_lower_fixture("whoami.yml");
    let output = rsigma()
        .args([
            "rule",
            "lower",
            yaml.to_str().unwrap(),
            "--output-format",
            "ndjson",
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_string()
}

fn write_and_eval(contents: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    std::fs::write(&path, contents).unwrap();
    eval(
        &path,
        r#"{"Image":"C:\\whoami.exe","product":"windows","category":"process_creation"}"#,
    )
}

fn assert_rule_error(output: &Output, fragment: &str) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(fragment), "{stderr}");
}

#[test]
fn version_mismatch_is_a_rule_error() {
    let text = document_text().replace("\"ir_schema_version\":4", "\"ir_schema_version\":3");
    assert_rule_error(
        &write_and_eval(&text),
        "IR schema version 3 is not supported",
    );
}

#[test]
fn wrong_format_is_a_rule_error() {
    let text = document_text().replace("\"rsigma-ir\"", "\"other-format\"");
    assert_rule_error(&write_and_eval(&text), "expected format \"rsigma-ir\"");
}

#[test]
fn malformed_json_is_a_rule_error() {
    assert_rule_error(
        &write_and_eval("{\"format\":\"rsigma-ir\","),
        "invalid IR document JSON",
    );
}

#[test]
fn unknown_key_is_a_rule_error() {
    let text = document_text().replacen("\"matcher\":", "\"matchr\":", 1);
    assert_rule_error(&write_and_eval(&text), "unknown key");
}

#[test]
fn too_deep_is_a_rule_error() {
    let text = format!(
        "{{\"format\":\"rsigma-ir\",\"ir_schema_version\":4,\"rules\":{}}}",
        "[".repeat(2000)
    );
    assert_rule_error(&write_and_eval(&text), "nests deeper than");
}

#[test]
fn json_sigma_rule_still_loads() {
    let rule = r#"{"title":"JSON rule","logsource":{"product":"windows"},"detection":{"selection":{"Image|endswith":"\\whoami.exe"},"condition":"selection"}}"#;
    let output = write_and_eval(rule);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("JSON rule"), "{stdout}");
}
