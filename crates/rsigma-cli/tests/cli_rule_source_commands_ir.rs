//! Lint, fix, format, and scaffold on IR documents.

use std::process::Output;

use crate::common::rsigma;

fn lower_yaml(text: &str) -> tempfile::NamedTempFile {
    let mut yaml = tempfile::Builder::new().suffix(".yml").tempfile().unwrap();
    std::io::Write::write_all(&mut yaml, text.as_bytes()).unwrap();
    let output = rsigma()
        .args([
            "rule",
            "lower",
            yaml.path().to_str().unwrap(),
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
    let mut document = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::io::Write::write_all(&mut document, &output.stdout).unwrap();
    document
}

fn run(args: &[&str]) -> Output {
    rsigma().args(args).output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

const NO_DESCRIPTION: &str = "title: No description\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";

const DUPLICATE_TAGS: &str = "title: Duplicate tags\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\ntags: [attack.t1110, attack.t1110]\n";

#[test]
fn lint_document_reports_rule_findings() {
    let document = lower_yaml(NO_DESCRIPTION);
    let output = run(&["rule", "lint", document.path().to_str().unwrap()]);
    let combined = format!("{}{}", stdout(&output), stderr(&output));
    assert!(combined.contains("missing_description"), "{combined}");
    assert!(combined.contains("/rules/0"), "{combined}");
}

#[test]
fn lint_directory_mixes_yaml_and_documents() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("yaml.yml"), NO_DESCRIPTION).unwrap();
    let document = lower_yaml(NO_DESCRIPTION);
    std::fs::copy(document.path(), dir.path().join("document.json")).unwrap();
    let output = run(&["rule", "lint", dir.path().to_str().unwrap()]);
    let combined = format!("{}{}", stdout(&output), stderr(&output));
    assert!(combined.contains("Checked 2 file(s)"), "{combined}");
    assert!(combined.contains("/rules/0"), "{combined}");
}

#[test]
fn lint_broken_document_is_ir_document_error() {
    let document = lower_yaml(NO_DESCRIPTION);
    let broken = std::fs::read_to_string(document.path())
        .unwrap()
        .replace("\"ir_schema_version\":4", "\"ir_schema_version\":3");
    let mut file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::io::Write::write_all(&mut file, broken.as_bytes()).unwrap();
    let output = run(&["rule", "lint", file.path().to_str().unwrap()]);
    let combined = format!("{}{}", stdout(&output), stderr(&output));
    assert!(combined.contains("ir_document_error"), "{combined}");
}

#[test]
fn lint_schema_on_document() {
    let document = lower_yaml(NO_DESCRIPTION);
    let schema = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::fs::write(
        schema.path(),
        r#"{"type":"object","required":["title","logsource","detection","bogus"]}"#,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(document.path(), dir.path().join("document.json")).unwrap();
    for path in [document.path(), dir.path()] {
        let output = run(&[
            "rule",
            "lint",
            path.to_str().unwrap(),
            "--schema",
            schema.path().to_str().unwrap(),
        ]);
        let combined = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            combined.contains(
                "error[schema_violation]: schema: \"bogus\" is a required property\n    --> /rules/0\n"
            ),
            "{}: {combined}",
            path.display()
        );
    }
}

#[test]
fn lint_fix_rewrites_document() {
    let document = lower_yaml(DUPLICATE_TAGS);
    let output = run(&["rule", "lint", document.path().to_str().unwrap(), "--fix"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = std::fs::read_to_string(document.path()).unwrap();
    let decoded: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(
        decoded["rules"][0]["metadata"]["tags"],
        serde_json::json!(["attack.t1110"])
    );
}

#[test]
fn fmt_check_flags_non_canonical_document() {
    let document = lower_yaml(NO_DESCRIPTION);
    let output = run(&["rule", "fmt", "--check", document.path().to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("Would reformat"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn fmt_write_canonicalizes_document() {
    let document = lower_yaml(NO_DESCRIPTION);
    let output = run(&["rule", "fmt", "--write", document.path().to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = std::fs::read_to_string(document.path()).unwrap();
    assert!(text.starts_with("{\n  \"correlations\""), "{text}");
    let decoded: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded["format"], "rsigma-ir");
}

#[test]
fn fmt_stdin_document() {
    let document = lower_yaml(NO_DESCRIPTION);
    let text = std::fs::read_to_string(document.path()).unwrap();
    let output = rsigma()
        .args(["rule", "fmt", "-"])
        .write_stdin(text)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("Would reformat: <stdin>"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn doc_scaffold_in_place_document() {
    let document = lower_yaml(NO_DESCRIPTION);
    let output = run(&[
        "rule",
        "doc",
        "--scaffold",
        "--in-place",
        document.path().to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = std::fs::read_to_string(document.path()).unwrap();
    let decoded: serde_json::Value = serde_json::from_str(&text).unwrap();
    let attributes = &decoded["rules"][0]["metadata"]["custom_attributes"];
    assert!(
        attributes.get("rsigma.ads.strategy").is_some(),
        "{attributes}"
    );
}

#[test]
fn doc_scaffold_prints_json_for_document() {
    let document = lower_yaml(NO_DESCRIPTION);
    let output = run(&[
        "rule",
        "doc",
        "--scaffold",
        document.path().to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let value: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert!(
        value["custom_attributes"]
            .get("rsigma.ads.strategy")
            .is_some(),
        "{value}"
    );
}

#[test]
fn format_document_round_trip() {
    let document = lower_yaml(NO_DESCRIPTION);
    let canonical = run(&["rule", "fmt", "--stdout", document.path().to_str().unwrap()]);
    assert!(canonical.status.success(), "{}", stderr(&canonical));
    let again = rsigma()
        .args(["rule", "fmt", "-"])
        .write_stdin(stdout(&canonical))
        .output()
        .unwrap();
    assert!(again.status.success());
    assert!(
        stderr(&again).contains("already formatted"),
        "{}",
        stderr(&again)
    );
}
