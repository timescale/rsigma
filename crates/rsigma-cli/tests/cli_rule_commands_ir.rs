//! Collection commands reading IR documents.

use std::path::{Path, PathBuf};
use std::process::Output;

use crate::common::rsigma;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn rule_lower_fixture(name: &str) -> PathBuf {
    fixtures().join("rule_lower").join(name)
}

fn lower(yaml: &Path) -> tempfile::NamedTempFile {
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

fn write_document(text: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
    file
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

#[test]
fn fields_lists_document_fields() {
    let document = lower(&rule_lower_fixture("whoami.yml"));
    let output = run(&[
        "rule",
        "fields",
        "--rules",
        document.path().to_str().unwrap(),
        "--output-format",
        "ndjson",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Image"), "{}", stdout(&output));
}

#[test]
fn explain_document_rule() {
    let document = lower(&rule_lower_fixture("whoami.yml"));
    let output = run(&[
        "engine",
        "explain",
        "--rules",
        document.path().to_str().unwrap(),
        "--event",
        r#"{"Image":"C:\\whoami.exe","product":"windows","category":"process_creation"}"#,
        "--output-format",
        "ndjson",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Whoami"), "{}", stdout(&output));
}

#[test]
fn test_document_exemplars() {
    let yaml = fixtures().join("test/whoami.yml");
    let document = lower(&yaml);
    let output = run(&[
        "rule",
        "test",
        "--rules",
        document.path().to_str().unwrap(),
        "--output-format",
        "json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["summary"]["exemplars"], 2);
}

#[test]
fn coverage_document_tags() {
    let yaml = tempfile::Builder::new().suffix(".yml").tempfile().unwrap();
    std::fs::write(
        yaml.path(),
        "title: Tagged\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\ntags: [attack.t1110]\n",
    )
    .unwrap();
    let document = lower(yaml.path());
    let output = run(&[
        "rule",
        "coverage",
        "--rules",
        document.path().to_str().unwrap(),
        "--output-format",
        "json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report = stdout(&output).to_lowercase();
    assert!(report.contains("t1110"), "{report}");
}

#[test]
fn hygiene_document() {
    let document = lower(&rule_lower_fixture("whoami.yml"));
    let output = run(&[
        "rule",
        "hygiene",
        "--rules",
        document.path().to_str().unwrap(),
        "--output-format",
        "json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert!(report.get("rules").is_some(), "{}", stdout(&output));
}

#[test]
fn pipeline_diff_document() {
    let document = lower(&rule_lower_fixture("field_mapping_pipeline.yml"));
    let pipeline = rule_lower_fixture("field_mapping.yml");
    let output = run(&[
        "pipeline",
        "diff",
        "--rules",
        document.path().to_str().unwrap(),
        "--pipeline",
        pipeline.to_str().unwrap(),
        "--output-format",
        "json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report = stdout(&output);
    assert!(report.contains("process.command_line"), "{report}");
}

#[test]
fn ruleset_build_emits_document_rules_as_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let documents = dir.path().join("documents");
    let output_dir = dir.path().join("out");
    std::fs::create_dir_all(&documents).unwrap();
    let document = lower(&rule_lower_fixture("whoami.yml"));
    std::fs::copy(document.path(), documents.join("rule.json")).unwrap();
    let config = dir.path().join("rsigma.yaml");
    std::fs::write(
        &config,
        format!(
            "rulesets:\n  local:\n    sources:\n      - {}\n    output: {}\n",
            documents.display(),
            output_dir.display()
        ),
    )
    .unwrap();

    let output = run(&[
        "ruleset",
        "build",
        "local",
        "--config",
        config.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let built = find_yaml(&output_dir).expect("built YAML rule");
    let text = std::fs::read_to_string(built).unwrap();
    assert!(text.contains("title: Whoami"), "{text}");
}

fn find_yaml(dir: &Path) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_yaml(&path) {
                return Some(found);
            }
        } else if path
            .extension()
            .is_some_and(|ext| ext == "yml" || ext == "yaml")
        {
            return Some(path);
        }
    }
    None
}

#[test]
fn validate_document() {
    let document = lower(&rule_lower_fixture("whoami.yml"));
    let output = run(&["rule", "validate", document.path().to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let summary = stdout(&output);
    for line in [
        "Detection rules:   1",
        "Parse errors:      0",
        "Compiled OK:       1",
        "Compile errors:    0",
    ] {
        assert!(summary.contains(line), "{line}: {summary}");
    }
}

#[test]
fn validate_reports_broken_document() {
    let document = lower(&rule_lower_fixture("whoami.yml"));
    let broken = std::fs::read_to_string(document.path())
        .unwrap()
        .replace("\"ir_schema_version\":4", "\"ir_schema_version\":3");
    let broken = write_document(&broken);
    let output = run(&[
        "rule",
        "validate",
        "--verbose",
        broken.path().to_str().unwrap(),
    ]);
    let combined = format!("{}{}", stdout(&output), stderr(&output));
    assert!(
        combined.contains("IR schema version 3 is not supported"),
        "{combined}"
    );
    let broken_yaml = tempfile::Builder::new().suffix(".yml").tempfile().unwrap();
    std::fs::write(broken_yaml.path(), "42").unwrap();
    let yaml_output = run(&[
        "rule",
        "validate",
        "--verbose",
        broken_yaml.path().to_str().unwrap(),
    ]);
    assert!(!yaml_output.status.success(), "{}", stdout(&yaml_output));
    assert_eq!(output.status.code(), yaml_output.status.code());
}

#[test]
fn parse_document_prints_ast() {
    let document = lower(&rule_lower_fixture("whoami.yml"));
    let output = run(&["rule", "parse", document.path().to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("\"rules\""), "{}", stdout(&output));
}

#[test]
fn stdin_document_prints_ast() {
    let document = lower(&rule_lower_fixture("whoami.yml"));
    let text = std::fs::read_to_string(document.path()).unwrap();
    let output = rsigma()
        .args(["rule", "stdin"])
        .write_stdin(text)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("\"rules\""),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn lower_round_trips_a_document() {
    let golden_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/rule_lower");
    let version = env!("CARGO_PKG_VERSION");
    for entry in std::fs::read_dir(&golden_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let golden = std::fs::read_to_string(&path).unwrap();
        let restored = golden.replace(
            "\"producer\":\"rsigma VERSION\"",
            &format!("\"producer\":\"rsigma {version}\""),
        );
        let document = write_document(&restored);
        let output = run(&[
            "rule",
            "lower",
            document.path().to_str().unwrap(),
            "--output-format",
            "ndjson",
        ]);
        assert!(output.status.success(), "{name}: {}", stderr(&output));
        let actual = stdout(&output).trim_end().replace(
            &format!("\"producer\":\"rsigma {version}\""),
            "\"producer\":\"rsigma VERSION\"",
        );
        assert_eq!(actual, golden.trim_end(), "{name} did not round-trip");
    }
}
