//! Integration tests for the lint subcommand.

use crate::common;

use common::{rsigma, temp_file};
use predicates::prelude::*;

const LINT_VALID_RULE: &str = r#"
title: Valid Rule
id: 929a690e-bef0-4204-a928-ef5e620d6fcc
status: test
description: A valid detection rule for testing
author: tester
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
level: medium
tags:
    - attack.execution
    - attack.t1059
date: '2025-01-15'
modified: '2025-06-01'
"#;

const LINT_INVALID_LEVEL: &str = r#"
title: Bad Level
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: important
"#;

const LINT_INVALID_STATUS: &str = r#"
title: Bad Status
status: invalid_status
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"#;

const LINT_INVALID_DATE: &str = r#"
title: Bad Date
date: 'Jan 2025'
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"#;

const LINT_INVALID_TAGS: &str = r#"
title: Bad Tags
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
tags:
    - 'Invalid Tag'
    - attack.execution
    - attack.execution
"#;

const LINT_MISSING_DETECTION: &str = r#"
title: No Detection
logsource:
    category: test
"#;

const LINT_DEPRECATED_NO_RELATED: &str = r#"
title: Deprecated Rule
status: deprecated
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"#;

const LINT_VALID_CORRELATION: &str = r#"
title: Brute Force
description: Correlation for brute force detection
author: tester
correlation:
    type: event_count
    rules:
        - 929a690e-bef0-4204-a928-ef5e620d6fcc
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 100
level: high
"#;

const LINT_INVALID_CORRELATION: &str = r#"
title: Bad Correlation
correlation:
    type: invalid_type
    rules:
        - some-rule
    timespan: 1hour
"#;

const LINT_VALID_FILTER: &str = r#"
title: Filter Admin
description: Filter for admin users
author: tester
logsource:
    category: process_creation
    product: windows
filter:
    rules:
        - 929a690e-bef0-4204-a928-ef5e620d6fcc
    selection:
        User|startswith: 'adm_'
    condition: selection
"#;

const LINT_FILTER_WITH_LEVEL: &str = r#"
title: Filter With Level
logsource:
    category: test
level: high
filter:
    rules:
        - some-rule
    selection:
        User: admin
    condition: selection
"#;

const LINT_MULTI_DOC: &str = r#"
action: global
logsource:
    product: windows
---
title: Rule A
detection:
    selection:
        EventID: 1
    condition: selection
level: high
---
title: Rule B
detection:
    selection:
        EventID: 2
    condition: selection
level: invalid_level
"#;

/// Reporter fixture: logsource and selection live on `action: global`.
const LINT_GLOBAL_INHERITANCE: &str = r#"
action: global
logsource:
    product: linux
detection:
    sel:
        field: value
---
title: Variant
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
detection:
    condition: sel
level: low
"#;

#[test]
fn lint_valid_rule_passes() {
    let rule = temp_file(".yml", LINT_VALID_RULE);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("0 failed"));
}

#[test]
fn lint_valid_rule_verbose() {
    let rule = temp_file(".yml", LINT_VALID_RULE);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap(), "--verbose"])
        .assert()
        .success()
        .stdout(predicate::str::contains("OK"));
}

#[test]
fn lint_invalid_level() {
    let rule = temp_file(".yml", LINT_INVALID_LEVEL);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .failure()
        .stdout(predicate::str::contains("invalid_level"))
        .stdout(predicate::str::contains("important"));
}

#[test]
fn lint_invalid_status() {
    let rule = temp_file(".yml", LINT_INVALID_STATUS);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .failure()
        .stdout(predicate::str::contains("invalid_status"));
}

#[test]
fn lint_invalid_date() {
    let rule = temp_file(".yml", LINT_INVALID_DATE);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .failure()
        .stdout(predicate::str::contains("invalid_date"));
}

#[test]
fn lint_invalid_tags() {
    let rule = temp_file(".yml", LINT_INVALID_TAGS);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .stdout(predicate::str::contains("invalid_tag"))
        .stdout(predicate::str::contains("duplicate_tags"));
}

#[test]
fn lint_missing_detection() {
    let rule = temp_file(".yml", LINT_MISSING_DETECTION);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .failure()
        .stdout(predicate::str::contains("missing_detection"));
}

#[test]
fn lint_deprecated_without_related() {
    let rule = temp_file(".yml", LINT_DEPRECATED_NO_RELATED);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .stdout(predicate::str::contains("deprecated_without_related"));
}

#[test]
fn lint_valid_correlation() {
    let rule = temp_file(".yml", LINT_VALID_CORRELATION);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("0 failed"));
}

#[test]
fn lint_invalid_correlation() {
    let rule = temp_file(".yml", LINT_INVALID_CORRELATION);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .failure()
        .stdout(predicate::str::contains("invalid_correlation_type"))
        .stdout(predicate::str::contains("invalid_timespan_format"));
}

#[test]
fn lint_valid_filter() {
    let rule = temp_file(".yml", LINT_VALID_FILTER);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("0 failed"));
}

#[test]
fn lint_filter_has_level() {
    let rule = temp_file(".yml", LINT_FILTER_WITH_LEVEL);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .stdout(predicate::str::contains("filter_has_level"));
}

#[test]
fn lint_multi_doc_yaml() {
    let rule = temp_file(".yml", LINT_MULTI_DOC);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .failure()
        .stdout(predicate::str::contains("invalid_level"))
        .stdout(predicate::str::contains("1 failed"))
        .stdout(predicate::str::contains("missing_logsource").not());
}

#[test]
fn lint_inherits_action_global_fields() {
    let rule = temp_file(".yml", LINT_GLOBAL_INHERITANCE);
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("0 failed"))
        .stdout(predicate::str::contains("missing_logsource").not())
        .stdout(predicate::str::contains("condition_references_unknown").not())
        .stdout(predicate::str::contains("empty_detection").not());
}

#[test]
fn lint_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("good.yml"), LINT_VALID_RULE).unwrap();
    std::fs::write(dir.path().join("bad.yml"), LINT_INVALID_LEVEL).unwrap();

    rsigma()
        .args(["rule", "lint", dir.path().to_str().unwrap()])
        .assert()
        .failure()
        .stdout(predicate::str::contains("1 failed"))
        .stdout(predicate::str::contains("invalid_level"));
}

#[test]
fn lint_nonexistent_path() {
    rsigma()
        .args(["rule", "lint", "/tmp/nonexistent_rsigma_lint_path.yml"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Error"));
}

#[test]
fn lint_with_local_schema() {
    let schema_json = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema#",
        "type": "object",
        "required": ["title"],
        "properties": {
            "title": { "type": "string", "maxLength": 10 }
        }
    }"#;
    let schema_file = temp_file(".json", schema_json);

    let rule_yaml = r#"
title: This Title Is Way Too Long
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"#;
    let rule = temp_file(".yml", rule_yaml);

    rsigma()
        .args([
            "rule",
            "lint",
            rule.path().to_str().unwrap(),
            "--schema",
            schema_file.path().to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("schema:"));
}

#[test]
fn lint_schema_does_not_reemit_merge_too_deep() {
    fn nest(depth: usize) -> String {
        let mut s = String::from("leaf: x\n");
        for i in (0..depth).rev() {
            s = format!("k{i}:\n{}", indent(&s, 2));
        }
        s
    }
    fn indent(text: &str, n: usize) -> String {
        let pad = " ".repeat(n);
        text.lines()
            .map(|line| format!("{pad}{line}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
    let schema_json = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema#",
        "type": "object",
        "properties": {
            "title": { "type": "string" }
        }
    }"#;
    let yaml = format!(
        "action: global\ntitle: Deep\n{}\n---\ntitle: Child\nid: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f\n{}\ndetection:\n    sel:\n        a: b\n    condition: sel\nlevel: low\n",
        nest(70),
        nest(70)
    );
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("rule.yml"), yaml).unwrap();
    std::fs::write(dir.path().join("schema.json"), schema_json).unwrap();

    let without_schema = lint_json(&["rule.yml"], dir.path());
    let merge_errs: Vec<_> = without_schema["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["rule"] == "yaml_parse_error"
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("maximum depth"))
        })
        .collect();
    assert_eq!(merge_errs.len(), 1, "{without_schema}");

    let with_schema = lint_json(&["rule.yml", "--schema", "schema.json"], dir.path());
    let merge_with: Vec<_> = with_schema["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["rule"] == "yaml_parse_error"
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("maximum depth"))
        })
        .collect();
    assert_eq!(
        merge_with.len(),
        1,
        "schema must not re-emit MergeTooDeep: {with_schema}"
    );

    let disabled = lint_json(
        &[
            "rule.yml",
            "--schema",
            "schema.json",
            "--disable",
            "yaml_parse_error",
        ],
        dir.path(),
    );
    let merge_disabled: Vec<_> = disabled["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["rule"] == "yaml_parse_error"
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("maximum depth"))
        })
        .collect();
    assert!(
        merge_disabled.is_empty(),
        "--disable must still suppress MergeTooDeep when --schema is set: {disabled}"
    );
}

#[test]
fn lint_schema_does_not_duplicate_soft_collection_errors() {
    let schema_json = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema#",
        "type": "object",
        "properties": {
            "title": { "type": "string" }
        }
    }"#;
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("rule.yml"),
        "action: glboal\ntitle: R\nlevel: low\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("schema.json"), schema_json).unwrap();

    let without_schema = lint_json(&["rule.yml"], dir.path());
    let soft_without: Vec<_> = without_schema["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["rule"] == "yaml_parse_error"
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("Unknown collection action"))
        })
        .collect();
    assert_eq!(soft_without.len(), 1, "{without_schema}");

    let with_schema = lint_json(&["rule.yml", "--schema", "schema.json"], dir.path());
    let soft_with: Vec<_> = with_schema["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["rule"] == "yaml_parse_error"
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("Unknown collection action"))
        })
        .collect();
    assert_eq!(
        soft_with.len(),
        1,
        "schema must not re-emit soft collection errors: {with_schema}"
    );

    let disabled = lint_json(
        &[
            "rule.yml",
            "--schema",
            "schema.json",
            "--disable",
            "yaml_parse_error",
        ],
        dir.path(),
    );
    let soft_disabled: Vec<_> = disabled["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["rule"] == "yaml_parse_error"
                && w["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("Unknown collection action"))
        })
        .collect();
    assert!(
        soft_disabled.is_empty(),
        "--disable must still suppress soft errors when --schema is set: {disabled}"
    );
}

#[test]
fn lint_schema_sees_inherited_global_fields() {
    let schema_json = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema#",
        "type": "object",
        "required": ["title", "logsource", "detection"],
        "properties": {
            "title": { "type": "string" },
            "logsource": { "type": "object" },
            "detection": { "type": "object" }
        }
    }"#;
    let schema_file = temp_file(".json", schema_json);
    let rule = temp_file(".yml", LINT_GLOBAL_INHERITANCE);

    rsigma()
        .args([
            "rule",
            "lint",
            rule.path().to_str().unwrap(),
            "--schema",
            schema_file.path().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("schema:").not())
        .stdout(predicate::str::contains("0 failed"));
}

#[test]
fn lint_with_local_schema_stops_at_malformed_yaml() {
    let schema_file = temp_file(
        ".json",
        r#"{"type": "object", "properties": {"title": {"maxLength": 10}}}"#,
    );
    let rule = temp_file(
        ".yml",
        "title: This Title Is Way Too Long\n---\ntitle: [unclosed\n",
    );

    rsigma()
        .args([
            "rule",
            "lint",
            rule.path().to_str().unwrap(),
            "--schema",
            schema_file.path().to_str().unwrap(),
        ])
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .stdout(predicate::str::contains("schema:"))
        .stdout(predicate::str::contains("YAML parse error"));
}

// =========================================================================
// lint --fix
// =========================================================================

#[test]
fn lint_fix_corrects_invalid_status() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rule.yml");
    std::fs::write(
        &path,
        r#"title: Test
status: expreimental
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
"#,
    )
    .unwrap();

    rsigma()
        .args(["rule", "lint", path.to_str().unwrap(), "--fix"])
        .assert()
        .stdout(predicate::str::contains("Applied"));

    let fixed = std::fs::read_to_string(&path).unwrap();
    assert!(
        fixed.contains("status: experimental"),
        "file should have corrected status, got:\n{fixed}"
    );
    assert!(!fixed.contains("expreimental"), "old value should be gone");
}

#[test]
fn lint_fix_renames_uppercase_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rule.yml");
    std::fs::write(
        &path,
        r#"title: Test
Status: test
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
"#,
    )
    .unwrap();

    rsigma()
        .args(["rule", "lint", path.to_str().unwrap(), "--fix"])
        .assert()
        .stdout(predicate::str::contains("Applied"));

    let fixed = std::fs::read_to_string(&path).unwrap();
    assert!(
        fixed.contains("status: test"),
        "key should be lowercased, got:\n{fixed}"
    );
}

#[test]
fn lint_fix_removes_duplicate_tag() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rule.yml");
    std::fs::write(
        &path,
        r#"title: Test
status: test
tags:
    - attack.execution
    - attack.execution
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
"#,
    )
    .unwrap();

    rsigma()
        .args(["rule", "lint", path.to_str().unwrap(), "--fix"])
        .assert()
        .stdout(predicate::str::contains("Applied"));

    let fixed = std::fs::read_to_string(&path).unwrap();
    let count = fixed.matches("attack.execution").count();
    assert_eq!(count, 1, "duplicate tag should be removed, got:\n{fixed}");
}

#[test]
fn lint_fix_no_changes_on_clean_rule() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rule.yml");
    let original = r#"title: Test
status: test
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
"#;
    std::fs::write(&path, original).unwrap();

    rsigma()
        .args(["rule", "lint", path.to_str().unwrap(), "--fix"])
        .assert()
        .success();

    let after = std::fs::read_to_string(&path).unwrap();
    assert_eq!(original, after, "clean file should not be modified");
}

#[test]
fn lint_fix_multiple_issues() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rule.yml");
    std::fs::write(
        &path,
        r#"title: Test
status: expreimental
tags:
    - attack.execution
    - attack.execution
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
"#,
    )
    .unwrap();

    rsigma()
        .args(["rule", "lint", path.to_str().unwrap(), "--fix"])
        .assert()
        .stdout(predicate::str::contains("Applied"));

    let fixed = std::fs::read_to_string(&path).unwrap();
    assert!(
        fixed.contains("status: experimental"),
        "status should be fixed"
    );
    assert_eq!(
        fixed.matches("attack.execution").count(),
        1,
        "duplicate tag should be removed"
    );
}

#[test]
fn lint_quiet_suppresses_summary_and_config_progress() {
    let rule = temp_file(".yml", LINT_INVALID_LEVEL);
    rsigma()
        .args(["--quiet", "rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .stdout(
            predicate::str::contains("Checked")
                .not()
                .and(predicate::str::contains("file(s):").not()),
        )
        .stderr(predicate::str::contains("Loaded lint config").not());
}

#[test]
fn lint_no_stats_suppresses_summary_but_keeps_findings() {
    let rule = temp_file(".yml", LINT_INVALID_LEVEL);
    rsigma()
        .args(["--no-stats", "rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .stdout(
            predicate::str::contains("Checked")
                .not()
                .and(predicate::str::contains("invalid_level")),
        );
}

#[test]
fn lint_quiet_still_emits_findings() {
    let rule = temp_file(".yml", LINT_INVALID_LEVEL);
    rsigma()
        .args(["--quiet", "rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .stdout(predicate::str::contains("invalid_level"));
}

#[test]
fn lint_reports_undefined_condition_reference() {
    let rule = temp_file(
        ".yml",
        r#"
title: Missing Reference
correlation:
    type: temporal
    rules: [login]
    group-by: [User]
    timespan: 5m
    condition: login and not mfa
"#,
    );
    rsigma()
        .args(["rule", "lint", rule.path().to_str().unwrap()])
        .assert()
        .stdout(predicate::str::contains(
            "extended_condition_undefined_rule",
        ));
}

const LINT_PLACEHOLDER_RULE: &str = r#"title: Known DCs
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4886
    filter_main_known:
        Attributes|contains|expand: '%known_cdcs%'
    filter_main_admins:
        User|expand: '%admins%'
    condition: selection and not 1 of filter_main_*
"#;

fn lint_json(args: &[&str], dir: &std::path::Path) -> serde_json::Value {
    let output = rsigma()
        .current_dir(dir)
        .args(["rule", "lint"])
        .args(args)
        .args(["--output-format", "json"])
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// The 1-based line of every finding of `rule_name` in a lint JSON envelope.
fn findings(report: &serde_json::Value, rule_name: &str) -> Vec<u64> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["rule"] == rule_name)
        .map(|w| w["line"].as_u64().unwrap_or(u64::MAX))
        .collect()
}

#[test]
fn unresolved_placeholder_runs_only_with_pipelines() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("rule.yml"), LINT_PLACEHOLDER_RULE).unwrap();
    std::fs::write(
        dir.path().join("dcs.yml"),
        "name: dcs\nvars:\n  known_cdcs: [dc1]\n  admins: [root]\ntransformations:\n  - type: value_placeholders\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("unrelated.yml"),
        "name: u\ntransformations:\n  - type: field_name_suffix\n    suffix: ''\n",
    )
    .unwrap();

    let report = lint_json(&["rule.yml"], dir.path());
    assert!(findings(&report, "unresolved_placeholder").is_empty());

    let report = lint_json(&["rule.yml", "-p", "dcs.yml"], dir.path());
    assert!(findings(&report, "unresolved_placeholder").is_empty());

    let report = lint_json(&["rule.yml", "-p", "unrelated.yml"], dir.path());
    assert_eq!(findings(&report, "unresolved_placeholder"), [9, 11]);

    let report = lint_json(
        &[
            "rule.yml",
            "-p",
            "unrelated.yml",
            "--disable",
            "unresolved_placeholder",
        ],
        dir.path(),
    );
    assert!(findings(&report, "unresolved_placeholder").is_empty());

    std::fs::write(
        dir.path().join("suppressed.yml"),
        format!("# rsigma-disable unresolved_placeholder\n{LINT_PLACEHOLDER_RULE}"),
    )
    .unwrap();
    let report = lint_json(&["suppressed.yml", "-p", "unrelated.yml"], dir.path());
    assert!(findings(&report, "unresolved_placeholder").is_empty());
}

#[test]
fn unresolved_placeholder_lands_on_its_document_entry() {
    let dir = tempfile::TempDir::new().unwrap();
    let rules = dir.path().join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("a.yml"),
        "title: Clean\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n",
    )
    .unwrap();
    std::fs::write(rules.join("b.yml"), LINT_PLACEHOLDER_RULE).unwrap();
    std::fs::write(
        dir.path().join("unrelated.yml"),
        "name: u\ntransformations:\n  - type: field_name_suffix\n    suffix: ''\n",
    )
    .unwrap();
    let lowered = rsigma()
        .args(["rule", "lower", "rules", "--output-format", "ndjson"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(lowered.status.success());
    std::fs::write(dir.path().join("doc.json"), &lowered.stdout).unwrap();

    let output = rsigma()
        .current_dir(dir.path())
        .args(["rule", "lint", "doc.json", "-p", "unrelated.yml"])
        .args(["--color", "never"])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains("--> /rules/1/detection/filter_main_admins/User|expand"),
        "{text}"
    );
    assert!(
        text.contains("--> /rules/1/detection/filter_main_known/Attributes|contains|expand"),
        "{text}"
    );
    assert!(!text.contains("--> /rules/0/detection"), "{text}");
}

#[test]
fn lint_config_pipelines_resolve_against_the_config_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let rules = dir.path().join("rules");
    std::fs::create_dir_all(rules.join("windows")).unwrap();
    std::fs::create_dir_all(dir.path().join("pipelines")).unwrap();
    std::fs::write(rules.join("windows/rule.yml"), LINT_PLACEHOLDER_RULE).unwrap();
    std::fs::write(
        dir.path().join("pipelines/dcs.yml"),
        "name: dcs\nvars:\n  known_cdcs: [dc1]\ntransformations:\n  - type: value_placeholders\n    include: [known_cdcs]\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".rsigma-lint.yml"),
        "pipelines:\n  - pipelines/dcs.yml\n",
    )
    .unwrap();
    let report = lint_json(&["rules"], dir.path());
    assert_eq!(findings(&report, "unresolved_placeholder"), [11]);
    // `-p` replaces the configured list.
    std::fs::write(
        dir.path().join("all.yml"),
        "name: all\nvars:\n  known_cdcs: [dc1]\n  admins: [root]\ntransformations:\n  - type: value_placeholders\n",
    )
    .unwrap();
    let report = lint_json(&["rules", "-p", "all.yml"], dir.path());
    assert!(findings(&report, "unresolved_placeholder").is_empty());
}

#[test]
fn expand_without_placeholder_fix_round_trip() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("rule.yml");
    std::fs::write(
        &path,
        "title: T\nlogsource:\n    category: test\ndetection:\n    sel:\n        F|contains|expand: 'plain'\n        G|expand: '100\\%'\n    condition: sel\n",
    )
    .unwrap();
    let report = lint_json(&["rule.yml"], dir.path());
    assert_eq!(findings(&report, "expand_without_placeholder"), [6, 7]);
    rsigma()
        .args(["rule", "lint", path.to_str().unwrap(), "--fix"])
        .output()
        .unwrap();
    let fixed = std::fs::read_to_string(&path).unwrap();
    assert!(fixed.contains("        F|contains: 'plain'\n"), "{fixed}");
    assert!(fixed.contains("        G|expand: '100\\%'\n"), "{fixed}");
    let report = lint_json(&["rule.yml"], dir.path());
    assert_eq!(findings(&report, "expand_without_placeholder"), [7]);
}

#[cfg(unix)]
#[test]
fn lint_escapes_control_characters_in_file_paths() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("bad\u{1b}[2J.yml"), LINT_INVALID_LEVEL).unwrap();
    std::fs::write(
        dir.path().join("ok\u{1b}]0;pwned\u{7}.yml"),
        LINT_VALID_RULE,
    )
    .unwrap();
    let output = rsigma()
        .args([
            "rule",
            "lint",
            dir.path().to_str().unwrap(),
            "--verbose",
            "--color",
            "never",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        !stdout.contains(['\u{1b}', '\u{7}']),
        "raw control characters reached the terminal: {stdout:?}"
    );
    assert!(stdout.contains("bad\\x1b[2J.yml\n"), "{stdout}");
    assert!(stdout.contains("ok\\x1b]0;pwned\\x07.yml OK"), "{stdout}");
}
