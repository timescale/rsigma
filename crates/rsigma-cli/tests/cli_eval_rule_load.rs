//! How `engine eval` treats rules that fail to parse: skipped when others
//! load, and refused when every rule fails.

use crate::common;

use common::{SIMPLE_RULE, rsigma, rsigma_isolated};
use predicates::prelude::*;
use predicates::str::contains;
use tempfile::TempDir;

const BROKEN_RULE: &str = r#"
title: Broken Rule
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine|contains: "evil"
    condition: selection and (
"#;

const UNTITLED_RULE: &str = r#"
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine|contains: "malware"
    condition: selection
"#;

const EVENT: &str = r#"{"CommandLine": "run malware.exe"}"#;

fn rules_dir(rules: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new().unwrap();
    for (name, yaml) in rules {
        std::fs::write(dir.path().join(name), yaml).unwrap();
    }
    dir
}

#[test]
fn refuses_a_file_whose_only_rule_fails_to_parse() {
    let dir = rules_dir(&[("untitled.yml", UNTITLED_RULE)]);
    rsigma()
        .args(["engine", "eval", "-r"])
        .arg(dir.path().join("untitled.yml"))
        .args(["-e", EVENT])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(contains("Missing required field 'title'"))
        .stderr(contains(
            "no rules loaded: every rule failed to parse (1 parse error(s))",
        ));
}

#[test]
fn refuses_a_directory_in_which_every_rule_fails_to_parse() {
    let dir = rules_dir(&[("broken.yml", BROKEN_RULE), ("untitled.yml", UNTITLED_RULE)]);
    rsigma()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["-e", EVENT])
        .assert()
        .code(2)
        .stderr(contains("every rule failed to parse (2 parse error(s))"));
}

#[test]
fn skips_rules_that_fail_to_parse_when_others_load() {
    let dir = rules_dir(&[("good.yml", SIMPLE_RULE), ("broken.yml", BROKEN_RULE)]);
    rsigma()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["-e", EVENT])
        .assert()
        .success()
        .stdout(contains("Test Rule"))
        .stderr(contains("1 parse errors while loading rules"));
}

#[test]
fn loads_a_directory_with_no_rules() {
    let dir = TempDir::new().unwrap();
    rsigma()
        .args(["engine", "eval", "-r"])
        .arg(dir.path())
        .args(["-e", EVENT])
        .assert()
        .success()
        .stderr(contains("Loaded 0 rules"));
}

#[test]
fn rulesets_refuse_every_rule_failing() {
    let dir = TempDir::new().unwrap();
    let broken = dir.path().join("broken");
    let mixed = dir.path().join("mixed");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::create_dir_all(&mixed).unwrap();
    std::fs::write(broken.join("untitled.yml"), UNTITLED_RULE).unwrap();
    std::fs::write(mixed.join("good.yml"), SIMPLE_RULE).unwrap();
    std::fs::write(mixed.join("broken.yml"), BROKEN_RULE).unwrap();
    let config = dir.path().join("rsigma.yaml");
    std::fs::write(
        &config,
        format!(
            "rulesets:\n  broken:\n    sources: ['{}']\n  mixed:\n    sources: ['{}']\n",
            broken.display(),
            mixed.display()
        ),
    )
    .unwrap();

    let eval = |extra: &[&str]| {
        let mut command = rsigma_isolated();
        command
            .args(["engine", "eval", "--config"])
            .arg(&config)
            .args(extra)
            .args(["-e", EVENT]);
        command
    };
    eval(&["--ruleset", "broken"])
        .assert()
        .code(2)
        .stderr(contains(
            "ruleset 'broken': no rules loaded: every rule failed to parse",
        ));
    eval(&["--ruleset", "mixed"])
        .assert()
        .success()
        .stdout(contains("Test Rule"));
}

#[test]
fn other_single_path_commands_refuse_when_every_rule_fails() {
    let dir = rules_dir(&[("untitled.yml", UNTITLED_RULE)]);
    rsigma()
        .args(["rule", "fields", "-r"])
        .arg(dir.path())
        .assert()
        .code(2)
        .stderr(contains("every rule failed to parse"));
    rsigma()
        .args(["backend", "convert", "-t", "postgres"])
        .arg(dir.path())
        .assert()
        .code(2)
        .stderr(contains("every rule failed to parse"));
}
