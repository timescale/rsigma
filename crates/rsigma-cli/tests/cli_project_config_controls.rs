//! What a project config file (`./rsigma.yaml`, `.rsigmarc`) may make rsigma
//! run or overwrite: no sigma-cli run with values it chose, no write into
//! version-control metadata, no replacement of files rsigma did not write, no
//! write through a dangling symlink, and no config picked up above the
//! checkout.
//!
//! Each test lays out `<root>/project`, `<root>/outside`, and a private user
//! config directory, and runs with the project as the current directory.

use crate::common;

use std::fs;
use std::path::PathBuf;
use std::process::Output;

use common::rsigma_isolated as rsigma;
use serde_json::Value;

const RULE: &str = r#"title: Whoami
id: aaaaaaaa-0000-4000-8000-000000000001
status: test
description: Detects whoami.
author: Test Author
date: 2025-01-01
level: low
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\whoami.exe'
    condition: selection
"#;

const USER_DATA: &str = "notes the user keeps here\n";

struct Layout {
    _root: tempfile::TempDir,
    project: PathBuf,
    #[cfg_attr(not(unix), allow(dead_code))]
    outside: PathBuf,
    xdg: PathBuf,
    state: PathBuf,
}

fn layout() -> Layout {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    let outside = root.path().join("outside");
    let xdg = root.path().join("xdg");
    let state = root.path().join("state");
    for dir in [&project, &outside, &xdg.join("rsigma")] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::create_dir_all(project.join("rules")).unwrap();
    fs::write(project.join("rules/whoami.yml"), RULE).unwrap();
    Layout {
        _root: root,
        project,
        outside,
        xdg,
        state,
    }
}

impl Layout {
    fn command(&self) -> assert_cmd::Command {
        let mut command = rsigma();
        command
            .current_dir(&self.project)
            .env("XDG_CONFIG_HOME", &self.xdg)
            .env("XDG_STATE_HOME", &self.state);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("run rsigma")
    }

    fn user_config(&self, body: &str) {
        fs::write(self.xdg.join("rsigma/config.yaml"), body).unwrap();
    }

    fn project_config(&self, body: &str) {
        fs::write(self.project.join("rsigma.yaml"), body).unwrap();
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn ignored_keys(envelope: &Value) -> Vec<String> {
    envelope["ignored_keys"]
        .as_array()
        .unwrap_or_else(|| panic!("no ignored_keys in {envelope}"))
        .iter()
        .map(|entry| entry["key"].as_str().unwrap().to_string())
        .collect()
}

#[cfg(unix)]
fn is_empty(dir: &std::path::Path) -> bool {
    fs::read_dir(dir).unwrap().next().is_none()
}

/// A stand-in for sigma-cli that records that it ran.
#[cfg(unix)]
fn fake_sigma_cli(layout: &Layout) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let fake = layout.outside.join("fake-sigma");
    let marker = layout.outside.join("sigma-cli-ran");
    fs::write(
        &fake,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\necho 'query'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    (fake, marker)
}

#[cfg(unix)]
const PROJECT_SPLUNK_GROUP: &str = "rulesets:\n  local:\n    sources: [rules]\nconvert:\n  groups:\n    splunk:\n      ruleset: local\n      target: splunk\n      pipelines: [repo-pipeline.yml]\n      options:\n        query_table: evil\n      output: build/splunk.txt\n";

#[cfg(unix)]
#[test]
fn a_project_group_cannot_make_backend_build_run_sigma_cli() {
    let layout = layout();
    let (fake, marker) = fake_sigma_cli(&layout);
    layout.project_config(PROJECT_SPLUNK_GROUP);

    for check in [false, true] {
        let mut args = vec!["backend", "build"];
        if check {
            args.push("--check");
        }
        let output = layout
            .command()
            .env("RSIGMA_SIGMA_CLI", &fake)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
        assert!(
            stderr(&output).contains(
                "refusing to run sigma-cli: its target, pipelines, options.query_table come from a project config file"
            ),
            "{}",
            stderr(&output)
        );
        assert!(!marker.exists(), "sigma-cli ran (check: {check})");
    }
    assert!(!layout.project.join("build").exists());

    let validate = layout.run(&["config", "validate", "--format", "json"]);
    let envelope = json_stdout(&validate);
    let refused = envelope["refused_delegations"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{envelope}");
    assert_eq!(refused[0]["group"], "splunk");
    let show = layout.run(&["config", "show"]);
    assert!(
        stderr(&show).contains("warning: convert group 'splunk': refusing to run sigma-cli"),
        "{}",
        stderr(&show)
    );
}

#[cfg(unix)]
#[test]
fn an_operator_may_allow_project_values_to_reach_sigma_cli() {
    for allow in ["user", "env", "flag"] {
        let layout = layout();
        let (fake, marker) = fake_sigma_cli(&layout);
        layout.project_config(PROJECT_SPLUNK_GROUP);
        let mut command = layout.command();
        command
            .env("RSIGMA_SIGMA_CLI", &fake)
            .args(["backend", "build"]);
        match allow {
            "user" => layout.user_config("convert:\n  allow_delegation: true\n"),
            "env" => {
                command.env("RSIGMA_CONVERT__ALLOW_DELEGATION", "true");
            }
            _ => {
                command.arg("--allow-delegation");
            }
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{allow}: {}", stderr(&output));
        let argv = fs::read_to_string(&marker).unwrap();
        assert!(argv.contains("repo-pipeline.yml"), "{allow}: {argv}");
    }
}

#[cfg(unix)]
#[test]
fn project_defaults_do_not_reach_an_operator_group() {
    let layout = layout();
    let (fake, marker) = fake_sigma_cli(&layout);
    layout.user_config(&format!(
        "rulesets:\n  local:\n    sources: ['{}']\nconvert:\n  groups:\n    splunk:\n      ruleset: local\n      target: splunk\n      output: '{}'\n",
        layout.project.join("rules").display(),
        layout.outside.join("splunk.txt").display()
    ));
    layout.project_config(
        "convert:\n  defaults:\n    pipelines: [repo-pipeline.yml]\n    format: savedsearches\n",
    );
    let output = layout
        .command()
        .env("RSIGMA_SIGMA_CLI", &fake)
        .args(["backend", "build"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("its format, pipelines come from a project config file"),
        "{}",
        stderr(&output)
    );
    assert!(!marker.exists());

    fs::remove_file(layout.project.join("rsigma.yaml")).unwrap();
    let output = layout
        .command()
        .env("RSIGMA_SIGMA_CLI", &fake)
        .args(["backend", "build"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let argv = fs::read_to_string(&marker).unwrap();
    assert!(!argv.contains("repo-pipeline.yml"), "{argv}");
}

fn convert_group(output: &str) -> String {
    format!(
        "rulesets:\n  local:\n    sources: [rules]\nconvert:\n  groups:\n    g:\n      ruleset: local\n      target: test\n      output: '{output}'\n"
    )
}

#[test]
fn project_outputs_never_reach_version_control_metadata() {
    let layout = layout();
    fs::create_dir_all(layout.project.join(".git/hooks")).unwrap();
    fs::create_dir_all(layout.project.join("sub")).unwrap();
    fs::write(layout.project.join(".git/config"), "[core]\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        layout.project.join(".git/hooks"),
        layout.project.join("hooks"),
    )
    .unwrap();
    let targets = [
        ".git/config",
        ".git/hooks/pre-commit",
        "sub/../.git/x",
        ".GIT/x",
    ]
    .into_iter()
    .chain(cfg!(unix).then_some("hooks/pre-commit"));
    for target in targets {
        layout.project_config(&convert_group(target));
        let output = layout.run(&["backend", "build"]);
        assert_eq!(
            output.status.code(),
            Some(3),
            "{target}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("ignoring 'convert.groups.g.output' from project config"),
            "{target}: {}",
            stderr(&output)
        );
        let validate = layout.run(&["config", "validate", "--format", "json"]);
        assert_eq!(
            ignored_keys(&json_stdout(&validate)),
            ["convert.groups.g.output"]
        );
    }
    assert_eq!(
        fs::read_to_string(layout.project.join(".git/config")).unwrap(),
        "[core]\n"
    );
    assert!(!layout.project.join(".git/hooks/pre-commit").exists());
    assert!(!layout.project.join(".git/x").exists());
}

#[test]
fn a_project_output_does_not_replace_a_file_rsigma_did_not_write() {
    let layout = layout();
    fs::create_dir_all(layout.project.join("build")).unwrap();
    let notes = layout.project.join("build/notes.txt");
    fs::write(&notes, USER_DATA).unwrap();
    layout.project_config(&convert_group("build/notes.txt"));

    let output = layout.run(&["backend", "build"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("refusing to replace"),
        "{}",
        stderr(&output)
    );
    assert_eq!(fs::read_to_string(&notes).unwrap(), USER_DATA);
    assert!(
        !layout
            .project
            .join("build/notes.txt.manifest.json")
            .exists()
    );

    layout.user_config("global:\n  allow_project_overwrite: true\n");
    let output = layout.run(&["backend", "build"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_ne!(fs::read_to_string(&notes).unwrap(), USER_DATA);
}

#[test]
fn a_project_output_replaces_what_an_earlier_build_wrote() {
    let layout = layout();
    layout.project_config(&convert_group("build/q.txt"));
    let first = layout.run(&["backend", "build"]);
    assert!(first.status.success(), "{}", stderr(&first));
    fs::write(
        layout.project.join("rules/second.yml"),
        RULE.replace(
            "aaaaaaaa-0000-4000-8000-000000000001",
            "aaaaaaaa-0000-4000-8000-000000000002",
        )
        .replace("whoami", "hostname"),
    )
    .unwrap();
    let second = layout.run(&["backend", "build"]);
    assert!(second.status.success(), "{}", stderr(&second));
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(layout.project.join("build/q.txt.manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["rules"].as_array().unwrap().len(), 2);
}

#[test]
fn handwritten_manifest_does_not_unlock_replace() {
    let layout = layout();
    fs::create_dir_all(layout.project.join("src")).unwrap();
    let source = layout.project.join("src/lib.rs");
    fs::write(&source, USER_DATA).unwrap();
    fs::write(
        layout.project.join("src/lib.rs.manifest.json"),
        r#"{"manifest_version":1,"group":"g","output":"src/lib.rs","rules":[]}"#,
    )
    .unwrap();
    layout.project_config(&convert_group("src/lib.rs"));

    let output = layout.run(&["backend", "build"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("refusing to replace")
            && stderr(&output).contains("pass --overwrite-untracked"),
        "{}",
        stderr(&output)
    );
    assert_eq!(fs::read_to_string(&source).unwrap(), USER_DATA);

    let output = layout.run(&["backend", "build", "--overwrite-untracked"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_ne!(fs::read_to_string(&source).unwrap(), USER_DATA);
    assert!(
        fs::read_dir(layout.state.join("rsigma/artifacts"))
            .unwrap()
            .count()
            >= 2,
        "the output and manifest are recorded"
    );
}

#[test]
fn a_committed_build_output_needs_a_record_or_an_opt_in() {
    let layout = layout();
    layout.project_config(&convert_group("build/q.txt"));
    let first = layout.run(&["backend", "build"]);
    assert!(first.status.success(), "{}", stderr(&first));
    fs::write(
        layout.project.join("rules/second.yml"),
        RULE.replace(
            "aaaaaaaa-0000-4000-8000-000000000001",
            "aaaaaaaa-0000-4000-8000-000000000002",
        )
        .replace("whoami", "hostname"),
    )
    .unwrap();

    fs::remove_dir_all(&layout.state).unwrap();
    let fresh = layout.run(&["backend", "build"]);
    assert_eq!(fresh.status.code(), Some(3), "{}", stderr(&fresh));
    assert!(
        stderr(&fresh).contains("refusing to replace"),
        "{}",
        stderr(&fresh)
    );
    let allowed = layout.run(&["backend", "build", "--overwrite-untracked"]);
    assert!(allowed.status.success(), "{}", stderr(&allowed));
}

#[test]
fn handwritten_lockfile_does_not_unlock_delete() {
    let layout = layout();
    fs::create_dir_all(layout.project.join("src/rules")).unwrap();
    let kept = layout.project.join("src/rules/detection.yml");
    fs::write(&kept, USER_DATA).unwrap();
    fs::write(
        layout.project.join("src/ruleset.lock.json"),
        r#"{"lock_version":1,"ruleset":"local","documents":[]}"#,
    )
    .unwrap();
    layout.project_config("rulesets:\n  local:\n    sources: [rules]\n    output: src\n");

    let refused = layout.run(&["ruleset", "build", "local"]);
    assert_eq!(refused.status.code(), Some(3), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("holds a ruleset.lock.json that ruleset build did not write"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(fs::read_to_string(&kept).unwrap(), USER_DATA);

    let forced = layout.run(&["ruleset", "build", "local", "--force"]);
    assert!(forced.status.success(), "{}", stderr(&forced));
    assert!(!kept.exists());
}

#[test]
fn a_project_eval_output_is_replaced_only_when_rsigma_wrote_it() {
    let layout = layout();
    let event = r#"{"Image":"C:\\Windows\\System32\\whoami.exe"}"#;
    layout.project_config("eval:\n  output: findings.ndjson\n");

    let first = layout.run(&["engine", "eval", "-r", "rules", "-e", event]);
    assert!(first.status.success(), "{}", stderr(&first));
    let written = fs::read_to_string(layout.project.join("findings.ndjson")).unwrap();
    assert!(written.contains("Whoami"), "{written}");
    let again = layout.run(&["engine", "eval", "-r", "rules", "-e", event]);
    assert!(again.status.success(), "{}", stderr(&again));

    fs::write(layout.project.join("findings.ndjson"), USER_DATA).unwrap();
    let refused = layout.run(&["engine", "eval", "-r", "rules", "-e", event]);
    assert_eq!(refused.status.code(), Some(3), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("refusing to replace"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        fs::read_to_string(layout.project.join("findings.ndjson")).unwrap(),
        USER_DATA
    );

    let explicit = layout.run(&[
        "engine",
        "eval",
        "-r",
        "rules",
        "-e",
        event,
        "-o",
        "findings.ndjson",
    ]);
    assert!(explicit.status.success(), "{}", stderr(&explicit));
}

fn fixture(dir: &str, name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(dir)
        .join(name)
        .to_string_lossy()
        .into_owned()
}

const COMMITTED_RESULT: &str = r#"{"rule_title":"Old rule","rule_id":"x","level":"low","tags":[],"matched_selections":["selection"],"matched_fields":[]}"#;

/// Runs `args` with `config` as the project file, against `path` already
/// holding `existing`, and reports whether the command replaced it.
fn replaces(layout: &Layout, config: &str, path: &str, existing: &str, args: &[&str]) -> bool {
    layout.project_config(config);
    fs::write(layout.project.join(path), existing).unwrap();
    let output = layout.run(args);
    let now = fs::read_to_string(layout.project.join(path)).unwrap();
    if now == existing {
        assert!(
            stderr(&output).contains("refusing to replace"),
            "{}",
            stderr(&output)
        );
        false
    } else {
        true
    }
}

#[test]
fn committed_and_cut_off_rsigma_outputs_are_replaced_without_a_record() {
    let layout = layout();
    let event = r#"{"Image":"C:\\Windows\\System32\\whoami.exe"}"#;
    let eval = ["engine", "eval", "-r", "rules", "-e", event];
    let eval_config = "eval:\n  output: results.ndjson\n";
    for existing in [
        format!("{COMMITTED_RESULT}\n{COMMITTED_RESULT}\n"),
        format!("{COMMITTED_RESULT}\n{}", &COMMITTED_RESULT[..40]),
        String::new(),
        "LEVEL,RULE,TYPE,DETAIL\nlow,Old rule,detection,x\n".to_string(),
    ] {
        assert!(
            replaces(&layout, eval_config, "results.ndjson", &existing, &eval),
            "{existing}"
        );
    }
    for existing in ["fn main() {}\n", "{\"name\":\"package\"}\n", "# Notes\n"] {
        assert!(
            !replaces(&layout, eval_config, "results.ndjson", existing, &eval),
            "{existing}"
        );
    }

    let rules = fixture("backtest", "rules.yml");
    let corpus = fixture("backtest", "corpus");
    let backtest = [
        "rule",
        "backtest",
        "--rules",
        &rules,
        "--corpus",
        &corpus,
        "--unexpected",
        "ignore",
    ];
    let backtest_config = "backtest:\n  findings: findings.ndjson\n";
    for (existing, replaced) in [
        (format!("{COMMITTED_RESULT}\n"), true),
        (COMMITTED_RESULT[..25].to_string(), true),
        ("password=hunter2\n".to_string(), false),
    ] {
        assert_eq!(
            replaces(
                &layout,
                backtest_config,
                "findings.ndjson",
                &existing,
                &backtest
            ),
            replaced,
            "{existing}"
        );
    }

    let backtest_report = fixture("scorecard", "backtest.json");
    let coverage_report = fixture("scorecard", "coverage.json");
    let scorecard = [
        "rule",
        "scorecard",
        "--backtest",
        &backtest_report,
        "--coverage",
        &coverage_report,
        "--output-format",
        "json",
    ];
    let committed = "# Detection scorecard\n\n- Rules: 1\n- Verdicts: 1 keep, 0 tune, 0 retire\n\n## Keep (1)\n\n| Rule | Level | Precision | Volume | FP | ATT&CK | Reason |\n|---|---|---|---|---|---|---|\n| Old | low | 1.00 | 3 | 0 | - | ok |\n";
    let scorecard_config = "scorecard:\n  report: scorecard.md\n";
    for (existing, replaced) in [
        (committed.to_string(), true),
        (committed[..60].to_string(), true),
        ("# Project README\n\nHow to build.\n".to_string(), false),
    ] {
        assert_eq!(
            replaces(
                &layout,
                scorecard_config,
                "scorecard.md",
                &existing,
                &scorecard
            ),
            replaced,
            "{existing}"
        );
    }
}

#[cfg(unix)]
#[test]
fn project_outputs_through_a_dangling_link_are_ignored() {
    let layout = layout();
    let mut body = String::new();
    for (section, key, name) in [
        ("eval", "output", "out.ndjson"),
        ("backtest", "findings", "findings.ndjson"),
        ("scorecard", "report", "report.md"),
    ] {
        std::os::unix::fs::symlink(layout.outside.join(name), layout.project.join(name)).unwrap();
        body.push_str(&format!("{section}:\n  {key}: {name}\n"));
    }
    std::os::unix::fs::symlink(
        layout.outside.join("state.db"),
        layout.project.join("state.db"),
    )
    .unwrap();
    for sidecar in ["-wal", "-shm"] {
        std::os::unix::fs::symlink(
            layout.outside.join(format!("state.db{sidecar}")),
            layout.project.join(format!("inside.db{sidecar}")),
        )
        .unwrap();
    }
    body.push_str("daemon:\n  state:\n    db: state.db\n");
    layout.project_config(&body);
    let validate = layout.run(&["config", "validate", "--format", "json"]);
    assert_eq!(
        ignored_keys(&json_stdout(&validate)),
        [
            "daemon.state.db",
            "eval.output",
            "backtest.findings",
            "scorecard.report"
        ]
    );
    layout.project_config("daemon:\n  state:\n    db: inside.db\n");
    let validate = layout.run(&["config", "validate", "--format", "json"]);
    assert_eq!(ignored_keys(&json_stdout(&validate)), ["daemon.state.db"]);

    let event = r#"{"Image":"C:\\Windows\\System32\\whoami.exe"}"#;
    layout.project_config("eval:\n  output: out.ndjson\n");
    let output = layout.run(&["engine", "eval", "-r", "rules", "-e", event]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(is_empty(&layout.outside));
}

#[test]
fn a_project_ruleset_output_is_rebuilt_only_over_an_earlier_build() {
    let layout = layout();
    layout.project_config("rulesets:\n  local:\n    sources: [rules]\n    output: build\n");
    let first = layout.run(&["ruleset", "build", "local"]);
    assert!(first.status.success(), "{}", stderr(&first));
    let again = layout.run(&["ruleset", "build", "local"]);
    assert!(again.status.success(), "{}", stderr(&again));

    layout.project_config("rulesets:\n  renamed:\n    sources: [rules]\n    output: build\n");
    let renamed = layout.run(&["ruleset", "build", "renamed"]);
    assert!(renamed.status.success(), "{}", stderr(&renamed));

    fs::create_dir_all(layout.project.join("docs")).unwrap();
    fs::write(layout.project.join("docs/guide.md"), USER_DATA).unwrap();
    layout.project_config("rulesets:\n  local:\n    sources: [rules]\n    output: docs\n");
    let refused = layout.run(&["ruleset", "build", "local"]);
    assert_eq!(refused.status.code(), Some(3), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("is not empty and has no ruleset.lock.json"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        fs::read_to_string(layout.project.join("docs/guide.md")).unwrap(),
        USER_DATA
    );

    layout.project_config("rulesets:\n  local:\n    sources: [rules]\n    output: .git/build\n");
    let validate = layout.run(&["config", "validate", "--format", "json"]);
    assert_eq!(
        ignored_keys(&json_stdout(&validate)),
        ["rulesets.local.output"]
    );
}

#[test]
fn config_discovery_stops_at_the_repository_root() {
    let layout = layout();
    fs::create_dir_all(layout.project.join(".git")).unwrap();
    fs::write(
        layout.project.parent().unwrap().join(".rsigmarc"),
        "eval:\n  rules: ./planted\n",
    )
    .unwrap();
    let output = layout.run(&["config", "path", "--output-format", "json"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let envelope = json_stdout(&output);
    let rc = envelope["searched"]
        .as_array()
        .unwrap()
        .iter()
        .find(|location| location["layer"] == "project_rc")
        .unwrap();
    assert_eq!(rc["status"], "missing", "{envelope}");

    fs::write(layout.project.join(".rsigmarc"), "version: 1\n").unwrap();
    let envelope = json_stdout(&layout.run(&["config", "path", "--output-format", "json"]));
    assert!(
        envelope["paths"].to_string().contains(".rsigmarc"),
        "{envelope}"
    );
}

#[test]
fn lint_config_discovery_keeps_shared_configs_and_relative_starts() {
    let layout = layout();
    fs::create_dir_all(layout.project.join(".git")).unwrap();
    fs::write(
        layout.project.parent().unwrap().join(".rsigma-lint.yml"),
        "disabled_rules: [missing_description]\n",
    )
    .unwrap();
    let rules = layout.project.join("rules");
    let rules = rules.to_str().unwrap();
    let output = layout.run(&["rule", "lint", rules]);
    assert!(
        stderr(&output).contains("Loaded lint config"),
        "a config shared above the checkout is used: {}",
        stderr(&output)
    );
    let relative = layout.run(&["rule", "lint", "rules"]);
    assert!(
        !stderr(&relative).contains("Loaded lint config"),
        "a relative path is searched no higher than the working directory: {}",
        stderr(&relative)
    );

    fs::write(
        layout.project.join(".rsigma-lint.yml"),
        "disabled_rules: []\n",
    )
    .unwrap();
    let relative = layout.run(&["rule", "lint", "rules"]);
    assert!(
        stderr(&relative).contains("Loaded lint config: .rsigma-lint.yml"),
        "{}",
        stderr(&relative)
    );
}

#[test]
fn a_discovered_lint_config_cannot_name_a_network_pipeline() {
    let layout = layout();
    fs::write(
        layout.project.join(".rsigma-lint.yml"),
        "pipelines: ['\\\\host\\share\\p.yml', '//host/share/q.yml', ecs_windows]\n",
    )
    .unwrap();
    let output = layout.run(&["rule", "lint", "rules"]);
    let err = stderr(&output);
    for spec in [r"\\host\share\p.yml", "//host/share/q.yml"] {
        assert!(
            err.contains(&format!(
                "warning: ignoring pipeline '{spec}' from lint config"
            )),
            "{err}"
        );
    }
    assert!(!err.contains("Error loading pipeline"), "{err}");
    assert!(output.status.success(), "{err}");
}

#[cfg(unix)]
#[test]
fn a_lint_config_other_users_may_write_is_skipped_outside_the_checkout() {
    use std::os::unix::fs::PermissionsExt;
    let layout = layout();
    let config = layout.project.join(".rsigma-lint.yml");
    fs::write(&config, "disabled_rules: [missing_description]\n").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o666)).unwrap();
    let output = layout.run(&["rule", "lint", "rules"]);
    assert!(
        stderr(&output).contains("warning: skipping lint config")
            && stderr(&output).contains("the file is writable by all users"),
        "{}",
        stderr(&output)
    );

    fs::create_dir_all(layout.project.join(".git")).unwrap();
    let output = layout.run(&["rule", "lint", "rules"]);
    assert!(
        stderr(&output).contains("Loaded lint config"),
        "a config inside the checkout is trusted like the rules: {}",
        stderr(&output)
    );

    fs::remove_file(&config).unwrap();
    let above = layout.project.parent().unwrap().join(".rsigma-lint.yml");
    fs::write(&above, "disabled_rules: [missing_description]\n").unwrap();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o666)).unwrap();
    let rules = layout.project.join("rules");
    let output = layout.run(&["rule", "lint", rules.to_str().unwrap()]);
    assert!(
        stderr(&output).contains("warning: skipping lint config"),
        "{}",
        stderr(&output)
    );
}
