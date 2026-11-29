//! `--rules-dir` confinement across every path-accepting tool.

use std::collections::{BTreeMap, HashMap};

use rsigma_parser::LintConfig;
use tempfile::TempDir;

use super::RsigmaMcp;
use super::convert_rules::ConvertInput;
use super::evaluate_events::EvaluateInput;
use super::fix_rules::FixInput;
use super::format_rules::FormatInput;
use super::list_fields::FieldsInput;
use super::resolve_pipeline::ResolvePipelineInput;
use super::shared::SourceInput;
use super::validate_rules::ValidateInput;
use crate::tools::{VALID_RULE, block_on, ruleset_handler, ruleset_spec};

const PIPELINE: &str = "name: p\ntransformations: []\n";
const ENRICHERS: &str = "enrichers: []\n";
const EVENTS: &str = "{\"CommandLine\": \"cmd /c whoami\"}\n";

/// A rules root and a sibling directory outside it, both holding the same
/// fixtures, plus a server confined to the root.
struct Fixture {
    root: TempDir,
    outside: TempDir,
    server: RsigmaMcp,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        for dir in [root.path(), outside.path()] {
            std::fs::write(dir.join("rule.yml"), VALID_RULE).unwrap();
            std::fs::write(dir.join("pipeline.yml"), PIPELINE).unwrap();
            std::fs::write(dir.join("enrichers.yml"), ENRICHERS).unwrap();
            std::fs::write(dir.join("events.ndjson"), EVENTS).unwrap();
        }
        let server = RsigmaMcp::new(
            Some(root.path().to_path_buf()),
            LintConfig::default(),
            false,
        );
        Self {
            root,
            outside,
            server,
        }
    }

    /// Paths to `file` that leave the root: absolute, `../` traversal, and a
    /// missing file (which must fail the same way, so it cannot be probed).
    fn escaping(&self, file: &str) -> Vec<String> {
        let outside_name = self.outside.path().file_name().unwrap().to_string_lossy();
        vec![
            self.outside.path().join(file).display().to_string(),
            format!("../{outside_name}/{file}"),
            self.outside
                .path()
                .join("missing.yml")
                .display()
                .to_string(),
        ]
    }
}

fn source(path: &str) -> SourceInput {
    SourceInput {
        yaml: None,
        path: Some(path.to_string()),
    }
}

fn evaluate() -> EvaluateInput {
    EvaluateInput {
        yaml: Some(VALID_RULE.to_string()),
        path: None,
        ruleset: None,
        rulesets: None,
        events: None,
        events_path: Some("events.ndjson".to_string()),
        pipelines: vec![],
        match_detail: None,
        timestamp_fields: vec![],
        emit_detections: false,
        enrichers: None,
        enrichers_path: None,
    }
}

fn assert_escapes<T: std::fmt::Debug>(tool: &str, path: &str, result: Result<T, rmcp::ErrorData>) {
    let err = result.expect_err(&format!("{tool} accepted '{path}'"));
    assert!(
        format!("{err:?}").contains("escapes the configured --rules-dir"),
        "{tool} with '{path}': {err:?}"
    );
}

#[test]
fn every_path_input_is_confined_to_rules_dir() {
    let fx = Fixture::new();
    let s = &fx.server;

    for p in fx.escaping("rule.yml") {
        assert_escapes("parse_rule", &p, s.run_parse_rule(source(&p)));
        assert_escapes("lint_rules", &p, s.run_lint_rules(source(&p)));
        assert_escapes("author_ads", &p, s.run_author_ads(source(&p)));
        assert_escapes(
            "fix_rules",
            &p,
            s.run_fix_rules(FixInput {
                yaml: None,
                path: Some(p.clone()),
                lint_rules: vec![],
                write: false,
            }),
        );
        assert_escapes(
            "format_rules",
            &p,
            s.run_format_rules(FormatInput {
                yaml: None,
                path: Some(p.clone()),
                write: false,
            }),
        );
        assert_escapes(
            "list_fields",
            &p,
            s.run_list_fields(FieldsInput {
                yaml: None,
                path: Some(p.clone()),
                ruleset: None,
                pipelines: vec![],
                include_filters: false,
            }),
        );
        assert_escapes(
            "validate_rules",
            &p,
            block_on(s.run_validate_rules(ValidateInput {
                yaml: None,
                path: Some(p.clone()),
                ruleset: None,
                pipelines: vec![],
                resolve_sources: false,
                fail_level: Default::default(),
            })),
        );
        assert_escapes(
            "convert_rules",
            &p,
            s.run_convert_rules(ConvertInput {
                yaml: None,
                path: Some(p.clone()),
                ruleset: None,
                target: "postgres".to_string(),
                format: None,
                pipelines: vec![],
                options: HashMap::new(),
                skip_unsupported: false,
            }),
        );
        let mut input = evaluate();
        input.yaml = None;
        input.path = Some(p.clone());
        assert_escapes(
            "evaluate_events path",
            &p,
            block_on(s.run_evaluate_events(input)),
        );
    }

    for p in fx.escaping("events.ndjson") {
        let mut input = evaluate();
        input.events_path = Some(p.clone());
        assert_escapes(
            "evaluate_events events_path",
            &p,
            block_on(s.run_evaluate_events(input)),
        );
    }

    for p in fx.escaping("enrichers.yml") {
        let mut input = evaluate();
        input.enrichers_path = Some(p.clone());
        assert_escapes(
            "evaluate_events enrichers_path",
            &p,
            block_on(s.run_evaluate_events(input)),
        );
    }

    for p in fx.escaping("pipeline.yml") {
        assert_escapes(
            "resolve_pipeline",
            &p,
            block_on(s.run_resolve_pipeline(ResolvePipelineInput {
                pipeline: p.clone(),
                resolve_sources: false,
            })),
        );
        assert_escapes(
            "list_fields pipelines",
            &p,
            s.run_list_fields(FieldsInput {
                yaml: Some(VALID_RULE.to_string()),
                path: None,
                ruleset: None,
                pipelines: vec![p.clone()],
                include_filters: false,
            }),
        );
    }
}

#[test]
fn paths_inside_rules_dir_still_resolve() {
    let fx = Fixture::new();
    let s = &fx.server;

    assert!(s.run_parse_rule(source("rule.yml")).is_ok());
    assert!(s.run_lint_rules(source("rule.yml")).is_ok());
    let absolute = fx.root.path().join("rule.yml").display().to_string();
    assert!(s.run_parse_rule(source(&absolute)).is_ok());

    let mut input = evaluate();
    input.pipelines = vec!["pipeline.yml".to_string()];
    input.enrichers_path = Some("enrichers.yml".to_string());
    let v = block_on(s.run_evaluate_events(input)).unwrap();
    assert_eq!(v["summary"]["detection_matches"], 1);
}

#[cfg(unix)]
#[test]
fn format_rules_write_does_not_follow_symlink_out_of_rules_dir() {
    use std::os::unix::fs::symlink;

    let fx = Fixture::new();
    let target = fx.outside.path().join("unformatted.yml");
    let original =
        "title: T\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
    std::fs::write(&target, original).unwrap();
    symlink(&target, fx.root.path().join("link.yml")).unwrap();

    let result = fx.server.run_format_rules(FormatInput {
        yaml: None,
        path: Some("link.yml".to_string()),
        write: true,
    });
    assert_escapes("format_rules write", "link.yml", result);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn fix_rules_write_does_not_follow_symlink_out_of_rules_dir() {
    use std::os::unix::fs::symlink;

    let fx = Fixture::new();
    let target = fx.outside.path().join("fixable.yml");
    let original = "title: T\nStatus: test\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
    std::fs::write(&target, original).unwrap();
    symlink(&target, fx.root.path().join("link.yml")).unwrap();

    let result = fx.server.run_fix_rules(FixInput {
        yaml: None,
        path: Some("link.yml".to_string()),
        lint_rules: vec![],
        write: true,
    });
    assert_escapes("fix_rules write", "link.yml", result);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn directory_inputs_reject_nested_symlinks() {
    use std::os::unix::fs::symlink;

    let fx = Fixture::new();
    let nested = fx.root.path().join("rules").join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    symlink(
        fx.outside.path().join("rule.yml"),
        nested.join("escape.yml"),
    )
    .unwrap();

    let assert_symlink = |tool: &str, result: Result<serde_json::Value, rmcp::ErrorData>| {
        let err = result.expect_err(tool);
        assert!(format!("{err:?}").contains("symlink"), "{tool}: {err:?}");
    };
    assert_symlink("lint_rules", fx.server.run_lint_rules(source("rules")));
    assert_symlink("author_ads", fx.server.run_author_ads(source("rules")));
    assert_symlink(
        "validate_rules",
        block_on(fx.server.run_validate_rules(ValidateInput {
            yaml: None,
            path: Some("rules".to_string()),
            ruleset: None,
            pipelines: vec![],
            resolve_sources: false,
            fail_level: Default::default(),
        })),
    );
}

#[test]
fn a_ruleset_source_outside_the_root_is_rejected() {
    let fx = Fixture::new();
    let outside = fx.outside.path().join("rule.yml");
    let rulesets = BTreeMap::from([(
        "base".to_string(),
        ruleset_spec(fx.root.path(), &[&outside.display().to_string()], &[]),
    )]);
    let server = ruleset_handler(Some(fx.root.path().to_path_buf()), rulesets);
    let error = block_on(server.run_validate_rules(ValidateInput {
        yaml: None,
        path: None,
        ruleset: Some("base".to_string()),
        pipelines: vec![],
        resolve_sources: false,
        fail_level: Default::default(),
    }))
    .unwrap_err();
    assert!(
        format!("{error:?}").contains("escapes the configured --rules-dir"),
        "{error:?}"
    );
}

#[test]
fn a_ruleset_overlay_outside_the_root_is_rejected() {
    let fx = Fixture::new();
    let outside = fx.outside.path().join("overlay.yml");
    std::fs::write(
        &outside,
        "- id: 8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a\n  set:\n    level: low\n",
    )
    .unwrap();
    let spec: rsigma_parser::ruleset::RulesetSpec = yaml_serde::from_str(&format!(
        "sources: [{}]\noverlays:\n  - file: {}\n",
        fx.root.path().join("rule.yml").display(),
        outside.display()
    ))
    .unwrap();
    let server = ruleset_handler(
        Some(fx.root.path().to_path_buf()),
        BTreeMap::from([("base".to_string(), spec)]),
    );
    let error = block_on(server.run_validate_rules(ValidateInput {
        yaml: None,
        path: None,
        ruleset: Some("base".to_string()),
        pipelines: vec![],
        resolve_sources: false,
        fail_level: Default::default(),
    }))
    .unwrap_err();
    let text = error.message.to_string();
    assert!(
        text.contains("escapes the configured --rules-dir")
            && text.contains(&outside.display().to_string()),
        "{text}"
    );
}

/// Validate a ruleset whose single source sits inside the root and whose
/// remaining spec (overlays or pipelines) is `rest`.
fn validate_rooted_ruleset(fx: &Fixture, rest: &str) -> Result<serde_json::Value, rmcp::ErrorData> {
    let spec: rsigma_parser::ruleset::RulesetSpec = yaml_serde::from_str(&format!(
        "sources: [{}]\n{rest}",
        fx.root.path().join("rule.yml").display()
    ))
    .unwrap();
    let server = ruleset_handler(
        Some(fx.root.path().to_path_buf()),
        BTreeMap::from([("base".to_string(), spec)]),
    );
    block_on(server.run_validate_rules(ValidateInput {
        yaml: None,
        path: None,
        ruleset: Some("base".to_string()),
        pipelines: vec![],
        resolve_sources: false,
        fail_level: Default::default(),
    }))
}

#[test]
fn a_ruleset_overlay_dir_outside_the_root_is_rejected() {
    let fx = Fixture::new();
    let dir = fx.outside.path().display().to_string();
    let error = validate_rooted_ruleset(&fx, &format!("overlays:\n  - dir: {dir}\n")).unwrap_err();
    let text = error.message.to_string();
    assert!(
        text.contains("escapes the configured --rules-dir") && text.contains(&dir),
        "{text}"
    );
}

#[test]
fn a_ruleset_pipeline_outside_the_root_is_rejected() {
    let fx = Fixture::new();
    let pipeline = fx.outside.path().join("pipeline.yml").display().to_string();
    let error = validate_rooted_ruleset(&fx, &format!("pipelines: [{pipeline}]\n")).unwrap_err();
    let text = error.message.to_string();
    assert!(
        text.contains("escapes the configured --rules-dir") && text.contains(&pipeline),
        "{text}"
    );
}

#[test]
fn a_ruleset_pipeline_inside_the_root_and_a_builtin_are_accepted() {
    let fx = Fixture::new();
    let pipeline = fx.root.path().join("pipeline.yml").display().to_string();
    let value =
        validate_rooted_ruleset(&fx, &format!("pipelines: [{pipeline}, ecs_windows]\n")).unwrap();
    assert_eq!(value["ok"], true, "{value}");
}

#[cfg(unix)]
#[test]
fn a_ruleset_source_dir_with_a_symlink_is_rejected() {
    let fx = Fixture::new();
    let rules = fx.root.path().join("rules");
    std::fs::create_dir(&rules).unwrap();
    std::os::unix::fs::symlink(fx.outside.path().join("rule.yml"), rules.join("link.yml")).unwrap();
    let server = ruleset_handler(
        Some(fx.root.path().to_path_buf()),
        BTreeMap::from([(
            "base".to_string(),
            ruleset_spec(fx.root.path(), &["rules"], &[]),
        )]),
    );
    let error = block_on(server.run_validate_rules(ValidateInput {
        yaml: None,
        path: None,
        ruleset: Some("base".to_string()),
        pipelines: vec![],
        resolve_sources: false,
        fail_level: Default::default(),
    }))
    .unwrap_err();
    assert!(format!("{error:?}").contains("symlink"), "{error:?}");
}

#[test]
fn no_rules_dir_leaves_paths_unconfined() {
    let outside = tempfile::tempdir().unwrap();
    let rule = outside.path().join("rule.yml");
    std::fs::write(&rule, VALID_RULE).unwrap();
    let server = crate::tools::handler();
    assert!(
        server
            .run_parse_rule(source(&rule.display().to_string()))
            .is_ok()
    );
}

#[test]
fn a_multi_ruleset_source_outside_the_root_is_rejected() {
    let fx = Fixture::new();
    let outside = fx.outside.path().join("rule.yml");
    let rulesets = BTreeMap::from([(
        "base".to_string(),
        ruleset_spec(fx.root.path(), &[outside.to_str().unwrap()], &[]),
    )]);
    let server = ruleset_handler(Some(fx.root.path().to_path_buf()), rulesets);
    let mut input = evaluate();
    input.yaml = None;
    input.path = None;
    input.ruleset = None;
    input.rulesets = Some(vec!["base".to_string()]);
    let error = block_on(server.run_evaluate_events(input)).unwrap_err();
    assert!(
        format!("{error:?}").contains("escapes the configured --rules-dir"),
        "{error:?}"
    );
}

/// The error every path-taking tool returns for `path`, by tool and input.
/// `file` names the fixture the input expects (a rule, events, enrichers, or
/// a pipeline).
fn path_errors(s: &RsigmaMcp, path: &str, file: &str) -> Vec<(String, String)> {
    let message = |result: Result<serde_json::Value, rmcp::ErrorData>| match result {
        Ok(value) => format!("accepted: {value}"),
        Err(error) => error.message.to_string(),
    };
    let p = path.to_string();
    let mut out = Vec::new();
    let mut push = |tool: &str, result| out.push((tool.to_string(), message(result)));
    match file {
        "rule.yml" => {
            push("parse_rule", s.run_parse_rule(source(&p)));
            push("lint_rules", s.run_lint_rules(source(&p)));
            push("author_ads", s.run_author_ads(source(&p)));
            push(
                "fix_rules",
                s.run_fix_rules(FixInput {
                    yaml: None,
                    path: Some(p.clone()),
                    lint_rules: vec![],
                    write: false,
                }),
            );
            push(
                "format_rules",
                s.run_format_rules(FormatInput {
                    yaml: None,
                    path: Some(p.clone()),
                    write: false,
                }),
            );
            push(
                "list_fields",
                s.run_list_fields(FieldsInput {
                    yaml: None,
                    path: Some(p.clone()),
                    ruleset: None,
                    pipelines: vec![],
                    include_filters: false,
                }),
            );
            push(
                "validate_rules",
                block_on(s.run_validate_rules(ValidateInput {
                    yaml: None,
                    path: Some(p.clone()),
                    ruleset: None,
                    pipelines: vec![],
                    resolve_sources: false,
                    fail_level: Default::default(),
                })),
            );
            push(
                "convert_rules",
                s.run_convert_rules(ConvertInput {
                    yaml: None,
                    path: Some(p.clone()),
                    ruleset: None,
                    target: "postgres".to_string(),
                    format: None,
                    pipelines: vec![],
                    options: HashMap::new(),
                    skip_unsupported: false,
                }),
            );
            let mut input = evaluate();
            input.yaml = None;
            input.path = Some(p.clone());
            push(
                "evaluate_events path",
                block_on(s.run_evaluate_events(input)),
            );
            push(
                "tune_rules",
                s.run_tune_rules(
                    serde_json::from_value(serde_json::json!({
                        "path": p, "false_positives": [], "true_positives": [],
                    }))
                    .unwrap(),
                ),
            );
            push(
                "test_exemplars",
                s.run_test_exemplars(
                    serde_json::from_value(serde_json::json!({ "path": p })).unwrap(),
                ),
            );
        }
        "events.ndjson" => {
            let mut input = evaluate();
            input.events_path = Some(p.clone());
            push(
                "evaluate_events events_path",
                block_on(s.run_evaluate_events(input)),
            );
        }
        "enrichers.yml" => {
            let mut input = evaluate();
            input.enrichers_path = Some(p.clone());
            push(
                "evaluate_events enrichers_path",
                block_on(s.run_evaluate_events(input)),
            );
        }
        _ => {
            push(
                "resolve_pipeline",
                block_on(s.run_resolve_pipeline(ResolvePipelineInput {
                    pipeline: p.clone(),
                    resolve_sources: false,
                })),
            );
            push(
                "list_fields pipelines",
                s.run_list_fields(FieldsInput {
                    yaml: Some(VALID_RULE.to_string()),
                    path: None,
                    ruleset: None,
                    pipelines: vec![p.clone()],
                    include_filters: false,
                }),
            );
            push(
                "tune_rules pipelines",
                s.run_tune_rules(
                    serde_json::from_value(serde_json::json!({
                        "yaml": VALID_RULE, "pipelines": [p],
                        "false_positives": [], "true_positives": [],
                    }))
                    .unwrap(),
                ),
            );
        }
    }
    out
}

#[cfg(unix)]
#[test]
fn symlinks_out_of_the_root_hide_whether_files_exist() {
    use std::os::unix::fs::symlink;

    let fx = Fixture::new();
    let s = &fx.server;
    let outside_name = fx.outside.path().file_name().unwrap().to_string_lossy();
    symlink(fx.outside.path(), fx.root.path().join("out")).unwrap();
    std::fs::create_dir(fx.root.path().join("sub")).unwrap();
    symlink(
        fx.outside.path().parent().unwrap(),
        fx.root.path().join("sub").join("up"),
    )
    .unwrap();

    for prefix in ["out".to_string(), format!("sub/up/{outside_name}")] {
        for file in ["rule.yml", "events.ndjson", "enrichers.yml", "pipeline.yml"] {
            let normalized = |name: &str| -> Vec<(String, String)> {
                let path = format!("{prefix}/{name}");
                path_errors(s, &path, file)
                    .into_iter()
                    .map(|(tool, error)| (tool, error.replace(&path, "PATH")))
                    .collect()
            };
            let existing = normalized(file);
            for (tool, error) in &existing {
                assert!(
                    error.contains("escapes the configured --rules-dir"),
                    "{tool} via {prefix}: {error}"
                );
            }
            assert_eq!(existing, normalized("missing.yml"), "{prefix}/{file}");
            assert_eq!(
                existing,
                normalized("missing/deeper.yml"),
                "{prefix}/{file}"
            );
        }
    }
}

#[test]
fn existing_and_missing_files_outside_the_root_fail_alike_in_every_tool() {
    let fx = Fixture::new();
    let s = &fx.server;
    let outside_name = fx.outside.path().file_name().unwrap().to_string_lossy();
    for file in ["rule.yml", "events.ndjson", "enrichers.yml", "pipeline.yml"] {
        for prefix in [
            format!("../{outside_name}"),
            fx.outside.path().display().to_string(),
        ] {
            let normalized = |name: &str| -> Vec<(String, String)> {
                let path = format!("{prefix}/{name}");
                path_errors(s, &path, file)
                    .into_iter()
                    .map(|(tool, error)| (tool, error.replace(&path, "PATH")))
                    .collect()
            };
            let existing = normalized(file);
            assert!(
                existing
                    .iter()
                    .all(|(_, error)| error.contains("escapes the configured --rules-dir")),
                "{existing:?}"
            );
            assert_eq!(existing, normalized("missing.yml"), "{prefix}/{file}");
        }
    }
}
