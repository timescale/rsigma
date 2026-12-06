//! The `lint_rules` tool: lint Sigma rules against the specification.

use rmcp::{
    ErrorData as McpError, handler::server::wrapper::Parameters, model::CallToolResult, tool,
    tool_router,
};
use rsigma_parser::{
    LintWarning, Severity, lint_file_with_reader, lint_str_with_reader,
    lint_yaml_directory_with_reader,
};
use serde_json::{Value, json};

use std::path::PathBuf;

use crate::confine::Confined;
use crate::input::{ensure_no_symlinks, resolve_confined_path};

use super::RsigmaMcp;
use super::shared::{SourceInput, invalid, json_result, warning_json};

#[tool_router(router = lint_rules_router, vis = "pub(crate)")]
impl RsigmaMcp {
    /// Lint Sigma rules against the specification.
    #[tool(
        description = "Lint Sigma rules against the specification, returning findings with lint rule id, severity, message, line, and whether an auto-fix is available. Accepts inline `yaml`, a file `path`, or a directory `path`."
    )]
    async fn lint_rules(
        &self,
        Parameters(input): Parameters<SourceInput>,
    ) -> Result<CallToolResult, McpError> {
        Ok(json_result(&self.run_lint_rules(input)?))
    }

    pub(crate) fn run_lint_rules(&self, input: SourceInput) -> Result<Value, McpError> {
        let cfg = self.lint_config();
        let findings: Vec<(String, Vec<LintWarning>)> =
            match (input.yaml.as_deref(), input.path.as_deref()) {
                (Some(_), Some(_)) => {
                    return Err(invalid("provide either `yaml` or `path`, not both"));
                }
                (None, None) => return Err(invalid("one of `yaml` or `path` is required")),
                (Some(text), None) => vec![(
                    "<inline>".to_string(),
                    lint_str_with_reader(text, None, cfg, &rsigma_ir::document::RULE_FILE_READER),
                )],
                (None, Some(p)) => {
                    let path = resolve_confined_path(p, self.root())?;
                    if path.is_dir() {
                        ensure_no_symlinks(&path, self.root())?;
                        lint_yaml_directory_with_reader(
                            &path,
                            cfg,
                            self.rule_walk_options(),
                            &rsigma_ir::document::RULE_FILE_READER,
                        )
                        .map_err(|e| invalid(format!("cannot lint '{}': {e}", path.display())))?
                        .into_iter()
                        .map(|r| (r.path.display().to_string(), r.warnings))
                        .collect()
                    } else {
                        let r = lint_file_with_reader(
                            &path,
                            cfg,
                            &rsigma_ir::document::RULE_FILE_READER,
                        )
                        .map_err(|e| invalid(format!("cannot lint '{}': {e}", path.display())))?;
                        vec![(r.path.display().to_string(), r.warnings)]
                    }
                }
            };

        let mut findings = findings;
        if !cfg.pipelines.is_empty() {
            let pipelines = self.lint_pipelines()?;
            for (path, ws) in &mut findings {
                let text = match input.yaml.as_deref() {
                    Some(text) => text.to_string(),
                    None => match std::fs::read_to_string(path.as_str()) {
                        Ok(text) => text,
                        Err(_) => continue,
                    },
                };
                let sniff_path = input.yaml.is_none().then(|| std::path::Path::new(path));
                if rsigma_ir::document::looks_like_ir_document(sniff_path, &text) {
                    if let Ok(sources) = rsigma_ir::document::RuleSources::from_text(&text) {
                        let found: Vec<_> = sources
                            .entry_texts()
                            .enumerate()
                            .flat_map(|(index, entry)| {
                                rsigma_eval::lint::unresolved_placeholders(entry, &pipelines)
                                    .into_iter()
                                    .map(move |warning| (index, warning))
                            })
                            .map(|(index, warning)| sources.remap_entry(index, warning))
                            .collect();
                        ws.extend(rsigma_parser::apply_suppressions(
                            found,
                            cfg,
                            &rsigma_parser::InlineSuppressions::default(),
                        ));
                    }
                } else {
                    let found = rsigma_eval::lint::unresolved_placeholders(&text, &pipelines);
                    ws.extend(rsigma_parser::finalize_external_warnings(&text, found, cfg));
                }
            }
        }

        let (mut errors, mut warnings, mut infos, mut hints) = (0usize, 0usize, 0usize, 0usize);
        let mut files = Vec::new();
        for (path, ws) in &findings {
            for w in ws {
                match w.severity {
                    Severity::Error => errors += 1,
                    Severity::Warning => warnings += 1,
                    Severity::Info => infos += 1,
                    Severity::Hint => hints += 1,
                }
            }
            files.push(json!({
                "path": path,
                "findings": ws.iter().map(warning_json).collect::<Vec<_>>(),
            }));
        }

        Ok(json!({
            "ok": errors == 0,
            "summary": {
                "files": findings.len(),
                "errors": errors,
                "warnings": warnings,
                "infos": infos,
                "hints": hints,
            },
            "files": files,
        }))
    }

    /// The pipelines named by the server's lint config `pipelines:` list.
    /// Relative paths resolve against the working directory. With a
    /// [lint pipeline root](RsigmaMcp::lint_pipeline_root), each file must
    /// lie inside it, and one outside gets the same error whether it exists
    /// or not.
    fn lint_pipelines(&self) -> Result<Vec<rsigma_eval::Pipeline>, McpError> {
        let mut pipelines = Vec::new();
        for spec in &self.lint_config().pipelines {
            let pipeline = match rsigma_eval::resolve_builtin_pipeline(spec) {
                Some(result) => {
                    result.map_err(|e| invalid(format!("builtin pipeline '{spec}': {e}")))?
                }
                None => rsigma_eval::parse_pipeline_file(&self.lint_pipeline_path(spec)?)
                    .map_err(|e| invalid(format!("lint config pipeline '{spec}': {e}")))?,
            };
            pipelines.push(pipeline);
        }
        pipelines.sort_by_key(|p| p.priority);
        Ok(pipelines)
    }

    /// Where the lint config pipeline `spec` is read from, refusing a path
    /// outside the lint pipeline root.
    fn lint_pipeline_path(&self, spec: &str) -> Result<PathBuf, McpError> {
        let Some(root) = self.lint_pipeline_root() else {
            return Ok(PathBuf::from(spec));
        };
        let outside = || {
            invalid(format!(
                "lint config pipeline '{spec}' is outside the allowed root"
            ))
        };
        if crate::confine::lexically_foreign(spec, root) {
            return Err(outside());
        }
        let absolute = std::path::absolute(spec).map_err(|_| outside())?;
        match crate::confine::confine(&absolute.to_string_lossy(), root) {
            Confined::Inside(path) => Ok(path),
            Confined::Missing => Err(invalid(format!(
                "lint config pipeline '{spec}': cannot read file: no such file or directory"
            ))),
            Confined::Escapes => Err(outside()),
            Confined::RootUnreadable(error) => Err(invalid(format!(
                "cannot resolve the lint pipeline root '{}': {error}",
                root.display()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::tools::{VALID_RULE, handler, src};

    #[test]
    fn lint_rules_flags_invalid_status() {
        // `expreimental` is within edit distance of `experimental`, so the
        // finding carries a safe fix (fixable == true).
        let yaml = "title: T\nstatus: expreimental\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\nlevel: medium\n";
        let v = handler().run_lint_rules(src(yaml)).unwrap();
        assert_eq!(v["ok"], false);
        let findings = v["files"][0]["findings"].as_array().unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f["rule"] == "invalid_status" && f["fixable"] == true)
        );
    }

    #[test]
    fn lint_rules_clean_rule_ok() {
        let v = handler().run_lint_rules(src(VALID_RULE)).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["summary"]["errors"], 0);
    }

    #[test]
    fn lint_rules_runs_the_placeholder_check_with_configured_pipelines() {
        let rule = "title: T\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  filter:\n    F|contains|expand: '%known%'\n  condition: sel and not filter\n";
        let plain = handler().run_lint_rules(src(rule)).unwrap();
        let rules: Vec<&str> = plain["files"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["rule"].as_str())
            .collect();
        assert!(!rules.contains(&"unresolved_placeholder"), "{rules:?}");

        let config = rsigma_parser::LintConfig {
            pipelines: vec!["ecs_windows".to_string()],
            ..Default::default()
        };
        let with = crate::RsigmaMcp::new(None, config, false)
            .run_lint_rules(src(rule))
            .unwrap();
        let finding = with["files"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == "unresolved_placeholder")
            .cloned()
            .expect("unresolved_placeholder finding");
        assert_eq!(finding["line"], 8, "{finding}");
    }

    const PIPELINE: &str = "name: P\nvars:\n  known: [x]\ntransformations: []\n";

    fn lint_with_pipeline(
        root: Option<&std::path::Path>,
        project: Option<&std::path::Path>,
        spec: &str,
    ) -> Result<serde_json::Value, String> {
        let config = rsigma_parser::LintConfig {
            pipelines: vec![spec.to_string()],
            ..Default::default()
        };
        crate::RsigmaMcp::new(root.map(Into::into), config, false)
            .with_lint_config_root(project.map(Into::into))
            .run_lint_rules(src(VALID_RULE))
            .map_err(|error| error.message.to_string())
    }

    #[test]
    fn outside_path_same_response_exists_or_not() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("inside.yml"), PIPELINE).unwrap();
        std::fs::write(parent.path().join("secret.yml"), "password: hunter2\n").unwrap();
        let outside = |name: &str| parent.path().join(name).display().to_string();

        for (rules_dir, project) in [(Some(root.as_path()), None), (None, Some(root.as_path()))] {
            let error = |spec: &str| {
                lint_with_pipeline(rules_dir, project, spec)
                    .unwrap_err()
                    .replace(spec, "SPEC")
            };
            let exists = error(&outside("secret.yml"));
            assert_eq!(exists, error(&outside("missing.yml")));
            assert_eq!(exists, error(&format!("{}/../secret.yml", root.display())));
            assert_eq!(exists, error(r"\\host\share\p.yml"));
            assert_eq!(
                exists,
                "lint config pipeline 'SPEC' is outside the allowed root"
            );
            assert!(!exists.contains("hunter2") && !exists.contains("os error"));

            let inside = root.join("inside.yml").display().to_string();
            assert!(lint_with_pipeline(rules_dir, project, &inside).is_ok());
            let missing = root.join("missing.yml").display().to_string();
            assert!(
                lint_with_pipeline(rules_dir, project, &missing)
                    .unwrap_err()
                    .ends_with("cannot read file: no such file or directory")
            );
        }

        assert!(
            lint_with_pipeline(None, None, &outside("secret.yml")).is_ok(),
            "an operator's lint config on an unconfined server reads any path"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dev_zero_rejected() {
        let error = lint_with_pipeline(None, None, "/dev/zero").unwrap_err();
        assert_eq!(
            error,
            "lint config pipeline '/dev/zero': pipeline error: not a regular file"
        );
    }

    #[test]
    fn golden_lint_rules() {
        // A rule with a fixable typo and a missing field, for a stable finding set.
        let yaml = "title: T\nStatus: test\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
        let v = handler().run_lint_rules(src(yaml)).unwrap();
        // `sort_maps` keeps the snapshot stable regardless of whether
        // serde_json's `preserve_order` feature is unified in by the build.
        insta::with_settings!({sort_maps => true}, {
            insta::assert_json_snapshot!("lint_rules", v);
        });
    }
}

#[cfg(test)]
mod ir_document_tests {
    use crate::tools::shared::SourceInput;
    use crate::tools::{handler, ir_document};

    #[test]
    fn lint_rules_accepts_ir_document() {
        let value = handler()
            .run_lint_rules(crate::tools::src(&ir_document()))
            .unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["summary"]["files"], 1);
    }

    #[test]
    fn lint_rules_accepts_ir_document_by_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(&path, ir_document()).unwrap();
        let value = handler()
            .run_lint_rules(SourceInput {
                yaml: None,
                path: Some(path.display().to_string()),
            })
            .unwrap();
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["summary"]["files"], 1);
        assert_eq!(value["files"][0]["path"], path.display().to_string());
    }

    #[test]
    fn lint_rules_checks_placeholders_of_an_inline_document() {
        let yaml = "title: T\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  filter:\n    F|contains|expand: '%known%'\n  condition: sel and not filter\n";
        let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
        let rule = rsigma_ir::lower_rule(
            &collection.rules[0],
            &rsigma_ir::LowerOptions {
                permissive_placeholders: true,
            },
        )
        .unwrap();
        let document = rsigma_ir::encode_document_json(
            &rsigma_ir::IrDocument::new(vec![rule], Vec::new(), None),
            false,
        )
        .unwrap();
        let config = rsigma_parser::LintConfig {
            pipelines: vec!["ecs_windows".to_string()],
            ..Default::default()
        };
        let value = crate::RsigmaMcp::new(None, config, false)
            .run_lint_rules(crate::tools::src(&document))
            .unwrap();
        let finding = value["files"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == "unresolved_placeholder")
            .cloned()
            .unwrap_or_else(|| panic!("unresolved_placeholder finding: {value}"));
        assert!(
            finding["path"].as_str().unwrap().starts_with("/rules/0"),
            "{finding}"
        );
    }

    #[test]
    fn lint_rules_places_placeholders_on_their_document_entry() {
        let options = rsigma_ir::LowerOptions {
            permissive_placeholders: true,
        };
        let lower = |yaml: &str| {
            let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
            rsigma_ir::lower_rule(&collection.rules[0], &options).unwrap()
        };
        let clean = lower(
            "title: Clean\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n",
        );
        let placeholder = lower(
            "title: T\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  filter:\n    F|contains|expand: '%known%'\n  condition: sel and not filter\n",
        );
        let document = rsigma_ir::encode_document_json(
            &rsigma_ir::IrDocument::new(vec![clean, placeholder], Vec::new(), None),
            false,
        )
        .unwrap();
        let config = rsigma_parser::LintConfig {
            pipelines: vec!["ecs_windows".to_string()],
            ..Default::default()
        };
        let value = crate::RsigmaMcp::new(None, config, false)
            .run_lint_rules(crate::tools::src(&document))
            .unwrap();
        let paths: Vec<&str> = value["files"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule"] == "unresolved_placeholder")
            .filter_map(|f| f["path"].as_str())
            .collect();
        assert_eq!(paths.len(), 1, "{value}");
        assert!(paths[0].starts_with("/rules/1/"), "{value}");
    }
}
