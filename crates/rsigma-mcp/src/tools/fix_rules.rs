//! The `fix_rules` tool: apply safe auto-fixes to Sigma YAML or an rsigma IR document (JSON).

use rmcp::{
    ErrorData as McpError, handler::server::wrapper::Parameters, model::CallToolResult, tool,
    tool_router,
};
use rsigma_parser::lint::FixDisposition;
use rsigma_parser::{LintWarning, apply_fixes_to_source, lint_yaml_str_with_config};
use serde_json::{Value, json};

use crate::input::resolve_confined_path;

use super::RsigmaMcp;
use super::shared::{invalid, json_result};

/// Input for `fix_rules`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct FixInput {
    /// Inline Sigma YAML or an rsigma IR document (JSON). Mutually exclusive with `path`.
    #[serde(default)]
    pub yaml: Option<String>,
    /// Path to a single Sigma YAML or an rsigma IR document (JSON) file. Mutually exclusive with `yaml`.
    #[serde(default)]
    pub path: Option<String>,
    /// Restrict fixes to these lint rule ids (e.g. `non_lowercase_key`). Empty
    /// means apply every available safe fix.
    #[serde(default)]
    pub lint_rules: Vec<String>,
    /// Persist the fixed YAML back to disk. Only valid with a `path` input,
    /// and only when the server has a rules root (`--rules-dir`).
    #[serde(default)]
    pub write: bool,
}

#[tool_router(router = fix_rules_router, vis = "pub(crate)")]
impl RsigmaMcp {
    /// Apply safe auto-fixes to Sigma rules.
    #[tool(
        description = "Apply safe auto-fixes (lowercase keys, status/level typos, duplicate removal, ...) to Sigma YAML or an rsigma IR document (JSON), preserving comments and formatting. Returns the fixed YAML and applied/failed/skipped-unsafe counts. Unsafe fixes are never auto-applied. With `write: true` (only valid with a file `path`, and only when the server runs with --rules-dir) the change is persisted to disk. Optional `lint_rules` restricts which lint rules are fixed."
    )]
    async fn fix_rules(
        &self,
        Parameters(input): Parameters<FixInput>,
    ) -> Result<CallToolResult, McpError> {
        Ok(json_result(&self.run_fix_rules(input)?))
    }

    pub(crate) fn run_fix_rules(&self, input: FixInput) -> Result<Value, McpError> {
        if input.write && input.path.is_none() {
            return Err(invalid(
                "`write: true` is only valid with a file `path` input",
            ));
        }
        if input.write && self.root().is_none() {
            return Err(invalid(
                "`write: true` requires the server to be started with --rules-dir",
            ));
        }
        let (source, label) = self.load_source(input.yaml.as_deref(), input.path.as_deref())?;

        let cfg = self.lint_config();
        // The lint-rule filter (empty = every rule).
        let allow = |w: &LintWarning| {
            input.lint_rules.is_empty() || input.lint_rules.contains(&w.rule.to_string())
        };
        // Unsafe fixes are never auto-applied; count them for reporting.
        let count_unsafe = |warnings: &[LintWarning]| {
            warnings
                .iter()
                .filter(|w| {
                    allow(w)
                        && w.fix
                            .as_ref()
                            .is_some_and(|f| f.disposition == FixDisposition::Unsafe)
                })
                .count()
        };

        if rsigma_ir::document::looks_like_ir_document(
            input.path.as_deref().map(std::path::Path::new),
            &source,
        ) {
            let mut document_cfg = cfg.clone();
            if !input.lint_rules.is_empty() {
                document_cfg.disabled_rules.extend(
                    rsigma_parser::catalogue()
                        .into_iter()
                        .map(|info| info.name.to_string())
                        .filter(|name| !input.lint_rules.contains(name)),
                );
            }
            let fixed =
                rsigma_ir::document::fix_document(&source, &document_cfg).and_then(|fixed| {
                    let sources = rsigma_ir::document::RuleSources::from_text(&source)?;
                    let warnings = lint_yaml_str_with_config(&sources.yaml, &document_cfg);
                    Ok((fixed, count_unsafe(&warnings)))
                });
            let (fixed, skipped_unsafe) = match fixed {
                Ok(fixed) => fixed,
                Err(error) => {
                    return Ok(json!({
                        "ok": false,
                        "source": label,
                        "error": error.to_string(),
                    }));
                }
            };
            let changed = fixed.applied > 0;
            let mut written = false;
            if input.write && changed {
                let path = resolve_confined_path(
                    input.path.as_deref().expect("path required for write"),
                    self.root(),
                )?;
                std::fs::write(&path, &fixed.text)
                    .map_err(|e| invalid(format!("cannot write '{}': {e}", path.display())))?;
                written = true;
            }
            return Ok(json!({
                "ok": true,
                "source": label,
                "applied": fixed.applied,
                "failed": fixed.failed,
                "skipped_unsafe": skipped_unsafe,
                "changed": changed,
                "written": written,
                "fixed_yaml": fixed.text,
            }));
        }

        let warnings = lint_yaml_str_with_config(&source, cfg);
        let skipped_unsafe = count_unsafe(&warnings);

        let fixable: Vec<&LintWarning> = warnings
            .iter()
            .filter(|w| allow(w) && w.fix.is_some())
            .collect();

        let outcome = apply_fixes_to_source(&source, &fixable);
        let changed = outcome.fixed_source != source;

        let mut written = false;
        if input.write && changed {
            // `write` requires a path, validated above; resolve and persist.
            let path = resolve_confined_path(
                input.path.as_deref().expect("path required for write"),
                self.root(),
            )?;
            std::fs::write(&path, &outcome.fixed_source)
                .map_err(|e| invalid(format!("cannot write '{}': {e}", path.display())))?;
            written = true;
        }

        Ok(json!({
            "ok": true,
            "source": label,
            "applied": outcome.applied,
            "failed": outcome.failed,
            "skipped_unsafe": skipped_unsafe,
            "changed": changed,
            "written": written,
            "fixed_yaml": outcome.fixed_source,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::handler;
    use rsigma_parser::LintConfig;

    #[test]
    fn fix_rules_applies_safe_fix() {
        let yaml = "title: T\nStatus: test\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
        let v = handler()
            .run_fix_rules(FixInput {
                yaml: Some(yaml.to_string()),
                path: None,
                lint_rules: vec![],
                write: false,
            })
            .unwrap();
        assert_eq!(v["ok"], true);
        assert!(v["applied"].as_u64().unwrap() >= 1);
        assert_eq!(v["skipped_unsafe"], 0);
        assert_eq!(v["written"], false);
        let fixed = v["fixed_yaml"].as_str().unwrap();
        assert!(fixed.contains("status: test"));
        assert!(!fixed.contains("Status: test"));
    }

    #[test]
    fn fix_rules_lint_rule_filter() {
        // Restrict to a lint rule that does not fire here, so nothing applies.
        let yaml = "title: T\nStatus: test\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
        let v = handler()
            .run_fix_rules(FixInput {
                yaml: Some(yaml.to_string()),
                path: None,
                lint_rules: vec!["duplicate_tags".to_string()],
                write: false,
            })
            .unwrap();
        assert_eq!(v["applied"], 0);
        assert_eq!(v["changed"], false);
    }

    #[test]
    fn fix_rules_write_without_path_is_error() {
        let err = handler()
            .run_fix_rules(FixInput {
                yaml: Some("title: T\nStatus: test\n".to_string()),
                path: None,
                lint_rules: vec![],
                write: true,
            })
            .unwrap_err();
        assert!(format!("{err:?}").contains("write"));
    }

    #[test]
    fn fix_rules_write_persists_to_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rule.yml");
        std::fs::write(
            &path,
            "title: T\nStatus: test\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n",
        )
        .unwrap();

        let v = RsigmaMcp::new(Some(dir.path().to_path_buf()), LintConfig::default(), false)
            .run_fix_rules(FixInput {
                yaml: None,
                path: Some("rule.yml".to_string()),
                lint_rules: vec![],
                write: true,
            })
            .unwrap();
        assert_eq!(v["written"], true);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("status: test"));
    }

    #[test]
    fn fix_rules_write_without_root_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rule.yml");
        let original = "title: T\nStatus: test\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
        std::fs::write(&path, original).unwrap();

        let err = handler()
            .run_fix_rules(FixInput {
                yaml: None,
                path: Some(path.display().to_string()),
                lint_rules: vec![],
                write: true,
            })
            .unwrap_err();
        assert!(format!("{err:?}").contains("--rules-dir"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn golden_fix_rules() {
        let yaml = "title: T\nStatus: test\ntags:\n  - attack.execution\n  - attack.execution\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n";
        let v = handler()
            .run_fix_rules(FixInput {
                yaml: Some(yaml.to_string()),
                path: None,
                lint_rules: vec![],
                write: false,
            })
            .unwrap();
        insta::with_settings!({sort_maps => true}, {
            insta::assert_json_snapshot!("fix_rules", v);
        });
    }
}

#[cfg(test)]
mod ir_document_tests {
    use super::*;
    use crate::tools::{VALID_RULE, handler};
    use rsigma_parser::LintConfig;

    /// A lowered document whose rule repeats a tag, which `duplicate_tags`
    /// fixes.
    fn fixable_document() -> String {
        let yaml = VALID_RULE.replace(
            "    - attack.execution\n",
            "    - attack.execution\n    - attack.execution\n",
        );
        let collection = rsigma_parser::parse_sigma_yaml(&yaml).unwrap();
        let rule = rsigma_ir::lower_rule(&collection.rules[0], &rsigma_ir::LowerOptions::default())
            .unwrap();
        rsigma_ir::encode_document_json(
            &rsigma_ir::IrDocument::new(vec![rule], Vec::new(), None),
            false,
        )
        .unwrap()
    }

    fn fixed_tags(value: &Value) -> Value {
        let fixed: Value = serde_json::from_str(value["fixed_yaml"].as_str().unwrap()).unwrap();
        fixed["rules"][0]["metadata"]["tags"].clone()
    }

    #[test]
    fn fix_rules_accepts_ir_document() {
        let value = handler()
            .run_fix_rules(FixInput {
                yaml: Some(fixable_document()),
                path: None,
                lint_rules: vec![],
                write: false,
            })
            .unwrap();
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["applied"], 1, "{value}");
        assert_eq!(value["changed"], true);
        assert_eq!(value["skipped_unsafe"], 0);
        assert_eq!(value["written"], false);
        assert_eq!(fixed_tags(&value), json!(["attack.execution"]));
    }

    #[test]
    fn fix_rules_accepts_ir_document_by_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let document = fixable_document();
        std::fs::write(&path, &document).unwrap();
        let value = RsigmaMcp::new(Some(dir.path().to_path_buf()), LintConfig::default(), false)
            .run_fix_rules(FixInput {
                yaml: None,
                path: Some("rules.json".to_string()),
                lint_rules: vec![],
                write: true,
            })
            .unwrap();
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["written"], true, "{value}");
        let on_disk: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            on_disk["rules"][0]["metadata"]["tags"],
            json!(["attack.execution"])
        );
    }

    #[test]
    fn fix_rules_lint_rule_filter_applies_to_documents() {
        let document = fixable_document();
        let fix = |lint_rules: &[&str]| {
            handler()
                .run_fix_rules(FixInput {
                    yaml: Some(document.clone()),
                    path: None,
                    lint_rules: lint_rules.iter().map(ToString::to_string).collect(),
                    write: false,
                })
                .unwrap()
        };

        let other = fix(&["non_lowercase_key"]);
        assert_eq!(other["applied"], 0, "{other}");
        assert_eq!(other["changed"], false);
        assert_eq!(other["fixed_yaml"], document);

        let selected = fix(&["duplicate_tags"]);
        assert_eq!(selected["applied"], 1, "{selected}");
        assert_eq!(fixed_tags(&selected), json!(["attack.execution"]));
    }
}
