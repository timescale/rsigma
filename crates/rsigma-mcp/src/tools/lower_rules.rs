//! The `lower_rules` tool: lower rules to an rsigma IR document.

use rmcp::{
    ErrorData as McpError, handler::server::wrapper::Parameters, model::CallToolResult, tool,
    tool_router,
};
use rsigma_eval::{LowerFailure, LowerFailureKind, lower_document};
use serde_json::{Value, json};

use super::RsigmaMcp;
use super::shared::{RulesetFailure, diagnostic_label, invalid, json_result};

/// Input for `lower_rules`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct LowerRulesInput {
    /// Inline Sigma YAML or an rsigma IR document (JSON). Mutually exclusive
    /// with `path` and `ruleset`.
    #[serde(default)]
    pub yaml: Option<String>,
    /// Path to a rule file, a directory of rules, or an IR document.
    /// Mutually exclusive with `yaml` and `ruleset`.
    #[serde(default)]
    pub path: Option<String>,
    /// Named ruleset from the server's configuration. Mutually exclusive with
    /// `yaml` and `path`.
    #[serde(default)]
    pub ruleset: Option<String>,
    /// Processing pipelines: builtin names or confined YAML file paths. When
    /// set, these replace the pipelines of a `ruleset`.
    #[serde(default)]
    pub pipelines: Vec<String>,
    /// List rules that fail to parse or lower in `skipped` instead of failing.
    #[serde(default)]
    pub skip_unsupported: bool,
}

#[tool_router(router = lower_rules_router, vis = "pub(crate)")]
impl RsigmaMcp {
    /// Lower Sigma rules into an rsigma IR document.
    #[tool(
        description = "Lower Sigma YAML or an rsigma IR document (JSON) into an rsigma IR document: filters applied, optional pipelines (a `ruleset` brings its own unless `pipelines` is set), one rule per entry. Returns `ok: true` with the document object and any skipped entries. Strict by default: a rule that fails to parse or lower gives `ok: false` with `errors`; with `skip_unsupported` those entries are listed in `skipped` instead, along with any correlation that references one."
    )]
    async fn lower_rules(
        &self,
        Parameters(input): Parameters<LowerRulesInput>,
    ) -> Result<CallToolResult, McpError> {
        Ok(json_result(&self.run_lower_rules(input)?))
    }

    pub(crate) fn run_lower_rules(&self, input: LowerRulesInput) -> Result<Value, McpError> {
        let (collection, ruleset_pipelines) = match (
            input.yaml.as_deref(),
            input.path.as_deref(),
            input.ruleset.as_deref(),
        ) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) | (_, Some(_), Some(_)) => {
                return Err(invalid(
                    "provide exactly one of `yaml`, `path`, or `ruleset`",
                ));
            }
            (None, None, None) => {
                return Err(invalid(
                    "provide exactly one of `yaml`, `path`, or `ruleset`",
                ));
            }
            (None, None, Some(name)) => match self.resolve_ruleset_classified(name) {
                Ok(loaded) => loaded,
                Err(RulesetFailure::Request(error)) => return Err(error),
                Err(RulesetFailure::Content(message)) => {
                    return Ok(json!({
                        "ok": false,
                        "errors": [{ "kind": "ruleset", "title": null, "message": message }],
                    }));
                }
            },
            (yaml, path, None) => (self.load_collection_only(yaml, path)?, Vec::new()),
        };
        let pipeline_specs = if input.pipelines.is_empty() {
            ruleset_pipelines
        } else {
            input.pipelines
        };
        let pipelines = self.load_pipelines(&pipeline_specs)?;
        let producer = format!("rsigma {}", env!("CARGO_PKG_VERSION"));
        let parse_errors: Vec<Value> = collection
            .errors()
            .map(|diagnostic| {
                json!({ "kind": "parse", "title": null, "message": diagnostic_label(diagnostic) })
            })
            .collect();
        match lower_document(&collection, &pipelines, producer, input.skip_unsupported) {
            Ok(output) if parse_errors.is_empty() || input.skip_unsupported => Ok(json!({
                "ok": true,
                "document": serde_json::to_value(&output.document)
                    .map_err(|error| invalid(format!("cannot serialize the document: {error}")))?,
                "skipped": parse_errors
                    .into_iter()
                    .chain(output.skipped.iter().map(failure_json))
                    .collect::<Vec<_>>(),
            })),
            result => Ok(json!({
                "ok": false,
                "errors": parse_errors
                    .into_iter()
                    .chain(result.err().unwrap_or_default().iter().map(failure_json))
                    .collect::<Vec<_>>(),
            })),
        }
    }
}

fn failure_json(failure: &LowerFailure) -> Value {
    json!({
        "kind": match failure.kind {
            LowerFailureKind::Rule => "rule",
            LowerFailureKind::Correlation => "correlation",
        },
        "title": failure.title,
        "message": failure.message,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{VALID_RULE, handler};

    fn lower(yaml: &str, pipelines: Vec<String>, skip: bool) -> Value {
        handler()
            .run_lower_rules(LowerRulesInput {
                yaml: Some(yaml.to_string()),
                path: None,
                ruleset: None,
                pipelines,
                skip_unsupported: skip,
            })
            .unwrap()
    }

    #[test]
    fn lower_rules_returns_document_object() {
        let value = lower(VALID_RULE, vec![], false);
        assert_eq!(value["ok"], true);
        assert_eq!(value["document"]["format"], "rsigma-ir");
        assert_eq!(value["document"]["rules"].as_array().unwrap().len(), 1);
        assert!(value["skipped"].as_array().unwrap().is_empty());
    }

    #[test]
    fn lower_rules_with_builtin_pipeline() {
        let value = lower(
            "title: Pipeline\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\whoami.exe'\n    condition: selection\n",
            vec!["sysmon".to_string()],
            false,
        );
        let document = value["document"].to_string();
        assert!(document.contains("EventID"), "{document}");
    }

    #[test]
    fn lower_rules_skip_unsupported_lists_skipped() {
        let yaml = "title: Bad\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Field|expand: 'a*b%x%'\n    condition: selection\n";
        let value = lower(yaml, vec![], true);
        assert_eq!(value["ok"], true);
        assert_eq!(value["document"]["rules"].as_array().unwrap().len(), 0);
        let skipped = value["skipped"].as_array().unwrap();
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0]["kind"], "rule");
        assert_eq!(skipped[0]["title"], "Bad");
    }

    #[test]
    fn lower_rules_reports_lowering_failures_as_content() {
        let yaml = "title: Bad\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Field|expand: 'a*b%x%'\n    condition: selection\n";
        let value = lower(yaml, vec![], false);
        assert_eq!(value["ok"], false, "{value}");
        assert!(value.get("document").is_none(), "{value}");
        let errors = value["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["kind"], "rule");
        assert_eq!(errors[0]["title"], "Bad");
        assert!(
            errors[0]["message"]
                .as_str()
                .unwrap()
                .contains("cannot be combined with wildcards"),
            "{value}"
        );
    }

    fn lower_path(path: &std::path::Path, skip: bool) -> Value {
        handler()
            .run_lower_rules(LowerRulesInput {
                yaml: None,
                path: Some(path.display().to_string()),
                ruleset: None,
                pipelines: vec![],
                skip_unsupported: skip,
            })
            .unwrap()
    }

    #[test]
    fn lower_rules_parse_errors_are_strict_unless_skipped() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("good.yml"), VALID_RULE).unwrap();
        let broken = dir.path().join("broken.yml");
        std::fs::write(
            &broken,
            "title: Broken\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: missing\n",
        )
        .unwrap();
        let expected = format!(
            "{}: Invalid detection: condition references unknown detection identifier 'missing'",
            broken.display()
        );

        let strict = lower_path(dir.path(), false);
        assert_eq!(strict["ok"], false, "{strict}");
        assert_eq!(
            strict["errors"],
            json!([{ "kind": "parse", "title": null, "message": expected }])
        );

        let skipped = lower_path(dir.path(), true);
        assert_eq!(skipped["ok"], true, "{skipped}");
        assert_eq!(
            skipped["document"]["rules"].as_array().unwrap().len(),
            1,
            "{skipped}"
        );
        assert_eq!(
            skipped["skipped"],
            json!([{ "kind": "parse", "title": null, "message": expected }])
        );
    }

    #[test]
    fn lower_rules_refuses_an_oversized_pipeline() {
        let dir = tempfile::tempdir().unwrap();
        let pipeline = dir.path().join("big.yml");
        let padding = format!("# {}\n", "x".repeat(1024)).repeat(1100);
        std::fs::write(
            &pipeline,
            format!("{padding}name: Big\ntransformations: []\n"),
        )
        .unwrap();
        let error = handler()
            .run_lower_rules(LowerRulesInput {
                yaml: Some(VALID_RULE.to_string()),
                path: None,
                ruleset: None,
                pipelines: vec![pipeline.display().to_string()],
                skip_unsupported: false,
            })
            .unwrap_err();
        assert!(
            error.message.contains("pipeline file larger than 1 MiB"),
            "{error:?}"
        );
    }

    #[test]
    fn lower_rules_applies_the_pipelines_of_a_ruleset() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("rule.yml"),
            "title: Pipeline\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\whoami.exe'\n    condition: selection\n",
        )
        .unwrap();
        let rulesets = std::collections::BTreeMap::from([(
            "base".to_string(),
            crate::tools::ruleset_spec(dir.path(), &["rule.yml"], &["sysmon"]),
        )]);
        let value = crate::tools::ruleset_handler(Some(dir.path().to_path_buf()), rulesets)
            .run_lower_rules(LowerRulesInput {
                yaml: None,
                path: None,
                ruleset: Some("base".to_string()),
                pipelines: vec![],
                skip_unsupported: false,
            })
            .unwrap();
        assert_eq!(value["ok"], true, "{value}");
        let document = value["document"].to_string();
        assert!(document.contains("EventID"), "{document}");
    }
}
