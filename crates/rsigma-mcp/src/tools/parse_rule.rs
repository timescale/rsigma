//! The `parse_rule` tool: parse Sigma YAML or an rsigma IR document (JSON) into a structured AST as JSON.

use rmcp::{
    ErrorData as McpError, handler::server::wrapper::Parameters, model::CallToolResult, tool,
    tool_router,
};
use serde_json::{Value, json};

use super::RsigmaMcp;
use super::shared::{SourceInput, diagnostic_messages, json_result};

#[tool_router(router = parse_rule_router, vis = "pub(crate)")]
impl RsigmaMcp {
    /// Parse Sigma YAML or an rsigma IR document (JSON) (rules, correlations, filters; multi-document) to AST JSON.
    #[tool(
        description = "Parse Sigma YAML or an rsigma IR document (JSON) (rules, correlations, filters; multi-document supported) into a structured AST as JSON, or return structured parse errors. Accepts inline `yaml` or a file `path`."
    )]
    async fn parse_rule(
        &self,
        Parameters(input): Parameters<SourceInput>,
    ) -> Result<CallToolResult, McpError> {
        Ok(json_result(&self.run_parse_rule(input)?))
    }

    pub(crate) fn run_parse_rule(&self, input: SourceInput) -> Result<Value, McpError> {
        let (source, label) = self.load_source(input.yaml.as_deref(), input.path.as_deref())?;
        let path = input
            .path
            .as_ref()
            .map(|_| std::path::Path::new(label.as_str()));
        Ok(match rsigma_ir::document::parse_rules_text(&source, path) {
            Ok(collection) => json!({
                // Parsing records syntax errors as diagnostics rather than
                // returning `Err`, so `ok` reflects whether any document was
                // dropped.
                "ok": !collection.has_errors(),
                "rule_count": collection.rules.len(),
                "correlation_count": collection.correlations.len(),
                "filter_count": collection.filters.len(),
                "parse_errors": diagnostic_messages(collection.errors()),
                "parse_warnings": diagnostic_messages(collection.warnings()),
                "collection": collection,
            }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{VALID_RULE, handler, src};

    #[test]
    fn parse_rule_happy_path() {
        let v = handler().run_parse_rule(src(VALID_RULE)).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["rule_count"], 1);
    }

    #[test]
    fn parse_rule_invalid_yaml_reports_error() {
        let v = handler()
            .run_parse_rule(src("title: [unterminated"))
            .unwrap();
        assert_eq!(v["ok"], false);
        assert!(!v["parse_errors"].as_array().unwrap().is_empty());
    }

    #[test]
    fn parse_rule_warnings_keep_ok() {
        let yaml = VALID_RULE.replace("status: test", "status: bogus");
        let v = handler().run_parse_rule(src(&yaml)).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["rule_count"], 1);
        assert_eq!(v["parse_errors"], json!([]));
        assert_eq!(v["parse_warnings"], json!(["invalid status: 'bogus'"]));
    }

    #[test]
    fn parse_rule_requires_input() {
        let err = handler()
            .run_parse_rule(SourceInput {
                yaml: None,
                path: None,
            })
            .unwrap_err();
        assert!(format!("{err:?}").contains("required"));
    }
}

#[cfg(test)]
mod ir_document_tests {
    use crate::tools::{handler, ir_document};

    #[test]
    fn parse_rule_accepts_ir_document() {
        let value = handler()
            .run_parse_rule(crate::tools::src(&ir_document()))
            .unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["rule_count"], 1);
    }
}
