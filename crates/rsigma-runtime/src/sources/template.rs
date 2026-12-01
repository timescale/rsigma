//! Template expansion for dynamic pipeline sources.
//!
//! Walks a pipeline's fields and replaces `${source.X}` and `${source.X.path.to.field}`
//! references with resolved data from the source resolution map.
//!
//! A pipeline variable is Sigma value text, where `*` and `?` are wildcards
//! and `\` escapes them. Source data is not written by the pipeline author,
//! so every value spliced in from a source is escaped to match literally,
//! unless its source sets `wildcards: true` or escapes its own values (TAXII
//! and `format: stix`).

use std::collections::{HashMap, HashSet};

use rsigma_eval::Pipeline;
use rsigma_eval::pipeline::sources::{
    DynamicSource, SourceTemplate, push_sigma_text, scan_source_templates,
};

/// Expands `${source.*}` template references in a pipeline using resolved source data.
pub struct TemplateExpander;

impl TemplateExpander {
    /// Expand all `${source.*}` references in the pipeline's vars and return an updated pipeline.
    ///
    /// The pipeline's `vars` values are expanded by replacing template expressions
    /// with data from the `resolved` map. Every spliced value has `\`, `*`, and `?`
    /// escaped, so it matches only identical text; use
    /// [`expand_with_sources`](Self::expand_with_sources) to honour a source's
    /// `wildcards: true`. Transformation fields containing templates are left in
    /// place (they are handled at apply-time, not here) since transformations use
    /// typed structures rather than raw strings.
    pub fn expand(pipeline: &Pipeline, resolved: &HashMap<String, serde_json::Value>) -> Pipeline {
        Self::expand_with(pipeline, resolved, &HashSet::new())
    }

    /// Like [`expand`](Self::expand), but values from a source in `sources`
    /// that sets `wildcards: true` are spliced in unescaped, so their `*` and
    /// `?` act as Sigma wildcards, and values from a source that
    /// [escapes its own values](DynamicSource::escapes_values) are spliced as
    /// the source built them.
    pub fn expand_with_sources(
        pipeline: &Pipeline,
        resolved: &HashMap<String, serde_json::Value>,
        sources: &[DynamicSource],
    ) -> Pipeline {
        let patterns: HashSet<&str> = sources
            .iter()
            .filter(|source| source.wildcards || source.escapes_values())
            .map(|source| source.id.as_str())
            .collect();
        Self::expand_with(pipeline, resolved, &patterns)
    }

    fn expand_with(
        pipeline: &Pipeline,
        resolved: &HashMap<String, serde_json::Value>,
        patterns: &HashSet<&str>,
    ) -> Pipeline {
        let mut expanded = pipeline.clone();

        // Expand vars
        for values in expanded.vars.values_mut() {
            let mut new_values = Vec::new();
            for val in values.iter() {
                if let Some(expanded_vals) = Self::expand_string_value(val, resolved, patterns) {
                    new_values.extend(expanded_vals);
                } else {
                    new_values.push(val.clone());
                }
            }
            *values = new_values;
        }

        expanded
    }

    /// Try to expand a single string value containing `${source.*}` templates.
    ///
    /// Returns `None` if the string contains no templates.
    /// Returns `Some(vec)` with the expanded values if templates were found.
    fn expand_string_value(
        value: &str,
        resolved: &HashMap<String, serde_json::Value>,
        patterns: &HashSet<&str>,
    ) -> Option<Vec<String>> {
        if !value.contains("${source.") {
            return None;
        }
        let splice = |template: &SourceTemplate<'_>, text: String| {
            if patterns.contains(template.source_id) {
                text
            } else {
                escape_wildcards(&text)
            }
        };

        // If the entire value is a single template reference, replace it directly
        if let Some(template) = scan_source_templates(value).next()
            && template.raw == value
        {
            return resolve(&template, resolved).map(|data| {
                json_to_string_vec(data)
                    .into_iter()
                    .map(|text| splice(&template, text))
                    .collect()
            });
        }

        // Otherwise, do substring replacement (inline templates within larger
        // strings). The author text around a template and the spliced value
        // are separate Sigma text, so a backslash ending one must not escape
        // the start of the next. An unresolved template stays in the author
        // text around it.
        let mut result = String::with_capacity(value.len());
        let mut copied = 0;
        for template in scan_source_templates(value) {
            if let Some(val) = resolve(&template, resolved) {
                push_sigma_text(&mut result, &value[copied..template.start]);
                push_sigma_text(&mut result, &splice(&template, json_to_single_string(val)));
                copied = template.start + template.raw.len();
            }
        }
        push_sigma_text(&mut result, &value[copied..]);

        Some(vec![result])
    }
}

/// Escape the Sigma wildcard metacharacters `\`, `*`, and `?` so `text`
/// matches literally.
pub fn escape_wildcards(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '*' | '?') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The resolved data a template points at, if its source and path exist.
fn resolve<'a>(
    template: &SourceTemplate<'_>,
    resolved: &'a HashMap<String, serde_json::Value>,
) -> Option<&'a serde_json::Value> {
    let data = resolved.get(template.source_id)?;
    match template.sub_path {
        Some(path) => navigate_path(data, path),
        None => Some(data),
    }
}

/// Navigate a dot-separated path into a JSON value.
///
/// E.g., `"field_mapping.sysmon"` navigates `data["field_mapping"]["sysmon"]`.
fn navigate_path<'a>(data: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut current = data;
    for segment in path.split('.') {
        match current {
            serde_json::Value::Object(map) => {
                current = map.get(segment)?;
            }
            serde_json::Value::Array(arr) => {
                let idx: usize = segment.parse().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

/// Convert a JSON value to a vector of strings for use in pipeline vars.
///
/// Arrays are flattened into multiple string entries.
/// Objects are serialized as JSON strings.
/// Scalars become single-element vectors.
fn json_to_string_vec(val: &serde_json::Value) -> Vec<String> {
    match val {
        serde_json::Value::Array(arr) => arr.iter().map(json_to_single_string).collect(),
        serde_json::Value::Null => vec![],
        other => vec![json_to_single_string(other)],
    }
}

/// Convert a single JSON value to a string representation.
fn json_to_single_string(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_simple_var() {
        let mut vars = HashMap::new();
        vars.insert(
            "admin_emails".to_string(),
            vec!["${source.admin_emails}".to_string()],
        );

        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };

        let mut resolved = HashMap::new();
        resolved.insert(
            "admin_emails".to_string(),
            serde_json::json!(["admin@corp.com", "root@corp.com"]),
        );

        let expanded = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(
            expanded.vars.get("admin_emails").unwrap(),
            &vec!["admin@corp.com".to_string(), "root@corp.com".to_string()]
        );
    }

    #[test]
    fn expand_digit_leading_and_hyphenated_ids() {
        let mut vars = HashMap::new();
        vars.insert("feed".to_string(), vec!["${source.1st_feed}".to_string()]);
        vars.insert(
            "url".to_string(),
            vec!["https://${source.threat-intel.host}/x?id=${source.missing}".to_string()],
        );
        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };
        let resolved = HashMap::from([
            ("1st_feed".to_string(), serde_json::json!(["a", "b"])),
            (
                "threat-intel".to_string(),
                serde_json::json!({"host": "intel.example"}),
            ),
        ]);

        let expanded = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(expanded.vars["feed"], ["a", "b"]);
        assert_eq!(
            expanded.vars["url"],
            ["https://intel.example/x?id=${source.missing}"]
        );
    }

    #[test]
    fn expand_nested_path() {
        let mut vars = HashMap::new();
        vars.insert(
            "log_index".to_string(),
            vec!["${source.env_config.log_index}".to_string()],
        );

        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };

        let mut resolved = HashMap::new();
        resolved.insert(
            "env_config".to_string(),
            serde_json::json!({"log_index": "security-events", "retention": "30d"}),
        );

        let expanded = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(
            expanded.vars.get("log_index").unwrap(),
            &vec!["security-events".to_string()]
        );
    }

    #[test]
    fn expand_inline_template() {
        let mut vars = HashMap::new();
        vars.insert(
            "index_pattern".to_string(),
            vec!["logs-${source.env_config.env}-*".to_string()],
        );

        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };

        let mut resolved = HashMap::new();
        resolved.insert(
            "env_config".to_string(),
            serde_json::json!({"env": "production"}),
        );

        let expanded = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(
            expanded.vars.get("index_pattern").unwrap(),
            &vec!["logs-production-*".to_string()]
        );
    }

    #[test]
    fn static_vars_unchanged() {
        let mut vars = HashMap::new();
        vars.insert("static".to_string(), vec!["no_template_here".to_string()]);

        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };

        let resolved = HashMap::new();
        let expanded = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(
            expanded.vars.get("static").unwrap(),
            &vec!["no_template_here".to_string()]
        );
    }

    #[test]
    fn unresolved_template_kept_as_is() {
        let mut vars = HashMap::new();
        vars.insert(
            "missing".to_string(),
            vec!["${source.nonexistent}".to_string()],
        );

        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };

        let resolved = HashMap::new();
        let expanded = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(
            expanded.vars.get("missing").unwrap(),
            &vec!["${source.nonexistent}".to_string()]
        );
    }

    fn source(id: &str, wildcards: bool) -> DynamicSource {
        use rsigma_eval::pipeline::sources::{ErrorPolicy, RefreshPolicy, SourceType};
        DynamicSource {
            id: id.to_string(),
            source_type: SourceType::Watchlist {
                max_indicators: 10,
                max_value_length: 64,
                default_ttl: None,
            },
            refresh: RefreshPolicy::Once,
            timeout: None,
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards,
        }
    }

    #[test]
    fn spliced_values_are_escaped_unless_their_source_keeps_wildcards() {
        let vars = HashMap::from([
            (
                "whole".to_string(),
                vec!["${source.literal}".to_string(), "*.static".to_string()],
            ),
            (
                "inline".to_string(),
                vec!["*-${source.one}-${source.pattern}-*".to_string()],
            ),
            ("pattern".to_string(), vec!["${source.pattern}".to_string()]),
        ]);
        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };
        let resolved = HashMap::from([
            (
                "literal".to_string(),
                serde_json::json!(["a*b", "c?d", r"\\host\share"]),
            ),
            ("one".to_string(), serde_json::json!(r"a*b?\")),
            ("pattern".to_string(), serde_json::json!("x*y?")),
        ]);
        let sources = [source("literal", false), source("pattern", true)];
        let expanded = TemplateExpander::expand_with_sources(&pipeline, &resolved, &sources);
        assert_eq!(
            expanded.vars["whole"],
            [r"a\*b", r"c\?d", r"\\\\host\\share", "*.static"]
        );
        assert_eq!(expanded.vars["inline"], [r"*-a\*b\?\\-x*y?-*"]);
        assert_eq!(expanded.vars["pattern"], ["x*y?"]);

        let all_literal = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(all_literal.vars["pattern"], [r"x\*y\?"]);
    }

    #[test]
    fn stix_values_are_spliced_as_the_source_escaped_them() {
        use rsigma_eval::pipeline::sources::{DataFormat, SourceType};
        let vars = HashMap::from([("urls".to_string(), vec!["${source.feed.url}".to_string()])]);
        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars,
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };
        let resolved = HashMap::from([(
            "feed".to_string(),
            serde_json::json!({"url": [r"http://bad.example/a.php\?id=1"]}),
        )]);
        let mut feed = source("feed", false);
        feed.source_type = SourceType::File {
            path: "feed.json".into(),
            format: DataFormat::Stix,
            extract: None,
            stix: None,
        };
        assert!(feed.escapes_values());
        let expanded = TemplateExpander::expand_with_sources(&pipeline, &resolved, &[feed]);
        assert_eq!(expanded.vars["urls"], [r"http://bad.example/a.php\?id=1"]);
    }

    /// Merge adjacent plain parts, so two parsings of the same text compare equal.
    fn merged(parts: Vec<rsigma_parser::StringPart>) -> Vec<rsigma_parser::StringPart> {
        use rsigma_parser::StringPart;
        let mut out: Vec<StringPart> = Vec::new();
        for part in parts {
            match (out.last_mut(), part) {
                (Some(StringPart::Plain(last)), StringPart::Plain(text)) => last.push_str(&text),
                (_, part) => out.push(part),
            }
        }
        out
    }

    fn parts(text: &str) -> Vec<rsigma_parser::StringPart> {
        rsigma_parser::SigmaString::new(text).parts
    }

    #[test]
    fn author_backslashes_before_a_value_stay_literal() {
        use rsigma_parser::StringPart;
        for backslashes in 1..=4 {
            for value in ["*", "?", r"\", r"*x", r"?x", r"\x", r"\*", r"\\"] {
                let author = format!(r"C:\Temp{}", r"\".repeat(backslashes));
                let pipeline = Pipeline {
                    name: "test".to_string(),
                    priority: 0,
                    vars: HashMap::from([(
                        "v".to_string(),
                        vec![format!("{author}${{source.feed}}*")],
                    )]),
                    apply_modifiers: Default::default(),
                    transformations: vec![],
                    finalizers: vec![],
                    source_refs: vec![],
                };
                let resolved = HashMap::from([("feed".to_string(), serde_json::json!(value))]);
                let expanded = TemplateExpander::expand(&pipeline, &resolved);
                let text = &expanded.vars["v"][0];
                let mut expected = parts(&author);
                expected.push(StringPart::Plain(value.to_string()));
                expected.push(StringPart::Special(
                    rsigma_parser::SpecialChar::WildcardMulti,
                ));
                assert_eq!(
                    merged(parts(text)),
                    merged(expected),
                    "{author:?} + {value:?} expanded to {text:?}"
                );
            }
        }
    }

    #[test]
    fn a_pattern_value_ending_in_a_backslash_leaves_the_author_wildcard() {
        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars: HashMap::from([("v".to_string(), vec!["${source.dir}*".to_string()])]),
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };
        let resolved = HashMap::from([("dir".to_string(), serde_json::json!(r"C:\Windows\"))]);
        let expanded =
            TemplateExpander::expand_with_sources(&pipeline, &resolved, &[source("dir", true)]);
        let text = &expanded.vars["v"][0];
        assert_eq!(text, r"C:\Windows\\*");
        assert!(rsigma_parser::SigmaString::new(text).contains_wildcards());
    }

    #[test]
    fn an_unresolved_template_keeps_the_author_text_around_it() {
        let pipeline = Pipeline {
            name: "test".to_string(),
            priority: 0,
            vars: HashMap::from([(
                "v".to_string(),
                vec![r"a\${source.missing}\${source.feed}".to_string()],
            )]),
            apply_modifiers: Default::default(),
            transformations: vec![],
            finalizers: vec![],
            source_refs: vec![],
        };
        let resolved = HashMap::from([("feed".to_string(), serde_json::json!("*"))]);
        let expanded = TemplateExpander::expand(&pipeline, &resolved);
        assert_eq!(expanded.vars["v"], [r"a\${source.missing}\\\*"]);
    }

    #[test]
    fn escape_wildcards_escapes_every_metacharacter() {
        assert_eq!(escape_wildcards(r"C:\Win*dows?"), r"C:\\Win\*dows\?");
        assert_eq!(escape_wildcards("plain"), "plain");
    }
}
