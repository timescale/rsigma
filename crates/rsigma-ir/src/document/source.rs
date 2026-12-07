//! Sigma source text for a document, with pointers back to its entries.
//!
//! The linter, formatter, and editor integrations treat a document as its
//! raised Sigma rules joined with `---`. [`RuleSources`] builds that text and
//! records where each rule or correlation sits, so a finding can name the
//! document entry it came from.

use std::ops::Range;

use rsigma_parser::{LintWarning, emit_correlation_yaml, emit_rule_yaml};

use super::{
    DocumentError, IrDocument, decode_document_stream, encode_document_json, rule_identity,
};
use crate::raise::{RaiseOptions, raise_correlation, raise_rule};

/// One entry of [`RuleSources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    /// The document pointer, such as `/rules/0` or `/correlations/2`.
    pub pointer: String,
    /// The entry's title.
    pub title: String,
    /// The 0-based lines the entry occupies in [`RuleSources::yaml`].
    pub lines: Range<u32>,
}

/// The Sigma YAML of a document's rules and correlations, plus their entries.
#[derive(Debug, Clone)]
pub struct RuleSources {
    /// The joined Sigma YAML.
    pub yaml: String,
    /// Where each rule and correlation sits in `yaml`.
    pub entries: Vec<SourceEntry>,
    texts: Vec<Range<usize>>,
}

impl RuleSources {
    /// Raise every rule and correlation, emit each as Sigma YAML, and record
    /// where it sits.
    pub fn from_document(document: &IrDocument) -> Result<Self, DocumentError> {
        let mut sources = RuleSources {
            yaml: String::new(),
            entries: Vec::new(),
            texts: Vec::new(),
        };
        for (index, rule) in document.rules.iter().enumerate() {
            let raised = raise_rule(rule, &RaiseOptions::default()).map_err(|source| {
                DocumentError::Raise {
                    rule: rule_identity(&rule.metadata),
                    pointer: format!("/rules/{index}"),
                    source,
                }
            })?;
            sources.push(
                format!("/rules/{index}"),
                raised.title.clone(),
                &emit_rule_yaml(&raised),
            );
        }
        for (index, correlation) in document.correlations.iter().enumerate() {
            let raised =
                raise_correlation(correlation, &RaiseOptions::default()).map_err(|source| {
                    DocumentError::Raise {
                        rule: rule_identity(&correlation.metadata),
                        pointer: format!("/correlations/{index}"),
                        source,
                    }
                })?;
            sources.push(
                format!("/correlations/{index}"),
                raised.title.clone(),
                &emit_correlation_yaml(&raised),
            );
        }
        Ok(sources)
    }

    /// Decode a document stream and build its sources.
    pub fn from_text(text: &str) -> Result<Self, DocumentError> {
        Self::from_document(&decode_document_stream(text)?)
    }

    /// The entry that covers `line`, a 0-based line of [`Self::yaml`].
    pub fn entry_for_line(&self, line: u32) -> Option<&SourceEntry> {
        self.entries
            .iter()
            .find(|entry| entry.lines.contains(&line))
    }

    /// The Sigma YAML of each entry on its own, in the order of
    /// [`Self::entries`].
    pub fn entry_texts(&self) -> impl Iterator<Item = &str> {
        self.texts.iter().map(|range| &self.yaml[range.clone()])
    }

    /// Map a finding on [`Self::yaml`] back to the document entry it came from.
    ///
    /// The entry is the one whose lines hold the finding's span, else the
    /// first. A finding without a span on a document with several entries
    /// cannot be placed this way: lint each of [`Self::entry_texts`] and map
    /// its findings with [`Self::remap_entry`] instead.
    pub fn remap(&self, warning: LintWarning) -> LintWarning {
        let line = warning.span.as_ref().map(|span| span.start_line);
        let entry = line
            .and_then(|line| self.entry_for_line(line))
            .or_else(|| self.entries.first());
        Self::prefix(entry, warning)
    }

    /// Map a finding on the entry at `index` of [`Self::entry_texts`] back to
    /// that entry.
    ///
    /// The path becomes the entry pointer plus the finding's own path when that
    /// is not `/`. The span is cleared, because fixes apply through the
    /// document, never by patching the JSON text.
    pub fn remap_entry(&self, index: usize, warning: LintWarning) -> LintWarning {
        Self::prefix(self.entries.get(index), warning)
    }

    fn prefix(entry: Option<&SourceEntry>, mut warning: LintWarning) -> LintWarning {
        if let Some(entry) = entry {
            let suffix = if warning.path == "/" {
                String::new()
            } else {
                warning.path.clone()
            };
            warning.path = format!("{}{}", entry.pointer, suffix);
        }
        warning.span = None;
        warning
    }

    fn push(&mut self, pointer: String, title: String, text: &str) {
        if !self.yaml.is_empty() {
            self.yaml.push_str("---\n");
        }
        let start = u32::try_from(self.yaml.matches('\n').count()).unwrap_or(u32::MAX);
        let lines = u32::try_from(text.lines().count()).unwrap_or(u32::MAX);
        let end = start.saturating_add(lines);
        let offset = self.yaml.len();
        self.yaml.push_str(text);
        self.texts.push(offset..self.yaml.len());
        self.entries.push(SourceEntry {
            pointer,
            title,
            lines: start..end,
        });
    }
}

/// A document rewritten in canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormattedDocument {
    /// The canonical document.
    pub text: String,
    /// Whether canonicalizing changed the input.
    pub changed: bool,
}

/// Rewrite a document stream as one canonical pretty document.
///
/// Concatenated documents are merged. The output ends with a newline.
pub fn format_document(text: &str) -> Result<FormattedDocument, DocumentError> {
    let document = decode_document_stream(text)?;
    let mut formatted = encode_document_json(&document, true)?;
    formatted.push('\n');
    Ok(FormattedDocument {
        changed: formatted != text,
        text: formatted,
    })
}

/// Set custom attributes on a document's single detection rule.
///
/// Requires exactly one detection rule. Only keys absent from its
/// `custom_attributes` are inserted. Returns the re-encoded pretty document and
/// the number of keys added.
pub fn set_rule_custom_attributes(
    text: &str,
    entries: &[(String, serde_json::Value)],
) -> Result<(String, usize), DocumentError> {
    let mut document = decode_document_stream(text)?;
    let found = document.rules.len();
    if found != 1 {
        return Err(DocumentError::NotSingleRule { found });
    }
    let mut added = 0usize;
    for (key, value) in entries {
        if !document.rules[0]
            .metadata
            .custom_attributes
            .contains_key(key)
        {
            document.rules[0]
                .metadata
                .custom_attributes
                .insert(key.clone(), value.clone());
            added += 1;
        }
    }
    let mut formatted = encode_document_json(&document, true)?;
    formatted.push('\n');
    Ok((formatted, added))
}

/// A document with safe lint fixes applied.
#[cfg(feature = "fix")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedDocument {
    /// The fixed document, or the input when nothing applied.
    pub text: String,
    /// Safe fixes that applied.
    pub applied: usize,
    /// Safe fixes that could not be applied.
    pub failed: usize,
}

/// Apply safe lint fixes to a document.
///
/// Lints the raised Sigma YAML of each rule and correlation on its own and
/// applies that entry's safe fixes to it, so a fix never lands on another
/// entry. Then lowers the fixed rules and correlations back into a canonical
/// document. A fix that changes the number of rules or correlations is
/// rejected. With nothing applied the input is returned unchanged.
#[cfg(feature = "fix")]
pub fn fix_document(
    text: &str,
    config: &rsigma_parser::LintConfig,
) -> Result<FixedDocument, DocumentError> {
    use rsigma_parser::{FixDisposition, apply_fixes_to_source, lint_yaml_str_with_config};

    let sources = RuleSources::from_text(text)?;
    let mut fixed_source = String::new();
    let mut applied = 0usize;
    let mut failed = 0usize;
    for entry in sources.entry_texts() {
        let warnings = lint_yaml_str_with_config(entry, config);
        let safe: Vec<&LintWarning> = warnings
            .iter()
            .filter(|warning| {
                warning
                    .fix
                    .as_ref()
                    .is_some_and(|fix| fix.disposition == FixDisposition::Safe)
            })
            .collect();
        let outcome = apply_fixes_to_source(entry, &safe);
        applied += outcome.applied;
        failed += outcome.failed;
        if !fixed_source.is_empty() {
            if !fixed_source.ends_with('\n') {
                fixed_source.push('\n');
            }
            fixed_source.push_str("---\n");
        }
        fixed_source.push_str(&outcome.fixed_source);
    }
    if applied == 0 {
        return Ok(FixedDocument {
            text: text.to_string(),
            applied: 0,
            failed,
        });
    }

    let original = decode_document_stream(text)?;
    let fixed = rsigma_parser::parse_sigma_yaml(&fixed_source)?;
    if fixed.rules.len() != original.rules.len()
        || fixed.correlations.len() != original.correlations.len()
    {
        return Err(DocumentError::FixChangedShape);
    }

    let mut rules = Vec::with_capacity(fixed.rules.len());
    for (index, rule) in fixed.rules.iter().enumerate() {
        rules.push(
            crate::lower_rule(
                rule,
                &crate::LowerOptions {
                    permissive_placeholders: true,
                },
            )
            .map_err(|source| DocumentError::Raise {
                rule: rule.title.clone(),
                pointer: format!("/rules/{index}"),
                source,
            })?,
        );
    }
    let mut correlations = Vec::with_capacity(fixed.correlations.len());
    for (index, correlation) in fixed.correlations.iter().enumerate() {
        correlations.push(
            crate::lower::lower_correlation(correlation).map_err(|source| {
                DocumentError::Raise {
                    rule: correlation.title.clone(),
                    pointer: format!("/correlations/{index}"),
                    source,
                }
            })?,
        );
    }
    let mut document = IrDocument::new(rules, correlations, original.producer);
    document.schema = original.schema;
    let mut formatted = encode_document_json(&document, true)?;
    formatted.push('\n');
    Ok(FixedDocument {
        text: formatted,
        applied,
        failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IrDocument, LowerOptions, lower_rule};
    use rsigma_parser::{LintRule, Severity, Span, parse_sigma_yaml};

    fn document(title: &str) -> IrDocument {
        let yaml = format!(
            "title: {title}\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"
        );
        let collection = parse_sigma_yaml(&yaml).unwrap();
        let rule = lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap();
        IrDocument::new(vec![rule], Vec::new(), None)
    }

    fn warning(path: &str, line: u32) -> LintWarning {
        LintWarning {
            rule: LintRule::MissingDescription,
            severity: Severity::Info,
            message: "missing description".to_string(),
            path: path.to_string(),
            span: Some(Span {
                start_line: line,
                start_col: 0,
                end_line: line,
                end_col: 3,
            }),
            fix: None,
        }
    }

    #[test]
    fn rule_sources_line_ranges() {
        let sources = RuleSources::from_document(&document("Ranged")).unwrap();
        assert_eq!(sources.entries.len(), 1);
        let entry = &sources.entries[0];
        assert_eq!(entry.pointer, "/rules/0");
        assert_eq!(entry.title, "Ranged");
        let lines: Vec<&str> = sources.yaml.lines().collect();
        assert!(
            lines[entry.lines.start as usize].starts_with("title: Ranged"),
            "{:?}",
            entry.lines
        );
    }

    #[test]
    fn remap_prefixes_pointer_and_clears_span() {
        let sources = RuleSources::from_document(&document("Remap")).unwrap();
        let line = sources.entries[0].lines.start;
        let remapped = sources.remap(warning("/detection/selection", line));
        assert_eq!(remapped.path, "/rules/0/detection/selection");
        assert!(remapped.span.is_none());

        let root = sources.remap(warning("/", line));
        assert_eq!(root.path, "/rules/0");
        assert!(root.span.is_none());
    }

    #[test]
    fn remap_entry_names_the_given_entry() {
        let mut two = document("One");
        two.rules.extend(document("Two").rules);
        let sources = RuleSources::from_document(&two).unwrap();
        let texts: Vec<&str> = sources.entry_texts().collect();
        assert_eq!(texts.len(), 2);
        assert!(texts[0].starts_with("title: One"), "{texts:?}");
        assert!(texts[1].starts_with("title: Two"), "{texts:?}");
        assert_eq!(sources.yaml, format!("{}---\n{}", texts[0], texts[1]));

        let remapped = sources.remap_entry(1, warning("/description", 0));
        assert_eq!(remapped.path, "/rules/1/description");
        assert!(remapped.span.is_none());
        assert_eq!(sources.remap_entry(1, warning("/", 0)).path, "/rules/1");
    }
}

#[cfg(test)]
mod edit_tests {
    use super::*;
    use crate::{IrDocument, LowerOptions, lower_rule};
    use rsigma_parser::parse_sigma_yaml;

    fn document_text(title: &str, extra: &str) -> String {
        let yaml = format!(
            "title: {title}\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n{extra}"
        );
        let collection = parse_sigma_yaml(&yaml).unwrap();
        let rule = lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap();
        encode_document_json(&IrDocument::new(vec![rule], Vec::new(), None), false).unwrap()
    }

    #[cfg(feature = "fix")]
    #[test]
    fn fix_document_applies_safe_fixes() {
        let text = document_text("Fixable", "tags: [attack.t1110, attack.t1110]\n");
        let fixed = fix_document(&text, &rsigma_parser::LintConfig::default()).unwrap();
        assert!(fixed.applied > 0, "{fixed:?}");
        let decoded = decode_document_stream(&fixed.text).unwrap();
        assert_eq!(decoded.rules[0].metadata.tags, ["attack.t1110"]);
    }

    #[cfg(feature = "fix")]
    #[test]
    fn fix_document_changes_only_the_entry_with_the_finding() {
        let mut document = decode_document_stream(&document_text(
            "First",
            "tags: [attack.t1110, attack.t1059]\n",
        ))
        .unwrap();
        let second = decode_document_stream(&document_text(
            "Second",
            "tags: [attack.t1110, attack.t1110]\n",
        ))
        .unwrap();
        document.rules.extend(second.rules);
        let text = encode_document_json(&document, false).unwrap();

        let fixed = fix_document(&text, &rsigma_parser::LintConfig::default()).unwrap();
        assert!(fixed.applied > 0, "{fixed:?}");
        let decoded = decode_document_stream(&fixed.text).unwrap();
        assert_eq!(decoded.rules.len(), 2);
        assert_eq!(decoded.rules[0], document.rules[0]);
        assert_eq!(decoded.rules[1].metadata.title, "Second");
        assert_eq!(decoded.rules[1].metadata.tags, ["attack.t1110"]);
    }

    #[cfg(feature = "fix")]
    #[test]
    fn fix_document_without_fixes_is_identity() {
        let text = document_text(
            "Clean",
            "description: A clean rule\nauthor: Tester\ntags: [attack.t1110]\nlevel: low\n",
        );
        let fixed = fix_document(&text, &rsigma_parser::LintConfig::default()).unwrap();
        assert_eq!(fixed.applied, 0);
        assert_eq!(fixed.text, text);
    }

    #[cfg(feature = "fix")]
    #[test]
    fn fix_document_keeps_schema_and_producer() {
        let mut document = decode_document_stream(&document_text(
            "Keep",
            "tags: [attack.t1110, attack.t1110]\n",
        ))
        .unwrap();
        document.schema = Some("https://example.test/ir.schema.json".into());
        document.producer = Some("producer 1.2.3".into());
        let text = encode_document_json(&document, false).unwrap();
        let fixed = fix_document(&text, &rsigma_parser::LintConfig::default()).unwrap();
        let decoded = decode_document_stream(&fixed.text).unwrap();
        assert_eq!(decoded.schema, document.schema);
        assert_eq!(decoded.producer, document.producer);
    }

    #[test]
    fn format_document_is_idempotent() {
        let text = document_text("Formatted", "");
        let once = format_document(&text).unwrap();
        assert!(once.changed);
        let twice = format_document(&once.text).unwrap();
        assert!(!twice.changed);
        assert_eq!(twice.text, once.text);
    }

    #[test]
    fn format_document_merges_streams() {
        let one = document_text("One", "");
        let two = document_text("Two", "");
        let merged = format_document(&format!("{one}\n{two}")).unwrap();
        let decoded = decode_document_stream(&merged.text).unwrap();
        assert_eq!(decoded.rules.len(), 2);
        assert!(merged.changed);
    }

    #[test]
    fn scaffold_adds_missing_keys_only() {
        let mut document = decode_document_stream(&document_text("Scaffold", "")).unwrap();
        document.rules[0]
            .metadata
            .custom_attributes
            .insert("rsigma.keep".into(), serde_json::json!("original"));
        let text = encode_document_json(&document, false).unwrap();
        let (updated, added) = set_rule_custom_attributes(
            &text,
            &[
                ("rsigma.new".to_string(), serde_json::json!("value")),
                ("rsigma.keep".to_string(), serde_json::json!("replacement")),
            ],
        )
        .unwrap();
        assert_eq!(added, 1);
        let decoded = decode_document_stream(&updated).unwrap();
        assert_eq!(
            decoded.rules[0].metadata.custom_attributes["rsigma.new"],
            serde_json::json!("value")
        );
        assert_eq!(
            decoded.rules[0].metadata.custom_attributes["rsigma.keep"],
            serde_json::json!("original")
        );
    }

    #[test]
    fn scaffold_requires_one_rule() {
        let one = decode_document_stream(&document_text("One", "")).unwrap();
        let mut two = one.clone();
        let mut second = one.rules[0].clone();
        second.metadata.title = "Two".to_string();
        two.rules.push(second);
        let text = encode_document_json(&two, false).unwrap();
        let error = set_rule_custom_attributes(&text, &[]).unwrap_err();
        assert!(
            matches!(error, DocumentError::NotSingleRule { found: 2 }),
            "{error}"
        );

        let empty = encode_document_json(&IrDocument::new(vec![], vec![], None), false).unwrap();
        let error = set_rule_custom_attributes(&empty, &[]).unwrap_err();
        assert!(
            matches!(error, DocumentError::NotSingleRule { found: 0 }),
            "{error}"
        );
    }
}
