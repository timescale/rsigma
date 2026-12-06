//! Sigma source text for a document, with pointers back to its entries.
//!
//! The linter, formatter, and editor integrations treat a document as its
//! raised Sigma rules joined with `---`. [`RuleSources`] builds that text and
//! records where each rule or correlation sits, so a finding can name the
//! document entry it came from.

use std::ops::Range;

use rsigma_parser::{LintWarning, emit_correlation_yaml, emit_rule_yaml};

use super::{DocumentError, IrDocument, decode_document_stream, rule_identity};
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
