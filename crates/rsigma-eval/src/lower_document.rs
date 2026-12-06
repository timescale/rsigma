//! Lowering a Sigma collection to an IR document for producers and tools.

use std::collections::HashSet;

use rsigma_ir::lower::lower_correlation;
use rsigma_ir::{IrCorrelation, IrDocument, IrRule, LowerOptions, lower_rule};
use rsigma_parser::SigmaCollection;

use crate::pipeline::{Pipeline, apply_pipelines, apply_pipelines_to_correlation};

/// Why one rule or correlation could not be lowered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LowerFailureKind {
    /// A detection rule failed.
    Rule,
    /// A correlation failed, or was skipped because a rule or correlation it
    /// references was.
    Correlation,
}

/// One rule or correlation that could not be lowered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerFailure {
    pub kind: LowerFailureKind,
    pub title: String,
    pub message: String,
}

/// A lowered document and the entries skipped while building it.
#[derive(Debug, Clone)]
pub struct LowerOutput {
    pub document: IrDocument,
    pub skipped: Vec<LowerFailure>,
}

/// Lower every rule and correlation in `collection` into an IR document.
///
/// Filters are applied to the rules they target, then each rule and
/// correlation gets `pipelines` in order before lowering. Deferred
/// `${source.*}` placeholders are preserved.
///
/// Without `skip_unsupported`, any failure fails the whole call and every
/// failure is returned. With it, the failures are returned in `skipped`, and a
/// correlation that references a skipped rule or correlation is skipped too.
///
/// # Example
///
/// ```rust
/// use rsigma_eval::lower_document;
/// use rsigma_parser::parse_sigma_yaml;
///
/// let collection = parse_sigma_yaml(
///     "title: Lowered\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 4625\n    condition: selection\n",
/// )
/// .unwrap();
/// let output = lower_document(&collection, &[], "example".into(), false).unwrap();
/// assert_eq!(output.document.rules.len(), 1);
/// ```
pub fn lower_document(
    collection: &SigmaCollection,
    pipelines: &[Pipeline],
    producer: String,
    skip_unsupported: bool,
) -> std::result::Result<LowerOutput, Vec<LowerFailure>> {
    let mut rules: Vec<IrRule> = Vec::new();
    let mut correlations: Vec<IrCorrelation> = Vec::new();
    let mut failures: Vec<LowerFailure> = Vec::new();
    let mut skipped_refs: HashSet<String> = HashSet::new();

    for mut rule in crate::apply_filters(collection) {
        let lowered = apply_pipelines(pipelines, &mut rule)
            .map_err(|error| error.to_string())
            .and_then(|()| {
                lower_rule(
                    &rule,
                    &LowerOptions {
                        permissive_placeholders: true,
                    },
                )
                .map_err(|error| error.to_string())
            });
        match lowered {
            Ok(ir) => rules.push(ir),
            Err(message) => {
                if skip_unsupported {
                    if let Some(id) = &rule.id {
                        skipped_refs.insert(id.clone());
                    }
                    if let Some(name) = &rule.name {
                        skipped_refs.insert(name.clone());
                    }
                }
                failures.push(LowerFailure {
                    kind: LowerFailureKind::Rule,
                    title: rule.title.clone(),
                    message,
                });
            }
        }
    }

    let lowered: Vec<std::result::Result<IrCorrelation, String>> = collection
        .correlations
        .iter()
        .map(|correlation| {
            let mut correlation = correlation.clone();
            apply_pipelines_to_correlation(pipelines, &mut correlation)
                .map_err(|error| error.to_string())
                .and_then(|_| lower_correlation(&correlation).map_err(|error| error.to_string()))
        })
        .collect();

    // A skipped correlation can be referenced by another one, so references
    // are followed until no more correlations are skipped.
    let mut skipped_by_reference: Vec<Option<String>> = vec![None; lowered.len()];
    if skip_unsupported {
        for (correlation, result) in collection.correlations.iter().zip(&lowered) {
            if result.is_err() {
                skipped_refs.extend(correlation.id.iter().cloned());
                skipped_refs.extend(correlation.name.iter().cloned());
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (correlation, skipped) in collection
                .correlations
                .iter()
                .zip(skipped_by_reference.iter_mut())
            {
                if skipped.is_some() {
                    continue;
                }
                if let Some(reference) = correlation
                    .rules
                    .iter()
                    .find(|reference| skipped_refs.contains(*reference))
                {
                    *skipped = Some(reference.clone());
                    skipped_refs.extend(correlation.id.iter().cloned());
                    skipped_refs.extend(correlation.name.iter().cloned());
                    changed = true;
                }
            }
        }
    }

    for ((correlation, result), reference) in collection
        .correlations
        .iter()
        .zip(lowered)
        .zip(skipped_by_reference)
    {
        let message = match (reference, result) {
            (Some(reference), _) => format!("it references skipped rule '{reference}'"),
            (None, Ok(ir)) => {
                correlations.push(ir);
                continue;
            }
            (None, Err(message)) => message,
        };
        failures.push(LowerFailure {
            kind: LowerFailureKind::Correlation,
            title: correlation.title.clone(),
            message,
        });
    }

    if !skip_unsupported && !failures.is_empty() {
        return Err(failures);
    }
    Ok(LowerOutput {
        document: IrDocument::new(rules, correlations, Some(producer)),
        skipped: failures,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_parser::parse_sigma_yaml;

    #[test]
    fn lower_document_applies_filters() {
        let yaml = r#"
title: Whoami
name: whoami
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\whoami.exe'
    condition: selection
---
title: Exclude admins
logsource:
    category: process_creation
    product: windows
filter:
    rules: [whoami]
    selection:
        User: admin
    condition: not selection
"#;
        let collection = parse_sigma_yaml(yaml).unwrap();
        assert_eq!(collection.filters.len(), 1, "filter parsed");
        let mut plain = collection.clone();
        plain.filters.clear();
        let unfiltered = lower_document(&plain, &[], "test".into(), false).unwrap();
        let filtered = lower_document(&collection, &[], "test".into(), false).unwrap();
        assert_eq!(filtered.document.rules.len(), 1);
        let conditions = serde_json::to_string(&filtered.document.rules[0].conditions).unwrap();
        assert!(conditions.contains("Not"), "{conditions}");
        assert_ne!(
            serde_json::to_string(&unfiltered.document.rules[0].conditions).unwrap(),
            conditions
        );
    }

    #[test]
    fn lower_document_applies_pipelines_in_order() {
        let yaml = r#"
title: Rename
logsource:
    product: windows
detection:
    selection:
        FieldA: value
    condition: selection
"#;
        let collection = parse_sigma_yaml(yaml).unwrap();
        let pipelines = vec![
            crate::pipeline::parse_pipeline(
                "name: first\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      FieldA: FieldB\n",
            )
            .unwrap(),
            crate::pipeline::parse_pipeline(
                "name: second\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      FieldB: FieldC\n",
            )
            .unwrap(),
        ];
        let output = lower_document(&collection, &pipelines, "test".into(), false).unwrap();
        let detection = serde_json::to_string(&output.document.rules[0].detections).unwrap();
        assert!(detection.contains("FieldC"), "{detection}");
        assert!(!detection.contains("FieldA"), "{detection}");
    }

    #[test]
    fn lower_document_strict_returns_every_failure() {
        let yaml = r#"
title: Good
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Bad one
logsource:
    product: windows
detection:
    selection:
        Field|expand: 'a*b%x%'
    condition: selection
---
title: Bad two
logsource:
    product: windows
detection:
    selection:
        Other|expand: 'c*d%y%'
    condition: selection
"#;
        let collection = parse_sigma_yaml(yaml).unwrap();
        let failures = lower_document(&collection, &[], "test".into(), false).unwrap_err();
        assert_eq!(failures.len(), 2);
        let titles: Vec<&str> = failures.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(titles, ["Bad one", "Bad two"]);
        assert!(failures.iter().all(|f| f.kind == LowerFailureKind::Rule));
        assert!(
            failures[0]
                .message
                .contains("cannot be combined with wildcards"),
            "{}",
            failures[0].message
        );
    }

    #[test]
    fn lower_document_skip_drops_dependent_correlation() {
        let yaml = r#"
title: Bad rule
id: bad-rule
logsource:
    product: windows
detection:
    selection:
        Field|expand: 'a*b%x%'
    condition: selection
---
title: Depends on bad
id: depends
correlation:
    type: event_count
    rules: [bad-rule]
    group-by: [User]
    timespan: 5m
    condition:
        gte: 2
"#;
        let collection = parse_sigma_yaml(yaml).unwrap();
        let output = lower_document(&collection, &[], "test".into(), true).unwrap();
        assert!(output.document.rules.is_empty());
        assert!(output.document.correlations.is_empty());
        assert_eq!(output.skipped.len(), 2);
        assert_eq!(output.skipped[0].kind, LowerFailureKind::Rule);
        assert_eq!(output.skipped[1].kind, LowerFailureKind::Correlation);
        assert!(
            output.skipped[1]
                .message
                .contains("it references skipped rule 'bad-rule'"),
            "{}",
            output.skipped[1].message
        );
    }

    #[test]
    fn lower_document_skip_follows_a_chain_of_correlations() {
        let correlation = |title: &str, id: &str, reference: &str| {
            format!(
                "---\ntitle: {title}\nid: {id}\ncorrelation:\n    type: event_count\n    rules: [{reference}]\n    group-by: [User]\n    timespan: 5m\n    condition:\n        gte: 2\n"
            )
        };
        let yaml = format!(
            "title: Bad rule\nid: bad-rule\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Field|expand: 'a*b%x%'\n    condition: selection\n---\ntitle: Good rule\nid: good-rule\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n{}{}{}{}",
            correlation("Third", "third", "second"),
            correlation("Second", "second", "first"),
            correlation("First", "first", "bad-rule"),
            correlation("Kept", "kept", "good-rule"),
        );
        let collection = parse_sigma_yaml(&yaml).unwrap();
        let output = lower_document(&collection, &[], "test".into(), true).unwrap();
        assert_eq!(output.document.rules.len(), 1);
        assert_eq!(output.document.correlations.len(), 1);
        assert_eq!(output.document.correlations[0].metadata.title, "Kept");
        let skipped: Vec<(LowerFailureKind, &str, &str)> = output
            .skipped
            .iter()
            .map(|f| (f.kind, f.title.as_str(), f.message.as_str()))
            .collect();
        assert_eq!(
            &skipped[1..],
            [
                (
                    LowerFailureKind::Correlation,
                    "Third",
                    "it references skipped rule 'second'"
                ),
                (
                    LowerFailureKind::Correlation,
                    "Second",
                    "it references skipped rule 'first'"
                ),
                (
                    LowerFailureKind::Correlation,
                    "First",
                    "it references skipped rule 'bad-rule'"
                ),
            ]
        );
        assert_eq!(skipped[0].1, "Bad rule");
    }

    #[test]
    fn lower_document_permissive_placeholders() {
        let yaml = r#"
title: Placeholder
logsource:
    product: dns
detection:
    selection:
        query: '${source.dns.ip}'
    condition: selection
"#;
        let collection = parse_sigma_yaml(yaml).unwrap();
        let output = lower_document(&collection, &[], "test".into(), false).unwrap();
        assert_eq!(output.document.rules.len(), 1);
        let text = serde_json::to_string(&output.document).unwrap();
        assert!(text.contains("${source.dns.ip}"), "{text}");
    }
}
