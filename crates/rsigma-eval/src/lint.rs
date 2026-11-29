//! Lint checks that need processing pipelines, which `rsigma-parser` cannot
//! apply.

use rsigma_parser::{
    Detection, LintRule, LintWarning, Modifier, Severity, SigmaRule, SigmaValue, parse_sigma_yaml,
};
use serde::Deserialize;
use yaml_serde::Value;

use crate::error::format_placeholders;
use crate::pipeline::{Pipeline, apply_pipelines};

/// One `|expand` key in a document and the placeholder names its values use.
struct ExpandKey {
    selection: String,
    /// The key and the array-block keys enclosing it, outermost first.
    path: Vec<String>,
    names: Vec<String>,
}

/// Report every `|expand` detection item in the Sigma documents of `text`
/// whose placeholders `pipelines` leave unresolved, so the engine fills them
/// from event fields at match time.
///
/// Each finding is an [`LintRule::UnresolvedPlaceholder`] warning at
/// `/detection/<selection>/<key>`, without a source span: pass the findings
/// through [`rsigma_parser::finalize_external_warnings`] to resolve spans and
/// apply the lint configuration and inline suppressions.
///
/// A placeholder is attributed by name: when a pipeline resolves it for some
/// items of a rule but not for others (for example through a
/// `detection_item_conditions` condition), every item of the rule that uses
/// the name is reported. Filter rules are checked against their own
/// logsource. A document whose pipelines fail is not reported here; loading
/// it reports the pipeline error.
pub fn unresolved_placeholders(text: &str, pipelines: &[Pipeline]) -> Vec<LintWarning> {
    let mut warnings = Vec::new();
    for document in yaml_serde::Deserializer::from_str(text) {
        let Ok(value) = Value::deserialize(document) else {
            break;
        };
        check_document(&value, pipelines, &mut warnings);
    }
    warnings
}

fn check_document(document: &Value, pipelines: &[Pipeline], warnings: &mut Vec<LintWarning>) {
    let Some(map) = document.as_mapping() else {
        return;
    };
    if map.contains_key("correlation") {
        return;
    }
    let (detection, rule) = if let Some(filter) = map.get("filter") {
        (filter, filter_as_rule(map, filter))
    } else if let Some(detection) = map.get("detection") {
        (detection, Some(document.clone()))
    } else {
        return;
    };
    let keys = expand_keys(detection);
    if keys.is_empty() {
        return;
    }
    let Some(remaining) = rule.and_then(|rule| remaining_placeholders(&rule, pipelines)) else {
        return;
    };
    for key in keys {
        let names: Vec<&String> = key
            .names
            .iter()
            .filter(|name| remaining.contains(name))
            .collect();
        if names.is_empty() {
            continue;
        }
        let field_key = key.path.last().cloned().unwrap_or_default();
        let mut path = format!("/detection/{}", key.selection);
        for segment in &key.path {
            path.push('/');
            path.push_str(segment);
        }
        warnings.push(LintWarning {
            rule: LintRule::UnresolvedPlaceholder,
            severity: Severity::Warning,
            message: format!(
                "'{field_key}' in '{}' uses {}, which the supplied pipelines do not resolve; the value is filled from the event at match time",
                key.selection,
                format_placeholders(&names)
            ),
            path,
            span: None,
            fix: None,
        });
    }
}

/// A detection rule document with the filter's detections, so pipelines can
/// be applied to them.
fn filter_as_rule(document: &yaml_serde::Mapping, filter: &Value) -> Option<Value> {
    let mut detection = filter.as_mapping()?.clone();
    detection.remove("rules");
    let mut rule = yaml_serde::Mapping::new();
    for key in ["title", "logsource"] {
        if let Some(value) = document.get(key) {
            rule.insert(Value::from(key), value.clone());
        }
    }
    rule.insert(Value::from("detection"), Value::Mapping(detection));
    Some(Value::Mapping(rule))
}

/// The placeholder names left in the `expand` values of the rule in
/// `document` after `pipelines`, or `None` when it does not load.
fn remaining_placeholders(document: &Value, pipelines: &[Pipeline]) -> Option<Vec<String>> {
    let text = yaml_serde::to_string(document).ok()?;
    let collection = parse_sigma_yaml(&text).ok()?;
    let [rule] = collection.rules.as_slice() else {
        return None;
    };
    let mut rule: SigmaRule = rule.clone();
    apply_pipelines(pipelines, &mut rule).ok()?;
    let mut names = Vec::new();
    for detection in rule.detection.named.values() {
        collect_names(detection, &mut names);
    }
    Some(names)
}

fn collect_names(detection: &Detection, out: &mut Vec<String>) {
    match detection {
        Detection::AllOf(items) => {
            for item in items {
                if !item.field.has_modifier(Modifier::Expand) {
                    continue;
                }
                for value in &item.values {
                    if let SigmaValue::String(s) = value {
                        out.extend(s.expand_placeholders().into_iter().map(str::to_string));
                    }
                }
            }
        }
        Detection::AnyOf(dets) | Detection::And(dets) => {
            for det in dets {
                collect_names(det, out);
            }
        }
        Detection::Keywords(_) => {}
        Detection::ArrayMatch { body, .. } => collect_names(body, out),
        Detection::Conditional { named, .. } => {
            for det in named.values() {
                collect_names(det, out);
            }
        }
    }
}

/// The `|expand` keys with placeholders in a raw `detection` mapping.
fn expand_keys(detection: &Value) -> Vec<ExpandKey> {
    let mut keys = Vec::new();
    let Some(map) = detection.as_mapping() else {
        return keys;
    };
    for (name, value) in map {
        let Some(name) = name.as_str() else {
            continue;
        };
        if matches!(name, "condition" | "timeframe") {
            continue;
        }
        walk_selection(name, value, &mut Vec::new(), &mut keys);
    }
    keys
}

fn walk_selection(
    selection: &str,
    value: &Value,
    path: &mut Vec<String>,
    out: &mut Vec<ExpandKey>,
) {
    match value {
        Value::Mapping(map) => {
            for (key, value) in map {
                let Some(key) = key.as_str() else {
                    continue;
                };
                path.push(key.to_string());
                if value.is_mapping() {
                    walk_selection(selection, value, path, out);
                } else if key.split('|').skip(1).any(|m| m == "expand") {
                    let strings: Vec<&str> = match value {
                        Value::String(s) => vec![s.as_str()],
                        Value::Sequence(seq) => seq.iter().filter_map(Value::as_str).collect(),
                        _ => Vec::new(),
                    };
                    let names: Vec<String> = strings
                        .iter()
                        .flat_map(|s| rsigma_parser::value::expand_placeholder_names(s))
                        .map(str::to_string)
                        .collect();
                    if !names.is_empty() {
                        out.push(ExpandKey {
                            selection: selection.to_string(),
                            path: path.clone(),
                            names,
                        });
                    }
                }
                path.pop();
            }
        }
        Value::Sequence(items) => {
            for item in items.iter().filter(|item| item.is_mapping()) {
                walk_selection(selection, item, path, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_pipeline;

    const RULE: &str = r#"
title: Known DCs
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4886
        Attributes|contains: 'cdc:'
    filter_main_known:
        Attributes|contains|expand: '%known_cdcs%'
    filter_main_admins:
        - User|expand: '%admins%'
    condition: selection and not 1 of filter_main_*
"#;

    fn pipeline(yaml: &str) -> Pipeline {
        parse_pipeline(yaml).unwrap()
    }

    #[test]
    fn nothing_without_placeholders_left() {
        let resolving = pipeline(
            "name: p\nvars:\n  known_cdcs: [dc1]\n  admins: [root]\ntransformations:\n  - type: value_placeholders\n",
        );
        assert!(unresolved_placeholders(RULE, &[resolving]).is_empty());
        let wildcard = pipeline("name: p\ntransformations:\n  - type: wildcard_placeholders\n");
        assert!(unresolved_placeholders(RULE, &[wildcard]).is_empty());
    }

    #[test]
    fn one_finding_per_item_with_a_leftover_name() {
        let unrelated =
            pipeline("name: p\ntransformations:\n  - type: field_name_suffix\n    suffix: ''\n");
        let warnings = unresolved_placeholders(RULE, &[unrelated]);
        let found: Vec<(&str, &str)> = warnings
            .iter()
            .map(|w| (w.path.as_str(), w.message.as_str()))
            .collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.contains(&(
            "/detection/filter_main_known/Attributes|contains|expand",
            "'Attributes|contains|expand' in 'filter_main_known' uses %known_cdcs%, which the supplied pipelines do not resolve; the value is filled from the event at match time"
        )));
        assert!(
            found
                .iter()
                .any(|(p, _)| *p == "/detection/filter_main_admins/User|expand")
        );
        assert!(
            warnings
                .iter()
                .all(|w| w.rule == LintRule::UnresolvedPlaceholder
                    && w.severity == Severity::Warning
                    && w.span.is_none())
        );
        assert_eq!(unresolved_placeholders(RULE, &[]).len(), 2);
    }

    #[test]
    fn include_exclude_and_allow_unresolved_are_respected() {
        let include = pipeline(
            "name: p\nvars:\n  known_cdcs: [dc1]\ntransformations:\n  - type: value_placeholders\n    include: [known_cdcs]\n",
        );
        let warnings = unresolved_placeholders(RULE, &[include]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message.contains("%admins%"));

        let exclude = pipeline(
            "name: p\nvars:\n  admins: [root]\ntransformations:\n  - type: value_placeholders\n    exclude: [known_cdcs]\n",
        );
        let warnings = unresolved_placeholders(RULE, &[exclude]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message.contains("%known_cdcs%"));

        let allow = pipeline(
            "name: p\nvars:\n  admins: [root]\ntransformations:\n  - type: value_placeholders\n    allow_unresolved: true\n",
        );
        let warnings = unresolved_placeholders(RULE, &[allow]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message.contains("%known_cdcs%"));

        // Without allow_unresolved an undefined variable fails the pipeline,
        // which loading reports.
        let strict = pipeline(
            "name: p\nvars:\n  admins: [root]\ntransformations:\n  - type: value_placeholders\n",
        );
        assert!(unresolved_placeholders(RULE, &[strict]).is_empty());
    }

    #[test]
    fn array_blocks_and_filter_rules_are_checked() {
        let yaml = r#"
title: Array
sigma-version: 3
logsource:
    category: test
detection:
    sel:
        hosts[any]:
            name|expand: '%dc%'
    condition: sel
---
title: Allowed Parents
logsource:
    category: test
filter:
    rules:
        - some-rule
    selection:
        ParentImage|startswith|expand: '%allowed_parent%'
    condition: not selection
---
title: Correlation
correlation:
    type: event_count
    rules: [x]
    timespan: 5m
    group-by: [a]
    condition:
        gte: 2
"#;
        let warnings = unresolved_placeholders(yaml, &[]);
        let paths: Vec<&str> = warnings.iter().map(|w| w.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/detection/sel/hosts[any]/name|expand",
                "/detection/selection/ParentImage|startswith|expand"
            ]
        );
        let resolving = pipeline(
            "name: p\nvars:\n  allowed_parent: ['C:\\x']\n  dc: [dc1]\ntransformations:\n  - type: value_placeholders\n",
        );
        assert!(unresolved_placeholders(yaml, &[resolving]).is_empty());
    }

    #[test]
    fn findings_get_spans_and_suppressions() {
        let text = RULE.to_string();
        let warnings = unresolved_placeholders(&text, &[]);
        let config = rsigma_parser::LintConfig::default();
        let finalized = rsigma_parser::finalize_external_warnings(&text, warnings.clone(), &config);
        let span = finalized[0].span.expect("span resolved");
        let line = text.lines().nth(span.start_line as usize).unwrap();
        assert!(line.contains("|expand"), "{line}");

        let mut disabled = rsigma_parser::LintConfig::default();
        disabled
            .disabled_rules
            .insert("unresolved_placeholder".to_string());
        assert!(
            rsigma_parser::finalize_external_warnings(&text, warnings.clone(), &disabled)
                .is_empty()
        );

        let suppressed = format!("# rsigma-disable unresolved_placeholder\n{RULE}");
        let warnings = unresolved_placeholders(&suppressed, &[]);
        assert!(
            rsigma_parser::finalize_external_warnings(&suppressed, warnings, &config).is_empty()
        );
    }
}
