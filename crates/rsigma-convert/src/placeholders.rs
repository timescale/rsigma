//! Detect `expand` placeholders that the pipelines left for match time.
//!
//! Conversion produces a query ahead of time, so it cannot fill a placeholder
//! from an event field. A rule that still has one after the pipelines ran is
//! reported once, before the backend sees it, with every place it occurs.

use rsigma_ir::{IrDetection, IrExpandPart, IrMatcher, IrRule};
use rsigma_parser::FilterRule;

use crate::error::ConvertError;

/// The [`ConvertError::UnresolvedPlaceholder`] for `ir`, or `None` when every
/// placeholder was resolved. `filters` are the collection's filter rules, so
/// a placeholder injected by one is reported with the filter's title.
pub(crate) fn unresolved_placeholder_error(
    ir: &IrRule,
    filters: &[FilterRule],
) -> Option<ConvertError> {
    let mut detections: Vec<(&String, &IrDetection)> = ir.detections.iter().collect();
    detections.sort_by(|a, b| a.0.cmp(b.0));
    let mut placeholders = Vec::new();
    let mut locations = Vec::new();
    for (name, detection) in detections {
        let selection = selection_label(name, filters);
        let mut found = Vec::new();
        collect_detection(detection, &mut found);
        for (field, names) in found {
            let location = match field {
                Some(field) => format!("field '{field}' in {selection}"),
                None => format!("keyword in {selection}"),
            };
            if !locations.contains(&location) {
                locations.push(location);
            }
            placeholders.extend(names.into_iter().map(str::to_string));
        }
    }
    if placeholders.is_empty() {
        return None;
    }
    placeholders.sort();
    placeholders.dedup();
    Some(ConvertError::UnresolvedPlaceholder {
        placeholders,
        locations,
    })
}

/// `selection 'sel'`, or `selection 'sel' of filter rule 'Title'` for a
/// detection a filter injected under `__filter_{n}_{h|v}_{name}`.
fn selection_label(key: &str, filters: &[FilterRule]) -> String {
    if let Some(rest) = key.strip_prefix("__filter_")
        && let Some((counter, rest)) = rest.split_once('_')
        && let Ok(counter) = counter.parse::<usize>()
        && let Some(name) = rest.strip_prefix("h_").or_else(|| rest.strip_prefix("v_"))
        && let Some(filter) = filters.get(counter)
    {
        return format!("selection '{name}' of filter rule '{}'", filter.title);
    }
    format!("selection '{key}'")
}

type Found<'a> = Vec<(Option<&'a str>, Vec<&'a str>)>;

fn collect_detection<'a>(detection: &'a IrDetection, out: &mut Found<'a>) {
    match detection {
        IrDetection::AllOf(items) => {
            for item in items {
                let mut names = Vec::new();
                collect_matcher(&item.matcher, &mut names);
                if !names.is_empty() {
                    out.push((item.field.as_deref(), names));
                }
            }
        }
        IrDetection::AnyOf(dets) | IrDetection::And(dets) => {
            for det in dets {
                collect_detection(det, out);
            }
        }
        IrDetection::Keywords(matcher) => {
            let mut names = Vec::new();
            collect_matcher(matcher, &mut names);
            if !names.is_empty() {
                out.push((None, names));
            }
        }
        IrDetection::ArrayMatch { field, body, .. } => {
            let mut inner = Vec::new();
            collect_detection(body, &mut inner);
            for (member_field, names) in inner {
                out.push((Some(member_field.unwrap_or(field.as_str())), names));
            }
        }
        IrDetection::Conditional { named, .. } => {
            let mut named: Vec<_> = named.iter().collect();
            named.sort_by(|a, b| a.0.cmp(b.0));
            for (_, det) in named {
                collect_detection(det, out);
            }
        }
    }
}

/// The [`ConvertError::UnresolvedPlaceholder`] for a parsed rule (with its
/// filters merged in), read from the rule source without lowering it. Used
/// for rules handed to another converter, where no pipeline resolves them.
#[cfg_attr(not(feature = "sigma-cli"), allow(dead_code))]
pub(crate) fn source_placeholder_error(
    rule: &rsigma_parser::SigmaRule,
    filters: &[FilterRule],
) -> Option<ConvertError> {
    use rsigma_parser::{Detection, Modifier, SigmaValue};

    fn walk<'a>(
        detection: &'a Detection,
        array_field: Option<&'a str>,
        out: &mut Vec<(Option<&'a str>, Vec<&'a str>)>,
    ) {
        match detection {
            Detection::AllOf(items) => {
                for item in items {
                    if !item.field.has_modifier(Modifier::Expand) {
                        continue;
                    }
                    let names: Vec<&str> = item
                        .values
                        .iter()
                        .filter_map(|v| match v {
                            SigmaValue::String(s) => Some(s.expand_placeholders()),
                            _ => None,
                        })
                        .flatten()
                        .collect();
                    if !names.is_empty() {
                        out.push((item.field.name.as_deref().or(array_field), names));
                    }
                }
            }
            Detection::AnyOf(dets) | Detection::And(dets) => {
                for det in dets {
                    walk(det, array_field, out);
                }
            }
            Detection::Keywords(_) => {}
            Detection::ArrayMatch { field, body, .. } => walk(body, Some(field), out),
            Detection::Conditional { named, .. } => {
                let mut named: Vec<_> = named.iter().collect();
                named.sort_by(|a, b| a.0.cmp(b.0));
                for (_, det) in named {
                    walk(det, array_field, out);
                }
            }
        }
    }

    let mut named: Vec<_> = rule.detection.named.iter().collect();
    named.sort_by(|a, b| a.0.cmp(b.0));
    let mut placeholders = Vec::new();
    let mut locations = Vec::new();
    for (name, detection) in named {
        let selection = selection_label(name, filters);
        let mut found = Vec::new();
        walk(detection, None, &mut found);
        for (field, names) in found {
            let location = match field {
                Some(field) => format!("field '{field}' in {selection}"),
                None => format!("keyword in {selection}"),
            };
            if !locations.contains(&location) {
                locations.push(location);
            }
            placeholders.extend(names.into_iter().map(str::to_string));
        }
    }
    if placeholders.is_empty() {
        return None;
    }
    placeholders.sort();
    placeholders.dedup();
    Some(ConvertError::UnresolvedPlaceholder {
        placeholders,
        locations,
    })
}

/// Whether a parsed rule (with its filters merged in) uses `fieldref`.
#[cfg_attr(not(feature = "sigma-cli"), allow(dead_code))]
pub(crate) fn uses_fieldref(rule: &rsigma_parser::SigmaRule) -> bool {
    use rsigma_parser::{Detection, Modifier};
    fn walk(detection: &Detection) -> bool {
        match detection {
            Detection::AllOf(items) => items
                .iter()
                .any(|item| item.field.has_modifier(Modifier::FieldRef)),
            Detection::AnyOf(dets) | Detection::And(dets) => dets.iter().any(walk),
            Detection::Keywords(_) => false,
            Detection::ArrayMatch { body, .. } => walk(body),
            Detection::Conditional { named, .. } => named.values().any(walk),
        }
    }
    rule.detection.named.values().any(walk)
}

pub(crate) fn collect_matcher<'a>(matcher: &'a IrMatcher, out: &mut Vec<&'a str>) {
    match matcher {
        IrMatcher::Expand { template, .. } => {
            out.extend(template.iter().filter_map(|part| match part {
                IrExpandPart::Placeholder(name) => Some(name.as_str()),
                IrExpandPart::Literal(_) => None,
            }));
        }
        IrMatcher::Not(inner) | IrMatcher::TimestampPart { inner, .. } => {
            collect_matcher(inner, out)
        }
        IrMatcher::AnyOf(ms) | IrMatcher::AllOf(ms) => {
            for m in ms {
                collect_matcher(m, out);
            }
        }
        _ => {}
    }
}
