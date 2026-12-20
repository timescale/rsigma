//! Main YAML → AST parser for Sigma rules, correlations, filters, and collections.
//!
//! Handles:
//! - Single-document YAML (one rule)
//! - Multi-document YAML (--- separator, action: global/reset/repeat)
//! - Detection section parsing (named detections, field modifiers, values)
//! - Correlation rule parsing
//! - Filter rule parsing
//! - Directory-based rule collection loading
//!
//! Reference: pySigma collection.py, rule.py, rule/detection.py, correlations.py

mod correlation;
mod detection;
mod filter;
#[cfg(test)]
mod tests;

pub use detection::parse_field_spec;
pub(crate) use {
    correlation::{
        GAP_ATTRIBUTE, STANDARD_CORRELATION_KEYS, WINDOW_ATTRIBUTE, condition_identifiers,
    },
    detection::STANDARD_RULE_KEYS,
    filter::STANDARD_FILTER_KEYS,
};

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use yaml_serde::Value;

use crate::ast::*;
use crate::diagnostic::{CollectionDiagnostic, DiagnosticKind};
use crate::error::{Result, SigmaParserError, SourceLocation};
use crate::reader::RuleFileReader;
use crate::walk::{WalkOptions, walk_files};

// =============================================================================
// Public API
// =============================================================================

/// Outcome of one YAML document after `action: global` / `reset` / `repeat`.
enum CollectionDocumentOutcome {
    /// Merged rule, filter, or correlation document ready to parse or lint.
    Emit(Value),
    /// Soft collection-action or shape problem; the document is skipped.
    SoftError {
        kind: DiagnosticKind,
        message: String,
    },
}

/// Apply collection actions to one YAML value.
///
/// Updates `global` and, when emitting, `previous`. Returns `Err` only for
/// [`SigmaParserError::MergeTooDeep`]. Soft problems (unknown action, non-mapping,
/// `repeat` without a previous document) return [`CollectionDocumentOutcome::SoftError`].
fn process_collection_document(
    value: Value,
    global: &mut Option<Value>,
    previous: &mut Option<Value>,
) -> Result<Option<CollectionDocumentOutcome>> {
    let Some(mapping) = value.as_mapping() else {
        return Ok(Some(CollectionDocumentOutcome::SoftError {
            kind: DiagnosticKind::NotAMapping,
            message: "Document is not a YAML mapping".into(),
        }));
    };

    let to_parse = if let Some(action_val) = mapping.get(Value::String("action".to_string())) {
        let Some(action) = action_val.as_str() else {
            return Ok(Some(CollectionDocumentOutcome::SoftError {
                kind: DiagnosticKind::CollectionAction,
                message: format!("collection 'action' must be a string, got: {action_val:?}"),
            }));
        };
        match action {
            "global" => {
                let mut global_map = value.clone();
                if let Some(m) = global_map.as_mapping_mut() {
                    m.remove(Value::String("action".to_string()));
                }
                *global = Some(global_map);
                return Ok(None);
            }
            "reset" => {
                *global = None;
                return Ok(None);
            }
            "repeat" => {
                let Some(prev) = previous else {
                    return Ok(Some(CollectionDocumentOutcome::SoftError {
                        kind: DiagnosticKind::CollectionAction,
                        message: "'action: repeat' without a previous document".into(),
                    }));
                };
                let mut repeat_val = value.clone();
                if let Some(m) = repeat_val.as_mapping_mut() {
                    m.remove(Value::String("action".to_string()));
                }
                let merged_repeat = deep_merge(prev.clone(), repeat_val)?;
                if let Some(global_val) = global {
                    deep_merge(global_val.clone(), merged_repeat)?
                } else {
                    merged_repeat
                }
            }
            other => {
                return Ok(Some(CollectionDocumentOutcome::SoftError {
                    kind: DiagnosticKind::CollectionAction,
                    message: format!("Unknown collection action: {other}"),
                }));
            }
        }
    } else if let Some(global_val) = global {
        deep_merge(global_val.clone(), value)?
    } else {
        value
    };

    *previous = Some(to_parse.clone());
    Ok(Some(CollectionDocumentOutcome::Emit(to_parse)))
}

/// Result of applying collection actions to a YAML stream.
///
/// Soft collection-action problems are skipped the same way as parse diagnostics
/// (the document is not emitted), and their messages are collected in
/// [`soft_errors`](Self::soft_errors) so callers such as lint can surface them
/// without a second parse.
#[derive(Debug, Clone, PartialEq)]
pub struct CollectionMerge {
    /// Documents that would be parsed as rules, filters, or correlations.
    pub documents: Vec<Value>,
    /// YAML stream index of the input document that produced each entry of
    /// [`documents`](Self::documents) (the document that was emitted after
    /// merge, not the `action: global` template alone).
    pub source_indices: Vec<usize>,
    /// For each emitted document, ordered YAML stream indices to walk after the
    /// emit itself when a lint path is missing there (previous-emit ancestry for
    /// `action: repeat`, or the active global for a normal emit). Empty when the
    /// emit did not inherit from an earlier template. The active global for a
    /// repeat is recorded separately in [`global_at_emit`](Self::global_at_emit)
    /// so ancestry is searched before that global.
    pub fallback_indices: Vec<Vec<usize>>,
    /// Active `action: global` stream index when each document was emitted, if
    /// any. For `action: repeat`, lint appends this after walking
    /// [`fallback_indices`](Self::fallback_indices) so a prior override is
    /// preferred over a still-active global.
    pub global_at_emit: Vec<Option<usize>>,
    /// Messages for skipped collection-action problems (unknown `action`,
    /// non-string `action`, `repeat` without a previous document). Non-mapping
    /// documents are not listed here; lint reports those on the raw pass.
    pub soft_errors: Vec<(usize, String)>,
}

/// Apply `action: global` / `reset` / `repeat` the same way as [`parse_sigma_yaml`].
///
/// Returns the documents that would be parsed as rules, filters, or correlations,
/// each already merged with any active global template, plus soft collection-action
/// error messages for documents that were skipped. A YAML syntax error stops the
/// walk and returns the documents merged so far.
///
/// Returns [`SigmaParserError::MergeTooDeep`] when a merge exceeds the nesting
/// limit.
///
/// Reference: pySigma collection.py SigmaCollection.from_yaml
pub fn merge_collection_documents(yaml: &str) -> Result<CollectionMerge> {
    let mut documents = Vec::new();
    let mut source_indices = Vec::new();
    let mut fallback_indices = Vec::new();
    let mut global_at_emit = Vec::new();
    let mut soft_errors = Vec::new();
    let mut global: Option<Value> = None;
    let mut previous: Option<Value> = None;
    let mut global_source_index: Option<usize> = None;
    let mut previous_source_index: Option<usize> = None;

    for (index, doc) in yaml_serde::Deserializer::from_str(yaml).enumerate() {
        let value: Value = match Value::deserialize(doc) {
            Ok(v) => v,
            // Same as parse: a syntax error leaves the stream undefined.
            Err(_) => break,
        };

        let action = value
            .as_mapping()
            .and_then(|m| m.get(Value::String("action".into())))
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        match process_collection_document(value, &mut global, &mut previous)? {
            Some(CollectionDocumentOutcome::Emit(merged)) => {
                let mut fallback = Vec::new();
                let trailing_global;
                if action.as_deref() == Some("repeat") {
                    if let Some(prev) = previous_source_index {
                        fallback.push(prev);
                    }
                    // Active global is searched after previous ancestry.
                    trailing_global = global_source_index;
                } else if let Some(global_idx) = global_source_index {
                    fallback.push(global_idx);
                    trailing_global = None;
                } else {
                    trailing_global = None;
                }
                documents.push(merged);
                source_indices.push(index);
                fallback_indices.push(fallback);
                global_at_emit.push(trailing_global);
                previous_source_index = Some(index);
            }
            Some(CollectionDocumentOutcome::SoftError {
                kind: DiagnosticKind::CollectionAction,
                message,
            }) => soft_errors.push((index, message)),
            Some(CollectionDocumentOutcome::SoftError { .. }) => {}
            None => match action.as_deref() {
                Some("global") => global_source_index = Some(index),
                Some("reset") => global_source_index = None,
                _ => {}
            },
        }
    }

    Ok(CollectionMerge {
        documents,
        source_indices,
        fallback_indices,
        global_at_emit,
        soft_errors,
    })
}

/// Parse a YAML string containing one or more Sigma documents.
///
/// Handles multi-document YAML (separated by `---`) and collection actions
/// (`action: global`, `action: reset`, `action: repeat`).
///
/// Reference: pySigma collection.py SigmaCollection.from_yaml
pub fn parse_sigma_yaml(yaml: &str) -> Result<SigmaCollection> {
    let mut collection = SigmaCollection::new();
    let mut global: Option<Value> = None;
    let mut previous: Option<Value> = None;

    for (index, doc) in yaml_serde::Deserializer::from_str(yaml).enumerate() {
        let report = |collection: &mut SigmaCollection, diagnostic: CollectionDiagnostic| {
            collection.diagnostics.push(diagnostic.with_document(index));
        };

        let value: Value = match Value::deserialize(doc) {
            Ok(v) => v,
            Err(e) => {
                let location = e.location().map(|loc| SourceLocation {
                    line: u32::try_from(loc.line()).unwrap_or(u32::MAX),
                    col: u32::try_from(loc.column()).unwrap_or(u32::MAX),
                });
                report(
                    &mut collection,
                    CollectionDiagnostic::error(
                        DiagnosticKind::YamlSyntax,
                        format!("YAML parse error: {e}"),
                    )
                    .with_location(location),
                );
                // A parse error leaves the YAML stream in an undefined state;
                // the deserializer iterator may never terminate on malformed
                // input, so we must stop iterating.
                break;
            }
        };

        let to_parse = match process_collection_document(value, &mut global, &mut previous)? {
            Some(CollectionDocumentOutcome::Emit(merged)) => merged,
            Some(CollectionDocumentOutcome::SoftError { kind, message }) => {
                report(&mut collection, CollectionDiagnostic::error(kind, message));
                continue;
            }
            None => continue,
        };

        // Determine document type and parse
        let mut doc_warnings = Vec::new();
        let parsed = parse_document(&to_parse, &mut doc_warnings);
        for warning in doc_warnings {
            report(&mut collection, warning);
        }
        match parsed {
            Ok(SigmaDocument::Rule(rule)) => collection.rules.push(*rule),
            Ok(SigmaDocument::Correlation(corr)) => collection.correlations.push(corr),
            Ok(SigmaDocument::Filter(filter)) => collection.filters.push(filter),
            Err(e) => report(&mut collection, CollectionDiagnostic::document(&e)),
        }
    }

    Ok(collection)
}

/// Parse a single Sigma YAML file from a path.
///
/// Every diagnostic in the returned collection carries `path`.
pub fn parse_sigma_file(path: &Path) -> Result<SigmaCollection> {
    parse_sigma_file_as(path, path)
}

/// Read `real_path` and label its diagnostics with `path`.
fn parse_sigma_file_as(real_path: &Path, path: &Path) -> Result<SigmaCollection> {
    let content = std::fs::read_to_string(real_path)?;
    parse_yaml_text(Some(path), &content)
}

/// Parse `text` as Sigma YAML, labeling its diagnostics with `path` when given.
pub(crate) fn parse_yaml_text(path: Option<&Path>, text: &str) -> Result<SigmaCollection> {
    let mut collection = parse_sigma_yaml(text)?;
    if let Some(path) = path {
        for diagnostic in &mut collection.diagnostics {
            diagnostic.path = Some(path.to_path_buf());
        }
    }
    Ok(collection)
}

/// Parse all Sigma YAML files from a directory (recursively).
///
/// Walks with the default [`WalkOptions`]: each real directory and file is
/// visited once, and links that resolve outside `dir` are skipped. See
/// [`parse_sigma_directory_with`].
pub fn parse_sigma_directory(dir: &Path) -> Result<SigmaCollection> {
    parse_sigma_directory_with(dir, &WalkOptions::default())
}

/// Parse the Sigma YAML files [`walk_files`] finds under `dir` with `options`.
///
/// A file that cannot be read or parsed at all is recorded as a
/// [`DiagnosticKind::File`] error and the walk continues. Each entry the walk
/// passed over, such as a link that resolves outside the boundary, is
/// recorded as a [`DiagnosticKind::SkippedPath`] warning that names the entry
/// but not its target.
pub fn parse_sigma_directory_with(
    dir: &Path,
    options: &WalkOptions<'_>,
) -> Result<SigmaCollection> {
    let reader = RuleFileReader {
        accept: options.accept,
        sniff: options.sniff,
        ..RuleFileReader::YAML
    };
    parse_rules_directory_with(dir, options, &reader)
}

/// Parse the rule files [`walk_files`] finds under `dir` with `options` and
/// `reader`.
///
/// The reader picks which files are read and parses each one, so a directory
/// can mix Sigma YAML with another format a reader understands. Its
/// [`accept`](RuleFileReader::accept) and [`sniff`](RuleFileReader::sniff)
/// replace those of `options`. A file that cannot be read or parsed at all is
/// recorded as a [`DiagnosticKind::File`] error and the walk continues. Each
/// entry the walk passed over is recorded as a [`DiagnosticKind::SkippedPath`]
/// warning, as for [`parse_sigma_directory_with`].
pub fn parse_rules_directory_with(
    dir: &Path,
    options: &WalkOptions<'_>,
    reader: &RuleFileReader,
) -> Result<SigmaCollection> {
    let options = reader.walk_options(*options);
    let walk = walk_files(dir, &options)?;
    let mut collection = SigmaCollection::new();
    for file in &walk.files {
        let text = match std::fs::read_to_string(&file.real_path) {
            Ok(text) => text,
            Err(e) => {
                collection.diagnostics.push(CollectionDiagnostic::file(
                    &file.path,
                    &SigmaParserError::Io(e),
                ));
                continue;
            }
        };
        match (reader.parse)(Some(&file.path), &text) {
            Ok(sub) => {
                collection.rules.extend(sub.rules);
                collection.correlations.extend(sub.correlations);
                collection.filters.extend(sub.filters);
                collection.diagnostics.extend(sub.diagnostics);
            }
            Err(e) => {
                collection
                    .diagnostics
                    .push(CollectionDiagnostic::file(&file.path, &e));
            }
        }
    }
    collection
        .diagnostics
        .extend(walk.skipped.iter().map(CollectionDiagnostic::skipped));
    Ok(collection)
}

/// The `|windash` budget problem of a detection rule or filter document, as
/// [`check_windash_budget`](crate::validate::check_windash_budget) reports
/// it. `None` when the document is within the budget, is a correlation, or
/// has a detection that does not parse (other checks report that).
pub(crate) fn windash_budget_problem(value: &Value) -> Option<String> {
    let m = value.as_mapping()?;
    if m.contains_key(val_key("correlation")) {
        return None;
    }
    let array_matching =
        crate::version::array_matching_enabled(parse_sigma_version(m, &mut Vec::new()));
    let detections = if m.contains_key(val_key("filter")) {
        filter::parse_filter_detections(
            m.get(val_key("filter")).and_then(Value::as_mapping),
            array_matching,
        )
    } else {
        detection::parse_detections(m.get(val_key("detection"))?, array_matching)
    }
    .ok()?;
    crate::validate::check_windash_budget(&detections).err()
}

// =============================================================================
// Document type detection and dispatch
// =============================================================================

/// Parse a single YAML value into the appropriate Sigma document type.
///
/// Reference: pySigma collection.py from_dicts — checks for 'correlation' and 'filter' keys
fn parse_document(
    value: &Value,
    warnings: &mut Vec<CollectionDiagnostic>,
) -> Result<SigmaDocument> {
    let mapping = value
        .as_mapping()
        .ok_or_else(|| SigmaParserError::InvalidRule("Document is not a YAML mapping".into()))?;

    if mapping.contains_key(Value::String("correlation".into())) {
        correlation::parse_correlation_rule(value, warnings).map(SigmaDocument::Correlation)
    } else if mapping.contains_key(Value::String("filter".into())) {
        filter::parse_filter_rule(value, warnings).map(SigmaDocument::Filter)
    } else {
        detection::parse_detection_rule(value, warnings).map(|r| SigmaDocument::Rule(Box::new(r)))
    }
}

// =============================================================================
// Shared helpers
// =============================================================================

/// Whether a custom attribute name is also a standard key of a detection,
/// correlation, or filter document, or the collection `action` key.
///
/// Such an attribute never sets the standard key it is named after, so the
/// parser warns about it in a `custom_attributes:` block, a ruleset overlay
/// refuses to set it, and the emitter writes it under `custom_attributes:`
/// instead of the document's top level.
pub fn is_reserved_attribute_name(name: &str) -> bool {
    name == "action"
        || STANDARD_RULE_KEYS.contains(&name)
        || STANDARD_CORRELATION_KEYS.contains(&name)
        || STANDARD_FILTER_KEYS.contains(&name)
}

/// Build the unified `custom_attributes` map for a rule document.
///
/// Merges two sources:
/// 1. Any top-level YAML key not in `standard_keys` (kept as-is, supports
///    arbitrary nested values).
/// 2. The entries of the top-level `custom_attributes:` mapping (if present),
///    which override (1) for colliding keys.
///
/// An entry of the `custom_attributes:` mapping with a
/// [reserved name](is_reserved_attribute_name) is kept and reported as a
/// warning, the same way for every document kind. A top-level key that is
/// standard only for another document kind, such as a `logsource` a global
/// template merges into a correlation, is kept without a warning.
///
/// Pipeline transformations such as `SetCustomAttribute` are applied later
/// and can further override both sources.
pub(super) fn collect_custom_attributes(
    m: &yaml_serde::Mapping,
    standard_keys: &[&str],
    warnings: &mut Vec<CollectionDiagnostic>,
) -> HashMap<String, Value> {
    let mut attrs: HashMap<String, Value> = m
        .iter()
        .filter_map(|(k, v)| {
            let key = k.as_str()?;
            if standard_keys.contains(&key) {
                None
            } else {
                Some((key.to_string(), v.clone()))
            }
        })
        .collect();

    if let Some(Value::Mapping(explicit)) = m.get(val_key("custom_attributes")) {
        for (k, v) in explicit {
            let Some(key) = k.as_str() else { continue };
            if is_reserved_attribute_name(key) {
                warnings.push(CollectionDiagnostic::warning(
                    DiagnosticKind::CustomAttribute,
                    format!(
                        "custom attribute {key:?} is named after a standard Sigma key; \
                         it is kept as a custom attribute and does not set that key"
                    ),
                ));
            }
            attrs.insert(key.to_string(), v.clone());
        }
    }

    attrs
}

pub(super) fn parse_logsource(value: &Value) -> Result<LogSource> {
    let m = value
        .as_mapping()
        .ok_or_else(|| SigmaParserError::InvalidRule("logsource must be a mapping".into()))?;

    let known_keys = ["category", "product", "service", "definition"];
    for key in known_keys {
        if let Some(v) = m.get(val_key(key))
            && !v.is_string()
            && !v.is_null()
        {
            return Err(SigmaParserError::InvalidRule(format!(
                "logsource {key} must be a string"
            )));
        }
    }
    if ["category", "product", "service"]
        .iter()
        .all(|key| get_str(m, key).is_none_or(str::is_empty))
    {
        return Err(SigmaParserError::InvalidRule(
            "logsource must set at least one of category, product, or service".into(),
        ));
    }

    let mut custom = HashMap::new();

    for (k, v) in m {
        let key_str = k.as_str().unwrap_or("");
        if !known_keys.contains(&key_str) && !key_str.is_empty() {
            match v.as_str() {
                Some(val_str) => {
                    custom.insert(key_str.to_string(), val_str.to_string());
                }
                None => {
                    log::warn!(
                        "logsource custom field '{key_str}' has non-string value ({v:?}), skipping"
                    );
                }
            }
        }
    }

    Ok(LogSource {
        category: get_str(m, "category").map(|s| s.to_string()),
        product: get_str(m, "product").map(|s| s.to_string()),
        service: get_str(m, "service").map(|s| s.to_string()),
        definition: get_str(m, "definition").map(|s| s.to_string()),
        custom,
    })
}

/// Parse a `related:` list. Surfaces invalid entries through
/// `warnings` instead of silently dropping them so a typo in
/// `type: derved` (a misspelt `derived`) shows up in
/// `SigmaCollection.diagnostics` rather than being absent without trace.
pub(super) fn parse_related(
    value: Option<&Value>,
    warnings: &mut Vec<CollectionDiagnostic>,
) -> Vec<Related> {
    let Some(seq_val) = value else {
        return Vec::new();
    };
    let Some(seq) = seq_val.as_sequence() else {
        warnings.push(metadata_warning(format!(
            "'related' must be a sequence of mappings, got: {seq_val:?}"
        )));
        return Vec::new();
    };

    seq.iter()
        .enumerate()
        .filter_map(|(i, item)| {
            let Some(m) = item.as_mapping() else {
                warnings.push(metadata_warning(format!(
                    "related[{i}] is not a mapping: {item:?}"
                )));
                return None;
            };
            let id = match get_str(m, "id") {
                Some(s) => s.to_string(),
                None => {
                    warnings.push(metadata_warning(format!("related[{i}] missing 'id'")));
                    return None;
                }
            };
            let type_str = match get_str(m, "type") {
                Some(s) => s,
                None => {
                    warnings.push(metadata_warning(format!("related[{i}] missing 'type'")));
                    return None;
                }
            };
            let relation_type = match type_str.parse() {
                Ok(t) => t,
                Err(_) => {
                    warnings.push(metadata_warning(format!(
                        "related[{i}] invalid type '{type_str}' (expected one of: \
                         derived, obsolete, merged, renamed, similar)"
                    )));
                    return None;
                }
            };
            Some(Related { id, relation_type })
        })
        .collect()
}

/// Parse a string value into an enum, pushing a warning into
/// `warnings` when the value is present but does not parse. Returns
/// `None` for both "absent" and "invalid", matching the previous
/// silent `parse().ok()` contract for downstream consumers.
pub(super) fn parse_enum_with_warn<T: std::str::FromStr>(
    raw: Option<&str>,
    field: &str,
    warnings: &mut Vec<CollectionDiagnostic>,
) -> Option<T> {
    let raw = raw?;
    match raw.parse() {
        Ok(v) => Some(v),
        Err(_) => {
            warnings.push(metadata_warning(format!("invalid {field}: '{raw}'")));
            None
        }
    }
}

/// Parse the optional top-level `sigma-version` attribute into its
/// specification MAJOR version. Accepts an integer major (`3`) or a release
/// string (`"2.1.0"`); only the major is significant, since breaking spec
/// changes occur only at major bumps. A present-but-malformed value is reported
/// through `warnings` and treated as absent (resolving to the fixed floor).
pub(super) fn parse_sigma_version(
    m: &yaml_serde::Mapping,
    warnings: &mut Vec<CollectionDiagnostic>,
) -> Option<u32> {
    let value = m.get(val_key("sigma-version"))?;
    match crate::version::major_from_value(value) {
        Some(major) => Some(major),
        None => {
            warnings.push(metadata_warning(format!(
                "invalid sigma-version: {value:?} (expected a major version integer like 3, \
                 or a release string like \"2.1.0\")"
            )));
            None
        }
    }
}

fn metadata_warning(message: String) -> CollectionDiagnostic {
    CollectionDiagnostic::warning(DiagnosticKind::Metadata, message)
}

pub(super) fn val_key(s: &str) -> Value {
    Value::String(s.to_string())
}

pub(super) fn get_str<'a>(m: &'a yaml_serde::Mapping, key: &str) -> Option<&'a str> {
    m.get(val_key(key)).and_then(|v| v.as_str())
}

pub(super) fn get_str_list(m: &yaml_serde::Mapping, key: &str) -> Vec<String> {
    match m.get(val_key(key)) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Sequence(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

/// Deep-merge two YAML values (src overrides dest, recursively for mappings).
///
/// Uses an explicit work-stack to avoid unbounded recursion from crafted input.
/// Returns `MergeTooDeep` if nesting exceeds `MAX_DEPTH`.
///
/// Reference: pySigma collection.py deep_dict_update
fn deep_merge(dest: Value, src: Value) -> crate::error::Result<Value> {
    const MAX_DEPTH: usize = 64;

    let (mut root_dest, root_src) = match (dest, src) {
        (Value::Mapping(d), Value::Mapping(s)) => (d, s),
        (_, src) => return Ok(src),
    };

    fn merge_level(
        dest: &mut yaml_serde::Mapping,
        src: yaml_serde::Mapping,
        depth: usize,
    ) -> crate::error::Result<()> {
        if depth > MAX_DEPTH {
            return Err(crate::error::SigmaParserError::MergeTooDeep(MAX_DEPTH));
        }
        for (k, v) in src {
            if let Some(existing) = dest.remove(&k) {
                match (existing, v) {
                    (Value::Mapping(mut d), Value::Mapping(s)) => {
                        merge_level(&mut d, s, depth + 1)?;
                        dest.insert(k, Value::Mapping(d));
                    }
                    (_, src_val) => {
                        dest.insert(k, src_val);
                    }
                }
            } else {
                dest.insert(k, v);
            }
        }
        Ok(())
    }

    merge_level(&mut root_dest, root_src, 0)?;
    Ok(Value::Mapping(root_dest))
}
