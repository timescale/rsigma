//! A versioned JSON envelope for IR rules and correlations.
//!
//! [`IrDocument`] is the interchange form producers write and rsigma loads. It
//! carries the [`crate::HIR_SCHEMA_VERSION`] it was built
//! for, so a document from another version is rejected with a version message
//! rather than a confusing HIR field error.

mod decode;
mod load;
mod sniff;
mod source;

pub use decode::{decode_document_json, decode_document_stream, document_entry_ranges};
pub use load::{
    RULE_FILE_READER, contains_ir_documents, parse_rules_directory, parse_rules_file,
    parse_rules_text,
};
pub use sniff::{is_ir_document_file, is_rule_file, looks_like_ir_document};
#[cfg(feature = "fix")]
pub use source::{FixedDocument, fix_document};
pub use source::{FormattedDocument, format_document, set_rule_custom_attributes};
pub use source::{RuleSources, SourceEntry};
#[cfg(feature = "schema")]
mod schema;
#[cfg(feature = "schema")]
pub use schema::document_schema;

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cache::DECODE_STACK_SIZE;
use crate::hir::{IrCorrelation, IrRule};
use crate::raise::{RaiseOptions, raise_correlation, raise_rule};
use crate::{HIR_SCHEMA_VERSION, IrError};
use rsigma_parser::{SigmaCollection, SigmaParserError, SourceLocation};

/// The value [`IrDocument::format`] must hold.
pub const IR_DOCUMENT_FORMAT: &str = "rsigma-ir";

/// Deepest JSON nesting a document may have.
///
/// Every HIR level takes at most three JSON containers, so this admits every
/// tree [`crate::hir::MAX_HIR_DEPTH`] does, and it still bounds custom
/// attribute values, which have no depth limit of their own.
pub const MAX_DOCUMENT_NESTING: usize = crate::cache::CBOR_RECURSION_LIMIT;

/// A JSON document holding IR rules and correlations.
///
/// `$schema` is informational: an editor that reads it validates and completes
/// the document against the committed schema. rsigma never writes it and
/// preserves it when it rewrites a document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IrDocument {
    /// Optional JSON Schema URI for editor validation.
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Must equal [`IR_DOCUMENT_FORMAT`].
    pub format: String,
    /// Must equal [`HIR_SCHEMA_VERSION`].
    pub ir_schema_version: u32,
    /// Informational producer string, such as `rsigma 0.29.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    #[serde(default)]
    pub rules: Vec<IrRule>,
    #[serde(default)]
    pub correlations: Vec<IrCorrelation>,
}

impl IrDocument {
    /// Build a document for the current schema version.
    pub fn new(
        rules: Vec<IrRule>,
        correlations: Vec<IrCorrelation>,
        producer: Option<String>,
    ) -> Self {
        IrDocument {
            schema: None,
            format: IR_DOCUMENT_FORMAT.to_string(),
            ir_schema_version: HIR_SCHEMA_VERSION,
            producer,
            rules,
            correlations,
        }
    }

    /// Raise every rule and correlation into a [`SigmaCollection`].
    ///
    /// The first failure fails the whole document, because documents are
    /// machine-generated and partial loading would hide producer bugs.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rsigma_ir::{IrDocument, decode_document_json, encode_document_json};
    ///
    /// let document = IrDocument::new(vec![], vec![], Some("example".into()));
    /// let text = encode_document_json(&document, false).unwrap();
    /// assert_eq!(decode_document_json(&text).unwrap(), document);
    /// ```
    pub fn into_collection(&self) -> Result<SigmaCollection, DocumentError> {
        let mut collection = SigmaCollection::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let raised = raise_rule(rule, &RaiseOptions::default()).map_err(|source| {
                DocumentError::Raise {
                    rule: rule_identity(&rule.metadata),
                    pointer: format!("/rules/{index}"),
                    source,
                }
            })?;
            collection.rules.push(raised);
        }
        for (index, correlation) in self.correlations.iter().enumerate() {
            let raised =
                raise_correlation(correlation, &RaiseOptions::default()).map_err(|source| {
                    DocumentError::Raise {
                        rule: rule_identity(&correlation.metadata),
                        pointer: format!("/correlations/{index}"),
                        source,
                    }
                })?;
            collection.correlations.push(raised);
        }
        Ok(collection)
    }
}

/// How a rule is named in a load error: its id, else its title.
pub(crate) fn rule_identity(metadata: &crate::hir::IrRuleMetadata) -> String {
    metadata
        .id
        .clone()
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| metadata.title.clone())
}

/// Why a document could not be read, decoded, or loaded.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DocumentError {
    #[error("cannot read IR document: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid IR document JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not an rsigma IR document: expected format \"rsigma-ir\", found {found:?}")]
    Format { found: String },
    #[error(
        "IR schema version {found} is not supported; this rsigma reads version {expected}. The document was written by {producer}. Regenerate it with a matching version"
    )]
    SchemaMismatch {
        expected: u32,
        found: u32,
        producer: String,
    },
    #[error("unknown key '{path}' in IR document")]
    UnknownKey { path: String },
    #[error("IR document nests deeper than {limit} levels")]
    TooDeep { limit: usize },
    #[error("no IR document found")]
    Empty,
    #[error("cannot load IR rule '{rule}' at {pointer}: {source}")]
    Raise {
        rule: String,
        pointer: String,
        #[source]
        source: IrError,
    },
    #[error(
        "lint fixes changed the number of rules in the document; fix the rules before producing the document"
    )]
    FixChangedShape,
    #[error("--scaffold needs a document with exactly one detection rule (found {found})")]
    NotSingleRule { found: usize },
    #[error(transparent)]
    Parse(#[from] SigmaParserError),
}

impl DocumentError {
    /// Convert this error into a [`SigmaParserError`] so a caller that reports
    /// parser errors can report documents through the same path.
    pub fn into_parser_error(self) -> SigmaParserError {
        match self {
            DocumentError::Parse(error) => error,
            DocumentError::Io(error) => SigmaParserError::Io(error),
            DocumentError::Json(error) => {
                let line = u32::try_from(error.line()).unwrap_or(u32::MAX);
                let col = u32::try_from(error.column()).unwrap_or(u32::MAX);
                SigmaParserError::IrDocument(
                    format!("invalid IR document JSON: {error}"),
                    Some(SourceLocation { line, col }),
                )
            }
            other => SigmaParserError::IrDocument(other.to_string(), None),
        }
    }
}

/// Encode a document as canonical JSON.
///
/// Object keys are sorted recursively, so goldens stay stable even though
/// `detections` is a map. Output has no trailing newline; callers add one.
pub fn encode_document_json(doc: &IrDocument, pretty: bool) -> Result<String, DocumentError> {
    stacker::grow(DECODE_STACK_SIZE, || {
        let mut value = serde_json::to_value(doc)?;
        sort_json(&mut value);
        let text = if pretty {
            serde_json::to_string_pretty(&value)?
        } else {
            serde_json::to_string(&value)?
        };
        Ok(text)
    })
}

/// Sort every object's keys recursively.
pub(crate) fn sort_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                sort_json(item);
            }
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            map.clear();
            for (key, mut value) in entries {
                sort_json(&mut value);
                map.insert(key, value);
            }
        }
        _ => {}
    }
}

/// Canonical compact JSON for deduplication.
pub(crate) fn canonical_json<T: Serialize>(value: &T) -> Result<String, DocumentError> {
    let mut json = serde_json::to_value(value)?;
    sort_json(&mut json);
    Ok(serde_json::to_string(&json)?)
}

/// The envelope fields checked before a full decode.
///
/// Only a JSON object decodes, as the schema requires; serde's array form of
/// the struct is refused.
#[derive(Debug, Deserialize)]
#[serde(remote = "Self")]
pub(crate) struct Envelope {
    #[serde(rename = "$schema")]
    pub(crate) schema: Option<String>,
    pub(crate) format: String,
    pub(crate) ir_schema_version: u32,
    pub(crate) producer: Option<String>,
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectOnly;

        impl<'de> serde::de::Visitor<'de> for ObjectOnly {
            type Value = Envelope;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an IR document object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Envelope, A::Error> {
                Envelope::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }

        deserializer.deserialize_map(ObjectOnly)
    }
}

/// Strip a leading byte order mark.
pub(crate) fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{FEFF}').unwrap_or(text)
}

/// Check the envelope's format and version.
pub(crate) fn check_envelope(envelope: &Envelope) -> Result<(), DocumentError> {
    if envelope.format != IR_DOCUMENT_FORMAT {
        return Err(DocumentError::Format {
            found: envelope.format.clone(),
        });
    }
    if envelope.ir_schema_version != HIR_SCHEMA_VERSION {
        return Err(DocumentError::SchemaMismatch {
            expected: HIR_SCHEMA_VERSION,
            found: envelope.ir_schema_version,
            producer: envelope
                .producer
                .clone()
                .unwrap_or_else(|| "an unknown producer".to_string()),
        });
    }
    Ok(())
}

/// Whether `path` ends in `.json`, in any case.
pub(crate) fn json_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hir::IrRuleMetadata;
    use rsigma_parser::{
        ConditionOperator, CorrelationCondition, CorrelationType, Timespan, WindowMode,
    };

    fn correlation(title: &str, id: Option<&str>, timespan: &str) -> IrCorrelation {
        IrCorrelation {
            metadata: IrRuleMetadata {
                title: title.to_string(),
                id: id.map(str::to_string),
                ..Default::default()
            },
            sigma_version: None,
            correlation_type: CorrelationType::EventCount,
            rules: vec!["base".to_string()],
            group_by: Vec::new(),
            timespan: Timespan::parse(timespan).unwrap(),
            window: WindowMode::Sliding,
            gap: None,
            condition: CorrelationCondition::Threshold {
                predicates: vec![(ConditionOperator::Gte, 2)],
                field: None,
                percentile: None,
            },
            aliases: Vec::new(),
            generate: false,
        }
    }

    fn raise_error(document: &IrDocument) -> (String, String) {
        match document.into_collection() {
            Err(DocumentError::Raise { rule, pointer, .. }) => (rule, pointer),
            other => panic!("expected a raise error, got {other:?}"),
        }
    }

    #[test]
    fn into_collection_names_the_failing_entry() {
        let good = correlation("Good", Some("good-id"), "5m");
        let by_id = IrDocument::new(
            vec![],
            vec![good.clone(), correlation("Bad", Some("bad-id"), "0s")],
            None,
        );
        assert_eq!(
            raise_error(&by_id),
            ("bad-id".to_string(), "/correlations/1".to_string())
        );

        for id in [None, Some("")] {
            let by_title = IrDocument::new(
                vec![],
                vec![good.clone(), correlation("Bad", id, "0s")],
                None,
            );
            assert_eq!(
                raise_error(&by_title),
                ("Bad".to_string(), "/correlations/1".to_string())
            );
        }
    }
}
