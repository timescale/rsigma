//! # rsigma-parser
//!
//! A comprehensive parser for Sigma detection rules, correlations, and filters.
//!
//! This crate parses Sigma YAML files into a strongly-typed AST, handling:
//!
//! - **Detection rules**: field matching, wildcards, boolean conditions, field modifiers
//! - **Condition expressions**: `and`, `or`, `not`, `1 of`, `all of`, parenthesized groups
//! - **Correlation rules**: `event_count`, `value_count`, `temporal`, aggregations
//! - **Filter rules**: additional conditions applied to referenced rules
//! - **Rule collections**: multi-document YAML, `action: global/reset/repeat`
//! - **Value types**: strings with wildcards, numbers, booleans, null, regex, CIDR
//! - **All 30+ field modifiers**: `contains`, `endswith`, `startswith`, `re`, `cidr`,
//!   `base64`, `base64offset`, `wide`, `windash`, `all`, `cased`, `exists`, `fieldref`,
//!   comparison operators, regex flags, timestamp parts, and more
//!
//! ## Architecture
//!
//! - **PEG grammar** ([`pest`]) for condition expression parsing with correct operator
//!   precedence (`NOT` > `AND` > `OR`) and Pratt parsing
//! - **yaml_serde** for YAML structure deserialization
//! - **Custom parsing** for field modifiers, wildcard strings, and timespan values
//! - **Semantic validation** ([`validate`]) rejects invalid rules before lowering: a
//!   missing or unusable logsource, conflicting modifiers, values of the wrong type
//!   for their modifiers, invalid regular expressions and CIDR networks, empty
//!   detections, and conditions that reference undefined detections
//!
//! ## Quick Start
//!
//! ```rust
//! use rsigma_parser::parse_sigma_yaml;
//!
//! let yaml = r#"
//! title: Detect Whoami
//! logsource:
//!     product: windows
//!     category: process_creation
//! detection:
//!     selection:
//!         CommandLine|contains: 'whoami'
//!     condition: selection
//! level: medium
//! "#;
//!
//! let collection = parse_sigma_yaml(yaml).unwrap();
//! assert_eq!(collection.rules.len(), 1);
//! assert_eq!(collection.rules[0].title, "Detect Whoami");
//! ```
//!
//! ## Parsing condition expressions
//!
//! ```rust
//! use rsigma_parser::parse_condition;
//!
//! let expr = parse_condition("selection_main and 1 of selection_dword_* and not 1 of filter_*").unwrap();
//! println!("{expr}");
//! ```

pub mod absence;
pub mod ads;
pub mod ast;
pub mod condition;
#[doc(hidden)]
pub mod de_depth;
pub mod diagnostic;
pub mod emit;
pub mod error;
pub mod exemplar;
pub mod fieldpath;
#[cfg(feature = "fmt")]
pub mod fmt;
pub mod lint;
pub mod parser;
pub mod reader;
pub mod reference;
pub mod ruleset;
pub mod selector;
mod style;
pub mod validate;
pub mod value;
pub mod version;
pub mod walk;
mod yaml_docs;

// Re-export the most commonly used types and functions at crate root
pub use absence::{
    AbsenceKind, AbsenceShape, AbsenceShapeError, analyze_absence, analyze_absence_parts,
};
pub use ads::{
    AdsCarrier, AdsContent, AdsDocument, AdsScaffoldEntry, AdsSection, AdsSectionInfo,
    AdsSectionStatus, ads_catalogue,
};
pub use ast::{
    ArrayQuantifier, ConditionExpr, ConditionOperator, CorrelationCondition, CorrelationRule,
    CorrelationType, Detection, DetectionItem, Detections, FieldAlias, FieldSpec, FilterRule,
    FilterRuleTarget, Level, LogSource, Modifier, Quantifier, Related, RelationType,
    SelectorPattern, SigmaCollection, SigmaDocument, SigmaRule, Status, WindowMode,
};
pub use condition::parse_condition;
pub use diagnostic::{CollectionDiagnostic, DiagnosticKind, DiagnosticSeverity};
pub use emit::{
    emit_collection_yaml, emit_correlation_yaml, emit_filter_yaml, emit_rule_yaml,
    push_yaml_key_value, quote_yaml_string, sanitize_single_line, verify_emitted,
};
pub use error::{Result, SigmaParserError, SigmaParserErrorKind, SourceLocation};
pub use exemplar::{
    EXEMPLARS_KEY, Exemplar, ExemplarErrorKind, ExemplarPayload, ExemplarRuleKind,
    ExemplarShapeError, Expect, TimedEvent, correlation_exemplars, exemplars, exemplars_from_attrs,
    filter_exemplars, match_exemplar_count, match_exemplar_count_json, parse_exemplars,
    raw_exemplar_values, raw_match_exemplar_count, raw_winning_exemplars,
};
#[cfg(feature = "fmt")]
pub use fmt::{FormatError, FormatOutcome, RangeEdit, format_yaml, format_yaml_range};
pub use lint::catalogue::{LintRuleInfo, catalogue};
#[cfg(feature = "fix")]
pub use lint::fix::{SourceFixOutcome, apply_fixes_to_source};
pub use lint::{
    AdsConfig, FileLintResult, Fix, FixDisposition, FixPatch, InlineSuppressions, LintConfig,
    LintRule, LintSource, LintWarning, Severity, Span, apply_suppressions,
    finalize_external_warnings, lint_file_with_reader, lint_str_with_reader, lint_yaml_directory,
    lint_yaml_directory_with_config, lint_yaml_directory_with_options,
    lint_yaml_directory_with_reader, lint_yaml_file, lint_yaml_file_with_config, lint_yaml_str,
    lint_yaml_str_with_config, lint_yaml_value, parse_inline_suppressions,
};
pub use parser::{
    CollectionMerge, is_reserved_attribute_name, merge_collection_documents, parse_field_spec,
    parse_rules_directory_with, parse_sigma_directory, parse_sigma_directory_with,
    parse_sigma_file, parse_sigma_yaml,
};
pub use reader::{LintSourceFn, RuleFileReader};
pub use selector::detection_name_matches;
pub use value::{SigmaString, SigmaValue, SpecialChar, StringPart, Timespan};
pub use version::{
    SPEC_VERSION_ARRAY_MATCHING, SPEC_VERSION_FLOOR, SPEC_VERSION_SUPPORTED,
    array_matching_enabled, is_unsupported, resolve_major,
};
pub use yaml_docs::count_yaml_documents;
