//! Built-in linter for Sigma rules, correlations, and filters.
//!
//! Validates raw `yaml_serde::Value` documents against the Sigma specification
//! v2.1.0 constraints — catching metadata issues that the parser silently
//! ignores (invalid enums, date formats, tag patterns, etc.).
//!
//! # Usage
//!
//! ```rust
//! use rsigma_parser::lint::{lint_yaml_value, Severity};
//!
//! let yaml = "title: Test\nlogsource:\n  category: test\ndetection:\n  sel:\n    field: value\n  condition: sel\n";
//! let value: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();
//! let warnings = lint_yaml_value(&value);
//! for w in &warnings {
//!     if w.severity == Severity::Error {
//!         eprintln!("{}", w.message);
//!     }
//! }
//! ```

pub mod catalogue;
#[cfg(feature = "fix")]
pub mod fix;
mod rules;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use yaml_serde::Value;

use crate::ads::AdsSection;
use crate::reader::RuleFileReader;

// =============================================================================
// Public types
// =============================================================================

/// Severity of a lint finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Severity {
    /// Spec violation — the rule is invalid.
    Error,
    /// Best-practice issue — the rule works but is not spec-ideal.
    Warning,
    /// Informational suggestion — soft best-practice hint (e.g. missing author).
    Info,
    /// Subtle hint — lowest severity, for stylistic suggestions.
    Hint,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Error => write!(f, "error"),
            Severity::Warning => write!(f, "warning"),
            Severity::Info => write!(f, "info"),
            Severity::Hint => write!(f, "hint"),
        }
    }
}

/// Identifies which lint rule fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum LintRule {
    // ── Infrastructure / parse errors ────────────────────────────────────
    YamlParseError,
    NotAMapping,
    FileReadError,
    SchemaViolation,
    SkippedPath,
    IrDocumentError,

    // ── Shared (all document types) ──────────────────────────────────────
    MissingTitle,
    EmptyTitle,
    TitleTooLong,
    MissingDescription,
    MissingAuthor,
    InvalidId,
    InvalidStatus,
    MissingLevel,
    InvalidLevel,
    InvalidDate,
    InvalidModified,
    ModifiedBeforeDate,
    DescriptionTooLong,
    NameTooLong,
    TaxonomyTooLong,
    NonLowercaseKey,

    // ── Detection rules ──────────────────────────────────────────────────
    MissingLogsource,
    MissingDetection,
    MissingCondition,
    EmptyDetection,
    InvalidRelatedType,
    InvalidRelatedId,
    RelatedMissingRequired,
    DeprecatedWithoutRelated,
    InvalidTag,
    UnknownTagNamespace,
    DuplicateTags,
    DuplicateReferences,
    DuplicateFields,
    FalsepositiveTooShort,
    ScopeTooShort,
    LogsourceValueNotLowercase,
    ConditionReferencesUnknown,
    InvalidCondition,
    DeprecatedAggregationSyntax,
    DeprecatedDetectionTimeframe,

    // ── Correlation rules ────────────────────────────────────────────────
    MissingCorrelation,
    MissingCorrelationType,
    InvalidCorrelationType,
    MissingCorrelationRules,
    EmptyCorrelationRules,
    MissingCorrelationTimespan,
    InvalidTimespanFormat,
    InvalidWindowMode,
    MissingSessionGap,
    GapWithoutSession,
    InvalidGapFormat,
    MissingGroupBy,
    MissingCorrelationCondition,
    MissingConditionField,
    InvalidConditionOperator,
    ConditionValueNotNumeric,
    GenerateNotBoolean,
    CorrelationOnlyReferences,
    ExtendedConditionUndefinedRule,
    ExtendedConditionUnreferencedRule,
    AbsenceConditionUnsupported,
    AbsenceSemantics,
    InvalidAbsenceGrace,
    AbsenceGraceWithoutAbsence,
    InvalidAbsenceMaxLag,
    InvalidAbsenceRetract,
    AbsenceAttributeWithoutAbsence,
    ChainedCorrelationFieldMissing,

    // ── Filter rules ─────────────────────────────────────────────────────
    MissingFilter,
    MissingFilterRules,
    EmptyFilterRules,
    MissingFilterSelection,
    MissingFilterCondition,
    FilterHasLevel,
    FilterHasStatus,
    MissingFilterLogsource,
    FilterReferenceByTitle,

    // ── Detection logic (cross-cutting) ──────────────────────────────────
    NullInValueList,
    SingleValueAllModifier,
    ExpandWithoutPlaceholder,
    UnresolvedPlaceholder,
    AllWithRe,
    IncompatibleModifiers,
    WindashExpansionTooLarge,
    EmptyValueList,
    WildcardOnlyValue,
    FlattenedArrayCorrelation,
    UnsupportedSigmaVersion,
    ArrayMatchingWithoutVersion,
    SigmaVersionMismatch,
    UnknownRuleReference,
    UnknownKey,

    // ── ADS detection-strategy metadata ──────────────────────────────────
    AdsMissingGoal,
    AdsMissingCategorization,
    AdsMissingStrategy,
    AdsMissingTechnicalContext,
    AdsMissingBlindSpots,
    AdsMissingFalsePositives,
    AdsMissingValidation,
    AdsMissingPriority,
    AdsMissingResponse,
    AdsEmptySection,
    AdsUnknownSection,

    // ── Embedded exemplars ───────────────────────────────────────────────
    ExemplarShape,
    ExemplarWrongRuleKind,
}

impl fmt::Display for LintRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            LintRule::YamlParseError => "yaml_parse_error",
            LintRule::NotAMapping => "not_a_mapping",
            LintRule::FileReadError => "file_read_error",
            LintRule::SchemaViolation => "schema_violation",
            LintRule::SkippedPath => "skipped_path",
            LintRule::IrDocumentError => "ir_document_error",
            LintRule::MissingTitle => "missing_title",
            LintRule::EmptyTitle => "empty_title",
            LintRule::TitleTooLong => "title_too_long",
            LintRule::MissingDescription => "missing_description",
            LintRule::MissingAuthor => "missing_author",
            LintRule::InvalidId => "invalid_id",
            LintRule::InvalidStatus => "invalid_status",
            LintRule::MissingLevel => "missing_level",
            LintRule::InvalidLevel => "invalid_level",
            LintRule::InvalidDate => "invalid_date",
            LintRule::InvalidModified => "invalid_modified",
            LintRule::ModifiedBeforeDate => "modified_before_date",
            LintRule::DescriptionTooLong => "description_too_long",
            LintRule::NameTooLong => "name_too_long",
            LintRule::TaxonomyTooLong => "taxonomy_too_long",
            LintRule::NonLowercaseKey => "non_lowercase_key",
            LintRule::MissingLogsource => "missing_logsource",
            LintRule::MissingDetection => "missing_detection",
            LintRule::MissingCondition => "missing_condition",
            LintRule::EmptyDetection => "empty_detection",
            LintRule::InvalidRelatedType => "invalid_related_type",
            LintRule::InvalidRelatedId => "invalid_related_id",
            LintRule::RelatedMissingRequired => "related_missing_required",
            LintRule::DeprecatedWithoutRelated => "deprecated_without_related",
            LintRule::InvalidTag => "invalid_tag",
            LintRule::UnknownTagNamespace => "unknown_tag_namespace",
            LintRule::DuplicateTags => "duplicate_tags",
            LintRule::DuplicateReferences => "duplicate_references",
            LintRule::DuplicateFields => "duplicate_fields",
            LintRule::FalsepositiveTooShort => "falsepositive_too_short",
            LintRule::ScopeTooShort => "scope_too_short",
            LintRule::LogsourceValueNotLowercase => "logsource_value_not_lowercase",
            LintRule::ConditionReferencesUnknown => "condition_references_unknown",
            LintRule::InvalidCondition => "invalid_condition",
            LintRule::DeprecatedAggregationSyntax => "deprecated_aggregation_syntax",
            LintRule::DeprecatedDetectionTimeframe => "deprecated_detection_timeframe",
            LintRule::MissingCorrelation => "missing_correlation",
            LintRule::MissingCorrelationType => "missing_correlation_type",
            LintRule::InvalidCorrelationType => "invalid_correlation_type",
            LintRule::MissingCorrelationRules => "missing_correlation_rules",
            LintRule::EmptyCorrelationRules => "empty_correlation_rules",
            LintRule::MissingCorrelationTimespan => "missing_correlation_timespan",
            LintRule::InvalidTimespanFormat => "invalid_timespan_format",
            LintRule::InvalidWindowMode => "invalid_window_mode",
            LintRule::MissingSessionGap => "missing_session_gap",
            LintRule::GapWithoutSession => "gap_without_session",
            LintRule::InvalidGapFormat => "invalid_gap_format",
            LintRule::MissingGroupBy => "missing_group_by",
            LintRule::MissingCorrelationCondition => "missing_correlation_condition",
            LintRule::MissingConditionField => "missing_condition_field",
            LintRule::InvalidConditionOperator => "invalid_condition_operator",
            LintRule::ConditionValueNotNumeric => "condition_value_not_numeric",
            LintRule::GenerateNotBoolean => "generate_not_boolean",
            LintRule::CorrelationOnlyReferences => "correlation_only_references",
            LintRule::ExtendedConditionUndefinedRule => "extended_condition_undefined_rule",
            LintRule::ExtendedConditionUnreferencedRule => "extended_condition_unreferenced_rule",
            LintRule::AbsenceConditionUnsupported => "absence_condition_unsupported",
            LintRule::AbsenceSemantics => "absence_semantics",
            LintRule::InvalidAbsenceGrace => "invalid_absence_grace",
            LintRule::AbsenceGraceWithoutAbsence => "absence_grace_without_absence",
            LintRule::InvalidAbsenceMaxLag => "invalid_absence_max_lag",
            LintRule::InvalidAbsenceRetract => "invalid_absence_retract",
            LintRule::AbsenceAttributeWithoutAbsence => "absence_attribute_without_absence",
            LintRule::ChainedCorrelationFieldMissing => "chained_correlation_field_missing",
            LintRule::MissingFilter => "missing_filter",
            LintRule::MissingFilterRules => "missing_filter_rules",
            LintRule::EmptyFilterRules => "empty_filter_rules",
            LintRule::MissingFilterSelection => "missing_filter_selection",
            LintRule::MissingFilterCondition => "missing_filter_condition",
            LintRule::FilterHasLevel => "filter_has_level",
            LintRule::FilterHasStatus => "filter_has_status",
            LintRule::MissingFilterLogsource => "missing_filter_logsource",
            LintRule::FilterReferenceByTitle => "filter_reference_by_title",
            LintRule::NullInValueList => "null_in_value_list",
            LintRule::SingleValueAllModifier => "single_value_all_modifier",
            LintRule::ExpandWithoutPlaceholder => "expand_without_placeholder",
            LintRule::UnresolvedPlaceholder => "unresolved_placeholder",
            LintRule::AllWithRe => "all_with_re",
            LintRule::IncompatibleModifiers => "incompatible_modifiers",
            LintRule::WindashExpansionTooLarge => "windash_expansion_too_large",
            LintRule::EmptyValueList => "empty_value_list",
            LintRule::WildcardOnlyValue => "wildcard_only_value",
            LintRule::FlattenedArrayCorrelation => "flattened_array_correlation",
            LintRule::UnsupportedSigmaVersion => "unsupported_sigma_version",
            LintRule::ArrayMatchingWithoutVersion => "array_matching_without_version",
            LintRule::SigmaVersionMismatch => "sigma_version_mismatch",
            LintRule::UnknownRuleReference => "unknown_rule_reference",
            LintRule::UnknownKey => "unknown_key",
            LintRule::AdsMissingGoal => "ads_missing_goal",
            LintRule::AdsMissingCategorization => "ads_missing_categorization",
            LintRule::AdsMissingStrategy => "ads_missing_strategy",
            LintRule::AdsMissingTechnicalContext => "ads_missing_technical_context",
            LintRule::AdsMissingBlindSpots => "ads_missing_blind_spots",
            LintRule::AdsMissingFalsePositives => "ads_missing_false_positives",
            LintRule::AdsMissingValidation => "ads_missing_validation",
            LintRule::AdsMissingPriority => "ads_missing_priority",
            LintRule::AdsMissingResponse => "ads_missing_response",
            LintRule::AdsEmptySection => "ads_empty_section",
            LintRule::AdsUnknownSection => "ads_unknown_section",
            LintRule::ExemplarShape => "exemplar_shape",
            LintRule::ExemplarWrongRuleKind => "exemplar_wrong_rule_kind",
        };
        write!(f, "{s}")
    }
}

/// A source span (line/column, both 0-indexed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Span {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

// =============================================================================
// Auto-fix types
// =============================================================================

/// Whether a fix is safe to apply automatically or needs manual review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FixDisposition {
    Safe,
    Unsafe,
}

/// Escape one key for a JSON-pointer path, so a `/` or `~` in a rule's own
/// detection or field name does not split the path.
pub(crate) fn pointer_segment(key: &str) -> std::borrow::Cow<'_, str> {
    if key.contains(['~', '/']) {
        std::borrow::Cow::Owned(key.replace('~', "~0").replace('/', "~1"))
    } else {
        std::borrow::Cow::Borrowed(key)
    }
}

/// A single patch operation within a [`Fix`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum FixPatch {
    ReplaceValue { path: String, new_value: String },
    ReplaceBool { path: String, new_value: bool },
    ReplaceKey { path: String, new_key: String },
    Remove { path: String },
}

/// A suggested fix for a lint finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fix {
    pub title: String,
    pub disposition: FixDisposition,
    pub patches: Vec<FixPatch>,
}

/// A single lint finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LintWarning {
    pub rule: LintRule,
    pub severity: Severity,
    pub message: String,
    pub path: String,
    pub span: Option<Span>,
    pub fix: Option<Fix>,
}

impl fmt::Display for LintWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}[{}]: {}\n    --> {}",
            self.severity, self.rule, self.message, self.path
        )
    }
}

/// Result of linting a single file (may contain multiple YAML documents).
#[derive(Debug, Clone, Serialize)]
pub struct FileLintResult {
    pub path: std::path::PathBuf,
    pub warnings: Vec<LintWarning>,
}

/// A lintable Sigma source substituted for a file's own text.
///
/// A [`RuleFileReader`] uses it to lint the Sigma YAML a non-YAML file
/// represents, such as a rule document, and map findings back.
///
/// Each document is linted on its own, so a finding's path and span are
/// resolved within the document it belongs to, while cross-reference checks
/// still see every document.
pub struct LintSource {
    /// The Sigma YAML documents to lint, one per entry of the file.
    pub documents: Vec<String>,
    /// Maps a finding on `documents[index]` back to the original file.
    pub remap: Box<dyn Fn(usize, LintWarning) -> LintWarning + Send + Sync>,
}

impl LintSource {
    /// Lint every document against `index`, apply `config`'s suppressions,
    /// and map each finding back through [`remap`](Self::remap).
    fn lint(&self, config: Option<&LintConfig>, index: &RuleIndex) -> Vec<LintWarning> {
        let mut warnings = Vec::new();
        for (position, document) in self.documents.iter().enumerate() {
            let found = match config {
                Some(cfg) => apply_suppressions(
                    lint_yaml_str_indexed(
                        document,
                        &cfg.tag_namespaces,
                        cfg.ads.as_ref(),
                        Some(index),
                    ),
                    cfg,
                    &parse_inline_suppressions(document),
                ),
                None => lint_yaml_str_indexed(document, &[], None, Some(index)),
            };
            warnings.extend(
                found
                    .into_iter()
                    .map(|warning| (self.remap)(position, warning)),
            );
        }
        warnings
    }
}

impl FileLintResult {
    pub fn has_errors(&self) -> bool {
        self.warnings.iter().any(|w| w.severity == Severity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.warnings
            .iter()
            .filter(|w| w.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.warnings
            .iter()
            .filter(|w| w.severity == Severity::Warning)
            .count()
    }

    pub fn info_count(&self) -> usize {
        self.warnings
            .iter()
            .filter(|w| w.severity == Severity::Info)
            .count()
    }

    pub fn hint_count(&self) -> usize {
        self.warnings
            .iter()
            .filter(|w| w.severity == Severity::Hint)
            .count()
    }
}

// =============================================================================
// Helpers (shared with rule submodules)
// =============================================================================

static KEY_CACHE: LazyLock<HashMap<&'static str, Value>> = LazyLock::new(|| {
    [
        "action",
        "aliases",
        "author",
        "category",
        "condition",
        "correlation",
        "custom_attributes",
        "date",
        "description",
        "detection",
        "falsepositives",
        "field",
        "fields",
        "filter",
        "gap",
        "generate",
        "group-by",
        "id",
        "level",
        "logsource",
        "modified",
        "name",
        "product",
        "references",
        "related",
        "rsigma.gap",
        "rsigma.window",
        "rsigma.absence_grace",
        "rsigma.absence_max_lag",
        "rsigma.absence_retract",
        "rsigma.pipeline_state",
        "rules",
        "scope",
        "selection",
        "service",
        "sigma-version",
        "status",
        "tags",
        "taxonomy",
        "timeframe",
        "timespan",
        "title",
        "type",
        "window",
    ]
    .into_iter()
    .map(|n| (n, Value::String(n.into())))
    .collect()
});

pub(crate) fn key(s: &str) -> &'static Value {
    KEY_CACHE
        .get(s)
        .unwrap_or_else(|| panic!("lint key not pre-cached: \"{s}\" — add it to KEY_CACHE"))
}

pub(crate) fn get_str<'a>(m: &'a yaml_serde::Mapping, k: &str) -> Option<&'a str> {
    m.get(key(k)).and_then(|v| v.as_str())
}

pub(crate) fn get_mapping<'a>(
    m: &'a yaml_serde::Mapping,
    k: &str,
) -> Option<&'a yaml_serde::Mapping> {
    m.get(key(k)).and_then(|v| v.as_mapping())
}

pub(crate) fn get_seq<'a>(m: &'a yaml_serde::Mapping, k: &str) -> Option<&'a yaml_serde::Sequence> {
    m.get(key(k)).and_then(|v| v.as_sequence())
}

pub(crate) fn warn(
    rule: LintRule,
    severity: Severity,
    message: impl Into<String>,
    path: impl Into<String>,
) -> LintWarning {
    LintWarning {
        rule,
        severity,
        message: message.into(),
        path: path.into(),
        span: None,
        fix: None,
    }
}

pub(crate) fn err(
    rule: LintRule,
    message: impl Into<String>,
    path: impl Into<String>,
) -> LintWarning {
    warn(rule, Severity::Error, message, path)
}

pub(crate) fn warning(
    rule: LintRule,
    message: impl Into<String>,
    path: impl Into<String>,
) -> LintWarning {
    warn(rule, Severity::Warning, message, path)
}

pub(crate) fn info(
    rule: LintRule,
    message: impl Into<String>,
    path: impl Into<String>,
) -> LintWarning {
    warn(rule, Severity::Info, message, path)
}

pub(crate) fn safe_fix(title: impl Into<String>, patches: Vec<FixPatch>) -> Option<Fix> {
    Some(Fix {
        title: title.into(),
        disposition: FixDisposition::Safe,
        patches,
    })
}

/// Find the closest match for `input` among `candidates` using edit distance.
pub(crate) fn closest_match<'a>(
    input: &str,
    candidates: &[&'a str],
    max_distance: usize,
) -> Option<&'a str> {
    candidates
        .iter()
        .filter(|c| edit_distance(input, c) <= max_distance)
        .min_by_key(|c| edit_distance(input, c))
        .copied()
}

/// Levenshtein edit distance between two strings.
pub(crate) fn edit_distance(a: &str, b: &str) -> usize {
    let (a_len, b_len) = (a.len(), b.len());
    if a_len == 0 {
        return b_len;
    }
    if b_len == 0 {
        return a_len;
    }
    let mut prev: Vec<usize> = (0..=b_len).collect();
    let mut curr = vec![0; b_len + 1];
    for (i, ca) in a.bytes().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.bytes().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            curr[j + 1] = (prev[j] + cost).min(prev[j + 1] + 1).min(curr[j] + 1);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_len]
}

pub(crate) const TYPO_MAX_EDIT_DISTANCE: usize = 2;

// =============================================================================
// Document type detection
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocType {
    Detection,
    Correlation,
    Filter,
}

impl DocType {
    pub(crate) fn known_keys(&self) -> &'static [&'static str] {
        match self {
            DocType::Detection => rules::shared::KNOWN_KEYS_DETECTION,
            DocType::Correlation => rules::shared::KNOWN_KEYS_CORRELATION,
            DocType::Filter => rules::shared::KNOWN_KEYS_FILTER,
        }
    }
}

fn detect_doc_type(m: &yaml_serde::Mapping) -> DocType {
    if m.contains_key(key("correlation")) {
        DocType::Correlation
    } else if m.contains_key(key("filter")) {
        DocType::Filter
    } else {
        DocType::Detection
    }
}

fn is_action_fragment(m: &yaml_serde::Mapping) -> bool {
    matches!(get_str(m, "action"), Some("global" | "reset" | "repeat"))
}

// =============================================================================
// Cross-document reference resolution
// =============================================================================

/// An index of referenceable rules (detection rules and correlation rules) by
/// their identifiers (`id` and `name`), each mapped to its resolved
/// specification major. Built file-local for single-text linting and
/// directory-global for directory linting.
struct RuleIndex {
    majors: HashMap<String, u32>,
    /// Detection-rule ids and names: the only stable identities a filter can
    /// target, since filters never apply to correlation rules.
    detection_identities: HashMap<String, u32>,
    detection_titles: HashMap<String, u32>,
    /// Correlation-rule ids and names mapped to the correlation's `group-by`
    /// fields, the only fields its results carry to a parent correlation.
    correlation_group_by: HashMap<String, Vec<String>>,
    /// Whether the index covers the whole set being linted. Only then is an
    /// unresolved reference genuinely missing rather than living in a file
    /// outside the linted scope.
    complete: bool,
}

impl RuleIndex {
    fn new(complete: bool) -> Self {
        Self {
            majors: HashMap::new(),
            detection_identities: HashMap::new(),
            detection_titles: HashMap::new(),
            correlation_group_by: HashMap::new(),
            complete,
        }
    }

    /// Index every referenceable document in one multi-document YAML text.
    ///
    /// Collection actions are applied first so inherited `id` / `name` values
    /// from `action: global` are visible to cross-reference checks.
    fn add_text(&mut self, text: &str) {
        match crate::merge_collection_documents(text) {
            Ok(merged) => {
                for value in &merged.documents {
                    self.add_value(value);
                }
            }
            Err(_) => {
                // MergeTooDeep (or similar): still index raw documents so
                // sibling files do not get false unknown_rule_reference hits.
                for doc in yaml_serde::Deserializer::from_str(text) {
                    let Ok(value) = Value::deserialize(doc) else {
                        break;
                    };
                    self.add_value(&value);
                }
            }
        }
    }

    fn add_value(&mut self, value: &Value) {
        let Some(m) = value.as_mapping() else {
            return;
        };
        if is_action_fragment(m) {
            return;
        }
        // Only detection rules and correlation rules can be referenced.
        let doc_type = detect_doc_type(m);
        if matches!(doc_type, DocType::Detection | DocType::Correlation) {
            let major = crate::version::resolve_major(
                m.get(key("sigma-version"))
                    .and_then(crate::version::major_from_value),
            );
            for id_key in ["id", "name"] {
                if let Some(v) = get_str(m, id_key) {
                    self.majors.insert(v.to_string(), major);
                    if doc_type == DocType::Detection {
                        self.detection_identities.insert(v.to_string(), major);
                    } else {
                        self.correlation_group_by
                            .insert(v.to_string(), correlation_group_by(m));
                    }
                }
            }
            if doc_type == DocType::Detection
                && let Some(title) = get_str(m, "title")
            {
                self.detection_titles.insert(title.to_string(), major);
            }
        }
    }
}

/// Extract a `rules:` reference list (a single string or a sequence of strings).
fn reference_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Sequence(seq)) => seq
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// References declared by a correlation rule (`correlation.rules`).
fn correlation_rule_refs(m: &yaml_serde::Mapping) -> Vec<String> {
    m.get(key("correlation"))
        .and_then(|c| c.as_mapping())
        .map(|c| reference_list(c.get(key("rules"))))
        .unwrap_or_default()
}

/// A correlation rule's `correlation.group-by` fields.
fn correlation_group_by(m: &yaml_serde::Mapping) -> Vec<String> {
    m.get(key("correlation"))
        .and_then(|c| c.as_mapping())
        .map(|c| reference_list(c.get(key("group-by"))))
        .unwrap_or_default()
}

/// Correlation types that aggregate the value of `condition.field`.
const VALUE_CORRELATION_TYPES: &[&str] = &[
    "value_count",
    "value_sum",
    "value_avg",
    "value_percentile",
    "value_median",
];

/// `chained_correlation_field_missing` (error): a correlation referencing
/// another correlation needs a field the child's results do not carry. A child
/// result carries only the child's `group-by` fields, so each of the parent's
/// `group-by` fields (resolved through the parent's `aliases` for that child)
/// and, for a value-aggregating parent, each `condition.field` must be among
/// them, or the engine rejects the pair at load.
fn lint_chained_fields(
    m: &yaml_serde::Mapping,
    refs: &[String],
    index: &RuleIndex,
    label: &str,
    warnings: &mut Vec<LintWarning>,
) {
    let Some(corr) = m.get(key("correlation")).and_then(|c| c.as_mapping()) else {
        return;
    };
    let group_by = reference_list(corr.get(key("group-by")));
    let aliases = corr.get(key("aliases")).and_then(|a| a.as_mapping());
    let condition_fields = corr
        .get(key("type"))
        .and_then(|t| t.as_str())
        .filter(|t| VALUE_CORRELATION_TYPES.contains(t))
        .and_then(|_| corr.get(key("condition")))
        .and_then(|c| c.as_mapping())
        .map(|c| reference_list(c.get(key("field"))))
        .unwrap_or_default();

    for r in refs {
        if index.detection_identities.contains_key(r) {
            continue;
        }
        let Some(carried) = index.correlation_group_by.get(r) else {
            continue;
        };
        let resolve = |field: &str| -> String {
            aliases
                .and_then(|a| a.get(Value::String(field.to_string())))
                .and_then(|mapping| mapping.as_mapping())
                .and_then(|mapping| mapping.get(Value::String(r.clone())))
                .and_then(|f| f.as_str())
                .unwrap_or(field)
                .to_string()
        };
        let needed = group_by
            .iter()
            .map(|f| (resolve(f), "/correlation/group-by"))
            .chain(
                condition_fields
                    .iter()
                    .map(|f| (f.clone(), "/correlation/condition/field")),
            );
        for (field, path) in needed {
            if carried.contains(&field) {
                continue;
            }
            warnings.push(err(
                LintRule::ChainedCorrelationFieldMissing,
                format!(
                    "'{label}' needs field '{field}' from correlation '{r}', whose results carry \
                     only its group-by fields ({}); add '{field}' to the group-by of '{r}'",
                    carried.join(", ")
                ),
                path,
            ));
        }
    }
}

/// References declared by a filter rule (`filter.rules`). Returns `None` when the
/// filter targets every rule (`rules: any`), which is not resolvable.
fn filter_rule_refs(m: &yaml_serde::Mapping) -> Option<Vec<String>> {
    let f = m.get(key("filter"))?.as_mapping()?;
    let rules = f.get(key("rules"))?;
    if let Some(s) = rules.as_str()
        && s.eq_ignore_ascii_case("any")
    {
        return None;
    }
    Some(reference_list(Some(rules)))
}

/// Cross-document lints over the documents in one YAML text, resolving each
/// correlation/filter reference against `index`:
///
/// - `sigma_version_mismatch` (warning): a referencing document and a resolved
///   referenced rule declare different specification majors.
/// - `unknown_rule_reference` (warning): a reference resolves to no rule and the
///   index is complete (so it is genuinely missing, not out of the linted scope).
fn lint_cross_references(docs: &[Value], index: &RuleIndex, warnings: &mut Vec<LintWarning>) {
    for value in docs {
        let Some(m) = value.as_mapping() else {
            continue;
        };
        if is_action_fragment(m) {
            continue;
        }
        let doc_type = detect_doc_type(m);
        let (refs, path) = match doc_type {
            DocType::Correlation => (correlation_rule_refs(m), "/correlation/rules"),
            DocType::Filter => match filter_rule_refs(m) {
                Some(refs) => (refs, "/filter/rules"),
                None => continue,
            },
            DocType::Detection => continue,
        };
        if refs.is_empty() {
            continue;
        }
        let self_major = crate::version::resolve_major(
            m.get(key("sigma-version"))
                .and_then(crate::version::major_from_value),
        );
        let label = get_str(m, "title")
            .or_else(|| get_str(m, "name"))
            .unwrap_or("<rule>");
        if doc_type == DocType::Correlation {
            lint_chained_fields(m, &refs, index, label, warnings);
        }
        for r in refs {
            let identities = if doc_type == DocType::Filter {
                &index.detection_identities
            } else {
                &index.majors
            };
            let mut target = identities.get(&r).copied();
            if target.is_none()
                && doc_type == DocType::Filter
                && let Some(title_target) = index.detection_titles.get(&r).copied()
            {
                warnings.push(warning(
                    LintRule::FilterReferenceByTitle,
                    format!(
                        "'{label}' references rule title '{r}'; title references are deprecated, \
                         use the rule id or name"
                    ),
                    path,
                ));
                target = Some(title_target);
            }
            match target {
                Some(target) if target != self_major => warnings.push(warning(
                    LintRule::SigmaVersionMismatch,
                    format!(
                        "'{label}' targets sigma-version major {self_major} but references rule \
                         '{r}' which targets major {target}; cross-referencing rules must share a \
                         specification major"
                    ),
                    path,
                )),
                Some(_) => {}
                None if index.complete => warnings.push(warning(
                    LintRule::UnknownRuleReference,
                    format!(
                        "'{label}' references rule '{r}', which was not found among the linted \
                         rules (matched by id or name)"
                    ),
                    path,
                )),
                None => {}
            }
        }
    }
}

// =============================================================================
// Public API
// =============================================================================

fn lint_yaml_value_ext(
    value: &Value,
    extra_ns: &[String],
    ads: Option<&AdsConfig>,
) -> Vec<LintWarning> {
    let Some(m) = value.as_mapping() else {
        return vec![err(
            LintRule::NotAMapping,
            "document is not a YAML mapping",
            "/",
        )];
    };

    if is_action_fragment(m) {
        let mut warnings = Vec::new();
        rules::exemplar::lint_exemplars(m, None, &mut warnings);
        return warnings;
    }

    let mut warnings = Vec::new();

    rules::metadata::lint_shared(m, &mut warnings);

    let doc_type = detect_doc_type(m);
    match doc_type {
        DocType::Detection => rules::detection::lint_detection_rule(m, &mut warnings, extra_ns),
        DocType::Correlation => rules::correlation::lint_correlation_rule(m, &mut warnings),
        DocType::Filter => rules::filter::lint_filter_rule(m, &mut warnings),
    }
    if doc_type != DocType::Correlation
        && let Some(problem) = crate::parser::windash_budget_problem(value)
    {
        let pointer = if doc_type == DocType::Filter {
            "/filter"
        } else {
            "/detection"
        };
        warnings.push(err(LintRule::WindashExpansionTooLarge, problem, pointer));
    }

    rules::version::lint_sigma_version(m, doc_type, &mut warnings);
    rules::shared::lint_unknown_keys(m, doc_type, &mut warnings);
    rules::exemplar::lint_exemplars(m, Some(doc_type), &mut warnings);

    // ADS enforcement applies to detection rules only and only when an `ads:`
    // block is configured.
    if let Some(ads_cfg) = ads
        && doc_type == DocType::Detection
    {
        rules::ads::lint_ads(m, ads_cfg, extra_ns, &mut warnings);
    }

    warnings
}

/// Lint a single YAML document value.
pub fn lint_yaml_value(value: &Value) -> Vec<LintWarning> {
    lint_yaml_value_ext(value, &[], None)
}

fn lint_yaml_str_ext(text: &str, extra_ns: &[String], ads: Option<&AdsConfig>) -> Vec<LintWarning> {
    lint_yaml_str_indexed(text, extra_ns, ads, None)
}

/// Lint one YAML text. When `external_index` is `Some` (directory linting) it is
/// the directory-global rule index used for cross-reference checks; when `None`,
/// a file-local index is built from this text, so cross-file references are out
/// of scope and `unknown_rule_reference` does not fire.
fn lint_yaml_str_indexed(
    text: &str,
    extra_ns: &[String],
    ads: Option<&AdsConfig>,
    external_index: Option<&RuleIndex>,
) -> Vec<LintWarning> {
    let mut all_warnings = Vec::new();
    let mut raw_docs: Vec<(usize, Value)> = Vec::new();
    let mut needs_merge = false;
    let mut stream_ranges = crate::yaml_docs::document_line_ranges(text);
    let mut stream_doc_count = 0usize;

    // Pass 1: raw documents — YAML syntax errors, non-mappings, and exemplar
    // checks on `action: global` / `repeat` / `reset` fragments. Full rule
    // checks run on the merged documents below (or on these raw docs when the
    // file has no `action` key).
    for (stream_index, doc) in yaml_serde::Deserializer::from_str(text).enumerate() {
        stream_doc_count = stream_index + 1;
        let value: Value = match Value::deserialize(doc) {
            Ok(v) => v,
            Err(e) => {
                let mut w = err(
                    LintRule::YamlParseError,
                    format!("YAML parse error: {e}"),
                    "/",
                );
                if let Some(loc) = e.location() {
                    w.span = Some(Span {
                        start_line: loc.line().saturating_sub(1) as u32,
                        start_col: loc.column() as u32,
                        end_line: loc.line().saturating_sub(1) as u32,
                        end_col: loc.column() as u32 + 1,
                    });
                }
                all_warnings.push(w);
                break;
            }
        };

        let lint_raw = match value.as_mapping() {
            None => true,
            Some(m) => {
                if m.contains_key(key("action")) {
                    needs_merge = true;
                }
                is_action_fragment(m)
            }
        };
        if lint_raw {
            for mut w in lint_yaml_value_ext(&value, extra_ns, ads) {
                w.span = resolve_path_for_document(
                    text,
                    &w.path,
                    stream_index,
                    &stream_ranges,
                    &[],
                );
                all_warnings.push(w);
            }
        } else {
            raw_docs.push((stream_index, value));
        }
    }

    if stream_doc_count != stream_ranges.len() {
        // Splitter and deserializer disagree (e.g. consecutive `...` markers);
        // span resolution falls back to the whole file like pre-merge lint.
        stream_ranges.clear();
    }

    // Pass 2: when any document has an `action` key, merge like parse_sigma_yaml
    // (global / repeat / reset) and surface soft collection-action errors.
    // Otherwise reuse the non-fragment documents from pass 1 so a plain file
    // is not YAML-parsed twice.
    // Keep docs + stream indices + inheritance metadata together without a
    // clippy::type_complexity tuple annotation on the let binding.
    let docs;
    let source_indices;
    let fallback_indices;
    let global_at_emit;
    if needs_merge {
        match crate::merge_collection_documents(text) {
            Ok(merged) => {
                for (stream_index, message) in merged.soft_errors {
                    let mut w = err(LintRule::YamlParseError, message, "/");
                    w.span = resolve_path_for_document(
                        text,
                        "/",
                        stream_index,
                        &stream_ranges,
                        &[],
                    );
                    all_warnings.push(w);
                }
                docs = merged.documents;
                source_indices = merged.source_indices;
                fallback_indices = merged.fallback_indices;
                global_at_emit = merged.global_at_emit;
            }
            Err(e) => {
                all_warnings.push(err(LintRule::YamlParseError, e.to_string(), "/"));
                // Collection merge was required; collapse inherited duplicates.
                return dedupe_lint_warnings(all_warnings);
            }
        }
    } else {
        let (indices, values): (Vec<usize>, Vec<Value>) = raw_docs.into_iter().unzip();
        let n = indices.len();
        docs = values;
        source_indices = indices;
        fallback_indices = vec![Vec::new(); n];
        global_at_emit = vec![None; n];
    }

    for (i, (value, &src_idx)) in docs.iter().zip(&source_indices).enumerate() {
        let chain = inheritance_chain(i, &source_indices, &fallback_indices, &global_at_emit);
        for mut w in lint_yaml_value_ext(value, extra_ns, ads) {
            w.span = resolve_path_for_document(text, &w.path, src_idx, &stream_ranges, &chain);
            all_warnings.push(w);
        }
    }

    // Cross-document checks resolve references against the directory-global index
    // when given, otherwise a file-local index built from the merged documents.
    let local_index;
    let index = match external_index {
        Some(idx) => idx,
        None => {
            let mut idx = RuleIndex::new(false);
            for v in &docs {
                idx.add_value(v);
            }
            local_index = idx;
            &local_index
        }
    };
    for (i, (value, &src_idx)) in docs.iter().zip(&source_indices).enumerate() {
        let chain = inheritance_chain(i, &source_indices, &fallback_indices, &global_at_emit);
        let mut doc_xref = Vec::new();
        lint_cross_references(std::slice::from_ref(value), index, &mut doc_xref);
        for mut w in doc_xref {
            w.span = resolve_path_for_document(text, &w.path, src_idx, &stream_ranges, &chain);
            all_warnings.push(w);
        }
    }

    clear_template_remove_fixes(text, &stream_ranges, &mut all_warnings);

    // Only after collection merge: identical findings from inherited global
    // fields would otherwise repeat once per following rule. Plain multi-doc
    // files without `action` keep one finding per document so each can be fixed.
    if needs_merge {
        dedupe_lint_warnings(all_warnings)
    } else {
        all_warnings
    }
}

/// Drop safe `Remove` fixes when the finding's span lies on a `action: global` /
/// `reset` template: the patch would be refused at apply time and would only
/// pollute `fixes failed` counts.
fn clear_template_remove_fixes(
    text: &str,
    ranges: &[(usize, usize)],
    warnings: &mut [LintWarning],
) {
    for warning in warnings.iter_mut() {
        let fix = match warning.fix.as_ref() {
            Some(f) if f.disposition == FixDisposition::Safe => f,
            _ => continue,
        };
        if !fix
            .patches
            .iter()
            .any(|p| matches!(p, FixPatch::Remove { .. }))
        {
            continue;
        }
        let Some(span) = warning.span else {
            continue;
        };
        let Some(doc_text) = yaml_document_text_for_span(text, ranges, span) else {
            continue;
        };
        if is_collection_action_template(&doc_text) {
            warning.fix = None;
        }
    }
}

fn yaml_document_text_for_span(
    text: &str,
    ranges: &[(usize, usize)],
    span: Span,
) -> Option<String> {
    let line = span.start_line as usize;
    if !ranges.is_empty() {
        let (start, end) = *ranges
            .iter()
            .find(|&&(s, e)| line >= s && line < e)?;
        let lines: Vec<_> = text.lines().collect();
        return Some(lines.get(start..end.min(lines.len()))?.join("\n"));
    }
    let mut offset = 0usize;
    for piece in crate::yaml_docs::split_yaml_documents(text) {
        let line_count = if piece.is_empty() {
            0
        } else if piece.ends_with('\n') {
            piece.matches('\n').count()
        } else {
            piece.matches('\n').count() + 1
        };
        let end = offset + line_count;
        if line >= offset && line < end {
            return Some(piece);
        }
        offset = end;
    }
    None
}

fn is_collection_action_template(text: &str) -> bool {
    let Ok(value) = yaml_serde::from_str::<yaml_serde::Value>(text) else {
        return false;
    };
    value
        .as_mapping()
        .and_then(|m| m.get(yaml_serde::Value::String("action".into())))
        .and_then(|v| v.as_str())
        .is_some_and(|action| action == "global" || action == "reset")
}

/// Drop duplicate findings that share rule, path, message, and resolved span.
///
/// Merged collection documents inherit the same global fields, so one bad
/// template value would otherwise be reported once per following rule. Including
/// the span keeps independently overridden copies (different source lines) as
/// separate findings. Findings with no span are never collapsed: `None` cannot
/// prove they share an inherited source.
fn dedupe_lint_warnings(warnings: Vec<LintWarning>) -> Vec<LintWarning> {
    let mut seen = std::collections::HashSet::new();
    warnings
        .into_iter()
        .filter(|w| {
            let Some(span) = w.span else {
                return true;
            };
            let span_key = (span.start_line, span.start_col, span.end_line, span.end_col);
            seen.insert((w.rule, w.path.clone(), w.message.clone(), span_key))
        })
        .collect()
}

/// Lint a raw YAML string, returning warnings with resolved source spans.
pub fn lint_yaml_str(text: &str) -> Vec<LintWarning> {
    lint_yaml_str_ext(text, &[], None)
}

/// Stream indices to try after `prefer` when a path is inherited.
///
/// For each previous emit: walk that emit's previous-emit ancestry, then the
/// emit itself, then that emit's active global (and any non-emit fallback
/// entries such as a direct global ref). Finally append the current emit's
/// active global. That matches merge precedence when an older global's value
/// still overlays a newer global via `previous`.
fn inheritance_chain(
    emit_index: usize,
    source_indices: &[usize],
    fallback_indices: &[Vec<usize>],
    global_at_emit: &[Option<usize>],
) -> Vec<usize> {
    let mut chain = Vec::new();

    fn push_unique(chain: &mut Vec<usize>, idx: usize) {
        if !chain.contains(&idx) {
            chain.push(idx);
        }
    }

    fn visit_stream_index(
        idx: usize,
        source_indices: &[usize],
        fallback_indices: &[Vec<usize>],
        global_at_emit: &[Option<usize>],
        chain: &mut Vec<usize>,
    ) {
        if chain.contains(&idx) {
            return;
        }
        if let Some(j) = source_indices.iter().position(|&s| s == idx) {
            // Previous emits first (not direct global template refs).
            if let Some(fb) = fallback_indices.get(j) {
                for &prev in fb {
                    if source_indices.contains(&prev) {
                        visit_stream_index(
                            prev,
                            source_indices,
                            fallback_indices,
                            global_at_emit,
                            chain,
                        );
                    }
                }
            }
            push_unique(chain, idx);
            if let Some(g) = global_at_emit.get(j).copied().flatten() {
                push_unique(chain, g);
            }
            if let Some(fb) = fallback_indices.get(j) {
                for &prev in fb {
                    if !source_indices.contains(&prev) {
                        push_unique(chain, prev);
                    }
                }
            }
        } else {
            push_unique(chain, idx);
        }
    }

    if let Some(fb) = fallback_indices.get(emit_index) {
        for &prev in fb {
            visit_stream_index(
                prev,
                source_indices,
                fallback_indices,
                global_at_emit,
                &mut chain,
            );
        }
    }
    if let Some(global_idx) = global_at_emit.get(emit_index).copied().flatten() {
        push_unique(&mut chain, global_idx);
    }
    chain
}

/// Resolve `path` inside the prefer document first, then along the collection
/// inheritance chain (active global / previous emit), not every earlier sibling.
fn resolve_path_for_document(
    text: &str,
    path: &str,
    prefer_index: usize,
    ranges: &[(usize, usize)],
    inheritance: &[usize],
) -> Option<Span> {
    if ranges.is_empty() {
        return resolve_path_to_span_lenient(text, path);
    }
    let prefer = prefer_index.min(ranges.len().saturating_sub(1));
    for idx in std::iter::once(prefer).chain(inheritance.iter().copied()) {
        let Some(&(start, end)) = ranges.get(idx) else {
            continue;
        };
        if let Some(span) = resolve_path_to_span_range(text, path, start, end, false) {
            return Some(span);
        }
    }
    let Some(&(start, end)) = ranges.get(prefer) else {
        return None;
    };
    resolve_path_to_span_range(text, path, start, end, true)
}

fn resolve_path_to_span(text: &str, path: &str) -> Option<Span> {
    let line_count = text.lines().count();
    resolve_path_to_span_range(text, path, 0, line_count, false)
}

fn resolve_path_to_span_lenient(text: &str, path: &str) -> Option<Span> {
    let line_count = text.lines().count();
    resolve_path_to_span_range(text, path, 0, line_count, true)
}

fn resolve_path_to_span_range(
    text: &str,
    path: &str,
    range_start: usize,
    range_end: usize,
    lenient_leaf: bool,
) -> Option<Span> {
    let lines: Vec<&str> = text.lines().collect();
    let range_end = range_end.min(lines.len());
    let range_start = range_start.min(range_end);

    if path == "/" || path.is_empty() {
        for (i, line) in lines.iter().enumerate().take(range_end).skip(range_start) {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed != "---" {
                return Some(Span {
                    start_line: i as u32,
                    start_col: 0,
                    end_line: i as u32,
                    end_col: line.len() as u32,
                });
            }
        }
        return None;
    }

    let segments: Vec<&str> = path.strip_prefix('/').unwrap_or(path).split('/').collect();

    if segments.is_empty() {
        return None;
    }

    let mut current_indent: i32 = -1;
    let mut search_start = range_start;
    let mut last_matched_line: Option<usize> = None;

    for (seg_i, segment) in segments.iter().enumerate() {
        let array_index: Option<usize> = segment.parse().ok();
        let mut found = false;

        let mut line_num = search_start;
        while line_num < range_end {
            let line = lines[line_num];
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                line_num += 1;
                continue;
            }

            let indent = (line.len() - trimmed.len()) as i32;

            if indent <= current_indent && found {
                break;
            }
            if indent <= current_indent {
                line_num += 1;
                continue;
            }

            if let Some(idx) = array_index {
                if trimmed.starts_with("- ") && indent > current_indent {
                    let mut count = 0usize;
                    for (offset, sl) in lines[search_start..range_end].iter().enumerate() {
                        let scan = search_start + offset;
                        let st = sl.trim();
                        if st.is_empty() || st.starts_with('#') {
                            continue;
                        }
                        let si = (sl.len() - st.len()) as i32;
                        if si == indent && st.starts_with("- ") {
                            if count == idx {
                                last_matched_line = Some(scan);
                                search_start = scan + 1;
                                current_indent = indent;
                                found = true;
                                break;
                            }
                            count += 1;
                        }
                        if si < indent && count > 0 {
                            break;
                        }
                    }
                    break;
                }
            } else {
                let key_pattern = format!("{segment}:");
                let double_quoted = format!("\"{segment}\":");
                let single_quoted = format!("'{segment}':");
                if trimmed.starts_with(&key_pattern)
                    || trimmed.starts_with(&double_quoted)
                    || trimmed.starts_with(&single_quoted)
                    || trimmed == *segment
                {
                    last_matched_line = Some(line_num);
                    search_start = line_num + 1;
                    current_indent = indent;
                    found = true;
                    break;
                }
            }

            line_num += 1;
        }

        if !found {
            let missing_last = seg_i + 1 == segments.len();
            if lenient_leaf && missing_last && last_matched_line.is_some() {
                break;
            }
            return None;
        }
    }

    last_matched_line.map(|line_num| {
        let line = lines[line_num];
        Span {
            start_line: line_num as u32,
            start_col: 0,
            end_line: line_num as u32,
            end_col: line.len() as u32,
        }
    })
}

/// Lint all YAML documents in a file.
pub fn lint_yaml_file(path: &Path) -> crate::error::Result<FileLintResult> {
    let content = std::fs::read_to_string(path)?;
    let warnings = lint_yaml_str(&content);
    Ok(FileLintResult {
        path: path.to_path_buf(),
        warnings,
    })
}

/// Two-pass directory lint: collect and read every file once to build a
/// directory-global rule index, then lint each file against it so
/// cross-reference checks see rules defined in sibling files.
fn lint_directory_impl(
    dir: &Path,
    config: Option<&LintConfig>,
    walk_options: crate::walk::WalkOptions<'_>,
    reader: &RuleFileReader,
) -> crate::error::Result<Vec<FileLintResult>> {
    enum Content {
        Raw(String),
        Source(LintSource),
        SourceError(String),
        ReadError(String),
    }

    let exclude_set = config.and_then(LintConfig::build_exclude_set);
    let options = reader.walk_options(
        walk_options
            .skip_hidden_dirs(true)
            .exclude(exclude_set.as_ref()),
    );
    let walk = crate::walk::walk_files(dir, &options)?;

    // Read each file once and index every referenceable rule across the tree.
    let mut index = RuleIndex::new(true);
    let mut contents: Vec<(std::path::PathBuf, Content)> = Vec::with_capacity(walk.files.len());
    for file in walk.files {
        let path = file.path;
        match std::fs::read_to_string(&file.real_path) {
            Ok(text) => match (reader.lint_source)(Some(&path), &text) {
                Some(Ok(source)) => {
                    for document in &source.documents {
                        index.add_text(document);
                    }
                    contents.push((path, Content::Source(source)));
                }
                Some(Err(msg)) => contents.push((path, Content::SourceError(msg))),
                None => {
                    index.add_text(&text);
                    contents.push((path, Content::Raw(text)));
                }
            },
            Err(e) => contents.push((path, Content::ReadError(format!("error reading file: {e}")))),
        }
    }

    let mut results = Vec::with_capacity(contents.len());
    for (path, content) in contents {
        match content {
            Content::Raw(text) => {
                let warnings = match config {
                    Some(cfg) => {
                        let w = lint_yaml_str_indexed(
                            &text,
                            &cfg.tag_namespaces,
                            cfg.ads.as_ref(),
                            Some(&index),
                        );
                        apply_suppressions(w, cfg, &parse_inline_suppressions(&text))
                    }
                    None => lint_yaml_str_indexed(&text, &[], None, Some(&index)),
                };
                results.push(FileLintResult { path, warnings });
            }
            Content::Source(source) => {
                let warnings = source.lint(config, &index);
                results.push(FileLintResult { path, warnings });
            }
            Content::SourceError(msg) => results.push(FileLintResult {
                path,
                warnings: vec![err(LintRule::IrDocumentError, msg, "/")],
            }),
            Content::ReadError(msg) => results.push(FileLintResult {
                path,
                warnings: vec![err(LintRule::FileReadError, msg, "/")],
            }),
        }
    }
    for skipped in walk.skipped {
        let warning = LintWarning {
            rule: LintRule::SkippedPath,
            severity: Severity::Warning,
            message: skipped.to_string(),
            path: "/".to_string(),
            span: None,
            fix: None,
        };
        let warnings = match config {
            Some(cfg) => apply_suppressions(vec![warning], cfg, &InlineSuppressions::default()),
            None => vec![warning],
        };
        results.push(FileLintResult {
            path: skipped.path,
            warnings,
        });
    }
    Ok(results)
}

/// Lint all `.yml`/`.yaml` files in a directory recursively.
///
/// Hidden directories are skipped, each real file is linted once, and links
/// that resolve outside `dir` are reported as [`LintRule::SkippedPath`]
/// instead of being read.
pub fn lint_yaml_directory(dir: &Path) -> crate::error::Result<Vec<FileLintResult>> {
    lint_directory_impl(
        dir,
        None,
        crate::walk::WalkOptions::default(),
        &RuleFileReader::YAML,
    )
}

/// [`lint_yaml_directory_with_config`] with the given walk options, such as
/// [`WalkOptions::follow_external_links`](crate::walk::WalkOptions::follow_external_links).
pub fn lint_yaml_directory_with_options(
    dir: &Path,
    config: &LintConfig,
    walk_options: crate::walk::WalkOptions<'_>,
) -> crate::error::Result<Vec<FileLintResult>> {
    let reader = RuleFileReader {
        accept: walk_options.accept,
        sniff: walk_options.sniff,
        ..RuleFileReader::YAML
    };
    lint_directory_impl(dir, Some(config), walk_options, &reader)
}

/// Lint a directory with `config`, `walk_options`, and `reader`.
///
/// The reader picks the files the walk reads and supplies the text to lint for
/// each, so a directory can mix Sigma YAML with another format a reader
/// understands. Its [`accept`](RuleFileReader::accept) and
/// [`sniff`](RuleFileReader::sniff) replace those of `walk_options`. Findings
/// on substituted text are mapped back to the file.
pub fn lint_yaml_directory_with_reader(
    dir: &Path,
    config: &LintConfig,
    walk_options: crate::walk::WalkOptions<'_>,
    reader: &RuleFileReader,
) -> crate::error::Result<Vec<FileLintResult>> {
    lint_directory_impl(dir, Some(config), walk_options, reader)
}

// =============================================================================
// Lint configuration & suppression
// =============================================================================

/// Configuration for lint rule suppression and severity overrides.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LintConfig {
    pub disabled_rules: HashSet<String>,
    pub severity_overrides: HashMap<String, Severity>,
    pub exclude_patterns: Vec<String>,
    /// Extra tag namespaces recognised in addition to the built-in set.
    pub tag_namespaces: Vec<String>,
    /// ADS enforcement configuration. `None` (the default) leaves the ADS
    /// presence checks off; an `ads:` block in the config enables them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ads: Option<AdsConfig>,
    /// Processing pipelines the `unresolved_placeholder` check applies: builtin
    /// names, or paths (resolved against the config file's directory when it
    /// was loaded from one). Empty turns the check off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pipelines: Vec<String>,
}

/// ADS (Alerting and Detection Strategy) enforcement configuration.
///
/// Present (`Some`) only when an `ads:` block appears in the layered lint
/// config; the ADS presence checks are off otherwise. When enabled, the checks
/// fire on detection rules whose `status` is in [`enforce_status`](Self::enforce_status)
/// and flag each missing [`required`](Self::required) section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdsConfig {
    /// Rule statuses that require ADS sections (lowercased).
    pub enforce_status: Vec<String>,
    /// The ADS section ids that are mandatory.
    pub required: Vec<String>,
    /// A single severity applied to every ADS finding, overriding the
    /// per-section default. `None` keeps the catalogue defaults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

impl Default for AdsConfig {
    fn default() -> Self {
        AdsConfig {
            enforce_status: vec!["stable".to_string()],
            required: AdsSection::all()
                .iter()
                .map(|s| s.id().to_string())
                .collect(),
            severity: None,
        }
    }
}

impl AdsConfig {
    /// Whether a rule with the given `status` string is in scope for ADS
    /// enforcement.
    pub fn enforces_status(&self, status: Option<&str>) -> bool {
        match status {
            Some(s) => self.enforce_status.iter().any(|e| e == s),
            None => false,
        }
    }

    /// Whether the section id is required.
    pub fn requires(&self, section_id: &str) -> bool {
        self.required.iter().any(|r| r == section_id)
    }
}

#[derive(Debug, Deserialize)]
struct RawLintConfig {
    #[serde(default)]
    disabled_rules: Vec<String>,
    #[serde(default)]
    severity_overrides: HashMap<String, String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    tag_namespaces: Vec<String>,
    #[serde(default)]
    ads: Option<RawAdsConfig>,
    #[serde(default)]
    pipelines: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawAdsConfig {
    #[serde(default)]
    enforce_status: Option<Vec<String>>,
    #[serde(default)]
    required: Option<Vec<String>>,
    #[serde(default)]
    severity: Option<String>,
}

/// Parse a lint severity wire string.
fn parse_severity(s: &str) -> Option<Severity> {
    match s {
        "error" => Some(Severity::Error),
        "warning" => Some(Severity::Warning),
        "info" => Some(Severity::Info),
        "hint" => Some(Severity::Hint),
        _ => None,
    }
}

/// Build a validated [`AdsConfig`] from its raw, deserialized form, layering
/// any provided fields over the defaults.
fn ads_config_from_raw(raw: RawAdsConfig) -> crate::error::Result<AdsConfig> {
    let mut config = AdsConfig::default();

    if let Some(statuses) = raw.enforce_status {
        const VALID_STATUSES: &[&str] = &[
            "stable",
            "test",
            "experimental",
            "deprecated",
            "unsupported",
        ];
        let mut normalised = Vec::with_capacity(statuses.len());
        for s in statuses {
            let lower = s.to_lowercase();
            if !VALID_STATUSES.contains(&lower.as_str()) {
                return Err(crate::error::SigmaParserError::InvalidRule(format!(
                    "invalid ads.enforce_status '{s}'; expected one of: {}",
                    VALID_STATUSES.join(", ")
                )));
            }
            normalised.push(lower);
        }
        dedup_preserving_order(&mut normalised);
        config.enforce_status = normalised;
    }

    if let Some(required) = raw.required {
        let mut ids = Vec::with_capacity(required.len());
        for id in required {
            let lower = id.to_lowercase();
            if AdsSection::from_id(&lower).is_none() {
                return Err(crate::error::SigmaParserError::InvalidRule(format!(
                    "invalid ads.required section '{id}'; expected one of: {}",
                    AdsSection::all()
                        .iter()
                        .map(|s| s.id())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            ids.push(lower);
        }
        dedup_preserving_order(&mut ids);
        config.required = ids;
    }

    if let Some(sev) = raw.severity {
        config.severity = Some(parse_severity(&sev).ok_or_else(|| {
            crate::error::SigmaParserError::InvalidRule(format!(
                "invalid ads.severity '{sev}'; expected error, warning, info, or hint"
            ))
        })?);
    }

    Ok(config)
}

/// Remove duplicate entries from a list while keeping the first occurrence of
/// each, so merged `exclude_patterns` / `tag_namespaces` stay stable and don't
/// repeat a value that appears in both the config file and a CLI flag.
fn dedup_preserving_order(items: &mut Vec<String>) {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert(item.clone()));
}

/// The filesystem holding `dir`, where the platform reports one.
fn device_of(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).ok().map(|metadata| metadata.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

impl LintConfig {
    pub fn load(path: &Path) -> crate::error::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let raw: RawLintConfig = yaml_serde::from_str(&content)?;

        let disabled_rules: HashSet<String> = raw.disabled_rules.into_iter().collect();
        let mut severity_overrides = HashMap::new();
        for (rule, sev_str) in &raw.severity_overrides {
            let sev = parse_severity(sev_str).ok_or_else(|| {
                crate::error::SigmaParserError::InvalidRule(format!(
                    "invalid severity '{sev_str}' for rule '{rule}' in lint config"
                ))
            })?;
            severity_overrides.insert(rule.clone(), sev);
        }

        let mut exclude_patterns = raw.exclude;
        dedup_preserving_order(&mut exclude_patterns);

        let mut tag_namespaces: Vec<String> = raw
            .tag_namespaces
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
        dedup_preserving_order(&mut tag_namespaces);

        let ads = raw.ads.map(ads_config_from_raw).transpose()?;

        let base = path.parent().unwrap_or_else(|| Path::new(""));
        let mut pipelines: Vec<String> = raw
            .pipelines
            .into_iter()
            .map(|entry| {
                let candidate = base.join(&entry);
                if Path::new(&entry).is_relative() && candidate.exists() {
                    candidate.to_string_lossy().into_owned()
                } else {
                    entry
                }
            })
            .collect();
        dedup_preserving_order(&mut pipelines);

        Ok(LintConfig {
            disabled_rules,
            severity_overrides,
            exclude_patterns,
            tag_namespaces,
            ads,
            pipelines,
        })
    }

    /// Find the nearest `.rsigma-lint.yml` (or `.rsigma-lint.yaml`) in
    /// `start_path` (a file's directory, or a directory) or an ancestor.
    ///
    /// A relative `start_path` is searched no higher than the working
    /// directory. The walk also ends after the user's home directory, and on
    /// Unix before it would cross into another filesystem, so a file in a
    /// shared directory above the home directory or a mount is not picked
    /// up. Callers that read files other accounts can write should check the
    /// owner of what this returns.
    pub fn find_in_ancestors(start_path: &Path) -> Option<std::path::PathBuf> {
        let dir = if start_path.is_file() {
            start_path.parent()?
        } else {
            start_path
        };
        let on_disk = |dir: &Path| {
            if dir.as_os_str().is_empty() {
                Path::new(".").to_path_buf()
            } else {
                dir.to_path_buf()
            }
        };
        let home = std::env::home_dir().and_then(|home| std::fs::canonicalize(home).ok());
        let device = device_of(&on_disk(dir));

        let mut current = dir;
        loop {
            let candidate = current.join(".rsigma-lint.yml");
            if candidate.is_file() {
                return Some(candidate);
            }
            let candidate_yaml = current.join(".rsigma-lint.yaml");
            if candidate_yaml.is_file() {
                return Some(candidate_yaml);
            }
            if home.is_some() && std::fs::canonicalize(on_disk(current)).ok() == home {
                return None;
            }
            current = current.parent()?;
            if device_of(&on_disk(current)) != device {
                return None;
            }
        }
    }

    pub fn merge(&mut self, other: &LintConfig) {
        self.disabled_rules
            .extend(other.disabled_rules.iter().cloned());
        for (rule, sev) in &other.severity_overrides {
            self.severity_overrides.insert(rule.clone(), *sev);
        }
        self.exclude_patterns
            .extend(other.exclude_patterns.iter().cloned());
        dedup_preserving_order(&mut self.exclude_patterns);
        self.tag_namespaces
            .extend(other.tag_namespaces.iter().cloned());
        dedup_preserving_order(&mut self.tag_namespaces);
        // A nearer-layer `ads:` block replaces the inherited one wholesale, so
        // a project can set its own ADS bar without merging stale section lists.
        if other.ads.is_some() {
            self.ads = other.ads.clone();
        }
        self.pipelines.extend(other.pipelines.iter().cloned());
        dedup_preserving_order(&mut self.pipelines);
    }

    pub fn is_disabled(&self, rule: &LintRule) -> bool {
        self.disabled_rules.contains(&rule.to_string())
    }

    pub fn build_exclude_set(&self) -> Option<globset::GlobSet> {
        if self.exclude_patterns.is_empty() {
            return None;
        }
        let mut builder = globset::GlobSetBuilder::new();
        for pat in &self.exclude_patterns {
            if let Ok(glob) = globset::GlobBuilder::new(pat)
                .literal_separator(false)
                .build()
            {
                builder.add(glob);
            }
        }
        builder.build().ok()
    }
}

// =============================================================================
// Inline suppression comments
// =============================================================================

#[derive(Debug, Clone, Default)]
pub struct InlineSuppressions {
    pub disable_all: bool,
    pub file_disabled: HashSet<String>,
    pub line_disabled: HashMap<u32, Option<HashSet<String>>>,
}

pub fn parse_inline_suppressions(text: &str) -> InlineSuppressions {
    let mut result = InlineSuppressions::default();

    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim();

        let comment = if let Some(pos) = find_yaml_comment(trimmed) {
            trimmed[pos + 1..].trim()
        } else {
            continue;
        };

        if let Some(rest) = comment.strip_prefix("rsigma-disable-next-line") {
            let rest = rest.trim();
            let next_line = (i + 1) as u32;
            if rest.is_empty() {
                result.line_disabled.insert(next_line, None);
            } else {
                let rules: HashSet<String> = rest
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !rules.is_empty() {
                    result
                        .line_disabled
                        .entry(next_line)
                        .and_modify(|existing| {
                            if let Some(existing_set) = existing {
                                existing_set.extend(rules.iter().cloned());
                            }
                        })
                        .or_insert(Some(rules));
                }
            }
        } else if let Some(rest) = comment.strip_prefix("rsigma-disable") {
            let rest = rest.trim();
            if rest.is_empty() {
                result.disable_all = true;
            } else {
                for rule in rest.split(',') {
                    let rule = rule.trim();
                    if !rule.is_empty() {
                        result.file_disabled.insert(rule.to_string());
                    }
                }
            }
        }
    }

    result
}

fn find_yaml_comment(line: &str) -> Option<usize> {
    let mut in_single = false;
    let mut in_double = false;
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return Some(i),
            _ => {}
        }
    }
    None
}

impl InlineSuppressions {
    pub fn is_suppressed(&self, warning: &LintWarning) -> bool {
        if self.disable_all {
            return true;
        }

        let rule_name = warning.rule.to_string();
        if self.file_disabled.contains(&rule_name) {
            return true;
        }

        if let Some(span) = &warning.span
            && let Some(line_rules) = self.line_disabled.get(&span.start_line)
        {
            return match line_rules {
                None => true,
                Some(rules) => rules.contains(&rule_name),
            };
        }

        false
    }
}

// =============================================================================
// Suppression filtering
// =============================================================================

pub fn apply_suppressions(
    warnings: Vec<LintWarning>,
    config: &LintConfig,
    inline: &InlineSuppressions,
) -> Vec<LintWarning> {
    warnings
        .into_iter()
        .filter(|w| !config.is_disabled(&w.rule))
        .filter(|w| !inline.is_suppressed(w))
        .map(|mut w| {
            let rule_name = w.rule.to_string();
            if let Some(sev) = config.severity_overrides.get(&rule_name) {
                w.severity = *sev;
            }
            w
        })
        .collect()
}

/// Give warnings produced outside this crate (such as the pipeline-aware
/// placeholder check in `rsigma-eval`) their source spans in `text`, then
/// apply `config` and the inline suppression comments in `text`, as the
/// built-in checks get.
pub fn finalize_external_warnings(
    text: &str,
    warnings: Vec<LintWarning>,
    config: &LintConfig,
) -> Vec<LintWarning> {
    let warnings = warnings
        .into_iter()
        .map(|mut w| {
            if w.span.is_none() {
                w.span = resolve_path_to_span(text, &w.path);
            }
            w
        })
        .collect();
    apply_suppressions(warnings, config, &parse_inline_suppressions(text))
}

pub fn lint_yaml_str_with_config(text: &str, config: &LintConfig) -> Vec<LintWarning> {
    let warnings = lint_yaml_str_ext(text, &config.tag_namespaces, config.ads.as_ref());
    let inline = parse_inline_suppressions(text);
    apply_suppressions(warnings, config, &inline)
}

pub fn lint_yaml_file_with_config(
    path: &Path,
    config: &LintConfig,
) -> crate::error::Result<FileLintResult> {
    let content = std::fs::read_to_string(path)?;
    let warnings = lint_yaml_str_with_config(&content, config);
    Ok(FileLintResult {
        path: path.to_path_buf(),
        warnings,
    })
}

/// Lint `text` with `config` and `reader`.
///
/// When the reader substitutes a lintable source for `text`, the findings are
/// mapped back through the source's remap function. No directory index is
/// built, like [`lint_yaml_str_with_config`]: cross-reference checks see only
/// the documents of this source.
pub fn lint_str_with_reader(
    text: &str,
    path: Option<&Path>,
    config: &LintConfig,
    reader: &RuleFileReader,
) -> Vec<LintWarning> {
    match (reader.lint_source)(path, text) {
        Some(Ok(source)) => {
            let mut index = RuleIndex::new(false);
            for document in &source.documents {
                index.add_text(document);
            }
            source.lint(Some(config), &index)
        }
        Some(Err(msg)) => vec![err(LintRule::IrDocumentError, msg, "/")],
        None => lint_yaml_str_with_config(text, config),
    }
}

/// Lint one file with `config` and `reader`, as [`lint_str_with_reader`] does
/// for its text.
pub fn lint_file_with_reader(
    path: &Path,
    config: &LintConfig,
    reader: &RuleFileReader,
) -> crate::error::Result<FileLintResult> {
    let content = std::fs::read_to_string(path)?;
    let warnings = lint_str_with_reader(&content, Some(path), config, reader);
    Ok(FileLintResult {
        path: path.to_path_buf(),
        warnings,
    })
}

pub fn lint_yaml_directory_with_config(
    dir: &Path,
    config: &LintConfig,
) -> crate::error::Result<Vec<FileLintResult>> {
    lint_directory_impl(
        dir,
        Some(config),
        crate::walk::WalkOptions::default(),
        &RuleFileReader::YAML,
    )
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lint_config_discovery_finds_a_config_shared_above_a_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let checkout = dir.path().join("checkout");
        let rules = checkout.join("rules");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(&rules).unwrap();
        let shared = dir.path().join(".rsigma-lint.yml");
        std::fs::write(&shared, "disabled_rules: []\n").unwrap();
        assert_eq!(LintConfig::find_in_ancestors(&rules), Some(shared));
        let own = checkout.join(".rsigma-lint.yaml");
        std::fs::write(&own, "disabled_rules: []\n").unwrap();
        assert_eq!(LintConfig::find_in_ancestors(&rules), Some(own));
    }

    fn yaml_value(yaml: &str) -> Value {
        yaml_serde::from_str(yaml).unwrap()
    }

    fn lint(yaml: &str) -> Vec<LintWarning> {
        lint_yaml_value(&yaml_value(yaml))
    }

    fn has_rule(warnings: &[LintWarning], rule: LintRule) -> bool {
        warnings.iter().any(|w| w.rule == rule)
    }

    fn has_no_rule(warnings: &[LintWarning], rule: LintRule) -> bool {
        !has_rule(warnings, rule)
    }

    #[test]
    fn valid_detection_rule_no_errors() {
        let w = lint(
            r#"
title: Test Rule
id: 929a690e-bef0-4204-a928-ef5e620d6fcc
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
level: medium
tags:
    - attack.execution
    - attack.t1059
"#,
        );
        let errors: Vec<_> = w.iter().filter(|w| w.severity == Severity::Error).collect();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn not_a_mapping() {
        let v: yaml_serde::Value = yaml_serde::from_str("- item1\n- item2").unwrap();
        let w = lint_yaml_value(&v);
        assert!(has_rule(&w, LintRule::NotAMapping));
    }

    #[test]
    fn lint_yaml_str_produces_spans() {
        let text = r#"title: Test
status: invalid_status
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: medium
"#;
        let warnings = lint_yaml_str(text);
        let invalid_status = warnings.iter().find(|w| w.rule == LintRule::InvalidStatus);
        assert!(invalid_status.is_some(), "expected InvalidStatus warning");
        let span = invalid_status.unwrap().span;
        assert!(span.is_some(), "expected span to be resolved");
        assert_eq!(span.unwrap().start_line, 1);
    }

    #[test]
    fn yaml_parse_error_uses_correct_rule() {
        let text = "title: [unclosed";
        let warnings = lint_yaml_str(text);
        assert!(has_rule(&warnings, LintRule::YamlParseError));
        assert!(has_no_rule(&warnings, LintRule::MissingTitle));
    }

    #[test]
    fn action_global_skipped() {
        let w = lint(
            r#"
action: global
title: Global Template
logsource:
    product: windows
"#,
        );
        assert!(w.is_empty());
    }

    #[test]
    fn action_reset_skipped() {
        let w = lint(
            r#"
action: reset
"#,
        );
        assert!(w.is_empty());
    }

    /// A rule that inherits `logsource` and a named selection from
    /// `action: global` must lint clean after merge (same as validate).
    #[test]
    fn lint_reports_unknown_collection_action() {
        let warnings = lint_yaml_str("action: glboal\ntitle: R\nlevel: low\n");
        assert!(
            has_rule(&warnings, LintRule::YamlParseError),
            "expected soft collection-action error: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.message.contains("Unknown collection action")),
            "{warnings:?}"
        );
    }

    #[test]
    fn lint_merges_action_global_logsource_and_selection() {
        let text = r#"
action: global
logsource:
    product: linux
detection:
    sel:
        field: value
---
title: Variant
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
detection:
    condition: sel
level: low
"#;
        let warnings = lint_yaml_str(text);
        assert!(
            has_no_rule(&warnings, LintRule::MissingLogsource),
            "unexpected missing_logsource: {warnings:?}"
        );
        assert!(
            has_no_rule(&warnings, LintRule::ConditionReferencesUnknown),
            "unexpected condition_references_unknown: {warnings:?}"
        );
        assert!(
            has_no_rule(&warnings, LintRule::EmptyDetection),
            "unexpected empty_detection: {warnings:?}"
        );
        let errors: Vec<_> = warnings
            .iter()
            .filter(|w| w.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn lint_merges_action_global_logsource_only() {
        let text = r#"
action: global
logsource:
    product: windows
---
title: Rule A
detection:
    selection:
        EventID: 1
    condition: selection
level: high
"#;
        let warnings = lint_yaml_str(text);
        assert!(
            has_no_rule(&warnings, LintRule::MissingLogsource),
            "{warnings:?}"
        );
    }

    #[test]
    fn lint_dedupes_inherited_invalid_status() {
        let text = r#"
action: global
status: expreimental
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Rule A
---
title: Rule B
"#;
        let warnings = lint_yaml_str(text);
        let status_errs: Vec<_> = warnings
            .iter()
            .filter(|w| w.rule == LintRule::InvalidStatus)
            .collect();
        assert_eq!(
            status_errs.len(),
            1,
            "inherited invalid_status should appear once: {warnings:?}"
        );
    }

    #[test]
    fn lint_keeps_spanless_findings_after_reset() {
        // After reset, two independent rules missing logsource share rule/path/
        // message but must not collapse when spans are unresolved.
        let text = r#"
action: global
logsource:
    product: windows
---
action: reset
---
title: Rule A
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Rule B
detection:
    selection:
        EventID: 2
    condition: selection
level: low
"#;
        let warnings = lint_yaml_str(text);
        let missing: Vec<_> = warnings
            .iter()
            .filter(|w| w.rule == LintRule::MissingLogsource)
            .collect();
        assert!(
            missing.len() >= 2,
            "independent post-reset missing_logsource must both remain: {warnings:?}"
        );
    }

    #[test]
    fn lint_keeps_independent_status_overrides_after_merge() {
        let text = r#"
action: global
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Rule A
status: expreimental
---
title: Rule B
status: expreimental
"#;
        let warnings = lint_yaml_str(text);
        let status_errs: Vec<_> = warnings
            .iter()
            .filter(|w| w.rule == LintRule::InvalidStatus)
            .collect();
        assert_eq!(
            status_errs.len(),
            2,
            "independent overrides must not collapse: {warnings:?}"
        );
        let lines: Vec<_> = status_errs
            .iter()
            .map(|w| w.span.expect("span").start_line)
            .collect();
        assert_ne!(lines[0], lines[1], "{status_errs:?}");
    }

    #[test]
    fn lint_merges_action_repeat_with_global() {
        let text = r#"
action: global
logsource:
    product: windows
---
title: First
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
action: repeat
title: Second
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
detection:
    selection:
        EventID: 2
    condition: selection
"#;
        let warnings = lint_yaml_str(text);
        assert!(
            has_no_rule(&warnings, LintRule::MissingLogsource),
            "{warnings:?}"
        );
        let errors: Vec<_> = warnings
            .iter()
            .filter(|w| w.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn lint_action_reset_clears_global_inheritance() {
        let text = r#"
action: global
logsource:
    product: windows
---
action: reset
---
title: After Reset
detection:
    selection:
        EventID: 1
    condition: selection
level: low
"#;
        let warnings = lint_yaml_str(text);
        assert!(
            has_rule(&warnings, LintRule::MissingLogsource),
            "expected missing_logsource after reset: {warnings:?}"
        );
    }

    #[test]
    fn lint_surfaces_merge_too_deep() {
        fn nest(depth: usize) -> String {
            let mut s = String::from("leaf: x\n");
            for i in (0..depth).rev() {
                s = format!("k{i}:\n{}", indent(&s, 2));
            }
            s
        }
        fn indent(text: &str, n: usize) -> String {
            let pad = " ".repeat(n);
            text.lines()
                .map(|line| format!("{pad}{line}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        let text = format!(
            "action: global\ntitle: Deep\n{}\n---\ntitle: Child\nid: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f\n{}\ndetection:\n    sel:\n        a: b\n    condition: sel\nlevel: low\n",
            nest(70),
            nest(70)
        );
        let warnings = lint_yaml_str(&text);
        assert!(
            has_rule(&warnings, LintRule::YamlParseError),
            "expected MergeTooDeep surfaced as yaml_parse_error: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.message.contains("maximum depth")),
            "{warnings:?}"
        );
    }

    #[test]
    fn lint_windash_budget_after_global_merge() {
        // Over-budget windash lives only on the global template; the following
        // document supplies title/condition. Lint must see the merge.
        let text = r#"
action: global
logsource:
    product: windows
detection:
    sel:
        CommandLine|windash|base64offset|contains:
            - '-a -b -c -d -e'
            - '-a -b'
---
title: Encoded
detection:
    condition: sel
level: low
"#;
        let warnings = lint_yaml_str(text);
        assert!(
            has_rule(&warnings, LintRule::WindashExpansionTooLarge),
            "expected windash budget error after merge: {warnings:?}"
        );
    }

    #[test]
    fn multi_doc_invalid_level_span_points_at_second_document() {
        let text = "\
title: Rule 1
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: medium
---
title: Rule 2
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: invalid_level
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidLevel)
            .expect("expected InvalidLevel");
        let span = finding.span.expect("expected span");
        // Second document's `level:` line (0-based), not Rule 1's `level: medium`.
        assert_eq!(span.start_line, 16, "{finding:?}");
        let ranges = crate::yaml_docs::document_line_ranges(text);
        assert!(
            span.start_line as usize >= ranges[1].0 && (span.start_line as usize) < ranges[1].1,
            "span {span:?} should lie in second document {ranges:?}"
        );
    }

    #[test]
    fn inherited_invalid_status_span_points_at_global() {
        let text = "\
action: global
status: expreimental
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Rule A
---
title: Rule B
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidStatus)
            .expect("expected InvalidStatus");
        let span = finding.span.expect("expected span");
        assert_eq!(span.start_line, 1, "{finding:?}");
        let ranges = crate::yaml_docs::document_line_ranges(text);
        assert!(
            span.start_line as usize >= ranges[0].0 && (span.start_line as usize) < ranges[0].1,
            "inherited status should point at the global document: {span:?} {ranges:?}"
        );
    }

    #[test]
    fn child_status_override_span_points_at_child() {
        let text = "\
action: global
status: test
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Child
status: expreimental
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidStatus)
            .expect("expected InvalidStatus");
        let span = finding.span.expect("expected span");
        assert_eq!(span.start_line, 11, "{finding:?}");
        let ranges = crate::yaml_docs::document_line_ranges(text);
        assert!(
            span.start_line as usize >= ranges[1].0 && (span.start_line as usize) < ranges[1].1,
            "override should point at the child document: {span:?} {ranges:?}"
        );
    }

    #[test]
    fn inherited_status_span_skips_sibling_override() {
        // Global has the typo; A overrides with a valid status; B inherits the
        // global value. B's finding must not land on A's status line.
        let text = "\
action: global
status: expreimental
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Rule A
status: stable
---
title: Rule B
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidStatus)
            .expect("expected InvalidStatus");
        let span = finding.span.expect("expected span");
        assert_eq!(span.start_line, 1, "{finding:?}");
        let ranges = crate::yaml_docs::document_line_ranges(text);
        assert!(
            span.start_line as usize >= ranges[0].0 && (span.start_line as usize) < ranges[0].1,
            "inherited status must point at the global, not sibling A: {span:?} {ranges:?}"
        );
    }

    #[test]
    fn repeat_after_mid_stream_global_status_span_points_at_global() {
        // Previous emit has no status; a later global introduces a typo; repeat
        // inherits it. Fallback must include the active global, not only previous.
        let text = "\
title: First
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
action: global
status: expreimental
---
action: repeat
title: Second
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidStatus)
            .expect("expected InvalidStatus");
        let span = finding
            .span
            .expect("expected span on the mid-stream global");
        let ranges = crate::yaml_docs::document_line_ranges(text);
        assert!(
            span.start_line as usize >= ranges[1].0 && (span.start_line as usize) < ranges[1].1,
            "repeat-inherited status must point at the global document: {span:?} {ranges:?}"
        );
    }

    #[test]
    fn repeat_span_walks_ancestor_global_before_newer_global() {
        // First has no status; an early global introduces a typo; a later global
        // is stable. The final repeat still merges the typo via previous, so the
        // span must hit the early global, not the stable one.
        let text = "\
title: First
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
action: global
status: expreimental
---
action: repeat
title: Repeat One
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
---
action: global
status: stable
---
action: repeat
title: Repeat Two
id: 8e0b1a6d-4c3b-5a2f-9d1e-0f9a8b7c6d5e
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidStatus)
            .expect("expected InvalidStatus from retained typo");
        let span = finding.span.expect("expected span");
        let ranges = crate::yaml_docs::document_line_ranges(text);
        assert!(
            span.start_line as usize >= ranges[1].0 && (span.start_line as usize) < ranges[1].1,
            "must point at the early typo global, not the later stable one: {span:?} {ranges:?}"
        );
    }

    #[test]
    fn repeat_status_span_prefers_override_before_valid_global() {
        // Global is valid; a child overrides with a typo; later repeats omit
        // status. Ancestry must hit the override before the stable global.
        let text = "\
action: global
status: stable
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Override
status: expreimental
---
action: repeat
title: Repeat One
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
---
action: repeat
title: Repeat Two
id: 8e0b1a6d-4c3b-5a2f-9d1e-0f9a8b7c6d5e
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidStatus)
            .expect("expected InvalidStatus");
        let span = finding.span.expect("expected span");
        let ranges = crate::yaml_docs::document_line_ranges(text);
        assert!(
            span.start_line as usize >= ranges[1].0 && (span.start_line as usize) < ranges[1].1,
            "repeat must attribute the typo to the override, not the global: {span:?} {ranges:?}"
        );
    }

    #[test]
    fn inherited_nested_path_uses_global_not_child_ancestor() {
        let text = "\
action: global
logsource:
    product: windows
detection:
    selection:
        EventID: 1
    condition: selection
level: low
---
title: Child
logsource:
    category: process_creation
";
        let ranges = crate::yaml_docs::document_line_ranges(text);
        let span = resolve_path_for_document(text, "/logsource/product", 1, &ranges, &[0])
            .expect("expected product span on global");
        assert_eq!(span.start_line, 2, "{span:?}");
        assert!(
            span.start_line as usize >= ranges[0].0 && (span.start_line as usize) < ranges[0].1,
            "product must resolve on the global document: {span:?} {ranges:?}"
        );
    }

    #[test]
    fn missing_condition_span_on_detection_for_suppression() {
        let text = "\
title: Test
logsource:
    category: test
# rsigma-disable-next-line missing_condition
detection:
    selection:
        EventID: 1
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::MissingCondition)
            .expect("expected MissingCondition");
        let span = finding.span.expect("missing leaf should still anchor at detection:");
        assert_eq!(span.start_line, 4, "{finding:?}");
    }

    #[test]
    fn invalid_level_span_when_splitter_exceeds_stream_count() {
        let text = "---\na: 1\n...\n...\n---\ntitle: Rule\nlogsource:\n    category: test\ndetection:\n    selection:\n        x: 1\n    condition: selection\nlevel: invalid_level\n";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::InvalidLevel)
            .expect("expected InvalidLevel");
        assert!(
            finding.span.is_some(),
            "whole-file fallback should still resolve level: {finding:?}"
        );
    }

    #[test]
    fn soft_collection_action_error_has_span() {
        let text = "\
action: global
title: Base
logsource:
    category: test
detection:
    selection:
        x: 1
    condition: selection
---
action: glboal
title: Typo
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| {
                w.rule == LintRule::YamlParseError
                    && w.message.contains("Unknown collection action: glboal")
            })
            .expect("expected soft collection error");
        assert!(
            finding.span.is_some(),
            "soft error should pin the broken document: {finding:?}"
        );
    }

    #[test]
    fn filter_has_level_inherited_from_global_has_no_remove_fix() {
        let text = "\
action: global
title: Base
logsource:
    category: test
detection:
    selection:
        x: 1
    condition: selection
level: high
---
title: Filter
filter:
    selection:
        y: 1
    condition: selection
";
        let warnings = lint_yaml_str(text);
        let finding = warnings
            .iter()
            .find(|w| w.rule == LintRule::FilterHasLevel)
            .expect("expected FilterHasLevel");
        assert!(
            finding.fix.is_none(),
            "Remove on inherited level in global template must not offer a fix: {finding:?}"
        );
    }

    #[test]
    fn resolve_path_to_span_root() {
        let text = "title: Test\nstatus: test\n";
        let span = resolve_path_to_span(text, "/");
        assert!(span.is_some());
        assert_eq!(span.unwrap().start_line, 0);
    }

    #[test]
    fn resolve_path_to_span_top_level_key() {
        let text = "title: Test\nstatus: test\nlevel: high\n";
        let span = resolve_path_to_span(text, "/status");
        assert!(span.is_some());
        assert_eq!(span.unwrap().start_line, 1);
    }

    #[test]
    fn resolve_path_to_span_nested_key() {
        let text = "title: Test\nlogsource:\n    category: test\n    product: windows\n";
        let span = resolve_path_to_span(text, "/logsource/product");
        assert!(span.is_some());
        assert_eq!(span.unwrap().start_line, 3);
    }

    #[test]
    fn resolve_path_to_span_missing_key() {
        let text = "title: Test\nstatus: test\n";
        let span = resolve_path_to_span(text, "/nonexistent");
        assert!(span.is_none());
    }

    #[test]
    fn resolve_path_to_span_partial_nested_path_is_a_miss() {
        // Child has logsource.category but not product; ancestor match must
        // not count as success for /logsource/product.
        let text = "title: Test\nlogsource:\n    category: test\n";
        assert!(resolve_path_to_span(text, "/logsource/product").is_none());
        assert_eq!(
            resolve_path_to_span(text, "/logsource/category")
                .unwrap()
                .start_line,
            2
        );
    }

    #[test]
    fn resolve_path_to_span_quoted_key() {
        let text = "title: Test\n\"status\": test\n";
        let span = resolve_path_to_span(text, "/status").expect("quoted status key");
        assert_eq!(span.start_line, 1);
        let text = "title: Test\n'status': test\n";
        let span = resolve_path_to_span(text, "/status").expect("single-quoted status key");
        assert_eq!(span.start_line, 1);
    }

    #[test]
    fn multi_doc_yaml_lints_all_documents() {
        let text = r#"title: Rule 1
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: medium
---
title: Rule 2
status: bad_status
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: medium
"#;
        let warnings = lint_yaml_str(text);
        assert!(has_rule(&warnings, LintRule::InvalidStatus));
    }

    #[test]
    fn severity_display() {
        assert_eq!(format!("{}", Severity::Error), "error");
        assert_eq!(format!("{}", Severity::Warning), "warning");
        assert_eq!(format!("{}", Severity::Info), "info");
        assert_eq!(format!("{}", Severity::Hint), "hint");
    }

    #[test]
    fn file_lint_result_has_errors() {
        let result = FileLintResult {
            path: std::path::PathBuf::from("test.yml"),
            warnings: vec![
                warning(LintRule::TitleTooLong, "too long", "/title"),
                err(
                    LintRule::MissingCondition,
                    "missing",
                    "/detection/condition",
                ),
            ],
        };
        assert!(result.has_errors());
        assert_eq!(result.error_count(), 1);
        assert_eq!(result.warning_count(), 1);
    }

    #[test]
    fn file_lint_result_no_errors() {
        let result = FileLintResult {
            path: std::path::PathBuf::from("test.yml"),
            warnings: vec![warning(LintRule::TitleTooLong, "too long", "/title")],
        };
        assert!(!result.has_errors());
        assert_eq!(result.error_count(), 0);
        assert_eq!(result.warning_count(), 1);
    }

    #[test]
    fn file_lint_result_empty() {
        let result = FileLintResult {
            path: std::path::PathBuf::from("test.yml"),
            warnings: vec![],
        };
        assert!(!result.has_errors());
        assert_eq!(result.error_count(), 0);
        assert_eq!(result.warning_count(), 0);
    }

    #[test]
    fn lint_warning_display() {
        let w = err(
            LintRule::MissingTitle,
            "missing required field 'title'",
            "/title",
        );
        let display = format!("{w}");
        assert!(display.contains("error"));
        assert!(display.contains("missing_title"));
        assert!(display.contains("/title"));
    }

    #[test]
    fn file_lint_result_info_count() {
        let result = FileLintResult {
            path: std::path::PathBuf::from("test.yml"),
            warnings: vec![
                info(LintRule::MissingDescription, "missing desc", "/description"),
                info(LintRule::MissingAuthor, "missing author", "/author"),
                warning(LintRule::TitleTooLong, "too long", "/title"),
            ],
        };
        assert_eq!(result.info_count(), 2);
        assert_eq!(result.warning_count(), 1);
        assert_eq!(result.error_count(), 0);
        assert!(!result.has_errors());
    }

    #[test]
    fn parse_inline_disable_all() {
        let text = "# rsigma-disable\ntitle: Test\n";
        let sup = parse_inline_suppressions(text);
        assert!(sup.disable_all);
    }

    #[test]
    fn parse_inline_disable_specific_rules() {
        let text = "# rsigma-disable missing_description, missing_author\ntitle: Test\n";
        let sup = parse_inline_suppressions(text);
        assert!(!sup.disable_all);
        assert!(sup.file_disabled.contains("missing_description"));
        assert!(sup.file_disabled.contains("missing_author"));
    }

    #[test]
    fn parse_inline_disable_next_line_all() {
        let text = "# rsigma-disable-next-line\ntitle: Test\n";
        let sup = parse_inline_suppressions(text);
        assert!(!sup.disable_all);
        assert!(sup.line_disabled.contains_key(&1));
        assert!(sup.line_disabled[&1].is_none());
    }

    #[test]
    fn parse_inline_disable_next_line_specific() {
        let text = "title: Test\n# rsigma-disable-next-line missing_level\nlevel: medium\n";
        let sup = parse_inline_suppressions(text);
        assert!(sup.line_disabled.contains_key(&2));
        let rules = sup.line_disabled[&2].as_ref().unwrap();
        assert!(rules.contains("missing_level"));
    }

    #[test]
    fn parse_inline_no_comments() {
        let text = "title: Test\nstatus: test\n";
        let sup = parse_inline_suppressions(text);
        assert!(!sup.disable_all);
        assert!(sup.file_disabled.is_empty());
        assert!(sup.line_disabled.is_empty());
    }

    #[test]
    fn parse_inline_comment_in_quoted_string() {
        let text = "description: 'no # rsigma-disable here'\ntitle: Test\n";
        let sup = parse_inline_suppressions(text);
        assert!(!sup.disable_all);
        assert!(sup.file_disabled.is_empty());
    }

    #[test]
    fn apply_suppressions_disables_rule() {
        let warnings = vec![
            info(LintRule::MissingDescription, "desc", "/description"),
            info(LintRule::MissingAuthor, "author", "/author"),
            warning(LintRule::TitleTooLong, "title", "/title"),
        ];
        let mut config = LintConfig::default();
        config
            .disabled_rules
            .insert("missing_description".to_string());
        let inline = InlineSuppressions::default();

        let result = apply_suppressions(warnings, &config, &inline);
        assert_eq!(result.len(), 2);
        assert!(
            result
                .iter()
                .all(|w| w.rule != LintRule::MissingDescription)
        );
    }

    #[test]
    fn apply_suppressions_severity_override() {
        let warnings = vec![warning(LintRule::TitleTooLong, "title too long", "/title")];
        let mut config = LintConfig::default();
        config
            .severity_overrides
            .insert("title_too_long".to_string(), Severity::Info);
        let inline = InlineSuppressions::default();

        let result = apply_suppressions(warnings, &config, &inline);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].severity, Severity::Info);
    }

    #[test]
    fn apply_suppressions_inline_file_disable() {
        let warnings = vec![
            info(LintRule::MissingDescription, "desc", "/description"),
            info(LintRule::MissingAuthor, "author", "/author"),
        ];
        let config = LintConfig::default();
        let mut inline = InlineSuppressions::default();
        inline.file_disabled.insert("missing_author".to_string());

        let result = apply_suppressions(warnings, &config, &inline);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].rule, LintRule::MissingDescription);
    }

    #[test]
    fn apply_suppressions_inline_disable_all() {
        let warnings = vec![
            err(LintRule::MissingTitle, "title", "/title"),
            warning(LintRule::TitleTooLong, "long", "/title"),
        ];
        let config = LintConfig::default();
        let inline = InlineSuppressions {
            disable_all: true,
            ..Default::default()
        };

        let result = apply_suppressions(warnings, &config, &inline);
        assert!(result.is_empty());
    }

    #[test]
    fn apply_suppressions_inline_next_line() {
        let mut w1 = warning(LintRule::TitleTooLong, "long", "/title");
        w1.span = Some(Span {
            start_line: 5,
            start_col: 0,
            end_line: 5,
            end_col: 10,
        });
        let mut w2 = err(LintRule::InvalidStatus, "bad", "/status");
        w2.span = Some(Span {
            start_line: 6,
            start_col: 0,
            end_line: 6,
            end_col: 10,
        });

        let config = LintConfig::default();
        let mut inline = InlineSuppressions::default();
        inline.line_disabled.insert(5, None);

        let result = apply_suppressions(vec![w1, w2], &config, &inline);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].rule, LintRule::InvalidStatus);
    }

    #[test]
    fn lint_with_config_disables_rules() {
        let text = r#"title: Test
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: medium
"#;
        let mut config = LintConfig::default();
        config
            .disabled_rules
            .insert("missing_description".to_string());
        config.disabled_rules.insert("missing_author".to_string());

        let warnings = lint_yaml_str_with_config(text, &config);
        assert!(
            !warnings
                .iter()
                .any(|w| w.rule == LintRule::MissingDescription)
        );
        assert!(!warnings.iter().any(|w| w.rule == LintRule::MissingAuthor));
    }

    #[test]
    fn lint_with_inline_disable_next_line() {
        let text = r#"title: Test
# rsigma-disable-next-line missing_level
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"#;
        let config = LintConfig::default();
        let warnings = lint_yaml_str_with_config(text, &config);
        assert!(warnings.iter().any(|w| w.rule == LintRule::MissingLevel));
    }

    #[test]
    fn lint_with_inline_file_disable() {
        let text = r#"# rsigma-disable missing_description, missing_author
title: Test
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: medium
"#;
        let config = LintConfig::default();
        let warnings = lint_yaml_str_with_config(text, &config);
        assert!(
            !warnings
                .iter()
                .any(|w| w.rule == LintRule::MissingDescription)
        );
        assert!(!warnings.iter().any(|w| w.rule == LintRule::MissingAuthor));
    }

    #[test]
    fn lint_with_inline_disable_all() {
        let text = r#"# rsigma-disable
title: Test
status: invalid_status
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
"#;
        let config = LintConfig::default();
        let warnings = lint_yaml_str_with_config(text, &config);
        assert!(warnings.is_empty());
    }

    #[test]
    fn lint_config_merge() {
        let mut base = LintConfig::default();
        base.disabled_rules.insert("rule_a".to_string());
        base.severity_overrides
            .insert("rule_b".to_string(), Severity::Info);

        let other = LintConfig {
            disabled_rules: ["rule_c".to_string()].into_iter().collect(),
            severity_overrides: [("rule_d".to_string(), Severity::Hint)]
                .into_iter()
                .collect(),
            exclude_patterns: vec!["test/**".to_string()],
            tag_namespaces: vec!["myns".to_string()],
            ads: None,
            pipelines: vec!["p.yml".to_string()],
        };

        base.merge(&other);
        assert!(base.disabled_rules.contains("rule_a"));
        assert!(base.disabled_rules.contains("rule_c"));
        assert_eq!(base.severity_overrides.get("rule_b"), Some(&Severity::Info));
        assert_eq!(base.severity_overrides.get("rule_d"), Some(&Severity::Hint));
        assert_eq!(base.exclude_patterns, vec!["test/**".to_string()]);
        assert!(base.tag_namespaces.contains(&"myns".to_string()));
    }

    #[test]
    fn lint_config_merge_dedups_lists() {
        let mut base = LintConfig {
            exclude_patterns: vec!["config/**".to_string(), "shared/**".to_string()],
            tag_namespaces: vec!["myorg".to_string(), "shared".to_string()],
            ..Default::default()
        };
        let other = LintConfig {
            // "shared/**" and "shared" overlap with base on purpose.
            exclude_patterns: vec!["shared/**".to_string(), "extra/**".to_string()],
            tag_namespaces: vec!["shared".to_string(), "internal".to_string()],
            ..Default::default()
        };

        base.merge(&other);

        assert_eq!(
            base.exclude_patterns,
            vec![
                "config/**".to_string(),
                "shared/**".to_string(),
                "extra/**".to_string()
            ]
        );
        assert_eq!(
            base.tag_namespaces,
            vec![
                "myorg".to_string(),
                "shared".to_string(),
                "internal".to_string()
            ]
        );
    }

    #[test]
    fn lint_config_load_dedups_and_normalises() {
        let yaml = r#"
exclude:
  - "config/**"
  - "config/**"
tag_namespaces:
  - MyOrg
  - myorg
  - internal
"#;
        let mut tmp = tempfile::NamedTempFile::with_suffix(".yml").unwrap();
        std::io::Write::write_all(&mut tmp, yaml.as_bytes()).unwrap();
        let config = LintConfig::load(tmp.path()).unwrap();

        assert_eq!(config.exclude_patterns, vec!["config/**".to_string()]);
        // "MyOrg" lowercases to "myorg" and then collapses with the duplicate.
        assert_eq!(
            config.tag_namespaces,
            vec!["myorg".to_string(), "internal".to_string()]
        );
    }

    #[test]
    fn lint_config_is_disabled() {
        let mut config = LintConfig::default();
        config.disabled_rules.insert("missing_title".to_string());
        assert!(config.is_disabled(&LintRule::MissingTitle));
        assert!(!config.is_disabled(&LintRule::EmptyTitle));
    }

    #[test]
    fn find_yaml_comment_basic() {
        assert_eq!(find_yaml_comment("# comment"), Some(0));
        assert_eq!(find_yaml_comment("key: value # comment"), Some(11));
        assert_eq!(find_yaml_comment("key: 'value # not comment'"), None);
        assert_eq!(find_yaml_comment("key: \"value # not comment\""), None);
        assert_eq!(find_yaml_comment("key: value"), None);
    }

    #[test]
    fn no_fix_for_unfixable_rule() {
        let w = lint(
            r#"
title: Test
logsource:
    category: test
"#,
        );
        assert!(has_rule(&w, LintRule::MissingDetection));
        let fix = w
            .iter()
            .find(|w| w.rule == LintRule::MissingDetection)
            .and_then(|w| w.fix.as_ref());
        assert!(fix.is_none());
    }

    #[test]
    fn lint_config_exclude_from_yaml() {
        let yaml = r#"
disabled_rules:
  - missing_description
exclude:
  - "config/**"
  - "**/unsupported/**"
"#;
        let tmp = std::env::temp_dir().join("rsigma_test_exclude.yml");
        std::fs::write(&tmp, yaml).unwrap();
        let config = LintConfig::load(&tmp).unwrap();
        std::fs::remove_file(&tmp).ok();

        assert!(config.disabled_rules.contains("missing_description"));
        assert_eq!(config.exclude_patterns.len(), 2);
        assert_eq!(config.exclude_patterns[0], "config/**");
        assert_eq!(config.exclude_patterns[1], "**/unsupported/**");
    }

    #[test]
    fn lint_config_build_exclude_set_empty() {
        let config = LintConfig::default();
        assert!(config.build_exclude_set().is_none());
    }

    #[test]
    fn lint_config_build_exclude_set_matches() {
        let config = LintConfig {
            exclude_patterns: vec!["config/**".to_string()],
            ..Default::default()
        };
        let gs = config.build_exclude_set().expect("should build");
        assert!(gs.is_match("config/data_mapping/foo.yaml"));
        assert!(gs.is_match("config/nested/deep/bar.yml"));
        assert!(!gs.is_match("rules/windows/test.yml"));
    }

    #[test]
    fn cross_ref_version_mismatch_within_file() {
        // A correlation (major 3) referencing a base rule (major 2) by name, in
        // the same file, flags the mismatch. unknown_rule_reference does NOT
        // fire for a single file (the index is not complete).
        let yaml = r#"
title: Base Rule
name: base_rule
sigma-version: 2
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Brute Force
sigma-version: 3
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - SourceIP
    timespan: 5m
    condition:
        gte: 10
"#;
        let w = lint_yaml_str(yaml);
        assert!(has_rule(&w, LintRule::SigmaVersionMismatch));
        assert!(has_no_rule(&w, LintRule::UnknownRuleReference));
    }

    #[test]
    fn cross_ref_matching_version_no_mismatch() {
        let yaml = r#"
title: Base Rule
name: base_rule
sigma-version: 3
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Brute Force
sigma-version: 3
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - SourceIP
    timespan: 5m
    condition:
        gte: 10
"#;
        assert!(has_no_rule(
            &lint_yaml_str(yaml),
            LintRule::SigmaVersionMismatch
        ));
    }

    #[test]
    fn filter_reference_by_title_is_deprecated() {
        let yaml = r#"
title: Base Rule
id: 00000000-0000-4000-8000-000000000001
name: base_rule
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Filter by Title
logsource:
    category: test
filter:
    rules: [Base Rule]
    selection:
        User: admin
    condition: not selection
"#;
        assert!(has_rule(
            &lint_yaml_str(yaml),
            LintRule::FilterReferenceByTitle
        ));
    }

    #[test]
    fn filter_reference_by_name_is_not_deprecated() {
        let yaml = r#"
title: Base Rule
name: base_rule
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Filter by Name
logsource:
    category: test
filter:
    rules: [base_rule]
    selection:
        User: admin
    condition: not selection
"#;
        assert!(has_no_rule(
            &lint_yaml_str(yaml),
            LintRule::FilterReferenceByTitle
        ));
    }

    #[test]
    fn filter_reference_by_name_wins_over_another_rules_title() {
        let yaml = r#"
title: Stable Target
name: target
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: target
logsource:
    category: test
detection:
    selection:
        EventID: 2
    condition: selection
---
title: Filter by Name
logsource:
    category: test
filter:
    rules: [target]
    selection:
        User: admin
    condition: not selection
"#;
        assert!(has_no_rule(
            &lint_yaml_str(yaml),
            LintRule::FilterReferenceByTitle
        ));
    }

    #[test]
    fn filter_reference_ignores_correlation_identities() {
        let yaml = r#"
title: brute_force
logsource:
    category: test
detection:
    selection:
        EventID: 4625
    condition: selection
---
title: Brute Force Correlation
name: brute_force
correlation:
    type: event_count
    rules: [brute_force]
    group-by: [User]
    timespan: 5m
    condition:
        gte: 10
---
title: Filter Brute Force
logsource:
    category: test
filter:
    rules: [brute_force]
    selection:
        User: admin
    condition: not selection
"#;
        let warnings = lint_yaml_str(yaml);
        let filter_title_refs = warnings
            .iter()
            .filter(|w| w.rule == LintRule::FilterReferenceByTitle)
            .count();
        assert_eq!(filter_title_refs, 1);
    }

    #[test]
    fn cross_ref_unknown_only_with_complete_index() {
        let yaml = r#"
title: Brute Force
correlation:
    type: event_count
    rules:
        - nonexistent_rule
    group-by:
        - SourceIP
    timespan: 5m
    condition:
        gte: 10
"#;
        // Single file: the referenced rule may live elsewhere, so it is out of
        // scope and unknown_rule_reference must not fire.
        assert!(has_no_rule(
            &lint_yaml_str(yaml),
            LintRule::UnknownRuleReference
        ));

        // Directory: the index is complete, so the missing reference is flagged.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("corr.yml"), yaml).unwrap();
        let results = lint_yaml_directory(tmp.path()).unwrap();
        assert!(
            results
                .iter()
                .flat_map(|r| &r.warnings)
                .any(|w| w.rule == LintRule::UnknownRuleReference)
        );
    }

    #[test]
    fn cross_ref_resolves_across_files() {
        // Base rule in one file, correlation in another: the directory index
        // resolves the reference and flags the major mismatch across files.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("base.yml"),
            r#"
title: Base Rule
name: base_rule
sigma-version: 2
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("corr.yml"),
            r#"
title: Brute Force
sigma-version: 3
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - SourceIP
    timespan: 5m
    condition:
        gte: 10
"#,
        )
        .unwrap();
        let results = lint_yaml_directory(tmp.path()).unwrap();
        let all: Vec<_> = results.iter().flat_map(|r| &r.warnings).collect();
        assert!(all.iter().any(|w| w.rule == LintRule::SigmaVersionMismatch));
        assert!(!all.iter().any(|w| w.rule == LintRule::UnknownRuleReference));
    }

    /// A detection `det`, a child correlation grouping by `child_group_by`, and
    /// a parent correlation with the given body.
    fn chained_yaml(child_group_by: &str, parent: &str) -> String {
        format!(
            r#"
title: Transfer
id: det
logsource:
    category: test
detection:
    selection:
        action: transfer
    condition: selection
---
title: Child
id: child
correlation:
    type: event_count
    rules: [det]
    group-by: {child_group_by}
    timespan: 5m
    condition:
        gte: 1
---
title: Parent
{parent}
"#
        )
    }

    fn chained_findings(text: &str) -> Vec<LintWarning> {
        lint_yaml_str(text)
            .into_iter()
            .filter(|w| w.rule == LintRule::ChainedCorrelationFieldMissing)
            .collect()
    }

    #[test]
    fn chained_value_parent_needs_its_condition_field_on_the_child() {
        let text = chained_yaml(
            "[User]",
            "correlation:
    type: value_count
    rules: [child]
    group-by: [User]
    timespan: 5m
    condition:
        field: SourceIp
        gte: 3",
        );
        let findings = chained_findings(&text);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::Error);
        assert_eq!(findings[0].path, "/correlation/condition/field");
        assert!(findings[0].message.contains("'SourceIp'"), "{findings:?}");
        assert!(findings[0].span.is_some());

        let fixed = text.replace(
            "group-by: [User]\n    timespan: 5m\n    condition:\n        gte: 1",
            "group-by: [User, SourceIp]\n    timespan: 5m\n    condition:\n        gte: 1",
        );
        assert!(chained_findings(&fixed).is_empty());
    }

    #[test]
    fn chained_parent_group_by_resolves_aliases_for_the_child() {
        let missing = chained_yaml(
            "[User]",
            "correlation:
    type: event_count
    rules: [child]
    group-by: [Host]
    timespan: 5m
    condition:
        gte: 2",
        );
        let findings = chained_findings(&missing);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].path, "/correlation/group-by");

        let aliased = chained_yaml(
            "[User]",
            "correlation:
    type: event_count
    rules: [child]
    aliases:
        account:
            child: User
    group-by: [account]
    timespan: 5m
    condition:
        gte: 2",
        );
        assert!(chained_findings(&aliased).is_empty());
    }

    #[test]
    fn non_value_parent_ignores_condition_fields_and_detection_refs() {
        let over_detection = chained_yaml(
            "[User]",
            "correlation:
    type: value_count
    rules: [det]
    group-by: [User]
    timespan: 5m
    condition:
        field: SourceIp
        gte: 3",
        );
        assert!(chained_findings(&over_detection).is_empty());
    }

    #[test]
    fn chained_fields_resolve_across_files() {
        let tmp = tempfile::tempdir().unwrap();
        let text = chained_yaml(
            "[User]",
            "correlation:
    type: value_sum
    rules: [child]
    group-by: [User]
    timespan: 5m
    condition:
        field: Bytes
        gte: 1000",
        );
        let (child, parent) = text.split_once("---\ntitle: Parent").unwrap();
        std::fs::write(tmp.path().join("child.yml"), child).unwrap();
        std::fs::write(
            tmp.path().join("parent.yml"),
            format!("title: Parent{parent}"),
        )
        .unwrap();
        let results = lint_yaml_directory(tmp.path()).unwrap();
        let findings: Vec<_> = results
            .iter()
            .flat_map(|r| &r.warnings)
            .filter(|w| w.rule == LintRule::ChainedCorrelationFieldMissing)
            .collect();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("'Bytes'"));
    }

    #[test]
    fn lint_directory_with_excludes() {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("rules");
        let config_dir = tmp.path().join("config");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();

        std::fs::write(
            rules_dir.join("good.yml"),
            r#"
title: Good Rule
logsource:
    category: test
detection:
    sel:
        field: value
    condition: sel
level: medium
"#,
        )
        .unwrap();

        std::fs::write(
            config_dir.join("mapping.yaml"),
            r#"
Title: Logon
Channel: Security
EventID: 4624
"#,
        )
        .unwrap();

        let no_exclude = LintConfig::default();
        let results = lint_yaml_directory_with_config(tmp.path(), &no_exclude).unwrap();
        let config_warnings: Vec<_> = results
            .iter()
            .filter(|r| r.path.to_string_lossy().contains("config"))
            .flat_map(|r| &r.warnings)
            .collect();
        assert!(
            !config_warnings.is_empty(),
            "config file should produce warnings without excludes"
        );

        let with_exclude = LintConfig {
            exclude_patterns: vec!["config/**".to_string()],
            ..Default::default()
        };
        let results = lint_yaml_directory_with_config(tmp.path(), &with_exclude).unwrap();
        let config_results: Vec<_> = results
            .iter()
            .filter(|r| r.path.to_string_lossy().contains("config"))
            .collect();
        assert!(config_results.is_empty(), "config file should be excluded");

        let rule_results: Vec<_> = results
            .iter()
            .filter(|r| r.path.to_string_lossy().contains("good.yml"))
            .collect();
        assert_eq!(rule_results.len(), 1);
    }

    #[test]
    fn all_lint_keys_are_cached() {
        const ALL_LINT_KEYS: &[&str] = &[
            "action",
            "author",
            "condition",
            "correlation",
            "date",
            "description",
            "detection",
            "field",
            "filter",
            "generate",
            "group-by",
            "id",
            "level",
            "logsource",
            "modified",
            "name",
            "rules",
            "selection",
            "status",
            "tags",
            "taxonomy",
            "timeframe",
            "timespan",
            "title",
            "type",
        ];
        for key_str in ALL_LINT_KEYS {
            assert!(KEY_CACHE.contains_key(key_str), "key not cached: {key_str}");
        }
    }

    #[test]
    fn extra_tag_namespace_suppresses_warning() {
        let text = r#"title: Test
logsource:
    category: test
detection:
    selection:
        field: value
    condition: selection
level: medium
tags:
    - myorg.custom_tag
"#;
        // Without extra namespaces, unknown_tag_namespace fires.
        let warnings = lint_yaml_str(text);
        assert!(has_rule(&warnings, LintRule::UnknownTagNamespace));

        // With "myorg" added, the warning is gone.
        let config = LintConfig {
            tag_namespaces: vec!["myorg".to_string()],
            ..Default::default()
        };
        let warnings = lint_yaml_str_with_config(text, &config);
        assert!(has_no_rule(&warnings, LintRule::UnknownTagNamespace));
    }

    #[test]
    fn extra_tag_namespace_from_config_file() {
        let yaml = r#"
tag_namespaces:
  - myorg
  - internal
"#;
        let mut tmp = tempfile::NamedTempFile::with_suffix(".yml").unwrap();
        std::io::Write::write_all(&mut tmp, yaml.as_bytes()).unwrap();
        let config = LintConfig::load(tmp.path()).unwrap();

        assert!(config.tag_namespaces.contains(&"myorg".to_string()));
        assert!(config.tag_namespaces.contains(&"internal".to_string()));
    }
}
