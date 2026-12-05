//! Unified result type for rule evaluation and correlation.
//!
//! `EvaluationResult` is the single output type produced by both detection
//! and correlation. Fields shared across kinds (rule metadata, custom
//! attributes, optional enrichments) live in [`RuleHeader`]; kind-specific
//! fields live in [`ResultBody`]. Both are merged into one flat top-level
//! JSON object via `#[serde(flatten)]` on the struct and `#[serde(untagged)]`
//! on the body enum.
//!
//! Downstream JSON consumers distinguish detection from correlation by the
//! presence of `correlation_type` (correlation-only) and `matched_fields`
//! (detection-only). The field set, values, and `skip_serializing_if`
//! behavior match the pre-unification `MatchResult` / `CorrelationResult`
//! layout; the only visible difference is that a non-empty
//! `custom_attributes` map is now emitted between header and body fields
//! rather than at the end of the line, which is invisible to compliant
//! JSON consumers (objects are unordered per spec). The wire-shape golden
//! tests under `crates/rsigma-eval/tests/wire_shape_golden.rs` pin the
//! new ordering for both kinds.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use rsigma_parser::{CorrelationType, Level};
use serde::Serialize;

use crate::correlation::EventRef;
use crate::tenant::TenantId;

/// A single evaluation result.
///
/// Wraps a detection match ([`ResultBody::Detection`]) or a correlation
/// firing ([`ResultBody::Correlation`]) behind one shared [`RuleHeader`].
/// Serialize emits a single flat JSON object combining header and body
/// fields.
#[derive(Debug, Clone, Serialize)]
pub struct EvaluationResult {
    #[serde(flatten)]
    pub header: RuleHeader,
    #[serde(flatten)]
    pub body: ResultBody,
    /// Enrichers that were not called for this result, by enricher id, each
    /// with why: `skipped` (its circuit breaker was open) or `shed` (it got
    /// no capacity in time). Written by downstream middleware; empty for
    /// engine-emitted results and skipped on serialize when empty.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub enrichment_status: BTreeMap<String, &'static str>,
    /// SHA-256 of the result's header and body, taken by downstream
    /// middleware once enrichment has finished and before anything strips
    /// the event, for a result whose `enrichment_status` is not empty.
    /// `None` for engine-emitted results; never serialized.
    #[serde(skip)]
    pub identity_digest: Option<[u8; 32]>,
}

impl EvaluationResult {
    /// True when this result was produced by detection rule matching.
    pub fn is_detection(&self) -> bool {
        matches!(self.body, ResultBody::Detection(_))
    }

    /// True when this result was produced by a correlation firing.
    pub fn is_correlation(&self) -> bool {
        matches!(self.body, ResultBody::Correlation(_))
    }

    /// Read the detection-specific body, if this result is a detection.
    pub fn as_detection(&self) -> Option<&DetectionBody> {
        match &self.body {
            ResultBody::Detection(d) => Some(d),
            ResultBody::Correlation(_) => None,
        }
    }

    /// Read the correlation-specific body, if this result is a correlation.
    pub fn as_correlation(&self) -> Option<&CorrelationBody> {
        match &self.body {
            ResultBody::Correlation(c) => Some(c),
            ResultBody::Detection(_) => None,
        }
    }

    /// Mutable accessor for the detection-specific body.
    pub fn as_detection_mut(&mut self) -> Option<&mut DetectionBody> {
        match &mut self.body {
            ResultBody::Detection(d) => Some(d),
            ResultBody::Correlation(_) => None,
        }
    }

    /// Mutable accessor for the correlation-specific body.
    pub fn as_correlation_mut(&mut self) -> Option<&mut CorrelationBody> {
        match &mut self.body {
            ResultBody::Correlation(c) => Some(c),
            ResultBody::Detection(_) => None,
        }
    }
}

/// Fields shared between detection and correlation results.
///
/// The optional `enrichments` map is `None` for results emitted directly
/// by the engine; downstream middleware can populate it with arbitrary
/// JSON values to ride along with each result.
#[derive(Debug, Clone, Serialize)]
pub struct RuleHeader {
    /// Title of the matched rule.
    pub rule_title: String,
    /// ID of the matched rule (if present).
    pub rule_id: Option<String>,
    /// Tenant that produced this result, when tenancy is enabled. `None` for
    /// every result when it is off; skipped on serialize.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<TenantId>,
    /// Severity level.
    pub level: Option<Level>,
    /// Tags from the matched rule.
    pub tags: Vec<String>,
    /// Custom attributes from the rule (merged with pipeline overrides).
    ///
    /// Wrapped in `Arc` so per-match cloning is a pointer bump.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub custom_attributes: Arc<HashMap<String, serde_json::Value>>,
    /// Optional map of arbitrary enrichment values, written by downstream
    /// middleware. `None` for engine-emitted results; skipped on serialize.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrichments: Option<serde_json::Map<String, serde_json::Value>>,
    /// Named ruleset that produced this result, when several rulesets are
    /// evaluated side by side. `None` for a single collection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<Arc<str>>,
}

/// Kind-specific payload of an [`EvaluationResult`].
///
/// Serialized as an untagged enum so the variant fields flatten directly
/// into the parent JSON object. Downstream consumers disambiguate variants
/// by the kind-unique fields each variant carries (`matched_fields` for
/// detection, `correlation_type` for correlation).
///
/// Invariant: each variant must keep at least one required, kind-unique
/// field. This is what lets the untagged enum disambiguate on a future
/// `Deserialize` and keeps the `correlation_type`-presence rule reliable
/// for existing consumers.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ResultBody {
    /// Detection rule match (stateless, immediate).
    Detection(DetectionBody),
    /// Correlation rule firing (stateful, time-windowed).
    Correlation(CorrelationBody),
}

/// Detection-specific result fields.
#[derive(Debug, Clone, Serialize)]
pub struct DetectionBody {
    /// The matched detections (selections) that decide the condition, each
    /// once. A selection that matched but did not make the rule fire, such
    /// as `a` in `(a and b) or c` firing on `c`, is left out.
    pub matched_selections: Vec<String>,
    /// Specific field matches that triggered the detection.
    pub matched_fields: Vec<FieldMatch>,
    /// The full event that triggered the match, included when the rule
    /// sets `rsigma.include_event: "true"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<serde_json::Value>,
    /// How the verdict was reached when it was not decided outright. `None`,
    /// and absent from the JSON, for a rule whose condition and filters were
    /// all decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<Evaluation>,
}

/// Why a detection fired without a decided verdict.
///
/// ```
/// use rsigma_eval::Evaluation;
///
/// assert_eq!(
///     serde_json::to_string(&Evaluation::UndecidedBudget).unwrap(),
///     r#""undecided_budget""#
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evaluation {
    /// A runtime placeholder (`expand`) or `fieldref` comparison ran out of
    /// the rule's step budget before it could decide the rule's condition,
    /// or a filter's. The rule fires so an inflated event cannot hide it,
    /// and a filter that is left undecided does not exclude the detection.
    UndecidedBudget,
}

/// Status of an absence correlation result that is not a fired alert.
///
/// A fired absence result carries no status, so its wire shape is unchanged.
///
/// ```
/// use rsigma_eval::AbsenceStatus;
///
/// assert_eq!(
///     serde_json::to_string(&AbsenceStatus::Retracted).unwrap(),
///     r#""retracted""#
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AbsenceStatus {
    /// A late negated hit withdrew an alert that had already fired.
    Retracted,
    /// A tenant's input stalled and its absence clock stopped.
    Stalled,
    /// Input resumed for a stalled tenant.
    Resumed,
}

/// Details of an absence correlation result: which rules never matched, the
/// start of the interval in which they could have matched, and the deadline
/// the engine waited for.
///
/// ```
/// use rsigma_eval::{AbsenceDetail, AbsenceStatus};
///
/// let detail = AbsenceDetail {
///     missing: vec!["mfa_success".into()],
///     window_start: 1_735_689_600,
///     deadline: 1_735_689_900,
///     status: Some(AbsenceStatus::Retracted),
/// };
/// assert_eq!(
///     serde_json::to_string(&detail).unwrap(),
///     r#"{"missing":["mfa_success"],"window_start":1735689600,"deadline":1735689900,"status":"retracted"}"#
/// );
/// ```
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AbsenceDetail {
    /// Negated rule references that never matched in the window.
    pub missing: Vec<String>,
    /// First timestamp of the interval in which the missing rules could have
    /// matched.
    pub window_start: i64,
    /// Last second in which a missing rule could still have arrived.
    pub deadline: i64,
    /// The result's status, absent on a fired alert.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<AbsenceStatus>,
}

/// Correlation-specific result fields.
#[derive(Debug, Clone, Serialize)]
pub struct CorrelationBody {
    /// Type of correlation.
    pub correlation_type: CorrelationType,
    /// Group-by field names and their values for this match.
    pub group_key: Vec<(String, String)>,
    /// The aggregated value that triggered the condition (count, sum, avg, ...).
    pub aggregated_value: f64,
    /// The time window in seconds.
    pub timespan_secs: u64,
    /// Full event bodies, included when `correlation_event_mode` is `Full`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<serde_json::Value>>,
    /// Lightweight event references, included when `correlation_event_mode` is `Refs`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_refs: Option<Vec<EventRef>>,
    /// Where each event in `events` or `event_refs` came from, index for
    /// index. Present exactly when one of them is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_sources: Option<Vec<EventSource>>,
    /// Absence details, present only for an absence correlation result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub absence: Option<AbsenceDetail>,
}

/// Where one event retained by a correlation came from.
///
/// `rule` is the reference the event matched, as written in the `rules:` list
/// of the correlation that buffered it. `via` names the child correlation that
/// delivered the event to a chained correlation, by its id, else its name,
/// else its title, and is absent on events a correlation matched directly.
/// Both are absent on events restored from a state snapshot that predates
/// them.
///
/// ```
/// use rsigma_eval::EventSource;
///
/// let direct = EventSource {
///     rule: Some("failed_login".into()),
///     via: None,
/// };
/// assert_eq!(
///     serde_json::to_string(&direct).unwrap(),
///     r#"{"rule":"failed_login"}"#
/// );
///
/// let chained = EventSource {
///     rule: Some("failed_login".into()),
///     via: Some("brute-burst".into()),
/// };
/// assert_eq!(
///     serde_json::to_string(&chained).unwrap(),
///     r#"{"rule":"failed_login","via":"brute-burst"}"#
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct EventSource {
    /// The referenced rule the event matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The child correlation that delivered the event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// Verbosity of the match detail attached to detection results.
///
/// Gates how much is recorded in each [`FieldMatch`]. `Off` is the default
/// and produces the historical `{ field, value }` shape with no extra keys,
/// so existing wire consumers are unaffected unless they opt in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchDetailLevel {
    /// Historical behavior: only field-present matches, recorded as
    /// `{ field, value }`. Keyword and absence matches are not reported.
    #[default]
    Off,
    /// Adds the originating `selection`, the `matcher` kind, and
    /// `case_sensitive`, and reports previously dropped keyword and
    /// absence matches.
    Summary,
    /// Everything in `Summary` plus the `pattern` that fired.
    Full,
}

impl MatchDetailLevel {
    /// Lowercase wire name (`off` / `summary` / `full`).
    pub fn as_str(self) -> &'static str {
        match self {
            MatchDetailLevel::Off => "off",
            MatchDetailLevel::Summary => "summary",
            MatchDetailLevel::Full => "full",
        }
    }
}

impl std::str::FromStr for MatchDetailLevel {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(MatchDetailLevel::Off),
            "summary" => Ok(MatchDetailLevel::Summary),
            "full" => Ok(MatchDetailLevel::Full),
            other => Err(format!(
                "invalid match-detail level: {other:?} (expected off, summary, or full)"
            )),
        }
    }
}

/// The kind of matcher that produced a [`FieldMatch`].
///
/// Serialized lowercase. Composite and multi-pattern matchers
/// (`AnyOf` / `AllOf` / Aho-Corasick / regex sets) collapse to `one_of`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MatcherKind {
    Exact,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    #[serde(rename = "one_of")]
    OneOf,
    Cidr,
    Numeric,
    Exists,
    FieldRef,
    Null,
    Bool,
    Expand,
    Timestamp,
    Keyword,
}

/// Serde helper: skip a `bool` field when it is `false`.
#[inline]
fn is_false(b: &bool) -> bool {
    !*b
}

/// A specific field match within a detection.
///
/// The `field` and `value` keys are always present and preserve the
/// historical wire shape. The remaining keys are populated only when the
/// engine runs above [`MatchDetailLevel::Off`] and are skipped on
/// serialization when empty, so the default output is byte-identical to
/// pre-enrichment releases.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FieldMatch {
    /// The field name that matched (`"keyword"` for keyword matches).
    pub field: String,
    /// The event value that triggered the match (`null` for absence matches).
    pub value: serde_json::Value,
    /// The selection (named detection) the match came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection: Option<String>,
    /// The matcher kind that fired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matcher: Option<MatcherKind>,
    /// The pattern the matcher tested against (Full level only, truncated).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Whether the match was case-sensitive, when meaningful for the matcher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    /// Whether the matcher was negated (`|not` / inverted).
    #[serde(skip_serializing_if = "is_false", default)]
    pub negated: bool,
}

impl FieldMatch {
    /// Construct a bare match with only `field` and `value` set, matching
    /// the historical (`MatchDetailLevel::Off`) shape.
    pub fn new(field: impl Into<String>, value: serde_json::Value) -> Self {
        FieldMatch {
            field: field.into(),
            value,
            ..Default::default()
        }
    }
}

/// Convenience iterators over a slice of [`EvaluationResult`].
///
/// `ProcessResult` is a flat `Vec<EvaluationResult>` (detections then
/// correlations, in evaluation order); this trait exposes by-kind views
/// without forcing every caller to write `.iter().filter(|r| r.is_*())`.
/// Implemented on `[EvaluationResult]` so it works for `Vec`, slices, and
/// boxed slices alike.
pub trait ProcessResultExt {
    /// Iterate over detection results.
    fn detections(&self) -> impl Iterator<Item = &EvaluationResult>;
    /// Iterate over correlation results.
    fn correlations(&self) -> impl Iterator<Item = &EvaluationResult>;
    /// Number of detection results.
    fn detection_count(&self) -> usize {
        self.detections().count()
    }
    /// Number of correlation results.
    fn correlation_count(&self) -> usize {
        self.correlations().count()
    }
}

impl ProcessResultExt for [EvaluationResult] {
    fn detections(&self) -> impl Iterator<Item = &EvaluationResult> {
        self.iter().filter(|r| r.is_detection())
    }
    fn correlations(&self) -> impl Iterator<Item = &EvaluationResult> {
        self.iter().filter(|r| r.is_correlation())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(title: &str) -> RuleHeader {
        RuleHeader {
            rule_title: title.to_string(),
            rule_id: Some(format!("{title}-id")),
            tenant_id: None,
            level: Some(Level::High),
            tags: vec!["attack.t1059".to_string()],
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        }
    }

    /// Wire-shape snapshot: a detection serializes to a flat JSON object
    /// with detection-only fields and no `correlation_type` key.
    #[test]
    fn detection_wire_shape_is_flat() {
        let result = EvaluationResult {
            header: header("Suspicious PowerShell"),
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec!["selection".to_string()],
                matched_fields: vec![FieldMatch::new(
                    "CommandLine",
                    serde_json::json!("powershell -enc ..."),
                )],
                event: None,
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        };

        let json = serde_json::to_string(&result).unwrap();
        assert_eq!(
            json,
            r#"{"rule_title":"Suspicious PowerShell","rule_id":"Suspicious PowerShell-id","level":"high","tags":["attack.t1059"],"matched_selections":["selection"],"matched_fields":[{"field":"CommandLine","value":"powershell -enc ..."}]}"#
        );

        // Downstream-disambiguation contract: detections must not carry
        // a `correlation_type` key.
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed.get("correlation_type").is_none());
        assert!(parsed.get("matched_fields").is_some());
    }

    /// Wire-shape snapshot: a correlation serializes to a flat JSON object
    /// with correlation-only fields and no `matched_fields` key.
    #[test]
    fn correlation_wire_shape_is_flat() {
        let result = EvaluationResult {
            header: header("SSH brute force"),
            body: ResultBody::Correlation(CorrelationBody {
                correlation_type: CorrelationType::EventCount,
                group_key: vec![("SourceIP".to_string(), "203.0.113.4".to_string())],
                aggregated_value: 73.0,
                timespan_secs: 300,
                events: None,
                event_refs: None,
                event_sources: None,
                absence: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        };

        let json = serde_json::to_string(&result).unwrap();
        assert_eq!(
            json,
            r#"{"rule_title":"SSH brute force","rule_id":"SSH brute force-id","level":"high","tags":["attack.t1059"],"correlation_type":"event_count","group_key":[["SourceIP","203.0.113.4"]],"aggregated_value":73.0,"timespan_secs":300}"#
        );

        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed.get("matched_fields").is_none());
        assert!(parsed.get("correlation_type").is_some());
    }

    #[test]
    fn accessors_dispatch_on_body_variant() {
        let det = EvaluationResult {
            header: header("Det"),
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec![],
                matched_fields: vec![],
                event: None,
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        };
        assert!(det.is_detection());
        assert!(!det.is_correlation());
        assert!(det.as_detection().is_some());
        assert!(det.as_correlation().is_none());

        let corr = EvaluationResult {
            header: header("Corr"),
            body: ResultBody::Correlation(CorrelationBody {
                correlation_type: CorrelationType::EventCount,
                group_key: vec![],
                aggregated_value: 0.0,
                timespan_secs: 0,
                events: None,
                event_refs: None,
                event_sources: None,
                absence: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        };
        assert!(corr.is_correlation());
        assert!(!corr.is_detection());
        assert!(corr.as_correlation().is_some());
        assert!(corr.as_detection().is_none());
    }
}
