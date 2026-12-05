use std::collections::HashMap;
use std::sync::Arc;

use rsigma_parser::{
    AbsenceKind, ConditionExpr, ConditionOperator, CorrelationType, Level, WindowMode,
};

// =============================================================================
// Compiled types
// =============================================================================

/// Compiled form of a `CorrelationRule`, ready for stateful evaluation.
#[derive(Debug, Clone)]
pub struct CompiledCorrelation {
    pub id: Option<String>,
    pub name: Option<String>,
    pub title: String,
    pub level: Option<Level>,
    pub tags: Vec<String>,
    /// The correlation's `description`, retained as the ADS goal carrier.
    pub description: Option<String>,
    /// The correlation's `falsepositives`, retained as the ADS
    /// false-positives carrier.
    pub falsepositives: Vec<String>,
    pub correlation_type: CorrelationType,
    /// IDs or names of referenced rules (detection or other correlations).
    pub rule_refs: Vec<String>,
    /// Resolved group-by fields (may include aliases).
    pub group_by: Vec<GroupByField>,
    /// Time window in seconds.
    pub timespan_secs: u64,
    /// Window semantics for `timespan_secs`: sliding (default), tumbling, or
    /// session. Controls how the window is anchored to the event stream.
    pub window_mode: WindowMode,
    /// Maximum inactivity (seconds) between consecutive in-group events for a
    /// session window. `Some` only when `window_mode` is `Session`.
    pub gap_secs: Option<u64>,
    /// Compiled threshold condition.
    pub condition: CompiledCondition,
    /// Extended boolean condition expression for temporal correlations.
    /// When set, evaluates this expression against fired rules instead of
    /// a simple threshold count.
    pub extended_expr: Option<ConditionExpr>,
    /// Deferred absence semantics for a temporal condition with negated rule
    /// references. `None` keeps today's immediate evaluation.
    pub(crate) absence: Option<CompiledAbsence>,
    /// Whether referenced detection rules should also generate standalone matches.
    pub generate: bool,
    /// Per-correlation suppression window in seconds, resolved from the
    /// `rsigma.suppress` custom attribute. `None` means use engine default.
    pub suppress_secs: Option<u64>,
    /// Per-correlation action on match, resolved from the `rsigma.action`
    /// custom attribute. `None` means use engine default.
    pub action: Option<crate::correlation_engine::CorrelationAction>,
    /// Event inclusion mode for this correlation.
    /// `None` means use the engine default (`CorrelationConfig.correlation_event_mode`).
    pub event_mode: Option<crate::correlation_engine::CorrelationEventMode>,
    /// Maximum events to store per window group for event inclusion.
    /// `None` means use the engine default (`CorrelationConfig.max_correlation_events`).
    pub max_events: Option<usize>,
    /// Maximum retained entries within a single group's window state,
    /// resolved from the `rsigma.max_group_entries` custom attribute.
    /// `None` means use the engine default (`CorrelationConfig.max_group_entries`).
    pub max_group_entries: Option<usize>,
    /// Custom attributes from the original Sigma correlation rule (merged).
    /// Wrapped in `Arc` so that per-match cloning is a pointer bump.
    pub custom_attributes: Arc<HashMap<String, serde_json::Value>>,
}

/// Compiled deferred absence semantics.
#[derive(Debug, Clone)]
pub(crate) struct CompiledAbsence {
    pub(crate) kind: AbsenceKind,
    pub(crate) positive: Option<ConditionExpr>,
    pub(crate) positive_refs: Vec<String>,
    pub(crate) negated: Vec<String>,
    pub(crate) grace_secs: u64,
    /// How long a deadline may be held while a negated source lags.
    pub(crate) max_lag_secs: u64,
    /// The interned set of log sources of the negated refs, or `None` when a
    /// ref names a correlation or resolves to no detection rule.
    pub(crate) negated_sources: Option<SourceSetId>,
    /// How long after its deadline a fired alert can be retracted, or `None`
    /// when retraction is off.
    pub(crate) retract_secs: Option<u64>,
}

/// Index into the correlation engine's interned negated source sets.
pub(crate) type SourceSetId = usize;

/// A group-by field, potentially aliased per referenced rule.
#[derive(Debug, Clone)]
pub enum GroupByField {
    /// Simple field name, same across all referenced rules.
    Direct(String),
    /// Aliased: maps rule_ref -> actual field name in that rule's events.
    Aliased {
        alias: String,
        mapping: HashMap<String, String>,
    },
}

impl GroupByField {
    /// Get the display name of this group-by field.
    pub fn name(&self) -> &str {
        match self {
            GroupByField::Direct(s) => s,
            GroupByField::Aliased { alias, .. } => alias,
        }
    }

    /// Resolve the actual field name to look up in an event, given which
    /// rule (by ID or name) produced the detection match.
    ///
    /// Tries to find the rule in the alias mapping by any of the provided
    /// identifiers (ID, name, etc.).
    pub fn resolve(&self, rule_refs: &[&str]) -> &str {
        match self {
            GroupByField::Direct(s) => s,
            GroupByField::Aliased { alias, mapping } => {
                for r in rule_refs {
                    if let Some(field) = mapping.get(*r) {
                        return field.as_str();
                    }
                }
                alias
            }
        }
    }
}

/// Compiled threshold condition with one or more predicates (supports ranges).
#[derive(Debug, Clone)]
pub struct CompiledCondition {
    /// Optional field name(s) for value_count, value_sum, value_avg, value_percentile.
    /// When multiple fields are present, value_count counts distinct tuples.
    pub field: Option<Vec<String>>,
    /// One or more predicates to satisfy (all must be true for the condition to match).
    pub predicates: Vec<(ConditionOperator, f64)>,
    /// Percentile rank (0-100) for `value_percentile` type.
    /// `None` means use the default (50).
    pub percentile: Option<u64>,
}

impl CompiledCondition {
    /// Check if the given value satisfies all predicates.
    pub fn check(&self, value: f64) -> bool {
        self.predicates.iter().all(|(op, threshold)| match op {
            ConditionOperator::Lt => value < *threshold,
            ConditionOperator::Lte => value <= *threshold,
            ConditionOperator::Gt => value > *threshold,
            ConditionOperator::Gte => value >= *threshold,
            ConditionOperator::Eq => (value - *threshold).abs() < f64::EPSILON,
            ConditionOperator::Neq => (value - *threshold).abs() >= f64::EPSILON,
        })
    }
}
