use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::correlation::EventBuffer;
use crate::correlation::{EventRefBuffer, GroupKey, WindowState};
use crate::result::EvaluationResult;
use crate::tenant::TenantId;

use super::maintenance::MaintenanceWindow;

// =============================================================================
// Configuration
// =============================================================================

/// What to do with window state after a correlation fires.
///
/// This is an engine-level default that can be overridden per-correlation
/// via the `rsigma.action` custom attribute set in processing pipelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationAction {
    /// Keep window state as-is after firing (current / default behavior).
    /// Subsequent events that still satisfy the condition will re-fire.
    #[default]
    Alert,
    /// Clear the window state for the firing group key after emitting the alert.
    /// The threshold must be met again from scratch before the next alert.
    Reset,
}

impl std::str::FromStr for CorrelationAction {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "alert" => Ok(CorrelationAction::Alert),
            "reset" => Ok(CorrelationAction::Reset),
            _ => Err(format!(
                "Unknown correlation action: {s} (expected 'alert' or 'reset')"
            )),
        }
    }
}

/// How to include events in correlation results.
///
/// Can be overridden per-correlation via the `rsigma.correlation_event_mode`
/// custom attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationEventMode {
    /// Don't include events (default). Zero memory overhead.
    #[default]
    None,
    /// Include full event bodies, individually compressed with deflate.
    /// Typical cost: 100–1000 bytes per event.
    Full,
    /// Include only event references (timestamp + optional ID).
    /// Minimal memory: ~40 bytes per event.
    Refs,
}

impl std::str::FromStr for CorrelationEventMode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "none" | "off" | "false" => Ok(CorrelationEventMode::None),
            "full" | "true" => Ok(CorrelationEventMode::Full),
            "refs" | "references" => Ok(CorrelationEventMode::Refs),
            _ => Err(format!(
                "Unknown correlation event mode: {s} (expected 'none', 'full', or 'refs')"
            )),
        }
    }
}

impl std::fmt::Display for CorrelationEventMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CorrelationEventMode::None => write!(f, "none"),
            CorrelationEventMode::Full => write!(f, "full"),
            CorrelationEventMode::Refs => write!(f, "refs"),
        }
    }
}

/// Default for [`CorrelationConfig::max_future_skew`]: five minutes.
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Per-group entry cap applied when neither the correlation nor
/// [`CorrelationConfig::max_group_entries`] sets one.
pub const DEFAULT_MAX_GROUP_ENTRIES: usize = 10_000;

/// Behavior when no timestamp field is found or parseable in an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampFallback {
    /// Use wall-clock time (`Utc::now()`). Good for real-time streaming.
    #[default]
    WallClock,
    /// Skip the event from correlation processing. Detections still fire,
    /// but the event does not update any correlation state. Recommended for
    /// batch/replay of historical logs where wall-clock time is meaningless.
    Skip,
}

/// Configuration for the correlation engine.
///
/// Provides engine-level defaults that mirror pySigma backend optional arguments.
/// Per-correlation overrides can be set via `SetCustomAttribute` pipeline
/// transformations using the `rsigma.*` attribute namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CorrelationConfig {
    /// Field names to try for timestamp extraction, in order of priority.
    ///
    /// The engine will try each field until one yields a parseable timestamp.
    /// If none succeed, the `timestamp_fallback` policy applies.
    pub timestamp_fields: Vec<String>,

    /// What to do when no timestamp can be extracted from an event.
    ///
    /// Default: `WallClock` (use `Utc::now()`).
    pub timestamp_fallback: TimestampFallback,

    /// Maximum number of state entries (across all correlations and groups)
    /// before aggressive eviction is triggered. Prevents unbounded memory growth.
    ///
    /// Absence groups with a pending obligation or an armed deadman are never
    /// evicted and do not count here: [`Self::max_absence_entries`] bounds
    /// them.
    ///
    /// Default: 100_000.
    pub max_state_entries: usize,

    /// Maximum number of retained entries within a single group's window
    /// state (timestamps for `event_count`, distinct values for
    /// `value_count`, `(timestamp, value)` pairs for the numeric
    /// aggregations, per-rule hit seconds for temporal types). Bounds the
    /// within-window growth that `max_state_entries` does not: a group's
    /// state otherwise grows with `timespan` x event rate.
    ///
    /// When the cap is exceeded the oldest entries are dropped, which can
    /// only under-count (aggregates saturate; correlations that would have
    /// fired on evicted entries may not). The engine counts those drops,
    /// drained by [`crate::CorrelationEngine::take_window_truncations`].
    /// Session windows always keep their oldest entry as the span anchor so
    /// truncation cannot silently extend the `timespan` cap.
    ///
    /// `None` (default) applies [`DEFAULT_MAX_GROUP_ENTRIES`] (10,000). For
    /// `event_count` and `value_count` that default rises to one more than
    /// the largest threshold in the condition, so the count can always reach
    /// every value the condition compares against. An explicit cap is used
    /// as given. Can be overridden per-correlation via
    /// `rsigma.max_group_entries`.
    pub max_group_entries: Option<usize>,

    /// Default suppression window in seconds.
    ///
    /// After a correlation fires for a `(correlation, group_key)`, suppress
    /// re-alerts for this duration. `None` means no suppression (every
    /// condition-satisfying event produces an alert).
    ///
    /// Can be overridden per-correlation via the `rsigma.suppress` custom attribute.
    pub suppress: Option<u64>,

    /// Default action to take after a correlation fires.
    ///
    /// Can be overridden per-correlation via the `rsigma.action` custom attribute.
    pub action_on_match: CorrelationAction,

    /// Whether to emit matches for rules that are only referenced by
    /// correlations (where `generate: false`). This covers detection rules
    /// and correlations referenced by another correlation in a chain.
    ///
    /// Default: `false`, following Sigma's correlation-only output semantics.
    /// Set to `true` to emit every detection and correlation match.
    pub emit_detections: bool,

    /// How to include contributing events in correlation results.
    ///
    /// - `None` (default): no event storage, zero overhead.
    /// - `Full`: events are deflate-compressed and decompressed on output.
    /// - `Refs`: only timestamps + event IDs are stored (minimal memory).
    ///
    /// Can be overridden per-correlation via `rsigma.correlation_event_mode`.
    pub correlation_event_mode: CorrelationEventMode,

    /// Maximum number of events to store per (correlation, group_key) window
    /// when `correlation_event_mode` is not `None`.
    ///
    /// Bounds memory at: `max_correlation_events × cost_per_event × active_groups`.
    /// Default: 10.
    pub max_correlation_events: usize,

    /// Maximum state entries per tenant. At a tenant's cap, that tenant's own
    /// expired entries are evicted first, then its stalest entries down to 90%
    /// of the cap. `None` leaves only the global [`Self::max_state_entries`]
    /// bound in force.
    pub max_state_entries_per_tenant: Option<usize>,

    /// Maximum number of absence groups with a pending obligation or an armed
    /// deadman across all tenants. At the cap, a group that would fire sooner
    /// replaces the pending group that fires last; otherwise the hit is
    /// refused and counted. These groups do not count toward
    /// [`Self::max_state_entries`], which this must not exceed (see
    /// [`Self::validate`]).
    ///
    /// Default: 100_000.
    pub max_absence_entries: usize,

    /// Skip correlation for events that carry no tenant, counting them in
    /// [`crate::CorrelationEngine::untenanted_skipped`].
    ///
    /// Set when tenancy is enabled so a bug that lets an untenanted event
    /// through cannot form a shared `None` bucket. Default: `false`.
    pub require_tenant: bool,

    /// How far, in seconds, an event timestamp may be ahead of the wall
    /// clock.
    ///
    /// An event further ahead is skipped for correlation (detections still
    /// fire) and counted in [`crate::CorrelationEngine::future_skipped`]. A
    /// smaller lead is clock skew, so the timestamp is clamped to the wall
    /// clock. Either way no window, session, or suppression is anchored in
    /// the future. Default: 300.
    ///
    /// Ignored when [`Self::clamp_future_timestamps`] is `false`.
    pub max_future_skew: u64,

    /// Whether to bound event timestamps by the wall clock.
    ///
    /// When `false`, [`crate::CorrelationEngine::process_event_at`] and
    /// [`crate::CorrelationEngine::import_state_detailed`] keep every caller
    /// timestamp as given, so a host that supplies its own clock can replay
    /// events from any time without skipping or clamping them.
    /// [`Self::max_future_skew`] then has no effect and
    /// [`crate::CorrelationEngine::future_skipped`] stays zero. Default:
    /// `true`, which is the behavior of a live stream.
    pub clamp_future_timestamps: bool,

    /// Default maximum lag, in seconds, for absence correlations. A deadline
    /// whose negated source lags is held for up to this long.
    ///
    /// Can be overridden per-correlation via `rsigma.absence_max_lag`.
    /// Default: 0, which fires a due deadline without waiting for a source.
    pub absence_max_lag: u64,

    /// Default retraction horizon, in seconds, for absence correlations. A
    /// fired absence alert can be retracted by a late negated hit for this
    /// long after its deadline.
    ///
    /// Can be overridden per-correlation via `rsigma.absence_retract`.
    /// Default: `None`, which never retracts.
    pub absence_retract: Option<u64>,

    /// Event-time reorder window, in seconds. Correlation input is held until
    /// the tenant watermark passes it, so a bounded amount of out-of-order
    /// input is applied in event-time order. Detections are emitted at once.
    ///
    /// Default: 0, which applies correlation input as it arrives.
    pub reorder_window: u64,

    /// Maximum number of correlation events held for reordering, across every
    /// tenant. At the cap the incoming event's tenant releases its oldest held
    /// event early and moves its watermark to that timestamp, or applies the
    /// event at once when it holds none.
    ///
    /// Default: 100_000.
    pub max_reorder_events: usize,
}

impl CorrelationConfig {
    /// Check the settings that only make sense together.
    ///
    /// Pending absence groups are bounded by `max_absence_entries` beside the
    /// `max_state_entries` other windows, so a larger absence cap would let
    /// them outgrow every other kind of state.
    pub fn validate(&self) -> crate::error::Result<()> {
        if self.max_absence_entries > self.max_state_entries {
            return Err(crate::error::EvalError::CorrelationError(format!(
                "max_absence_entries ({}) must not be larger than max_state_entries ({})",
                self.max_absence_entries, self.max_state_entries
            )));
        }
        if self.reorder_window > 0 && self.max_reorder_events == 0 {
            return Err(crate::error::EvalError::CorrelationError(
                "max_reorder_events must be at least 1 when reorder_window is set".to_string(),
            ));
        }
        Ok(())
    }
}

/// Key identifying one correlation window: tenant, correlation index, and the
/// resolved group values.
///
/// Tenants never share a window even when their group keys are identical.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct StateKey {
    pub(crate) tenant: Option<TenantId>,
    pub(crate) corr_idx: usize,
    pub(crate) group_key: GroupKey,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        CorrelationConfig {
            timestamp_fields: vec![
                "@timestamp".to_string(),
                "timestamp".to_string(),
                "syslog.timestamp".to_string(),
                "EventTime".to_string(),
                "TimeCreated".to_string(),
                "eventTime".to_string(),
            ],
            timestamp_fallback: TimestampFallback::default(),
            max_state_entries: 100_000,
            max_group_entries: None,
            suppress: None,
            action_on_match: CorrelationAction::default(),
            emit_detections: false,
            correlation_event_mode: CorrelationEventMode::default(),
            max_correlation_events: 10,
            max_state_entries_per_tenant: None,
            max_absence_entries: 100_000,
            require_tenant: false,
            max_future_skew: DEFAULT_MAX_FUTURE_SKEW_SECS,
            clamp_future_timestamps: true,
            absence_max_lag: 0,
            absence_retract: None,
            reorder_window: 0,
            max_reorder_events: 100_000,
        }
    }
}

// =============================================================================
// Result types
// =============================================================================

/// All [`EvaluationResult`]s produced for a single input event.
///
/// Detection results come first (in evaluation order), followed by any
/// correlation results that fired on this event. Iterate the vec to
/// process every result uniformly; use [`EvaluationResult::is_detection`]
/// / [`EvaluationResult::is_correlation`] (or `as_detection` /
/// `as_correlation`) to dispatch on the body kind when needed.
pub type ProcessResult = Vec<EvaluationResult>;

/// Serializable snapshot of all mutable correlation state.
///
/// Uses stable string identifiers (correlation id/name/title) as keys so the
/// snapshot can be restored after a rule reload, even if internal indices change.
/// Inner maps use `Vec<(GroupKey, T)>` instead of `HashMap<GroupKey, T>` because
/// `GroupKey` cannot be used as a JSON object key.
///
/// Version 5 stores threshold window and retained event timestamps as Unix
/// milliseconds, and preserves the fractional part of held inputs. Absence
/// clocks, deadlines, suppression timestamps and watermark values stay in seconds.
/// Version 4 adds source clocks, reorder state, retraction ledgers, and API
/// maintenance windows; version 3 adds absence state and per-tenant clocks;
/// version 2 nests state
/// under [`Self::tenants`]; version 1 snapshots keep their top-level layout and
/// are read as tenant `None`. The engine writes version 2 unless absence state
/// or a clock is present.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct CorrelationSnapshot {
    /// Schema version — used to detect incompatible snapshots on load.
    #[serde(default = "default_snapshot_version")]
    pub version: u32,
    /// Version 1 layout: per-correlation, per-group window state, read as
    /// tenant `None`.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub windows: HashMap<String, Vec<(GroupKey, WindowState)>>,
    /// Version 1 layout: per-correlation, per-group last alert timestamp.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub last_alert: HashMap<String, Vec<(GroupKey, i64)>>,
    /// Version 1 layout: per-correlation, per-group compressed event buffers.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub event_buffers: HashMap<String, Vec<(GroupKey, EventBuffer)>>,
    /// Version 1 layout: per-correlation, per-group event reference buffers.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub event_ref_buffers: HashMap<String, Vec<(GroupKey, EventRefBuffer)>>,
    /// Version 2 layout: one entry per tenant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenants: Vec<TenantStateSnapshot>,
    /// Per-ruleset snapshots, keyed by ruleset name. Empty for a single
    /// collection.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rulesets: BTreeMap<String, CorrelationSnapshot>,
    /// API maintenance windows, persisted across reloads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maintenance: Vec<MaintenanceWindow>,
}

/// State belonging to one tenant in a version 2 or 3 snapshot.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct TenantStateSnapshot {
    /// Tenant that owns this state. `None` for the untenanted bucket.
    pub tenant: Option<TenantId>,
    /// Per-correlation, per-group window state.
    pub windows: HashMap<String, Vec<(GroupKey, WindowState)>>,
    /// Per-correlation, per-group last alert timestamp.
    pub last_alert: HashMap<String, Vec<(GroupKey, i64)>>,
    /// Per-correlation, per-group compressed event buffers.
    pub event_buffers: HashMap<String, Vec<(GroupKey, EventBuffer)>>,
    /// Per-correlation, per-group event reference buffers.
    pub event_ref_buffers: HashMap<String, Vec<(GroupKey, EventRefBuffer)>>,
    /// The tenant's event-time clock, when absence correlations are loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<i64>,
    /// Tracked per-source clocks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_clocks: Vec<SourceClockSnapshot>,
    /// Reorder state, when a reorder window is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reorder: Option<ReorderSnapshot>,
}

impl TenantStateSnapshot {
    /// An empty snapshot for `tenant`.
    pub fn empty(tenant: Option<TenantId>) -> Self {
        TenantStateSnapshot {
            tenant,
            windows: HashMap::new(),
            last_alert: HashMap::new(),
            event_buffers: HashMap::new(),
            event_ref_buffers: HashMap::new(),
            clock: None,
            source_clocks: Vec::new(),
            reorder: None,
        }
    }

    /// Number of window-state entries in this tenant's snapshot.
    pub fn window_entries(&self) -> usize {
        self.windows.values().map(Vec::len).sum::<usize>()
    }
}

/// Counters for absence correlation outcomes, drained by
/// [`crate::CorrelationEngine::take_absence_counters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AbsenceCounters {
    /// Obligations and deadmen that fired without cancellation.
    pub fired: u64,
    /// Obligations cancelled by a negated hit.
    pub cancelled: u64,
    /// Hits refused because the global absence cap was reached.
    pub refused_global_cap: u64,
    /// Hits refused because their tenant was at its state quota.
    pub refused_tenant_quota: u64,
    /// Obligations refused because the group's pending cap was reached.
    pub refused_group_cap: u64,
    /// Pending groups dropped to make room under the global absence cap for
    /// a group that fires sooner.
    pub evicted_global_cap: u64,
    /// Negated hits that arrived after their obligation fired, and deadman
    /// heartbeats that were late or retracted an alert.
    pub late_negatives: u64,
    /// Overdue obligations held for their sources to catch up.
    pub held: u64,
    /// Retractions emitted for late negated hits and heartbeats.
    pub retracted: u64,
    /// Obligations restored after a parent's chained child retracted.
    pub restored: u64,
    /// Obligations dropped because a maintenance window overlapped them.
    pub maintenance_dropped: u64,
    /// Deadmen re-armed past a maintenance window.
    pub maintenance_extended: u64,
}

/// Counters for every correlation outcome, drained by
/// [`crate::CorrelationEngine::take_correlation_counters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CorrelationCounters {
    /// Alerts suppressed by a matching maintenance window.
    pub maintenance_suppressed: u64,
    /// Events applied at once because they were behind the reorder
    /// watermark.
    pub reorder_late: u64,
    /// Held events released early because the reorder cap was reached.
    pub reorder_forced: u64,
}

/// One tracked source's clock in a version 4 snapshot.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct SourceClockSnapshot {
    /// Lowercased product part.
    pub product: String,
    /// Lowercased category part.
    pub category: String,
    /// Lowercased service part.
    pub service: String,
    /// The source's event-time clock.
    pub clock: i64,
}

/// One held correlation input in a version 4 snapshot.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct HeldEventSnapshot {
    /// Event time in seconds through snapshot version 4, or milliseconds in version 5.
    pub ts: i64,
    /// Sequence number within the tenant's held set.
    pub seq: u64,
    /// The event body.
    pub event: serde_json::Value,
    /// Detection identities that feed correlations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identities: Vec<IdentitySnapshot>,
    /// Router field map, when the event was routed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping: Option<HashMap<String, Vec<String>>>,
    /// The event logsource the router resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logsource: Option<rsigma_parser::LogSource>,
}

/// One detection identity in a held event snapshot.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct IdentitySnapshot {
    /// Rule id, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Rule name, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The rule's source key hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<u64>,
}

/// A tenant's reorder state in a version 4 snapshot.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ReorderSnapshot {
    /// Newest event time seen.
    pub max_seen: i64,
    /// The watermark at export time.
    pub watermark: i64,
    /// Held events, ordered by `(ts, seq)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<HeldEventSnapshot>,
}

/// Outcome of importing a snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportStats {
    /// Window-state entries restored.
    pub restored: usize,
    /// Window-state entries discarded because they had no tenant while
    /// tenancy requires one.
    pub discarded_untenanted: usize,
    /// Window-state entries discarded because they carried a tenant while
    /// tenancy is disabled.
    pub discarded_tenanted: usize,
    /// Window-state entries discarded because every retained timestamp was
    /// more than [`CorrelationConfig::max_future_skew`] ahead of the wall
    /// clock, plus held reorder events discarded for the same reason.
    pub discarded_future: usize,
}

impl std::ops::AddAssign for ImportStats {
    fn add_assign(&mut self, other: Self) {
        self.restored += other.restored;
        self.discarded_untenanted += other.discarded_untenanted;
        self.discarded_tenanted += other.discarded_tenanted;
        self.discarded_future += other.discarded_future;
    }
}

impl CorrelationSnapshot {
    /// Whether the snapshot carries state outside the per-ruleset map.
    pub fn has_collection_state(&self) -> bool {
        !self.windows.is_empty()
            || !self.last_alert.is_empty()
            || !self.event_buffers.is_empty()
            || !self.event_ref_buffers.is_empty()
            || !self.tenants.is_empty()
            || !self.maintenance.is_empty()
    }

    /// Window entries in the snapshot and every per-ruleset snapshot.
    pub fn window_entries(&self) -> usize {
        self.windows.values().map(Vec::len).sum::<usize>()
            + self
                .tenants
                .iter()
                .map(TenantStateSnapshot::window_entries)
                .sum::<usize>()
            + self
                .rulesets
                .values()
                .map(CorrelationSnapshot::window_entries)
                .sum::<usize>()
    }
}

fn default_snapshot_version() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_through_json() {
        let config = CorrelationConfig {
            timestamp_fields: vec!["ts".to_string()],
            timestamp_fallback: TimestampFallback::Skip,
            action_on_match: CorrelationAction::Reset,
            correlation_event_mode: CorrelationEventMode::Refs,
            clamp_future_timestamps: false,
            max_future_skew: 60,
            suppress: Some(30),
            max_group_entries: Some(5),
            ..Default::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        let back: CorrelationConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.timestamp_fields, config.timestamp_fields);
        assert_eq!(back.timestamp_fallback, config.timestamp_fallback);
        assert_eq!(back.action_on_match, config.action_on_match);
        assert_eq!(back.correlation_event_mode, config.correlation_event_mode);
        assert!(!back.clamp_future_timestamps);
        assert_eq!(back.max_future_skew, 60);
        assert_eq!(back.suppress, Some(30));
        assert_eq!(back.max_group_entries, Some(5));
    }

    #[test]
    fn partial_config_fills_defaults() {
        let config: CorrelationConfig = serde_json::from_str(r#"{"max_future_skew": 10}"#).unwrap();
        let default = CorrelationConfig::default();
        assert_eq!(config.max_future_skew, 10);
        assert_eq!(config.timestamp_fields, default.timestamp_fields);
        assert_eq!(config.timestamp_fallback, default.timestamp_fallback);
        assert_eq!(config.max_state_entries, default.max_state_entries);
        assert!(config.clamp_future_timestamps);
    }

    #[test]
    fn unknown_config_key_is_rejected() {
        let error = serde_json::from_str::<CorrelationConfig>(r#"{"max_futur_skew": 10}"#)
            .expect_err("unknown key must be rejected");
        assert!(error.to_string().contains("unknown field"));
        assert!(error.to_string().contains("max_futur_skew"));
    }

    #[test]
    fn config_enums_deserialize_from_serialized_names() {
        assert_eq!(
            serde_json::to_string(&CorrelationAction::Reset).unwrap(),
            r#""reset""#
        );
        assert_eq!(
            serde_json::from_str::<CorrelationAction>(r#""reset""#).unwrap(),
            CorrelationAction::Reset
        );
        assert_eq!(
            serde_json::to_string(&CorrelationEventMode::Refs).unwrap(),
            r#""refs""#
        );
        assert_eq!(
            serde_json::from_str::<CorrelationEventMode>(r#""refs""#).unwrap(),
            CorrelationEventMode::Refs
        );
        assert_eq!(
            serde_json::to_string(&TimestampFallback::Skip).unwrap(),
            r#""skip""#
        );
        assert_eq!(
            serde_json::from_str::<TimestampFallback>(r#""wall_clock""#).unwrap(),
            TimestampFallback::WallClock
        );
        assert_eq!(
            serde_json::from_str::<TimestampFallback>(r#""skip""#).unwrap(),
            TimestampFallback::Skip
        );
    }
}
