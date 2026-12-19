//! Stateful correlation engine with time-windowed aggregation.
//!
//! `CorrelationEngine` wraps the stateless `Engine` and adds support for
//! Sigma correlation rules: `event_count`, `value_count`, `temporal`,
//! `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile`,
//! and `value_median`.
//!
//! # Architecture
//!
//! 1. Events are first evaluated against detection rules (stateless)
//! 2. Detection matches update correlation window state (stateful)
//! 3. When a correlation condition is met, a `CorrelationResult` is emitted
//! 4. Correlation results can chain into higher-level correlations

mod introspect;
mod maintenance;
mod maintenance_input;
mod reorder;
#[cfg(test)]
mod tests;
mod types;

pub use introspect::{
    AbsenceGroupInfo, CorrelationInfo, CorrelationStateSnapshot, GroupKeyPart, GroupStateInfo,
};
pub use maintenance::*;
pub use maintenance_input::*;
pub use types::*;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use chrono::Utc;

use rsigma_parser::{
    AbsenceKind, CorrelationRule, CorrelationType, LogSource, SigmaCollection, SigmaRule,
    WindowMode,
};

use crate::correlation::{
    CancelledRecord, CompiledAbsence, CompiledCorrelation, EventBuffer, EventRef, EventRefBuffer,
    FiredRecord, GroupKey, Obligation, RefEntry, Retained, SourceSetId, WindowDecision,
    WindowState, apply_window_open, bucket_start, compile_correlation_with, obligation_for,
    satisfying_set_ordered, satisfying_set_unordered, sliding_cutoff,
};
use crate::engine::{Engine, IdentifiedEvaluation};
use crate::error::{EvalError, Result};
use crate::event::{Event, EventValue, JsonEvent, MappedEvent, extract_event_id};
use crate::logsource::{ExtractLogSource, LogSourceExtractor};
use crate::pipeline::{Pipeline, apply_pipelines, apply_pipelines_to_correlation};
use crate::result::{
    AbsenceDetail, AbsenceStatus, CorrelationBody, EvaluationResult, EventSource, ResultBody,
    RuleHeader,
};
use crate::rule_metadata::{RuleBundleMetadata, RuleMetadataLookup};
use crate::source_key::{LogSourceKey, SourceKey};
use crate::tenant::TenantId;
use crate::timestamp::{
    MILLIS_PER_SECOND, epoch_millis_from_float, epoch_millis_from_int, millis_to_seconds,
    parse_timestamp_str, seconds_to_millis,
};

use reorder::{HeldEvent, ReorderState};

#[derive(Debug, Clone)]
struct RuleIdentity {
    id: Option<String>,
    name: Option<String>,
    source: Option<SourceKey>,
}

// =============================================================================
// Correlation Engine
// =============================================================================

/// Current snapshot schema version. Bump when the serialized format changes.
pub(crate) const SNAPSHOT_VERSION: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EventTime(i64);

impl EventTime {
    fn from_seconds(seconds: i64) -> Self {
        Self(seconds_to_millis(seconds.min(i64::MAX / MILLIS_PER_SECOND)))
    }

    fn seconds(self) -> i64 {
        millis_to_seconds(self.0)
    }

    fn clamped_to(self, seconds: i64) -> Self {
        if seconds == self.seconds() {
            self
        } else {
            Self::from_seconds(seconds)
        }
    }

    fn millis(self) -> u16 {
        self.0.rem_euclid(MILLIS_PER_SECOND) as u16
    }

    fn for_window(self, mode: WindowMode) -> i64 {
        if mode == WindowMode::Sliding {
            self.0
        } else {
            seconds_to_millis(self.seconds())
        }
    }
}

fn duration_millis(seconds: u64) -> u64 {
    seconds
        .saturating_mul(MILLIS_PER_SECOND as u64)
        .min(i64::MAX as u64)
}

fn comparable_timestamp(state: &WindowState) -> i64 {
    let latest = state.latest_timestamp().unwrap_or(i64::MIN);
    if matches!(state, WindowState::Absence { .. }) {
        seconds_to_millis(latest)
    } else {
        latest
    }
}

fn window_is_stale(
    now: EventTime,
    last: i64,
    staleness: u64,
    mode: WindowMode,
    absence: bool,
) -> bool {
    if absence {
        now.seconds().saturating_sub(last) > staleness as i64
    } else {
        now.for_window(mode).saturating_sub(last) > duration_millis(staleness) as i64
    }
}

fn buffer_cutoff(now: EventTime, timespan: u64, grace: u64, absence: bool) -> i64 {
    let anchor = if absence {
        seconds_to_millis(now.seconds())
    } else {
        now.0
    };
    anchor.saturating_sub(duration_millis(timespan.saturating_add(grace)) as i64)
}

/// Parent hops evaluated after a first-level correlation fire in one event.
/// The first-level result is produced by `feed_detections`; each loop
/// iteration here walks one parent. A chain longer than this is updated
/// and emitted through this many hops, then leftover parents are dropped
/// with a `WARN`.
const MAX_CHAIN_DEPTH: usize = 10;

/// Pending obligations one absence group may hold when neither the
/// correlation nor [`CorrelationConfig::max_group_entries`] sets a cap.
const DEFAULT_ABSENCE_GROUP_ENTRIES: usize = 1_000;

/// Event-time seconds between scans that reclaim expired fired records. The
/// retraction lookup checks the horizon itself, so the scan only frees memory.
const FIRED_RECLAIM_STEP_SECS: i64 = 60;

/// Event-time seconds between two warnings about absence cap refusals and
/// evictions.
const ABSENCE_CAP_WARN_SECS: i64 = 60;

/// A routed detection-rule copy: id, name, source key, and display triple.
type RoutedRuleCopy = (Option<String>, Option<String>, SourceKey, LogSourceKey);

/// Per-tenant source-gate deadlines by interned negated source set.
type SourceDeadlineIndex =
    HashMap<Option<TenantId>, HashMap<SourceSetId, BTreeSet<(i64, GroupKey, usize)>>>;

/// Window entries dropped by the per-group entry cap, counted for metrics
/// and logged at most once per [`ABSENCE_CAP_WARN_SECS`] of event time.
#[derive(Debug, Default)]
struct WindowTruncations {
    /// Dropped since the last `take_window_truncations`.
    total: u64,
    /// Dropped since the last warning.
    pending: u64,
    warned_at: Option<i64>,
}

impl WindowTruncations {
    /// Count `dropped` in-window entries of `corr` and warn when due.
    fn record(&mut self, corr: &CompiledCorrelation, cap: usize, dropped: usize, now: i64) {
        if dropped == 0 {
            return;
        }
        self.total += dropped as u64;
        self.pending += dropped as u64;
        if self
            .warned_at
            .is_some_and(|last| (last..last.saturating_add(ABSENCE_CAP_WARN_SECS)).contains(&now))
        {
            return;
        }
        self.warned_at = Some(now);
        log::warn!(
            "Correlation '{}' reached its per-group entry cap of {cap}: {} in-window \
             entr(ies) dropped since the last warning, so its aggregate may be short; \
             raise rsigma.max_group_entries or max_group_entries",
            corr.id
                .as_deref()
                .or(corr.name.as_deref())
                .unwrap_or(&corr.title),
            std::mem::take(&mut self.pending),
        );
    }
}

/// Event retention a correlation needs for itself and for the chain above it.
#[derive(Debug, Clone, Default)]
struct Retention {
    /// Strongest event mode required by this correlation or any correlation
    /// that references it, directly or through another correlation.
    mode: CorrelationEventMode,
    /// Largest retention cap required by that chain.
    cap: usize,
    /// Whether any correlation that references this one retains events.
    feeds_retaining_parent: bool,
    /// The correlation's `rule_refs`, interned so each buffered event shares
    /// one string as its source rule. Empty when nothing is retained.
    rule_refs: Vec<Arc<str>>,
    /// The correlation's stable identifier, interned as the source of the
    /// entries it hands to its parents. `None` when nothing is retained.
    stable_id: Option<Arc<str>>,
}

/// The part of an event a correlation retains: the whole event for `Full`
/// retention or retraction, or only its id for `Refs`.
#[derive(Debug, Clone)]
enum EventPayload {
    Full(serde_json::Value),
    Refs(Option<String>),
}

/// The events, references, and sources a firing correlation reports.
#[derive(Default)]
struct ReportedEvents {
    events: Option<Vec<serde_json::Value>>,
    event_refs: Option<Vec<EventRef>>,
    event_sources: Option<Vec<EventSource>>,
}

/// The retained-entry range a firing correlation reports.
#[derive(Debug, Clone, Copy)]
enum ReportRange {
    /// The group's whole window, as the event and chain paths report.
    Window,
    /// Only entries whose timestamps fall in `[lo, hi]`.
    Between(i64, i64),
}

/// What one correlation emission reports, independent of how it fired.
struct Emission {
    agg_value: f64,
    alert_ts: i64,
    report: ReportRange,
    absence: Option<AbsenceDetail>,
}

/// A result built by [`CorrelationEngine::emit_fired`].
struct Fired {
    result: EvaluationResult,
    corr_idx: usize,
    retained: Option<Retained>,
}

/// Stateful correlation engine.
///
/// Wraps the stateless `Engine` for detection rules and adds time-windowed
/// correlation on top. Supports all 7 Sigma correlation types and chaining.
///
/// Generic over the inner engine's logsource extractor `L`, which defaults to
/// [`LogSourceExtractor`] (see [`Engine`]).
pub struct CorrelationEngine<L = LogSourceExtractor> {
    /// Inner stateless detection engine.
    engine: Engine<L>,
    /// Compiled correlation rules.
    correlations: Vec<CompiledCorrelation>,
    /// Maps rule ID/name -> indices into `correlations` that reference it.
    /// This allows quick lookup: "which correlations care about rule X?"
    rule_index: HashMap<String, Vec<usize>>,
    /// Maps detection rule index -> (rule_id, rule_name, rule_title, source key) for reverse lookup.
    /// Used to find which correlations a detection match triggers.
    rule_ids: Vec<(Option<String>, Option<String>, String, SourceKey)>,
    /// Per-(tenant, correlation_index, group_key) window state.
    state: HashMap<StateKey, WindowState>,
    /// Last alert timestamp per (tenant, correlation_index, group_key) for suppression.
    last_alert: HashMap<StateKey, i64>,
    /// Per-(tenant, correlation_index, group_key) compressed event buffer (`Full` mode).
    event_buffers: HashMap<StateKey, EventBuffer>,
    /// Per-(tenant, correlation_index, group_key) event reference buffer (`Refs` mode).
    event_ref_buffers: HashMap<StateKey, EventRefBuffer>,
    /// Set of rule IDs/names (detections or correlations) that are
    /// "correlation-only" (referenced by correlations where `generate == false`).
    /// Used to filter their output when `config.emit_detections == false`.
    correlation_only_rules: std::collections::HashSet<String>,
    /// Rules referenced by at least one correlation with `generate: true`.
    /// Such a reference wins over correlation-only references.
    generated_rules: std::collections::HashSet<String>,
    /// Configuration.
    config: CorrelationConfig,
    /// Processing pipelines applied to rules during add_rule.
    pipelines: Vec<Pipeline>,
    /// Events skipped by `require_tenant` because they carried no tenant.
    untenanted_skipped: u64,
    /// Events skipped because their timestamp was too far in the future.
    future_skipped: u64,
    /// Whether the first future-timestamp skip has been logged.
    future_skip_logged: bool,
    /// Latest wall-clock reading in epoch seconds. Read again only when an
    /// event timestamp passes it, so in-order streams and replays of past
    /// data rarely touch the clock.
    wall_clock: i64,
    /// Newest event timestamp correlation has accepted. Expiry uses it as a
    /// floor for "now", so a late event cannot make other groups' state look
    /// newer than it is.
    high_water: i64,
    has_subsecond_time: bool,
    /// Live state keys per tenant, kept in step with `state` while a
    /// per-tenant cap is set, so quota checks and eviction touch only that
    /// tenant's entries. Empty when there is no per-tenant cap.
    tenant_keys: HashMap<Option<TenantId>, HashSet<StateKey>>,
    /// Entries evicted because a tenant hit its quota.
    tenant_quota_evictions: u64,
    /// Entries evicted because the store hit `max_state_entries`.
    cap_evictions: u64,
    /// In-window entries dropped by the per-group entry cap.
    window_truncations: WindowTruncations,
    /// Sequence number the next processed event gets. Retained buffer entries
    /// carry it so a parent correlation can skip an event it already merged.
    next_event_seq: u64,
    /// Per-correlation event retention, recomputed when the rule set or the
    /// engine defaults change.
    retention: Vec<Retention>,
    /// Whether `retention` needs recomputing before the next event.
    retention_dirty: bool,
    /// Absence outcome counters, drained by `take_absence_counters`.
    absence_counters: AbsenceCounters,
    /// Correlation outcome counters, drained by `take_correlation_counters`.
    correlation_counters: CorrelationCounters,
    /// Loaded maintenance windows, static and API.
    maintenance: Vec<MaintenanceWindow>,
    /// Per-tenant reorder state while a reorder window is configured.
    reorder: HashMap<Option<TenantId>, ReorderState>,
    /// Events held across every tenant's reorder buffer.
    reorder_total: usize,
    /// Event time of the last absence cap warning, and the refusals and
    /// evictions since then.
    absence_cap_warned_at: Option<i64>,
    absence_cap_warn_pending: u64,
    /// Whether at least one loaded correlation uses deferred absence semantics.
    absence_compiled: bool,
    /// Whether at least one loaded absence correlation keeps fired records
    /// for retraction.
    retraction_compiled: bool,
    /// Per-tenant clock at the last scan that reclaimed expired fired and
    /// child-cancellation records.
    fired_reclaimed_at: HashMap<Option<TenantId>, i64>,
    /// Per-tenant event-time clock: the maximum event time seen. Only tracked
    /// while an absence correlation is compiled.
    clocks: HashMap<Option<TenantId>, i64>,
    /// Tenants whose latest event had no timestamp and took the wall-clock
    /// fallback, which does not move the event-time clock.
    wall_clock_tenants: std::collections::HashSet<Option<TenantId>>,
    /// Per-tenant earliest tenant-gate release per group, keyed by
    /// `(release + max_lag, group, correlation index)`. An entry exists exactly
    /// when its group has a pending obligation or an armed deadman, so the
    /// number of entries is the number of pending groups `max_absence_entries`
    /// bounds.
    deadlines: HashMap<Option<TenantId>, BTreeSet<(i64, GroupKey, usize)>>,
    /// Each pending group's tenant-gate key in `deadlines`, so its entry is
    /// found without a scan.
    deadline_of: HashMap<StateKey, i64>,
    /// Per-tenant source-gate deadlines, keyed by interned negated source set
    /// and `(fire_at, group, correlation index)`. Entries exist only for
    /// correlations with a non-zero max lag and an available source gate.
    source_deadlines: SourceDeadlineIndex,
    /// Each source-gated group's source set and `fire_at`, for removal without
    /// a scan.
    source_index: HashMap<StateKey, (SourceSetId, i64)>,
    /// Newest tenant clock at the last `last_alert` reclaim from the deadline
    /// path, which scans every entry and so runs at most once per second.
    last_alert_reclaimed_at: Option<i64>,
    /// Interned log-source sets of the negated refs of every absence
    /// correlation that resolves them all to detection rules.
    source_sets: Vec<Vec<SourceKey>>,
    /// Every source named by a loaded negated source set, tracked for clocks.
    tracked_sources: HashSet<SourceKey>,
    /// Display triples for tracked sources, for introspection and metrics.
    source_names: HashMap<SourceKey, LogSourceKey>,
    /// Per-tenant event-time clock per tracked source, advanced from the
    /// sources of detection hits while a non-zero max lag is configured.
    source_clocks: HashMap<Option<TenantId>, HashMap<SourceKey, i64>>,
    /// Whether any loaded absence correlation has a non-zero max lag.
    track_source_clocks: bool,
    /// Rule copies from per-schema engines that resolve negated refs, so the
    /// source gate sees the logsource each pipeline produces. When set, they
    /// replace the inner engine's rules, which never produce routed hits.
    extra_rule_sources: Option<Vec<RoutedRuleCopy>>,
}

impl CorrelationEngine {
    /// Create a new correlation engine with the given configuration.
    pub fn new(config: CorrelationConfig) -> Self {
        Self::with_engine(config, Engine::new())
    }
}

impl<L> CorrelationEngine<L> {
    /// Create a new correlation engine whose inner detection engine prunes
    /// with `extractor`, a custom [`ExtractLogSource`] implementation.
    pub fn with_logsource_extractor(config: CorrelationConfig, extractor: L) -> Self {
        Self::with_engine(config, Engine::with_logsource_extractor(extractor))
    }

    fn with_engine(config: CorrelationConfig, engine: Engine<L>) -> Self {
        CorrelationEngine {
            engine,
            correlations: Vec::new(),
            rule_index: HashMap::new(),
            rule_ids: Vec::new(),
            state: HashMap::new(),
            last_alert: HashMap::new(),
            event_buffers: HashMap::new(),
            event_ref_buffers: HashMap::new(),
            correlation_only_rules: std::collections::HashSet::new(),
            generated_rules: std::collections::HashSet::new(),
            config,
            pipelines: Vec::new(),
            untenanted_skipped: 0,
            future_skipped: 0,
            future_skip_logged: false,
            wall_clock: i64::MIN,
            high_water: i64::MIN,
            has_subsecond_time: false,
            tenant_keys: HashMap::new(),
            tenant_quota_evictions: 0,
            cap_evictions: 0,
            window_truncations: WindowTruncations::default(),
            next_event_seq: 1,
            retention: Vec::new(),
            retention_dirty: true,
            absence_counters: AbsenceCounters::default(),
            correlation_counters: CorrelationCounters::default(),
            maintenance: Vec::new(),
            reorder: HashMap::new(),
            reorder_total: 0,
            absence_cap_warned_at: None,
            absence_cap_warn_pending: 0,
            absence_compiled: false,
            retraction_compiled: false,
            fired_reclaimed_at: HashMap::new(),
            clocks: HashMap::new(),
            wall_clock_tenants: std::collections::HashSet::new(),
            deadlines: HashMap::new(),
            deadline_of: HashMap::new(),
            source_deadlines: HashMap::new(),
            source_index: HashMap::new(),
            last_alert_reclaimed_at: None,
            source_sets: Vec::new(),
            tracked_sources: HashSet::new(),
            source_names: HashMap::new(),
            source_clocks: HashMap::new(),
            track_source_clocks: false,
            extra_rule_sources: None,
        }
    }

    /// Add a pipeline to the engine.
    ///
    /// Pipelines are applied to rules during `add_rule` / `add_collection`.
    pub fn add_pipeline(&mut self, pipeline: Pipeline) {
        self.pipelines.push(pipeline);
        self.pipelines.sort_by_key(|p| p.priority);
    }

    /// Set global `include_event` on the inner detection engine.
    pub fn set_include_event(&mut self, include: bool) {
        self.engine.set_include_event(include);
    }

    /// Forward to [`crate::Engine::set_match_detail`] on the inner detection
    /// engine. Correlation detections inherit the level set here.
    pub fn set_match_detail(&mut self, level: crate::result::MatchDetailLevel) {
        self.engine.set_match_detail(level);
    }

    /// Forward to [`crate::Engine::set_reject_runtime_placeholders`]: refuse
    /// detection rules and filters that fill `expand` placeholders from event
    /// fields at match time.
    pub fn set_reject_runtime_placeholders(&mut self, reject: bool) {
        self.engine.set_reject_runtime_placeholders(reject);
    }

    /// Returns whether rules with runtime placeholders are refused.
    pub fn reject_runtime_placeholders(&self) -> bool {
        self.engine.reject_runtime_placeholders()
    }

    /// Forward to [`crate::Engine::set_bloom_prefilter`] on the inner
    /// detection engine. Off by default; the optimization helps only on
    /// substring-heavy rule sets paired with mostly-non-matching events.
    pub fn set_bloom_prefilter(&mut self, enabled: bool) {
        self.engine.set_bloom_prefilter(enabled);
    }

    /// Forward to [`crate::Engine::set_logsource_extractor`] on the inner
    /// detection engine. Correlation inherits logsource pruning, since
    /// `process_event` evaluates through this engine.
    pub fn set_logsource_extractor(&mut self, extractor: Option<L>) {
        self.engine.set_logsource_extractor(extractor);
    }

    /// Forward to [`crate::Engine::set_runtime_placeholder_budget`].
    pub fn set_runtime_placeholder_budget(&mut self, steps: u64) {
        self.engine.set_runtime_placeholder_budget(steps);
    }

    /// The steps one rule evaluation may spend on runtime placeholder and
    /// `fieldref` comparisons.
    pub fn runtime_placeholder_budget(&self) -> u64 {
        self.engine.runtime_placeholder_budget()
    }

    /// Runtime placeholder matches that ran out of budget on the inner
    /// engine.
    pub fn runtime_placeholder_budget_exceeded_total(&self) -> u64 {
        self.engine.runtime_placeholder_budget_exceeded_total()
    }

    /// The rules whose runtime placeholder matches ran out of budget on the
    /// inner engine.
    pub fn runtime_placeholder_budget_exceeded_rules(&self) -> Vec<crate::BudgetRunOut> {
        self.engine.runtime_placeholder_budget_exceeded_rules()
    }

    /// Total rule candidates pruned by logsource on the inner engine.
    pub fn logsource_pruned_total(&self) -> u64 {
        self.engine.logsource_pruned_total()
    }

    /// Total evaluate calls with no extractable event logsource (fail-open).
    pub fn logsource_absent_total(&self) -> u64 {
        self.engine.logsource_absent_total()
    }

    /// Forward to [`crate::Engine::set_bloom_max_bytes`] on the inner
    /// detection engine.
    pub fn set_bloom_max_bytes(&mut self, max_bytes: usize) {
        self.engine.set_bloom_max_bytes(max_bytes);
    }

    /// Forward to [`crate::Engine::set_cross_rule_ac`] on the inner
    /// detection engine. Off by default. Available behind the
    /// `daachorse-index` Cargo feature.
    #[cfg(feature = "daachorse-index")]
    pub fn set_cross_rule_ac(&mut self, enabled: bool) {
        self.engine.set_cross_rule_ac(enabled);
    }

    /// Forward to [`crate::Engine::cross_rule_ac_unindexed_fields`] on the
    /// inner detection engine. Available behind the `daachorse-index` Cargo
    /// feature.
    #[cfg(feature = "daachorse-index")]
    pub fn cross_rule_ac_unindexed_fields(&self) -> usize {
        self.engine.cross_rule_ac_unindexed_fields()
    }

    /// Set the global correlation event mode.
    ///
    /// - `None`: no event storage (default)
    /// - `Full`: compressed event bodies
    /// - `Refs`: lightweight timestamp + ID references
    pub fn set_correlation_event_mode(&mut self, mode: CorrelationEventMode) {
        self.config.correlation_event_mode = mode;
        self.retention_dirty = true;
    }

    /// Set the maximum number of events to store per correlation window group.
    /// Only meaningful when `correlation_event_mode` is not `None`.
    pub fn set_max_correlation_events(&mut self, max: usize) {
        self.config.max_correlation_events = max;
        self.retention_dirty = true;
    }

    /// Add a single detection rule.
    ///
    /// If pipelines are set, the rule is cloned and transformed before compilation.
    /// The inner engine receives the already-transformed rule directly (not through
    /// its own pipeline, to avoid double transformation).
    pub fn add_rule(&mut self, rule: &SigmaRule) -> Result<()> {
        if self.pipelines.is_empty() {
            self.apply_custom_attributes(&rule.custom_attributes);
            self.engine.add_rule(rule)?;
            let source = self
                .engine
                .rule_sources()
                .last()
                .copied()
                .unwrap_or_else(|| SourceKey::of(&rule.logsource));
            self.rule_ids.push((
                rule.id.clone(),
                rule.name.clone(),
                rule.title.clone(),
                source,
            ));
        } else {
            let mut transformed = rule.clone();
            apply_pipelines(&self.pipelines, &mut transformed)?;
            self.apply_custom_attributes(&transformed.custom_attributes);
            // Use compile_rule + add_compiled_rule to bypass inner engine's pipelines
            let compiled = crate::compiler::compile_rule(&transformed)?;
            self.engine.check_runtime_placeholders(&compiled)?;
            self.rule_ids.push((
                transformed.id.clone(),
                transformed.name.clone(),
                transformed.title.clone(),
                SourceKey::of(&compiled.logsource),
            ));
            self.engine.add_compiled_rule(compiled);
        }
        if self.absence_compiled {
            self.rebuild_source_sets();
        }
        Ok(())
    }

    /// Read `rsigma.*` custom attributes from a rule and apply them to the
    /// engine configuration.  This allows pipelines to influence engine
    /// behaviour via `SetCustomAttribute` transformations — the same pattern
    /// used by pySigma backends (e.g. pySigma-backend-loki).
    ///
    /// Supported attributes:
    /// - `rsigma.timestamp_field` — prepends a field name to the timestamp
    ///   extraction priority list so the correlation engine can find the
    ///   event timestamp in non-standard field names.
    /// - `rsigma.suppress` — sets the default suppression window (e.g. `5m`).
    ///   Only applied when the CLI did not already set `--suppress`.
    /// - `rsigma.action` — sets the default post-fire action (`alert`/`reset`).
    ///   Only applied when the CLI did not already set `--action`.
    fn apply_custom_attributes(
        &mut self,
        attrs: &std::collections::HashMap<String, yaml_serde::Value>,
    ) {
        // rsigma.timestamp_field — prepend to priority list, skip duplicates
        if let Some(field) = attrs.get("rsigma.timestamp_field").and_then(|v| v.as_str())
            && !self.config.timestamp_fields.iter().any(|f| f == field)
        {
            self.config.timestamp_fields.insert(0, field.to_string());
        }

        // rsigma.suppress — only when CLI didn't already set one
        if let Some(val) = attrs.get("rsigma.suppress").and_then(|v| v.as_str())
            && self.config.suppress.is_none()
            && let Ok(ts) = rsigma_parser::Timespan::parse(val)
        {
            self.config.suppress = Some(ts.seconds);
        }

        // rsigma.action — only when CLI left it at the default (Alert)
        if let Some(val) = attrs.get("rsigma.action").and_then(|v| v.as_str())
            && self.config.action_on_match == CorrelationAction::Alert
            && let Ok(a) = val.parse::<CorrelationAction>()
        {
            self.config.action_on_match = a;
        }
    }

    /// Add a single correlation rule.
    pub fn add_correlation(&mut self, corr: &CorrelationRule) -> Result<()> {
        self.push_correlation(corr)?;
        self.rebuild_source_sets();
        Ok(())
    }

    fn push_correlation(&mut self, corr: &CorrelationRule) -> Result<()> {
        let owned;
        let effective = if self.pipelines.is_empty() {
            corr
        } else {
            owned = {
                let mut c = corr.clone();
                apply_pipelines_to_correlation(&self.pipelines, &mut c)?;
                c
            };
            &owned
        };

        // Apply engine-level custom attributes from the (possibly transformed)
        // correlation rule (e.g. rsigma.timestamp_field).
        self.apply_custom_attributes(&effective.custom_attributes);

        let compiled = compile_correlation_with(
            effective,
            self.config.absence_max_lag,
            self.config.absence_retract,
        )?;
        let idx = self.correlations.len();

        // Index by each referenced rule ID/name
        for rule_ref in &compiled.rule_refs {
            self.rule_index
                .entry(rule_ref.clone())
                .or_default()
                .push(idx);
        }

        // A rule is standalone when any referencing correlation requests it,
        // regardless of the order in which correlations are loaded.
        for rule_ref in &compiled.rule_refs {
            if compiled.generate {
                self.generated_rules.insert(rule_ref.clone());
                self.correlation_only_rules.remove(rule_ref);
            } else if !self.generated_rules.contains(rule_ref) {
                self.correlation_only_rules.insert(rule_ref.clone());
            }
        }

        if let Some(absence) = &compiled.absence {
            self.absence_compiled = true;
            self.retraction_compiled |= absence.retract_secs.is_some();
        }
        self.correlations.push(compiled);
        self.retention_dirty = true;
        Ok(())
    }

    /// Add all rules and correlations from a parsed collection.
    ///
    /// Detection rules are added first (so they're available for correlation
    /// references), then correlation rules. Detection rules are compiled
    /// sequentially and then pushed to the inner engine in a single batch,
    /// so the inverted index and bloom filter are rebuilt exactly once for
    /// the whole collection. Without this batching, large rule sets
    /// (multi-thousand rules) hit an O(N²) rebuild cost on load.
    pub fn add_collection(&mut self, collection: &SigmaCollection) -> Result<()> {
        // Filters are compiled once and shared by their rules, rewritten by
        // the pipelines as in `Engine::add_collection`.
        let mut filters = self.engine.filter_set(collection);
        let mut compiled_batch = Vec::with_capacity(collection.rules.len());
        for source in &collection.rules {
            let transformed;
            let rule = if self.pipelines.is_empty() {
                source
            } else {
                let mut owned = source.clone();
                apply_pipelines(&self.pipelines, &mut owned)?;
                transformed = owned;
                &transformed
            };
            self.apply_custom_attributes(&rule.custom_attributes);
            // Bypass the inner engine's pipelines (would double-transform)
            let mut compiled = crate::compiler::compile_rule(rule)?;
            compiled.filters = filters.for_rule(source, &self.pipelines)?;
            self.engine.check_loaded_rule(&compiled)?;
            self.rule_ids.push((
                rule.id.clone(),
                rule.name.clone(),
                rule.title.clone(),
                SourceKey::of(&compiled.logsource),
            ));
            compiled_batch.push(compiled);
        }
        filters.warn_unapplied();
        self.engine.extend_compiled_rules(compiled_batch);
        for corr in &collection.correlations {
            self.push_correlation(corr)?;
        }
        self.validate_rule_refs()?;
        self.detect_correlation_cycles()?;
        self.validate_chained_fields()?;
        self.rebuild_source_sets();
        Ok(())
    }

    /// Reject a correlation over another correlation that needs a field the
    /// child's firings do not carry. A child firing carries only its group-by
    /// fields, so every parent group-by field (resolved through the parent's
    /// aliases for the child) and, for a value-aggregating parent, every
    /// condition field must be among them. Without this the parent would never
    /// group or never aggregate a value, and so never fire.
    fn validate_chained_fields(&self) -> Result<()> {
        let detection_refs: std::collections::HashSet<&str> = self
            .rule_ids
            .iter()
            .flat_map(|(id, name, _, _)| id.iter().chain(name.iter()).map(String::as_str))
            .collect();
        let mut children: HashMap<&str, usize> = HashMap::new();
        for (idx, corr) in self.correlations.iter().enumerate() {
            for key in corr.id.iter().chain(corr.name.iter()) {
                children.insert(key.as_str(), idx);
            }
        }
        let label = |corr: &CompiledCorrelation| {
            corr.id
                .as_deref()
                .or(corr.name.as_deref())
                .unwrap_or(&corr.title)
                .to_string()
        };

        for parent in &self.correlations {
            for rule_ref in &parent.rule_refs {
                if detection_refs.contains(rule_ref.as_str()) {
                    continue;
                }
                let Some(&child_idx) = children.get(rule_ref.as_str()) else {
                    continue;
                };
                let child = &self.correlations[child_idx];
                let carried: Vec<&str> = child.group_by.iter().map(|f| f.name()).collect();
                let require = |field: &str| -> Result<()> {
                    if carried.contains(&field) {
                        return Ok(());
                    }
                    Err(EvalError::CorrelationError(format!(
                        "correlation '{}' needs field '{field}' from correlation '{}', whose results \
                         carry only its group-by fields ({}); add '{field}' to the group-by of '{}'",
                        label(parent),
                        label(child),
                        carried.join(", "),
                        label(child),
                    )))
                };
                for field in &parent.group_by {
                    require(field.resolve(&[rule_ref.as_str()]))?;
                }
                if matches!(
                    parent.correlation_type,
                    CorrelationType::ValueCount
                        | CorrelationType::ValueSum
                        | CorrelationType::ValueAvg
                        | CorrelationType::ValuePercentile
                        | CorrelationType::ValueMedian
                ) {
                    for field in parent.condition.field.iter().flatten() {
                        require(field)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Register detection-rule copies from per-schema engines so a negated ref
    /// resolves to the logsource each pipeline produces.
    pub(crate) fn register_rule_sources<I>(&mut self, rules: I)
    where
        I: IntoIterator<Item = (Option<String>, Option<String>, SourceKey, LogSourceKey)>,
    {
        let copies = self.extra_rule_sources.get_or_insert_with(Vec::new);
        let mut seen: HashSet<_> = copies.iter().cloned().collect();
        for entry in rules {
            if seen.insert(entry.clone()) {
                copies.push(entry);
            }
        }
        self.rebuild_source_sets();
    }

    /// Resolve every absence correlation's negated refs to detection rules and
    /// intern their source sets.
    fn rebuild_source_sets(&mut self) {
        if !self.correlations.iter().any(|corr| corr.absence.is_some()) {
            self.source_sets.clear();
            self.tracked_sources.clear();
            self.source_names.clear();
            self.source_clocks.clear();
            self.track_source_clocks = false;
            self.source_deadlines.clear();
            self.source_index.clear();
            return;
        }

        fn add_identity<'a>(
            identities: &mut HashMap<&'a str, Vec<(SourceKey, LogSourceKey)>>,
            id: &'a Option<String>,
            name: &'a Option<String>,
            source: SourceKey,
            display: &LogSourceKey,
        ) {
            for key in id.iter().chain(name.iter()) {
                let entry = identities.entry(key.as_str()).or_default();
                if !entry.iter().any(|(known, _)| *known == source) {
                    entry.push((source, display.clone()));
                }
            }
        }

        let mut identities: HashMap<&str, Vec<(SourceKey, LogSourceKey)>> = HashMap::new();
        match &self.extra_rule_sources {
            Some(copies) => {
                for (id, name, source, display) in copies {
                    add_identity(&mut identities, id, name, *source, display);
                }
            }
            None => {
                let sources = self.engine.rule_sources();
                for (rule, source) in self.engine.rules().iter().zip(sources) {
                    add_identity(
                        &mut identities,
                        &rule.id,
                        &rule.name,
                        *source,
                        &LogSourceKey::of(&rule.logsource),
                    );
                }
            }
        }

        let mut sets: Vec<Vec<SourceKey>> = Vec::new();
        let mut interned: HashMap<Vec<SourceKey>, SourceSetId> = HashMap::new();
        let mut resolved: Vec<Option<SourceSetId>> = vec![None; self.correlations.len()];
        let mut names: HashMap<SourceKey, LogSourceKey> = HashMap::new();
        let mut track = false;

        for (idx, corr) in self.correlations.iter().enumerate() {
            let Some(absence) = corr.absence.as_ref() else {
                continue;
            };
            if absence.max_lag_secs > 0 {
                track = true;
            }
            let mut set: Vec<SourceKey> = Vec::new();
            let mut available = true;
            for negated in &absence.negated {
                let Some(copies) = identities.get(negated.as_str()) else {
                    available = false;
                    break;
                };
                for (source, display) in copies {
                    if !set.contains(source) {
                        set.push(*source);
                    }
                    names.entry(*source).or_insert_with(|| display.clone());
                }
            }
            if available {
                set.sort_unstable();
                let id = *interned.entry(set).or_insert_with_key(|set| {
                    sets.push(set.clone());
                    sets.len() - 1
                });
                resolved[idx] = Some(id);
            }
        }

        for (idx, corr) in self.correlations.iter_mut().enumerate() {
            if let Some(absence) = corr.absence.as_mut() {
                absence.negated_sources = resolved[idx];
            }
        }

        self.track_source_clocks = track;
        self.tracked_sources = if track {
            sets.iter().flatten().copied().collect()
        } else {
            HashSet::new()
        };
        self.source_sets = sets;
        self.source_names = names;
        if self.track_source_clocks {
            let tracked = self.tracked_sources.clone();
            self.source_clocks.retain(|_, clocks| {
                clocks.retain(|source, _| tracked.contains(source));
                !clocks.is_empty()
            });
        } else {
            self.source_clocks.clear();
        }

        // Set ids are renumbered, so pending groups are indexed again.
        self.source_deadlines.clear();
        self.source_index.clear();
        let pending: Vec<StateKey> = self
            .state
            .iter()
            .filter(|(_, state)| state.absence_pending())
            .map(|(key, _)| key.clone())
            .collect();
        for key in pending {
            self.refresh_source_index(&key);
        }
    }

    /// Every tracked source's clock for `tenant`, ordered by display triple.
    pub fn source_clocks(&self, tenant: Option<&TenantId>) -> Vec<(LogSourceKey, i64)> {
        let Some(clocks) = self.source_clocks.get(&tenant.cloned()) else {
            return Vec::new();
        };
        let mut out: Vec<(LogSourceKey, i64)> = clocks
            .iter()
            .filter_map(|(source, clock)| {
                self.source_names
                    .get(source)
                    .map(|name| (name.clone(), *clock))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The minimum clock over a correlation's negated source set for `tenant`,
    /// or `None` when the set is unavailable or a source has no clock yet.
    fn source_gate_clock(&self, corr_idx: usize, tenant: Option<&TenantId>) -> Option<i64> {
        let set_id = self
            .correlations
            .get(corr_idx)
            .and_then(|correlation| correlation.absence.as_ref())
            .and_then(|absence| absence.negated_sources)?;
        let set = self.source_sets.get(set_id)?;
        let clocks = self.source_clocks.get(&tenant.cloned())?;
        let mut minimum = i64::MAX;
        for source in set {
            minimum = minimum.min(*clocks.get(source)?);
        }
        Some(minimum)
    }

    /// Validate that every correlation's `rule_refs` resolve to at least one
    /// known detection rule (by ID or name) or another correlation (by ID or name).
    fn validate_rule_refs(&self) -> Result<()> {
        let mut known: std::collections::HashSet<&str> = std::collections::HashSet::new();

        for (id, name, _, _) in &self.rule_ids {
            if let Some(id) = id {
                known.insert(id.as_str());
            }
            if let Some(name) = name {
                known.insert(name.as_str());
            }
        }
        for corr in &self.correlations {
            if let Some(ref id) = corr.id {
                known.insert(id.as_str());
            }
            if let Some(ref name) = corr.name {
                known.insert(name.as_str());
            }
        }

        for corr in &self.correlations {
            for rule_ref in &corr.rule_refs {
                if !known.contains(rule_ref.as_str()) {
                    return Err(EvalError::UnknownRuleRef(rule_ref.clone()));
                }
            }
        }
        Ok(())
    }

    /// Detect cycles in the correlation reference graph.
    ///
    /// Builds a directed graph where each correlation (identified by its id/name)
    /// has edges to the correlations it references via `rule_refs`. Uses DFS with
    /// a "gray/black" coloring scheme to detect back-edges (cycles).
    ///
    /// Returns `Err(EvalError::CorrelationCycle)` if a cycle is found.
    fn detect_correlation_cycles(&self) -> Result<()> {
        // Build a set of all correlation identifiers (id and/or name)
        let mut corr_identifiers: HashMap<&str, usize> = HashMap::new();
        for (idx, corr) in self.correlations.iter().enumerate() {
            if let Some(ref id) = corr.id {
                corr_identifiers.insert(id.as_str(), idx);
            }
            if let Some(ref name) = corr.name {
                corr_identifiers.insert(name.as_str(), idx);
            }
        }

        // Build adjacency list: corr index → set of corr indices it references
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); self.correlations.len()];
        for (idx, corr) in self.correlations.iter().enumerate() {
            for rule_ref in &corr.rule_refs {
                if let Some(&target_idx) = corr_identifiers.get(rule_ref.as_str()) {
                    adj[idx].push(target_idx);
                }
            }
        }

        if let Some(cycle) = find_cycle(&adj) {
            let names: Vec<String> = cycle
                .iter()
                .map(|&i| {
                    self.correlations[i]
                        .id
                        .as_deref()
                        .or(self.correlations[i].name.as_deref())
                        .unwrap_or(&self.correlations[i].title)
                        .to_string()
                })
                .collect();
            return Err(crate::error::EvalError::CorrelationCycle(
                names.join(" -> "),
            ));
        }
        Ok(())
    }

    /// Process an event, extracting the timestamp from configured event fields.
    ///
    /// When no timestamp field is found, the `timestamp_fallback` policy applies:
    /// - `WallClock`: use `Utc::now()` (good for real-time streaming)
    /// - `Skip`: return detections only, skip correlation state updates
    pub fn process_event<E: Event>(&mut self, event: &E) -> ProcessResult
    where
        L: ExtractLogSource<E>,
    {
        self.process_event_for_tenant(event, None)
    }

    /// Process an event as `tenant`, extracting the timestamp from configured
    /// event fields.
    ///
    /// The tenant keys every window this event touches; correlation results
    /// carry it. `None` is the untenanted bucket used when tenancy is off.
    pub fn process_event_for_tenant<E: Event>(
        &mut self,
        event: &E,
        tenant: Option<&TenantId>,
    ) -> ProcessResult
    where
        L: ExtractLogSource<E>,
    {
        let (detections, event_logsource) = self.engine.evaluate_identified(event);
        self.correlate_identified_detections_for_tenant(
            event,
            detections,
            tenant,
            event_logsource.as_ref(),
            None,
        )
    }

    /// Run the correlation layer over externally-produced detections.
    ///
    /// Like [`process_event`](Self::process_event) but the detections are
    /// supplied by the caller instead of computed by this engine's inner
    /// detection engine. This lets a multi-engine router run detection in a
    /// per-schema engine and still feed every detection into one shared
    /// correlation store. Timestamp extraction and the `timestamp_fallback`
    /// policy match `process_event`. Rule identity is recovered as in
    /// [`process_with_detections`](Self::process_with_detections).
    pub fn correlate_detections(
        &mut self,
        event: &impl Event,
        all_detections: Vec<EvaluationResult>,
    ) -> ProcessResult {
        self.correlate_detections_for_tenant(event, all_detections, None)
    }

    /// Like [`correlate_detections`](Self::correlate_detections) but as
    /// `tenant`.
    pub fn correlate_detections_for_tenant(
        &mut self,
        event: &impl Event,
        all_detections: Vec<EvaluationResult>,
        tenant: Option<&TenantId>,
    ) -> ProcessResult {
        let identities = all_detections
            .iter()
            .map(|detection| self.find_rule_identity(detection))
            .collect();
        self.correlate_with_identities(event, all_detections, identities, tenant, None, None)
    }

    /// Run the correlation layer over detections identified by this engine's
    /// rule table, keying every window by `tenant`.
    pub(crate) fn correlate_identified_detections_for_tenant(
        &mut self,
        event: &impl Event,
        detections: Vec<IdentifiedEvaluation>,
        tenant: Option<&TenantId>,
        event_logsource: Option<&LogSource>,
        mapping: Option<&Arc<HashMap<String, Vec<String>>>>,
    ) -> ProcessResult {
        let (all_detections, identities) = split_identified(detections);
        self.correlate_with_identities(
            event,
            all_detections,
            identities,
            tenant,
            event_logsource,
            mapping,
        )
    }

    fn correlate_with_identities(
        &mut self,
        event: &impl Event,
        all_detections: Vec<EvaluationResult>,
        identities: Vec<RuleIdentity>,
        tenant: Option<&TenantId>,
        event_logsource: Option<&LogSource>,
        mapping: Option<&Arc<HashMap<String, Vec<String>>>>,
    ) -> ProcessResult {
        let (ts, advances_clock) = match self.extract_event_timestamp(event) {
            Some(ts) => (ts, true),
            None => match self.config.timestamp_fallback {
                TimestampFallback::WallClock => {
                    (EventTime::from_seconds(Utc::now().timestamp()), false)
                }
                TimestampFallback::Skip => {
                    // Still surface detections, but skip correlation state.
                    return self.filter_detections(all_detections, &identities);
                }
            },
        };
        self.process_with_detection_identities(
            event,
            all_detections,
            identities,
            ts,
            tenant,
            advances_clock,
            event_logsource,
            mapping,
        )
    }

    /// Process an event with an explicit Unix epoch timestamp (seconds).
    ///
    /// The timestamp is clamped to the range of nonnegative millisecond
    /// timestamps, then bounded by the wall clock as described on [`CorrelationConfig::max_future_skew`]. With
    /// [`CorrelationConfig::clamp_future_timestamps`] disabled, only the
    /// overflow clamp applies, so a timestamp in the future is not moved back
    /// to the wall clock.
    pub fn process_event_at<E: Event>(&mut self, event: &E, timestamp_secs: i64) -> ProcessResult
    where
        L: ExtractLogSource<E>,
    {
        self.process_event_at_for_tenant(event, timestamp_secs, None)
    }

    /// Like [`process_event_at`](Self::process_event_at) but as `tenant`.
    pub fn process_event_at_for_tenant<E: Event>(
        &mut self,
        event: &E,
        timestamp_secs: i64,
        tenant: Option<&TenantId>,
    ) -> ProcessResult
    where
        L: ExtractLogSource<E>,
    {
        let (detections, event_logsource) = self.engine.evaluate_identified(event);
        let (all_detections, identities) = split_identified(detections);
        self.process_with_detection_identities(
            event,
            all_detections,
            identities,
            EventTime::from_seconds(timestamp_secs),
            tenant,
            true,
            event_logsource.as_ref(),
            None,
        )
    }

    /// Process an event with pre-computed detection results.
    ///
    /// Enables external parallelism: callers can run detection (via
    /// [`evaluate`](Self::evaluate)) in parallel, then feed results here
    /// sequentially for stateful correlation.
    ///
    /// A result carries its rule's `id` but not its `name`, so a detection
    /// from a rule without an `id` is matched to its rule by title and feeds
    /// no correlation when several such rules share that title.
    /// [`process_event_at`](Self::process_event_at) and
    /// [`process_batch`](Self::process_batch) keep the compiled identity.
    pub fn process_with_detections(
        &mut self,
        event: &impl Event,
        all_detections: Vec<EvaluationResult>,
        timestamp_secs: i64,
    ) -> ProcessResult {
        self.process_with_detections_for_tenant(event, all_detections, timestamp_secs, None)
    }

    /// Like [`process_with_detections`](Self::process_with_detections) but as
    /// `tenant`.
    pub fn process_with_detections_for_tenant(
        &mut self,
        event: &impl Event,
        all_detections: Vec<EvaluationResult>,
        timestamp_secs: i64,
        tenant: Option<&TenantId>,
    ) -> ProcessResult {
        let identities = all_detections
            .iter()
            .map(|detection| self.find_rule_identity(detection))
            .collect();
        self.process_with_detection_identities(
            event,
            all_detections,
            identities,
            EventTime::from_seconds(timestamp_secs),
            tenant,
            true,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_correlation(
        &mut self,
        event: &impl Event,
        identities: &[RuleIdentity],
        time: EventTime,
        tenant: Option<&TenantId>,
        advances_clock: bool,
        event_logsource: Option<&LogSource>,
    ) -> Vec<(EvaluationResult, usize)> {
        let timestamp_secs = time.seconds().clamp(0, i64::MAX / 2);

        // A shared `None` bucket is never allowed when tenancy is required:
        // skip the event's correlation update and count it.
        if self.config.require_tenant && tenant.is_none() {
            self.untenanted_skipped += 1;
            return Vec::new();
        }

        let Some(timestamp_secs) = self.bound_by_wall_clock(timestamp_secs, identities) else {
            return Vec::new();
        };
        let time = time.clamped_to(timestamp_secs);
        self.high_water = self.high_water.max(time.0);
        self.has_subsecond_time |= time.0.rem_euclid(MILLIS_PER_SECOND) != 0;

        // Memory management: evict before adding new state to enforce the
        // limit. Pending absence groups are bounded by `max_absence_entries`
        // and never evicted, so they do not count toward it.
        if self.state.len().saturating_sub(self.absence_pending()) >= self.config.max_state_entries
        {
            self.evict_all(time);
        }

        if self.retention_dirty {
            self.refresh_retention();
        }

        let absence = self.has_absence_correlations();

        // Step 1: advance the tenant's event-time clock and fire deadlines that
        // passed before this event.
        let mut pre = Vec::new();
        if absence && !advances_clock {
            if !self.wall_clock_tenants.contains(&tenant.cloned()) {
                self.wall_clock_tenants.insert(tenant.cloned());
            }
        } else if absence {
            if !self.wall_clock_tenants.is_empty() {
                self.wall_clock_tenants.remove(&tenant.cloned());
            }
            let tenant_key = tenant.cloned();
            let moved = self
                .clocks
                .get(&tenant_key)
                .is_none_or(|&clock| timestamp_secs > clock);
            if moved {
                self.clocks.insert(tenant_key.clone(), timestamp_secs);
                self.expire_fired_records(&tenant_key, timestamp_secs);
            }
            let mut changed_sources = HashSet::new();
            if self.track_source_clocks {
                let tracked = &self.tracked_sources;
                let clocks = self.source_clocks.entry(tenant_key.clone()).or_default();
                for identity in identities {
                    if let Some(source) = identity.source
                        && tracked.contains(&source)
                    {
                        let clock = clocks.entry(source).or_insert(timestamp_secs);
                        *clock = (*clock).max(timestamp_secs);
                        changed_sources.insert(source);
                    }
                }
                if let Some(event_ls) = event_logsource {
                    for (source, name) in &self.source_names {
                        if tracked.contains(source) && source_compatible(name, event_ls) {
                            let clock = clocks.entry(*source).or_insert(timestamp_secs);
                            *clock = (*clock).max(timestamp_secs);
                            changed_sources.insert(*source);
                        }
                    }
                }
            }
            if !changed_sources.is_empty() {
                pre.extend(self.fire_due_source_gate(tenant, Some(&changed_sources)));
            }
            if moved {
                pre.extend(self.fire_due_tenant_gate(tenant, timestamp_secs));
            }
        }

        let event_seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);

        // Feed detection matches into correlations
        let mut correlations: Vec<EvaluationResult> = Vec::new();
        let mut fired_indices = Vec::new();
        let mut fired_retained = Vec::new();
        let mut settled = Vec::new();
        self.feed_detections(
            event,
            identities,
            time,
            tenant,
            event_seq,
            &mut correlations,
            &mut fired_indices,
            &mut fired_retained,
            &mut settled,
        );

        // Chain — parent firings go into a separate vec so we do not
        // alias `correlations` as both the input slice and the output.
        // Retractions and restored alerts are already settled and never
        // feed parents again.
        let mut chained = Vec::new();
        let mut chained_indices = Vec::new();
        self.chain_correlations(
            &correlations,
            &fired_indices,
            fired_retained,
            time,
            &mut chained,
            &mut chained_indices,
        );
        let mut direct: Vec<(EvaluationResult, usize)> =
            correlations.into_iter().zip(fired_indices).collect();
        direct.extend(chained.into_iter().zip(chained_indices));

        // Step 3: fire deadlines that became due while applying this event,
        // such as an obligation opened by a late positive hit that is already
        // overdue. Due is relative to the tenant clock, which a late event does
        // not move.
        let mut post = Vec::new();
        if absence {
            let clock = self.clock(tenant).unwrap_or(timestamp_secs);
            post = self.fire_due_source_gate(tenant, None);
            post.extend(self.fire_due_tenant_gate(tenant, clock));
        }

        let mut fired = pre;
        fired.extend(direct);
        fired.extend(settled);
        fired.extend(post);
        fired
    }

    /// Apply one event's correlation input, holding it when a reorder window is
    /// configured until the watermark passes it.
    #[allow(clippy::too_many_arguments)]
    fn process_with_detection_identities(
        &mut self,
        event: &impl Event,
        all_detections: Vec<EvaluationResult>,
        identities: Vec<RuleIdentity>,
        time: EventTime,
        tenant: Option<&TenantId>,
        advances_clock: bool,
        event_logsource: Option<&LogSource>,
        mapping: Option<&Arc<HashMap<String, Vec<String>>>>,
    ) -> ProcessResult {
        if self.config.reorder_window == 0 {
            let mut fired = if self.reorder.is_empty() {
                Vec::new()
            } else {
                self.release_all_held()
            };
            fired.extend(self.apply_correlation(
                event,
                &identities,
                time,
                tenant,
                advances_clock,
                event_logsource,
            ));
            let mut out = self.filter_detections(all_detections, &identities);
            out.extend(self.visible_correlations(fired));
            return out;
        }

        let timestamp_secs = time.seconds().clamp(0, i64::MAX / 2);
        if self.config.require_tenant && tenant.is_none() {
            self.untenanted_skipped += 1;
            return self.filter_detections(all_detections, &identities);
        }
        let Some(timestamp_secs) = self.bound_by_wall_clock(timestamp_secs, &identities) else {
            return self.filter_detections(all_detections, &identities);
        };

        let time = time.clamped_to(timestamp_secs);
        let window = self.config.reorder_window as i64;
        let tenant_key = tenant.cloned();
        let mut watermark = {
            let state = self.reorder.entry(tenant_key.clone()).or_default();
            if advances_clock {
                state.advance_max_seen(timestamp_secs, window)
            } else {
                state.watermark
            }
        };

        // An event stamped with the wall clock has no event time to order by,
        // so it is applied at once and never held.
        let mut fired = Vec::new();
        if !advances_clock || timestamp_secs <= watermark {
            if advances_clock {
                self.correlation_counters.reorder_late += 1;
            }
            fired.extend(self.apply_correlation(
                event,
                &identities,
                time,
                tenant,
                advances_clock,
                event_logsource,
            ));
        } else if self.feeds_correlation(&identities) {
            // The cap spans every tenant. At it, this tenant's oldest event is
            // released early, or this event is applied at once when the
            // tenant holds nothing.
            let mut apply_now = false;
            if self.reorder_total >= self.config.max_reorder_events {
                self.correlation_counters.reorder_forced += 1;
                match self
                    .reorder
                    .get_mut(&tenant_key)
                    .and_then(ReorderState::pop_oldest)
                {
                    Some(oldest) => {
                        self.reorder_total -= 1;
                        watermark = self
                            .reorder
                            .get_mut(&tenant_key)
                            .map_or(oldest.ts, |state| state.raise_watermark(oldest.ts));
                        fired.extend(self.release_one(oldest, tenant));
                    }
                    None => apply_now = true,
                }
            }
            if apply_now {
                fired.extend(self.apply_correlation(
                    event,
                    &identities,
                    time,
                    tenant,
                    advances_clock,
                    event_logsource,
                ));
            } else {
                self.reorder
                    .entry(tenant_key.clone())
                    .or_default()
                    .hold(HeldEvent {
                        ts: timestamp_secs,
                        millis: time.millis(),
                        seq: 0,
                        event: event.to_json(),
                        identities: identities.clone(),
                        mapping: mapping.cloned(),
                        logsource: event_logsource.cloned(),
                    });
                self.reorder_total += 1;
            }
        } else if self.track_source_clocks {
            fired.extend(self.advance_source_clocks_to(
                tenant,
                &identities,
                event_logsource,
                timestamp_secs.min(watermark),
            ));
        }

        fired.extend(self.release_due(tenant, watermark));

        // Absence firing never runs ahead of released input.
        if self.has_absence_correlations() {
            let clock = self.clocks.entry(tenant_key.clone()).or_insert(watermark);
            *clock = (*clock).max(watermark);
            let clock = *clock;
            self.expire_fired_records(&tenant_key, clock);
            let mut gates = self.fire_due_source_gate(tenant, None);
            gates.extend(self.fire_due_tenant_gate(tenant, clock));
            fired.extend(gates);
        }

        let mut out = self.filter_detections(all_detections, &identities);
        out.extend(self.visible_correlations(fired));
        out
    }

    /// Release every held event at or before `watermark`, applying its
    /// correlation input in `(ts, seq)` order.
    fn release_due(
        &mut self,
        tenant: Option<&TenantId>,
        watermark: i64,
    ) -> Vec<(EvaluationResult, usize)> {
        let tenant_key = tenant.cloned();
        let due = self
            .reorder
            .get_mut(&tenant_key)
            .map_or_else(Vec::new, |state| state.pop_due(watermark));
        self.reorder_total = self.reorder_total.saturating_sub(due.len());
        let mut fired = Vec::new();
        for held in due {
            fired.extend(self.release_one(held, tenant));
        }
        fired
    }

    /// Apply every held event, each tenant's in `(ts, seq)` order. With the
    /// reorder window off, this applies events an imported snapshot held.
    fn release_all_held(&mut self) -> Vec<(EvaluationResult, usize)> {
        let mut released = Vec::new();
        let tenants: Vec<Option<TenantId>> = self.reorder.keys().cloned().collect();
        for tenant in tenants {
            let held = self
                .reorder
                .get_mut(&tenant)
                .map(ReorderState::drain)
                .unwrap_or_default();
            self.reorder_total = self.reorder_total.saturating_sub(held.len());
            for event in held {
                released.extend(self.release_one(event, tenant.as_ref()));
            }
        }
        if self.config.reorder_window == 0 {
            self.reorder.clear();
        }
        released
    }

    fn release_one(
        &mut self,
        held: HeldEvent,
        tenant: Option<&TenantId>,
    ) -> Vec<(EvaluationResult, usize)> {
        let time = held.time();
        let event = JsonEvent::owned(held.event);
        match held.mapping {
            Some(mapping) => {
                let mapped = MappedEvent::new(&event, &mapping);
                self.apply_correlation(
                    &mapped,
                    &held.identities,
                    time,
                    tenant,
                    true,
                    held.logsource.as_ref(),
                )
            }
            None => self.apply_correlation(
                &event,
                &held.identities,
                time,
                tenant,
                true,
                held.logsource.as_ref(),
            ),
        }
    }

    /// Advance tracked source clocks from the matched rules' sources and the
    /// extracted event logsource, capped at `cap`.
    fn advance_source_clocks_to(
        &mut self,
        tenant: Option<&TenantId>,
        identities: &[RuleIdentity],
        logsource: Option<&LogSource>,
        cap: i64,
    ) -> Vec<(EvaluationResult, usize)> {
        let tenant_key = tenant.cloned();
        let tracked = &self.tracked_sources;
        let clocks = self.source_clocks.entry(tenant_key.clone()).or_default();
        let mut changed = HashSet::new();
        for source in identities.iter().filter_map(|identity| identity.source) {
            if tracked.contains(&source) {
                let clock = clocks.entry(source).or_insert(cap);
                *clock = (*clock).max(cap);
                changed.insert(source);
            }
        }
        if let Some(logsource) = logsource {
            for (source, name) in &self.source_names {
                if tracked.contains(source) && source_compatible(name, logsource) {
                    let clock = clocks.entry(*source).or_insert(cap);
                    *clock = (*clock).max(cap);
                    changed.insert(*source);
                }
            }
        }
        if changed.is_empty() {
            return Vec::new();
        }
        self.fire_due_source_gate(tenant, Some(&changed))
    }

    /// Number of correlation events currently held for reordering.
    pub fn reorder_held(&self) -> usize {
        self.reorder_total
    }

    /// Tenants with correlation events held for reordering.
    pub fn reorder_tenants(&self) -> Vec<Option<TenantId>> {
        let mut tenants: Vec<Option<TenantId>> = self
            .reorder
            .iter()
            .filter(|(_, state)| state.len() > 0)
            .map(|(tenant, _)| tenant.clone())
            .collect();
        tenants.sort();
        tenants
    }

    /// Whether correlation input is held for event-time reordering.
    pub fn reorders(&self) -> bool {
        self.config.reorder_window > 0
    }

    /// The tenant's reorder watermark, when it has one.
    pub fn watermark(&self, tenant: Option<&TenantId>) -> Option<i64> {
        self.reorder
            .get(&tenant.cloned())
            .map(|state| state.watermark)
    }

    /// Keep only correlation results whose rule is not correlation-only under
    /// the current `emit_detections` configuration.
    fn visible_correlations(&self, fired: Vec<(EvaluationResult, usize)>) -> Vec<EvaluationResult> {
        fired
            .into_iter()
            .filter(|(_, idx)| {
                let corr = &self.correlations[*idx];
                let identities = corr.id.as_deref().into_iter().chain(corr.name.as_deref());
                !self.is_correlation_only(identities)
            })
            .map(|(result, _)| result)
            .collect()
    }

    /// Number of events skipped by `require_tenant` because they carried no
    /// tenant.
    pub fn untenanted_skipped(&self) -> u64 {
        self.untenanted_skipped
    }

    /// Events skipped by `require_tenant` since the previous call, draining the
    /// counter.
    pub fn take_untenanted_skipped(&mut self) -> u64 {
        std::mem::take(&mut self.untenanted_skipped)
    }

    /// Number of events skipped for correlation because their timestamp was
    /// more than [`CorrelationConfig::max_future_skew`] ahead of the wall
    /// clock.
    pub fn future_skipped(&self) -> u64 {
        self.future_skipped
    }

    /// Events skipped for a future timestamp since the previous call,
    /// draining the counter.
    pub fn take_future_skipped(&mut self) -> u64 {
        std::mem::take(&mut self.future_skipped)
    }

    /// Bound an event timestamp by the wall clock: `None` when it is more than
    /// `max_future_skew` ahead, the wall clock when it is ahead by less, and
    /// `ts` otherwise. A skip is counted only when the event would have fed a
    /// correlation.
    ///
    /// Returns `ts` unchanged without moving the wall clock or counting a skip
    /// when [`CorrelationConfig::clamp_future_timestamps`] is `false`.
    fn bound_by_wall_clock(&mut self, ts: i64, identities: &[RuleIdentity]) -> Option<i64> {
        if !self.config.clamp_future_timestamps {
            return Some(ts);
        }
        if ts <= self.wall_clock {
            return Some(ts);
        }
        self.wall_clock = self.wall_clock.max(Utc::now().timestamp());
        if ts <= self.wall_clock {
            return Some(ts);
        }
        let lead = ts - self.wall_clock;
        if lead <= skew_secs(self.config.max_future_skew) {
            return Some(self.wall_clock);
        }
        if self.feeds_correlation(identities) {
            self.future_skipped += 1;
            if !self.future_skip_logged {
                self.future_skip_logged = true;
                log::warn!(
                    "Skipping an event for correlation: its timestamp {ts} is {lead}s ahead of \
                     the wall clock, past max_future_skew ({}s). Later skips are only counted.",
                    self.config.max_future_skew
                );
            }
        }
        None
    }

    /// Whether any of the detections names a rule a correlation references.
    fn feeds_correlation(&self, identities: &[RuleIdentity]) -> bool {
        identities.iter().any(|identity| {
            [identity.id.as_deref(), identity.name.as_deref()]
                .into_iter()
                .flatten()
                .any(|key| self.rule_index.contains_key(key))
        })
    }

    /// Set the per-tenant state cap. `None` leaves only the global cap.
    pub fn set_max_state_entries_per_tenant(&mut self, max: Option<usize>) {
        self.config.max_state_entries_per_tenant = max;
        self.tenant_keys.clear();
        if max.is_some() {
            for key in self.state.keys() {
                self.tenant_keys
                    .entry(key.tenant.clone())
                    .or_default()
                    .insert(key.clone());
            }
        }
    }

    /// Entries evicted because a tenant hit its quota since the previous call,
    /// draining the counter.
    pub fn take_tenant_quota_evictions(&mut self) -> u64 {
        std::mem::take(&mut self.tenant_quota_evictions)
    }

    /// Entries evicted because the store hit
    /// [`CorrelationConfig::max_state_entries`] since the previous call,
    /// draining the counter.
    pub fn take_cap_evictions(&mut self) -> u64 {
        std::mem::take(&mut self.cap_evictions)
    }

    /// In-window entries dropped by a per-group entry cap
    /// ([`CorrelationConfig::max_group_entries`] or `rsigma.max_group_entries`)
    /// since the previous call, draining the counter.
    pub fn take_window_truncations(&mut self) -> u64 {
        std::mem::take(&mut self.window_truncations.total)
    }

    /// Run stateless detection only (no correlation), delegating to the inner engine.
    ///
    /// Returns one [`EvaluationResult`] per matched detection. Takes `&self`
    /// so it can be called concurrently from multiple threads (e.g. via
    /// `rayon::par_iter`) while the mutable correlation phase runs
    /// sequentially afterwards.
    pub fn evaluate<E: Event>(&self, event: &E) -> Vec<EvaluationResult>
    where
        L: ExtractLogSource<E>,
    {
        self.engine.evaluate(event)
    }

    /// Process a batch of events: parallel detection, then sequential correlation.
    ///
    /// When the `parallel` feature is enabled, the stateless detection phase runs
    /// concurrently via rayon. Timestamp extraction also runs in the parallel
    /// phase (it borrows `&self.config` immutably). After `collect()` releases the
    /// immutable borrows, each event's pre-computed detections are fed into the
    /// stateful correlation engine sequentially.
    pub fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult>
    where
        L: ExtractLogSource<E> + Sync,
    {
        self.process_batch_for_tenants(events, &[])
    }

    /// Process a batch of events, each as the tenant at its position in
    /// `tenants`.
    ///
    /// `tenants` is either empty (every event is untenanted) or exactly as
    /// long as `events`. Any other length is a caller bug: in debug builds it
    /// trips a `debug_assert!`, and in release builds it logs and returns one
    /// empty result per event.
    pub fn process_batch_for_tenants<E: Event + Sync>(
        &mut self,
        events: &[&E],
        tenants: &[Option<TenantId>],
    ) -> Vec<ProcessResult>
    where
        L: ExtractLogSource<E> + Sync,
    {
        if !tenants.is_empty() && tenants.len() != events.len() {
            debug_assert!(
                false,
                "tenants must be empty or parallel to events: {} tenants for {} events",
                tenants.len(),
                events.len()
            );
            log::error!(
                "tenant slice length mismatch: {} tenants for {} events; returning empty results",
                tenants.len(),
                events.len()
            );
            return vec![ProcessResult::new(); events.len()];
        }

        // Borrow split: take immutable refs to fields needed for the parallel phase.
        // These are released by collect() before the sequential &mut self phase.
        let engine = &self.engine;
        let ts_fields = &self.config.timestamp_fields;

        let batch_results: Vec<(
            Vec<IdentifiedEvaluation>,
            Option<LogSource>,
            Option<EventTime>,
        )> = crate::parallel::map_ordered(events, |e| {
            let (detections, logsource) = engine.evaluate_identified(e);
            let ts = extract_event_ts(e, ts_fields);
            (detections, logsource, ts)
        });

        // Sequential correlation phase
        let mut results = Vec::with_capacity(events.len());
        for (index, ((identified, logsource, ts_opt), event)) in
            batch_results.into_iter().zip(events).enumerate()
        {
            let tenant = crate::tenant::tenant_at(tenants, index);
            let (detections, identities) = split_identified(identified);
            let (ts, advances_clock) = match ts_opt {
                Some(ts) => (ts, true),
                None => match self.config.timestamp_fallback {
                    TimestampFallback::WallClock => {
                        (EventTime::from_seconds(Utc::now().timestamp()), false)
                    }
                    TimestampFallback::Skip => {
                        // Still return detection results, but skip correlation
                        results.push(self.filter_detections(detections, &identities));
                        continue;
                    }
                },
            };
            results.push(self.process_with_detection_identities(
                event,
                detections,
                identities,
                ts,
                tenant,
                advances_clock,
                logsource.as_ref(),
                None,
            ));
        }
        results
    }

    /// Process a batch of events at caller-supplied Unix epoch timestamps.
    ///
    /// Detection runs in parallel, then correlation runs sequentially in input
    /// order, each event at its timestamp as
    /// [`process_event_at`](Self::process_event_at) would. `timestamps` must be
    /// exactly as long as `events`; any other length is a caller bug: in debug
    /// builds it trips a `debug_assert!`, and in release builds it logs and
    /// returns one empty result per event.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rsigma_parser::parse_sigma_yaml;
    /// use rsigma_eval::event::JsonEvent;
    /// use rsigma_eval::{CorrelationConfig, CorrelationEngine, ProcessResultExt};
    /// use serde_json::json;
    ///
    /// let yaml = r#"
    /// title: Base Rule
    /// id: base
    /// logsource:
    ///     product: windows
    /// detection:
    ///     selection:
    ///         CommandLine|contains: 'whoami'
    ///     condition: selection
    /// ---
    /// title: Burst
    /// correlation:
    ///     type: event_count
    ///     rules:
    ///         - base
    ///     timespan: 60s
    ///     condition:
    ///         gte: 2
    /// "#;
    /// let collection = parse_sigma_yaml(yaml).unwrap();
    /// let mut engine = CorrelationEngine::new(CorrelationConfig::default());
    /// engine.add_collection(&collection).unwrap();
    ///
    /// let events = [
    ///     json!({"CommandLine": "whoami"}),
    ///     json!({"CommandLine": "whoami"}),
    /// ];
    /// let borrowed: Vec<JsonEvent<'_>> = events.iter().map(JsonEvent::borrow).collect();
    /// let handles: Vec<&JsonEvent<'_>> = borrowed.iter().collect();
    /// let results = engine.process_batch_at(&handles, &[1000, 1001]);
    /// assert_eq!(results[1].correlation_count(), 1);
    /// ```
    pub fn process_batch_at<E: Event + Sync>(
        &mut self,
        events: &[&E],
        timestamps: &[i64],
    ) -> Vec<ProcessResult>
    where
        L: ExtractLogSource<E> + Sync,
    {
        if timestamps.len() != events.len() {
            debug_assert!(
                false,
                "timestamps must be parallel to events: {} timestamps for {} events",
                timestamps.len(),
                events.len()
            );
            log::error!(
                "timestamp slice length mismatch: {} timestamps for {} events; returning empty results",
                timestamps.len(),
                events.len()
            );
            return vec![ProcessResult::new(); events.len()];
        }

        let engine = &self.engine;
        let batch_results: Vec<(Vec<IdentifiedEvaluation>, Option<LogSource>)> =
            crate::parallel::map_ordered(events, |e| engine.evaluate_identified(e));

        let mut results = Vec::with_capacity(events.len());
        for ((identified, logsource), (event, ts)) in batch_results
            .into_iter()
            .zip(events.iter().zip(timestamps.iter()))
        {
            let (detections, identities) = split_identified(identified);
            results.push(self.process_with_detection_identities(
                *event,
                detections,
                identities,
                EventTime::from_seconds(*ts),
                None,
                true,
                logsource.as_ref(),
                None,
            ));
        }
        results
    }

    /// Filter detections by the `generate` flag / `emit_detections` config.
    ///
    /// If `emit_detections` is false and some rules are correlation-only,
    /// their detection output is suppressed.
    fn filter_detections(
        &self,
        all_detections: Vec<EvaluationResult>,
        identities: &[RuleIdentity],
    ) -> Vec<EvaluationResult> {
        if !self.config.emit_detections && !self.correlation_only_rules.is_empty() {
            all_detections
                .into_iter()
                .zip(identities)
                .filter_map(|(detection, identity)| {
                    let identities = identity
                        .id
                        .as_deref()
                        .into_iter()
                        .chain(identity.name.as_deref());
                    (!self.is_correlation_only(identities)).then_some(detection)
                })
                .collect()
        } else {
            all_detections
        }
    }

    /// Whether output for a rule (detection or correlation) with these
    /// identities is suppressed: only correlations without `generate: true`
    /// reference it, and `emit_detections` is off.
    fn is_correlation_only<'a>(
        &self,
        mut identities: impl Iterator<Item = &'a str> + Clone,
    ) -> bool {
        !self.config.emit_detections
            && identities
                .clone()
                .any(|identity| self.correlation_only_rules.contains(identity))
            && !identities.any(|identity| self.generated_rules.contains(identity))
    }

    /// Feed detection matches into correlation window states.
    #[allow(clippy::too_many_arguments)]
    fn feed_detections(
        &mut self,
        event: &impl Event,
        identities: &[RuleIdentity],
        time: EventTime,
        tenant: Option<&TenantId>,
        event_seq: u64,
        out: &mut Vec<EvaluationResult>,
        fired_indices: &mut Vec<usize>,
        fired_retained: &mut Vec<Option<Retained>>,
        settled: &mut Vec<(EvaluationResult, usize)>,
    ) {
        // Collect all (corr_idx, rule_id, rule_name) tuples upfront to avoid
        // borrow conflicts between self.rule_ids and self.update_correlation.
        let mut work: Vec<(usize, Option<String>, Option<String>)> = Vec::new();

        for identity in identities {
            // Collect correlation indices that reference this rule
            let mut corr_indices = Vec::new();
            if let Some(id) = identity.id.as_deref()
                && let Some(indices) = self.rule_index.get(id)
            {
                corr_indices.extend(indices);
            }
            if let Some(name) = identity.name.as_deref()
                && let Some(indices) = self.rule_index.get(name)
            {
                corr_indices.extend(indices);
            }

            corr_indices.sort_unstable();
            corr_indices.dedup();

            for &corr_idx in &corr_indices {
                work.push((corr_idx, identity.id.clone(), identity.name.clone()));
            }
        }

        for (corr_idx, rule_id, rule_name) in work {
            let before = out.len();
            let retained = self.update_correlation(
                corr_idx, event, time, tenant, &rule_id, &rule_name, event_seq, out, settled,
            );
            for _ in before..out.len() {
                fired_indices.push(corr_idx);
                fired_retained.push(retained.clone());
            }
        }
    }

    /// Find the (id, name) for a detection match by searching our rule_ids table.
    fn find_rule_identity(&self, det: &EvaluationResult) -> RuleIdentity {
        // Prefer the stable ID carried by the result.
        if let Some(ref match_id) = det.header.rule_id {
            for (id, name, _, source) in &self.rule_ids {
                if id.as_deref() == Some(match_id.as_str()) {
                    return RuleIdentity {
                        id: id.clone(),
                        name: name.clone(),
                        source: Some(*source),
                    };
                }
            }
        }

        // `process_with_detections` accepts the public EvaluationResult shape,
        // which does not carry a rule name. Recover name-only rule identity
        // from the title retained alongside the compiled rule.
        let mut title_matches = self
            .rule_ids
            .iter()
            .filter(|(_, _, title, _)| title == &det.header.rule_title);
        if let Some((id, name, _, source)) = title_matches.next()
            && title_matches.next().is_none()
        {
            return RuleIdentity {
                id: id.clone(),
                name: name.clone(),
                source: Some(*source),
            };
        }

        RuleIdentity {
            id: det.header.rule_id.clone(),
            name: None,
            source: None,
        }
    }

    /// Update a single correlation's state and check its condition.
    ///
    /// When the correlation fires and a correlation that references it
    /// retains events, returns the entries it retained at that moment, captured
    /// before an `action: reset` clears them.
    #[allow(clippy::too_many_arguments)]
    fn update_correlation(
        &mut self,
        corr_idx: usize,
        event: &impl Event,
        time: EventTime,
        tenant: Option<&TenantId>,
        rule_id: &Option<String>,
        rule_name: &Option<String>,
        event_seq: u64,
        out: &mut Vec<EvaluationResult>,
        settled: &mut Vec<(EvaluationResult, usize)>,
    ) -> Option<Retained> {
        // Copy the scalars and resolve the group key while borrowing the
        // correlation immutably. The borrow ends before the state entry so the
        // tenant quota can evict from `self.state`.
        let (
            corr_type,
            timespan,
            window_mode,
            gap_secs,
            retention_mode,
            retention_cap,
            max_group_entries,
            rule_ref,
            source_rule,
            group_key,
        ) = {
            let corr = &self.correlations[corr_idx];
            let corr_type = corr.correlation_type;
            let timespan = corr.timespan_secs;
            let window_mode = corr.window_mode;
            let gap_secs = corr.gap_secs;
            let retention_mode = self.retention[corr_idx].mode;
            let retention_cap = self.retention[corr_idx].cap;
            let max_group_entries = corr
                .max_group_entries
                .or(self.config.max_group_entries)
                .unwrap_or_else(|| default_group_cap(corr));

            // Determine the rule_ref strings for alias resolution and temporal tracking.
            let mut ref_strs: Vec<&str> = Vec::new();
            if let Some(id) = rule_id.as_deref() {
                ref_strs.push(id);
            }
            if let Some(name) = rule_name.as_deref() {
                ref_strs.push(name);
            }
            let rule_pos = ref_strs.iter().find_map(|identity| {
                corr.rule_refs
                    .iter()
                    .position(|rule_ref| rule_ref == identity)
            });
            let rule_ref = rule_pos
                .map(|pos| corr.rule_refs[pos].clone())
                .unwrap_or_default();
            let source_rule =
                rule_pos.and_then(|pos| self.retention[corr_idx].rule_refs.get(pos).cloned());

            // An event without every group-by value cannot be assigned to a
            // correlation group.
            let group_key = GroupKey::extract(event, &corr.group_by, &ref_strs)?;

            (
                corr_type,
                timespan,
                window_mode,
                gap_secs,
                retention_mode,
                retention_cap,
                max_group_entries,
                rule_ref,
                source_rule,
                group_key,
            )
        };

        // An absence correlation tracks positive hits, negated hits, and
        // deadlines instead of a threshold window, so it takes its own path.
        if self.correlations[corr_idx].absence.is_some() {
            let retracts = self.correlations[corr_idx]
                .absence
                .as_ref()
                .is_some_and(|absence| absence.retract_secs.is_some());
            let retention_mode = self.retention[corr_idx].mode;
            let event_mode = self.correlations[corr_idx]
                .event_mode
                .unwrap_or(self.config.correlation_event_mode);
            let payload = if retention_mode == CorrelationEventMode::None && !retracts {
                None
            } else if retention_mode == CorrelationEventMode::Full
                || (retracts && event_mode == CorrelationEventMode::Full)
            {
                Some(EventPayload::Full(event.to_json()))
            } else {
                Some(EventPayload::Refs(event.event_id()))
            };
            return self.apply_absence_hit(
                corr_idx,
                time.seconds(),
                tenant,
                &group_key,
                &rule_ref,
                source_rule,
                event_seq,
                payload,
                None,
                None,
                None,
                settled,
            );
        }

        // Get or create window state
        let state_key = StateKey {
            tenant: tenant.cloned(),
            corr_idx,
            group_key: group_key.clone(),
        };
        let is_new = !self.state.contains_key(&state_key);
        if is_new
            && let Some(cap) = self.config.max_state_entries_per_tenant
            && self
                .tenant_len(&state_key.tenant)
                .saturating_sub(self.tenant_absence_pending(&state_key.tenant))
                >= cap
        {
            self.evict_tenant(tenant, time, false);
        }
        if is_new {
            self.note_tenant_insert(&state_key);
        }
        let state = self
            .state
            .entry(state_key.clone())
            .or_insert_with(|| WindowState::new_for(corr_type));

        // Re-borrow the correlation: `self.state` and `self.correlations` are
        // disjoint fields, so the mutable state borrow and this read coexist.
        let corr = &self.correlations[corr_idx];

        // Apply the window's pre-insert maintenance (sliding evict, tumbling
        // bucket reset, or session gap/cap reset). On `Reset` the event
        // buffers below are cleared in sync; on `Discard` (an event older than
        // the window it would join) the event is dropped without touching the
        // state or buffers.
        let ts = time.for_window(window_mode);
        let timespan = duration_millis(timespan);
        let gap = gap_secs.map(duration_millis);
        let cutoff = sliding_cutoff(state, ts, timespan);
        let decision = apply_window_open(state, ts, timespan, window_mode, gap);
        if decision == WindowDecision::Discard {
            return None;
        }
        let reset = decision == WindowDecision::Reset;

        // Push the new event into the state
        match corr_type {
            CorrelationType::EventCount => {
                state.push_event_count(ts);
            }
            CorrelationType::ValueCount => {
                if let Some(ref fields) = corr.condition.field
                    && let Some(key) = composite_value_count_key(event, fields)
                {
                    state.push_value_count(ts, &key);
                }
            }
            CorrelationType::Temporal | CorrelationType::TemporalOrdered => {
                state.push_temporal(ts, &rule_ref);
            }
            CorrelationType::ValueSum
            | CorrelationType::ValueAvg
            | CorrelationType::ValuePercentile
            | CorrelationType::ValueMedian => {
                if let Some(ref fields) = corr.condition.field
                    && let Some(field_name) = fields.first()
                    && let Some(val) = event.get_field(field_name)
                    && let Some(n) = value_to_f64_ev(&val)
                {
                    state.push_numeric(ts, n);
                }
            }
        }

        // Enforce the per-group entry cap. Session windows keep their oldest
        // entry as the span anchor so truncation cannot silently extend the
        // `timespan` cap.
        let dropped = state.truncate_oldest(max_group_entries, window_mode == WindowMode::Session);
        self.window_truncations
            .record(corr, max_group_entries, dropped, time.seconds());

        // Push event into the buffer its retention requires, which can be
        // stronger than this correlation's own mode when a parent retains
        // events. Keep the buffer's retained entries aligned with the window
        // state: sliding evicts by the trailing cutoff, while tumbling/session
        // clear the buffer when the window reset.
        match retention_mode {
            CorrelationEventMode::Full => {
                let buf = self
                    .event_buffers
                    .entry(state_key.clone())
                    .or_insert_with(|| EventBuffer::new(retention_cap));
                if window_mode == rsigma_parser::WindowMode::Sliding {
                    buf.evict(cutoff);
                } else if reset {
                    buf.clear();
                }
                let json = event.to_json();
                buf.push_seq(event_seq, ts, &json, source_rule);
            }
            CorrelationEventMode::Refs => {
                let buf = self
                    .event_ref_buffers
                    .entry(state_key.clone())
                    .or_insert_with(|| EventRefBuffer::new(retention_cap));
                if window_mode == rsigma_parser::WindowMode::Sliding {
                    buf.evict(cutoff);
                } else if reset {
                    buf.clear();
                }
                buf.push_id_seq(event_seq, ts, event.event_id(), source_rule);
            }
            CorrelationEventMode::None => {}
        }

        // Check condition — after this, `state` is no longer used (NLL drops the borrow).
        let fired = state.check_condition_in_units(
            &corr.condition,
            corr_type,
            &corr.rule_refs,
            corr.extended_expr.as_ref(),
            MILLIS_PER_SECOND,
        );
        // Suppression runs on the group's newest event time, so a late event
        // neither shortens the window it opens nor reopens one early.
        let reference = state.latest_timestamp().map_or(ts, |latest| latest.max(ts));

        if let Some(agg_value) = fired {
            let emission = Emission {
                agg_value,
                alert_ts: millis_to_seconds(reference),
                report: ReportRange::Window,
                absence: None,
            };
            if let Some(fired) = self.emit_fired(&state_key, emission) {
                out.push(fired.result);
                return fired.retained;
            }
        }
        None
    }

    /// Build one correlation result, record its alert, and apply the action on
    /// match. Returns `None` when suppression drops it.
    ///
    /// This is the single emission path shared by the event, chain, and
    /// deadline paths, so suppression, retention capture, and reset behave the
    /// same however a correlation fires.
    fn emit_fired(&mut self, key: &StateKey, emission: Emission) -> Option<Fired> {
        let corr_idx = key.corr_idx;
        let corr = &self.correlations[corr_idx];
        let suppress_secs = corr.suppress_secs.or(self.config.suppress);
        let action = corr.action.unwrap_or(self.config.action_on_match);
        let event_mode = corr
            .event_mode
            .unwrap_or(self.config.correlation_event_mode);
        let max_events = corr
            .max_events
            .unwrap_or(self.config.max_correlation_events);
        let timespan = corr.timespan_secs;
        let corr_type = corr.correlation_type;

        let suppressed = suppress_secs.is_some_and(|suppress| {
            self.last_alert
                .get(key)
                .is_some_and(|&last| suppression_active(last, emission.alert_ts, suppress))
        });
        if suppressed {
            return None;
        }

        if emission.absence.is_none()
            && self
                .maintenance_for(
                    key.tenant.as_ref(),
                    key,
                    emission.alert_ts,
                    emission.alert_ts,
                )
                .is_some()
        {
            self.correlation_counters.maintenance_suppressed += 1;
            return None;
        }

        let mut reported = match emission.report {
            ReportRange::Window => {
                let stable_within_second =
                    corr.window_mode == WindowMode::Sliding && corr.absence.is_none();
                self.reported_events(key, event_mode, max_events, stable_within_second)
            }
            ReportRange::Between(lo, hi) => self.reported_events_between(
                key,
                event_mode,
                max_events,
                seconds_to_millis(lo),
                seconds_to_millis(hi).saturating_add(MILLIS_PER_SECOND - 1),
            ),
        };
        for event_ref in reported.event_refs.iter_mut().flatten() {
            event_ref.timestamp = millis_to_seconds(event_ref.timestamp);
        }
        let retained = self.capture_retained(key);

        // Only clone title/id/tags when we actually produce output.
        let corr = &self.correlations[corr_idx];
        let result = EvaluationResult {
            header: RuleHeader {
                rule_title: corr.title.clone(),
                rule_id: corr.id.clone(),
                tenant_id: key.tenant.clone(),
                level: corr.level,
                tags: corr.tags.clone(),
                custom_attributes: corr.custom_attributes.clone(),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Correlation(CorrelationBody {
                correlation_type: corr_type,
                group_key: key.group_key.to_pairs(&corr.group_by),
                aggregated_value: emission.agg_value,
                timespan_secs: timespan,
                events: reported.events,
                event_refs: reported.event_refs,
                event_sources: reported.event_sources,
                absence: emission.absence,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        };

        self.last_alert.insert(key.clone(), emission.alert_ts);

        // Action on match
        if action == CorrelationAction::Reset {
            if let Some(state) = self.state.get_mut(key) {
                state.clear();
            }
            self.index_clear(key);
            if let Some(buf) = self.event_buffers.get_mut(key) {
                buf.clear();
            }
            if let Some(buf) = self.event_ref_buffers.get_mut(key) {
                buf.clear();
            }
        }

        Some(Fired {
            result,
            corr_idx,
            retained,
        })
    }

    /// Build a retraction result for a fired absence alert a late hit
    /// withdraws. It bypasses suppression, does not update `last_alert`, and
    /// never chains; the late event is its only evidence.
    fn emit_retraction(
        &self,
        key: &StateKey,
        record: &FiredRecord,
        late_ts: i64,
        rule_ref: &str,
        payload: Option<&EventPayload>,
        event_mode: CorrelationEventMode,
    ) -> EvaluationResult {
        let corr = &self.correlations[key.corr_idx];
        let missing = corr
            .absence
            .as_ref()
            .map(|absence| absence.negated.clone())
            .unwrap_or_default();
        let (events, event_refs, event_sources) = match event_mode {
            CorrelationEventMode::Full => match payload {
                Some(EventPayload::Full(json)) => (
                    Some(vec![json.clone()]),
                    None,
                    Some(vec![EventSource {
                        rule: Some(rule_ref.to_string()),
                        via: None,
                    }]),
                ),
                _ => Default::default(),
            },
            CorrelationEventMode::Refs => {
                let id = match payload {
                    Some(EventPayload::Refs(id)) => id.clone(),
                    Some(EventPayload::Full(json)) => extract_event_id(json),
                    None => None,
                };
                (
                    None,
                    Some(vec![EventRef {
                        timestamp: late_ts,
                        id,
                    }]),
                    Some(vec![EventSource {
                        rule: Some(rule_ref.to_string()),
                        via: None,
                    }]),
                )
            }
            CorrelationEventMode::None => Default::default(),
        };
        EvaluationResult {
            header: RuleHeader {
                rule_title: corr.title.clone(),
                rule_id: corr.id.clone(),
                tenant_id: key.tenant.clone(),
                level: corr.level,
                tags: corr.tags.clone(),
                custom_attributes: corr.custom_attributes.clone(),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Correlation(CorrelationBody {
                correlation_type: corr.correlation_type,
                group_key: key.group_key.to_pairs(&corr.group_by),
                aggregated_value: 0.0,
                timespan_secs: corr.timespan_secs,
                events,
                event_refs,
                event_sources,
                absence: Some(AbsenceDetail {
                    missing,
                    window_start: record.window_start,
                    deadline: record.deadline,
                    status: Some(AbsenceStatus::Retracted),
                }),
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    /// Apply one hit to an absence correlation.
    ///
    /// Positive hits open obligations, negated hits cancel them or arm a
    /// deadman, and every cap refusal is counted. Firing happens from the
    /// tenant clock path. Retractions, and alerts restored by them, go to
    /// `settled` with their correlation index; they are already chained and
    /// must not feed parents again.
    #[allow(clippy::too_many_arguments)]
    fn apply_absence_hit(
        &mut self,
        corr_idx: usize,
        ts: i64,
        tenant: Option<&TenantId>,
        group_key: &GroupKey,
        rule_ref: &str,
        source_rule: Option<Arc<str>>,
        event_seq: u64,
        payload: Option<EventPayload>,
        retained: Option<&Retained>,
        via: Option<&Arc<str>>,
        child_idx: Option<usize>,
        settled: &mut Vec<(EvaluationResult, usize)>,
    ) -> Option<Retained> {
        let absence = self.correlations[corr_idx].absence.clone()?;
        let timespan = self.correlations[corr_idx].timespan_secs;
        let window_mode = self.correlations[corr_idx].window_mode;
        let gap_secs = self.correlations[corr_idx].gap_secs;
        let correlation_type = self.correlations[corr_idx].correlation_type;
        let retention_mode = self.retention[corr_idx].mode;
        let retention_cap = self.retention[corr_idx].cap;
        let max_group_entries = self.correlations[corr_idx]
            .max_group_entries
            .or(self.config.max_group_entries)
            .unwrap_or(DEFAULT_ABSENCE_GROUP_ENTRIES);
        let is_negated = absence.negated.iter().any(|rule| rule == rule_ref);
        let is_positive = absence.positive_refs.iter().any(|rule| rule == rule_ref);
        if !is_negated && !is_positive {
            return None;
        }

        let state_key = StateKey {
            tenant: tenant.cloned(),
            corr_idx,
            group_key: group_key.clone(),
        };
        let is_new = !self.state.contains_key(&state_key);
        if is_new
            && let Some(cap) = self.config.max_state_entries_per_tenant
            && self.tenant_len(&state_key.tenant) >= cap
        {
            // A tenant's absence groups count against its quota. Only its
            // other windows can make room, so skip the sweep when it has none.
            if self.tenant_len(&state_key.tenant) > self.tenant_absence_pending(&state_key.tenant) {
                self.evict_tenant(tenant, EventTime::from_seconds(ts), true);
            }
            if self.tenant_len(&state_key.tenant) >= cap {
                self.absence_counters.refused_tenant_quota += 1;
                self.warn_absence_cap(ts);
                return None;
            }
        }
        if is_new {
            self.note_tenant_insert(&state_key);
        }
        self.state
            .entry(state_key.clone())
            .or_insert_with(WindowState::new_absence);

        let was_pending = self
            .state
            .get(&state_key)
            .is_some_and(WindowState::absence_pending);

        if is_negated {
            if absence.kind == AbsenceKind::Deadman {
                let event_mode = self.correlations[corr_idx]
                    .event_mode
                    .unwrap_or(self.config.correlation_event_mode);
                let cutoff = self.retract_cutoff(&state_key.tenant, &absence);
                let retracted = match self.state.get_mut(&state_key) {
                    Some(state) => state.retract_fired(ts, true, cutoff),
                    None => Vec::new(),
                };
                let retracted_count = retracted.len() as u64;
                self.absence_counters.late_negatives += retracted_count;
                let group_pairs = state_key
                    .group_key
                    .to_pairs(&self.correlations[corr_idx].group_by);
                for record in retracted {
                    let result = self.emit_retraction(
                        &state_key,
                        &record,
                        ts,
                        rule_ref,
                        payload.as_ref(),
                        event_mode,
                    );
                    settled.push((result, corr_idx));
                    self.absence_counters.retracted += 1;
                    self.unchain_correlations(
                        corr_idx,
                        &group_pairs,
                        tenant,
                        record.deadline,
                        1,
                        settled,
                    );
                }
                // Until the tenant clock exists, a heartbeat is compared with
                // the event's own timestamp, so it is never late.
                let max_lag = self.absence_max_lag(corr_idx) as i64;
                let late = ts
                    .saturating_add(timespan as i64)
                    .saturating_add(absence.grace_secs as i64)
                    < self
                        .clocks
                        .get(&tenant.cloned())
                        .copied()
                        .unwrap_or(ts)
                        .saturating_sub(max_lag);
                if late {
                    if retracted_count == 0 {
                        self.absence_counters.late_negatives += 1;
                    }
                } else if !was_pending
                    && !self.reclaim_absence_slot(
                        ts.saturating_add(timespan as i64)
                            .saturating_add(absence.grace_secs as i64),
                        ts,
                    )
                {
                    self.absence_counters.refused_global_cap += 1;
                    self.warn_absence_cap(ts);
                    if is_new {
                        self.state.remove(&state_key);
                        self.note_tenant_removal(&state_key);
                    }
                    return None;
                } else {
                    let last = match self.state.get(&state_key) {
                        Some(WindowState::Absence {
                            deadman: Some(deadman),
                            ..
                        }) => deadman.last_heartbeat.max(ts),
                        _ => ts,
                    };
                    let deadline = last.saturating_add(timespan as i64);
                    if let Some(state) = self.state.get_mut(&state_key) {
                        state.arm_deadman(last, deadline);
                    }
                    self.buffer_absence_hit(
                        &state_key,
                        ts,
                        ts.saturating_sub(timespan as i64)
                            .saturating_sub(absence.grace_secs as i64),
                        false,
                        event_seq,
                        payload.as_ref(),
                        source_rule,
                        retained,
                        via,
                        retention_mode,
                        retention_cap,
                    );
                    self.refresh_absence_index(&state_key);
                }
            } else {
                let retracting_child = child_idx.filter(|&child_idx| {
                    self.correlations
                        .get(child_idx)
                        .and_then(|correlation| correlation.absence.as_ref())
                        .is_some_and(|absence| absence.retract_secs.is_some())
                });
                let cancelled_obligations = if retracting_child.is_some() {
                    match self.state.get(&state_key) {
                        Some(WindowState::Absence { obligations, .. }) => obligations
                            .iter()
                            .filter(|o| ts >= o.cancel_lo && ts <= o.deadline)
                            .cloned()
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                let cancelled = match self.state.get_mut(&state_key) {
                    Some(state) => {
                        state.set_last_negative(rule_ref, ts);
                        state.cancel_obligations_at(ts)
                    }
                    None => 0,
                };
                self.absence_counters.cancelled += cancelled as u64;
                if let Some(child_idx) = retracting_child {
                    for obligation in cancelled_obligations {
                        if let Some(state) = self.state.get_mut(&state_key) {
                            state.record_cancelled(
                                CancelledRecord {
                                    obligation,
                                    child_idx,
                                    child_alert_ts: ts,
                                },
                                max_group_entries,
                            );
                        }
                    }
                }
                let event_mode = self.correlations[corr_idx]
                    .event_mode
                    .unwrap_or(self.config.correlation_event_mode);
                let cutoff = self.retract_cutoff(&state_key.tenant, &absence);
                let retracted = match self.state.get_mut(&state_key) {
                    Some(state) => state.retract_fired(ts, false, cutoff),
                    None => Vec::new(),
                };
                if !retracted.is_empty() {
                    self.absence_counters.late_negatives += retracted.len() as u64;
                } else {
                    let late = match self.state.get(&state_key) {
                        Some(state) => state
                            .last_fired()
                            .is_some_and(|(lo, hi)| ts >= lo && ts <= hi),
                        None => false,
                    };
                    if late {
                        self.absence_counters.late_negatives += 1;
                    }
                }
                for record in retracted {
                    let result = self.emit_retraction(
                        &state_key,
                        &record,
                        ts,
                        rule_ref,
                        payload.as_ref(),
                        event_mode,
                    );
                    settled.push((result, corr_idx));
                    self.absence_counters.retracted += 1;
                    let group_pairs = state_key
                        .group_key
                        .to_pairs(&self.correlations[corr_idx].group_by);
                    self.unchain_correlations(
                        corr_idx,
                        &group_pairs,
                        tenant,
                        record.deadline,
                        1,
                        settled,
                    );
                }
            }
            self.refresh_absence_index(&state_key);
            return None;
        }

        // Positive hit: open a deadline obligation when the positive condition
        // is satisfied over the group's retained hits.
        let decision = match self.state.get_mut(&state_key) {
            Some(state) => apply_window_open(state, ts, timespan, window_mode, gap_secs),
            None => WindowDecision::Extend,
        };
        if decision == WindowDecision::Discard {
            return None;
        }
        let reset = decision == WindowDecision::Reset;
        if let Some(state) = self.state.get_mut(&state_key) {
            state.push_positive_hit(ts, rule_ref);
            let dropped = state.truncate_oldest(max_group_entries, false);
            self.window_truncations.record(
                &self.correlations[corr_idx],
                max_group_entries,
                dropped,
                ts,
            );
        }

        let cutoff = ts
            .saturating_sub(timespan as i64)
            .saturating_sub(absence.grace_secs as i64);
        self.buffer_absence_hit(
            &state_key,
            ts,
            cutoff,
            reset,
            event_seq,
            payload.as_ref(),
            source_rule,
            retained,
            via,
            retention_mode,
            retention_cap,
        );

        let satisfying = match self.state.get(&state_key) {
            Some(WindowState::Absence { positive_hits, .. }) => {
                if correlation_type == CorrelationType::TemporalOrdered {
                    satisfying_set_ordered(&absence.positive_refs, positive_hits)
                } else {
                    absence.positive.as_ref().and_then(|positive| {
                        satisfying_set_unordered(positive, positive_hits, rule_ref)
                    })
                }
            }
            _ => None,
        };
        let (s_min, s_max, positives) = satisfying?;

        let tumbling = window_mode == WindowMode::Tumbling;
        let bucket = if tumbling {
            bucket_start(ts, timespan as i64)
        } else {
            0
        };
        let obligation = obligation_for(
            correlation_type == CorrelationType::TemporalOrdered,
            tumbling,
            timespan,
            bucket,
            s_min,
            s_max,
            positives,
        );
        let mut obligation = obligation;
        let fire_at = obligation
            .deadline
            .saturating_add(absence.grace_secs as i64);
        let tenant_clock = self.clocks.get(&tenant.cloned()).copied().unwrap_or(ts);
        if absence.max_lag_secs > 0 && fire_at < tenant_clock {
            obligation.held_from = Some(tenant_clock);
            self.absence_counters.held += 1;
        }

        let pre_empted = match self.state.get(&state_key) {
            Some(WindowState::Absence { last_negative, .. }) => last_negative
                .values()
                .any(|&hit| hit >= obligation.cancel_lo && hit <= obligation.deadline),
            _ => false,
        };
        if pre_empted {
            return None;
        }

        let pending = match self.state.get(&state_key) {
            Some(WindowState::Absence { obligations, .. }) => obligations.len(),
            _ => 0,
        };
        // Obligations of one group open in deadline order, so refusing the
        // newcomer is what drops the obligation that would fire last.
        if pending >= max_group_entries {
            self.absence_counters.refused_group_cap += 1;
            self.warn_absence_cap(ts);
            return None;
        }
        if !was_pending
            && !self.reclaim_absence_slot(
                obligation
                    .deadline
                    .saturating_add(absence.grace_secs as i64),
                ts,
            )
        {
            self.absence_counters.refused_global_cap += 1;
            self.warn_absence_cap(ts);
            return None;
        }
        if let Some(state) = self.state.get_mut(&state_key) {
            state.push_obligation(obligation);
        }
        self.refresh_absence_index(&state_key);
        None
    }

    /// Buffer a positive absence hit or a deadman heartbeat, evicting or
    /// clearing in step with the window state. Negated hits in the obligation
    /// form are not buffered.
    #[allow(clippy::too_many_arguments)]
    fn buffer_absence_hit(
        &mut self,
        key: &StateKey,
        ts: i64,
        cutoff: i64,
        reset: bool,
        event_seq: u64,
        payload: Option<&EventPayload>,
        source_rule: Option<Arc<str>>,
        retained: Option<&Retained>,
        via: Option<&Arc<str>>,
        retention_mode: CorrelationEventMode,
        retention_cap: usize,
    ) {
        // A bucket reset keeps what an earlier bucket's pending obligation
        // still reports when it fires.
        let pending_start = match self.state.get(key) {
            Some(WindowState::Absence { obligations, .. }) => {
                obligations.iter().map(|o| o.s_min).min()
            }
            _ => None,
        };
        let (reset, cutoff) = match pending_start {
            Some(start) if reset => (false, start),
            _ => (reset, cutoff),
        };
        let cutoff = seconds_to_millis(cutoff);
        let ts = seconds_to_millis(ts);
        match retention_mode {
            CorrelationEventMode::Full => {
                let buf = self
                    .event_buffers
                    .entry(key.clone())
                    .or_insert_with(|| EventBuffer::new(retention_cap));
                if reset {
                    buf.clear();
                } else {
                    buf.evict(cutoff);
                }
                if let Some(EventPayload::Full(json)) = payload {
                    buf.push_seq(event_seq, ts, json, source_rule);
                }
            }
            CorrelationEventMode::Refs => {
                let buf = self
                    .event_ref_buffers
                    .entry(key.clone())
                    .or_insert_with(|| EventRefBuffer::new(retention_cap));
                if reset {
                    buf.clear();
                } else {
                    buf.evict(cutoff);
                }
                if let Some(payload) = payload {
                    let id = match payload {
                        EventPayload::Refs(id) => id.clone(),
                        EventPayload::Full(json) => extract_event_id(json),
                    };
                    buf.push_id_seq(event_seq, ts, id, source_rule);
                }
            }
            CorrelationEventMode::None => {}
        }
        if let Some(entries) = retained {
            self.merge_retained(key, entries, via);
            if reset {
                if let Some(buf) = self.event_buffers.get_mut(key) {
                    buf.clear();
                }
                if let Some(buf) = self.event_ref_buffers.get_mut(key) {
                    buf.clear();
                }
            } else if let Some(buf) = self.event_buffers.get_mut(key) {
                buf.evict(cutoff);
            } else if let Some(buf) = self.event_ref_buffers.get_mut(key) {
                buf.evict(cutoff);
            }
        }
    }

    /// The grace a correlation adds to its deadlines.
    fn absence_grace(&self, corr_idx: usize) -> u64 {
        self.correlations
            .get(corr_idx)
            .and_then(|correlation| correlation.absence.as_ref())
            .map_or(0, |absence| absence.grace_secs)
    }

    /// The earliest `fire_at` of a group's pending obligation or armed
    /// deadman, or `None` when it has neither.
    fn earliest_absence_fire(&self, key: &StateKey) -> Option<i64> {
        let grace = self.absence_grace(key.corr_idx) as i64;
        self.state
            .get(key)?
            .next_fire_at()
            .map(|deadline| deadline.saturating_add(grace))
    }

    /// The correlation's configured max lag.
    fn absence_max_lag(&self, corr_idx: usize) -> u64 {
        self.correlations
            .get(corr_idx)
            .and_then(|correlation| correlation.absence.as_ref())
            .map_or(0, |absence| absence.max_lag_secs)
    }

    /// The earliest tenant-gate release of a group: the minimum of
    /// `release + max_lag` over its pending obligations and armed deadman.
    fn earliest_tenant_gate_fire(&self, key: &StateKey) -> Option<i64> {
        let grace = self.absence_grace(key.corr_idx) as i64;
        let max_lag = self.absence_max_lag(key.corr_idx) as i64;
        match self.state.get(key)? {
            WindowState::Absence {
                obligations,
                deadman,
                ..
            } => obligations
                .iter()
                .map(|obligation| {
                    let fire_at = obligation.deadline.saturating_add(grace);
                    let release = obligation
                        .held_from
                        .map_or(fire_at, |held| held.max(fire_at));
                    release.saturating_add(max_lag)
                })
                .chain(
                    deadman
                        .iter()
                        .map(|d| d.deadline.saturating_add(grace).saturating_add(max_lag)),
                )
                .min(),
            _ => None,
        }
    }

    /// Whether a deadline's gates have released it for firing before `before`.
    ///
    /// With a zero max lag this is the tenant clock passing `fire_at`, as
    /// before. With a non-zero max lag the source gate releases the deadline
    /// when the minimum clock over the negated sources passes `fire_at`, and
    /// the tenant gate releases it after `max_lag` more.
    fn gates_released(
        &self,
        corr_idx: usize,
        tenant: Option<&TenantId>,
        fire_at: i64,
        release: i64,
        before: i64,
    ) -> bool {
        let max_lag = self.absence_max_lag(corr_idx) as i64;
        if max_lag == 0 {
            return before > fire_at;
        }
        if self
            .source_gate_clock(corr_idx, tenant)
            .is_some_and(|clock| clock > fire_at)
        {
            return true;
        }
        before > release.saturating_add(max_lag)
    }

    /// Point the tenant-gate index at `fire_at` for this group, replacing any
    /// earlier entry.
    fn index_set(&mut self, key: &StateKey, fire_at: i64) {
        let set = self.deadlines.entry(key.tenant.clone()).or_default();
        if let Some(old) = self.deadline_of.insert(key.clone(), fire_at) {
            if old == fire_at {
                return;
            }
            set.remove(&(old, key.group_key.clone(), key.corr_idx));
        }
        set.insert((fire_at, key.group_key.clone(), key.corr_idx));
    }

    /// Drop this group's tenant-gate and source-gate index entries.
    fn index_clear(&mut self, key: &StateKey) {
        if let Some(old) = self.deadline_of.remove(key)
            && let Some(set) = self.deadlines.get_mut(&key.tenant)
        {
            set.remove(&(old, key.group_key.clone(), key.corr_idx));
            if set.is_empty() {
                self.deadlines.remove(&key.tenant);
            }
        }
        self.source_index_clear(key);
    }

    /// Point the source-gate index at `fire_at` for this group, or clear it
    /// when the correlation has no source gate.
    fn refresh_source_index(&mut self, key: &StateKey) {
        let source_set = self
            .correlations
            .get(key.corr_idx)
            .and_then(|correlation| correlation.absence.as_ref())
            .filter(|absence| absence.max_lag_secs > 0)
            .and_then(|absence| absence.negated_sources);
        let Some(set_id) = source_set else {
            if self.source_index.contains_key(key) {
                self.source_index_clear(key);
            }
            return;
        };
        let Some(fire_at) = self.earliest_absence_fire(key) else {
            self.source_index_clear(key);
            return;
        };
        if let Some((old_set, old_fire_at)) =
            self.source_index.insert(key.clone(), (set_id, fire_at))
        {
            if old_set == set_id && old_fire_at == fire_at {
                return;
            }
            self.source_set_remove(key, old_set, old_fire_at);
        }
        self.source_deadlines
            .entry(key.tenant.clone())
            .or_default()
            .entry(set_id)
            .or_default()
            .insert((fire_at, key.group_key.clone(), key.corr_idx));
    }

    /// Drop this group's source-gate index entry.
    fn source_index_clear(&mut self, key: &StateKey) {
        if let Some((set_id, fire_at)) = self.source_index.remove(key) {
            self.source_set_remove(key, set_id, fire_at);
        }
    }

    fn source_set_remove(&mut self, key: &StateKey, set_id: SourceSetId, fire_at: i64) {
        if let Some(sets) = self.source_deadlines.get_mut(&key.tenant) {
            if let Some(entries) = sets.get_mut(&set_id) {
                entries.remove(&(fire_at, key.group_key.clone(), key.corr_idx));
                if entries.is_empty() {
                    sets.remove(&set_id);
                }
            }
            if sets.is_empty() {
                self.source_deadlines.remove(&key.tenant);
            }
        }
    }

    /// Absence groups of `tenant` with a pending obligation or an armed
    /// deadman.
    fn tenant_absence_pending(&self, tenant: &Option<TenantId>) -> usize {
        self.deadlines.get(tenant).map_or(0, BTreeSet::len)
    }

    /// Make room under `max_absence_entries` for a group that would first fire
    /// at `fire_at`. The pending group that fires last is dropped, but only
    /// when it fires strictly later than the newcomer, so a flood of new
    /// obligations cannot push out one that is about to fire. Returns whether
    /// there is room.
    fn reclaim_absence_slot(&mut self, fire_at: i64, now: i64) -> bool {
        if self.absence_pending() < self.config.max_absence_entries {
            return true;
        }
        let victim = self
            .deadlines
            .iter()
            .filter_map(|(tenant, set)| {
                set.iter()
                    .next_back()
                    .map(|(at, group, corr_idx)| (*at, tenant, group, *corr_idx))
            })
            .max_by_key(|(at, ..)| *at)
            .filter(|(at, ..)| *at > fire_at)
            .map(|(_, tenant, group, corr_idx)| StateKey {
                tenant: tenant.clone(),
                corr_idx,
                group_key: group.clone(),
            });
        let Some(victim) = victim else {
            return false;
        };
        self.drop_absence_group(&victim);
        self.absence_counters.evicted_global_cap += 1;
        self.warn_absence_cap(now);
        self.absence_pending() < self.config.max_absence_entries
    }

    /// Log a warning about absence cap refusals and evictions at most once
    /// per [`ABSENCE_CAP_WARN_SECS`] of event time, carrying the count since
    /// the previous warning.
    fn warn_absence_cap(&mut self, now: i64) {
        self.absence_cap_warn_pending += 1;
        if self
            .absence_cap_warned_at
            .is_some_and(|last| (last..last.saturating_add(ABSENCE_CAP_WARN_SECS)).contains(&now))
        {
            return;
        }
        self.absence_cap_warned_at = Some(now);
        log::warn!(
            "Absence correlation caps reached: {} absence hit(s) refused or pending \
             obligation(s) evicted; raise max_absence_entries, the per-tenant \
             correlation quota, or rsigma.max_group_entries",
            std::mem::take(&mut self.absence_cap_warn_pending),
        );
    }

    /// Rebuild this group's tenant-gate and source-gate index entries from its
    /// current state.
    fn refresh_absence_index(&mut self, key: &StateKey) {
        match self.earliest_tenant_gate_fire(key) {
            Some(fire_at) => self.index_set(key, fire_at),
            None => self.index_clear(key),
        }
        self.refresh_source_index(key);
    }

    /// Drop an absence group after its deadman fired. When the correlation
    /// suppresses, its `last_alert` entry stays so suppression survives until
    /// the next heartbeat re-arms it.
    fn drop_absence_group(&mut self, key: &StateKey) {
        self.state.remove(key);
        self.note_tenant_removal(key);
        self.event_buffers.remove(key);
        self.event_ref_buffers.remove(key);
        self.index_clear(key);
        let suppress = self
            .correlations
            .get(key.corr_idx)
            .and_then(|correlation| correlation.suppress_secs)
            .or(self.config.suppress);
        if suppress.is_none() {
            self.last_alert.remove(key);
        }
    }

    /// Drop fired records whose retraction horizon has passed the tenant
    /// clock, and groups left with nothing. Runs at most once per
    /// [`FIRED_RECLAIM_STEP_SECS`] of a tenant's clock.
    fn expire_fired_records(&mut self, tenant: &Option<TenantId>, now: i64) {
        if !self.retraction_compiled {
            return;
        }
        if self
            .fired_reclaimed_at
            .get(tenant)
            .is_some_and(|&at| now < at.saturating_add(FIRED_RECLAIM_STEP_SECS))
        {
            return;
        }
        self.fired_reclaimed_at.insert(tenant.clone(), now);
        let children: Vec<(usize, i64)> = self
            .correlations
            .iter()
            .enumerate()
            .filter_map(|(idx, correlation)| {
                correlation.absence.as_ref().and_then(|absence| {
                    absence.retract_secs.map(|horizon| {
                        (
                            idx,
                            now.saturating_sub(absence.grace_secs as i64)
                                .saturating_sub(horizon as i64),
                        )
                    })
                })
            })
            .collect();
        let keys: Vec<StateKey> = self
            .state
            .iter()
            .filter(|(key, state)| {
                &key.tenant == tenant && matches!(state, WindowState::Absence { .. })
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            let Some(absence) = self
                .correlations
                .get(key.corr_idx)
                .and_then(|correlation| correlation.absence.as_ref())
            else {
                continue;
            };
            let cutoff = absence.retract_secs.map(|horizon| {
                now.saturating_sub(absence.grace_secs as i64)
                    .saturating_sub(horizon as i64)
            });
            let mut empty = false;
            if let Some(state) = self.state.get_mut(&key) {
                if let Some(cutoff) = cutoff {
                    state.expire_fired(cutoff);
                }
                for &(child_idx, child_cutoff) in &children {
                    state.expire_cancelled(child_idx, child_cutoff);
                }
                empty = state.is_empty();
            }
            if empty {
                self.remove_state_entry(&key);
            }
        }
    }

    /// The deadline before which a fired record of `absence` is past its
    /// retraction horizon at the tenant's clock.
    fn retract_cutoff(&self, tenant: &Option<TenantId>, absence: &CompiledAbsence) -> i64 {
        let Some(horizon) = absence.retract_secs else {
            return i64::MAX;
        };
        self.clocks.get(tenant).map_or(i64::MIN, |clock| {
            clock
                .saturating_sub(absence.grace_secs as i64)
                .saturating_sub(horizon as i64)
        })
    }

    /// Record a fired absence alert when the correlation has retraction on.
    fn record_fired_alert(&mut self, key: &StateKey, record: FiredRecord) {
        let retracts = self
            .correlations
            .get(key.corr_idx)
            .and_then(|correlation| correlation.absence.as_ref())
            .is_some_and(|absence| absence.retract_secs.is_some());
        if !retracts {
            return;
        }
        let cap = self.correlations[key.corr_idx]
            .max_group_entries
            .or(self.config.max_group_entries)
            .unwrap_or(DEFAULT_ABSENCE_GROUP_ENTRIES);
        if let Some(state) = self.state.get_mut(key) {
            state.record_fired(record, cap);
        }
    }

    /// Fire one due obligation and chain its result into parent correlations.
    fn fire_obligation(
        &mut self,
        key: &StateKey,
        obligation: &Obligation,
        out: &mut Vec<(EvaluationResult, usize)>,
    ) {
        let absence = self
            .correlations
            .get(key.corr_idx)
            .and_then(|correlation| correlation.absence.as_ref());
        if self
            .maintenance_for(
                key.tenant.as_ref(),
                key,
                obligation.cancel_lo,
                obligation.deadline,
            )
            .is_some()
        {
            self.absence_counters.maintenance_dropped += 1;
            if let Some(state) = self.state.get_mut(key)
                && let WindowState::Absence { obligations, .. } = state
            {
                obligations.retain(|pending| pending.key != obligation.key);
            }
            self.refresh_absence_index(key);
            return;
        }
        self.absence_counters.fired += 1;
        let missing = absence
            .map(|absence| absence.negated.clone())
            .unwrap_or_default();
        let ordered = self
            .correlations
            .get(key.corr_idx)
            .is_some_and(|c| c.correlation_type == CorrelationType::TemporalOrdered);
        let tumbling = self
            .correlations
            .get(key.corr_idx)
            .is_some_and(|c| c.window_mode == WindowMode::Tumbling);
        let window_start = if tumbling {
            obligation.key
        } else if ordered {
            obligation.s_min
        } else {
            obligation.cancel_lo
        };
        let detail = AbsenceDetail {
            missing,
            window_start,
            deadline: obligation.deadline,
            status: None,
        };
        let emission = Emission {
            agg_value: obligation.positives as f64,
            alert_ts: obligation.deadline,
            report: ReportRange::Between(obligation.s_min, obligation.s_max),
            absence: Some(detail),
        };

        let hits = match self.state.get(key) {
            Some(WindowState::Absence { positive_hits, .. }) => {
                let mut hits: Vec<i64> = positive_hits
                    .values()
                    .flatten()
                    .copied()
                    .filter(|ts| *ts >= obligation.s_min && *ts <= obligation.s_max)
                    .collect();
                hits.sort_unstable();
                hits
            }
            _ => Vec::new(),
        };
        let fired = self.emit_fired(key, emission);
        if fired.is_some() {
            self.record_fired_alert(
                key,
                FiredRecord {
                    key: obligation.key,
                    s_min: obligation.s_min,
                    s_max: obligation.s_max,
                    window_start,
                    cancel_lo: obligation.cancel_lo,
                    deadline: obligation.deadline,
                    deadman: false,
                    hits,
                },
            );
        }
        if let Some(state) = self.state.get_mut(key)
            && let WindowState::Absence {
                obligations,
                last_fired,
                ..
            } = state
        {
            obligations.retain(|pending| pending.key != obligation.key);
            *last_fired = Some((obligation.cancel_lo, obligation.deadline));
        }
        if let Some(fired) = fired {
            let mut chained = Vec::new();
            let mut chained_indices = Vec::new();
            self.chain_correlations(
                std::slice::from_ref(&fired.result),
                &[fired.corr_idx],
                vec![fired.retained],
                EventTime::from_seconds(obligation.deadline),
                &mut chained,
                &mut chained_indices,
            );
            out.push((fired.result, fired.corr_idx));
            out.extend(chained.into_iter().zip(chained_indices));
        }
    }

    /// The minimum clock over an interned source set for `tenant`, or `None`
    /// when the set is unavailable or a source has no clock yet.
    fn source_gate_clock_for_set(
        &self,
        set_id: SourceSetId,
        tenant: Option<&TenantId>,
    ) -> Option<i64> {
        let set = self.source_sets.get(set_id)?;
        let clocks = self.source_clocks.get(&tenant.cloned())?;
        let mut minimum = i64::MAX;
        for source in set {
            minimum = minimum.min(*clocks.get(source)?);
        }
        Some(minimum)
    }

    /// Fire every deadline of one group that either gate has released before
    /// `before`, the tenant clock. Returns whether anything fired.
    fn fire_group_due(
        &mut self,
        key: &StateKey,
        tenant: Option<&TenantId>,
        before: i64,
        out: &mut Vec<(EvaluationResult, usize)>,
    ) -> bool {
        let corr_idx = key.corr_idx;
        let grace = self.absence_grace(corr_idx);
        let mut due_obligations: Vec<Obligation> = match self.state.get(key) {
            Some(WindowState::Absence { obligations, .. }) => obligations
                .iter()
                .filter(|obligation| {
                    let fire_at = obligation.deadline.saturating_add(grace as i64);
                    let release = obligation
                        .held_from
                        .map_or(fire_at, |held| held.max(fire_at));
                    self.gates_released(corr_idx, tenant, fire_at, release, before)
                })
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        due_obligations.sort_by_key(|obligation| obligation.deadline);

        let deadman = match self.state.get(key) {
            Some(WindowState::Absence {
                deadman: Some(deadman),
                ..
            }) => {
                let fire_at = deadman.deadline.saturating_add(grace as i64);
                self.gates_released(corr_idx, tenant, fire_at, fire_at, before)
                    .then(|| deadman.clone())
            }
            _ => None,
        };

        if due_obligations.is_empty() && deadman.is_none() {
            return false;
        }

        for obligation in due_obligations {
            let still_pending = match self.state.get(key) {
                Some(WindowState::Absence { obligations, .. }) => obligations
                    .iter()
                    .any(|pending| pending.key == obligation.key),
                _ => false,
            };
            if still_pending {
                self.fire_obligation(key, &obligation, out);
            }
        }

        if let Some(mut deadman) = deadman {
            let timespan = self.correlations[corr_idx].timespan_secs as i64;
            if let Some((_, end)) =
                self.maintenance_for(tenant, key, deadman.last_heartbeat, deadman.deadline)
            {
                let extended = deadman.deadline.max(end.saturating_add(timespan));
                if extended != deadman.deadline {
                    self.absence_counters.maintenance_extended += 1;
                    if let Some(state) = self.state.get_mut(key)
                        && let WindowState::Absence {
                            deadman: Some(armed),
                            ..
                        } = state
                    {
                        armed.deadline = extended;
                    }
                    self.refresh_absence_index(key);
                    let fire_at = extended.saturating_add(grace as i64);
                    if !self.gates_released(corr_idx, tenant, fire_at, fire_at, before) {
                        return true;
                    }
                    deadman.deadline = extended;
                }
            }
            self.absence_counters.fired += 1;
            let missing = self
                .correlations
                .get(corr_idx)
                .and_then(|correlation| correlation.absence.as_ref())
                .map(|absence| absence.negated.clone())
                .unwrap_or_default();
            let emission = Emission {
                agg_value: 0.0,
                alert_ts: deadman.deadline,
                report: ReportRange::Between(deadman.last_heartbeat, deadman.last_heartbeat),
                absence: Some(AbsenceDetail {
                    missing,
                    window_start: deadman.last_heartbeat,
                    deadline: deadman.deadline,
                    status: None,
                }),
            };
            let fired = self.emit_fired(key, emission);
            if fired.is_some() {
                self.record_fired_alert(
                    key,
                    FiredRecord {
                        key: deadman.last_heartbeat,
                        s_min: deadman.last_heartbeat,
                        s_max: deadman.last_heartbeat,
                        window_start: deadman.last_heartbeat,
                        cancel_lo: deadman.last_heartbeat,
                        deadline: deadman.deadline,
                        deadman: true,
                        hits: vec![deadman.last_heartbeat],
                    },
                );
            }
            if let Some(fired) = fired {
                let mut chained = Vec::new();
                let mut chained_indices = Vec::new();
                self.chain_correlations(
                    std::slice::from_ref(&fired.result),
                    &[fired.corr_idx],
                    vec![fired.retained],
                    EventTime::from_seconds(deadman.deadline),
                    &mut chained,
                    &mut chained_indices,
                );
                out.push((fired.result, fired.corr_idx));
                out.extend(chained.into_iter().zip(chained_indices));
            }
            let has_records = self
                .state
                .get(key)
                .and_then(WindowState::fired_records)
                .is_some_and(|records| !records.is_empty());
            if has_records {
                if let Some(state) = self.state.get_mut(key) {
                    state.clear();
                }
                self.index_clear(key);
                self.event_buffers.remove(key);
                self.event_ref_buffers.remove(key);
                let suppress = self
                    .correlations
                    .get(key.corr_idx)
                    .and_then(|correlation| correlation.suppress_secs)
                    .or(self.config.suppress);
                if suppress.is_none() {
                    self.last_alert.remove(key);
                }
            } else {
                self.drop_absence_group(key);
            }
        }
        true
    }

    /// Fire every deadline of `tenant` whose tenant gate released it before
    /// `before`, in deadline order.
    fn fire_due_tenant_gate(
        &mut self,
        tenant: Option<&TenantId>,
        before: i64,
    ) -> Vec<(EvaluationResult, usize)> {
        if self.retention_dirty {
            self.refresh_retention();
        }
        let tenant_key = tenant.cloned();
        let mut out = Vec::new();
        // The group's entry stays in the index while it fires, so a result
        // chained into an absence parent sees the true pending count. Firing
        // removes every due obligation or drops the group, so the refresh at
        // the end of each pass moves the entry past the gate key or clears it.
        while let Some((gate, group, corr_idx)) = self
            .deadlines
            .get(&tenant_key)
            .and_then(|set| set.iter().next().cloned())
        {
            if gate >= before {
                break;
            }
            let key = StateKey {
                tenant: tenant_key.clone(),
                corr_idx,
                group_key: group,
            };
            if !self.fire_group_due(&key, tenant, before, &mut out) {
                self.refresh_absence_index(&key);
                break;
            }
            self.refresh_absence_index(&key);
        }
        if self.last_alert_reclaimed_at.is_none_or(|at| before > at) {
            self.last_alert_reclaimed_at = Some(before);
            self.reclaim_last_alert(millis_to_seconds(self.high_water));
        }
        out
    }

    /// Fire every deadline whose source gate released it after one of
    /// `changed` advanced, or after every tracked source when `changed` is
    /// `None`.
    fn fire_due_source_gate(
        &mut self,
        tenant: Option<&TenantId>,
        changed: Option<&HashSet<SourceKey>>,
    ) -> Vec<(EvaluationResult, usize)> {
        if !self.track_source_clocks {
            return Vec::new();
        }
        if self.retention_dirty {
            self.refresh_retention();
        }
        let tenant_key = tenant.cloned();
        let set_ids: Vec<SourceSetId> = self
            .source_sets
            .iter()
            .enumerate()
            .filter(|(_, set)| {
                changed.is_none_or(|changed| set.iter().any(|source| changed.contains(source)))
            })
            .map(|(id, _)| id)
            .collect();

        let mut out = Vec::new();
        for set_id in set_ids {
            let Some(minimum) = self.source_gate_clock_for_set(set_id, tenant) else {
                continue;
            };
            while let Some((_fire_at, group, corr_idx)) = self
                .source_deadlines
                .get(&tenant_key)
                .and_then(|sets| sets.get(&set_id))
                .and_then(|set| set.iter().next().cloned())
                .filter(|(fire_at, _, _)| *fire_at < minimum)
            {
                let key = StateKey {
                    tenant: tenant_key.clone(),
                    corr_idx,
                    group_key: group,
                };
                let clock = self.clock(tenant).unwrap_or(minimum);
                if !self.fire_group_due(&key, tenant, clock, &mut out) {
                    self.refresh_absence_index(&key);
                    break;
                }
                self.refresh_absence_index(&key);
            }
        }
        out
    }

    /// Verify that both absence deadline indexes match the live absence state.
    ///
    /// # Panics
    ///
    /// Panics when an index entry has no pending group, or a pending group
    /// has no entry or a stale one.
    #[doc(hidden)]
    pub fn assert_absence_index_consistent(&self) {
        for (tenant, set) in &self.deadlines {
            for (fire_at, group, corr_idx) in set {
                let key = StateKey {
                    tenant: tenant.clone(),
                    corr_idx: *corr_idx,
                    group_key: group.clone(),
                };
                let state = self.state.get(&key).expect("index entry has state");
                assert!(state.absence_pending());
                assert_eq!(
                    self.earliest_tenant_gate_fire(&key),
                    Some(*fire_at),
                    "index fire_at must be the group's earliest tenant gate"
                );
                assert_eq!(
                    self.deadline_of.get(&key),
                    Some(fire_at),
                    "deadline_of must point at the group's index entry"
                );
            }
        }
        let indexed: usize = self.deadlines.values().map(BTreeSet::len).sum();
        assert_eq!(
            self.deadline_of.len(),
            indexed,
            "deadline_of and the index must hold the same groups"
        );

        for (tenant, sets) in &self.source_deadlines {
            for (set_id, entries) in sets {
                for (fire_at, group, corr_idx) in entries {
                    let key = StateKey {
                        tenant: tenant.clone(),
                        corr_idx: *corr_idx,
                        group_key: group.clone(),
                    };
                    let state = self.state.get(&key).expect("source index entry has state");
                    assert!(state.absence_pending());
                    let absence = self.correlations[*corr_idx]
                        .absence
                        .as_ref()
                        .expect("source-gated correlation is an absence correlation");
                    assert!(absence.max_lag_secs > 0);
                    assert_eq!(absence.negated_sources, Some(*set_id));
                    assert_eq!(
                        self.earliest_absence_fire(&key),
                        Some(*fire_at),
                        "source index must hold the group's earliest fire_at"
                    );
                    assert_eq!(
                        self.source_index.get(&key),
                        Some(&(*set_id, *fire_at)),
                        "source_index must point at the group's source entry"
                    );
                }
            }
        }
        let source_indexed: usize = self
            .source_deadlines
            .values()
            .flat_map(|sets| sets.values())
            .map(BTreeSet::len)
            .sum();
        assert_eq!(
            self.source_index.len(),
            source_indexed,
            "source_index and the source index must hold the same groups"
        );

        assert_eq!(
            self.deadline_of.len(),
            self.state.values().filter(|s| s.absence_pending()).count(),
            "every pending group is indexed once"
        );
        for (key, state) in &self.state {
            if state.absence_pending() {
                let set = self
                    .deadlines
                    .get(&key.tenant)
                    .expect("pending group has a tenant index");
                assert!(
                    set.iter()
                        .any(|(_, group, corr)| group == &key.group_key && *corr == key.corr_idx),
                    "pending group must have an index entry"
                );
                let source_gated = self.correlations[key.corr_idx]
                    .absence
                    .as_ref()
                    .is_some_and(|absence| {
                        absence.max_lag_secs > 0 && absence.negated_sources.is_some()
                    });
                assert_eq!(
                    self.source_index.contains_key(key),
                    source_gated,
                    "a group has a source index entry exactly when its source gate is available"
                );
            }
        }
    }

    /// Events or references a correlation reports for one group: the newest
    /// `cap` retained entries in its own `mode`, oldest first. A refs mode can
    /// read a buffer that a parent's retention made full.
    fn reported_events(
        &self,
        key: &StateKey,
        mode: CorrelationEventMode,
        cap: usize,
        stable_within_second: bool,
    ) -> ReportedEvents {
        match mode {
            CorrelationEventMode::Full => {
                let (events, sources) = self
                    .event_buffers
                    .get(key)
                    .map(|buf| buf.newest_events(cap, stable_within_second))
                    .unwrap_or_default();
                ReportedEvents {
                    events: Some(events),
                    event_refs: None,
                    event_sources: Some(sources),
                }
            }
            CorrelationEventMode::Refs => {
                let (refs, sources) = if let Some(buf) = self.event_ref_buffers.get(key) {
                    buf.newest_refs(cap, stable_within_second)
                } else if let Some(buf) = self.event_buffers.get(key) {
                    buf.newest_refs(cap, stable_within_second)
                } else {
                    Default::default()
                };
                ReportedEvents {
                    events: None,
                    event_refs: Some(refs),
                    event_sources: Some(sources),
                }
            }
            CorrelationEventMode::None => ReportedEvents::default(),
        }
    }

    /// Like [`reported_events`](Self::reported_events) but keeps only the
    /// newest `cap` entries whose timestamps fall in `[lo, hi]`.
    fn reported_events_between(
        &self,
        key: &StateKey,
        mode: CorrelationEventMode,
        cap: usize,
        lo: i64,
        hi: i64,
    ) -> ReportedEvents {
        match mode {
            CorrelationEventMode::Full => {
                let (events, sources) = self
                    .event_buffers
                    .get(key)
                    .map(|buf| buf.newest_events_between(cap, lo, hi))
                    .unwrap_or_default();
                ReportedEvents {
                    events: Some(events),
                    event_refs: None,
                    event_sources: Some(sources),
                }
            }
            CorrelationEventMode::Refs => {
                let (refs, sources) = if let Some(buf) = self.event_ref_buffers.get(key) {
                    buf.newest_refs_between(cap, lo, hi)
                } else if let Some(buf) = self.event_buffers.get(key) {
                    buf.newest_refs_between(cap, lo, hi)
                } else {
                    Default::default()
                };
                ReportedEvents {
                    events: None,
                    event_refs: Some(refs),
                    event_sources: Some(sources),
                }
            }
            CorrelationEventMode::None => ReportedEvents::default(),
        }
    }

    /// Entries a firing correlation hands to the correlations that reference
    /// it, or `None` when none of them retains events.
    fn capture_retained(&self, key: &StateKey) -> Option<Retained> {
        let retention = &self.retention[key.corr_idx];
        if !retention.feeds_retaining_parent {
            return None;
        }
        match retention.mode {
            CorrelationEventMode::Full => self.event_buffers.get(key).map(EventBuffer::retained),
            CorrelationEventMode::Refs => self
                .event_ref_buffers
                .get(key)
                .map(EventRefBuffer::retained),
            CorrelationEventMode::None => None,
        }
    }

    /// Merge the entries the firing child `via` delivered into a parent's
    /// buffer for `key`, converting full entries when the parent retains only
    /// references.
    fn merge_retained(&mut self, key: &StateKey, retained: &Retained, via: Option<&Arc<str>>) {
        let retention = &self.retention[key.corr_idx];
        let cap = retention.cap;
        match (retention.mode, retained) {
            (CorrelationEventMode::Full, Retained::Full(entries)) => {
                self.event_buffers
                    .entry(key.clone())
                    .or_insert_with(|| EventBuffer::new(cap))
                    .merge(entries, via);
            }
            (CorrelationEventMode::Refs, Retained::Refs(entries)) => {
                self.event_ref_buffers
                    .entry(key.clone())
                    .or_insert_with(|| EventRefBuffer::new(cap))
                    .merge(entries, via);
            }
            (CorrelationEventMode::Refs, Retained::Full(entries)) => {
                let refs: Vec<RefEntry> = entries.iter().filter_map(|e| e.to_ref()).collect();
                self.event_ref_buffers
                    .entry(key.clone())
                    .or_insert_with(|| EventRefBuffer::new(cap))
                    .merge(&refs, via);
            }
            // A child retains at least as strongly as every parent, so a full
            // parent only meets reference entries past the chain depth limit.
            (CorrelationEventMode::Full, Retained::Refs(_)) | (CorrelationEventMode::None, _) => {}
        }
    }

    /// Recompute the event retention each correlation needs from its own mode
    /// and cap and from every correlation that references it, directly or
    /// through another correlation.
    fn refresh_retention(&mut self) {
        let len = self.correlations.len();
        let mut retention = vec![Retention::default(); len];
        let mut done = vec![false; len];
        let mut visiting = vec![false; len];
        for idx in 0..len {
            self.compute_retention(idx, &mut retention, &mut done, &mut visiting, 0);
        }
        for (idx, entry) in retention.iter_mut().enumerate() {
            if entry.mode != CorrelationEventMode::None {
                entry.rule_refs = self.correlations[idx]
                    .rule_refs
                    .iter()
                    .map(|rule_ref| Arc::from(rule_ref.as_str()))
                    .collect();
                entry.stable_id = Some(Arc::from(self.correlation_stable_id(idx)));
            }
        }
        self.retention = retention;
        self.retention_dirty = false;
    }

    /// Resolve one correlation's retention by walking to the correlations that
    /// reference it. `add_correlation` alone does not reject cycles, so the
    /// walk stops on a correlation already being resolved and at
    /// [`MAX_CHAIN_DEPTH`].
    fn compute_retention(
        &self,
        idx: usize,
        out: &mut [Retention],
        done: &mut [bool],
        visiting: &mut [bool],
        depth: usize,
    ) -> Retention {
        if done[idx] {
            return out[idx].clone();
        }
        let own = self.own_retention(idx);
        if visiting[idx] || depth >= MAX_CHAIN_DEPTH {
            return own;
        }

        visiting[idx] = true;
        let mut result = own;
        for parent in self.referencing_correlations(idx) {
            let parent_retention = self.compute_retention(parent, out, done, visiting, depth + 1);
            result.mode = stronger_mode(result.mode, parent_retention.mode);
            if parent_retention.mode != CorrelationEventMode::None {
                result.feeds_retaining_parent = true;
                result.cap = result.cap.max(parent_retention.cap);
            }
        }
        visiting[idx] = false;

        out[idx] = result.clone();
        done[idx] = true;
        result
    }

    /// Event retention a correlation requests for itself, before propagation.
    fn own_retention(&self, idx: usize) -> Retention {
        let corr = &self.correlations[idx];
        let mode = corr
            .event_mode
            .unwrap_or(self.config.correlation_event_mode);
        let cap = corr
            .max_events
            .unwrap_or(self.config.max_correlation_events);
        Retention {
            mode,
            cap: if mode == CorrelationEventMode::None {
                0
            } else {
                cap
            },
            ..Retention::default()
        }
    }

    /// Correlations whose `rule_refs` name `idx`.
    fn referencing_correlations(&self, idx: usize) -> Vec<usize> {
        let mut parents = Vec::new();
        for key in self.chain_lookup_keys(idx) {
            if let Some(indices) = self.rule_index.get(&key) {
                for &parent in indices {
                    if !parents.contains(&parent) {
                        parents.push(parent);
                    }
                }
            }
        }
        parents
    }

    /// IDs and names a fired correlation can be referenced by.
    ///
    /// Parents index `rule_refs` as written in YAML (id or name). The
    /// emitted result only carries `rule_id`, so name-based parents need
    /// this extra key or they never see the child.
    fn chain_lookup_keys(&self, corr_idx: usize) -> Vec<String> {
        let corr = &self.correlations[corr_idx];
        let mut keys = Vec::with_capacity(2);
        keys.extend(corr.id.iter().cloned());
        if corr.name.as_ref() != corr.id.as_ref() {
            keys.extend(corr.name.iter().cloned());
        }
        keys
    }

    /// Propagate correlation results to higher-level correlations (chaining).
    ///
    /// When a correlation fires, any correlation that references it (by ID or name)
    /// is updated. Newly fired parents are appended to `out`, with their
    /// correlation indices in `out_indices`, and become the next `pending`
    /// set. Limits chain depth to 10 to prevent infinite loops.
    fn chain_correlations(
        &mut self,
        fired: &[EvaluationResult],
        fired_indices: &[usize],
        fired_retained: Vec<Option<Retained>>,
        time: EventTime,
        out: &mut Vec<EvaluationResult>,
        out_indices: &mut Vec<usize>,
    ) {
        debug_assert_eq!(fired.len(), fired_indices.len());
        debug_assert_eq!(fired.len(), fired_retained.len());
        // Chaining only needs which correlation fired, for which group, and
        // the events it retained, so `pending` carries that instead of cloning
        // results. Retained entries live once per level in `retained` next to
        // the child that delivered them, and pending and work items index into
        // it, so a child that feeds several parents is not cloned per parent.
        // Only correlation results chain. Detections never reach here.
        let mut retained: Vec<(Retained, Option<Arc<str>>)> = Vec::new();
        #[allow(clippy::type_complexity)]
        let mut pending: Vec<(
            usize,
            Vec<(String, String)>,
            Option<TenantId>,
            Option<usize>,
        )> = fired_indices
            .iter()
            .zip(fired)
            .zip(fired_retained)
            .filter_map(|((&idx, result), entries)| {
                let group_key = result.as_correlation()?.group_key.clone();
                let slot = entries.map(|entries| {
                    retained.push((entries, self.retention[idx].stable_id.clone()));
                    retained.len() - 1
                });
                Some((idx, group_key, result.header.tenant_id.clone(), slot))
            })
            .collect();
        let mut depth = 0;

        while !pending.is_empty() && depth < MAX_CHAIN_DEPTH {
            depth += 1;

            // Collect work items: (corr_idx, group_key_pairs, fired_ref, tenant, retained slot)
            #[allow(clippy::type_complexity)]
            let mut work: Vec<(
                usize,
                Vec<(String, String)>,
                String,
                Option<TenantId>,
                Option<usize>,
                usize,
            )> = Vec::new();
            let mut seen = std::collections::HashSet::<(usize, String, Option<TenantId>)>::new();
            for (source_idx, group_key, tenant, slot) in &pending {
                for key in self.chain_lookup_keys(*source_idx) {
                    if let Some(indices) = self.rule_index.get(&key) {
                        for &corr_idx in indices {
                            if seen.insert((corr_idx, key.clone(), tenant.clone())) {
                                work.push((
                                    corr_idx,
                                    group_key.clone(),
                                    key.clone(),
                                    tenant.clone(),
                                    *slot,
                                    *source_idx,
                                ));
                            }
                        }
                    }
                }
            }

            let mut next_pending = Vec::new();
            let mut next_retained = Vec::new();
            for (corr_idx, group_key_pairs, fired_ref, tenant, slot, source_idx) in work {
                let (
                    corr_type,
                    timespan,
                    window_mode,
                    gap_secs,
                    max_group_entries,
                    group_key,
                    contribution,
                ) = {
                    let corr = &self.correlations[corr_idx];
                    let Some(group_key) = GroupKey::from_child_pairs(
                        &group_key_pairs,
                        &corr.group_by,
                        &[fired_ref.as_str()],
                    ) else {
                        continue;
                    };
                    (
                        corr.correlation_type,
                        corr.timespan_secs,
                        corr.window_mode,
                        corr.gap_secs,
                        corr.max_group_entries
                            .or(self.config.max_group_entries)
                            .unwrap_or_else(|| default_group_cap(corr)),
                        group_key,
                        chained_contribution(corr, &group_key_pairs),
                    )
                };
                if self.correlations[corr_idx].absence.is_some() {
                    let (entries, via) = match slot {
                        Some(slot) => {
                            let (entries, via) = &retained[slot];
                            (Some(entries), via.as_ref())
                        }
                        None => (None, None),
                    };
                    let mut settled = Vec::new();
                    self.apply_absence_hit(
                        corr_idx,
                        time.seconds(),
                        tenant.as_ref(),
                        &group_key,
                        &fired_ref,
                        None,
                        0,
                        None,
                        entries,
                        via,
                        Some(source_idx),
                        &mut settled,
                    );
                    for (result, idx) in settled {
                        out.push(result);
                        out_indices.push(idx);
                    }
                    continue;
                }

                let state_key = StateKey {
                    tenant: tenant.clone(),
                    corr_idx,
                    group_key: group_key.clone(),
                };
                let is_new = !self.state.contains_key(&state_key);
                if is_new
                    && let Some(cap) = self.config.max_state_entries_per_tenant
                    && self
                        .tenant_len(&state_key.tenant)
                        .saturating_sub(self.tenant_absence_pending(&state_key.tenant))
                        >= cap
                {
                    self.evict_tenant(tenant.as_ref(), time, false);
                }
                if is_new {
                    self.note_tenant_insert(&state_key);
                }
                let state = self
                    .state
                    .entry(state_key.clone())
                    .or_insert_with(|| WindowState::new_for(corr_type));

                // Arrivals older than the window they would join are
                // discarded. A tumbling or session reset clears the parent's
                // buffers in sync with its window state, as on the direct path.
                let ts = time.for_window(window_mode);
                let timespan = duration_millis(timespan);
                let gap = gap_secs.map(duration_millis);
                let cutoff = sliding_cutoff(state, ts, timespan);
                let decision = apply_window_open(state, ts, timespan, window_mode, gap);
                if decision == WindowDecision::Discard {
                    continue;
                }
                if decision == WindowDecision::Reset {
                    if let Some(buf) = self.event_buffers.get_mut(&state_key) {
                        buf.clear();
                    }
                    if let Some(buf) = self.event_ref_buffers.get_mut(&state_key) {
                        buf.clear();
                    }
                }

                match (corr_type, contribution) {
                    (CorrelationType::Temporal | CorrelationType::TemporalOrdered, _) => {
                        state.push_temporal(ts, &fired_ref);
                    }
                    (_, Contribution::Value(value)) => state.push_value_count(ts, &value),
                    (_, Contribution::Numeric(n)) => state.push_numeric(ts, n),
                    (_, Contribution::Count) => state.push_event_count(ts),
                    (_, Contribution::Missing) => {}
                }

                // Same per-group cap as the direct path; session windows
                // keep the span anchor.
                let dropped =
                    state.truncate_oldest(max_group_entries, window_mode == WindowMode::Session);

                // `self.state` and `self.correlations` are disjoint fields, so
                // the mutable state borrow and this read coexist.
                let corr = &self.correlations[corr_idx];
                self.window_truncations
                    .record(corr, max_group_entries, dropped, time.seconds());
                let fired = state.check_condition_in_units(
                    &corr.condition,
                    corr_type,
                    &corr.rule_refs,
                    corr.extended_expr.as_ref(),
                    MILLIS_PER_SECOND,
                );
                let reference = state.latest_timestamp().map_or(ts, |latest| latest.max(ts));

                if let Some(slot) = slot {
                    let (entries, via) = &retained[slot];
                    self.merge_retained(&state_key, entries, via.as_ref());
                }
                if window_mode == WindowMode::Sliding {
                    if let Some(buf) = self.event_buffers.get_mut(&state_key) {
                        buf.evict(cutoff);
                    }
                    if let Some(buf) = self.event_ref_buffers.get_mut(&state_key) {
                        buf.evict(cutoff);
                    }
                }

                if let Some(agg_value) = fired {
                    let emission = Emission {
                        agg_value,
                        alert_ts: millis_to_seconds(reference),
                        report: ReportRange::Window,
                        absence: None,
                    };
                    let fired_group_key = group_key.to_pairs(&self.correlations[corr_idx].group_by);
                    let Some(fired) = self.emit_fired(&state_key, emission) else {
                        continue;
                    };
                    let next_slot = fired.retained.map(|entries| {
                        next_retained.push((entries, self.retention[corr_idx].stable_id.clone()));
                        next_retained.len() - 1
                    });
                    next_pending.push((fired.corr_idx, fired_group_key, tenant.clone(), next_slot));
                    out.push(fired.result);
                    out_indices.push(fired.corr_idx);
                }
            }

            pending = next_pending;
            retained = next_retained;
        }

        if !pending.is_empty() {
            log::warn!(
                "Correlation chain depth limit reached ({MAX_CHAIN_DEPTH}); \
                 {} pending result(s) were not propagated further. \
                 This may indicate a cycle in correlation references.",
                pending.len()
            );
        }
    }

    /// Withdraw a retracted child alert from every parent that consumed it:
    /// remove the hit from non-absence windows, drop or retract an absence
    /// parent's obligations built on it, restore obligations a negated child
    /// cancelled, and recurse through absence parents with retraction on.
    fn unchain_correlations(
        &mut self,
        child_idx: usize,
        child_pairs: &[(String, String)],
        tenant: Option<&TenantId>,
        alert_ts: i64,
        depth: usize,
        out: &mut Vec<(EvaluationResult, usize)>,
    ) {
        if depth > MAX_CHAIN_DEPTH {
            return;
        }
        let child_keys = self.chain_lookup_keys(child_idx);
        let mut parents: Vec<usize> = Vec::new();
        for key in &child_keys {
            if let Some(indices) = self.rule_index.get(key) {
                for &parent in indices {
                    if !parents.contains(&parent) {
                        parents.push(parent);
                    }
                }
            }
        }

        for parent_idx in parents {
            let (absence, group_by) = {
                let parent = &self.correlations[parent_idx];
                (parent.absence.clone(), parent.group_by.clone())
            };
            let child_refs: Vec<&str> = child_keys.iter().map(String::as_str).collect();
            let Some(group_key) = GroupKey::from_child_pairs(child_pairs, &group_by, &child_refs)
            else {
                continue;
            };
            let Some(fired_ref) = self.correlations[parent_idx]
                .rule_refs
                .iter()
                .find(|rule_ref| child_keys.contains(rule_ref))
                .cloned()
            else {
                continue;
            };
            let state_key = StateKey {
                tenant: tenant.cloned(),
                corr_idx: parent_idx,
                group_key,
            };

            let Some(absence) = absence else {
                let contribution =
                    chained_contribution(&self.correlations[parent_idx], child_pairs);
                if let Some(state) = self.state.get_mut(&state_key) {
                    match contribution {
                        Contribution::Value(value) => {
                            state.remove_hit(&fired_ref, seconds_to_millis(alert_ts), Some(&value));
                        }
                        Contribution::Numeric(value) => {
                            state.remove_hit(
                                &fired_ref,
                                seconds_to_millis(alert_ts),
                                Some(&value.to_string()),
                            );
                        }
                        Contribution::Count => {
                            state.remove_hit(&fired_ref, seconds_to_millis(alert_ts), None);
                        }
                        Contribution::Missing => {}
                    }
                }
                continue;
            };

            let negated = absence.negated.iter().any(|rule| rule == &fired_ref);
            if negated {
                // The withdrawn alert no longer cancels anything, but any
                // other negated hit inside an obligation's window still does.
                let (restored, other_negatives) = match self.state.get_mut(&state_key) {
                    Some(state) => {
                        let restored = state.take_cancelled(child_idx, alert_ts);
                        match state {
                            WindowState::Absence { last_negative, .. } => {
                                if last_negative.get(&fired_ref) == Some(&alert_ts) {
                                    last_negative.remove(&fired_ref);
                                }
                                (restored, last_negative.values().copied().collect())
                            }
                            _ => (restored, Vec::new()),
                        }
                    }
                    None => (Vec::new(), Vec::new()),
                };
                if restored.is_empty() {
                    continue;
                }
                let corr = &self.correlations[parent_idx];
                let max_group_entries = corr
                    .max_group_entries
                    .or(self.config.max_group_entries)
                    .unwrap_or_else(|| default_group_cap(corr));
                let grace = absence.grace_secs as i64;
                let mut restored_count = 0u64;
                for obligation in restored {
                    if other_negatives
                        .iter()
                        .any(|&hit| hit >= obligation.cancel_lo && hit <= obligation.deadline)
                    {
                        continue;
                    }
                    let (pending, was_pending) = match self.state.get(&state_key) {
                        Some(state @ WindowState::Absence { obligations, .. }) => {
                            (obligations.len(), state.absence_pending())
                        }
                        _ => (0, false),
                    };
                    if pending >= max_group_entries {
                        self.absence_counters.refused_group_cap += 1;
                        self.warn_absence_cap(alert_ts);
                        continue;
                    }
                    if !was_pending
                        && !self.reclaim_absence_slot(
                            obligation.deadline.saturating_add(grace),
                            alert_ts,
                        )
                    {
                        self.absence_counters.refused_global_cap += 1;
                        self.warn_absence_cap(alert_ts);
                        continue;
                    }
                    if let Some(state) = self.state.get_mut(&state_key)
                        && state.push_obligation(obligation)
                    {
                        restored_count += 1;
                    }
                }
                self.absence_counters.restored += restored_count;
                self.refresh_absence_index(&state_key);
                let clock = self.clock(tenant).unwrap_or(alert_ts);
                let mut fired = Vec::new();
                self.fire_group_due(&state_key, tenant, clock, &mut fired);
                self.refresh_absence_index(&state_key);
                out.extend(fired);
                continue;
            }

            if !absence.positive_refs.iter().any(|rule| rule == &fired_ref) {
                continue;
            }

            if let Some(state) = self.state.get_mut(&state_key) {
                state.remove_hit(&fired_ref, alert_ts, None);
                let _ = state.take_obligations_at(&fired_ref, alert_ts);
            }
            self.refresh_absence_index(&state_key);

            if absence.retract_secs.is_none() {
                continue;
            }
            let records = match self.state.get_mut(&state_key) {
                Some(state) => state.retract_fired_at(&fired_ref, alert_ts),
                None => Vec::new(),
            };
            let parent_pairs = state_key.group_key.to_pairs(&group_by);
            for record in records {
                let event_mode = self.correlations[parent_idx]
                    .event_mode
                    .unwrap_or(self.config.correlation_event_mode);
                let result = self
                    .emit_retraction(&state_key, &record, alert_ts, &fired_ref, None, event_mode);
                out.push((result, parent_idx));
                self.absence_counters.retracted += 1;
                self.unchain_correlations(
                    parent_idx,
                    &parent_pairs,
                    tenant,
                    record.deadline,
                    depth + 1,
                    out,
                );
            }
        }
    }

    // =========================================================================
    // Timestamp extraction
    // =========================================================================

    /// Extract a Unix epoch timestamp (seconds) from an event.
    ///
    /// Tries each configured timestamp field in order. Supports:
    /// - Numeric values (epoch seconds, or epoch millis if > 1e12)
    /// - ISO 8601 strings (e.g., "2024-07-10T12:30:00Z")
    ///
    /// Returns `None` if no field yields a valid timestamp; a value before
    /// 1970 or past the representable range does not count as one.
    fn extract_event_timestamp(&self, event: &impl Event) -> Option<EventTime> {
        extract_event_ts(event, &self.config.timestamp_fields)
    }

    // =========================================================================
    // State management
    // =========================================================================

    /// Manually evict all expired state entries.
    ///
    /// `now_secs` is floored at the newest event time correlation has
    /// accepted, so an earlier value never keeps expired state alive.
    pub fn evict_expired(&mut self, now_secs: i64) {
        self.evict_all(EventTime::from_seconds(now_secs));
    }

    /// Index a new state key under its tenant while a per-tenant cap is set.
    fn note_tenant_insert(&mut self, key: &StateKey) {
        if self.config.max_state_entries_per_tenant.is_some() {
            self.tenant_keys
                .entry(key.tenant.clone())
                .or_default()
                .insert(key.clone());
        }
    }

    /// Drop a removed state key from its tenant's index.
    fn note_tenant_removal(&mut self, key: &StateKey) {
        if let Some(keys) = self.tenant_keys.get_mut(&key.tenant) {
            keys.remove(key);
            if keys.is_empty() {
                self.tenant_keys.remove(&key.tenant);
            }
        }
    }

    /// Live state entries of `tenant`, tracked while a per-tenant cap is set.
    fn tenant_len(&self, tenant: &Option<TenantId>) -> usize {
        self.tenant_keys.get(tenant).map_or(0, HashSet::len)
    }

    /// Remove one state entry and every sidecar keyed by it.
    fn remove_state_entry(&mut self, key: &StateKey) -> bool {
        self.index_clear(key);
        let existed = self.state.remove(key).is_some();
        if existed {
            self.note_tenant_removal(key);
        }
        self.last_alert.remove(key);
        self.event_buffers.remove(key);
        self.event_ref_buffers.remove(key);
        existed
    }

    /// Evict one tenant's expired entries, then its stalest entries down to 90%
    /// of the configured per-tenant cap. Returns how many entries were removed.
    ///
    /// Pending absence groups are never evicted. With `counts_pending` they
    /// still count toward the cap, to make room for a new absence group;
    /// without it only the tenant's other entries count.
    fn evict_tenant(
        &mut self,
        tenant: Option<&TenantId>,
        now: EventTime,
        counts_pending: bool,
    ) -> usize {
        let Some(cap) = self.config.max_state_entries_per_tenant else {
            return 0;
        };
        let tenant_key = tenant.cloned();
        let keys: Vec<StateKey> = self
            .tenant_keys
            .get(&tenant_key)
            .map(|keys| keys.iter().cloned().collect())
            .unwrap_or_default();

        // Expired phase: drop the tenant's emptied windows. `last_alert` stays,
        // so a group evicted here is still suppressed until `evict_all` ages
        // the alert out.
        let mut evicted = 0;
        for key in &keys {
            let Some(state) = self.state.get_mut(key) else {
                continue;
            };
            if let Some(correlation) = self.correlations.get(key.corr_idx) {
                let timespan = correlation.timespan_secs;
                let absence = correlation.absence.is_some();
                match correlation.window_mode {
                    WindowMode::Sliding => {
                        let cutoff = buffer_cutoff(now, timespan, 0, absence);
                        state.evict(
                            if absence {
                                millis_to_seconds(cutoff)
                            } else {
                                cutoff
                            },
                            timespan,
                        );
                        if !absence {
                            if let Some(buf) = self.event_buffers.get_mut(key) {
                                buf.evict(cutoff);
                            }
                            if let Some(buf) = self.event_ref_buffers.get_mut(key) {
                                buf.evict(cutoff);
                            }
                        }
                    }
                    mode @ (WindowMode::Tumbling | WindowMode::Session) => {
                        let staleness = if mode == WindowMode::Session {
                            correlation.gap_secs.unwrap_or(timespan)
                        } else {
                            timespan
                        };
                        if state.latest_timestamp().is_some_and(|last| {
                            window_is_stale(now, last, staleness, mode, absence)
                        }) {
                            state.clear_window();
                        }
                    }
                }
            }
            if state.is_empty() {
                self.state.remove(key);
                self.note_tenant_removal(key);
                self.event_buffers.remove(key);
                self.event_ref_buffers.remove(key);
                self.index_clear(key);
                evicted += 1;
            }
        }

        // Stalest phase: at the cap, drop the tenant's stalest windows down to
        // 90% of it, and at least one.
        let mut count = self.tenant_len(&tenant_key);
        if !counts_pending {
            count = count.saturating_sub(self.tenant_absence_pending(&tenant_key));
        }
        if count >= cap {
            let target = cap * 9 / 10;
            let excess = count.saturating_sub(target);
            let mut by_staleness: Vec<_> = self
                .tenant_keys
                .get(&tenant_key)
                .into_iter()
                .flatten()
                .filter_map(|key| {
                    let state = self.state.get(key)?;
                    if state.absence_pending() {
                        return None;
                    }
                    Some((key, comparable_timestamp(state)))
                })
                .collect();
            if excess < by_staleness.len() {
                by_staleness.select_nth_unstable_by_key(excess, |&(_, ts)| ts);
            }
            let stalest: Vec<_> = by_staleness
                .iter()
                .take(excess)
                .map(|&(key, _)| key.clone())
                .collect();
            for key in stalest {
                if self.remove_state_entry(&key) {
                    evicted += 1;
                }
            }
        }

        self.tenant_quota_evictions += evicted as u64;
        evicted
    }

    /// Evict expired entries and remove empty states.
    ///
    /// `now_secs` is floored at the newest accepted event time, so a late
    /// event that triggers eviction neither keeps stale state alive nor makes
    /// recent alerts look like they lie in the future.
    fn evict_all(&mut self, now: EventTime) {
        let now = EventTime(now.0.max(self.high_water));
        // Phase 1: Time-based eviction — remove entries outside their correlation
        // window. Eviction is window-mode aware:
        //
        // - Sliding: trim entries older than the trailing cutoff, as always.
        // - Tumbling/session: never trim from the front — that would forget the
        //   bucket/session start and silently weaken the `timespan` cap (the
        //   window would drift toward sliding semantics). Instead, drop the
        //   whole group once it is stale (no event within its bucket span /
        //   session gap), which is exactly the point at which the next arrival
        //   would reset it anyway.
        let specs: Vec<_> = self
            .correlations
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                (
                    c.timespan_secs,
                    c.window_mode,
                    c.gap_secs,
                    self.absence_grace(idx),
                    c.absence.is_some(),
                )
            })
            .collect();

        let mut removed_keys = Vec::new();
        self.state.retain(|key, state| {
            if let Some(&(timespan, mode, gap, _, absence)) = specs.get(key.corr_idx) {
                match mode {
                    WindowMode::Sliding => {
                        let cutoff = buffer_cutoff(now, timespan, 0, absence);
                        state.evict(
                            if absence {
                                millis_to_seconds(cutoff)
                            } else {
                                cutoff
                            },
                            timespan,
                        );
                    }
                    mode @ (WindowMode::Tumbling | WindowMode::Session) => {
                        let staleness = if mode == WindowMode::Session {
                            gap.unwrap_or(timespan)
                        } else {
                            timespan
                        };
                        if state.latest_timestamp().is_some_and(|last| {
                            window_is_stale(now, last, staleness, mode, absence)
                        }) {
                            state.clear_window();
                        }
                    }
                }
            }
            if state.is_empty() {
                removed_keys.push(key.clone());
                false
            } else {
                true
            }
        });
        for key in removed_keys {
            self.note_tenant_removal(&key);
            self.index_clear(&key);
        }

        // Evict event buffers in sync with window state: sliding buffers trim by
        // the trailing cutoff, tumbling/session buffers live and die with their
        // window state (dropped above when the group went stale).
        let state = &self.state;
        self.event_buffers.retain(|key, buf| {
            if let Some(&(timespan, mode, _, grace, absence)) = specs.get(key.corr_idx) {
                match mode {
                    WindowMode::Sliding => buf.evict(buffer_cutoff(now, timespan, grace, absence)),
                    WindowMode::Tumbling | WindowMode::Session => {
                        if !state.contains_key(key) {
                            return false;
                        }
                    }
                }
            }
            !buf.is_empty()
        });
        self.event_ref_buffers.retain(|key, buf| {
            if let Some(&(timespan, mode, _, grace, absence)) = specs.get(key.corr_idx) {
                match mode {
                    WindowMode::Sliding => buf.evict(buffer_cutoff(now, timespan, grace, absence)),
                    WindowMode::Tumbling | WindowMode::Session => {
                        if !state.contains_key(key) {
                            return false;
                        }
                    }
                }
            }
            !buf.is_empty()
        });

        // Phase 2: Hard cap — if still over limit after time-based eviction (e.g.
        // high-cardinality traffic with long windows), drop the stalest entries
        // until we're at 90% capacity to avoid evicting on every single event.
        // Pending absence groups have their own cap and are not counted.
        let windows = self.state.len().saturating_sub(self.absence_pending());
        if windows >= self.config.max_state_entries {
            let target = self.config.max_state_entries * 9 / 10;
            let excess = windows - target;

            log::warn!(
                "Correlation state hard cap reached ({} entries, max {}); \
                 evicting {} stalest entries to {} (90% capacity). \
                 This indicates high-cardinality traffic; consider raising \
                 max_state_entries or shortening correlation windows.",
                windows,
                self.config.max_state_entries,
                excess,
                target,
            );

            // Partition by latest timestamp so the `excess` stalest entries
            // come first, and clone only their keys.
            let mut by_staleness: Vec<_> = self
                .state
                .iter()
                .filter(|(_, state)| !state.absence_pending())
                .map(|(key, state)| (key, comparable_timestamp(state)))
                .collect();
            if excess < by_staleness.len() {
                by_staleness.select_nth_unstable_by_key(excess, |&(_, ts)| ts);
            }
            let stalest: Vec<_> = by_staleness
                .iter()
                .take(excess)
                .map(|&(k, _)| k.clone())
                .collect();

            // Drop the stalest entries (and their associated event buffers)
            self.cap_evictions += stalest.len() as u64;
            for key in stalest {
                self.remove_state_entry(&key);
            }
        }

        // Phase 3: Evict last_alert entries whose suppress window has passed.
        self.reclaim_last_alert(now.seconds());
    }

    /// Drop `last_alert` entries whose suppress window has passed.
    ///
    /// Each entry is measured against its own tenant's clock, so a tenant
    /// running ahead neither ends another tenant's suppression early nor makes
    /// its alerts look like they lie in the future. `now_secs` stands in for a
    /// tenant without a clock. An alert after the reference counts as expired,
    /// as in the suppression check, so it cannot outlive its window.
    fn reclaim_last_alert(&mut self, now_secs: i64) {
        self.last_alert.retain(|key, &mut alert_ts| {
            let suppress = if key.corr_idx < self.correlations.len() {
                self.correlations[key.corr_idx]
                    .suppress_secs
                    .or(self.config.suppress)
                    .unwrap_or(0)
            } else {
                0
            };
            let reference = self.clocks.get(&key.tenant).copied().unwrap_or(now_secs);
            suppression_active(alert_ts, reference, suppress)
        });
    }

    /// Number of active state entries (for monitoring).
    pub fn state_count(&self) -> usize {
        self.state.len()
    }

    /// Number of detection rules loaded.
    pub fn detection_rule_count(&self) -> usize {
        self.engine.rule_count()
    }

    /// Number of correlation rules loaded.
    pub fn correlation_rule_count(&self) -> usize {
        self.correlations.len()
    }

    /// Loaded correlations after pipeline transformations, in load order.
    pub fn correlations(&self) -> &[CompiledCorrelation] {
        &self.correlations
    }

    /// The timestamp lookup order, including overrides from loaded rules.
    pub fn timestamp_fields_mut(&mut self) -> &mut Vec<String> {
        &mut self.config.timestamp_fields
    }

    /// Whether at least one correlation uses deferred absence semantics.
    pub fn has_absence_correlations(&self) -> bool {
        self.absence_compiled
    }

    /// Number of absence groups with a pending obligation or an armed deadman.
    pub fn absence_pending(&self) -> usize {
        self.deadline_of.len()
    }

    /// The tenant's event-time clock, or `None` when it has not advanced.
    pub fn clock(&self, tenant: Option<&TenantId>) -> Option<i64> {
        self.clocks.get(&tenant.cloned()).copied()
    }

    /// Whether the tenant's latest event took the wall-clock timestamp
    /// fallback, so only real time moves its absence deadlines forward.
    pub fn follows_wall_clock(&self, tenant: Option<&TenantId>) -> bool {
        self.wall_clock_tenants.contains(&tenant.cloned())
    }

    /// Every tenant clock, untenanted last.
    pub fn clocks(&self) -> Vec<(Option<TenantId>, i64)> {
        let mut clocks: Vec<(Option<TenantId>, i64)> = self
            .clocks
            .iter()
            .map(|(tenant, clock)| (tenant.clone(), *clock))
            .collect();
        clocks.sort_by(|a, b| a.0.cmp(&b.0));
        clocks
    }

    /// Tenants with a non-empty absence deadline index.
    pub fn absence_tenants(&self) -> Vec<Option<TenantId>> {
        let mut tenants: Vec<Option<TenantId>> = self
            .deadlines
            .iter()
            .filter(|(_, set)| !set.is_empty())
            .map(|(tenant, _)| tenant.clone())
            .collect();
        tenants.sort();
        tenants
    }

    /// Advance a tenant's event-time clock to `to_secs` and fire every deadline
    /// that passes. Monotonic: a value that does not move the clock forward is
    /// a no-op returning nothing, and so is any call while no absence
    /// correlation is loaded.
    pub fn advance_clock(
        &mut self,
        tenant: Option<&TenantId>,
        to_secs: i64,
    ) -> Vec<EvaluationResult> {
        if self.config.reorder_window > 0 {
            let tenant_key = tenant.cloned();
            let watermark = self
                .reorder
                .entry(tenant_key.clone())
                .or_default()
                .raise_watermark(to_secs);
            let mut fired = self.release_due(tenant, watermark);
            if self.absence_compiled {
                let clock = self.clocks.entry(tenant_key.clone()).or_insert(watermark);
                *clock = (*clock).max(watermark);
                let clock = *clock;
                self.expire_fired_records(&tenant_key, clock);
                fired.extend(self.fire_due_source_gate(tenant, None));
                fired.extend(self.fire_due_tenant_gate(tenant, clock));
            }
            return self.visible_correlations(fired);
        }
        let mut fired = if self.reorder.is_empty() {
            Vec::new()
        } else {
            self.release_all_held()
        };
        let tenant_key = tenant.cloned();
        if self.absence_compiled
            && self
                .clocks
                .get(&tenant_key)
                .is_none_or(|&clock| to_secs > clock)
        {
            self.clocks.insert(tenant_key.clone(), to_secs);
            self.expire_fired_records(&tenant_key, to_secs);
            fired.extend(self.fire_due_tenant_gate(tenant, to_secs));
        }
        self.visible_correlations(fired)
    }

    /// Fire every pending obligation for every tenant, regardless of the clock.
    /// Armed deadmen are left in place: they fire only when the clock passes
    /// their deadline during the input.
    pub fn finalize(&mut self) -> Vec<EvaluationResult> {
        if self.retention_dirty {
            self.refresh_retention();
        }
        let mut fired = self.release_all_held();
        // A fired child can open obligations in its absence parents, so
        // finalize repeats until a pass finds no obligation it has not seen.
        let mut seen: HashSet<(StateKey, i64)> = HashSet::new();
        loop {
            let mut due: Vec<(i64, StateKey, Obligation)> = Vec::new();
            for (key, state) in &self.state {
                if let WindowState::Absence { obligations, .. } = state {
                    let grace = self.absence_grace(key.corr_idx);
                    for obligation in obligations {
                        if !seen.contains(&(key.clone(), obligation.key)) {
                            due.push((
                                obligation.deadline.saturating_add(grace as i64),
                                key.clone(),
                                obligation.clone(),
                            ));
                        }
                    }
                }
            }
            if due.is_empty() {
                break;
            }
            due.sort_by_key(|(fire_at, _, _)| *fire_at);
            for (_, key, obligation) in due {
                seen.insert((key.clone(), obligation.key));
                let still_pending = match self.state.get(&key) {
                    Some(WindowState::Absence { obligations, .. }) => obligations
                        .iter()
                        .any(|pending| pending.key == obligation.key),
                    _ => false,
                };
                if still_pending {
                    self.fire_obligation(&key, &obligation, &mut fired);
                }
            }
        }

        let pending: Vec<StateKey> = self
            .state
            .iter()
            .filter(|(_, state)| state.absence_pending())
            .map(|(key, _)| key.clone())
            .collect();
        self.deadlines.clear();
        self.deadline_of.clear();
        self.source_deadlines.clear();
        self.source_index.clear();
        for key in pending {
            self.refresh_absence_index(&key);
        }
        self.visible_correlations(fired)
    }

    /// Drain the absence outcome counters.
    pub fn take_absence_counters(&mut self) -> AbsenceCounters {
        std::mem::take(&mut self.absence_counters)
    }

    /// Drain the correlation outcome counters.
    pub fn take_correlation_counters(&mut self) -> CorrelationCounters {
        std::mem::take(&mut self.correlation_counters)
    }

    /// Replace every window of `origin` with `windows`. Invalid windows are
    /// rejected with a warning, so a caller that needs the error uses
    /// [`Self::add_maintenance_window`] instead.
    pub fn set_maintenance_windows(
        &mut self,
        origin: MaintenanceOrigin,
        windows: Vec<MaintenanceWindow>,
    ) {
        self.maintenance.retain(|window| window.origin != origin);
        for window in windows {
            if let Err(error) = window.validate() {
                log::warn!(
                    "Ignoring invalid maintenance window '{}': {error}",
                    window.id
                );
                continue;
            }
            self.maintenance.push(window);
        }
    }

    /// Add one maintenance window after validating it.
    pub fn add_maintenance_window(
        &mut self,
        window: MaintenanceWindow,
    ) -> std::result::Result<(), MaintenanceError> {
        window.validate()?;
        if self
            .maintenance
            .iter()
            .any(|existing| existing.id == window.id && existing.tenant == window.tenant)
        {
            return Err(MaintenanceError::DuplicateId(window.id));
        }
        self.maintenance.push(window);
        Ok(())
    }

    /// Remove `tenant`'s API window with `id`, returning whether it existed.
    /// Static windows change only through `set_maintenance_windows`, so a
    /// static window that shares the id stays.
    pub fn remove_maintenance_window(&mut self, tenant: Option<&TenantId>, id: &str) -> bool {
        let before = self.maintenance.len();
        self.maintenance.retain(|window| {
            window.origin != MaintenanceOrigin::Api
                || window.id != id
                || window.tenant.as_ref() != tenant
        });
        self.maintenance.len() != before
    }

    /// Every loaded maintenance window.
    pub fn maintenance_windows(&self) -> Vec<MaintenanceWindow> {
        self.maintenance.clone()
    }

    /// The loaded maintenance windows, borrowed.
    pub(crate) fn maintenance_slice(&self) -> &[MaintenanceWindow] {
        &self.maintenance
    }

    /// How many loaded maintenance windows came from config and from the
    /// API, as `(static, api)`.
    pub fn maintenance_window_counts(&self) -> (usize, usize) {
        maintenance::origin_counts(self.maintenance.iter())
    }

    /// The latest occurrence of a matching window that overlaps `[lo, hi]`.
    /// The latest occurrence of a window matching `key`'s correlation and
    /// group that overlaps `[lo, hi]`, skipping the lookup when no window is
    /// loaded.
    fn maintenance_for(
        &self,
        tenant: Option<&TenantId>,
        key: &StateKey,
        lo: i64,
        hi: i64,
    ) -> Option<(i64, i64)> {
        if self.maintenance.is_empty() {
            return None;
        }
        let identity = self.maintenance_identity(key.corr_idx);
        let group = key
            .group_key
            .to_pairs(&self.correlations[key.corr_idx].group_by);
        self.maintenance_occurrence(tenant, &identity, &group, lo, hi)
    }

    fn maintenance_occurrence(
        &self,
        tenant: Option<&TenantId>,
        identity: &[&str],
        group: &[(String, String)],
        lo: i64,
        hi: i64,
    ) -> Option<(i64, i64)> {
        self.maintenance
            .iter()
            .filter(|window| window.matches(tenant, identity, group))
            .filter_map(|window| window.overlap(lo, hi))
            .max_by_key(|(_, end)| *end)
    }

    /// The correlation's id, name, and title for maintenance matching.
    fn maintenance_identity(&self, corr_idx: usize) -> Vec<&str> {
        let correlation = &self.correlations[corr_idx];
        let mut identity = Vec::with_capacity(3);
        if let Some(id) = correlation.id.as_deref() {
            identity.push(id);
        }
        if let Some(name) = correlation.name.as_deref() {
            identity.push(name);
        }
        identity.push(correlation.title.as_str());
        identity
    }

    /// Set the cap on absence groups with pending deadlines.
    pub fn set_max_absence_entries(&mut self, max: usize) {
        self.config.max_absence_entries = max;
    }

    /// Number of active event buffers (for monitoring).
    pub fn event_buffer_count(&self) -> usize {
        self.event_buffers.len()
    }

    /// Total compressed bytes across all event buffers (for monitoring).
    pub fn event_buffer_bytes(&self) -> usize {
        self.event_buffers
            .values()
            .map(|b| b.compressed_bytes())
            .sum()
    }

    /// Number of active event ref buffers — `Refs` mode (for monitoring).
    pub fn event_ref_buffer_count(&self) -> usize {
        self.event_ref_buffers.len()
    }

    /// Access the inner stateless engine.
    pub fn engine(&self) -> &Engine<L> {
        &self.engine
    }

    /// Forward to [`crate::Engine::rules_with_runtime_placeholders`] on the
    /// inner detection engine.
    pub fn rules_with_runtime_placeholders(&self) -> Vec<crate::RuntimePlaceholderRule> {
        self.engine.rules_with_runtime_placeholders()
    }

    /// Resolve a rule key (an id, or a title for a rule without one) to the
    /// documentation of every loaded rule that carries it, across both the
    /// detection rules and the correlations.
    pub fn rule_metadata(&self, key: &str) -> RuleMetadataLookup {
        let mut variants = Vec::new();
        self.collect_rule_metadata(key, &mut variants);
        RuleMetadataLookup::from_variants(variants)
    }

    pub(crate) fn collect_rule_metadata(&self, key: &str, out: &mut Vec<RuleBundleMetadata>) {
        self.engine.collect_rule_metadata(key, out);
        crate::rule_metadata::matching_correlations(&self.correlations, key, out);
    }

    /// Export all mutable correlation state as a serializable snapshot.
    ///
    /// The snapshot uses stable correlation identifiers (id > name > title)
    /// instead of internal indices, so it survives rule reloads as long as
    /// the correlation rules keep the same identifiers. State is nested per
    /// tenant; with tenancy off it is one `tenant: None` entry.
    pub fn export_state(&self) -> CorrelationSnapshot {
        let uses_milliseconds = (self.has_subsecond_time
            && (!self.state.is_empty()
                || !self.event_buffers.is_empty()
                || !self.event_ref_buffers.is_empty()))
            || self
                .reorder
                .values()
                .any(|state| state.held.values().any(|event| event.millis != 0));
        let mut by_tenant: BTreeMap<Option<TenantId>, TenantStateSnapshot> = BTreeMap::new();

        for (key, ws) in &self.state {
            let mut window = ws.clone();
            if !uses_milliseconds {
                window.map_threshold_timestamps(millis_to_seconds);
            }
            let corr_id = self.correlation_stable_id(key.corr_idx);
            by_tenant
                .entry(key.tenant.clone())
                .or_insert_with(|| TenantStateSnapshot::empty(key.tenant.clone()))
                .windows
                .entry(corr_id)
                .or_default()
                .push((key.group_key.clone(), window));
        }

        for (key, ts) in &self.last_alert {
            let corr_id = self.correlation_stable_id(key.corr_idx);
            by_tenant
                .entry(key.tenant.clone())
                .or_insert_with(|| TenantStateSnapshot::empty(key.tenant.clone()))
                .last_alert
                .entry(corr_id)
                .or_default()
                .push((key.group_key.clone(), *ts));
        }

        for (key, buf) in &self.event_buffers {
            let mut buffer = buf.clone();
            if !uses_milliseconds {
                buffer.map_timestamps(millis_to_seconds);
            }
            let corr_id = self.correlation_stable_id(key.corr_idx);
            by_tenant
                .entry(key.tenant.clone())
                .or_insert_with(|| TenantStateSnapshot::empty(key.tenant.clone()))
                .event_buffers
                .entry(corr_id)
                .or_default()
                .push((key.group_key.clone(), buffer));
        }

        for (key, buf) in &self.event_ref_buffers {
            let mut buffer = buf.clone();
            if !uses_milliseconds {
                buffer.map_timestamps(millis_to_seconds);
            }
            let corr_id = self.correlation_stable_id(key.corr_idx);
            by_tenant
                .entry(key.tenant.clone())
                .or_insert_with(|| TenantStateSnapshot::empty(key.tenant.clone()))
                .event_ref_buffers
                .entry(corr_id)
                .or_default()
                .push((key.group_key.clone(), buffer));
        }

        for (tenant, clock) in &self.clocks {
            by_tenant
                .entry(tenant.clone())
                .or_insert_with(|| TenantStateSnapshot::empty(tenant.clone()))
                .clock = Some(*clock);
        }

        for (tenant, clocks) in &self.source_clocks {
            let snapshot = by_tenant
                .entry(tenant.clone())
                .or_insert_with(|| TenantStateSnapshot::empty(tenant.clone()));
            for (source, clock) in clocks {
                if let Some(name) = self.source_names.get(source) {
                    snapshot.source_clocks.push(SourceClockSnapshot {
                        product: name.product.clone(),
                        category: name.category.clone(),
                        service: name.service.clone(),
                        clock: *clock,
                    });
                }
            }
            snapshot.source_clocks.sort_by(|a, b| {
                (&a.product, &a.category, &a.service).cmp(&(&b.product, &b.category, &b.service))
            });
        }

        for (tenant, state) in &self.reorder {
            let snapshot = by_tenant
                .entry(tenant.clone())
                .or_insert_with(|| TenantStateSnapshot::empty(tenant.clone()));
            snapshot.reorder = Some(ReorderSnapshot {
                max_seen: state.max_seen,
                watermark: state.watermark,
                held: state
                    .held
                    .values()
                    .map(|held| HeldEventSnapshot {
                        ts: if uses_milliseconds {
                            held.time().0
                        } else {
                            held.ts
                        },
                        seq: held.seq,
                        event: held.event.clone(),
                        identities: held
                            .identities
                            .iter()
                            .map(|identity| IdentitySnapshot {
                                id: identity.id.clone(),
                                name: identity.name.clone(),
                                source: identity.source.map(SourceKey::get),
                            })
                            .collect(),
                        mapping: held.mapping.as_deref().cloned(),
                        logsource: held.logsource.clone(),
                    })
                    .collect(),
            });
        }

        let maintenance: Vec<MaintenanceWindow> = self
            .maintenance
            .iter()
            .filter(|window| window.origin == MaintenanceOrigin::Api)
            .cloned()
            .collect();

        // Version 4 carries source clocks, reorder state, API maintenance
        // windows, and the retraction ledgers. A deployment without them keeps
        // writing version 3 or 2 so older binaries can read it.
        let has_retraction_state = self.state.values().any(|state| match state {
            WindowState::Absence {
                obligations,
                fired,
                cancelled_by_child,
                ..
            } => {
                !fired.is_empty()
                    || !cancelled_by_child.is_empty()
                    || obligations.iter().any(|o| o.held_from.is_some())
            }
            _ => false,
        });
        let has_v4 = self.source_clocks.values().any(|clocks| !clocks.is_empty())
            || !self.reorder.is_empty()
            || !maintenance.is_empty()
            || has_retraction_state;
        let has_absence = self
            .state
            .values()
            .any(|state| matches!(state, WindowState::Absence { .. }))
            || !self.clocks.is_empty();
        let version = if uses_milliseconds {
            SNAPSHOT_VERSION
        } else if has_v4 {
            4
        } else if has_absence {
            3
        } else {
            2
        };

        CorrelationSnapshot {
            version,
            windows: HashMap::new(),
            last_alert: HashMap::new(),
            event_buffers: HashMap::new(),
            event_ref_buffers: HashMap::new(),
            tenants: by_tenant.into_values().collect(),
            rulesets: BTreeMap::new(),
            maintenance,
        }
    }

    /// Import previously exported state, mapping stable identifiers back to
    /// current correlation indices. Entries whose identifiers no longer match
    /// any loaded correlation are silently dropped.
    ///
    /// A snapshot exported by a fan-out over exactly one ruleset imports that
    /// ruleset's state.
    ///
    /// Returns `false` (and imports nothing) if the snapshot version is
    /// incompatible with the current schema, or if the snapshot holds state
    /// for several rulesets.
    pub fn import_state(&mut self, snapshot: CorrelationSnapshot) -> bool {
        self.import_state_detailed(snapshot).is_some()
    }

    /// Like [`import_state`](Self::import_state), returning the counts of
    /// restored and discarded entries.
    ///
    /// Accepts versions 1 through 5. Attribution follows
    /// [`CorrelationConfig::require_tenant`]: with it set, untenanted entries
    /// are discarded; without it, tenanted entries are discarded. Returns
    /// `None` for an unknown version or a multi-ruleset snapshot that does not
    /// fit this engine.
    pub fn import_state_detailed(
        &mut self,
        mut snapshot: CorrelationSnapshot,
    ) -> Option<ImportStats> {
        if !(1..=SNAPSHOT_VERSION).contains(&snapshot.version) {
            return None;
        }
        if !snapshot.rulesets.is_empty() {
            if snapshot.has_collection_state() || snapshot.rulesets.len() != 1 {
                return None;
            }
            let (_, inner) = std::mem::take(&mut snapshot.rulesets).pop_first()?;
            return self.import_state_detailed(inner);
        }
        let legacy_seconds = snapshot.version < SNAPSHOT_VERSION;
        self.has_subsecond_time |= !legacy_seconds;
        let id_to_idx = self.build_id_to_index_map();
        let require_tenant = self.config.require_tenant;
        let mut stats = ImportStats::default();
        // Restored timestamps get the same wall-clock bound as live events,
        // unless the caller supplies its own clock.
        let (clamp_to, drop_after) = if self.config.clamp_future_timestamps {
            self.wall_clock = self.wall_clock.max(Utc::now().timestamp());
            let clamp_to = self.wall_clock;
            let drop_after = clamp_to.saturating_add(skew_secs(self.config.max_future_skew));
            (clamp_to, drop_after)
        } else {
            (i64::MAX, i64::MAX)
        };

        let clamp_millis = seconds_to_millis(clamp_to).saturating_add(MILLIS_PER_SECOND - 1);
        let drop_millis = seconds_to_millis(drop_after).saturating_add(MILLIS_PER_SECOND - 1);

        let mut tenant_states = std::mem::take(&mut snapshot.tenants);
        // The version 1 top-level maps are the untenanted bucket.
        tenant_states.push(TenantStateSnapshot {
            tenant: None,
            windows: snapshot.windows,
            last_alert: snapshot.last_alert,
            event_buffers: snapshot.event_buffers,
            event_ref_buffers: snapshot.event_ref_buffers,
            clock: None,
            source_clocks: Vec::new(),
            reorder: None,
        });

        let mut dropped_groups: HashSet<(String, GroupKey)> = HashSet::new();
        let mut dropped_kind = 0usize;

        for tenant_state in tenant_states {
            let entries = tenant_state.window_entries();
            let tenant = tenant_state.tenant;
            let clock = tenant_state.clock;
            let keep = if require_tenant {
                tenant.is_some()
            } else {
                tenant.is_none()
            };
            if !keep {
                if tenant.is_none() {
                    stats.discarded_untenanted += entries;
                } else {
                    stats.discarded_tenanted += entries;
                }
                continue;
            }

            if let Some(clock) = clock
                && self.absence_compiled
            {
                // A live clock never passes the wall clock, so a restored one
                // from a host whose clock ran ahead gets the same bound.
                let clock = clock.min(clamp_to);
                let entry = self.clocks.entry(tenant.clone()).or_insert(clock);
                *entry = (*entry).max(clock);
            }

            if self.track_source_clocks {
                for source in tenant_state.source_clocks {
                    let logsource = LogSource {
                        product: (!source.product.is_empty()).then(|| source.product.clone()),
                        category: (!source.category.is_empty()).then(|| source.category.clone()),
                        service: (!source.service.is_empty()).then(|| source.service.clone()),
                        ..LogSource::default()
                    };
                    let key = SourceKey::of(&logsource);
                    if self.tracked_sources.contains(&key) {
                        let clock = source.clock.min(clamp_to);
                        let clocks = self.source_clocks.entry(tenant.clone()).or_default();
                        let entry = clocks.entry(key).or_insert(clock);
                        *entry = (*entry).max(clock);
                    }
                }
            }

            if let Some(reorder) = tenant_state.reorder {
                let mut added = 0;
                let state = self.reorder.entry(tenant.clone()).or_default();
                state.max_seen = state.max_seen.max(reorder.max_seen.min(clamp_to));
                state.watermark = state.watermark.max(reorder.watermark.min(clamp_to));
                // Restored events keep their arrival order. Merged into events
                // already held, they follow them.
                let offset = if state.held.is_empty() {
                    0
                } else {
                    state.next_seq
                };
                for held in reorder.held {
                    let time = if legacy_seconds {
                        EventTime::from_seconds(held.ts)
                    } else {
                        EventTime(held.ts)
                    };
                    let ts = time.seconds().min(clamp_to);
                    if ts > drop_after {
                        stats.discarded_future += 1;
                        continue;
                    }
                    let seq = held.seq.saturating_add(offset);
                    state.next_seq = state.next_seq.max(seq);
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        state.held.entry((ts, seq))
                    {
                        slot.insert(HeldEvent {
                            ts,
                            millis: time.clamped_to(ts).millis(),
                            seq,
                            event: held.event,
                            identities: held
                                .identities
                                .into_iter()
                                .map(|identity| RuleIdentity {
                                    id: identity.id,
                                    name: identity.name,
                                    source: identity.source.map(SourceKey::from_hash),
                                })
                                .collect(),
                            mapping: held.mapping.map(Arc::new),
                            logsource: held.logsource,
                        });
                        added += 1;
                    }
                }
                self.reorder_total += added;
            }

            for (corr_id, groups) in tenant_state.windows {
                if let Some(&idx) = id_to_idx.get(&corr_id) {
                    let corr_is_absence = self
                        .correlations
                        .get(idx)
                        .is_some_and(|correlation| correlation.absence.is_some());
                    for (gk, mut ws) in groups {
                        // A rule that switched between absence and non-absence
                        // state cannot restore the other kind's window.
                        let window_is_absence = matches!(ws, WindowState::Absence { .. });
                        if window_is_absence != corr_is_absence {
                            dropped_kind += 1;
                            dropped_groups.insert((corr_id.clone(), gk));
                            continue;
                        }
                        let had_entries = !ws.is_empty();
                        if window_is_absence {
                            ws.bound_restored(clamp_to, drop_after);
                        } else {
                            if legacy_seconds {
                                ws.map_threshold_timestamps(seconds_to_millis);
                            }
                            ws.bound_restored(clamp_millis, drop_millis);
                        }
                        match ws.latest_timestamp() {
                            Some(_) => {
                                self.high_water = self.high_water.max(comparable_timestamp(&ws))
                            }
                            None if had_entries && ws.is_empty() => {
                                stats.discarded_future += 1;
                                continue;
                            }
                            None => {}
                        }
                        let key = StateKey {
                            tenant: tenant.clone(),
                            corr_idx: idx,
                            group_key: gk,
                        };
                        if self.state.insert(key.clone(), ws).is_none() {
                            self.note_tenant_insert(&key);
                        }
                        stats.restored += 1;
                    }
                }
            }

            for (corr_id, groups) in tenant_state.last_alert {
                if let Some(&idx) = id_to_idx.get(&corr_id) {
                    for (gk, ts) in groups {
                        if ts > drop_after {
                            continue;
                        }
                        self.last_alert.insert(
                            StateKey {
                                tenant: tenant.clone(),
                                corr_idx: idx,
                                group_key: gk,
                            },
                            ts.min(clamp_to),
                        );
                    }
                }
            }

            for (corr_id, groups) in tenant_state.event_buffers {
                if let Some(&idx) = id_to_idx.get(&corr_id) {
                    for (gk, mut buf) in groups {
                        if dropped_groups.contains(&(corr_id.clone(), gk.clone())) {
                            continue;
                        }
                        if legacy_seconds {
                            buf.map_timestamps(seconds_to_millis);
                        }
                        buf.bound_restored(clamp_millis, drop_millis);
                        if buf.is_empty() {
                            continue;
                        }
                        self.event_buffers.insert(
                            StateKey {
                                tenant: tenant.clone(),
                                corr_idx: idx,
                                group_key: gk,
                            },
                            buf,
                        );
                    }
                }
            }

            for (corr_id, groups) in tenant_state.event_ref_buffers {
                if let Some(&idx) = id_to_idx.get(&corr_id) {
                    for (gk, mut buf) in groups {
                        if dropped_groups.contains(&(corr_id.clone(), gk.clone())) {
                            continue;
                        }
                        if legacy_seconds {
                            buf.map_timestamps(seconds_to_millis);
                        }
                        buf.bound_restored(clamp_millis, drop_millis);
                        if buf.is_empty() {
                            continue;
                        }
                        self.event_ref_buffers.insert(
                            StateKey {
                                tenant: tenant.clone(),
                                corr_idx: idx,
                                group_key: gk,
                            },
                            buf,
                        );
                    }
                }
            }
        }

        if dropped_kind > 0 {
            log::info!(
                "Dropped {dropped_kind} imported correlation group(s) whose rule now compiles to \
                 the other state kind (absence vs. threshold)"
            );
        }

        let api: Vec<MaintenanceWindow> = snapshot
            .maintenance
            .into_iter()
            .filter(|window| window.origin == MaintenanceOrigin::Api)
            .collect();
        self.set_maintenance_windows(MaintenanceOrigin::Api, api);

        self.resequence_imported_buffers();
        let pending: Vec<StateKey> = self
            .state
            .iter()
            .filter(|(_, state)| state.absence_pending())
            .map(|(key, _)| key.clone())
            .collect();
        self.deadlines.clear();
        self.deadline_of.clear();
        self.source_deadlines.clear();
        self.source_index.clear();
        for key in pending {
            self.refresh_absence_index(&key);
        }

        Some(stats)
    }

    /// Give restored buffer entries distinct sequence numbers, so a snapshot
    /// written before entries carried one still deduplicates on merge, and
    /// raise `next_event_seq` above every restored value.
    fn resequence_imported_buffers(&mut self) {
        let mut highest = 0u64;
        for buf in self.event_buffers.values() {
            highest = highest.max(buf.max_seq());
        }
        for buf in self.event_ref_buffers.values() {
            highest = highest.max(buf.max_seq());
        }
        self.next_event_seq = self.next_event_seq.max(highest.saturating_add(1));

        let mut next = self.next_event_seq;
        for buf in self.event_buffers.values_mut() {
            buf.sequence_unsequenced(&mut next);
        }
        for buf in self.event_ref_buffers.values_mut() {
            buf.sequence_unsequenced(&mut next);
        }
        self.next_event_seq = next;
    }

    /// Stable identifier for a correlation rule: prefers id, then name, then title.
    fn correlation_stable_id(&self, idx: usize) -> String {
        let corr = &self.correlations[idx];
        corr.id
            .clone()
            .or_else(|| corr.name.clone())
            .unwrap_or_else(|| corr.title.clone())
    }

    /// Build a reverse map from stable id → current correlation index.
    fn build_id_to_index_map(&self) -> HashMap<String, usize> {
        self.correlations
            .iter()
            .enumerate()
            .map(|(idx, _)| (self.correlation_stable_id(idx), idx))
            .collect()
    }
}

impl Default for CorrelationEngine {
    fn default() -> Self {
        Self::new(CorrelationConfig::default())
    }
}

/// Retention strength ordering: `full` over `refs` over `none`.
/// Find a cycle in the graph given by `adj` with a depth-first search that
/// keeps its path on the heap, so a reference chain of any length cannot
/// overflow the stack. Returns the nodes of the first cycle found, starting
/// and ending at the node the back edge points to.
fn find_cycle(adj: &[Vec<usize>]) -> Option<Vec<usize>> {
    const WHITE: u8 = 0;
    const GRAY: u8 = 1;
    const BLACK: u8 = 2;

    let mut state = vec![WHITE; adj.len()];
    // The current DFS path: each node with the index of its next edge.
    let mut path: Vec<(usize, usize)> = Vec::new();
    for start in 0..adj.len() {
        if state[start] != WHITE {
            continue;
        }
        state[start] = GRAY;
        path.push((start, 0));
        while let Some(top) = path.last_mut() {
            let (node, edge) = *top;
            let Some(&next) = adj[node].get(edge) else {
                state[node] = BLACK;
                path.pop();
                continue;
            };
            top.1 += 1;
            match state[next] {
                WHITE => {
                    state[next] = GRAY;
                    path.push((next, 0));
                }
                GRAY => {
                    let pos = path
                        .iter()
                        .position(|&(n, _)| n == next)
                        .expect("gray nodes are on the path");
                    let mut cycle: Vec<usize> = path[pos..].iter().map(|&(n, _)| n).collect();
                    cycle.push(next);
                    return Some(cycle);
                }
                _ => {}
            }
        }
    }
    None
}

/// `max_future_skew` as a signed duration.
fn skew_secs(skew: u64) -> i64 {
    i64::try_from(skew).unwrap_or(i64::MAX)
}

/// Whether an alert at `reference` falls inside the suppression window opened
/// by the previous alert at `last_alert`. A reference before the previous
/// alert counts as expired: the window was cleared since, and treating it as
/// open would suppress the group until its events catch up.
fn suppression_active(last_alert: i64, reference: i64, suppress_secs: u64) -> bool {
    let elapsed = reference.saturating_sub(last_alert);
    elapsed >= 0 && elapsed < skew_secs(suppress_secs)
}

/// Entry cap for a correlation that sets none: [`DEFAULT_MAX_GROUP_ENTRIES`],
/// raised for count types so the cap never saturates below a value the
/// condition compares against. A count that stops at the cap could then never
/// meet a `gte` above it, and would always pass an `lt` above it.
fn default_group_cap(corr: &CompiledCorrelation) -> usize {
    match corr.correlation_type {
        CorrelationType::EventCount | CorrelationType::ValueCount => corr
            .condition
            .predicates
            .iter()
            .map(|&(_, threshold)| (threshold.max(0.0).ceil() as usize).saturating_add(1))
            .fold(DEFAULT_MAX_GROUP_ENTRIES, usize::max),
        _ => DEFAULT_MAX_GROUP_ENTRIES,
    }
}

fn stronger_mode(a: CorrelationEventMode, b: CorrelationEventMode) -> CorrelationEventMode {
    match (a, b) {
        (CorrelationEventMode::Full, _) | (_, CorrelationEventMode::Full) => {
            CorrelationEventMode::Full
        }
        (CorrelationEventMode::Refs, _) | (_, CorrelationEventMode::Refs) => {
            CorrelationEventMode::Refs
        }
        _ => CorrelationEventMode::None,
    }
}

/// Whether an extracted event logsource is compatible with a tracked source
/// triple, by the same conflict rule logsource pruning uses: a dimension
/// conflicts only when both sides set it to different values.
fn source_compatible(name: &LogSourceKey, event_ls: &LogSource) -> bool {
    fn conflicts(source: &str, event: Option<&str>) -> bool {
        !source.is_empty() && event.is_some_and(|value| !source.eq_ignore_ascii_case(value))
    }
    !(conflicts(&name.product, event_ls.product.as_deref())
        || conflicts(&name.category, event_ls.category.as_deref())
        || conflicts(&name.service, event_ls.service.as_deref()))
}

fn split_identified(
    identified: Vec<IdentifiedEvaluation>,
) -> (Vec<EvaluationResult>, Vec<RuleIdentity>) {
    identified
        .into_iter()
        .map(|identified| {
            (
                identified.result,
                RuleIdentity {
                    id: identified.rule_id,
                    name: identified.rule_name,
                    source: Some(identified.source),
                },
            )
        })
        .unzip()
}

// =============================================================================
// Timestamp parsing helpers
// =============================================================================

/// Extract a timestamp from an event using the given field names.
///
/// Standalone version of `CorrelationEngine::extract_event_timestamp` for use
/// in contexts where borrowing `&self` is not possible (e.g. rayon closures).
fn extract_event_ts(event: &impl Event, timestamp_fields: &[String]) -> Option<EventTime> {
    for field_name in timestamp_fields {
        if let Some(val) = event.get_field(field_name)
            && let Some(ts) = parse_timestamp_value(&val)
        {
            return Some(ts);
        }
    }
    None
}

/// Parse event time at millisecond precision, rejecting out-of-range values
/// so the next timestamp field or the fallback can apply.
fn parse_timestamp_value(val: &EventValue) -> Option<EventTime> {
    match val {
        EventValue::Int(i) => epoch_millis_from_int(*i),
        EventValue::Float(f) => epoch_millis_from_float(*f),
        EventValue::Str(s) => parse_timestamp_str(s)
            .map(|dt| dt.timestamp_millis())
            .filter(|ts| *ts >= 0),
        _ => None,
    }
    .map(EventTime)
}

/// Render a value for a `value_count` distinct key. Unlike a group key, a
/// null counts as the distinct value `null`.
fn value_to_string_for_count(v: &EventValue) -> Option<String> {
    match v {
        EventValue::Null => Some("null".to_string()),
        v => v.as_str().map(Cow::into_owned),
    }
}

/// Build a composite distinct-key for `value_count` over one or more fields.
///
/// Each field's value is rendered with [`value_to_string_for_count`] and the
/// rendered parts are joined with `\u{1f}` (the ASCII Unit Separator). When a
/// part itself contains `\u{1f}`, joining could shift text from one field into
/// the next, so the key is instead `n + 1` separators followed by each part as
/// `<byte length>:<part>`. A joined key holds exactly `n - 1` separators and a
/// length-prefixed key at least `n + 2`, so the two forms never meet, and
/// joined keys in persisted state stay valid. If any field is missing or has a
/// type that does not produce a stable string representation, the event is
/// excluded from the distinct count (return `None`), matching the historical
/// single-field behavior.
fn composite_value_count_key(event: &impl Event, fields: &[String]) -> Option<String> {
    // Common case: exactly one field. Avoid the separator overhead.
    if let [field_name] = fields {
        let val = event.get_field(field_name)?;
        return value_to_string_for_count(&val);
    }

    let mut parts = Vec::with_capacity(fields.len());
    for field_name in fields {
        let val = event.get_field(field_name)?;
        let rendered = value_to_string_for_count(&val)?;
        parts.push(rendered);
    }
    Some(join_value_count_parts(parts))
}

/// What a child correlation's firing adds to a parent's window.
enum Contribution {
    /// One firing, for `event_count` and temporal parents.
    Count,
    /// The distinct-count key of the parent's condition fields.
    Value(String),
    /// The numeric value of the parent's condition field.
    Numeric(f64),
    /// The child's group key lacks a field the parent aggregates, or its value
    /// is not numeric.
    Missing,
}

/// Take a value-aggregating parent's condition field values from a child
/// firing's group-key pairs, the same way the direct path takes them from an
/// event.
fn chained_contribution(parent: &CompiledCorrelation, pairs: &[(String, String)]) -> Contribution {
    let value_of = |field: &String| {
        pairs
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value.clone())
    };
    let fields = parent.condition.field.as_deref().unwrap_or_default();
    let found = match parent.correlation_type {
        CorrelationType::EventCount
        | CorrelationType::Temporal
        | CorrelationType::TemporalOrdered => return Contribution::Count,
        CorrelationType::ValueCount => match fields {
            [field] => value_of(field).map(Contribution::Value),
            _ => fields
                .iter()
                .map(value_of)
                .collect::<Option<Vec<_>>>()
                .map(|parts| Contribution::Value(join_value_count_parts(parts))),
        },
        CorrelationType::ValueSum
        | CorrelationType::ValueAvg
        | CorrelationType::ValuePercentile
        | CorrelationType::ValueMedian => fields
            .first()
            .and_then(value_of)
            .and_then(|value| value_to_f64_ev(&EventValue::Str(Cow::Owned(value))))
            .map(Contribution::Numeric),
    };
    found.unwrap_or(Contribution::Missing)
}

/// Join rendered `value_count` parts into one distinct key; see
/// [`composite_value_count_key`].
fn join_value_count_parts(parts: Vec<String>) -> String {
    if parts.iter().any(|part| part.contains('\u{1f}')) {
        let mut key = "\u{1f}".repeat(parts.len() + 1);
        for part in &parts {
            key.push_str(&part.len().to_string());
            key.push(':');
            key.push_str(part);
        }
        return key;
    }
    parts.join("\u{1f}")
}

/// Convert an [`EventValue`] to f64 for numeric aggregation.
fn value_to_f64_ev(v: &EventValue) -> Option<f64> {
    v.as_f64()
}
