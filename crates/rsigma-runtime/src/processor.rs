use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use rayon::prelude::*;
use rsigma_eval::{
    AbsenceDetail, AbsenceStatus, CorrelationBody, EvaluationResult, Event, FieldObserver,
    JsonEvent, ProcessResult, ProcessResultExt, ResultBody, RuleFieldSet, RuleHeader,
    SchemaObserver, TenantId, tenant_at,
};
use rsigma_parser::{CorrelationType, Level};

use crate::engine::RuntimeEngine;
use crate::input::{EventInputDecoded, IdentifiedEvent, InputFormat, parse_line_counted};
use crate::metrics::MetricsHook;
use crate::ruleset::RuleSource;
use crate::tap::{TapPayload, TapRegistry, TapStage};

/// Build the global Rayon pool that runs parallel parsing and detection with
/// `threads` workers. Call it before any batch is processed: the pool can be
/// built once per process, and an error is returned if it already exists.
pub fn init_detection_pool(threads: usize) -> Result<(), String> {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|index| format!("rsigma-detect-{index}"))
        .build_global()
        .map_err(|e| e.to_string())
}

/// Number of workers in the pool that runs parallel parsing and detection.
/// Without [`init_detection_pool`], this builds the default pool, which
/// honors `RAYON_NUM_THREADS`.
pub fn detection_threads() -> usize {
    rayon::current_num_threads()
}

/// Below this many input bytes a batch is parsed on the calling thread, because
/// waking the Rayon pool for it costs more than the parse.
const PARALLEL_PARSE_BYTES: usize = 32 * 1024;

/// Closure that extracts multiple payloads from a single JSON value.
///
/// Used by the daemon's event filter (e.g. jq/jsonpath) to explode a JSON
/// object into sub-events (e.g. `.records[]`). Only applies to JSON input.
pub type EventFilter = dyn Fn(serde_json::Value) -> Vec<serde_json::Value>;

/// Results and per-line parse failures from one ordered batch.
pub struct BatchProcessOutcome {
    pub results: Vec<ProcessResult>,
    pub parse_error_indices: Vec<usize>,
}

/// The monotonic time idle references are taken and measured against.
fn idle_now() -> Instant {
    #[cfg(test)]
    return Instant::now() + tests::IDLE_CLOCK_SHIFT.with(std::cell::Cell::get);
    #[cfg(not(test))]
    Instant::now()
}

/// Build one input stall or resume notice.
fn stall_notice(
    tenant: Option<TenantId>,
    window_start: i64,
    deadline: i64,
    limit_secs: u64,
    status: AbsenceStatus,
) -> EvaluationResult {
    EvaluationResult {
        header: RuleHeader {
            rule_title: "Input stalled".to_string(),
            rule_id: Some("rsigma-input-stalled".to_string()),
            tenant_id: tenant,
            level: Some(Level::High),
            tags: Vec::new(),
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Correlation(CorrelationBody {
            correlation_type: CorrelationType::Temporal,
            group_key: Vec::new(),
            aggregated_value: 0.0,
            timespan_secs: limit_secs,
            events: None,
            event_refs: None,
            event_sources: None,
            absence: Some(AbsenceDetail {
                missing: vec!["input".to_string()],
                window_start,
                deadline,
                status: Some(status),
            }),
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

/// Reference point for advancing a tenant's absence clock while input is idle.
struct IdleRef {
    /// Engine clock when the reference was taken.
    base_secs: i64,
    /// When the reference was taken.
    at: Instant,
    /// The tenant has no event-time clock, or its latest event took the
    /// wall-clock timestamp fallback, so it follows the wall clock.
    wall: bool,
    /// Wall-clock time when the reference was taken.
    wall_base: i64,
    /// Newest engine clock seen since the reference was taken, including
    /// what idle ticks advanced it to. A batch that leaves the clock at or
    /// below it carried no newer event time, so the reference stays.
    clock_seen: i64,
    /// Taken while the tenant's input was stalled, so the idle advance has no
    /// budget left until the next batch replaces the reference.
    frozen: bool,
}

impl IdleRef {
    fn new(base_secs: i64, at: Instant, wall: bool, wall_base: i64) -> Self {
        IdleRef {
            base_secs,
            at,
            wall,
            wall_base,
            clock_seen: base_secs,
            frozen: false,
        }
    }

    fn frozen(mut self, frozen: bool) -> Self {
        self.frozen = frozen;
        self
    }
}

/// Most tenants the input watch tracks. Past it, the watch of an unconfigured
/// tenant is dropped: the one stalled longest, else the one silent longest.
const MAX_INPUT_WATCHES: usize = 10_000;

/// One tenant's input watch: when it last delivered a batch and whether its
/// input is stalled.
#[derive(Debug, Clone)]
pub(crate) struct InputWatch {
    last_batch: Instant,
    last_clock: Option<i64>,
    last_wall: i64,
    stalled: Option<StallRecord>,
}

/// A persisted stall: the tenant, the absence window it reported, and when it
/// stalled.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StallRecord {
    /// The stalled tenant.
    pub tenant: Option<TenantId>,
    /// The window start reported in the stall result.
    pub window_start: i64,
    /// The deadline reported in the stall result.
    pub deadline: i64,
    /// Wall-clock time the tenant stalled.
    pub stalled_since: i64,
}

/// Thread-safe handle to the engine, swappable atomically for hot-reload.
///
/// Uses `ArcSwap<RwLock<RuntimeEngine>>` so that:
/// - Stateless detection (no correlation rules) can share the engine under a
///   read lock, allowing multiple batches in flight.
/// - Correlation processing still takes the write lock for exclusive ordered
///   access to window state.
/// - Hot-reload swaps the entire engine atomically without blocking in-flight
///   batches (they hold an `Arc` to the old engine until their batch completes).
pub struct LogProcessor {
    engine: Arc<ArcSwap<RwLock<RuntimeEngine>>>,
    /// Preserves batch and correlation order for engines that need it.
    /// Skipped when [`allows_concurrent_detection`](Self::allows_concurrent_detection)
    /// is true so multiple detection-only batches can overlap.
    processing_order: Mutex<()>,
    metrics: Arc<dyn MetricsHook>,
    /// Optional opt-in field observer. When `Some`, every parsed event
    /// flowing through `process_batch_with_format` has its field keys
    /// recorded. When `None`, the batch path skips iteration entirely
    /// so the hot path stays untouched.
    field_observer: ArcSwap<Option<Arc<FieldObserver>>>,
    /// Optional opt-in schema observer. When `Some`, every parsed event
    /// flowing through `process_batch_with_format` is classified and tallied
    /// per schema. When `None`, the batch path skips classification entirely
    /// so the hot path stays untouched.
    schema_observer: ArcSwap<Option<Arc<SchemaObserver>>>,
    /// Optional live event tap. When `Some`, `process_batch_with_format`
    /// offers raw lines and/or decoded events to any active capture
    /// sessions with a non-blocking `try_send`. When `None` (or when no
    /// session is active), the hot path performs one `ArcSwap` load and
    /// skips capture entirely.
    event_tap: ArcSwap<Option<Arc<TapRegistry>>>,
    /// Tenants whose match counts get their own metric label. Any other
    /// tenant counts under `other`.
    tenant_allowlist: ArcSwap<Vec<rsigma_eval::TenantId>>,
    /// Per-tenant reference point for advancing absence clocks while input is
    /// idle.
    idle: Mutex<HashMap<Option<rsigma_eval::TenantId>, IdleRef>>,
    /// Stall limit for input watching, when configured.
    stall_after: Mutex<Option<Duration>>,
    /// Tenants configured to be watched from startup.
    watched_tenants: Mutex<Vec<Option<rsigma_eval::TenantId>>>,
    /// Per-tenant input watch.
    input_watch: Mutex<HashMap<Option<rsigma_eval::TenantId>, InputWatch>>,
    /// Source labels the last source-lag report set.
    source_lag_labels: Mutex<std::collections::HashSet<String>>,
    /// Resume notices queued by a batch for a stalled tenant, emitted by the
    /// next tick.
    pending_notices: Mutex<Vec<EvaluationResult>>,
    /// Static maintenance windows, reapplied after a rule reload.
    static_maintenance: Mutex<Vec<rsigma_eval::MaintenanceWindow>>,
    /// Identities of the loaded rules, kept beside the engine so a lookup
    /// never waits on a batch holding the engine lock.
    rule_identities: ArcSwap<crate::engine::RuleIdentities>,
    /// Runtime placeholder budget run-outs of the engines this processor
    /// swapped out, so the total keeps counting across reloads.
    retired_budget_exceeded: std::sync::atomic::AtomicU64,
}

impl LogProcessor {
    /// Create a new processor wrapping the given engine and metrics hook.
    pub fn new(engine: RuntimeEngine, metrics: Arc<dyn MetricsHook>) -> Self {
        for stats in engine.ruleset_stats() {
            metrics.register_ruleset(&stats.name);
            metrics.on_ruleset_rules_loaded(
                &stats.name,
                stats.detection_rules,
                stats.correlation_rules,
            );
        }
        let rule_identities = ArcSwap::new(engine.rule_identities());
        LogProcessor {
            rule_identities,
            engine: Arc::new(ArcSwap::from_pointee(RwLock::new(engine))),
            processing_order: Mutex::new(()),
            metrics,
            field_observer: ArcSwap::new(Arc::new(None)),
            schema_observer: ArcSwap::new(Arc::new(None)),
            event_tap: ArcSwap::new(Arc::new(None)),
            tenant_allowlist: ArcSwap::new(Arc::new(Vec::new())),
            idle: Mutex::new(HashMap::new()),
            stall_after: Mutex::new(None),
            watched_tenants: Mutex::new(Vec::new()),
            input_watch: Mutex::new(HashMap::new()),
            source_lag_labels: Mutex::new(std::collections::HashSet::new()),
            pending_notices: Mutex::new(Vec::new()),
            static_maintenance: Mutex::new(Vec::new()),
            retired_budget_exceeded: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Set the tenants whose match counts get their own metric label. Any other
    /// tenant counts under `other`.
    pub fn set_tenant_allowlist(&self, tenants: Vec<rsigma_eval::TenantId>) {
        self.tenant_allowlist.store(Arc::new(tenants));
    }

    /// Set the input stall limit. `None` disables watching and leaves absence
    /// idle advance unlimited.
    pub fn set_stall_after(&self, limit: Option<std::time::Duration>) {
        *self.stall_after.lock() = limit;
        if limit.is_some() {
            self.initialize_watches();
        } else {
            self.input_watch.lock().clear();
        }
    }

    /// The tenants that are watched from startup, before they deliver a batch.
    pub fn set_watched_tenants(&self, tenants: Vec<Option<TenantId>>) {
        *self.watched_tenants.lock() = tenants;
        self.initialize_watches();
    }

    fn initialize_watches(&self) {
        let wall = Utc::now().timestamp();
        let now = idle_now();
        let mut watch = self.input_watch.lock();
        for tenant in self.watched_tenants.lock().iter() {
            watch.entry(tenant.clone()).or_insert(InputWatch {
                last_batch: now,
                last_clock: None,
                last_wall: wall,
                stalled: None,
            });
        }
    }

    /// The current stall records, for persistence.
    pub fn stalls(&self) -> Vec<StallRecord> {
        self.input_watch
            .lock()
            .values()
            .filter_map(|watch| watch.stalled.clone())
            .collect()
    }

    /// Restore stall records from a previous run, so a restart does not emit a
    /// second stall result.
    /// Records are dropped when no stall limit is set, since nothing watches
    /// for the input to resume.
    pub fn restore_stalls(&self, records: Vec<StallRecord>) {
        if self.stall_after.lock().is_none() {
            return;
        }
        let now = idle_now();
        let wall = Utc::now().timestamp();
        let mut tenants = Vec::with_capacity(records.len());
        let mut watch = self.input_watch.lock();
        for record in records {
            tenants.push(record.tenant.clone());
            watch.insert(
                record.tenant.clone(),
                InputWatch {
                    last_batch: now,
                    last_clock: Some(record.window_start),
                    last_wall: wall,
                    stalled: Some(record),
                },
            );
        }
        self.bound_watches(&mut watch);
        drop(watch);
        let mut idle = self.idle.lock();
        for tenant in tenants {
            if let Some(reference) = idle.get_mut(&tenant) {
                reference.frozen = true;
            }
        }
    }

    /// The tenants whose input is currently stalled.
    fn stalled_tenants(&self) -> std::collections::HashSet<Option<TenantId>> {
        self.input_watch
            .lock()
            .iter()
            .filter(|(_, watch)| watch.stalled.is_some())
            .map(|(tenant, _)| tenant.clone())
            .collect()
    }

    /// Update the input watch for every tenant a batch carried, and queue a
    /// resume notice for a stalled tenant.
    fn note_batch(&self, engine: &RuntimeEngine, tenants: &[Option<TenantId>]) {
        let Some(limit) = *self.stall_after.lock() else {
            return;
        };
        let wall = Utc::now().timestamp();
        let now = idle_now();
        let mut watch = self.input_watch.lock();
        let mut notices = self.pending_notices.lock();
        let mut seen = std::collections::HashSet::new();
        for tenant in tenants {
            if !seen.insert(tenant) {
                continue;
            }
            let clock = engine.clock(tenant.as_ref());
            let entry = watch.entry(tenant.clone()).or_insert(InputWatch {
                last_batch: now,
                last_clock: clock,
                last_wall: wall,
                stalled: None,
            });
            if let Some(stall) = entry.stalled.take() {
                notices.push(stall_notice(
                    tenant.clone(),
                    stall.window_start,
                    stall.deadline,
                    limit.as_secs(),
                    AbsenceStatus::Resumed,
                ));
            }
            entry.last_batch = now;
            entry.last_clock = clock;
            entry.last_wall = wall;
        }
        drop(notices);
        self.bound_watches(&mut watch);
    }

    /// Drop unconfigured tenants' watches past [`MAX_INPUT_WATCHES`], the
    /// longest stalled first, then the longest silent.
    fn bound_watches(&self, watch: &mut HashMap<Option<TenantId>, InputWatch>) {
        if watch.len() <= MAX_INPUT_WATCHES {
            return;
        }
        let configured = self.watched_tenants.lock();
        let mut candidates: Vec<(bool, i64, Instant, Option<TenantId>)> = watch
            .iter()
            .filter(|(tenant, _)| !configured.contains(tenant))
            .map(|(tenant, entry)| {
                (
                    entry.stalled.is_none(),
                    entry.stalled.as_ref().map_or(0, |s| s.stalled_since),
                    entry.last_batch,
                    tenant.clone(),
                )
            })
            .collect();
        let excess = (watch.len() - MAX_INPUT_WATCHES).min(candidates.len());
        if excess == 0 {
            return;
        }
        candidates.select_nth_unstable_by_key(excess - 1, |c| (c.0, c.1, c.2));
        for (_, _, _, tenant) in candidates.into_iter().take(excess) {
            watch.remove(&tenant);
        }
    }

    /// Attach (or detach) the opt-in field observer.
    ///
    /// When set, [`process_batch_with_format`](Self::process_batch_with_format)
    /// records each parsed event's field keys before evaluation. Pass
    /// `None` to disable observation; the hot path then performs zero
    /// extra work. Safe to call at runtime: the swap is wait-free, and
    /// in-flight batches finish against whichever observer they read.
    pub fn set_field_observer(&self, observer: Option<Arc<FieldObserver>>) {
        self.field_observer.store(Arc::new(observer));
    }

    /// Return the currently-attached field observer, if any.
    pub fn field_observer(&self) -> Option<Arc<FieldObserver>> {
        self.field_observer.load_full().as_ref().clone()
    }

    /// Attach (or detach) the opt-in schema observer.
    ///
    /// When set, [`process_batch_with_format`](Self::process_batch_with_format)
    /// classifies each parsed event before evaluation. Pass `None` to disable
    /// classification; the hot path then performs zero extra work. Safe to
    /// call at runtime: the swap is wait-free, and in-flight batches finish
    /// against whichever observer they read.
    pub fn set_schema_observer(&self, observer: Option<Arc<SchemaObserver>>) {
        self.schema_observer.store(Arc::new(observer));
    }

    /// Return the currently-attached schema observer, if any.
    pub fn schema_observer(&self) -> Option<Arc<SchemaObserver>> {
        self.schema_observer.load_full().as_ref().clone()
    }

    /// Attach (or detach) the live event tap.
    ///
    /// When set, [`process_batch_with_format`](Self::process_batch_with_format)
    /// offers raw lines and decoded events to the registry's active capture
    /// sessions. Pass `None` to disable the tap; the hot path then performs a
    /// single `ArcSwap` load and skips capture. Safe to call at runtime: the
    /// swap is wait-free, and in-flight batches finish against whichever
    /// registry they read.
    pub fn set_event_tap(&self, tap: Option<Arc<TapRegistry>>) {
        self.event_tap.store(Arc::new(tap));
    }

    /// Return the currently-attached event tap registry, if any.
    pub fn event_tap(&self) -> Option<Arc<TapRegistry>> {
        self.event_tap.load_full().as_ref().clone()
    }

    /// Atomically replace the engine with a new one.
    ///
    /// In-flight batches continue against the old engine (they hold an `Arc`
    /// snapshot). New batches see the replacement on their next call to
    /// `process_batch_lines`.
    pub fn swap_engine(&self, new_engine: RuntimeEngine) {
        self.reset_idle(&new_engine);
        self.metrics
            .set_correlation_absence_pending(new_engine.absence_pending() as u64);
        self.rule_identities.store(new_engine.rule_identities());
        let retired = self
            .engine
            .load()
            .read()
            .runtime_placeholder_budget_exceeded_total();
        self.retired_budget_exceeded
            .fetch_add(retired, std::sync::atomic::Ordering::Relaxed);
        self.engine.store(Arc::new(RwLock::new(new_engine)));
    }

    /// Whether a loaded detection or correlation rule carries `rule_id` (its
    /// id, or its title when it has none) on its results and evaluates
    /// `tenant`'s events: some ruleset holding it is unbound or bound to
    /// `tenant`. With no tenant, any loaded rule counts.
    pub fn knows_rule(&self, tenant: Option<&TenantId>, rule_id: &str) -> bool {
        self.rule_identities.load().evaluates(tenant, rule_id)
    }

    /// Load a snapshot of the current engine, for example to inspect its
    /// configuration.
    ///
    /// To replace the engine while keeping correlation state, use
    /// [`reload_rules`](Self::reload_rules): state exported from this snapshot
    /// goes stale as soon as the next ordered batch runs.
    pub fn engine_snapshot(&self) -> arc_swap::Guard<Arc<RwLock<RuntimeEngine>>> {
        self.engine.load()
    }

    /// Remember and apply static maintenance windows, reapplied after reload.
    pub fn set_static_maintenance_windows(&self, windows: Vec<rsigma_eval::MaintenanceWindow>) {
        *self.static_maintenance.lock() = windows.clone();
        self.set_maintenance_windows(rsigma_eval::MaintenanceOrigin::Static, windows);
    }

    /// Remember static maintenance windows without applying them. The next
    /// successful reload applies them to its new engine; a failed reload
    /// leaves the running engine's windows unchanged.
    pub fn stage_static_maintenance_windows(&self, windows: Vec<rsigma_eval::MaintenanceWindow>) {
        *self.static_maintenance.lock() = windows;
    }

    /// Replace every maintenance window of `origin` in the current engine.
    pub fn set_maintenance_windows(
        &self,
        origin: rsigma_eval::MaintenanceOrigin,
        windows: Vec<rsigma_eval::MaintenanceWindow>,
    ) {
        let _order_guard = self.processing_order.lock();
        let engine = self.engine.load();
        let mut engine = engine.write();
        engine.set_maintenance_windows(origin, windows);
        self.report_maintenance_windows(&engine);
    }

    /// Add one maintenance window to the current engine. `admit` sees the
    /// loaded windows under the same lock as the insert, so a limit it checks
    /// holds against concurrent adds.
    pub fn add_maintenance_window<E: From<rsigma_eval::MaintenanceError>>(
        &self,
        window: rsigma_eval::MaintenanceWindow,
        admit: impl FnOnce(&[rsigma_eval::MaintenanceWindow]) -> Result<(), E>,
    ) -> Result<(), E> {
        let _order_guard = self.processing_order.lock();
        let engine = self.engine.load();
        let mut engine = engine.write();
        admit(&engine.maintenance_windows())?;
        engine.add_maintenance_window(window)?;
        self.report_maintenance_windows(&engine);
        Ok(())
    }

    /// Remove `tenant`'s window with `id` from the current engine.
    pub fn remove_maintenance_window(&self, tenant: Option<&TenantId>, id: &str) -> bool {
        let _order_guard = self.processing_order.lock();
        let engine = self.engine.load();
        let mut engine = engine.write();
        let removed = engine.remove_maintenance_window(tenant, id);
        self.report_maintenance_windows(&engine);
        removed
    }

    fn report_maintenance_windows(&self, engine: &RuntimeEngine) {
        let (static_windows, api_windows) = engine.maintenance_window_counts();
        self.metrics
            .set_correlation_maintenance_windows("static", static_windows as u64);
        self.metrics
            .set_correlation_maintenance_windows("api", api_windows as u64);
    }

    /// Every maintenance window in the current engine.
    pub fn maintenance_windows(&self) -> Vec<rsigma_eval::MaintenanceWindow> {
        self.engine.load().read().maintenance_windows()
    }

    /// Whether an input stall watch is configured.
    pub fn has_stall_watch(&self) -> bool {
        self.stall_after.lock().is_some()
    }

    /// Whether this processor's current engine can evaluate batches concurrently.
    ///
    /// True for detection-only and routed engines with no correlation rules.
    pub fn allows_concurrent_detection(&self) -> bool {
        self.engine.load().read().allows_concurrent_detection()
    }

    /// Whether the current engine has an absence correlation.
    pub fn has_absence_correlations(&self) -> bool {
        self.engine.load().read().has_absence_correlations()
    }

    /// Whether idle time moves the current engine: it has an absence
    /// correlation or a reorder window, so a periodic
    /// [`advance_idle`](Self::advance_idle) is needed.
    pub fn advances_when_idle(&self) -> bool {
        self.engine.load().read().advances_when_idle()
    }

    /// Record the idle reference for each tenant a batch carried.
    fn refresh_idle(&self, engine: &RuntimeEngine, tenants: &[Option<TenantId>]) {
        if !engine.advances_when_idle() {
            return;
        }
        let wall = Utc::now().timestamp();
        let now = idle_now();
        let mut idle = self.idle.lock();
        let mut refreshed = std::collections::HashSet::new();
        for tenant in tenants {
            if !refreshed.insert(tenant) {
                continue;
            }
            let clock = engine.idle_clock(tenant.as_ref());
            let follows_wall = clock.is_none() || engine.follows_wall_clock(tenant.as_ref());
            // Events at or behind the time the reference already reached
            // neither restart it nor move a wall reference to event time.
            if let (Some(reference), Some(clock)) = (idle.get_mut(tenant), clock)
                && !follows_wall
                && clock <= reference.clock_seen
                && (!reference.wall || clock <= wall)
            {
                reference.frozen = false;
                continue;
            }
            idle.insert(
                tenant.clone(),
                IdleRef::new(clock.unwrap_or(wall), now, follows_wall, wall),
            );
        }
    }

    /// Reset every idle reference to now, so downtime does not count. A
    /// stalled tenant's reference stays frozen, so a reload or restart during
    /// the stall does not move its clock.
    fn reset_idle(&self, engine: &RuntimeEngine) {
        let wall = Utc::now().timestamp();
        let now = idle_now();
        let stalled = self.stalled_tenants();
        let mut idle = self.idle.lock();
        let previous = std::mem::take(&mut *idle);
        for tenant in engine.idle_tenants() {
            let clock = engine.idle_clock(tenant.as_ref());
            let follows_wall = clock.is_none()
                || engine.follows_wall_clock(tenant.as_ref())
                || previous
                    .get(&tenant)
                    .is_some_and(|reference| reference.wall);
            let frozen = stalled.contains(&tenant);
            idle.insert(
                tenant,
                IdleRef::new(clock.unwrap_or(wall), now, follows_wall, wall).frozen(frozen),
            );
        }
    }

    /// The metric label for a tenant: its name when allowlisted, else `other`.
    fn tenant_label(&self, tenant: &TenantId) -> String {
        let allowlist = self.tenant_allowlist.load();
        if allowlist.iter().any(|allowed| allowed == tenant) {
            tenant.as_str().to_string()
        } else {
            "other".to_string()
        }
    }

    /// Report absence metrics after a batch, a tick, or finalize. Results
    /// produced outside a batch also count toward the match counters.
    /// Report each tracked source's lag and drop the gauges of sources no
    /// longer tracked. Runs on the tick, not per batch.
    fn report_source_lag(&self, engine: &RuntimeEngine) {
        let mut source_lag: HashMap<String, f64> = HashMap::new();
        for (tenant, clock) in engine.clocks() {
            for (source, source_clock) in engine.source_clocks(tenant.as_ref()) {
                let lag = clock.saturating_sub(source_clock).max(0) as f64;
                let entry = source_lag.entry(source.to_string()).or_insert(0.0);
                *entry = entry.max(lag);
            }
        }
        let mut reported = self.source_lag_labels.lock();
        for stale in reported
            .iter()
            .filter(|label| !source_lag.contains_key(*label))
        {
            self.metrics.remove_correlation_absence_source_lag(stale);
        }
        reported.clear();
        for (source, lag) in source_lag {
            self.metrics
                .set_correlation_absence_source_lag(&source, lag);
            reported.insert(source);
        }
    }

    fn report_correlation_metrics(&self, engine: &mut RuntimeEngine, extra: &[EvaluationResult]) {
        self.metrics
            .set_correlation_absence_pending(engine.absence_pending() as u64);
        let counters = engine.take_absence_counters();
        if counters.fired > 0 {
            self.metrics.on_correlation_absence_fired(counters.fired);
        }
        if counters.cancelled > 0 {
            self.metrics
                .on_correlation_absence_cancelled(counters.cancelled);
        }
        if counters.refused_global_cap > 0 {
            self.metrics
                .on_correlation_absence_refused("global_cap", counters.refused_global_cap);
        }
        if counters.refused_tenant_quota > 0 {
            self.metrics
                .on_correlation_absence_refused("tenant_quota", counters.refused_tenant_quota);
        }
        if counters.refused_group_cap > 0 {
            self.metrics
                .on_correlation_absence_refused("group_cap", counters.refused_group_cap);
        }
        if counters.evicted_global_cap > 0 {
            self.metrics
                .on_correlation_absence_evicted("global_cap", counters.evicted_global_cap);
        }
        if counters.late_negatives > 0 {
            self.metrics
                .on_correlation_absence_late_negatives(counters.late_negatives);
        }
        if counters.held > 0 {
            self.metrics.on_correlation_absence_held(counters.held);
        }
        if counters.retracted > 0 {
            self.metrics
                .on_correlation_absence_retracted(counters.retracted);
        }
        if counters.restored > 0 {
            self.metrics
                .on_correlation_absence_restored(counters.restored);
        }
        if counters.maintenance_dropped > 0 {
            self.metrics
                .on_correlation_maintenance("obligation_dropped", counters.maintenance_dropped);
        }
        if counters.maintenance_extended > 0 {
            self.metrics
                .on_correlation_maintenance("deadman_extended", counters.maintenance_extended);
        }
        let correlation_counters = engine.take_correlation_counters();
        if correlation_counters.maintenance_suppressed > 0 {
            self.metrics.on_correlation_maintenance(
                "correlation_suppressed",
                correlation_counters.maintenance_suppressed,
            );
        }
        if correlation_counters.reorder_late > 0 {
            self.metrics
                .on_correlation_reorder_late(correlation_counters.reorder_late);
        }
        if correlation_counters.reorder_forced > 0 {
            self.metrics
                .on_correlation_reorder_forced(correlation_counters.reorder_forced);
        }
        self.metrics
            .set_correlation_reorder_held(engine.reorder_held() as u64);
        self.report_maintenance_windows(engine);

        if !extra.is_empty() {
            let correlations = extra
                .iter()
                .filter(|result| result.is_correlation())
                .count();
            if correlations > 0 {
                self.metrics.on_correlation_matches(correlations as u64);
            }
            for result in extra.iter().filter(|result| result.is_correlation()) {
                let level = result
                    .header
                    .level
                    .as_ref()
                    .map_or("unknown", |level| level.as_str());
                if let Some(body) = result.as_correlation() {
                    self.metrics.on_correlation_match_detail(
                        &result.header.rule_title,
                        level,
                        body.correlation_type.as_str(),
                    );
                }
                if let Some(tenant) = &result.header.tenant_id {
                    self.metrics.on_tenant_match(&self.tenant_label(tenant));
                }
                if let Some(ruleset) = &result.header.ruleset {
                    self.metrics.on_ruleset_match(ruleset, "correlation");
                }
            }
        }
    }

    /// Advance every tenant with absence state or held events by the real
    /// time since its last batch, firing deadlines that pass and releasing
    /// held events the watermark passes.
    pub fn advance_idle(&self) -> Vec<EvaluationResult> {
        self.advance_idle_at(idle_now(), Utc::now().timestamp())
    }

    /// Like [`advance_idle`](Self::advance_idle) with an injected clock, for
    /// deterministic tests.
    pub(crate) fn advance_idle_at(&self, now: Instant, wall_secs: i64) -> Vec<EvaluationResult> {
        let _order_guard = self.processing_order.lock();
        let engine_guard = self.engine.load();
        let mut engine = engine_guard.write();

        let mut results = std::mem::take(&mut *self.pending_notices.lock());
        let limit = *self.stall_after.lock();

        let mut stalls = 0u64;
        if let Some(limit) = limit {
            let mut watched: Vec<Option<TenantId>> = self.watched_tenants.lock().clone();
            watched.extend(self.input_watch.lock().keys().cloned());
            watched.extend(engine.absence_tenants());
            let mut seen = std::collections::HashSet::new();
            let mut watch = self.input_watch.lock();
            for tenant in watched {
                if !seen.insert(tenant.clone()) {
                    continue;
                }
                let entry = watch.entry(tenant.clone()).or_insert(InputWatch {
                    last_batch: now,
                    last_clock: engine.clock(tenant.as_ref()),
                    last_wall: wall_secs,
                    stalled: None,
                });
                if entry.stalled.is_some() {
                    continue;
                }
                if now.saturating_duration_since(entry.last_batch) < limit {
                    continue;
                }
                let window_start = entry.last_clock.unwrap_or(entry.last_wall);
                let deadline = window_start.saturating_add(limit.as_secs() as i64);
                let record = StallRecord {
                    tenant: tenant.clone(),
                    window_start,
                    deadline,
                    stalled_since: wall_secs,
                };
                entry.stalled = Some(record);
                results.push(stall_notice(
                    tenant,
                    window_start,
                    deadline,
                    limit.as_secs(),
                    AbsenceStatus::Stalled,
                ));
                stalls += 1;
            }
            self.bound_watches(&mut watch);
        }

        let tenants = engine.idle_tenants();
        let stalled = if limit.is_some() {
            self.stalled_tenants()
        } else {
            Default::default()
        };
        let mut idle = self.idle.lock();
        for tenant in tenants {
            let clock = engine.idle_clock(tenant.as_ref());
            let reference = idle.entry(tenant.clone()).or_insert_with(|| {
                IdleRef::new(
                    clock.unwrap_or(wall_secs),
                    now,
                    clock.is_none() || engine.follows_wall_clock(tenant.as_ref()),
                    wall_secs,
                )
                .frozen(stalled.contains(&tenant))
            });
            let elapsed = now.saturating_duration_since(reference.at).as_secs() as i64;
            let target = if reference.frozen {
                reference.base_secs
            } else if reference.wall {
                match limit {
                    Some(limit) => {
                        wall_secs.min(reference.wall_base.saturating_add(limit.as_secs() as i64))
                    }
                    None => wall_secs,
                }
            } else {
                match limit {
                    Some(limit) => reference
                        .base_secs
                        .saturating_add(elapsed.min(limit.as_secs() as i64)),
                    None => reference.base_secs.saturating_add(elapsed),
                }
            };
            results.extend(engine.advance_clock(tenant.as_ref(), target));
            let advanced = engine.idle_clock(tenant.as_ref()).unwrap_or(target);
            reference.clock_seen = reference.clock_seen.max(advanced);
            if stalled.contains(&tenant) {
                reference.frozen = true;
            }
        }
        drop(idle);
        if stalls > 0 {
            self.metrics.on_input_stall(stalls);
        }
        self.metrics.set_input_stalled_tenants(
            self.input_watch
                .lock()
                .values()
                .filter(|watch| watch.stalled.is_some())
                .count() as u64,
        );
        self.report_correlation_metrics(&mut engine, &results);
        self.report_source_lag(&engine);
        results
    }

    /// Fire every pending absence obligation in the current engine.
    pub fn finalize(&self) -> Vec<EvaluationResult> {
        let _order_guard = self.processing_order.lock();
        let engine_guard = self.engine.load();
        let mut engine = engine_guard.write();
        let results = engine.finalize();
        self.report_correlation_metrics(&mut engine, &results);
        self.report_source_lag(&engine);
        results
    }

    /// Whether the current engine attaches the matched event to detections.
    pub fn include_event(&self) -> bool {
        self.engine.load().read().include_event()
    }

    /// Set whether detection results include the matched event.
    ///
    /// Waits for in-flight batches on the current engine, so each batch sees
    /// one value throughout. A rule reload keeps the value set here, even one
    /// that is already loading rules when this is called.
    pub fn set_include_event(&self, include: bool) {
        let _order_guard = self.processing_order.lock();
        self.engine.load().write().set_include_event(include);
    }

    /// Process a batch of raw input lines through the engine.
    ///
    /// 1. Parses each line as JSON; on error, increments parse error metrics.
    /// 2. Applies the `event_filter` closure to extract payloads.
    /// 3. Evaluates all payloads via `RuntimeEngine::process_batch`.
    /// 4. Merges per-payload results back into per-line results.
    /// 5. Updates metrics (events processed, latency, match counts).
    ///
    /// Returns one `ProcessResult` per input line.
    pub fn process_batch_lines(
        &self,
        batch: &[String],
        event_filter: &EventFilter,
    ) -> Vec<ProcessResult> {
        let _order_guard = self.processing_order.lock();
        let engine_guard = self.engine.load();
        let mut engine = engine_guard.write();

        // Phase 1: Parse JSON and apply event filters, tracking line origin.
        let mut parsed: Vec<(usize, Vec<serde_json::Value>)> = Vec::with_capacity(batch.len());
        for (line_idx, line) in batch.iter().enumerate() {
            match rsigma_eval::event::parse_json(line) {
                Ok(value) => {
                    let payloads = event_filter(value);
                    if !payloads.is_empty() {
                        parsed.push((line_idx, payloads));
                    }
                }
                Err(e) => {
                    self.metrics.on_parse_error();
                    tracing::debug!(error = %e, "Invalid JSON on input");
                }
            }
        }

        // Flatten: (line_idx, &Value) for each payload across all lines
        let mut flat: Vec<(usize, &serde_json::Value)> = Vec::new();
        for (line_idx, payloads) in &parsed {
            for payload in payloads {
                flat.push((*line_idx, payload));
            }
        }

        if flat.is_empty() {
            return empty_results(batch.len());
        }

        // Phase 2: Batch evaluation — parallel detection + sequential correlation
        let events: Vec<JsonEvent> = flat.iter().map(|(_, v)| JsonEvent::borrow(v)).collect();
        let event_refs: Vec<&JsonEvent> = events.iter().collect();

        let start = Instant::now();
        let batch_results = engine.process_batch(&event_refs);
        let skipped = engine.take_ruleset_skipped();
        let future_skipped = engine.take_future_skipped();
        let quota_evictions = engine.take_tenant_quota_evictions();
        let cap_evictions = engine.take_correlation_cap_evictions();
        let truncated = engine.take_correlation_window_truncations();
        let elapsed = start.elapsed().as_secs_f64();
        let per_event_latency = elapsed / event_refs.len() as f64;

        // Update correlation state metrics while we still hold the lock
        let stats = engine.stats();
        self.metrics
            .set_correlation_state_entries(stats.state_entries as u64);
        if future_skipped > 0 {
            self.metrics.on_correlation_future_skipped(future_skipped);
        }
        self.refresh_idle(&engine, &[None]);
        self.note_batch(&engine, &[None]);
        self.report_correlation_metrics(&mut engine, &[]);
        for _ in 0..quota_evictions {
            self.metrics.on_tenant_quota_eviction("correlation_state");
        }
        if cap_evictions > 0 {
            self.metrics.on_correlation_cap_evictions(cap_evictions);
        }
        if truncated > 0 {
            self.metrics.on_correlation_window_truncated(truncated);
        }

        // Phase 3: Merge results per input line and update metrics
        let mut line_results = empty_results(batch.len());

        for ((line_idx, _), result) in flat.iter().zip(batch_results) {
            self.metrics.on_events_processed(1);
            self.metrics.observe_processing_latency(per_event_latency);
            self.metrics
                .on_detection_matches(result.detection_count() as u64);
            self.metrics
                .on_correlation_matches(result.correlation_count() as u64);

            for r in &result {
                let level_str = r.header.level.as_ref().map_or("unknown", |l| l.as_str());
                let title = &r.header.rule_title;
                match &r.body {
                    rsigma_eval::ResultBody::Detection(body) => {
                        self.metrics.on_detection_match_detail(title, level_str);
                        if body.evaluation.is_some() {
                            self.metrics.on_undecided_detection(title);
                        }
                    }
                    rsigma_eval::ResultBody::Correlation(body) => {
                        self.metrics.on_correlation_match_detail(
                            title,
                            level_str,
                            body.correlation_type.as_str(),
                        );
                    }
                }
                if let Some(ruleset) = &r.header.ruleset {
                    let kind = if r.is_correlation() {
                        "correlation"
                    } else {
                        "detection"
                    };
                    self.metrics.on_ruleset_match(ruleset, kind);
                }
            }

            line_results[*line_idx].extend(result);
        }
        self.record_ruleset_skipped(skipped);

        line_results
    }

    /// Process a batch of raw input lines using the specified input format.
    ///
    /// Unlike [`process_batch_lines`](Self::process_batch_lines), this method
    /// supports all input formats (JSON, syslog, plain, logfmt, CEF). The
    /// `event_filter` only applies to JSON-decoded events (it extracts multiple
    /// payloads from one JSON object, e.g. a `records[]` array). Non-JSON
    /// formats produce exactly one event per line.
    ///
    /// Returns one `ProcessResult` per input line.
    pub fn process_batch_with_format(
        &self,
        batch: &[String],
        format: &InputFormat,
        event_filter: Option<&EventFilter>,
    ) -> Vec<ProcessResult> {
        self.process_batch_with_format_detailed(batch, format, event_filter)
            .results
    }

    /// Process a formatted batch and retain the input indices that failed to
    /// parse. The daemon uses this to route failures to the DLQ without parsing
    /// every line a second time.
    pub fn process_batch_with_format_detailed(
        &self,
        batch: &[String],
        format: &InputFormat,
        event_filter: Option<&EventFilter>,
    ) -> BatchProcessOutcome {
        self.process_batch_with_format_detailed_for_tenants(batch, &[], format, event_filter)
    }

    /// Process a formatted batch whose input lines carry a parallel tenant
    /// slice, stamping each result with its line's tenant.
    ///
    /// `tenants` is empty (every line untenanted) or exactly parallel to
    /// `batch`; any other length logs and returns empty results.
    pub fn process_batch_with_format_detailed_for_tenants(
        &self,
        batch: &[String],
        tenants: &[Option<TenantId>],
        format: &InputFormat,
        event_filter: Option<&EventFilter>,
    ) -> BatchProcessOutcome {
        self.process_batch_with_formats_detailed_for_tenants(
            batch,
            tenants,
            &[],
            format,
            event_filter,
        )
    }

    /// Like
    /// [`process_batch_with_format_detailed_for_tenants`](Self::process_batch_with_format_detailed_for_tenants),
    /// with a per-line format: a line whose entry in `formats` is `Some`
    /// decodes with that format instead of `format`, the way the daemon
    /// decodes OTLP records as JSON whatever the configured input format.
    ///
    /// `tenants` and `formats` are each empty or exactly parallel to `batch`;
    /// any other length logs and returns empty results. The raw-stage tap only
    /// sees lines that `format` decodes the same way, so a raw fixture replays
    /// with the configured input format.
    pub fn process_batch_with_formats_detailed_for_tenants(
        &self,
        batch: &[String],
        tenants: &[Option<TenantId>],
        formats: &[Option<InputFormat>],
        format: &InputFormat,
        event_filter: Option<&EventFilter>,
    ) -> BatchProcessOutcome {
        self.process_identified_batch_for_tenants(
            batch,
            tenants,
            formats,
            &[],
            format,
            event_filter,
        )
    }

    /// Like
    /// [`process_batch_with_formats_detailed_for_tenants`](Self::process_batch_with_formats_detailed_for_tenants),
    /// with a per-line event id: a line whose entry in `event_ids` is `Some`
    /// reports that id in correlation event references instead of an id read
    /// from the line, as an [`IdentifiedEvent`]. Every event an event filter
    /// expands a line into carries the line's id.
    ///
    /// `event_ids` is empty or exactly parallel to `batch`, like `tenants`
    /// and `formats`.
    pub fn process_identified_batch_for_tenants(
        &self,
        batch: &[String],
        tenants: &[Option<TenantId>],
        formats: &[Option<InputFormat>],
        event_ids: &[Option<String>],
        format: &InputFormat,
        event_filter: Option<&EventFilter>,
    ) -> BatchProcessOutcome {
        for (name, len) in [
            ("tenant", tenants.len()),
            ("format", formats.len()),
            ("event id", event_ids.len()),
        ] {
            if len != 0 && len != batch.len() {
                debug_assert!(
                    false,
                    "{name} slice must be empty or parallel to the batch: {len} for {} lines",
                    batch.len()
                );
                tracing::error!(
                    slice = name,
                    len,
                    lines = batch.len(),
                    "per-line slice length mismatch; returning empty results"
                );
                return BatchProcessOutcome {
                    results: empty_results(batch.len()),
                    parse_error_indices: Vec::new(),
                };
            }
        }
        let format_at = |index: usize| -> &InputFormat {
            formats
                .get(index)
                .and_then(Option::as_ref)
                .unwrap_or(format)
        };

        let mut engine_guard = self.engine.load();
        let mut concurrent = engine_guard.read().allows_concurrent_detection();
        // Correlation (and tap-visible global order) still serialize batches.
        // Detection-only engines skip the order lock so the daemon can keep
        // multiple batches in flight under shared reads.
        let _order_guard = if concurrent {
            None
        } else {
            let guard = self.processing_order.lock();
            // A reload may have swapped engines while this batch waited; running
            // against the retired engine would advance state the swap discarded.
            engine_guard = self.engine.load();
            concurrent = engine_guard.read().allows_concurrent_detection();
            Some(guard)
        };

        // Live event tap: load the active-session snapshot once for the whole
        // batch. Cheap when disabled (one `ArcSwap` load plus an `Option`
        // check); the guard is held through the line and event loops below.
        let tap_guard = self.event_tap.load();
        let tap_sessions = tap_guard
            .as_ref()
            .as_ref()
            .map(|reg| reg.sessions_snapshot());
        let tap_has_raw = tap_sessions
            .as_ref()
            .is_some_and(|s| s.iter().any(|x| x.stage == TapStage::Raw));
        let tap_has_decoded = tap_sessions
            .as_ref()
            .is_some_and(|s| s.iter().any(|x| x.stage == TapStage::Decoded));

        // Raw capture remains ordered and runs before any parsing, including
        // for malformed lines. Parsing itself is independent per line and the
        // indexed parallel collect retains input order.
        if tap_has_raw && let Some(sessions) = tap_sessions.as_ref() {
            for (line_idx, line) in batch.iter().enumerate() {
                if line.trim().is_empty() || !replays_as(format, format_at(line_idx)) {
                    continue;
                }
                let tenant = tenant_at(tenants, line_idx);
                for s in sessions.iter().filter(|s| s.stage == TapStage::Raw) {
                    s.offer(TapPayload::Raw(line.clone()), tenant);
                }
            }
        }

        let parse_start = Instant::now();
        let parsed_lines: Vec<Option<(EventInputDecoded, usize)>> =
            if batch.iter().map(String::len).sum::<usize>() < PARALLEL_PARSE_BYTES {
                batch
                    .iter()
                    .enumerate()
                    .map(|(index, line)| parse_line_counted(line, format_at(index)))
                    .collect()
            } else {
                batch
                    .par_iter()
                    .enumerate()
                    .map(|(index, line)| parse_line_counted(line, format_at(index)))
                    .collect()
            };
        self.metrics
            .observe_batch_phase_duration("parse", parse_start.elapsed().as_secs_f64());

        // Serial merge of parse outcomes, optional event-filter expansion, and
        // parse-error accounting. Kept separate from `parse` so Amdahl share
        // for the parallel region is not inflated by this bookkeeping.
        let merge_start = Instant::now();
        let mut decoded_events = Vec::with_capacity(batch.len());
        let mut parse_error_indices = Vec::new();

        for (line_idx, (line, decoded)) in batch.iter().zip(parsed_lines).enumerate() {
            let Some((decoded, dropped)) = decoded else {
                if !line.trim().is_empty() {
                    self.metrics.on_parse_error();
                    parse_error_indices.push(line_idx);
                    tracing::debug!("Failed to parse input line");
                }
                continue;
            };
            if dropped > 0 {
                self.metrics.on_input_duplicate_fields(
                    kv_format_label(format_at(line_idx)),
                    dropped as u64,
                );
            }

            let identified = |event| IdentifiedEvent {
                event,
                event_id: event_ids.get(line_idx).cloned().flatten(),
            };
            // For JSON events with an event filter, apply the filter which
            // may produce multiple payloads (e.g. `.records[]`).
            match (event_filter, decoded) {
                (Some(filter), EventInputDecoded::Json(json_event)) => {
                    for payload in filter(json_event.into_value()) {
                        decoded_events.push((
                            line_idx,
                            identified(EventInputDecoded::Json(JsonEvent::owned(payload))),
                        ));
                    }
                }
                (_, decoded) => decoded_events.push((line_idx, identified(decoded))),
            }
        }
        self.metrics
            .observe_batch_phase_duration("decode_merge", merge_start.elapsed().as_secs_f64());

        if decoded_events.is_empty() {
            return BatchProcessOutcome {
                results: empty_results(batch.len()),
                parse_error_indices,
            };
        }

        // Optional opt-in field observation. Cheap when disabled: one
        // hazard-pointer `Guard` (no Arc clone) plus an `Option` check.
        // When enabled, walks each decoded event's field keys before
        // evaluation. The Guard's lifetime extends through the loop so
        // the observer cannot be dropped mid-batch even if the daemon
        // detaches it concurrently.
        let observe_start = Instant::now();
        let observer_guard = self.field_observer.load();
        if let Some(observer) = observer_guard.as_ref() {
            for (_, decoded) in &decoded_events {
                observer.observe(decoded);
            }
        }
        drop(observer_guard);

        // Optional opt-in schema observation, with the same cheap-when-disabled
        // discipline as the field observer above.
        let schema_guard = self.schema_observer.load();
        if let Some(observer) = schema_guard.as_ref() {
            for (_, decoded) in &decoded_events {
                observer.observe(decoded);
            }
        }
        drop(schema_guard);

        // Decoded-stage tap: offer each decoded event (post-parse,
        // post-event-filter) to active decoded-stage sessions. The event is
        // serialized to JSON only when at least one decoded session is active.
        if tap_has_decoded && let Some(sessions) = tap_sessions.as_ref() {
            for (line_idx, decoded) in &decoded_events {
                let value = decoded.to_json();
                let tenant = tenant_at(tenants, *line_idx);
                for s in sessions.iter().filter(|s| s.stage == TapStage::Decoded) {
                    s.offer(TapPayload::Decoded(Box::new(value.clone())), tenant);
                }
            }
        }
        self.metrics
            .observe_batch_phase_duration("observe", observe_start.elapsed().as_secs_f64());

        // Batch evaluation: shared read for detection-only; exclusive write
        // when correlation state must advance in batch order.
        let event_refs: Vec<&IdentifiedEvent<EventInputDecoded>> =
            decoded_events.iter().map(|(_, e)| e).collect();
        let event_tenants: Vec<Option<TenantId>> = if tenants.is_empty() {
            Vec::new()
        } else {
            decoded_events
                .iter()
                .map(|(line_idx, _)| tenants[*line_idx].clone())
                .collect()
        };

        let start = Instant::now();
        let (
            batch_results,
            state_entries,
            skipped,
            quota_evictions,
            cap_evictions,
            untenanted,
            future_skipped,
        ) = if concurrent {
            let engine = engine_guard.read();
            let results = engine
                .process_batch_shared_for_tenants(&event_refs, &event_tenants)
                .expect("concurrent path requires shared detection");
            let state_entries = engine.stats().state_entries as u64;
            let idle_tenants: &[Option<TenantId>] = if event_tenants.is_empty() {
                &[None]
            } else {
                &event_tenants
            };
            self.note_batch(&engine, idle_tenants);
            (
                results,
                state_entries,
                engine.take_ruleset_skipped(),
                0,
                0,
                0,
                0,
            )
        } else {
            let mut engine = engine_guard.write();
            let results = engine.process_batch_for_tenants(&event_refs, &event_tenants);
            let state_entries = engine.stats().state_entries as u64;
            let skipped = engine.take_ruleset_skipped();
            let quota = engine.take_tenant_quota_evictions();
            let cap = engine.take_correlation_cap_evictions();
            let truncated = engine.take_correlation_window_truncations();
            if truncated > 0 {
                self.metrics.on_correlation_window_truncated(truncated);
            }
            let untenanted = engine.take_untenanted_skipped();
            let future = engine.take_future_skipped();
            let idle_tenants: &[Option<TenantId>] = if event_tenants.is_empty() {
                &[None]
            } else {
                &event_tenants
            };
            self.refresh_idle(&engine, idle_tenants);
            self.note_batch(&engine, idle_tenants);
            self.report_correlation_metrics(&mut engine, &[]);
            (
                results,
                state_entries,
                skipped,
                quota,
                cap,
                untenanted,
                future,
            )
        };
        let elapsed = start.elapsed().as_secs_f64();
        self.metrics
            .observe_batch_phase_duration("evaluate", elapsed);
        let per_event_latency = elapsed / event_refs.len() as f64;

        self.metrics.set_correlation_state_entries(state_entries);
        for _ in 0..quota_evictions {
            self.metrics.on_tenant_quota_eviction("correlation_state");
        }
        if cap_evictions > 0 {
            self.metrics.on_correlation_cap_evictions(cap_evictions);
        }
        for _ in 0..untenanted {
            self.metrics
                .on_tenant_rejected("engine", "untenanted_event");
        }
        if future_skipped > 0 {
            self.metrics.on_correlation_future_skipped(future_skipped);
        }

        // Merge results per input line and update metrics.
        let merge_results_start = Instant::now();
        let mut line_results = empty_results(batch.len());

        for ((line_idx, _), mut result) in decoded_events.iter().zip(batch_results) {
            let tenant = tenant_at(tenants, *line_idx).cloned();
            for r in &mut result {
                r.header.tenant_id = tenant.clone();
            }
            if let Some(tenant) = &tenant {
                let label = self.tenant_label(tenant);
                for _ in &result {
                    self.metrics.on_tenant_match(&label);
                }
            }
            self.metrics.on_events_processed(1);
            self.metrics.observe_processing_latency(per_event_latency);
            self.metrics
                .on_detection_matches(result.detection_count() as u64);
            self.metrics
                .on_correlation_matches(result.correlation_count() as u64);

            for r in &result {
                let level_str = r.header.level.as_ref().map_or("unknown", |l| l.as_str());
                let title = &r.header.rule_title;
                match &r.body {
                    rsigma_eval::ResultBody::Detection(body) => {
                        self.metrics.on_detection_match_detail(title, level_str);
                        if body.evaluation.is_some() {
                            self.metrics.on_undecided_detection(title);
                        }
                    }
                    rsigma_eval::ResultBody::Correlation(body) => {
                        self.metrics.on_correlation_match_detail(
                            title,
                            level_str,
                            body.correlation_type.as_str(),
                        );
                    }
                }
                if let Some(ruleset) = &r.header.ruleset {
                    let kind = if r.is_correlation() {
                        "correlation"
                    } else {
                        "detection"
                    };
                    self.metrics.on_ruleset_match(ruleset, kind);
                }
            }

            line_results[*line_idx].extend(result);
        }
        self.record_ruleset_skipped(skipped);
        self.metrics.observe_batch_phase_duration(
            "result_merge",
            merge_results_start.elapsed().as_secs_f64(),
        );

        BatchProcessOutcome {
            results: line_results,
            parse_error_indices,
        }
    }

    /// Reload rules (and pipelines) without blocking in-flight event processing.
    ///
    /// Builds a fresh `RuntimeEngine` with the same configuration as the
    /// current one, re-reads pipeline files from disk (if paths are set), and
    /// loads rules into it while batches keep flowing through the old engine.
    /// Then, behind the batch-order lock, it moves the live correlation state
    /// into the new engine and atomically swaps, so no window update made
    /// during the load is lost. In-flight batches that already hold an `Arc`
    /// to the old engine finish undisturbed.
    ///
    /// If pipeline or rule loading fails, the old engine remains active.
    pub fn reload_rules(&self) -> Result<crate::engine::EngineStats, String> {
        let (new_engine, stats) = self.prepare_reload()?;
        self.commit_reload(new_engine);
        Ok(stats)
    }

    /// Rebuild rules from cached source values.
    ///
    /// Sources with a cached value are not fetched, and an optional source
    /// with none keeps the value the running rules use (see
    /// [`resolve_all_cache_first_with_previous`](crate::sources::resolve_all_cache_first_with_previous)).
    /// A failure leaves the current engine in place. The replacement engine
    /// stays on a fresh fetch for the next full reload.
    pub fn rebuild_from_sources(&self) -> Result<crate::engine::EngineStats, String> {
        let (new_engine, stats) =
            self.prepare_reload_with(crate::engine::SourceFetch::CacheFirst, None)?;
        self.commit_reload(new_engine);
        Ok(stats)
    }

    /// Rebuild rules against a new set of dynamic sources.
    ///
    /// `sources` replace the external source declarations, and `pinned`
    /// provides the values those rules are built with, overriding the cache
    /// and the running rules' values for those IDs. Other sources resolve
    /// cache-first. A failure leaves the running engine and its sources in
    /// place.
    pub fn rebuild_with_sources(
        &self,
        sources: Vec<rsigma_eval::pipeline::sources::DynamicSource>,
        pinned: std::collections::HashMap<String, serde_json::Value>,
    ) -> Result<crate::engine::EngineStats, String> {
        let (new_engine, stats) = self.prepare_reload_with(
            crate::engine::SourceFetch::CacheFirst,
            Some((sources, pinned)),
        )?;
        self.commit_reload(new_engine);
        Ok(stats)
    }

    fn record_ruleset_skipped(&self, skipped: Vec<(std::sync::Arc<str>, u64)>) {
        for (ruleset, count) in skipped {
            if count > 0 {
                self.metrics.on_ruleset_events_skipped(&ruleset, count);
            }
        }
    }

    /// Build and load the replacement engine without holding the batch-order
    /// lock, so rule parsing and dynamic-source resolution do not stall
    /// processing.
    fn prepare_reload(&self) -> Result<(RuntimeEngine, crate::engine::EngineStats), String> {
        self.prepare_reload_with(crate::engine::SourceFetch::Fresh, None)
    }

    fn prepare_reload_with(
        &self,
        fetch: crate::engine::SourceFetch,
        source_override: Option<(
            Vec<rsigma_eval::pipeline::sources::DynamicSource>,
            std::collections::HashMap<String, serde_json::Value>,
        )>,
    ) -> Result<(RuntimeEngine, crate::engine::EngineStats), String> {
        // Snapshot the old engine's configuration AND tuning so the
        // replacement reaches `load_rules()` with the same flags. Daemon
        // startup typically sets `set_bloom_prefilter`/`set_bloom_max_bytes`
        // (and `set_cross_rule_ac` behind `daachorse-index`) before the
        // first load; carrying those across the swap keeps hot-reload from
        // silently undoing them.
        let snapshot = self.engine.load();
        let old = snapshot.read();
        let rules_path = old.rules_path().to_path_buf();
        let pipelines = old.configured_pipelines().to_vec();
        let pipeline_paths = old.pipeline_paths().to_vec();
        let corr_config = old.corr_config().clone();
        let include_event = old.include_event();
        let resolver = old.source_resolver().cloned();
        let external_sources = match &source_override {
            Some((sources, _)) => sources.clone(),
            None => old.external_sources().to_vec(),
        };
        let mut resolved_sources = old.resolved_sources();
        let mut fetch = fetch;
        if let Some((sources, pinned)) = &source_override {
            resolved_sources = std::sync::Arc::new(
                resolved_sources
                    .iter()
                    .filter(|(id, _)| {
                        sources.iter().any(|source| source.id == **id) && !pinned.contains_key(*id)
                    })
                    .map(|(id, value)| (id.clone(), value.clone()))
                    .collect(),
            );
            fetch = crate::engine::SourceFetch::CacheFirst;
        }
        let allow_remote_include = old.allow_remote_include();
        let strict_rules = old.strict_rules();
        let runtime_placeholders = old.runtime_placeholder_policy();
        let runtime_placeholder_budget = old.runtime_placeholder_budget();
        let follow_external_links = old.follow_external_links();
        let bloom_prefilter = old.bloom_prefilter();
        let bloom_max_bytes = old.bloom_max_bytes();
        let match_detail = old.match_detail();
        let routing = old.routing();
        let logsource_extractor = old.logsource_extractor();
        let rule_source = old.rule_source().clone();
        let ruleset_classifier = old.ruleset_classifier();
        #[cfg(feature = "daachorse-index")]
        let cross_rule_ac = old.cross_rule_ac();
        drop(old);
        drop(snapshot);

        let mut new_engine = match &rule_source {
            RuleSource::Path(_) => {
                RuntimeEngine::new(rules_path, pipelines, corr_config, include_event)
            }
            RuleSource::Rulesets(bindings) => {
                RuntimeEngine::with_rulesets(bindings.clone(), corr_config, include_event)
            }
        };
        new_engine.set_ruleset_classifier(ruleset_classifier);
        new_engine.set_pipeline_paths(pipeline_paths);
        new_engine.set_allow_remote_include(allow_remote_include);
        new_engine.set_strict_rules(strict_rules);
        new_engine.set_runtime_placeholder_policy(runtime_placeholders);
        new_engine.set_runtime_placeholder_budget(runtime_placeholder_budget);
        new_engine.set_follow_external_links(follow_external_links);
        new_engine.set_match_detail(match_detail);
        new_engine.set_bloom_prefilter(bloom_prefilter);
        if let Some(budget) = bloom_max_bytes {
            new_engine.set_bloom_max_bytes(budget);
        }
        #[cfg(feature = "daachorse-index")]
        new_engine.set_cross_rule_ac(cross_rule_ac);
        if let Some(resolver) = resolver {
            new_engine.set_source_resolver(resolver);
        }
        new_engine.set_source_fetch(fetch);
        new_engine.set_external_sources(external_sources);
        new_engine.set_resolved_sources(resolved_sources);
        if let Some((_, pinned)) = &source_override {
            new_engine.set_pinned_sources(pinned.clone());
        }
        // Carry the schema-routing spec so hot-reload rebuilds the router
        // instead of silently dropping back to a single engine.
        new_engine.set_routing(routing);
        // Carry the logsource extractor so pruning survives hot-reload.
        new_engine.set_logsource_extractor(logsource_extractor);
        let stats = new_engine.load_rules()?;
        new_engine.set_source_fetch(crate::engine::SourceFetch::Fresh);
        new_engine.set_pinned_sources(std::collections::HashMap::new());
        Ok((new_engine, stats))
    }

    /// Move the live engine's correlation state into `new_engine` and swap it
    /// in, all under the batch-order lock so no batch advances the old
    /// windows between the export and the swap.
    fn commit_reload(&self, mut new_engine: RuntimeEngine) {
        for stats in new_engine.ruleset_stats() {
            self.metrics.register_ruleset(&stats.name);
            self.metrics.on_ruleset_rules_loaded(
                &stats.name,
                stats.detection_rules,
                stats.correlation_rules,
            );
        }
        let _order_guard = self.processing_order.lock();
        let (live_state, include_event) = {
            let live = self.engine.load();
            let live = live.read();
            (live.export_state(), live.include_event())
        };
        new_engine.set_include_event(include_event);
        new_engine.set_maintenance_windows(
            rsigma_eval::MaintenanceOrigin::Static,
            self.static_maintenance.lock().clone(),
        );
        if let Some(state) = live_state
            && !new_engine.import_state(&state)
        {
            tracing::warn!(
                "Incompatible correlation snapshot version during reload, starting fresh"
            );
        }
        self.report_maintenance_windows(&new_engine);
        self.swap_engine(new_engine);
    }

    /// Return the rules path from the current engine.
    pub fn rules_path(&self) -> std::path::PathBuf {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.rules_path().to_path_buf()
    }

    /// Per-ruleset loaded rule counts and schema bindings.
    pub fn ruleset_stats(&self) -> Vec<rsigma_eval::RulesetStats> {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.ruleset_stats()
    }

    /// Return a reference to the metrics hook.
    pub fn metrics(&self) -> &dyn MetricsHook {
        &*self.metrics
    }

    /// Export correlation state from the current engine.
    pub fn export_state(&self) -> Option<rsigma_eval::CorrelationSnapshot> {
        let _order_guard = self.processing_order.lock();
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.export_state()
    }

    /// Import correlation state into the current engine.
    pub fn import_state(&self, snapshot: &rsigma_eval::CorrelationSnapshot) -> bool {
        self.import_state_detailed(snapshot).is_some()
    }

    /// Like [`import_state`](Self::import_state), returning the restored and
    /// discarded entry counts.
    pub fn import_state_detailed(
        &self,
        snapshot: &rsigma_eval::CorrelationSnapshot,
    ) -> Option<rsigma_eval::ImportStats> {
        let _order_guard = self.processing_order.lock();
        let guard = self.engine.load();
        let mut engine = guard.write();
        let imported = engine.import_state_detailed(snapshot);
        if imported.is_some() {
            self.reset_idle(&engine);
        }
        imported
    }

    /// Return summary statistics about the current engine.
    pub fn stats(&self) -> crate::engine::EngineStats {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.stats()
    }

    /// Read-only snapshot of the correlation window state, filtered by
    /// correlation id and/or group-key substring. Holds the engine lock only
    /// for the projection. `None` for a detection-only engine.
    pub fn introspect_correlations(
        &self,
        id: Option<&str>,
        group: Option<&str>,
    ) -> Option<rsigma_eval::CorrelationStateSnapshot> {
        self.introspect_correlations_for_tenant(id, group, None)
    }

    /// Like [`introspect_correlations`](Self::introspect_correlations), keeping
    /// only groups owned by `tenant` when it is set.
    pub fn introspect_correlations_for_tenant(
        &self,
        id: Option<&str>,
        group: Option<&str>,
        tenant: Option<&rsigma_eval::TenantId>,
    ) -> Option<rsigma_eval::CorrelationStateSnapshot> {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.introspect_correlations_for_tenant(id, group, tenant)
    }

    /// Resolve several rule keys to their documentation in one pass.
    ///
    /// Batched because a caller documenting an aggregate needs every key
    /// resolved against the *same* rule set: reloading between two single-key
    /// lookups would mix documentation from two generations of rules. Holds the
    /// engine lock only for the lookups.
    pub fn rule_metadata_batch<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a str>,
    ) -> std::collections::BTreeMap<String, rsigma_eval::RuleMetadataLookup> {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        keys.into_iter()
            .map(|key| (key.to_string(), engine.rule_metadata(key)))
            .collect()
    }

    /// Like [`rule_metadata_batch`](Self::rule_metadata_batch), resolving each
    /// key only against the rulesets that evaluate events of `tenant`, so one
    /// tenant's incident is documented from its own rules.
    pub fn rule_metadata_batch_for_tenant<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a str>,
        tenant: Option<&rsigma_eval::TenantId>,
    ) -> std::collections::BTreeMap<String, rsigma_eval::RuleMetadataLookup> {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        keys.into_iter()
            .map(|key| {
                (
                    key.to_string(),
                    engine.rule_metadata_for_tenant(key, tenant),
                )
            })
            .collect()
    }

    /// Runtime placeholder matches that ran out of budget since the
    /// processor was created, across reloads.
    pub fn runtime_placeholder_budget_exceeded_total(&self) -> u64 {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        self.retired_budget_exceeded
            .load(std::sync::atomic::Ordering::Relaxed)
            + engine.runtime_placeholder_budget_exceeded_total()
    }

    /// Total rule candidates pruned by logsource on the current engine.
    pub fn logsource_pruned_total(&self) -> u64 {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.logsource_pruned_total()
    }

    /// Total evaluate calls with no extractable event logsource (fail-open).
    pub fn logsource_absent_total(&self) -> u64 {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.logsource_absent_total()
    }

    /// Fields the cross-rule AC index left without an automaton on the
    /// current engine. Always zero without the `daachorse-index` feature.
    pub fn cross_rule_ac_unindexed_fields(&self) -> usize {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.cross_rule_ac_unindexed_fields()
    }

    /// Total events evaluated without their schema's implied logsource
    /// because the classification was ambiguous (fail-open).
    pub fn logsource_ambiguous_total(&self) -> u64 {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.logsource_ambiguous_total()
    }

    /// Static per-schema logsource pruning summary on the current engine.
    /// Empty unless schema routing and logsource routing are both enabled.
    pub fn schema_pruning_summary(&self) -> Vec<rsigma_eval::SchemaPruning> {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.schema_pruning_summary()
    }

    /// Return an immutable snapshot of the current rule field set
    /// (post-pipeline). The lock is held only long enough to clone the
    /// `Arc`; the returned value remains valid across reloads.
    pub fn rule_field_set(&self) -> Arc<RuleFieldSet> {
        let snapshot = self.engine.load();
        let engine = snapshot.read();
        engine.rule_field_set()
    }
}

/// Produce a vec of empty `ProcessResult`, one per input line.
fn empty_results(count: usize) -> Vec<ProcessResult> {
    (0..count).map(|_| ProcessResult::new()).collect()
}

/// The `format` label of a key-value event decoded with `format`. Auto-detect
/// yields a key-value event only on its syslog path.
fn kv_format_label(format: &InputFormat) -> &'static str {
    match format {
        #[cfg(feature = "logfmt")]
        InputFormat::Logfmt => "logfmt",
        #[cfg(feature = "cef")]
        InputFormat::Cef => "cef",
        _ => "syslog",
    }
}

/// Whether a line decoded as `actual` decodes the same way under the
/// configured format `configured`, so replaying it with that format is exact.
fn replays_as(configured: &InputFormat, actual: &InputFormat) -> bool {
    configured == actual
        || (matches!(configured, InputFormat::Auto(_)) && *actual == InputFormat::Json)
}

#[cfg(test)]
mod tests {
    thread_local! {
        /// Added to the idle clock on this thread, to simulate elapsed time.
        pub(super) static IDLE_CLOCK_SHIFT: std::cell::Cell<std::time::Duration> =
            const { std::cell::Cell::new(std::time::Duration::ZERO) };
    }

    use super::*;
    use crate::metrics::NoopMetrics;
    use rsigma_eval::CorrelationConfig;

    fn identity_filter(v: serde_json::Value) -> Vec<serde_json::Value> {
        vec![v]
    }

    fn make_processor(rules_yaml: &str) -> LogProcessor {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(&rule_path, rules_yaml).unwrap();

        let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        // Leak the tempdir so the path stays valid
        std::mem::forget(dir);
        LogProcessor::new(engine, Arc::new(NoopMetrics))
    }

    #[test]
    fn budget_run_outs_count_across_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rule.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Pair
logsource:
    category: test
detection:
    selection:
        CommandLine|contains|expand: '%users%@%hosts%'
    condition: selection
"#,
        )
        .unwrap();
        let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        engine.set_runtime_placeholder_policy(crate::RuntimePlaceholderPolicy::Allow);
        engine.load_rules().unwrap();
        engine.set_runtime_placeholder_budget(10);

        struct UndecidedMetrics(std::sync::Mutex<Vec<String>>);
        impl MetricsHook for UndecidedMetrics {
            fn on_parse_error(&self) {}
            fn on_events_processed(&self, _: u64) {}
            fn on_detection_matches(&self, _: u64) {}
            fn on_correlation_matches(&self, _: u64) {}
            fn observe_processing_latency(&self, _: f64) {}
            fn on_input_queue_depth_change(&self, _: i64) {}
            fn on_back_pressure(&self) {}
            fn observe_batch_size(&self, _: u64) {}
            fn on_output_queue_depth_change(&self, _: i64) {}
            fn observe_pipeline_latency(&self, _: f64) {}
            fn set_correlation_state_entries(&self, _: u64) {}
            fn on_undecided_detection(&self, rule_title: &str) {
                self.0.lock().unwrap().push(rule_title.to_string());
            }
        }
        let metrics = Arc::new(UndecidedMetrics(std::sync::Mutex::new(Vec::new())));
        let proc = LogProcessor::new(engine, metrics.clone());
        let line = serde_json::json!({
            "CommandLine": "u1@h2",
            "users": (0..32).map(|i| format!("u{i}")).collect::<Vec<_>>(),
            "hosts": (0..32).map(|i| format!("h{i}")).collect::<Vec<_>>(),
        })
        .to_string();
        let results = proc.process_batch_lines(std::slice::from_ref(&line), &identity_filter);
        assert_eq!(results[0].detection_count(), 1, "an undecided rule fires");
        assert_eq!(
            results[0][0].as_detection().unwrap().evaluation,
            Some(rsigma_eval::Evaluation::UndecidedBudget)
        );
        assert_eq!(*metrics.0.lock().unwrap(), ["Pair"]);
        assert_eq!(proc.runtime_placeholder_budget_exceeded_total(), 1);
        proc.reload_rules().unwrap();
        proc.process_batch_lines(&[line], &identity_filter);
        assert_eq!(proc.runtime_placeholder_budget_exceeded_total(), 2);
        assert_eq!(metrics.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn process_batch_lines_valid_json() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let batch = vec![
            r#"{"EventID": 1}"#.to_string(),
            r#"{"EventID": 2}"#.to_string(),
        ];
        let results = proc.process_batch_lines(&batch, &identity_filter);
        assert_eq!(results.len(), 2);
        assert!(results[0].detection_count() > 0, "EventID=1 should match");
        assert!(
            results[1].detection_count() == 0,
            "EventID=2 should not match"
        );
    }

    #[test]
    fn assigned_event_ids_name_correlation_event_refs() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rules.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Base
id: ids-base
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Burst
correlation:
    type: event_count
    rules:
        - ids-base
    group-by:
        - User
    timespan: 60s
    condition:
        gte: 2
"#,
        )
        .unwrap();
        let config = CorrelationConfig {
            correlation_event_mode: rsigma_eval::CorrelationEventMode::Refs,
            ..CorrelationConfig::default()
        };
        let mut engine = RuntimeEngine::new(rule_path, vec![], config, false);
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

        let batch = vec![
            r#"{"EventID": 1, "User": "a", "id": "theirs-1"}"#.to_string(),
            r#"{"EventID": 1, "User": "a", "id": "theirs-2"}"#.to_string(),
        ];
        let ids = [Some("h1".to_string()), None];
        let outcome = proc.process_identified_batch_for_tenants(
            &batch,
            &[],
            &[],
            &ids,
            &InputFormat::Json,
            None,
        );
        let refs = outcome.results[1]
            .correlations()
            .next()
            .expect("the second event fires the burst")
            .as_correlation()
            .unwrap()
            .event_refs
            .clone()
            .expect("refs mode keeps event references");
        let ids: Vec<Option<&str>> = refs.iter().map(|r| r.id.as_deref()).collect();
        assert_eq!(ids, [Some("h1"), Some("theirs-2")]);
    }

    #[test]
    fn a_format_hint_overrides_the_configured_format_per_line() {
        let proc = make_processor(
            r#"
title: Field Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );
        let tap = TapRegistry::new(8, 2, std::time::Duration::from_secs(30));
        proc.set_event_tap(Some(tap.clone()));
        let mut raw = tap.register(TapStage::Raw, None).expect("raw session");

        let batch = vec![
            r#"{"EventID": 1}"#.to_string(),
            r#"{"EventID": 1}"#.to_string(),
        ];
        let formats = [Some(InputFormat::Json), None];
        let outcome = proc.process_batch_with_formats_detailed_for_tenants(
            &batch,
            &[],
            &formats,
            &InputFormat::Plain,
            None,
        );
        assert_eq!(
            outcome.results[0].detection_count(),
            1,
            "the hinted line decodes as JSON"
        );
        assert_eq!(
            outcome.results[1].detection_count(),
            0,
            "the unhinted line decodes as plain text"
        );

        // Only the line plain decoding reproduces reaches the raw tap.
        let Ok(TapPayload::Raw(line)) = raw.rx.try_recv() else {
            panic!("the unhinted line is tapped");
        };
        assert_eq!(line, batch[1]);
        assert!(raw.rx.try_recv().is_err(), "the hinted line is not tapped");
    }

    #[test]
    fn json_hinted_lines_reach_the_raw_tap_under_auto() {
        assert!(replays_as(
            &InputFormat::Auto(crate::input::SyslogConfig::default()),
            &InputFormat::Json
        ));
        assert!(replays_as(&InputFormat::Json, &InputFormat::Json));
        assert!(!replays_as(&InputFormat::Plain, &InputFormat::Json));
    }

    #[test]
    fn detection_only_allows_concurrent_batches() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );
        assert!(proc.allows_concurrent_detection());
    }

    #[test]
    fn correlation_engine_disallows_concurrent_batches() {
        let proc = make_processor(
            r#"
title: Base
id: base-rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Corr
status: test
correlation:
    type: event_count
    rules:
        - base-rule
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
"#,
        );
        assert!(!proc.allows_concurrent_detection());
    }

    #[test]
    fn future_timestamps_are_reported_to_the_metrics_hook() {
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Default)]
        struct FutureMetrics(AtomicU64);

        impl MetricsHook for FutureMetrics {
            fn on_parse_error(&self) {}
            fn on_events_processed(&self, _: u64) {}
            fn on_detection_matches(&self, _: u64) {}
            fn on_correlation_matches(&self, _: u64) {}
            fn observe_processing_latency(&self, _: f64) {}
            fn on_input_queue_depth_change(&self, _: i64) {}
            fn on_back_pressure(&self) {}
            fn observe_batch_size(&self, _: u64) {}
            fn on_output_queue_depth_change(&self, _: i64) {}
            fn observe_pipeline_latency(&self, _: f64) {}
            fn set_correlation_state_entries(&self, _: u64) {}
            fn on_correlation_future_skipped(&self, count: u64) {
                self.0.fetch_add(count, Ordering::Relaxed);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rules.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Base
id: base-rule
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Corr
correlation:
    type: event_count
    rules:
        - base-rule
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 1
"#,
        )
        .unwrap();
        let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        let metrics = Arc::new(FutureMetrics::default());
        let proc = LogProcessor::new(engine, metrics.clone());

        let future = r#"{"EventID": 1, "User": "a", "@timestamp": "9999-01-01T00:00:00Z"}"#;
        let current = r#"{"EventID": 1, "User": "a", "@timestamp": "2024-01-01T00:00:00Z"}"#;
        let results =
            proc.process_batch_lines(&[future.to_string(), current.to_string()], &identity_filter);
        assert_eq!(results[0].correlation_count(), 0);
        assert_eq!(results[1].correlation_count(), 1);
        assert_eq!(metrics.0.load(Ordering::Relaxed), 1);

        proc.process_batch_with_format(&[future.to_string()], &InputFormat::Json, None);
        assert_eq!(metrics.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn correlation_cap_evictions_are_reported_to_the_metrics_hook() {
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Default)]
        struct CapMetrics(AtomicU64);

        impl MetricsHook for CapMetrics {
            fn on_parse_error(&self) {}
            fn on_events_processed(&self, _: u64) {}
            fn on_detection_matches(&self, _: u64) {}
            fn on_correlation_matches(&self, _: u64) {}
            fn observe_processing_latency(&self, _: f64) {}
            fn on_input_queue_depth_change(&self, _: i64) {}
            fn on_back_pressure(&self) {}
            fn observe_batch_size(&self, _: u64) {}
            fn on_output_queue_depth_change(&self, _: i64) {}
            fn observe_pipeline_latency(&self, _: f64) {}
            fn set_correlation_state_entries(&self, _: u64) {}
            fn on_correlation_cap_evictions(&self, count: u64) {
                self.0.fetch_add(count, Ordering::Relaxed);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rules.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Base
id: base-rule
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Corr
correlation:
    type: event_count
    rules:
        - base-rule
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 5
"#,
        )
        .unwrap();
        let config = CorrelationConfig {
            max_state_entries: 2,
            ..CorrelationConfig::default()
        };
        let mut engine = RuntimeEngine::new(rule_path, vec![], config, false);
        engine.load_rules().unwrap();
        let metrics = Arc::new(CapMetrics::default());
        let proc = LogProcessor::new(engine, metrics.clone());

        let lines: Vec<String> = ["a", "b", "c"]
            .iter()
            .map(|user| {
                format!(
                    r#"{{"EventID": 1, "User": "{user}", "@timestamp": "2024-01-01T00:00:00Z"}}"#
                )
            })
            .collect();
        proc.process_batch_lines(&lines, &identity_filter);
        assert_eq!(metrics.0.load(Ordering::Relaxed), 1);

        let lines: Vec<String> = ["d", "e"]
            .iter()
            .map(|user| {
                format!(
                    r#"{{"EventID": 1, "User": "{user}", "@timestamp": "2024-01-01T00:00:00Z"}}"#
                )
            })
            .collect();
        proc.process_batch_with_format(&lines, &InputFormat::Json, None);
        assert_eq!(metrics.0.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn window_truncations_and_duplicate_fields_reach_the_metrics_hook() {
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Default)]
        struct Counts {
            truncated: AtomicU64,
            duplicates: AtomicU64,
        }

        impl MetricsHook for Counts {
            fn on_parse_error(&self) {}
            fn on_events_processed(&self, _: u64) {}
            fn on_detection_matches(&self, _: u64) {}
            fn on_correlation_matches(&self, _: u64) {}
            fn observe_processing_latency(&self, _: f64) {}
            fn on_input_queue_depth_change(&self, _: i64) {}
            fn on_back_pressure(&self) {}
            fn observe_batch_size(&self, _: u64) {}
            fn on_output_queue_depth_change(&self, _: i64) {}
            fn observe_pipeline_latency(&self, _: f64) {}
            fn set_correlation_state_entries(&self, _: u64) {}
            fn on_correlation_window_truncated(&self, count: u64) {
                self.truncated.fetch_add(count, Ordering::Relaxed);
            }
            fn on_input_duplicate_fields(&self, format: &'static str, count: u64) {
                assert_eq!(format, "syslog");
                self.duplicates.fetch_add(count, Ordering::Relaxed);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rules.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Base
id: base-rule
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Corr
rsigma.max_group_entries: '2'
correlation:
    type: value_count
    rules:
        - base-rule
    group-by:
        - Host
    timespan: 1h
    condition:
        field: User
        gte: 5
"#,
        )
        .unwrap();
        let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        let metrics = Arc::new(Counts::default());
        let proc = LogProcessor::new(engine, metrics.clone());

        let lines: Vec<String> = ["a", "b", "a", "c", "d"]
            .iter()
            .map(|user| {
                format!(
                    r#"{{"EventID": 1, "Host": "h", "User": "{user}", "@timestamp": "2024-01-01T00:00:00Z"}}"#
                )
            })
            .collect();
        proc.process_batch_lines(&lines[..3], &identity_filter);
        assert_eq!(metrics.truncated.load(Ordering::Relaxed), 0);
        proc.process_batch_with_format(&lines[3..], &InputFormat::Json, None);
        assert_eq!(metrics.truncated.load(Ordering::Relaxed), 2);

        let syslog = r#"<165>1 2024-01-15T10:30:00Z h app - - [x k="1" k="2"][x k="3"] msg"#;
        proc.process_batch_with_format(
            &[syslog.to_string()],
            &InputFormat::Syslog(Default::default()),
            None,
        );
        assert_eq!(metrics.duplicates.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn process_batch_lines_invalid_json() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let batch = vec!["not json".to_string(), r#"{"EventID": 1}"#.to_string()];
        let results = proc.process_batch_lines(&batch, &identity_filter);
        assert_eq!(results.len(), 2);
        assert!(
            results[0].detection_count() == 0,
            "invalid JSON produces empty result"
        );
        assert!(results[1].detection_count() > 0, "valid line still matches");
    }

    #[test]
    fn swap_engine_replaces_rules() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Rule A
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        )
        .unwrap();

        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            vec![],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

        let batch = vec![r#"{"EventID": 1}"#.to_string()];
        assert!(proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() > 0);

        // Swap to a rule that matches EventID: 99
        std::fs::write(
            &rule_path,
            r#"
title: Rule B
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 99
    condition: selection
"#,
        )
        .unwrap();

        let mut new_engine =
            RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        new_engine.load_rules().unwrap();
        proc.swap_engine(new_engine);

        assert!(proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() == 0);

        let batch2 = vec![r#"{"EventID": 99}"#.to_string()];
        assert!(proc.process_batch_lines(&batch2, &identity_filter)[0].detection_count() > 0);

        std::mem::forget(dir);
    }

    #[test]
    fn reload_rules_preserves_bloom_tuning() {
        // Daemon startup typically calls `set_bloom_prefilter(true)` and
        // friends on the initial RuntimeEngine. Previously, `reload_rules`
        // rebuilt a fresh RuntimeEngine via `RuntimeEngine::new`, which
        // resets those flags to defaults; the daemon then silently lost
        // bloom pre-filtering on the first hot-reload. This test pins the
        // fix by checking the underlying engine's setters after reload.
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Rule A
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        )
        .unwrap();

        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            vec![],
            CorrelationConfig::default(),
            false,
        );
        engine.set_bloom_prefilter(true);
        engine.set_bloom_max_bytes(2 * 1024 * 1024);
        engine.set_runtime_placeholder_policy(crate::RuntimePlaceholderPolicy::Reject);
        engine.set_runtime_placeholder_budget(1234);
        #[cfg(feature = "daachorse-index")]
        engine.set_cross_rule_ac(true);
        engine.load_rules().unwrap();

        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
        proc.reload_rules().unwrap();

        let snapshot = proc.engine_snapshot();
        let reloaded = snapshot.read();
        assert!(
            reloaded.bloom_prefilter(),
            "bloom_prefilter must survive reload_rules"
        );
        assert_eq!(
            reloaded.bloom_max_bytes(),
            Some(2 * 1024 * 1024),
            "bloom_max_bytes must survive reload_rules"
        );
        assert_eq!(
            reloaded.runtime_placeholder_policy(),
            crate::RuntimePlaceholderPolicy::Reject,
            "the runtime placeholder policy must survive reload_rules"
        );
        assert_eq!(
            reloaded.runtime_placeholder_budget(),
            1234,
            "the runtime placeholder budget must survive reload_rules"
        );
        #[cfg(feature = "daachorse-index")]
        assert!(
            reloaded.cross_rule_ac(),
            "cross_rule_ac must survive reload_rules"
        );

        std::mem::forget(dir);
    }

    #[test]
    fn reload_rules_preserves_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Rule A
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        )
        .unwrap();

        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            vec![],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

        let batch = vec![r#"{"EventID": 1}"#.to_string()];
        assert!(proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() > 0);

        // Update the rule file and reload
        std::fs::write(
            &rule_path,
            r#"
title: Rule B
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 42
    condition: selection
"#,
        )
        .unwrap();

        let stats = proc.reload_rules().unwrap();
        assert_eq!(stats.detection_rules, 1);

        // Old rule should no longer match
        assert!(proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() == 0);
        // New rule should match
        let batch2 = vec![r#"{"EventID": 42}"#.to_string()];
        assert!(proc.process_batch_lines(&batch2, &identity_filter)[0].detection_count() > 0);

        std::mem::forget(dir);
    }

    #[test]
    fn reload_re_reads_pipelines_from_disk() {
        let dir = tempfile::tempdir().unwrap();

        // Rule uses the generic Sigma field name "SourceIP".
        // The pipeline maps it to what the events actually contain.
        let rule_path = dir.path().join("test.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Rule A
status: test
logsource:
    category: test
detection:
    selection:
        SourceIP: "10.0.0.1"
    condition: selection
"#,
        )
        .unwrap();

        // Pipeline maps the rule's SourceIP field to "src_ip" (event field)
        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(
            &pipeline_path,
            r#"
name: Initial Pipeline
priority: 10
transformations:
  - id: rename_field
    type: field_name_mapping
    mapping:
      SourceIP: src_ip
"#,
        )
        .unwrap();

        let pipelines = vec![rsigma_eval::parse_pipeline_file(&pipeline_path).unwrap()];
        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            pipelines,
            CorrelationConfig::default(),
            false,
        );
        engine.set_pipeline_paths(vec![pipeline_path.clone()]);
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

        // Event uses "src_ip" which the pipeline mapped from SourceIP
        let batch = vec![r#"{"src_ip": "10.0.0.1"}"#.to_string()];
        assert!(
            proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() > 0,
            "src_ip should match because pipeline mapped SourceIP -> src_ip"
        );

        // Update pipeline to map SourceIP to a different event field name
        std::fs::write(
            &pipeline_path,
            r#"
name: Updated Pipeline
priority: 10
transformations:
  - id: rename_field
    type: field_name_mapping
    mapping:
      SourceIP: source.ip
"#,
        )
        .unwrap();

        proc.reload_rules().unwrap();

        // src_ip no longer the target, should not match
        assert!(
            proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() == 0,
            "after pipeline reload, src_ip should no longer match"
        );

        // source.ip is now the mapped name, should match
        let batch2 = vec![r#"{"source.ip": "10.0.0.1"}"#.to_string()];
        assert!(
            proc.process_batch_lines(&batch2, &identity_filter)[0].detection_count() > 0,
            "after pipeline reload, source.ip should match"
        );

        std::mem::forget(dir);
    }

    #[test]
    fn reload_with_broken_pipeline_keeps_old_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Rule A
status: test
logsource:
    category: test
detection:
    selection:
        SourceIP: "10.0.0.1"
    condition: selection
"#,
        )
        .unwrap();

        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(
            &pipeline_path,
            r#"
name: Working Pipeline
priority: 10
transformations:
  - id: rename_field
    type: field_name_mapping
    mapping:
      SourceIP: src_ip
"#,
        )
        .unwrap();

        let pipelines = vec![rsigma_eval::parse_pipeline_file(&pipeline_path).unwrap()];
        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            pipelines,
            CorrelationConfig::default(),
            false,
        );
        engine.set_pipeline_paths(vec![pipeline_path.clone()]);
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

        // Verify initial state works (SourceIP mapped to src_ip)
        let batch = vec![r#"{"src_ip": "10.0.0.1"}"#.to_string()];
        assert!(proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() > 0);

        // Write broken YAML to the pipeline file
        std::fs::write(&pipeline_path, "{{{{ invalid yaml !!!!").unwrap();

        // Reload should fail
        let result = proc.reload_rules();
        assert!(result.is_err(), "reload with broken pipeline should fail");

        // Old engine should still be active and working
        assert!(
            proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() > 0,
            "old engine should still work after failed reload"
        );

        std::mem::forget(dir);
    }

    #[test]
    fn custom_event_filter() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        // Filter that extracts a nested "records" array
        let filter = |mut v: serde_json::Value| -> Vec<serde_json::Value> {
            if v.get("records").is_some_and(serde_json::Value::is_array)
                && let serde_json::Value::Array(records) = v["records"].take()
            {
                return records;
            }
            vec![v]
        };

        let batch = vec![r#"{"records": [{"EventID": 1}, {"EventID": 2}]}"#.to_string()];
        let results = proc.process_batch_lines(&batch, &filter);
        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].detection_count(),
            1,
            "only EventID=1 from records array should match"
        );
    }

    #[test]
    fn empty_batch_returns_empty() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let batch: Vec<String> = vec![];
        let results = proc.process_batch_lines(&batch, &identity_filter);
        assert!(results.is_empty());
    }

    /// Verify MetricsHook is called correctly during processing.
    #[test]
    fn metrics_hook_invocations() {
        use std::sync::atomic::{AtomicU64, Ordering};

        struct CountingMetrics {
            parse_errors: AtomicU64,
            events_processed: AtomicU64,
            detection_matches: AtomicU64,
        }

        impl MetricsHook for CountingMetrics {
            fn on_parse_error(&self) {
                self.parse_errors.fetch_add(1, Ordering::Relaxed);
            }
            fn on_events_processed(&self, count: u64) {
                self.events_processed.fetch_add(count, Ordering::Relaxed);
            }
            fn on_detection_matches(&self, count: u64) {
                self.detection_matches.fetch_add(count, Ordering::Relaxed);
            }
            fn on_correlation_matches(&self, _: u64) {}
            fn observe_processing_latency(&self, _: f64) {}
            fn on_input_queue_depth_change(&self, _: i64) {}
            fn on_back_pressure(&self) {}
            fn observe_batch_size(&self, _: u64) {}
            fn on_output_queue_depth_change(&self, _: i64) {}
            fn observe_pipeline_latency(&self, _: f64) {}
            fn set_correlation_state_entries(&self, _: u64) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        )
        .unwrap();

        let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        engine.load_rules().unwrap();

        let metrics = Arc::new(CountingMetrics {
            parse_errors: AtomicU64::new(0),
            events_processed: AtomicU64::new(0),
            detection_matches: AtomicU64::new(0),
        });
        let proc = LogProcessor::new(engine, metrics.clone());

        let batch = vec![
            "not json".to_string(),
            r#"{"EventID": 1}"#.to_string(),
            r#"{"EventID": 2}"#.to_string(),
        ];
        proc.process_batch_lines(&batch, &identity_filter);

        assert_eq!(metrics.parse_errors.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.events_processed.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.detection_matches.load(Ordering::Relaxed), 1);

        std::mem::forget(dir);
    }

    /// Verify concurrent processing and swap don't panic (basic thread safety).
    #[test]
    fn concurrent_swap_and_process() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Rule A
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        )
        .unwrap();

        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            vec![],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        let proc = Arc::new(LogProcessor::new(engine, Arc::new(NoopMetrics)));

        let handles: Vec<_> = (0..4)
            .map(|i| {
                let proc = proc.clone();
                let rule_path = rule_path.clone();
                std::thread::spawn(move || {
                    let batch = vec![r#"{"EventID": 1}"#.to_string()];
                    for _ in 0..100 {
                        let _ = proc.process_batch_lines(&batch, &identity_filter);
                    }
                    // Thread 0 does a swap mid-flight
                    if i == 0 {
                        let mut new_engine = RuntimeEngine::new(
                            rule_path,
                            vec![],
                            CorrelationConfig::default(),
                            false,
                        );
                        new_engine.load_rules().unwrap();
                        proc.swap_engine(new_engine);
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        std::mem::forget(dir);
    }

    fn counting_rules(marker_title: &str) -> String {
        format!(
            r#"
title: {marker_title}
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Base
id: base-rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Corr
status: test
correlation:
    type: event_count
    rules:
        - base-rule
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 5
"#
        )
    }

    fn alice_event(proc: &LogProcessor) -> ProcessResult {
        let batch = vec![r#"{"EventID": 1, "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&batch, &InputFormat::Json, None)
            .remove(0)
    }

    #[test]
    fn reload_keeps_window_updates_made_while_rules_load() {
        let proc = make_processor(&counting_rules("Base"));
        for _ in 0..2 {
            assert_eq!(alice_event(&proc).correlation_count(), 0);
        }

        let (new_engine, _) = proc.prepare_reload().unwrap();
        // These land on the old engine while the replacement is loading.
        for _ in 0..2 {
            assert_eq!(alice_event(&proc).correlation_count(), 0);
        }
        proc.commit_reload(new_engine);

        assert_eq!(
            alice_event(&proc).correlation_count(),
            1,
            "the fifth event fires only if all four earlier ones survived the reload"
        );
    }

    fn alice_carries_event(proc: &LogProcessor) -> bool {
        let result = alice_event(proc);
        let detections: Vec<_> = result.iter().filter_map(|r| r.as_detection()).collect();
        assert!(!detections.is_empty());
        detections.iter().all(|body| body.event.is_some())
    }

    #[test]
    fn set_include_event_survives_rule_reloads() {
        let proc = make_processor(&counting_rules("Base"));
        assert!(!proc.include_event());
        assert!(!alice_carries_event(&proc));

        proc.set_include_event(true);
        assert!(proc.include_event());
        assert!(alice_carries_event(&proc));
        proc.reload_rules().unwrap();
        assert!(alice_carries_event(&proc));

        let (new_engine, _) = proc.prepare_reload().unwrap();
        proc.set_include_event(false);
        proc.commit_reload(new_engine);
        assert!(
            !proc.include_event(),
            "a toggle made while rules load wins over the value the reload started with"
        );
        assert!(!alice_carries_event(&proc));
    }

    #[test]
    fn a_batch_waiting_on_the_order_lock_runs_against_the_swapped_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(&rule_path, counting_rules("Base A")).unwrap();
        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            vec![],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        let proc = Arc::new(LogProcessor::new(engine, Arc::new(NoopMetrics)));

        std::fs::write(&rule_path, counting_rules("Base B")).unwrap();
        let (new_engine, _) = proc.prepare_reload().unwrap();

        let order_guard = proc.processing_order.lock();
        let worker = {
            let proc = proc.clone();
            std::thread::spawn(move || alice_event(&proc))
        };
        // Let the worker load the current engine and block on the lock.
        std::thread::sleep(std::time::Duration::from_millis(200));
        proc.swap_engine(new_engine);
        drop(order_guard);

        let result = worker.join().unwrap();
        let titles: Vec<&str> = result
            .iter()
            .map(|r| r.header.rule_title.as_str())
            .collect();
        assert_eq!(titles, ["Base B"]);

        std::mem::forget(dir);
    }

    // --- Tests for process_batch_with_format ---

    #[test]
    fn format_json_matches() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let batch = vec![r#"{"EventID": 1}"#.to_string()];
        let results = proc.process_batch_with_format(&batch, &InputFormat::Json, None);
        assert_eq!(results.len(), 1);
        assert!(
            results[0].detection_count() > 0,
            "JSON EventID=1 should match"
        );
    }

    #[test]
    fn format_syslog_extracts_fields() {
        let proc = make_processor(
            r#"
title: Syslog Test
status: test
logsource:
    category: test
detection:
    selection:
        hostname: mymachine
    condition: selection
"#,
        );

        let batch = vec!["<34>Oct 11 22:14:15 mymachine su: test message".to_string()];
        let results = proc.process_batch_with_format(
            &batch,
            &InputFormat::Syslog(crate::input::SyslogConfig::default()),
            None,
        );
        assert_eq!(results.len(), 1);
        assert!(
            results[0].detection_count() > 0,
            "syslog hostname=mymachine should match"
        );
    }

    #[test]
    fn format_plain_keyword_match() {
        let proc = make_processor(
            r#"
title: Keyword Test
status: test
logsource:
    category: test
detection:
    keywords:
        - "disk full"
    condition: keywords
"#,
        );

        let batch = vec!["ERROR: disk full on /dev/sda1".to_string()];
        let results = proc.process_batch_with_format(&batch, &InputFormat::Plain, None);
        assert_eq!(results.len(), 1);
        assert!(
            results[0].detection_count() > 0,
            "plain keyword 'disk full' should match"
        );
    }

    #[test]
    fn format_auto_detects_json() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let batch = vec![r#"{"EventID": 1}"#.to_string()];
        let results = proc.process_batch_with_format(&batch, &InputFormat::default(), None);
        assert_eq!(results.len(), 1);
        assert!(results[0].detection_count() > 0);
    }

    #[test]
    fn format_json_with_event_filter() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let filter = |mut v: serde_json::Value| -> Vec<serde_json::Value> {
            if v.get("records").is_some_and(serde_json::Value::is_array)
                && let serde_json::Value::Array(records) = v["records"].take()
            {
                return records;
            }
            vec![v]
        };

        let batch = vec![r#"{"records": [{"EventID": 1}, {"EventID": 2}]}"#.to_string()];
        let results = proc.process_batch_with_format(&batch, &InputFormat::Json, Some(&filter));
        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].detection_count(),
            1,
            "only EventID=1 from records array should match"
        );
    }

    #[test]
    fn format_empty_lines_skipped() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let batch = vec![
            "".to_string(),
            "   ".to_string(),
            r#"{"EventID": 1}"#.to_string(),
        ];
        let results = proc.process_batch_with_format(&batch, &InputFormat::Json, None);
        assert_eq!(results.len(), 3);
        assert!(results[0].detection_count() == 0);
        assert!(results[1].detection_count() == 0);
        assert!(results[2].detection_count() > 0);
    }

    #[test]
    fn format_detailed_reports_only_nonempty_parse_failures() {
        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );

        let batch = vec![
            "not json".to_string(),
            "".to_string(),
            r#"{"EventID": 1}"#.to_string(),
            "{broken".to_string(),
        ];
        let outcome = proc.process_batch_with_format_detailed(&batch, &InputFormat::Json, None);

        assert_eq!(outcome.results.len(), batch.len());
        assert_eq!(outcome.parse_error_indices, vec![0, 3]);
        assert!(outcome.results[2].detection_count() > 0);
    }

    #[cfg(feature = "logfmt")]
    #[test]
    fn format_logfmt_matches() {
        let proc = make_processor(
            r#"
title: Logfmt Test
status: test
logsource:
    category: test
detection:
    selection:
        level: error
    condition: selection
"#,
        );

        let batch = vec!["level=error msg=something host=web01".to_string()];
        let results = proc.process_batch_with_format(&batch, &InputFormat::Logfmt, None);
        assert_eq!(results.len(), 1);
        assert!(
            results[0].detection_count() > 0,
            "logfmt level=error should match"
        );
    }

    #[cfg(feature = "cef")]
    #[test]
    fn format_cef_matches() {
        let proc = make_processor(
            r#"
title: CEF Test
status: test
logsource:
    category: test
detection:
    selection:
        deviceVendor: Security
    condition: selection
"#,
        );

        let batch = vec!["CEF:0|Security|IDS|1.0|100|Attack|9|src=10.0.0.1".to_string()];
        let results = proc.process_batch_with_format(&batch, &InputFormat::Cef, None);
        assert_eq!(results.len(), 1);
        assert!(
            results[0].detection_count() > 0,
            "CEF deviceVendor=Security should match"
        );
    }

    struct CachedResolver {
        values: std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>,
    }

    #[async_trait::async_trait]
    impl crate::sources::SourceResolver for CachedResolver {
        fn cached(&self, source_id: &str) -> Option<serde_json::Value> {
            self.values.lock().unwrap().get(source_id).cloned()
        }

        fn store_cached(&self, source_id: &str, value: serde_json::Value) {
            self.values
                .lock()
                .unwrap()
                .insert(source_id.to_owned(), value);
        }

        async fn resolve(
            &self,
            source: &rsigma_eval::pipeline::sources::DynamicSource,
        ) -> Result<crate::sources::ResolvedValue, crate::sources::SourceError> {
            let data = self
                .values
                .lock()
                .unwrap()
                .get(&source.id)
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            Ok(crate::sources::ResolvedValue {
                data,
                resolved_at: std::time::Instant::now(),
                from_cache: false,
            })
        }
    }

    fn feed_source(path: std::path::PathBuf) -> rsigma_eval::pipeline::sources::DynamicSource {
        rsigma_eval::pipeline::sources::DynamicSource {
            id: "feed".to_string(),
            source_type: rsigma_eval::pipeline::sources::SourceType::File {
                path,
                format: rsigma_eval::pipeline::sources::DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: rsigma_eval::pipeline::sources::RefreshPolicy::Once,
            timeout: None,
            on_error: rsigma_eval::pipeline::sources::ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }
    }

    fn dynamic_processor(dir: &tempfile::TempDir, resolver: Arc<CachedResolver>) -> LogProcessor {
        let rule_path = dir.path().join("rule.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Feed
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
    category: test
detection:
    selection:
        Image|expand: '%feed%'
    condition: selection
"#,
        )
        .unwrap();
        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(
            &pipeline_path,
            r#"
name: dynamic_pipeline
priority: 10
vars:
  feed: "${source.feed}"
transformations:
  - type: value_placeholders
"#,
        )
        .unwrap();
        let pipeline = rsigma_eval::parse_pipeline_file(&pipeline_path).unwrap();
        let mut engine = RuntimeEngine::new(
            rule_path,
            vec![pipeline],
            CorrelationConfig::default(),
            false,
        );
        engine.set_source_resolver(resolver);
        engine.set_external_sources(vec![feed_source(dir.path().join("unused.json"))]);
        engine.load_rules().unwrap();
        LogProcessor::new(engine, Arc::new(NoopMetrics))
    }

    fn detects(proc: &LogProcessor, image: &str) -> bool {
        let batch = vec![format!(r#"{{"Image": "{image}"}}"#)];
        proc.process_batch_lines(&batch, &identity_filter)[0].detection_count() > 0
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pinned_value_wins_over_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let resolver = Arc::new(CachedResolver {
            values: std::sync::Mutex::new(std::collections::HashMap::from([(
                "feed".to_string(),
                serde_json::json!(["198.51.100.7"]),
            )])),
        });
        let proc = dynamic_processor(&dir, resolver);

        proc.rebuild_with_sources(
            vec![feed_source(dir.path().join("unused.json"))],
            std::collections::HashMap::from([(
                "feed".to_string(),
                serde_json::json!(["203.0.113.9"]),
            )]),
        )
        .expect("rebuild with a pinned value");

        assert!(detects(&proc, "203.0.113.9"), "the pinned value is used");
        assert!(!detects(&proc, "198.51.100.7"), "the cache value is not");
        std::mem::forget(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_new_source_set_is_carried_into_later_rebuilds() {
        let dir = tempfile::tempdir().unwrap();
        let resolver = Arc::new(CachedResolver {
            values: std::sync::Mutex::new(std::collections::HashMap::from([(
                "feed".to_string(),
                serde_json::json!(["198.51.100.7"]),
            )])),
        });
        let proc = dynamic_processor(&dir, resolver);
        let replacement = dir.path().join("replacement.json");

        proc.rebuild_with_sources(
            vec![feed_source(replacement.clone())],
            std::collections::HashMap::new(),
        )
        .expect("rebuild against the new source");
        {
            let engine = proc.engine_snapshot();
            let engine = engine.read();
            assert_eq!(
                engine.external_sources()[0].source_type,
                rsigma_eval::pipeline::sources::SourceType::File {
                    path: replacement.clone(),
                    format: rsigma_eval::pipeline::sources::DataFormat::Json,
                    extract: None,
                    stix: None,
                }
            );
        }

        proc.rebuild_from_sources()
            .expect("a later cache-first rebuild keeps the set");
        {
            let engine = proc.engine_snapshot();
            let engine = engine.read();
            assert!(matches!(
                &engine.external_sources()[0].source_type,
                rsigma_eval::pipeline::sources::SourceType::File { path, .. }
                    if *path == replacement
            ));
        }
        std::mem::forget(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_missing_source_rejects_the_rebuild_and_keeps_the_old_engine() {
        let dir = tempfile::tempdir().unwrap();
        let resolver = Arc::new(CachedResolver {
            values: std::sync::Mutex::new(std::collections::HashMap::from([(
                "feed".to_string(),
                serde_json::json!(["198.51.100.7"]),
            )])),
        });
        let proc = dynamic_processor(&dir, resolver);

        let err = proc
            .rebuild_with_sources(Vec::new(), std::collections::HashMap::new())
            .expect_err("the pipeline still uses the removed source");
        assert!(err.contains("unresolved source placeholder"), "got: {err}");
        assert!(
            detects(&proc, "198.51.100.7"),
            "the old engine still matches"
        );
        std::mem::forget(dir);
    }

    struct FailOnSecondFetch {
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::sources::SourceResolver for FailOnSecondFetch {
        async fn resolve(
            &self,
            source: &rsigma_eval::pipeline::sources::DynamicSource,
        ) -> Result<crate::sources::ResolvedValue, crate::sources::SourceError> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                return Ok(crate::sources::ResolvedValue {
                    data: serde_json::json!([]),
                    resolved_at: std::time::Instant::now(),
                    from_cache: false,
                });
            }
            Err(crate::sources::SourceError {
                source_id: source.id.clone(),
                kind: crate::sources::SourceErrorKind::Fetch("down".into()),
            })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_rebuild_keeps_the_loaded_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rule.yml");
        std::fs::write(
            &rule_path,
            r#"
title: Rule A
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        )
        .unwrap();
        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(
            &pipeline_path,
            r#"
name: dynamic_pipeline
priority: 10
vars:
  feed: "${source.feed}"
transformations:
  - type: value_placeholders
"#,
        )
        .unwrap();
        let pipeline = rsigma_eval::parse_pipeline_file(&pipeline_path).unwrap();
        let mut engine = RuntimeEngine::new(
            rule_path,
            vec![pipeline],
            CorrelationConfig::default(),
            false,
        );
        engine.set_source_resolver(Arc::new(FailOnSecondFetch {
            calls: std::sync::atomic::AtomicUsize::new(0),
        }));
        engine.set_external_sources(vec![rsigma_eval::pipeline::sources::DynamicSource {
            id: "feed".to_string(),
            source_type: rsigma_eval::pipeline::sources::SourceType::File {
                path: dir.path().join("unused.json"),
                format: rsigma_eval::pipeline::sources::DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: rsigma_eval::pipeline::sources::RefreshPolicy::Once,
            timeout: None,
            on_error: rsigma_eval::pipeline::sources::ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }]);
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

        let err = proc
            .rebuild_from_sources()
            .expect_err("a cache miss that fails must not swap the engine");
        assert!(err.contains("down"), "got: {err}");

        let batch = vec![r#"{"EventID": 1}"#.to_string()];
        let results = proc.process_batch_lines(&batch, &identity_filter);
        assert!(results[0].detection_count() > 0);
        std::mem::forget(dir);
    }

    #[test]
    fn ruleset_metrics_report_registration_matches_and_skips() {
        use crate::ruleset::RulesetBinding;
        use std::sync::Mutex;

        #[derive(Default)]
        struct RulesetMetrics {
            registered: Mutex<Vec<String>>,
            loaded: Mutex<Vec<(String, usize, usize)>>,
            matches: Mutex<Vec<(String, String)>>,
            skipped: Mutex<Vec<(String, u64)>>,
        }

        impl MetricsHook for RulesetMetrics {
            fn on_parse_error(&self) {}
            fn on_events_processed(&self, _: u64) {}
            fn on_detection_matches(&self, _: u64) {}
            fn on_correlation_matches(&self, _: u64) {}
            fn observe_processing_latency(&self, _: f64) {}
            fn on_input_queue_depth_change(&self, _: i64) {}
            fn on_back_pressure(&self) {}
            fn observe_batch_size(&self, _: u64) {}
            fn on_output_queue_depth_change(&self, _: i64) {}
            fn observe_pipeline_latency(&self, _: f64) {}
            fn set_correlation_state_entries(&self, _: u64) {}
            fn register_ruleset(&self, ruleset: &str) {
                self.registered.lock().unwrap().push(ruleset.to_string());
            }
            fn on_ruleset_match(&self, ruleset: &str, kind: &'static str) {
                self.matches
                    .lock()
                    .unwrap()
                    .push((ruleset.to_string(), kind.to_string()));
            }
            fn on_ruleset_events_skipped(&self, ruleset: &str, count: u64) {
                self.skipped
                    .lock()
                    .unwrap()
                    .push((ruleset.to_string(), count));
            }
            fn on_ruleset_rules_loaded(&self, ruleset: &str, detection: usize, correlation: usize) {
                self.loaded
                    .lock()
                    .unwrap()
                    .push((ruleset.to_string(), detection, correlation));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        for name in ["win", "cloud"] {
            let root = dir.path().join(name);
            std::fs::create_dir_all(root.join("rules")).unwrap();
            std::fs::write(
                root.join("rules/rule.yml"),
                "title: TestRule\nid: 11111111-1111-1111-1111-111111111111\nlogsource:\n    category: test\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n",
            )
            .unwrap();
        }
        let bindings = vec![
            RulesetBinding {
                name: "win".to_string(),
                spec: rsigma_parser::ruleset::RulesetSpec {
                    sources: vec![dir.path().join("win/rules")],
                    ..Default::default()
                },
                pipelines: Vec::new(),
                when_schemas: Vec::new(),
                tenants: Vec::new(),
            },
            RulesetBinding {
                name: "cloud".to_string(),
                spec: rsigma_parser::ruleset::RulesetSpec {
                    sources: vec![dir.path().join("cloud/rules")],
                    ..Default::default()
                },
                pipelines: Vec::new(),
                when_schemas: vec!["aws_cloudtrail".to_string()],
                tenants: Vec::new(),
            },
        ];
        let mut engine =
            RuntimeEngine::with_rulesets(bindings, CorrelationConfig::default(), false);
        engine.set_ruleset_classifier(Some(std::sync::Arc::new(
            rsigma_eval::SchemaClassifier::builtin(),
        )));
        engine.load_rules().unwrap();

        let metrics = std::sync::Arc::new(RulesetMetrics::default());
        let proc = LogProcessor::new(engine, metrics.clone());
        assert_eq!(
            metrics.registered.lock().unwrap().clone(),
            vec!["win".to_string(), "cloud".to_string()]
        );
        assert!(
            metrics
                .loaded
                .lock()
                .unwrap()
                .iter()
                .any(|entry| entry.0 == "win")
        );

        let batch = vec![r#"{"EventID": 1}"#.to_string()];
        proc.process_batch_lines(&batch, &identity_filter);
        assert!(
            metrics
                .matches
                .lock()
                .unwrap()
                .iter()
                .any(|entry| entry == &("win".to_string(), "detection".to_string()))
        );
        assert_eq!(
            metrics.skipped.lock().unwrap().clone(),
            vec![("cloud".to_string(), 1)]
        );

        proc.process_batch_lines(&batch, &identity_filter);
        assert_eq!(
            metrics.skipped.lock().unwrap().clone(),
            vec![("cloud".to_string(), 1), ("cloud".to_string(), 1)]
        );

        proc.reload_rules().unwrap();
        proc.process_batch_lines(&batch, &identity_filter);
        assert_eq!(
            metrics.skipped.lock().unwrap().clone(),
            vec![
                ("cloud".to_string(), 1),
                ("cloud".to_string(), 1),
                ("cloud".to_string(), 1),
            ]
        );
    }

    #[test]
    fn reload_updates_catalog() {
        use crate::RulesetBinding;
        use rsigma_eval::TenantId;

        let rule = |id: &str| {
            format!(
                "title: Rule {id}\nid: {id}\nlogsource:\n    category: test\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"
            )
        };
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "shared"] {
            std::fs::create_dir_all(dir.path().join(name)).unwrap();
        }
        std::fs::write(dir.path().join("a/rule.yml"), rule("a-rule")).unwrap();
        std::fs::write(dir.path().join("b/rule.yml"), rule("both")).unwrap();
        std::fs::write(dir.path().join("shared/rule.yml"), rule("shared-rule")).unwrap();
        let tenant = |id: &str| TenantId::new(id).unwrap();
        let binding = |name: &str, tenants: Vec<TenantId>| RulesetBinding {
            name: name.to_string(),
            spec: rsigma_parser::ruleset::RulesetSpec {
                sources: vec![dir.path().join(name)],
                ..Default::default()
            },
            pipelines: Vec::new(),
            when_schemas: Vec::new(),
            tenants,
        };
        let bindings = vec![
            binding("a", vec![tenant("a")]),
            binding("b", vec![tenant("b")]),
            binding("shared", Vec::new()),
        ];
        let mut engine =
            RuntimeEngine::with_rulesets(bindings, CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
        let (a, b, c) = (tenant("a"), tenant("b"), tenant("c"));

        assert!(proc.knows_rule(Some(&a), "a-rule"));
        assert!(!proc.knows_rule(Some(&b), "a-rule"));
        assert!(proc.knows_rule(None, "a-rule"));
        assert!(!proc.knows_rule(Some(&a), "both"));
        for t in [&a, &b, &c] {
            assert!(proc.knows_rule(Some(t), "shared-rule"));
        }
        assert!(!proc.knows_rule(None, "missing"));

        std::fs::write(
            dir.path().join("a/rule.yml"),
            format!("{}---\n{}", rule("both"), rule("a-new")),
        )
        .unwrap();
        std::fs::write(dir.path().join("shared/rule.yml"), rule("a-rule")).unwrap();
        proc.reload_rules().unwrap();

        assert!(proc.knows_rule(Some(&a), "both"));
        assert!(proc.knows_rule(Some(&b), "both"));
        assert!(!proc.knows_rule(Some(&c), "both"));
        assert!(proc.knows_rule(Some(&a), "a-new"));
        assert!(!proc.knows_rule(Some(&b), "a-new"));
        assert!(
            proc.knows_rule(Some(&c), "a-rule"),
            "an unbound ruleset now holds it"
        );
        assert!(
            !proc.knows_rule(Some(&a), "shared-rule"),
            "gone after reload"
        );
    }

    #[test]
    fn tenants_are_stamped_per_input_line() {
        use rsigma_eval::TenantId;

        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let batch = vec![
            r#"{"EventID": 1}"#.to_string(),
            r#"{"EventID": 1}"#.to_string(),
        ];
        let tenants = vec![Some(a.clone()), Some(b.clone())];
        let outcome = proc.process_batch_with_format_detailed_for_tenants(
            &batch,
            &tenants,
            &InputFormat::Json,
            None,
        );
        assert_eq!(outcome.results.len(), 2);
        assert_eq!(outcome.results[0][0].header.tenant_id.as_ref(), Some(&a));
        assert_eq!(outcome.results[1][0].header.tenant_id.as_ref(), Some(&b));
    }

    #[test]
    fn an_event_filter_stamps_every_expanded_event_with_the_line_tenant() {
        use rsigma_eval::TenantId;

        let proc = make_processor(
            r#"
title: Test Rule
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
        );
        let filter = |mut v: serde_json::Value| -> Vec<serde_json::Value> {
            if v.get("records").is_some_and(serde_json::Value::is_array)
                && let serde_json::Value::Array(records) = v["records"].take()
            {
                return records;
            }
            vec![v]
        };
        let a = TenantId::new("a").unwrap();
        let batch =
            vec![r#"{"records": [{"EventID": 1}, {"EventID": 1}, {"EventID": 1}]}"#.to_string()];
        let tenants = vec![Some(a.clone())];
        let outcome = proc.process_batch_with_format_detailed_for_tenants(
            &batch,
            &tenants,
            &InputFormat::Json,
            Some(&filter),
        );
        assert_eq!(outcome.results[0].len(), 3);
        assert!(
            outcome.results[0]
                .iter()
                .all(|r| r.header.tenant_id.as_ref() == Some(&a))
        );
    }

    const ABSENCE_RULES: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: mfa-rule
logsource:
    category: auth
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
id: login-without-mfa
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 60s
    condition: login-rule and not mfa-rule
"#;

    #[derive(Default)]
    struct CollectingMetrics {
        pending: std::sync::atomic::AtomicU64,
        fired: std::sync::atomic::AtomicU64,
        cancelled: std::sync::atomic::AtomicU64,
        matches: std::sync::atomic::AtomicU64,
        evicted: std::sync::atomic::AtomicU64,
        stalls: std::sync::atomic::AtomicU64,
        stalled_tenants: std::sync::atomic::AtomicU64,
        tenant_matches: Mutex<Vec<String>>,
        source_lag: Mutex<HashMap<String, f64>>,
        api_windows: std::sync::atomic::AtomicU64,
    }

    impl crate::metrics::MetricsHook for CollectingMetrics {
        fn on_parse_error(&self) {}
        fn on_events_processed(&self, _count: u64) {}
        fn on_detection_matches(&self, _count: u64) {}
        fn on_correlation_matches(&self, count: u64) {
            self.matches
                .fetch_add(count, std::sync::atomic::Ordering::SeqCst);
        }
        fn observe_processing_latency(&self, _seconds: f64) {}
        fn on_input_queue_depth_change(&self, _delta: i64) {}
        fn on_back_pressure(&self) {}
        fn observe_batch_size(&self, _size: u64) {}
        fn on_output_queue_depth_change(&self, _delta: i64) {}
        fn observe_pipeline_latency(&self, _seconds: f64) {}
        fn set_correlation_state_entries(&self, _count: u64) {}
        fn set_correlation_maintenance_windows(&self, origin: &'static str, count: u64) {
            if origin == "api" {
                self.api_windows
                    .store(count, std::sync::atomic::Ordering::SeqCst);
            }
        }
        fn set_correlation_absence_pending(&self, count: u64) {
            self.pending
                .store(count, std::sync::atomic::Ordering::SeqCst);
        }
        fn on_correlation_absence_fired(&self, count: u64) {
            self.fired
                .fetch_add(count, std::sync::atomic::Ordering::SeqCst);
        }
        fn on_correlation_absence_cancelled(&self, count: u64) {
            self.cancelled
                .fetch_add(count, std::sync::atomic::Ordering::SeqCst);
        }
        fn on_correlation_absence_evicted(&self, reason: &'static str, count: u64) {
            assert_eq!(reason, "global_cap");
            self.evicted
                .fetch_add(count, std::sync::atomic::Ordering::SeqCst);
        }
        fn on_input_stall(&self, count: u64) {
            self.stalls
                .fetch_add(count, std::sync::atomic::Ordering::SeqCst);
        }
        fn set_input_stalled_tenants(&self, count: u64) {
            self.stalled_tenants
                .store(count, std::sync::atomic::Ordering::SeqCst);
        }
        fn on_tenant_match(&self, tenant: &str) {
            self.tenant_matches.lock().push(tenant.to_string());
        }
        fn set_correlation_absence_source_lag(&self, source: &str, seconds: f64) {
            self.source_lag.lock().insert(source.to_string(), seconds);
        }
        fn remove_correlation_absence_source_lag(&self, source: &str) {
            self.source_lag.lock().remove(source);
        }
    }

    const SOURCE_LAG_RULES: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: mfa-rule
logsource:
    product: okta
    category: auth
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
id: login-without-mfa
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 60s
    condition: login-rule and not mfa-rule
rsigma.absence_max_lag: 10m
"#;

    #[test]
    fn source_lag_is_reported_on_the_tick_and_dropped_once_untracked() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(&rule_path, SOURCE_LAG_RULES).unwrap();
        let mut engine = RuntimeEngine::new(
            rule_path.clone(),
            vec![],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        let metrics = Arc::new(CollectingMetrics::default());
        let proc = LogProcessor::new(engine, Arc::clone(&metrics) as Arc<dyn MetricsHook>);

        let batch = vec![
            r#"{"@timestamp": 1000, "EventType": "mfa", "User": "bob"}"#.to_string(),
            r#"{"@timestamp": 1030, "EventType": "login", "User": "alice"}"#.to_string(),
        ];
        proc.process_batch_with_format(&batch, &InputFormat::Json, None);
        assert!(
            metrics.source_lag.lock().is_empty(),
            "batches skip the report"
        );

        proc.advance_idle_at(idle_now(), 1_030);
        assert_eq!(metrics.source_lag.lock().get("okta/auth/"), Some(&30.0));

        std::fs::write(&rule_path, ABSENCE_RULES).unwrap();
        proc.reload_rules().unwrap();
        proc.advance_idle_at(idle_now(), 1_030);
        assert!(metrics.source_lag.lock().is_empty());
    }

    fn make_processor_with_metrics(
        rules_yaml: &str,
        metrics: Arc<CollectingMetrics>,
    ) -> LogProcessor {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(&rule_path, rules_yaml).unwrap();
        let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        std::mem::forget(dir);
        LogProcessor::new(engine, metrics)
    }

    fn api_window(id: &str) -> rsigma_eval::MaintenanceWindow {
        rsigma_eval::MaintenanceWindow {
            id: id.into(),
            tenant: None,
            rules: vec!["Login without MFA".into()],
            group: Vec::new(),
            starts_at: Some(0),
            ends_at: Some(10),
            schedule: None,
            comment: None,
            created_by: None,
            origin: rsigma_eval::MaintenanceOrigin::Api,
        }
    }

    #[test]
    fn maintenance_writes_admit_under_the_lock_and_update_the_gauge() {
        #[derive(Debug, PartialEq)]
        enum Refused {
            Full,
            Invalid(rsigma_eval::MaintenanceError),
        }
        impl From<rsigma_eval::MaintenanceError> for Refused {
            fn from(error: rsigma_eval::MaintenanceError) -> Self {
                Self::Invalid(error)
            }
        }
        let gauge = |metrics: &CollectingMetrics| {
            metrics
                .api_windows
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        let metrics = Arc::new(CollectingMetrics::default());
        let proc = make_processor_with_metrics(ABSENCE_RULES, metrics.clone());
        let at_most_one = |loaded: &[rsigma_eval::MaintenanceWindow]| {
            if loaded.is_empty() {
                Ok(())
            } else {
                Err(Refused::Full)
            }
        };
        proc.add_maintenance_window(api_window("a"), at_most_one)
            .unwrap();
        assert_eq!(gauge(&metrics), 1);
        assert_eq!(
            proc.add_maintenance_window(api_window("b"), at_most_one),
            Err(Refused::Full)
        );
        assert_eq!(proc.maintenance_windows().len(), 1);
        assert!(proc.remove_maintenance_window(None, "a"));
        assert_eq!(gauge(&metrics), 0);

        let detection = make_processor(DETECTION_ONLY);
        assert_eq!(
            detection.add_maintenance_window(api_window("a"), |_| Ok::<(), Refused>(())),
            Err(Refused::Invalid(
                rsigma_eval::MaintenanceError::NoCorrelations
            ))
        );
    }

    fn login_batch(ts: i64) -> Vec<String> {
        vec![format!(
            r#"{{"@timestamp": {ts}, "EventType": "login", "User": "alice"}}"#
        )]
    }

    #[test]
    fn idle_advance_fires_an_absence_deadline() {
        let proc = make_processor(ABSENCE_RULES);
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let now = Instant::now();

        let early = proc.advance_idle_at(now + std::time::Duration::from_secs(60), 1_060);
        assert!(early.is_empty(), "not strictly past fire_at");
        let fired = proc.advance_idle_at(now + std::time::Duration::from_secs(61), 1_061);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].header.rule_title, "Login without MFA");
    }

    /// Feed a batch stamped at the obligation's own time every 500 ms of
    /// shifted time, with a tick every second, and return the shifted second
    /// at which the absence fired.
    fn stale_batches_fire_at(proc: &LogProcessor, timespan: u64) -> Option<u64> {
        let stale =
            vec![r#"{"@timestamp": 1000, "EventType": "other", "User": "bob"}"#.to_string()];
        for half_second in 1..=(6 * timespan) {
            IDLE_CLOCK_SHIFT.with(|s| s.set(std::time::Duration::from_millis(half_second * 500)));
            proc.process_batch_with_format(&stale, &InputFormat::Json, None);
            if half_second % 2 == 0 && !proc.advance_idle().is_empty() {
                IDLE_CLOCK_SHIFT.with(|s| s.set(std::time::Duration::ZERO));
                return Some(half_second / 2);
            }
        }
        IDLE_CLOCK_SHIFT.with(|s| s.set(std::time::Duration::ZERO));
        None
    }

    #[test]
    fn stale_batches_do_not_freeze_absence() {
        let proc = make_processor(ABSENCE_RULES);
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let fired = stale_batches_fire_at(&proc, 60);
        assert!(
            fired.is_some_and(|second| second <= 62),
            "fired at {fired:?}, deadline passes 61s after the login"
        );
    }

    #[test]
    fn stale_timestamped_batches_do_not_demote_a_wall_clock_tenant() {
        let proc = make_processor(ABSENCE_RULES);
        let login = vec![r#"{"EventType": "login", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&login, &InputFormat::Json, None);
        let wall = chrono::Utc::now().timestamp();
        let stale =
            vec![r#"{"@timestamp": 1000, "EventType": "other", "User": "bob"}"#.to_string()];
        proc.process_batch_with_format(&stale, &InputFormat::Json, None);
        let fired = proc.advance_idle_at(idle_now(), wall + 61);
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn a_busy_tenant_is_not_advanced_past_its_event_time() {
        let proc = make_processor(ABSENCE_RULES);
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        proc.process_batch_with_format(&login_batch(1005), &InputFormat::Json, None);
        let now = Instant::now();
        let fired = proc.advance_idle_at(now + std::time::Duration::from_secs(1), 2_000);
        assert!(fired.is_empty());
        let snapshot = proc.engine_snapshot();
        let engine = snapshot.read();
        assert_eq!(engine.clock(None), Some(1006));
    }

    #[test]
    fn a_fallback_only_tenant_advances_to_the_wall_clock() {
        let proc = make_processor(ABSENCE_RULES);
        let batch = vec![r#"{"EventType": "login", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&batch, &InputFormat::Json, None);
        let wall = chrono::Utc::now().timestamp() + 61;
        let fired = proc.advance_idle_at(Instant::now(), wall);
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn ticks_closer_than_a_second_still_advance_the_clock() {
        let proc = make_processor(ABSENCE_RULES);
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let now = Instant::now();
        let mut fired = Vec::new();
        for tick in 1..=110 {
            let at = now + std::time::Duration::from_millis(tick * 600);
            fired.extend(proc.advance_idle_at(at, 0));
        }
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn steady_events_without_timestamps_do_not_hold_the_clock_back() {
        let proc = make_processor(ABSENCE_RULES);
        let login = vec![r#"{"EventType": "login", "User": "alice"}"#.to_string()];
        let other = vec![r#"{"EventType": "other", "User": "bob"}"#.to_string()];
        proc.process_batch_with_format(&login, &InputFormat::Json, None);
        let wall = chrono::Utc::now().timestamp();
        assert!(proc.advance_idle_at(Instant::now(), wall).is_empty());
        proc.process_batch_with_format(&other, &InputFormat::Json, None);
        let fired = proc.advance_idle_at(Instant::now(), wall + 61);
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn restoring_state_does_not_count_downtime() {
        let source = make_processor(ABSENCE_RULES);
        source.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let snapshot = source.export_state().unwrap();

        let restored = make_processor(ABSENCE_RULES);
        restored.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let aged = Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(restored.import_state(&snapshot));
        let now = Instant::now();
        let fired = restored.advance_idle_at(now, 10_000);
        assert!(
            fired.is_empty(),
            "the clock must stay at the restored value"
        );
        let fired = restored.advance_idle_at(aged + std::time::Duration::from_secs(61), 10_061);
        assert!(
            fired.is_empty(),
            "the reference taken before the restore must be replaced"
        );
        let fired = restored.advance_idle_at(now + std::time::Duration::from_secs(61), 10_061);
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn a_reload_restarts_the_idle_reference() {
        let proc = make_processor(ABSENCE_RULES);
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let aged = Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(20));
        proc.reload_rules().unwrap();
        let reloaded = Instant::now();
        assert!(
            proc.advance_idle_at(aged + std::time::Duration::from_secs(61), 0)
                .is_empty()
        );
        let fired = proc.advance_idle_at(reloaded + std::time::Duration::from_secs(61), 0);
        assert_eq!(fired.len(), 1);
    }

    fn fallback_login() -> Vec<String> {
        vec![r#"{"EventType": "login", "User": "alice"}"#.to_string()]
    }

    fn fallback_noise() -> Vec<String> {
        vec![r#"{"EventType": "other", "User": "bob"}"#.to_string()]
    }

    /// Busy fallback batches, each followed by a tick less than a second after
    /// the batch, then report whether the obligation fired at `wall`.
    fn busy_fallback_ticks_fire(proc: &LogProcessor, wall: i64) -> usize {
        let mut fired = 0;
        for _ in 0..3 {
            proc.process_batch_with_format(&fallback_noise(), &InputFormat::Json, None);
            fired += proc.advance_idle_at(Instant::now(), wall).len();
        }
        fired
    }

    #[test]
    fn a_restored_fallback_tenant_keeps_following_the_wall_clock() {
        let source = make_processor(ABSENCE_RULES);
        source.process_batch_with_format(&fallback_login(), &InputFormat::Json, None);
        let wall = chrono::Utc::now().timestamp();
        assert!(source.advance_idle_at(Instant::now(), wall).is_empty());
        let snapshot = source.export_state().unwrap();

        let restored = make_processor(ABSENCE_RULES);
        assert!(restored.import_state(&snapshot));
        assert_eq!(busy_fallback_ticks_fire(&restored, wall + 61), 1);
    }

    #[test]
    fn a_fallback_tenant_keeps_following_the_wall_clock_across_a_reload() {
        let proc = make_processor(ABSENCE_RULES);
        proc.process_batch_with_format(&fallback_login(), &InputFormat::Json, None);
        let wall = chrono::Utc::now().timestamp();
        assert!(proc.advance_idle_at(Instant::now(), wall).is_empty());
        proc.reload_rules().unwrap();
        assert_eq!(busy_fallback_ticks_fire(&proc, wall + 61), 1);
    }

    #[test]
    fn swapping_in_an_engine_without_absence_rules_clears_the_pending_gauge() {
        let metrics = Arc::new(CollectingMetrics::default());
        let proc = make_processor_with_metrics(ABSENCE_RULES, metrics.clone());
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        assert_eq!(metrics.pending.load(std::sync::atomic::Ordering::SeqCst), 1);

        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("plain.yml");
        std::fs::write(&rule_path, ABSENCE_RULES.split("---").next().unwrap()).unwrap();
        let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        proc.swap_engine(engine);
        assert_eq!(metrics.pending.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn idle_results_count_toward_tenant_matches() {
        let metrics = Arc::new(CollectingMetrics::default());
        let proc = make_processor_with_metrics(ABSENCE_RULES, metrics.clone());
        let acme = TenantId::new("acme").unwrap();
        proc.set_tenant_allowlist(vec![acme.clone()]);
        proc.process_batch_with_format_detailed_for_tenants(
            &login_batch(1000),
            &[Some(acme.clone())],
            &InputFormat::Json,
            None,
        );
        metrics.tenant_matches.lock().clear();
        let now = Instant::now();
        let fired = proc.advance_idle_at(now + std::time::Duration::from_secs(61), 0);
        assert_eq!(fired.len(), 1);
        assert_eq!(*metrics.tenant_matches.lock(), ["acme"]);
    }

    #[test]
    fn absence_cap_evictions_land_on_the_hook() {
        let mut rules = String::new();
        for (id, action) in [("a", "a"), ("b", "b"), ("c", "c"), ("d", "d")] {
            rules.push_str(&format!(
                "title: {id}\nid: {id}\nlogsource:\n    category: test\ndetection:\n    selection:\n        Action: {action}\n    condition: selection\n---\n"
            ));
        }
        rules.push_str(
            "title: Slow\ncorrelation:\n    type: temporal\n    rules: [a, b]\n    group-by: [User]\n    timespan: 1h\n    condition: a and not b\n---\n\
             title: Fast\ncorrelation:\n    type: temporal\n    rules: [c, d]\n    group-by: [User]\n    timespan: 60s\n    condition: c and not d\n",
        );
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rules.yml");
        std::fs::write(&rule_path, rules).unwrap();
        let config = CorrelationConfig {
            max_absence_entries: 1,
            ..CorrelationConfig::default()
        };
        let mut engine = RuntimeEngine::new(rule_path, vec![], config, false);
        engine.load_rules().unwrap();
        let metrics = Arc::new(CollectingMetrics::default());
        let proc = LogProcessor::new(engine, metrics.clone());
        let lines = [
            r#"{"@timestamp": 1000, "Action": "a", "User": "alice"}"#.to_string(),
            r#"{"@timestamp": 1000, "Action": "c", "User": "bob"}"#.to_string(),
        ];
        proc.process_batch_with_format(&lines, &InputFormat::Json, None);
        assert_eq!(metrics.evicted.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(metrics.pending.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn absence_metrics_land_on_the_hook() {
        let metrics = Arc::new(CollectingMetrics::default());
        let proc = make_processor_with_metrics(ABSENCE_RULES, metrics.clone());
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        assert_eq!(metrics.pending.load(std::sync::atomic::Ordering::SeqCst), 1);
        let now = Instant::now();
        let _ = proc.advance_idle_at(now + std::time::Duration::from_secs(61), 1_061);
        assert_eq!(metrics.fired.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(metrics.matches.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(metrics.pending.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    const DETECTION_ONLY: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
"#;

    const DEADMAN_RULES: &str = r#"
title: Heartbeat
id: heartbeat-rule
logsource:
    category: auth
detection:
    selection:
        EventType: heartbeat
    condition: selection
---
title: Stopped
id: stopped
correlation:
    type: temporal
    rules: [heartbeat-rule]
    group-by: [User]
    timespan: 20s
    condition: not heartbeat-rule
"#;

    fn is_stall(results: &[EvaluationResult], status: AbsenceStatus) -> usize {
        results
            .iter()
            .filter(|r| {
                r.header.rule_title == "Input stalled"
                    && r.as_correlation()
                        .and_then(|c| c.absence.as_ref())
                        .and_then(|a| a.status)
                        == Some(status)
            })
            .count()
    }

    #[test]
    fn a_detection_only_processor_stalls_and_resumes() {
        let proc = make_processor(DETECTION_ONLY);
        proc.set_watched_tenants(vec![None]);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let now = idle_now();
        let stalled = proc.advance_idle_at(now + std::time::Duration::from_secs(11), 1_000);
        assert_eq!(is_stall(&stalled, AbsenceStatus::Stalled), 1);

        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let resumed = proc.advance_idle_at(now + std::time::Duration::from_secs(12), 1_001);
        assert_eq!(is_stall(&resumed, AbsenceStatus::Resumed), 1);
        let window = |results: &[EvaluationResult]| {
            let absence = results[0]
                .as_correlation()
                .unwrap()
                .absence
                .clone()
                .unwrap();
            (absence.window_start, absence.deadline)
        };
        assert_eq!(
            window(&resumed),
            window(&stalled),
            "the resume carries the stall's window, so it resolves the stall alert"
        );
    }

    #[test]
    fn a_configured_tenant_stalls_exactly_once() {
        let proc = make_processor(DETECTION_ONLY);
        let tenant = TenantId::new("acme").unwrap();
        proc.set_watched_tenants(vec![Some(tenant)]);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let now = idle_now();
        let first = proc.advance_idle_at(now + std::time::Duration::from_secs(11), 1_000);
        assert_eq!(is_stall(&first, AbsenceStatus::Stalled), 1);
        let second = proc.advance_idle_at(now + std::time::Duration::from_secs(20), 1_009);
        assert_eq!(is_stall(&second, AbsenceStatus::Stalled), 0);
    }

    #[test]
    fn the_absence_clock_stops_at_the_stall_limit() {
        let proc = make_processor(ABSENCE_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let now = idle_now();
        let late = proc.advance_idle_at(now + std::time::Duration::from_secs(61), 1_061);
        assert!(
            !late
                .iter()
                .any(|r| r.header.rule_title == "Login without MFA"),
            "the clock stopped at 1010, before the 1060 deadline"
        );
        let later = proc.advance_idle_at(now + std::time::Duration::from_secs(120), 1_120);
        assert!(
            !later
                .iter()
                .any(|r| r.header.rule_title == "Login without MFA")
        );
        assert_eq!(proc.engine_snapshot().read().clock(None), Some(1010));
    }

    #[test]
    fn a_deadman_does_not_fire_during_a_whole_tenant_silence() {
        let proc = make_processor(DEADMAN_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let heartbeat =
            vec![r#"{"@timestamp": 1000, "EventType": "heartbeat", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&heartbeat, &InputFormat::Json, None);
        let now = idle_now();
        let fired = proc.advance_idle_at(now + std::time::Duration::from_secs(60), 1_060);
        assert!(!fired.iter().any(|r| r.header.rule_title == "Stopped"));
        assert_eq!(is_stall(&fired, AbsenceStatus::Stalled), 1);
    }

    #[test]
    fn a_reload_during_a_stall_grants_no_idle_time() {
        let proc = make_processor(DEADMAN_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let heartbeat =
            vec![r#"{"@timestamp": 1000, "EventType": "heartbeat", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&heartbeat, &InputFormat::Json, None);
        let now = idle_now();
        let stalled = proc.advance_idle_at(now + std::time::Duration::from_secs(60), 1_060);
        assert_eq!(is_stall(&stalled, AbsenceStatus::Stalled), 1);

        proc.reload_rules().unwrap();
        let after = proc.advance_idle_at(now + std::time::Duration::from_secs(120), 1_120);
        assert!(!after.iter().any(|r| r.header.rule_title == "Stopped"));
        assert_eq!(proc.engine_snapshot().read().clock(None), Some(1010));
    }

    #[test]
    fn a_reload_before_the_stall_cannot_stretch_the_clock_past_the_limit() {
        let proc = make_processor(DEADMAN_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let heartbeat =
            vec![r#"{"@timestamp": 1000, "EventType": "heartbeat", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&heartbeat, &InputFormat::Json, None);
        let now = idle_now();
        proc.advance_idle_at(now + std::time::Duration::from_secs(5), 1_005);
        IDLE_CLOCK_SHIFT.with(|s| s.set(std::time::Duration::from_secs(5)));
        proc.reload_rules().unwrap();
        IDLE_CLOCK_SHIFT.with(|s| s.set(std::time::Duration::ZERO));

        let stalled = proc.advance_idle_at(now + std::time::Duration::from_secs(10), 1_010);
        assert_eq!(is_stall(&stalled, AbsenceStatus::Stalled), 1);
        proc.advance_idle_at(now + std::time::Duration::from_secs(60), 1_060);
        let clock = proc.engine_snapshot().read().clock(None).unwrap();
        assert!(clock <= 1010, "the clock passed the stall limit: {clock}");
    }

    #[test]
    fn a_restart_during_a_stall_grants_no_idle_time() {
        let proc = make_processor(DEADMAN_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let heartbeat =
            vec![r#"{"@timestamp": 1000, "EventType": "heartbeat", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&heartbeat, &InputFormat::Json, None);
        let now = idle_now();
        proc.advance_idle_at(now + std::time::Duration::from_secs(60), 1_060);
        let state = proc.export_state().unwrap();
        let stalls = proc.stalls();

        let restarted = make_processor(DEADMAN_RULES);
        restarted.set_stall_after(Some(std::time::Duration::from_secs(10)));
        restarted.restore_stalls(stalls);
        assert!(restarted.import_state(&state));
        let now = idle_now();
        let after = restarted.advance_idle_at(now + std::time::Duration::from_secs(60), 1_120);
        assert!(!after.iter().any(|r| r.header.rule_title == "Stopped"));
        assert_eq!(restarted.engine_snapshot().read().clock(None), Some(1010));

        let resumed =
            vec![r#"{"@timestamp": 1011, "EventType": "other", "User": "bob"}"#.to_string()];
        restarted.process_batch_with_format(&resumed, &InputFormat::Json, None);
        let fired = restarted.advance_idle_at(now + std::time::Duration::from_secs(80), 1_140);
        assert!(
            fired.iter().any(|r| r.header.rule_title == "Stopped"),
            "input resumed, so the clock moves again and the overdue deadman fires"
        );
    }

    #[test]
    fn an_entity_already_overdue_still_fires_its_deadman() {
        let proc = make_processor(DEADMAN_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let heartbeat =
            vec![r#"{"@timestamp": 1000, "EventType": "heartbeat", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&heartbeat, &InputFormat::Json, None);
        let other =
            vec![r#"{"@timestamp": 1015, "EventType": "other", "User": "bob"}"#.to_string()];
        proc.process_batch_with_format(&other, &InputFormat::Json, None);
        let now = idle_now();
        let fired = proc.advance_idle_at(now + std::time::Duration::from_secs(11), 1_041);
        assert!(fired.iter().any(|r| r.header.rule_title == "Stopped"));
    }

    #[test]
    fn a_stuck_replayer_is_not_stalled_but_its_absence_clock_is_capped() {
        let proc = make_processor(ABSENCE_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        let stale =
            vec![r#"{"@timestamp": 1000, "EventType": "other", "User": "bob"}"#.to_string()];
        let mut stalled = 0;
        let mut fired = 0;
        for second in 1..=120 {
            IDLE_CLOCK_SHIFT.with(|s| {
                s.set(std::time::Duration::from_secs(second));
            });
            proc.process_batch_with_format(&stale, &InputFormat::Json, None);
            let results = proc.advance_idle();
            stalled += is_stall(&results, AbsenceStatus::Stalled);
            fired += results
                .iter()
                .filter(|r| r.header.rule_title == "Login without MFA")
                .count();
        }
        IDLE_CLOCK_SHIFT.with(|s| s.set(std::time::Duration::ZERO));
        assert_eq!(stalled, 0);
        assert_eq!(fired, 0, "stale input never moves the clock past the cap");
        assert_eq!(proc.engine_snapshot().read().clock(None), Some(1010));
    }

    #[test]
    fn restored_stalls_do_not_emit_a_second_stall_result() {
        let proc = make_processor(DETECTION_ONLY);
        proc.set_watched_tenants(vec![None]);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let now = idle_now();
        let first = proc.advance_idle_at(now + std::time::Duration::from_secs(11), 1_000);
        assert_eq!(is_stall(&first, AbsenceStatus::Stalled), 1);
        let records = proc.stalls();

        let restarted = make_processor(DETECTION_ONLY);
        restarted.set_watched_tenants(vec![None]);
        restarted.set_stall_after(Some(std::time::Duration::from_secs(10)));
        restarted.restore_stalls(records);
        let now = idle_now();
        let second = restarted.advance_idle_at(now + std::time::Duration::from_secs(20), 1_009);
        assert_eq!(is_stall(&second, AbsenceStatus::Stalled), 0);
    }

    #[test]
    fn a_wall_clock_tenant_advances_up_to_the_limit_past_its_last_batch() {
        let proc = make_processor(ABSENCE_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let untimed = vec![r#"{"EventType": "login", "User": "alice"}"#.to_string()];
        proc.process_batch_with_format(&untimed, &InputFormat::Json, None);
        if let Some(reference) = proc.idle.lock().get_mut(&None) {
            reference.wall_base -= 100;
        }
        proc.process_batch_with_format(&untimed, &InputFormat::Json, None);
        let wall = Utc::now().timestamp();
        proc.advance_idle_at(idle_now(), wall + 5);
        let clock = proc.engine_snapshot().read().clock(None).unwrap();
        assert!(
            clock >= wall + 5,
            "the second batch restarts the wall reference: {clock} < {}",
            wall + 5
        );
    }

    #[test]
    fn restored_stalls_are_dropped_without_a_stall_limit() {
        let proc = make_processor(DETECTION_ONLY);
        proc.restore_stalls(vec![StallRecord {
            tenant: None,
            window_start: 1000,
            deadline: 1010,
            stalled_since: 1010,
        }]);
        assert!(proc.stalls().is_empty());
    }

    #[test]
    fn the_input_watch_drops_unconfigured_tenants_past_its_cap() {
        let proc = make_processor(DETECTION_ONLY);
        let keep = Some(TenantId::new("keep").unwrap());
        let old = Some(TenantId::new("old").unwrap());
        proc.set_watched_tenants(vec![keep.clone()]);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let engine_guard = proc.engine_snapshot();
        proc.note_batch(&engine_guard.read(), std::slice::from_ref(&old));
        let now = idle_now();
        proc.advance_idle_at(now + std::time::Duration::from_secs(11), 1_000);
        assert_eq!(proc.stalls().len(), 2);

        let fresh: Vec<Option<TenantId>> = (0..MAX_INPUT_WATCHES)
            .map(|i| Some(TenantId::new(&format!("t{i}")).unwrap()))
            .collect();
        proc.note_batch(&engine_guard.read(), &fresh);
        let watch = proc.input_watch.lock();
        assert_eq!(watch.len(), MAX_INPUT_WATCHES);
        assert!(
            watch.contains_key(&keep),
            "a configured tenant is never dropped"
        );
        assert!(!watch.contains_key(&old), "the longest stalled goes first");
    }

    const REORDERED_COUNT: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: Any login
correlation:
    type: event_count
    rules: [login-rule]
    group-by: [User]
    timespan: 60s
    condition:
        gte: 1
"#;

    #[test]
    fn idle_time_releases_held_events_without_absence_correlations() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yml");
        std::fs::write(&rule_path, REORDERED_COUNT).unwrap();
        let config = CorrelationConfig {
            reorder_window: 10,
            ..CorrelationConfig::default()
        };
        let mut engine = RuntimeEngine::new(rule_path, vec![], config, false);
        engine.load_rules().unwrap();
        let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
        assert!(proc.advances_when_idle());

        let outcome = proc.process_batch_with_format(&login_batch(1000), &InputFormat::Json, None);
        assert!(
            !outcome
                .iter()
                .flatten()
                .any(|r| r.header.rule_title == "Any login")
        );
        assert_eq!(proc.engine_snapshot().read().reorder_held(), 1);

        let now = idle_now();
        let early = proc.advance_idle_at(now + std::time::Duration::from_secs(5), 1_005);
        assert!(early.is_empty());
        let released = proc.advance_idle_at(now + std::time::Duration::from_secs(11), 1_011);
        assert!(released.iter().any(|r| r.header.rule_title == "Any login"));
        assert_eq!(proc.engine_snapshot().read().reorder_held(), 0);
    }

    #[test]
    fn stall_metrics_land_on_a_collecting_hook() {
        let metrics = Arc::new(CollectingMetrics::default());
        let proc = make_processor_with_metrics(DETECTION_ONLY, Arc::clone(&metrics));
        proc.set_watched_tenants(vec![None]);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let now = idle_now();
        proc.advance_idle_at(now + std::time::Duration::from_secs(11), 1_000);
        assert_eq!(metrics.stalls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            metrics
                .stalled_tenants
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn a_single_silent_entity_among_live_ones_still_fires_its_deadman() {
        let proc = make_processor(DEADMAN_RULES);
        proc.set_stall_after(Some(std::time::Duration::from_secs(10)));
        let heartbeats = vec![
            r#"{"@timestamp": 1000, "EventType": "heartbeat", "User": "alice"}"#.to_string(),
            r#"{"@timestamp": 1000, "EventType": "heartbeat", "User": "bob"}"#.to_string(),
        ];
        proc.process_batch_with_format(&heartbeats, &InputFormat::Json, None);
        let bob = vec![
            r#"{"@timestamp": 1020, "EventType": "heartbeat", "User": "bob"}"#.to_string(),
            r#"{"@timestamp": 1021, "EventType": "heartbeat", "User": "bob"}"#.to_string(),
        ];
        let outcome = proc.process_batch_with_format(&bob, &InputFormat::Json, None);
        let stopped: Vec<&EvaluationResult> = outcome
            .iter()
            .flatten()
            .filter(|r| r.header.rule_title == "Stopped")
            .collect();
        assert_eq!(stopped.len(), 1);
        assert!(
            stopped[0]
                .as_correlation()
                .unwrap()
                .group_key
                .contains(&("User".to_string(), "alice".to_string()))
        );
    }
}
