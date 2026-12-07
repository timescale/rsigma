use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rsigma_eval::event::Event;
use rsigma_eval::pipeline::sources::DynamicSource;
use rsigma_eval::{
    AbsenceCounters, CorrelationConfig, CorrelationCounters, CorrelationEngine,
    CorrelationSnapshot, CorrelationStateSnapshot, Engine, LogSourceExtractor, LogSourceKey,
    MaintenanceError, MaintenanceOrigin, MaintenanceWindow, MatchDetailLevel, Pipeline,
    ProcessResult, RoutingPlan, RuleFieldSet, RuleMetadataLookup, RulesetEngines, RulesetStats,
    RulesetUnit, SchemaClassifier, SchemaPruning, SchemaRouter, TenantId, UnitEngine,
    parse_pipeline_file,
};
use rsigma_parser::SigmaCollection;
use rsigma_parser::ruleset::{ResolveOptions, resolve_ruleset};

use crate::ruleset::{RuleSource, RulesetBinding, load_pipelines as load_ruleset_pipelines};
use crate::sources::{self, SourceResolver, TemplateExpander};

/// How `load_rules` obtains dynamic source values.
///
/// A full reload fetches every source. A rebuild triggered by a source
/// change reads the cache and fetches only sources that have no cached value
/// and no value in the running rules, so the rebuild does not poll every
/// source again (see [`sources::resolve_all_cache_first_with_previous`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceFetch {
    /// Fetch every source.
    #[default]
    Fresh,
    /// Use cached values, then the running rules' values for optional
    /// sources, fetching only what neither holds.
    CacheFirst,
}

/// Wraps a CorrelationEngine (or a plain Engine) and provides the interface
/// the runtime needs: process events, reload rules, and query state.
pub struct RuntimeEngine {
    engine: EngineVariant,
    /// The pipelines as configured, with their `${source.*}` references.
    configured_pipelines: Vec<Pipeline>,
    /// The configured pipelines with their source references expanded.
    pipelines: Vec<Pipeline>,
    pipeline_paths: Vec<PathBuf>,
    rules_path: std::path::PathBuf,
    corr_config: CorrelationConfig,
    include_event: bool,
    source_resolver: Option<Arc<dyn SourceResolver>>,
    /// How the next `load_rules` resolves dynamic sources. Full reloads use
    /// [`SourceFetch::Fresh`]. A cache-first rebuild sets
    /// [`SourceFetch::CacheFirst`] for that load only.
    source_fetch: SourceFetch,
    /// The source values the loaded pipelines were expanded with. A
    /// cache-first rebuild keeps these for optional sources that have no
    /// cached value.
    resolved_sources: Arc<std::collections::HashMap<String, serde_json::Value>>,
    /// Values pinned by a source rebuild. A cache-first load uses these in
    /// place of the cache and the running rules' values.
    pinned_sources: Arc<std::collections::HashMap<String, serde_json::Value>>,
    /// External dynamic source declarations (loaded via `--source`). Pipelines
    /// reference these with `${source.<id>}`; the declarations themselves no
    /// longer live inside pipeline files. Resolved and expanded into the
    /// pipelines on every `load_rules()`.
    external_sources: Vec<DynamicSource>,
    allow_remote_include: bool,
    /// Refuse to load a rule set in which any document failed to parse.
    strict_rules: bool,
    /// What a load does with rules that have runtime placeholders.
    runtime_placeholders: RuntimePlaceholderPolicy,
    runtime_placeholder_budget: u64,
    /// Rules with runtime placeholders in the last successful load.
    runtime_placeholder_rules: usize,
    /// Follow links in rule directories that resolve outside the directory.
    follow_external_links: bool,
    /// Parse errors in the rule set loaded by the last successful
    /// `load_rules()`.
    parse_errors: usize,
    /// Opt-in bloom-filter pre-filtering of positive substring matchers.
    /// Forwarded to the inner detection engine on every rule reload.
    bloom_prefilter: bool,
    /// Optional override for the bloom memory budget in bytes. `None`
    /// means use the eval crate default.
    bloom_max_bytes: Option<usize>,
    /// Match-detail verbosity forwarded to the inner detection engine on
    /// every rule reload. `Off` by default (historical wire shape).
    match_detail: MatchDetailLevel,
    /// Opt-in cross-rule Aho-Corasick pre-filter. Forwarded to the inner
    /// detection engine on every rule reload. Available behind the
    /// `daachorse-index` Cargo feature.
    #[cfg(feature = "daachorse-index")]
    cross_rule_ac: bool,
    /// Post-pipeline rule field set, refreshed at the end of every
    /// `load_rules()`. Wrapped in `ArcSwap` so readers (e.g. the daemon's
    /// `/api/v1/fields/*` endpoints) can snapshot a stable view without
    /// blocking the hot path during a reload.
    rule_field_set: Arc<ArcSwap<RuleFieldSet>>,
    /// The identity each loaded detection and correlation rule carries on
    /// its results (its id, or its title when it has none), with the tenants
    /// it evaluates, refreshed on every `load_rules()`.
    rule_identities: Arc<RuleIdentities>,
    /// Optional schema-routing spec. When set, `load_rules` builds a
    /// [`SchemaRouter`] (one detection engine per pipeline-set plus a shared
    /// correlation store) instead of a single engine, and rebuilds it on
    /// hot-reload from the same spec.
    routing: Option<RoutingSpec>,
    /// Opt-in conflict-based logsource extractor. Forwarded to the inner
    /// detection engine(s) on every rule reload and carried across hot-reload.
    logsource_extractor: Option<LogSourceExtractor>,
    /// Where the engine loads rules from: one path or named rulesets.
    rule_source: RuleSource,
    /// Classifier for `when` schema bindings in ruleset mode.
    ruleset_classifier: Option<Arc<SchemaClassifier>>,
}

/// Everything needed to (re)build a [`SchemaRouter`] on rule load. Pipeline
/// sets are pre-resolved by the caller (builtin names + files), index-aligned
/// with `plan.pipeline_sets()`.
#[derive(Clone)]
pub struct RoutingSpec {
    pub classifier: SchemaClassifier,
    pub plan: RoutingPlan,
    pub pipeline_sets: Vec<Vec<Pipeline>>,
    /// Opt-in, gated per-schema rule partitioning: compile each platform-locked
    /// per-schema engine with only the rules whose product can apply.
    pub partition_rules: bool,
}

enum EngineVariant {
    DetectionOnly(Box<Engine>),
    WithCorrelations(Box<CorrelationEngine>),
    Routed(Box<SchemaRouter>),
    Rulesets(Box<RulesetEngines>),
}

/// Summary statistics about the loaded engine state.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct EngineStats {
    pub detection_rules: usize,
    pub correlation_rules: usize,
    pub state_entries: usize,
    /// Rule documents that failed to parse and were left out of the
    /// loaded rule set.
    pub parse_errors: usize,
    /// Loaded rules that fill `expand` placeholders from event fields at
    /// match time.
    pub runtime_placeholder_rules: usize,
}

/// What a rule load does with rules that fill `expand` placeholders from
/// event fields at match time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RuntimePlaceholderPolicy {
    /// Load them silently.
    Allow,
    /// Load them and log one warning per rule on every load.
    #[default]
    Warn,
    /// Refuse the load, as for a rule that fails to compile.
    Reject,
}

impl std::str::FromStr for RuntimePlaceholderPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" => Ok(Self::Allow),
            "warn" => Ok(Self::Warn),
            "reject" => Ok(Self::Reject),
            other => Err(format!(
                "invalid runtime placeholder policy '{other}' (expected allow, warn, or reject)"
            )),
        }
    }
}

impl std::fmt::Display for RuntimePlaceholderPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Reject => "reject",
        })
    }
}

impl RuntimeEngine {
    pub fn new(
        rules_path: std::path::PathBuf,
        pipelines: Vec<Pipeline>,
        corr_config: CorrelationConfig,
        include_event: bool,
    ) -> Self {
        RuntimeEngine {
            engine: EngineVariant::DetectionOnly(Box::new(Engine::new())),
            configured_pipelines: pipelines.clone(),
            pipelines,
            pipeline_paths: Vec::new(),
            rules_path: rules_path.clone(),
            corr_config,
            include_event,
            source_resolver: None,
            source_fetch: SourceFetch::Fresh,
            resolved_sources: Arc::default(),
            pinned_sources: Arc::default(),
            external_sources: Vec::new(),
            allow_remote_include: false,
            strict_rules: false,
            runtime_placeholders: RuntimePlaceholderPolicy::default(),
            runtime_placeholder_budget: rsigma_eval::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET,
            runtime_placeholder_rules: 0,
            follow_external_links: false,
            parse_errors: 0,
            bloom_prefilter: false,
            bloom_max_bytes: None,
            match_detail: MatchDetailLevel::Off,
            #[cfg(feature = "daachorse-index")]
            cross_rule_ac: false,
            rule_field_set: Arc::new(ArcSwap::from_pointee(RuleFieldSet::default())),
            rule_identities: Arc::default(),
            routing: None,
            logsource_extractor: None,
            rule_source: RuleSource::Path(rules_path.clone()),
            ruleset_classifier: None,
        }
    }

    /// Build an engine that loads several named rulesets.
    pub fn with_rulesets(
        bindings: Vec<RulesetBinding>,
        corr_config: CorrelationConfig,
        include_event: bool,
    ) -> Self {
        let mut engine = Self::new(PathBuf::new(), Vec::new(), corr_config, include_event);
        engine.rule_source = RuleSource::Rulesets(bindings);
        engine
    }

    /// Where this engine loads its rules from.
    pub fn rule_source(&self) -> &RuleSource {
        &self.rule_source
    }

    /// Set the schema classifier used by `when` bindings in ruleset mode.
    pub fn set_ruleset_classifier(&mut self, classifier: Option<Arc<SchemaClassifier>>) {
        self.ruleset_classifier = classifier;
    }

    /// The schema classifier used by `when` bindings, if one is configured.
    pub fn ruleset_classifier(&self) -> Option<Arc<SchemaClassifier>> {
        self.ruleset_classifier.clone()
    }

    /// Events refused by each ruleset's `when` binding since the previous
    /// call, draining the counters.
    pub fn take_ruleset_skipped(&self) -> Vec<(Arc<str>, u64)> {
        match &self.engine {
            EngineVariant::Rulesets(engines) => engines.take_skipped(),
            _ => Vec::new(),
        }
    }

    /// Per-ruleset loaded rule counts and schema bindings.
    pub fn ruleset_stats(&self) -> Vec<RulesetStats> {
        match &self.engine {
            EngineVariant::Rulesets(engines) => engines.ruleset_stats(),
            _ => Vec::new(),
        }
    }

    /// Enable schema routing. The next `load_rules()` builds a
    /// [`SchemaRouter`] from this spec instead of a single engine. Pass `None`
    /// to disable. Set before `load_rules()`; hot-reload carries it forward.
    pub fn set_routing(&mut self, spec: Option<RoutingSpec>) {
        self.routing = spec;
    }

    /// Whether schema routing is configured.
    pub fn has_routing(&self) -> bool {
        self.routing.is_some()
    }

    /// Return the routing spec, if any. Used by hot-reload to carry the
    /// configuration across a `RuntimeEngine` swap.
    pub fn routing(&self) -> Option<RoutingSpec> {
        self.routing.clone()
    }

    /// Set the opt-in logsource extractor. The next `load_rules()` forwards it
    /// to the inner detection engine(s); hot-reload carries it forward. Pass
    /// `None` to disable. Set before `load_rules()`.
    pub fn set_logsource_extractor(&mut self, extractor: Option<LogSourceExtractor>) {
        self.logsource_extractor = extractor;
    }

    /// Return the logsource extractor, if any. Used by hot-reload to carry the
    /// configuration across a `RuntimeEngine` swap.
    pub fn logsource_extractor(&self) -> Option<LogSourceExtractor> {
        self.logsource_extractor.clone()
    }

    /// Total rule candidates pruned by logsource across the active engine
    /// variant since the last load. Zero when no extractor is configured.
    pub fn logsource_pruned_total(&self) -> u64 {
        match &self.engine {
            EngineVariant::DetectionOnly(engine) => engine.logsource_pruned_total(),
            EngineVariant::WithCorrelations(engine) => engine.logsource_pruned_total(),
            EngineVariant::Routed(router) => router.logsource_pruned_total(),
            EngineVariant::Rulesets(engines) => engines.logsource_pruned_total(),
        }
    }

    /// Total evaluate calls with no extractable event logsource (fail-open)
    /// across the active engine variant.
    pub fn logsource_absent_total(&self) -> u64 {
        match &self.engine {
            EngineVariant::DetectionOnly(engine) => engine.logsource_absent_total(),
            EngineVariant::WithCorrelations(engine) => engine.logsource_absent_total(),
            EngineVariant::Routed(router) => router.logsource_absent_total(),
            EngineVariant::Rulesets(engines) => engines.logsource_absent_total(),
        }
    }

    /// Fields the cross-rule AC index left without an automaton across the
    /// active engine variant (more than 100,000 patterns, or a failed build).
    /// Always zero without the `daachorse-index` Cargo feature.
    pub fn cross_rule_ac_unindexed_fields(&self) -> usize {
        #[cfg(feature = "daachorse-index")]
        {
            match &self.engine {
                EngineVariant::DetectionOnly(engine) => engine.cross_rule_ac_unindexed_fields(),
                EngineVariant::WithCorrelations(engine) => engine.cross_rule_ac_unindexed_fields(),
                EngineVariant::Routed(router) => router.cross_rule_ac_unindexed_fields(),
                EngineVariant::Rulesets(engines) => engines.cross_rule_ac_unindexed_fields(),
            }
        }
        #[cfg(not(feature = "daachorse-index"))]
        {
            0
        }
    }

    /// Total events evaluated without their schema's implied logsource
    /// because the classification tied between schemas implying different
    /// logsources (fail-open). Non-zero only for routed variants with an
    /// extractor configured.
    pub fn logsource_ambiguous_total(&self) -> u64 {
        match &self.engine {
            EngineVariant::Routed(router) => router.logsource_ambiguous_total(),
            EngineVariant::Rulesets(engines) => engines.logsource_ambiguous_total(),
            EngineVariant::DetectionOnly(_) | EngineVariant::WithCorrelations(_) => 0,
        }
    }

    /// Static per-schema logsource pruning summary. Non-empty only for the
    /// routed variant with logsource routing enabled.
    pub fn schema_pruning_summary(&self) -> Vec<SchemaPruning> {
        match &self.engine {
            EngineVariant::Routed(router) => router.schema_pruning_summary(),
            EngineVariant::Rulesets(engines) => engines.schema_pruning_summary(),
            EngineVariant::DetectionOnly(_) | EngineVariant::WithCorrelations(_) => Vec::new(),
        }
    }

    /// Return an immutable snapshot of the post-pipeline rule field set.
    ///
    /// Cheap to call: returns a refcounted handle that stays valid even if
    /// `load_rules()` runs concurrently. The daemon's field-observability
    /// endpoints use this to compute the intersection between observed
    /// event keys and rule-referenced fields without coordinating with the
    /// engine lock.
    pub fn rule_field_set(&self) -> Arc<RuleFieldSet> {
        self.rule_field_set.load_full()
    }

    /// The identity each loaded detection and correlation rule carries on its
    /// results (its id, or its title when it has none), with the tenants it
    /// evaluates.
    pub fn rule_identities(&self) -> Arc<RuleIdentities> {
        self.rule_identities.clone()
    }

    /// Enable or disable bloom-filter pre-filtering on the inner detection
    /// engine. Off by default. Applies on the next `load_rules()`; pre-load
    /// callers should set this before calling `load_rules()`.
    pub fn set_bloom_prefilter(&mut self, enabled: bool) {
        self.bloom_prefilter = enabled;
    }

    /// Return the current bloom pre-filter setting. Used by hot-reload to
    /// carry tuning across a `RuntimeEngine` swap so a daemon-startup
    /// `set_bloom_prefilter(true)` does not silently revert on the first
    /// reload.
    pub fn bloom_prefilter(&self) -> bool {
        self.bloom_prefilter
    }

    /// Override the bloom memory budget on the inner detection engine.
    /// Applies on the next `load_rules()`.
    pub fn set_bloom_max_bytes(&mut self, max_bytes: usize) {
        self.bloom_max_bytes = Some(max_bytes);
    }

    /// Return the configured bloom memory budget, if one was set.
    pub fn bloom_max_bytes(&self) -> Option<usize> {
        self.bloom_max_bytes
    }

    /// Set the match-detail verbosity on the inner detection engine.
    /// `Off` by default. Applies on the next `load_rules()`; pre-load
    /// callers should set this before calling `load_rules()`.
    pub fn set_match_detail(&mut self, level: MatchDetailLevel) {
        self.match_detail = level;
    }

    /// Require a tenant on every event before correlation updates.
    ///
    /// Applies on the next `load_rules()`; pre-load callers should set this
    /// before calling `load_rules()`.
    pub fn set_require_tenant(&mut self, require: bool) {
        self.corr_config.require_tenant = require;
    }

    /// Whether correlation skips untenanted events.
    pub fn require_tenant(&self) -> bool {
        self.corr_config.require_tenant
    }

    /// Set the per-tenant correlation state cap. Applies on the next
    /// `load_rules()`; pre-load callers should set this before calling it.
    pub fn set_max_state_entries_per_tenant(&mut self, max: Option<usize>) {
        self.corr_config.max_state_entries_per_tenant = max;
    }

    /// Entries evicted because a tenant hit its correlation quota since the
    /// previous call, summed across engine variants.
    pub fn take_tenant_quota_evictions(&mut self) -> u64 {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => 0,
            EngineVariant::WithCorrelations(engine) => engine.take_tenant_quota_evictions(),
            EngineVariant::Routed(router) => router.take_tenant_quota_evictions(),
            EngineVariant::Rulesets(engines) => engines.take_tenant_quota_evictions(),
        }
    }

    /// Correlation entries evicted because a store hit `max_state_entries`
    /// since the previous call, summed across engine variants.
    pub fn take_correlation_cap_evictions(&mut self) -> u64 {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => 0,
            EngineVariant::WithCorrelations(engine) => engine.take_cap_evictions(),
            EngineVariant::Routed(router) => router.take_cap_evictions(),
            EngineVariant::Rulesets(engines) => engines.take_cap_evictions(),
        }
    }

    /// In-window correlation entries dropped by a per-group entry cap since
    /// the previous call, summed across engine variants.
    pub fn take_correlation_window_truncations(&mut self) -> u64 {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => 0,
            EngineVariant::WithCorrelations(engine) => engine.take_window_truncations(),
            EngineVariant::Routed(router) => router.take_window_truncations(),
            EngineVariant::Rulesets(engines) => engines.take_window_truncations(),
        }
    }

    /// Events skipped by `require_tenant` since the previous call, summed across
    /// engine variants.
    pub fn take_untenanted_skipped(&mut self) -> u64 {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => 0,
            EngineVariant::WithCorrelations(engine) => engine.take_untenanted_skipped(),
            EngineVariant::Routed(router) => router.take_untenanted_skipped(),
            EngineVariant::Rulesets(engines) => engines.take_untenanted_skipped(),
        }
    }

    /// Events skipped for correlation because their timestamp was too far
    /// ahead of the wall clock since the previous call, summed across engine
    /// variants.
    pub fn take_future_skipped(&mut self) -> u64 {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => 0,
            EngineVariant::WithCorrelations(engine) => engine.take_future_skipped(),
            EngineVariant::Routed(router) => router.take_future_skipped(),
            EngineVariant::Rulesets(engines) => engines.take_future_skipped(),
        }
    }

    /// Whether any loaded correlation uses deferred absence semantics.
    pub fn has_absence_correlations(&self) -> bool {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => false,
            EngineVariant::WithCorrelations(engine) => engine.has_absence_correlations(),
            EngineVariant::Routed(router) => router.has_absence_correlations(),
            EngineVariant::Rulesets(engines) => engines.has_absence_correlations(),
        }
    }

    /// The tenant's event-time clock, or `None` when it has not advanced.
    pub fn clock(&self, tenant: Option<&TenantId>) -> Option<i64> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => None,
            EngineVariant::WithCorrelations(engine) => engine.clock(tenant),
            EngineVariant::Routed(router) => router.clock(tenant),
            EngineVariant::Rulesets(engines) => engines.clock(tenant),
        }
    }

    /// Whether the tenant's latest event took the wall-clock timestamp
    /// fallback, so only real time moves its absence deadlines forward.
    pub fn follows_wall_clock(&self, tenant: Option<&TenantId>) -> bool {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => false,
            EngineVariant::WithCorrelations(engine) => engine.follows_wall_clock(tenant),
            EngineVariant::Routed(router) => router.follows_wall_clock(tenant),
            EngineVariant::Rulesets(engines) => engines.follows_wall_clock(tenant),
        }
    }

    /// Every tenant event-time clock.
    pub fn clocks(&self) -> Vec<(Option<TenantId>, i64)> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => Vec::new(),
            EngineVariant::WithCorrelations(engine) => engine.clocks(),
            EngineVariant::Routed(router) => router.clocks(),
            EngineVariant::Rulesets(engines) => engines.clocks(),
        }
    }

    /// Tenants with a non-empty absence deadline index.
    pub fn absence_tenants(&self) -> Vec<Option<TenantId>> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => Vec::new(),
            EngineVariant::WithCorrelations(engine) => engine.absence_tenants(),
            EngineVariant::Routed(router) => router.absence_tenants(),
            EngineVariant::Rulesets(engines) => engines.absence_tenants(),
        }
    }

    /// Advance a tenant's event-time clock and fire every deadline that passes.
    pub fn advance_clock(&mut self, tenant: Option<&TenantId>, to_secs: i64) -> ProcessResult {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => Vec::new(),
            EngineVariant::WithCorrelations(engine) => engine.advance_clock(tenant, to_secs),
            EngineVariant::Routed(router) => router.advance_clock(tenant, to_secs),
            EngineVariant::Rulesets(engines) => engines.advance_clock(tenant, to_secs),
        }
    }

    /// Fire every pending absence obligation for every tenant.
    pub fn finalize(&mut self) -> ProcessResult {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => Vec::new(),
            EngineVariant::WithCorrelations(engine) => engine.finalize(),
            EngineVariant::Routed(router) => router.finalize(),
            EngineVariant::Rulesets(engines) => engines.finalize(),
        }
    }

    /// Number of absence groups with a pending deadline.
    pub fn absence_pending(&self) -> usize {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => 0,
            EngineVariant::WithCorrelations(engine) => engine.absence_pending(),
            EngineVariant::Routed(router) => router.absence_pending(),
            EngineVariant::Rulesets(engines) => engines.absence_pending(),
        }
    }

    /// Drain the absence outcome counters.
    pub fn take_absence_counters(&mut self) -> AbsenceCounters {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => AbsenceCounters::default(),
            EngineVariant::WithCorrelations(engine) => engine.take_absence_counters(),
            EngineVariant::Routed(router) => router.take_absence_counters(),
            EngineVariant::Rulesets(engines) => engines.take_absence_counters(),
        }
    }

    /// Drain the correlation outcome counters.
    pub fn take_correlation_counters(&mut self) -> CorrelationCounters {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => CorrelationCounters::default(),
            EngineVariant::WithCorrelations(engine) => engine.take_correlation_counters(),
            EngineVariant::Routed(router) => router.take_correlation_counters(),
            EngineVariant::Rulesets(engines) => engines.take_correlation_counters(),
        }
    }

    /// Every tracked source clock for `tenant`.
    pub fn source_clocks(&self, tenant: Option<&TenantId>) -> Vec<(LogSourceKey, i64)> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => Vec::new(),
            EngineVariant::WithCorrelations(engine) => engine.source_clocks(tenant),
            EngineVariant::Routed(router) => router.source_clocks(tenant),
            EngineVariant::Rulesets(engines) => engines.source_clocks(tenant),
        }
    }

    /// The tenant's reorder watermark.
    pub fn watermark(&self, tenant: Option<&TenantId>) -> Option<i64> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => None,
            EngineVariant::WithCorrelations(engine) => engine.watermark(tenant),
            EngineVariant::Routed(router) => router.watermark(tenant),
            EngineVariant::Rulesets(engines) => engines.watermark(tenant),
        }
    }

    /// Correlation events held for reordering.
    pub fn reorder_held(&self) -> usize {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => 0,
            EngineVariant::WithCorrelations(engine) => engine.reorder_held(),
            EngineVariant::Routed(router) => router.reorder_held(),
            EngineVariant::Rulesets(engines) => engines.reorder_held(),
        }
    }

    /// Tenants with correlation events held for reordering.
    pub fn reorder_tenants(&self) -> Vec<Option<TenantId>> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => Vec::new(),
            EngineVariant::WithCorrelations(engine) => engine.reorder_tenants(),
            EngineVariant::Routed(router) => router.reorder_tenants(),
            EngineVariant::Rulesets(engines) => engines.reorder_tenants(),
        }
    }

    /// Whether idle time moves this engine: it has an absence correlation, or
    /// holds correlation input for reordering.
    pub fn advances_when_idle(&self) -> bool {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => false,
            EngineVariant::WithCorrelations(engine) => {
                engine.has_absence_correlations() || engine.reorders()
            }
            EngineVariant::Routed(router) => router.has_absence_correlations() || router.reorders(),
            EngineVariant::Rulesets(engines) => {
                engines.has_absence_correlations() || engines.reorders()
            }
        }
    }

    /// The time a tenant's idle advance starts from: its event-time clock,
    /// or its reorder watermark when no absence correlation keeps a clock.
    pub fn idle_clock(&self, tenant: Option<&TenantId>) -> Option<i64> {
        self.clock(tenant).or_else(|| self.watermark(tenant))
    }

    /// Tenants idle time can move: those with absence deadlines or held
    /// events.
    pub fn idle_tenants(&self) -> Vec<Option<TenantId>> {
        let mut tenants = self.absence_tenants();
        for tenant in self.reorder_tenants() {
            if !tenants.contains(&tenant) {
                tenants.push(tenant);
            }
        }
        tenants
    }

    /// Replace every window of `origin`.
    pub fn set_maintenance_windows(
        &mut self,
        origin: MaintenanceOrigin,
        windows: Vec<MaintenanceWindow>,
    ) {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => {}
            EngineVariant::WithCorrelations(engine) => {
                engine.set_maintenance_windows(origin, windows);
            }
            EngineVariant::Routed(router) => {
                router.set_maintenance_windows(origin, windows);
            }
            EngineVariant::Rulesets(engines) => {
                engines.set_maintenance_windows(origin, windows);
            }
        }
    }

    /// Add one maintenance window.
    pub fn add_maintenance_window(
        &mut self,
        window: MaintenanceWindow,
    ) -> std::result::Result<(), MaintenanceError> {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => {
                window.validate()?;
                Err(MaintenanceError::NoCorrelations)
            }
            EngineVariant::WithCorrelations(engine) => engine.add_maintenance_window(window),
            EngineVariant::Routed(router) => router.add_maintenance_window(window),
            EngineVariant::Rulesets(engines) => engines.add_maintenance_window(window),
        }
    }

    /// Remove `tenant`'s window with `id`.
    pub fn remove_maintenance_window(&mut self, tenant: Option<&TenantId>, id: &str) -> bool {
        match &mut self.engine {
            EngineVariant::DetectionOnly(_) => false,
            EngineVariant::WithCorrelations(engine) => engine.remove_maintenance_window(tenant, id),
            EngineVariant::Routed(router) => router.remove_maintenance_window(tenant, id),
            EngineVariant::Rulesets(engines) => engines.remove_maintenance_window(tenant, id),
        }
    }

    /// How many maintenance windows came from config and from the API, as
    /// `(static, api)`.
    pub fn maintenance_window_counts(&self) -> (usize, usize) {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => (0, 0),
            EngineVariant::WithCorrelations(engine) => engine.maintenance_window_counts(),
            EngineVariant::Routed(router) => router.maintenance_window_counts(),
            EngineVariant::Rulesets(engines) => engines.maintenance_window_counts(),
        }
    }

    /// Every maintenance window.
    pub fn maintenance_windows(&self) -> Vec<MaintenanceWindow> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => Vec::new(),
            EngineVariant::WithCorrelations(engine) => engine.maintenance_windows(),
            EngineVariant::Routed(router) => router.maintenance_windows(),
            EngineVariant::Rulesets(engines) => engines.maintenance_windows(),
        }
    }

    /// Return the current match-detail verbosity. Used by hot-reload to
    /// carry the setting across a `RuntimeEngine` swap.
    pub fn match_detail(&self) -> MatchDetailLevel {
        self.match_detail
    }

    /// Enable or disable the cross-rule Aho-Corasick pre-filter on the
    /// inner detection engine. Off by default; the optimization helps only
    /// on substring-heavy rule sets > ~5K rules. Applies on the next
    /// `load_rules()`.
    ///
    /// Available behind the `daachorse-index` Cargo feature.
    #[cfg(feature = "daachorse-index")]
    pub fn set_cross_rule_ac(&mut self, enabled: bool) {
        self.cross_rule_ac = enabled;
    }

    /// Return the current cross-rule Aho-Corasick setting.
    #[cfg(feature = "daachorse-index")]
    pub fn cross_rule_ac(&self) -> bool {
        self.cross_rule_ac
    }

    /// Set a source resolver for dynamic pipeline sources.
    ///
    /// When set, `load_rules()` resolves dynamic sources and expands
    /// `${source.*}` templates before compiling rules.
    pub fn set_source_resolver(&mut self, resolver: Arc<dyn SourceResolver>) {
        self.source_resolver = Some(resolver);
    }

    /// Get the source resolver, if one is configured.
    pub fn source_resolver(&self) -> Option<&Arc<dyn SourceResolver>> {
        self.source_resolver.as_ref()
    }

    /// Choose how the next `load_rules` resolves dynamic sources.
    pub fn set_source_fetch(&mut self, fetch: SourceFetch) {
        self.source_fetch = fetch;
    }

    /// How the next `load_rules` resolves dynamic sources.
    pub fn source_fetch(&self) -> SourceFetch {
        self.source_fetch
    }

    /// The source values the loaded pipelines were expanded with, by source id.
    pub fn resolved_sources(&self) -> Arc<std::collections::HashMap<String, serde_json::Value>> {
        self.resolved_sources.clone()
    }

    /// Set the source values the running rules were built from. A
    /// [`SourceFetch::CacheFirst`] load keeps these for optional sources that
    /// have no cached value, so clearing a source's cache does not empty the
    /// rules that use it. Hot-reload carries them across the engine swap.
    pub fn set_resolved_sources(
        &mut self,
        values: Arc<std::collections::HashMap<String, serde_json::Value>>,
    ) {
        self.resolved_sources = values;
    }

    /// Pin source values for the next cache-first load. A pinned value wins
    /// over the cache and over the running rules' values for that source.
    pub fn set_pinned_sources(
        &mut self,
        values: std::collections::HashMap<String, serde_json::Value>,
    ) {
        self.pinned_sources = Arc::new(values);
    }

    /// The source values pinned for the next load.
    pub fn pinned_sources(&self) -> Arc<std::collections::HashMap<String, serde_json::Value>> {
        self.pinned_sources.clone()
    }

    /// Set the external dynamic source declarations (loaded via `--source`).
    /// The next `load_rules()` resolves them and expands `${source.*}`
    /// references in the pipelines; hot-reload carries them forward.
    pub fn set_external_sources(&mut self, sources: Vec<DynamicSource>) {
        self.external_sources = sources;
    }

    /// The external dynamic source declarations. Used by hot-reload to carry
    /// the configuration across a `RuntimeEngine` swap.
    pub fn external_sources(&self) -> &[DynamicSource] {
        &self.external_sources
    }

    /// Allow `include` directives to reference HTTP/NATS sources.
    pub fn set_allow_remote_include(&mut self, allow: bool) {
        self.allow_remote_include = allow;
    }

    /// Whether remote includes are allowed.
    pub fn allow_remote_include(&self) -> bool {
        self.allow_remote_include
    }

    /// Make `load_rules()` fail when any rule document fails to parse,
    /// instead of loading the documents that did parse. Off by default.
    /// Applies on the next `load_rules()`; hot-reload carries it forward.
    pub fn set_strict_rules(&mut self, strict: bool) {
        self.strict_rules = strict;
    }

    /// Whether strict rule loading is enabled.
    pub fn strict_rules(&self) -> bool {
        self.strict_rules
    }

    /// Set what `load_rules()` does with rules that fill `expand`
    /// placeholders from event fields at match time: load them silently,
    /// load them with one warning per rule, or refuse the load. `Warn` by
    /// default. Applies on the next `load_rules()`; hot-reload carries it
    /// forward.
    pub fn set_runtime_placeholder_policy(&mut self, policy: RuntimePlaceholderPolicy) {
        self.runtime_placeholders = policy;
    }

    /// The runtime placeholder policy.
    pub fn runtime_placeholder_policy(&self) -> RuntimePlaceholderPolicy {
        self.runtime_placeholders
    }

    /// Set the steps one rule evaluation may spend on runtime placeholder
    /// and `fieldref` comparisons (see
    /// `rsigma_eval::Engine::set_runtime_placeholder_budget`). Applies to the
    /// loaded engine at once and to every later load.
    pub fn set_runtime_placeholder_budget(&mut self, steps: u64) {
        self.runtime_placeholder_budget = steps;
        set_variant_runtime_placeholder_budget(&mut self.engine, steps);
    }

    /// The steps one rule evaluation may spend on runtime placeholder and
    /// `fieldref` comparisons.
    pub fn runtime_placeholder_budget(&self) -> u64 {
        self.runtime_placeholder_budget
    }

    /// Runtime placeholder matches that ran out of budget on the loaded
    /// engine. A reload starts a new engine, and with it a new count.
    pub fn runtime_placeholder_budget_exceeded_total(&self) -> u64 {
        match &self.engine {
            EngineVariant::DetectionOnly(engine) => {
                engine.runtime_placeholder_budget_exceeded_total()
            }
            EngineVariant::WithCorrelations(engine) => {
                engine.runtime_placeholder_budget_exceeded_total()
            }
            EngineVariant::Routed(router) => router.runtime_placeholder_budget_exceeded_total(),
            EngineVariant::Rulesets(engines) => engines.runtime_placeholder_budget_exceeded_total(),
        }
    }

    /// The loaded rules that fill `expand` placeholders from event fields at
    /// match time.
    pub fn rules_with_runtime_placeholders(&self) -> Vec<rsigma_eval::RuntimePlaceholderRule> {
        variant_runtime_placeholder_rules(&self.engine)
    }

    /// Follow links in the rules directory (and in ruleset source and
    /// overlay directories) that resolve outside it, instead of skipping them
    /// with a warning. Off by default. Cycles are still detected and each
    /// file still loads once. Applies on the next `load_rules()`; hot-reload
    /// carries it forward.
    pub fn set_follow_external_links(&mut self, follow: bool) {
        self.follow_external_links = follow;
    }

    /// Whether links outside the rules directory are followed.
    pub fn follow_external_links(&self) -> bool {
        self.follow_external_links
    }

    /// Set the pipeline file paths used for hot-reload.
    ///
    /// When paths are set, `load_rules()` re-reads pipeline YAML from disk
    /// before rebuilding the engine. This enables pipeline hot-reload
    /// alongside rule hot-reload.
    pub fn set_pipeline_paths(&mut self, paths: Vec<PathBuf>) {
        self.pipeline_paths = paths;
    }

    /// Return the pipeline file paths (used by the daemon to set up watchers).
    pub fn pipeline_paths(&self) -> &[PathBuf] {
        &self.pipeline_paths
    }

    /// Resolve dynamic sources in all pipelines and expand templates.
    ///
    /// This is the async entry point for source resolution. Call this before
    /// `load_rules()` when you have an async context available, or let
    /// `load_rules()` handle it synchronously via `tokio::runtime::Handle`,
    /// which needs a multi-threaded runtime and returns an error on a
    /// current-thread one.
    pub async fn resolve_dynamic_pipelines(&mut self) -> Result<(), String> {
        let Some(resolver) = &self.source_resolver else {
            return Ok(());
        };

        let external = self.external_sources.clone();
        let fetch = self.source_fetch;
        let mut used = SourceValues::new();
        let pipelines = resolve_pipelines_async(
            resolver,
            &self.configured_pipelines,
            &external,
            self.allow_remote_include,
            fetch,
            &self.resolved_sources,
            &self.pinned_sources,
            &mut used,
        )
        .await?;
        self.pipelines = pipelines;
        self.resolved_sources = Arc::new(used);
        Ok(())
    }

    /// Load (or reload) rules from the configured path.
    ///
    /// On reload, correlation state is exported before replacing the engine
    /// and re-imported after, so in-flight windows and suppression state
    /// survive rule changes (entries for removed correlations are dropped).
    ///
    /// If pipeline paths are set (via [`set_pipeline_paths`](Self::set_pipeline_paths)),
    /// pipelines are re-read from disk before rebuilding the engine. If any
    /// pipeline file fails to parse, the entire reload is aborted and the
    /// old engine remains active.
    ///
    /// Rule documents that fail to parse are logged and left out, unless
    /// every rule failed to parse or [`set_strict_rules`](Self::set_strict_rules)
    /// is on; then the load fails and the old engine remains active.
    ///
    /// Dynamic pipeline sources are resolved if a source resolver is configured.
    pub fn load_rules(&mut self) -> Result<EngineStats, String> {
        let load_span = tracing::info_span!("load_rules", rules_path = %self.rules_path.display());
        let _enter = load_span.enter();
        let load_start = std::time::Instant::now();

        if let RuleSource::Rulesets(bindings) = &self.rule_source {
            return self.load_rulesets(&bindings.clone());
        }

        if !self.pipeline_paths.is_empty() {
            self.configured_pipelines = reload_pipelines(&self.pipeline_paths)?;
        }

        let mut used = SourceValues::new();
        self.pipelines =
            match self.resolve_pipeline_sources(&self.configured_pipelines, &mut used)? {
                Some(resolved) => resolved,
                None => self.configured_pipelines.clone(),
            };

        let previous_state = self.export_state();
        let collection = load_collection(&self.rules_path, self.follow_external_links)?;
        check_parse_errors(&collection, self.strict_rules)?;
        let parse_errors = collection.error_count();

        let variant = self.build_variant(
            &collection,
            &self.pipelines,
            self.routing.clone(),
            previous_state.as_ref(),
            &mut used,
        )?;
        let placeholder_rules = self.check_runtime_placeholders(&variant, None)?;
        let mut stats = variant_stats(&variant, parse_errors);
        stats.runtime_placeholder_rules = placeholder_rules;
        let mut variant = variant;
        set_variant_runtime_placeholder_budget(&mut variant, self.runtime_placeholder_budget);
        self.engine = variant;
        self.parse_errors = parse_errors;
        self.runtime_placeholder_rules = placeholder_rules;
        self.refresh_rule_field_set(&collection);
        let mut identities = RuleIdentities::default();
        identities.add(&collection, &[]);
        self.rule_identities = Arc::new(identities);
        self.resolved_sources = Arc::new(used);
        tracing::debug!(
            detection_rules = stats.detection_rules,
            correlation_rules = stats.correlation_rules,
            duration_ms = load_start.elapsed().as_millis() as u64,
            "Rule load complete",
        );
        Ok(stats)
    }

    fn load_rulesets(&mut self, bindings: &[RulesetBinding]) -> Result<EngineStats, String> {
        let previous = self.export_state();
        let mut units = Vec::new();
        let mut parse_errors = 0usize;
        let mut placeholder_rules = 0usize;
        let mut identities = RuleIdentities::default();
        let mut used = SourceValues::new();

        for binding in bindings {
            let options = ResolveOptions {
                follow_external_links: self.follow_external_links,
                reader: rsigma_ir::document::RULE_FILE_READER,
                ..ResolveOptions::default()
            };
            let resolved = resolve_ruleset(&binding.name, &binding.spec, &options)
                .map_err(|error| format!("ruleset '{}': {error}", binding.name))?;
            let collection = resolved.collection;
            check_parse_errors(&collection, self.strict_rules)
                .map_err(|error| format!("ruleset '{}': {error}", binding.name))?;
            parse_errors += collection.error_count();
            identities.add(&collection, &binding.tenants);
            let mut pipelines = load_ruleset_pipelines(binding)?;
            if let Some(resolved) = self
                .resolve_pipeline_sources(&pipelines, &mut used)
                .map_err(|error| format!("ruleset '{}': {error}", binding.name))?
            {
                pipelines = resolved;
            }
            let previous_state = previous
                .as_ref()
                .and_then(|snapshot| snapshot.rulesets.get(&binding.name));
            let routing = if bindings.len() == 1 {
                self.routing.clone()
            } else {
                None
            };
            let variant =
                self.build_variant(&collection, &pipelines, routing, previous_state, &mut used)?;
            placeholder_rules += self.check_runtime_placeholders(&variant, Some(&binding.name))?;
            let field_set = RuleFieldSet::collect(&collection, &pipelines, true);
            units.push(RulesetUnit {
                name: Arc::from(binding.name.as_str()),
                when_schemas: binding.when_schemas.clone(),
                tenants: binding.tenants.clone(),
                engine: into_unit(variant),
                field_set,
            });
        }

        let mut engines = RulesetEngines::new(units, self.ruleset_classifier.clone())
            .map_err(|error| error.to_string())?;
        let field_set = engines.rule_field_set();
        let stats = EngineStats {
            detection_rules: engines.detection_rule_count(),
            correlation_rules: engines.correlation_rule_count(),
            state_entries: engines.state_entries(),
            parse_errors,
            runtime_placeholder_rules: placeholder_rules,
        };
        self.rule_field_set.store(Arc::new(field_set));
        self.rule_identities = Arc::new(identities);
        self.resolved_sources = Arc::new(used);
        engines.set_runtime_placeholder_budget(self.runtime_placeholder_budget);
        self.engine = EngineVariant::Rulesets(Box::new(engines));
        self.parse_errors = parse_errors;
        self.runtime_placeholder_rules = placeholder_rules;
        Ok(stats)
    }

    /// Apply the runtime placeholder policy to a freshly built engine and
    /// return how many of its rules have runtime placeholders.
    ///
    /// Detection and correlation engines already refuse such rules while
    /// compiling under `Reject`; this also covers a schema router.
    fn check_runtime_placeholders(
        &self,
        variant: &EngineVariant,
        ruleset: Option<&str>,
    ) -> Result<usize, String> {
        let rules = variant_runtime_placeholder_rules(variant);
        match self.runtime_placeholders {
            RuntimePlaceholderPolicy::Allow => {}
            RuntimePlaceholderPolicy::Warn => {
                for rule in &rules {
                    tracing::warn!(
                        rule_id = rule.id.as_deref().unwrap_or(""),
                        rule_title = %rule.title,
                        ruleset = ruleset.unwrap_or(""),
                        placeholders = %rsigma_eval::error::format_placeholders(&rule.placeholders),
                        "Rule fills placeholders from event fields at match time; an event without those fields does not match the item",
                    );
                }
            }
            RuntimePlaceholderPolicy::Reject => {
                if let Some(rule) = rules.first() {
                    let error = format!("Error compiling rules: {}", rule.to_error());
                    return Err(match ruleset {
                        Some(name) => format!("ruleset '{name}': {error}"),
                        None => error,
                    });
                }
            }
        }
        Ok(rules.len())
    }

    /// Resolve dynamic `${source.*}` sources in `pipelines`.
    ///
    /// Returns `None` when no resolver is configured or no pipeline is
    /// dynamic. Both error cases fail closed: rules compiled with unresolved
    /// templates differ from what the operator wrote, and on a hot-reload the
    /// previous engine keeps serving traffic when this returns an error.
    fn resolve_pipeline_sources(
        &self,
        pipelines: &[Pipeline],
        used: &mut SourceValues,
    ) -> Result<Option<Vec<Pipeline>>, String> {
        let Some(resolver) = self.source_resolver.clone() else {
            return Ok(None);
        };
        if !pipelines.iter().any(|p| p.is_dynamic()) {
            return Ok(None);
        }
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            "Dynamic pipelines require a tokio runtime; refusing to load rules with \
             unresolved sources"
                .to_string()
        })?;
        let allow_remote = self.allow_remote_include;
        let external = self.external_sources.clone();
        let fetch = self.source_fetch;
        let previous = &self.resolved_sources;
        let resolved = block_on_from_sync(&handle, async {
            resolve_pipelines_async(
                &resolver,
                pipelines,
                &external,
                allow_remote,
                fetch,
                previous,
                &self.pinned_sources,
                used,
            )
            .await
        })?;
        resolved
            .map(Some)
            .map_err(|e| format!("Dynamic source resolution failed: {e}"))
    }

    /// Build one engine variant from a parsed collection. Shared by the
    /// path-based loader and the named-ruleset loader.
    fn build_variant(
        &self,
        collection: &SigmaCollection,
        pipelines: &[Pipeline],
        routing: Option<RoutingSpec>,
        previous_state: Option<&CorrelationSnapshot>,
        used: &mut SourceValues,
    ) -> Result<EngineVariant, String> {
        if let Some(mut spec) = routing {
            // Resolve dynamic `${source.*}` sources in the routed pipeline-sets,
            // with the same fail-closed policy as the single-engine path above.
            if let Some(resolver) = self.source_resolver.clone() {
                let needs_resolve = spec
                    .pipeline_sets
                    .iter()
                    .any(|set| set.iter().any(|p| p.is_dynamic()));
                if needs_resolve {
                    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
                        "Dynamic pipelines require a tokio runtime; refusing to load rules with \
                         unresolved sources"
                            .to_string()
                    })?;
                    let allow_remote = self.allow_remote_include;
                    let external = self.external_sources.clone();
                    let fetch = self.source_fetch;
                    let previous = &self.resolved_sources;
                    let mut resolved_sets = Vec::with_capacity(spec.pipeline_sets.len());
                    for set in spec.pipeline_sets {
                        let resolved = block_on_from_sync(&handle, async {
                            resolve_pipelines_async(
                                &resolver,
                                &set,
                                &external,
                                allow_remote,
                                fetch,
                                previous,
                                &self.pinned_sources,
                                &mut *used,
                            )
                            .await
                        })?;
                        match resolved {
                            Ok(p) => resolved_sets.push(p),
                            Err(e) => {
                                return Err(format!(
                                    "Dynamic source resolution failed (schema routing): {e}"
                                ));
                            }
                        }
                    }
                    spec.pipeline_sets = resolved_sets;
                }
            }

            let partition_rules = spec.partition_rules;
            let mut router = SchemaRouter::build(
                collection,
                spec.classifier,
                spec.plan,
                spec.pipeline_sets,
                self.corr_config.clone(),
                self.include_event,
                self.match_detail,
                self.logsource_extractor.clone(),
                partition_rules,
            )
            .map_err(|e| format!("Error building schema router: {e}"))?;
            if let Some(budget) = self.bloom_max_bytes {
                router.set_bloom_max_bytes(budget);
            }
            router.set_bloom_prefilter(self.bloom_prefilter);
            #[cfg(feature = "daachorse-index")]
            router.set_cross_rule_ac(self.cross_rule_ac);

            if let Some(snapshot) = previous_state {
                router.import_state(snapshot.clone());
            }
            return Ok(EngineVariant::Routed(Box::new(router)));
        }

        if !collection.correlations.is_empty() {
            let mut engine = CorrelationEngine::new(self.corr_config.clone());
            engine.set_include_event(self.include_event);
            engine.set_match_detail(self.match_detail);
            if let Some(budget) = self.bloom_max_bytes {
                engine.set_bloom_max_bytes(budget);
            }
            engine.set_bloom_prefilter(self.bloom_prefilter);
            #[cfg(feature = "daachorse-index")]
            engine.set_cross_rule_ac(self.cross_rule_ac);
            engine.set_logsource_extractor(self.logsource_extractor.clone());
            engine.set_reject_runtime_placeholders(
                self.runtime_placeholders == RuntimePlaceholderPolicy::Reject,
            );
            for p in pipelines {
                engine.add_pipeline(p.clone());
            }
            engine
                .add_collection(collection)
                .map_err(|e| format!("Error compiling rules: {e}"))?;

            if let Some(snapshot) = previous_state {
                engine.import_state(snapshot.clone());
            }
            return Ok(EngineVariant::WithCorrelations(Box::new(engine)));
        }

        let mut engine = Engine::new();
        engine.set_include_event(self.include_event);
        engine.set_match_detail(self.match_detail);
        if let Some(budget) = self.bloom_max_bytes {
            engine.set_bloom_max_bytes(budget);
        }
        engine.set_bloom_prefilter(self.bloom_prefilter);
        #[cfg(feature = "daachorse-index")]
        engine.set_cross_rule_ac(self.cross_rule_ac);
        engine.set_logsource_extractor(self.logsource_extractor.clone());
        engine.set_reject_runtime_placeholders(
            self.runtime_placeholders == RuntimePlaceholderPolicy::Reject,
        );
        for p in pipelines {
            engine.add_pipeline(p.clone());
        }
        engine
            .add_collection(collection)
            .map_err(|e| format!("Error compiling rules: {e}"))?;
        Ok(EngineVariant::DetectionOnly(Box::new(engine)))
    }

    /// Recompute the post-pipeline rule field set and publish it. Called at
    /// the end of every successful `load_rules()` branch.
    fn refresh_rule_field_set(&self, collection: &SigmaCollection) {
        let field_set = RuleFieldSet::collect(collection, &self.pipelines, true);
        self.rule_field_set.store(Arc::new(field_set));
    }

    /// Whether detection for this engine is stateless across batches.
    ///
    /// When true, multiple batches may evaluate concurrently under a shared
    /// borrow. Correlation engines require exclusive ordered access.
    pub fn allows_concurrent_detection(&self) -> bool {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => true,
            EngineVariant::WithCorrelations(_) => false,
            EngineVariant::Routed(router) => !router.has_correlations(),
            EngineVariant::Rulesets(engines) => engines.allows_concurrent_detection(),
        }
    }

    /// Stateless detection for engines that allow concurrent batches.
    ///
    /// Returns `None` when correlation state requires [`Self::process_batch`].
    pub fn process_batch_shared<E: Event + Sync>(
        &self,
        events: &[&E],
    ) -> Option<Vec<ProcessResult>> {
        self.process_batch_shared_for_tenants(events, &[])
    }

    /// Like [`process_batch_shared`](Self::process_batch_shared) with a
    /// parallel tenant slice.
    pub fn process_batch_shared_for_tenants<E: Event + Sync>(
        &self,
        events: &[&E],
        tenants: &[Option<TenantId>],
    ) -> Option<Vec<ProcessResult>> {
        match &self.engine {
            EngineVariant::DetectionOnly(engine) => Some(engine.evaluate_batch(events)),
            EngineVariant::Routed(router) if !router.has_correlations() => {
                Some(router.detect_batch(events))
            }
            EngineVariant::WithCorrelations(_) | EngineVariant::Routed(_) => None,
            EngineVariant::Rulesets(engines) => engines.detect_batch_for_tenants(events, tenants),
        }
    }

    /// Process a batch of events using parallel detection + sequential correlation.
    ///
    /// Delegates to `Engine::evaluate_batch` or `CorrelationEngine::process_batch`
    /// depending on whether correlation rules are loaded.
    pub fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
        self.process_batch_for_tenants(events, &[])
    }

    /// Like [`process_batch`](Self::process_batch) with a parallel tenant slice.
    pub fn process_batch_for_tenants<E: Event + Sync>(
        &mut self,
        events: &[&E],
        tenants: &[Option<TenantId>],
    ) -> Vec<ProcessResult> {
        match &mut self.engine {
            EngineVariant::DetectionOnly(engine) => engine.evaluate_batch(events),
            EngineVariant::WithCorrelations(engine) => {
                engine.process_batch_for_tenants(events, tenants)
            }
            EngineVariant::Routed(router) => router.process_batch_for_tenants(events, tenants),
            EngineVariant::Rulesets(engines) => engines.process_batch_for_tenants(events, tenants),
        }
    }

    /// Return summary statistics about the current engine state.
    pub fn stats(&self) -> EngineStats {
        match &self.engine {
            EngineVariant::DetectionOnly(engine) => EngineStats {
                detection_rules: engine.rule_count(),
                correlation_rules: 0,
                state_entries: 0,
                parse_errors: self.parse_errors,
                runtime_placeholder_rules: self.runtime_placeholder_rules,
            },
            EngineVariant::WithCorrelations(engine) => EngineStats {
                detection_rules: engine.detection_rule_count(),
                correlation_rules: engine.correlation_rule_count(),
                state_entries: engine.state_count(),
                parse_errors: self.parse_errors,
                runtime_placeholder_rules: self.runtime_placeholder_rules,
            },
            EngineVariant::Routed(router) => EngineStats {
                detection_rules: router.detection_rule_count(),
                correlation_rules: router.correlation_rule_count(),
                state_entries: router.state_count(),
                parse_errors: self.parse_errors,
                runtime_placeholder_rules: self.runtime_placeholder_rules,
            },
            EngineVariant::Rulesets(engines) => EngineStats {
                detection_rules: engines.detection_rule_count(),
                correlation_rules: engines.correlation_rule_count(),
                state_entries: engines.state_entries(),
                parse_errors: self.parse_errors,
                runtime_placeholder_rules: self.runtime_placeholder_rules,
            },
        }
    }

    /// Resolve a rule key (an id, or a title for a rule without one) to the
    /// documentation of every loaded rule that carries it.
    ///
    /// Aggregated output such as an incident's `rule_counts` records only the
    /// key, so this is how a consumer recovers what the rule was for.
    pub fn rule_metadata(&self, key: &str) -> RuleMetadataLookup {
        match &self.engine {
            EngineVariant::DetectionOnly(engine) => engine.rule_metadata(key),
            EngineVariant::WithCorrelations(engine) => engine.rule_metadata(key),
            EngineVariant::Routed(router) => router.rule_metadata(key),
            EngineVariant::Rulesets(engines) => engines.rule_metadata(key),
        }
    }

    /// Like [`rule_metadata`](Self::rule_metadata), resolving only against the
    /// rulesets that evaluate events of `tenant`. Without rulesets there are no
    /// tenant bindings, so this is the same as `rule_metadata`.
    pub fn rule_metadata_for_tenant(
        &self,
        key: &str,
        tenant: Option<&rsigma_eval::TenantId>,
    ) -> RuleMetadataLookup {
        match &self.engine {
            EngineVariant::Rulesets(engines) => engines.rule_metadata_for_tenant(key, tenant),
            _ => self.rule_metadata(key),
        }
    }

    /// Return the path from which rules are loaded.
    pub fn rules_path(&self) -> &Path {
        &self.rules_path
    }

    /// Return the processing pipelines the loaded rules were built with, with
    /// their `${source.*}` references expanded.
    pub fn pipelines(&self) -> &[Pipeline] {
        &self.pipelines
    }

    /// Return the processing pipelines as configured, with their
    /// `${source.*}` references. Hot-reload builds the replacement engine
    /// from these, so a rebuild expands them with the current source values.
    pub fn configured_pipelines(&self) -> &[Pipeline] {
        &self.configured_pipelines
    }

    /// Return the correlation configuration.
    pub fn corr_config(&self) -> &CorrelationConfig {
        &self.corr_config
    }

    /// Whether detection results include the matched event.
    pub fn include_event(&self) -> bool {
        self.include_event
    }

    /// Set whether detection results include the matched event, on the
    /// loaded engine and on every engine a later `load_rules()` builds.
    ///
    /// Rules that set `rsigma.include_event: "true"` keep their event either
    /// way.
    pub fn set_include_event(&mut self, include: bool) {
        self.include_event = include;
        match &mut self.engine {
            EngineVariant::DetectionOnly(engine) => engine.set_include_event(include),
            EngineVariant::WithCorrelations(engine) => engine.set_include_event(include),
            EngineVariant::Routed(router) => router.set_include_event(include),
            EngineVariant::Rulesets(engines) => engines.set_include_event(include),
        }
    }

    /// Export correlation state as a serializable snapshot.
    /// Returns `None` if the engine is detection-only (no correlation state to persist).
    pub fn export_state(&self) -> Option<CorrelationSnapshot> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => None,
            EngineVariant::WithCorrelations(engine) => Some(engine.export_state()),
            EngineVariant::Routed(router) => router.export_state(),
            EngineVariant::Rulesets(engines) => Some(engines.export_state()),
        }
    }

    /// Read-only introspection of the correlation window state, filtered by
    /// correlation id and/or group-key substring. `None` for a detection-only
    /// engine or a routed engine with no correlation rules.
    pub fn introspect_correlations(
        &self,
        id: Option<&str>,
        group: Option<&str>,
    ) -> Option<CorrelationStateSnapshot> {
        self.introspect_correlations_for_tenant(id, group, None)
    }

    /// Like [`introspect_correlations`](Self::introspect_correlations), keeping
    /// only groups owned by `tenant` when it is set.
    pub fn introspect_correlations_for_tenant(
        &self,
        id: Option<&str>,
        group: Option<&str>,
        tenant: Option<&rsigma_eval::TenantId>,
    ) -> Option<CorrelationStateSnapshot> {
        match &self.engine {
            EngineVariant::DetectionOnly(_) => None,
            EngineVariant::WithCorrelations(engine) => {
                Some(engine.introspect_for_tenant(id, group, tenant))
            }
            EngineVariant::Routed(router) => {
                router.correlation_introspect_for_tenant(id, group, tenant)
            }
            EngineVariant::Rulesets(engines) => {
                let mut snapshot = CorrelationStateSnapshot {
                    correlations: Vec::new(),
                    groups: Vec::new(),
                };
                for (ruleset, mut part) in engines.introspect_filtered_for_tenant(id, group, tenant)
                {
                    for row in &mut part.correlations {
                        row.ruleset = Some(ruleset.clone());
                    }
                    for row in &mut part.groups {
                        row.ruleset = Some(ruleset.clone());
                    }
                    snapshot.correlations.extend(part.correlations);
                    snapshot.groups.extend(part.groups);
                }
                Some(snapshot)
            }
        }
    }

    /// Import previously exported correlation state.
    /// Returns `true` if the import succeeded, `false` if the snapshot version
    /// is incompatible. No-op (returns `true`) if the engine is detection-only.
    pub fn import_state(&mut self, snapshot: &CorrelationSnapshot) -> bool {
        self.import_state_detailed(snapshot).is_some()
    }

    /// Like [`import_state`](Self::import_state), returning the restored and
    /// discarded entry counts.
    pub fn import_state_detailed(
        &mut self,
        snapshot: &CorrelationSnapshot,
    ) -> Option<rsigma_eval::ImportStats> {
        match &mut self.engine {
            EngineVariant::WithCorrelations(engine) => {
                engine.import_state_detailed(snapshot.clone())
            }
            EngineVariant::Routed(router) => router.import_state_detailed(snapshot.clone()),
            EngineVariant::DetectionOnly(_) => Some(rsigma_eval::ImportStats::default()),
            EngineVariant::Rulesets(engines) => engines.import_state_detailed(snapshot),
        }
    }
}

fn into_unit(variant: EngineVariant) -> UnitEngine {
    match variant {
        EngineVariant::DetectionOnly(engine) => UnitEngine::Detection(engine),
        EngineVariant::WithCorrelations(engine) => UnitEngine::Correlation(engine),
        EngineVariant::Routed(router) => UnitEngine::Routed(router),
        EngineVariant::Rulesets(_) => unreachable!("rulesets do not nest"),
    }
}

fn set_variant_runtime_placeholder_budget(variant: &mut EngineVariant, steps: u64) {
    match variant {
        EngineVariant::DetectionOnly(engine) => engine.set_runtime_placeholder_budget(steps),
        EngineVariant::WithCorrelations(engine) => engine.set_runtime_placeholder_budget(steps),
        EngineVariant::Routed(router) => router.set_runtime_placeholder_budget(steps),
        EngineVariant::Rulesets(engines) => engines.set_runtime_placeholder_budget(steps),
    }
}

fn variant_stats(variant: &EngineVariant, parse_errors: usize) -> EngineStats {
    match variant {
        EngineVariant::DetectionOnly(engine) => EngineStats {
            detection_rules: engine.rule_count(),
            correlation_rules: 0,
            state_entries: 0,
            parse_errors,
            runtime_placeholder_rules: 0,
        },
        EngineVariant::WithCorrelations(engine) => EngineStats {
            detection_rules: engine.detection_rule_count(),
            correlation_rules: engine.correlation_rule_count(),
            state_entries: engine.state_count(),
            parse_errors,
            runtime_placeholder_rules: 0,
        },
        EngineVariant::Routed(router) => EngineStats {
            detection_rules: router.detection_rule_count(),
            correlation_rules: router.correlation_rule_count(),
            state_entries: router.state_count(),
            parse_errors,
            runtime_placeholder_rules: 0,
        },
        EngineVariant::Rulesets(engines) => EngineStats {
            detection_rules: engines.detection_rule_count(),
            correlation_rules: engines.correlation_rule_count(),
            state_entries: engines.state_entries(),
            parse_errors,
            runtime_placeholder_rules: 0,
        },
    }
}

fn variant_runtime_placeholder_rules(
    variant: &EngineVariant,
) -> Vec<rsigma_eval::RuntimePlaceholderRule> {
    match variant {
        EngineVariant::DetectionOnly(engine) => engine.rules_with_runtime_placeholders(),
        EngineVariant::WithCorrelations(engine) => engine.rules_with_runtime_placeholders(),
        EngineVariant::Routed(router) => router.rules_with_runtime_placeholders(),
        EngineVariant::Rulesets(engines) => rsigma_eval::RuntimePlaceholderRule::merge(
            engines
                .units()
                .iter()
                .map(|unit| unit.engine.rules_with_runtime_placeholders()),
        ),
    }
}

fn load_collection(path: &Path, follow_external_links: bool) -> Result<SigmaCollection, String> {
    let collection = if path.is_dir() {
        let options =
            rsigma_parser::walk::WalkOptions::new().follow_external_links(follow_external_links);
        rsigma_ir::document::parse_rules_directory(path, &options)
            .map_err(|e| format!("Error loading rules from {}: {e}", path.display()))?
    } else {
        rsigma_ir::document::parse_rules_file(path)
            .map_err(|e| format!("Error loading rule {}: {e}", path.display()))?
    };

    if collection.has_errors() {
        tracing::warn!(
            count = collection.error_count(),
            "Parse errors while loading rules"
        );
        for (i, err) in collection.errors().take(3).enumerate() {
            tracing::warn!(index = i + 1, error = %err, "Rule parse error detail");
        }
    }
    if collection.warning_count() > 0 {
        tracing::warn!(
            count = collection.warning_count(),
            "Parse warnings while loading rules"
        );
        for (i, warning) in collection.warnings().take(3).enumerate() {
            tracing::warn!(index = i + 1, warning = %warning, "Rule parse warning detail");
        }
    }

    Ok(collection)
}

fn check_parse_errors(collection: &SigmaCollection, strict: bool) -> Result<(), String> {
    let no_rules = collection.rules.is_empty() && collection.correlations.is_empty();
    let errors = collection.error_count();
    let Some(first) = collection.errors().next() else {
        if no_rules {
            tracing::warn!("No detection or correlation rules found");
        }
        return Ok(());
    };
    if strict {
        return Err(format!(
            "{errors} rule parse error(s) with strict rule loading enabled; first: {first}"
        ));
    }
    if no_rules {
        return Err(format!(
            "No rules loaded: every rule failed to parse ({errors} parse error(s)); first: {first}"
        ));
    }
    Ok(())
}

/// The loaded rules, by the identity each carries on its results (its id,
/// or its title when it has none), with the tenants whose events each one
/// evaluates.
#[derive(Debug, Clone, Default)]
pub struct RuleIdentities {
    rules: std::collections::HashMap<String, RuleTenants>,
}

/// The tenants a rule evaluates: every tenant when any ruleset holding it is
/// unbound, otherwise the union of its rulesets' `tenants`.
#[derive(Debug, Clone)]
enum RuleTenants {
    Every,
    Only(std::collections::HashSet<TenantId>),
}

impl RuleIdentities {
    /// Add every rule in `collection`, evaluated for `tenants` (empty means
    /// every tenant).
    fn add(&mut self, collection: &SigmaCollection, tenants: &[TenantId]) {
        let ids = collection
            .rules
            .iter()
            .map(|rule| rule.id.as_ref().unwrap_or(&rule.title))
            .chain(
                collection
                    .correlations
                    .iter()
                    .map(|rule| rule.id.as_ref().unwrap_or(&rule.title)),
            );
        for id in ids {
            let entry = self.rules.entry(id.clone());
            if tenants.is_empty() {
                *entry.or_insert(RuleTenants::Every) = RuleTenants::Every;
                continue;
            }
            match entry.or_insert_with(|| RuleTenants::Only(Default::default())) {
                RuleTenants::Every => {}
                RuleTenants::Only(set) => set.extend(tenants.iter().cloned()),
            }
        }
    }

    /// Whether some loaded rule carries `rule_id`.
    pub fn contains(&self, rule_id: &str) -> bool {
        self.rules.contains_key(rule_id)
    }

    /// Whether a rule carrying `rule_id` evaluates `tenant`'s events. With
    /// no tenant (tenancy off, or a caller that sees every tenant), any
    /// loaded rule counts.
    pub fn evaluates(&self, tenant: Option<&TenantId>, rule_id: &str) -> bool {
        match (self.rules.get(rule_id), tenant) {
            (None, _) => false,
            (Some(_), None) | (Some(RuleTenants::Every), _) => true,
            (Some(RuleTenants::Only(tenants)), Some(tenant)) => tenants.contains(tenant),
        }
    }
}

/// Re-read and parse all pipeline files from disk, sorted by priority.
///
/// Pipeline files that still declare an inline `sources:` block are rejected
/// by [`parse_pipeline_file`] with a hint pointing at `rsigma rule
/// migrate-sources`, so a stale deprecated pipeline surfaces as a hard reload
/// error rather than silently loading.
fn reload_pipelines(paths: &[PathBuf]) -> Result<Vec<Pipeline>, String> {
    let mut pipelines = Vec::with_capacity(paths.len());
    for path in paths {
        let pipeline = parse_pipeline_file(path)
            .map_err(|e| format!("Error reloading pipeline {}: {e}", path.display()))?;
        pipelines.push(pipeline);
    }
    pipelines.sort_by_key(|p| p.priority);
    Ok(pipelines)
}

/// Resolve dynamic sources in pipelines asynchronously.
///
/// Source declarations come from external `--source` files (`external`);
/// pipelines only carry `${source.*}` references. The external sources are
/// resolved once into a shared data map, then every dynamic pipeline has its
/// references and `include` directives expanded against it.
///
/// A cache-first fetch keeps `previous[id]` for an optional source with no
/// cached value. The values used are added to `used`.
#[allow(clippy::too_many_arguments)]
async fn resolve_pipelines_async(
    resolver: &Arc<dyn SourceResolver>,
    pipelines: &[Pipeline],
    external: &[DynamicSource],
    allow_remote_include: bool,
    fetch: SourceFetch,
    previous: &SourceValues,
    pinned: &SourceValues,
    used: &mut SourceValues,
) -> Result<Vec<Pipeline>, String> {
    if !pipelines.iter().any(|p| p.is_dynamic()) {
        return Ok(pipelines.to_vec());
    }

    let resolved = match fetch {
        SourceFetch::Fresh => sources::resolve_all(resolver.as_ref(), external).await,
        SourceFetch::CacheFirst => {
            sources::resolve_all_cache_first_pinned(resolver.as_ref(), external, previous, pinned)
                .await
        }
    };
    let resolved_data = resolved.map_err(|e| format!("Failed to resolve dynamic sources: {e}"))?;

    let mut resolved_pipelines = Vec::with_capacity(pipelines.len());
    for pipeline in pipelines {
        if pipeline.is_dynamic() {
            let mut expanded =
                TemplateExpander::expand_with_sources(pipeline, &resolved_data, external);
            sources::include::expand_includes(
                &mut expanded,
                &resolved_data,
                external,
                allow_remote_include,
            )?;
            resolved_pipelines.push(expanded);
        } else {
            resolved_pipelines.push(pipeline.clone());
        }
    }
    used.extend(resolved_data);
    Ok(resolved_pipelines)
}

/// Resolved source values by source id.
type SourceValues = std::collections::HashMap<String, serde_json::Value>;

/// Wait for `fut` from synchronous code running inside a Tokio runtime.
///
/// Only a multi-threaded runtime can do this: `block_in_place` panics on a
/// current-thread runtime, and blocking its only thread would also stall the
/// connection tasks the future may be waiting on. There the caller gets an
/// error instead, and the rules are not loaded with unresolved sources.
fn block_on_from_sync<F: Future>(
    handle: &tokio::runtime::Handle,
    fut: F,
) -> Result<F::Output, String> {
    if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
        return Err(
            "Resolving dynamic pipeline sources from load_rules needs a multi-threaded tokio \
             runtime; refusing to load rules with unresolved sources"
                .to_string(),
        );
    }
    Ok(tokio::task::block_in_place(|| handle.block_on(fut)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::pipeline::sources::{
        DataFormat, DynamicSource, ErrorPolicy, RefreshPolicy, SourceType,
    };

    const RULE_YAML: &str = r#"
title: TestRule
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
    product: test
detection:
    selection:
        EventID: 1
    condition: selection
"#;

    /// A dynamic pipeline that references an external source but declares
    /// none inline (the only form allowed since v0.19.0).
    const DYNAMIC_PIPELINE: &str = r#"
name: dynamic_pipeline
priority: 10
vars:
  feed: "${source.feed}"
transformations:
  - type: value_placeholders
"#;

    #[test]
    fn inline_sources_in_pipeline_file_fail_to_load() {
        // A pipeline file that still declares an inline `sources:` block is
        // rejected outright (the migration path is `rsigma rule
        // migrate-sources`), so a stale pipeline surfaces as a load error
        // rather than silently loading.
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rule.yml");
        std::fs::write(&rule_path, RULE_YAML).unwrap();

        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(
            &pipeline_path,
            r#"
name: legacy_pipeline_with_inline_sources
priority: 50
sources:
  - id: threat_feed
    type: file
    path: /tmp/does-not-matter.json
    format: json
transformations:
  - type: value_placeholders
"#,
        )
        .unwrap();

        let mut engine =
            RuntimeEngine::new(rule_path, Vec::new(), CorrelationConfig::default(), false);
        engine.set_pipeline_paths(vec![pipeline_path]);
        let err = engine
            .load_rules()
            .expect_err("inline sources must be rejected");
        assert!(
            err.contains("migrate-sources"),
            "error should point at the migration tool; got: {err}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn load_rules_fails_closed_when_dynamic_source_resolution_fails() {
        // A dynamic pipeline whose external source cannot resolve must surface
        // the error so callers (LogProcessor::reload_rules in particular) can
        // keep the previous engine active, rather than silently loading rules
        // with unexpanded `${source.*}` placeholders.
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rule.yml");
        std::fs::write(&rule_path, RULE_YAML).unwrap();

        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(&pipeline_path, DYNAMIC_PIPELINE).unwrap();
        let pipeline = parse_pipeline_file(&pipeline_path).unwrap();
        assert!(
            pipeline.is_dynamic(),
            "fixture should produce a dynamic pipeline"
        );

        // The external source points at a path that does not exist; the
        // resolver returns a SourceError on first read.
        let missing = dir.path().join("missing.json");
        let external = vec![DynamicSource {
            id: "feed".to_string(),
            source_type: SourceType::File {
                path: missing,
                format: DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: RefreshPolicy::Once,
            timeout: None,
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }];

        let mut engine = RuntimeEngine::new(
            rule_path,
            vec![pipeline],
            CorrelationConfig::default(),
            false,
        );
        engine.set_source_resolver(Arc::new(sources::DefaultSourceResolver::new()));
        engine.set_external_sources(external);

        let err = engine
            .load_rules()
            .expect_err("missing source must cause load_rules to fail closed");
        assert!(
            err.contains("Dynamic source resolution failed"),
            "error should explain the fail-closed path; got: {err}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn load_rules_refuses_dynamic_sources_on_a_current_thread_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rule.yml");
        std::fs::write(&rule_path, RULE_YAML).unwrap();
        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(&pipeline_path, DYNAMIC_PIPELINE).unwrap();
        let source_path = dir.path().join("feed.json");
        std::fs::write(&source_path, "[]").unwrap();
        let pipeline = parse_pipeline_file(&pipeline_path).unwrap();

        let mut engine = RuntimeEngine::new(
            rule_path,
            vec![pipeline],
            CorrelationConfig::default(),
            false,
        );
        engine.set_source_resolver(Arc::new(sources::DefaultSourceResolver::new()));
        engine.set_external_sources(vec![DynamicSource {
            id: "feed".to_string(),
            source_type: SourceType::File {
                path: source_path,
                format: DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: RefreshPolicy::Once,
            timeout: None,
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }]);

        let err = engine
            .load_rules()
            .expect_err("a current-thread runtime cannot resolve sources from load_rules");
        assert!(err.contains("multi-threaded"), "got: {err}");
        assert_eq!(
            engine.pipelines.len(),
            1,
            "the unresolved pipelines are kept for a retry"
        );
    }

    struct CountingResolver {
        fetches: std::sync::atomic::AtomicUsize,
        cached: std::sync::Mutex<Option<serde_json::Value>>,
    }

    #[async_trait::async_trait]
    impl SourceResolver for CountingResolver {
        async fn resolve(
            &self,
            source: &DynamicSource,
        ) -> Result<crate::sources::ResolvedValue, crate::sources::SourceError> {
            self.fetches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Some(data) = self.cached.lock().unwrap().clone() else {
                return Err(crate::sources::SourceError {
                    source_id: source.id.clone(),
                    kind: crate::sources::SourceErrorKind::Fetch("no value".into()),
                });
            };
            Ok(crate::sources::ResolvedValue {
                data,
                resolved_at: std::time::Instant::now(),
                from_cache: false,
            })
        }

        fn cached(&self, _source_id: &str) -> Option<serde_json::Value> {
            self.cached.lock().unwrap().clone()
        }
    }

    fn cached_feed_source() -> DynamicSource {
        DynamicSource {
            id: "feed".to_string(),
            source_type: SourceType::File {
                path: std::path::PathBuf::from("/unused"),
                format: DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: RefreshPolicy::Once,
            timeout: None,
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }
    }

    fn ruleset_binding(
        name: &str,
        root: &Path,
        pipelines: Vec<crate::ruleset::PipelineRef>,
    ) -> RulesetBinding {
        RulesetBinding {
            name: name.to_string(),
            spec: rsigma_parser::ruleset::RulesetSpec {
                sources: vec![root.join("rules")],
                ..Default::default()
            },
            pipelines,
            when_schemas: Vec::new(),
            tenants: Vec::new(),
        }
    }

    #[test]
    fn rulesets_load_and_stamp_results_in_order() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            let root = dir.path().join(name);
            std::fs::create_dir_all(root.join("rules")).unwrap();
            std::fs::write(root.join("rules/rule.yml"), RULE_YAML).unwrap();
        }
        let bindings = vec![
            ruleset_binding("a", &dir.path().join("a"), Vec::new()),
            ruleset_binding("b", &dir.path().join("b"), Vec::new()),
        ];
        let mut engine =
            RuntimeEngine::with_rulesets(bindings, CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        let value = serde_json::json!({"EventID": 1});
        let event = rsigma_eval::JsonEvent::borrow(&value);
        let results = engine.process_batch(&[&event]);
        assert_eq!(results[0].len(), 2);
        assert_eq!(results[0][0].header.ruleset.as_deref(), Some("a"));
        assert_eq!(results[0][1].header.ruleset.as_deref(), Some("b"));
    }

    const PLACEHOLDER_RULE: &str = "title: Known Hosts\nid: 9d4c1c2e-0000-4000-8000-000000000001\nlogsource:\n  product: test\ndetection:\n  selection:\n    EventID: 1\n  filter:\n    Host|contains|expand: '%known_hosts%'\n  condition: selection and not filter\n";

    #[test]
    fn runtime_placeholder_policy_parses_and_defaults_to_warn() {
        assert_eq!(
            RuntimePlaceholderPolicy::default(),
            RuntimePlaceholderPolicy::Warn
        );
        for policy in [
            RuntimePlaceholderPolicy::Allow,
            RuntimePlaceholderPolicy::Warn,
            RuntimePlaceholderPolicy::Reject,
        ] {
            assert_eq!(policy.to_string().parse(), Ok(policy));
        }
        assert!("strict".parse::<RuntimePlaceholderPolicy>().is_err());
    }

    #[test]
    fn runtime_placeholder_rules_are_counted_and_reject_refuses_the_load() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(rules.join("rule.yml"), RULE_YAML).unwrap();
        let mut engine = RuntimeEngine::new(
            rules.clone(),
            Vec::new(),
            CorrelationConfig::default(),
            false,
        );
        engine.set_runtime_placeholder_policy(RuntimePlaceholderPolicy::Reject);
        assert_eq!(engine.load_rules().unwrap().runtime_placeholder_rules, 0);

        std::fs::write(rules.join("placeholder.yml"), PLACEHOLDER_RULE).unwrap();
        let err = engine.load_rules().unwrap_err();
        assert!(
            err.contains("rule 'Known Hosts' fills %known_hosts%"),
            "got: {err}"
        );
        // The refused reload keeps the old rules.
        assert_eq!(engine.stats().detection_rules, 1);

        engine.set_runtime_placeholder_policy(RuntimePlaceholderPolicy::Warn);
        let stats = engine.load_rules().unwrap();
        assert_eq!(stats.detection_rules, 2);
        assert_eq!(stats.runtime_placeholder_rules, 1);
        assert_eq!(engine.stats().runtime_placeholder_rules, 1);
        let listed = engine.rules_with_runtime_placeholders();
        assert_eq!(listed[0].placeholders, ["known_hosts"]);

        engine.set_runtime_placeholder_policy(RuntimePlaceholderPolicy::Allow);
        assert_eq!(engine.load_rules().unwrap().runtime_placeholder_rules, 1);
    }

    #[test]
    fn rulesets_apply_the_runtime_placeholder_policy() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::write(root.join("rules/rule.yml"), PLACEHOLDER_RULE).unwrap();
        let mut engine = single_ruleset_engine(&root);
        assert_eq!(engine.load_rules().unwrap().runtime_placeholder_rules, 1);
        engine.set_runtime_placeholder_policy(RuntimePlaceholderPolicy::Reject);
        let err = engine.load_rules().unwrap_err();
        assert!(err.contains("%known_hosts%"), "got: {err}");
    }

    #[test]
    fn a_broken_ruleset_on_reload_keeps_the_old_engine() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::write(root.join("rules/rule.yml"), RULE_YAML).unwrap();
        let mut engine = RuntimeEngine::with_rulesets(
            vec![ruleset_binding("a", &root, Vec::new())],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        std::fs::remove_dir_all(root.join("rules")).unwrap();
        assert!(engine.load_rules().is_err());
        let value = serde_json::json!({"EventID": 1});
        let event = rsigma_eval::JsonEvent::borrow(&value);
        assert_eq!(engine.process_batch(&[&event])[0].len(), 1);
    }

    fn single_ruleset_engine(root: &Path) -> RuntimeEngine {
        RuntimeEngine::with_rulesets(
            vec![ruleset_binding("a", root, Vec::new())],
            CorrelationConfig::default(),
            false,
        )
    }

    #[test]
    fn a_ruleset_whose_rules_all_fail_to_parse_keeps_the_old_engine() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::write(root.join("rules/rule.yml"), RULE_YAML).unwrap();
        let mut engine = single_ruleset_engine(&root);
        engine.load_rules().unwrap();

        std::fs::write(root.join("rules/rule.yml"), "title: [unclosed\n").unwrap();
        let err = engine.load_rules().unwrap_err();
        assert!(
            err.contains("ruleset 'a'") && err.contains("every rule failed to parse"),
            "got: {err}"
        );
        let value = serde_json::json!({"EventID": 1});
        let event = rsigma_eval::JsonEvent::borrow(&value);
        assert_eq!(engine.process_batch(&[&event])[0].len(), 1);
    }

    #[test]
    fn strict_rules_reject_a_ruleset_with_a_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::write(root.join("rules/rule.yml"), RULE_YAML).unwrap();
        std::fs::write(root.join("rules/broken.yml"), "title: [unclosed\n").unwrap();
        let mut engine = single_ruleset_engine(&root);

        engine.set_strict_rules(true);
        let err = engine.load_rules().unwrap_err();
        assert!(
            err.contains("ruleset 'a'") && err.contains("strict rule loading"),
            "got: {err}"
        );

        engine.set_strict_rules(false);
        let stats = engine.load_rules().unwrap();
        assert_eq!(stats.detection_rules, 1);
        assert_eq!(stats.parse_errors, 1);
    }

    fn feed_source(path: PathBuf) -> Vec<DynamicSource> {
        vec![DynamicSource {
            id: "feed".to_string(),
            source_type: SourceType::File {
                path,
                format: DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: RefreshPolicy::Once,
            timeout: None,
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }]
    }

    fn engine_with_feed(resolver: Arc<CountingResolver>) -> RuntimeEngine {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("rule.yml");
        std::fs::write(&rule_path, RULE_YAML).unwrap();
        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(&pipeline_path, DYNAMIC_PIPELINE).unwrap();
        let pipeline = parse_pipeline_file(&pipeline_path).unwrap();
        let mut engine = RuntimeEngine::new(
            rule_path,
            vec![pipeline],
            CorrelationConfig::default(),
            false,
        );
        engine.set_source_resolver(resolver);
        engine.set_external_sources(vec![cached_feed_source()]);
        std::mem::forget(dir);
        engine
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cache_first_skips_a_hit_and_fetches_a_miss() {
        let resolver = Arc::new(CountingResolver {
            fetches: std::sync::atomic::AtomicUsize::new(0),
            cached: std::sync::Mutex::new(Some(serde_json::json!(["198.51.100.7"]))),
        });
        let mut hit = engine_with_feed(Arc::clone(&resolver));
        hit.set_source_fetch(SourceFetch::CacheFirst);
        hit.load_rules().expect("a cached value needs no fetch");
        assert_eq!(
            resolver.fetches.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        *resolver.cached.lock().unwrap() = None;
        resolver
            .fetches
            .store(0, std::sync::atomic::Ordering::SeqCst);
        let mut miss = engine_with_feed(resolver);
        miss.set_source_fetch(SourceFetch::CacheFirst);
        let err = miss
            .load_rules()
            .expect_err("a cache miss fetches, and this resolver has nothing");
        assert!(err.contains("no value"), "got: {err}");
        assert_eq!(miss.source_resolver().unwrap().cached("feed"), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ruleset_pipelines_resolve_dynamic_sources() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::write(
            root.join("rules/rule.yml"),
            "title: Feed\nid: feed\nlogsource:\n    category: test\ndetection:\n    selection:\n        Image|expand: '%feed%'\n    condition: selection\n",
        )
        .unwrap();
        let pipeline_path = dir.path().join("pipeline.yml");
        std::fs::write(&pipeline_path, DYNAMIC_PIPELINE).unwrap();
        let feed = dir.path().join("feed.json");
        let mut engine = RuntimeEngine::with_rulesets(
            vec![ruleset_binding(
                "a",
                &root,
                vec![crate::ruleset::PipelineRef::File(pipeline_path)],
            )],
            CorrelationConfig::default(),
            false,
        );
        engine.set_source_resolver(Arc::new(sources::DefaultSourceResolver::new()));
        engine.set_external_sources(feed_source(feed.clone()));

        let err = engine.load_rules().unwrap_err();
        assert!(
            err.contains("ruleset 'a'") && err.contains("Dynamic source resolution failed"),
            "a missing source must fail closed; got: {err}"
        );

        std::fs::write(&feed, r#"["whoami"]"#).unwrap();
        engine.load_rules().unwrap();
        let value = serde_json::json!({"Image": "whoami"});
        let event = rsigma_eval::JsonEvent::borrow(&value);
        assert_eq!(engine.process_batch(&[&event])[0].len(), 1);
    }

    #[test]
    fn file_pipelines_are_reparsed_on_reload_and_builtins_survive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::write(
            root.join("rules/rule.yml"),
            "title: Windows rule\nid: windows-rule\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n",
        )
        .unwrap();
        let pipeline_path = root.join("pipeline.yml");
        std::fs::write(
            &pipeline_path,
            "name: rename\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      EventID: process.path\n",
        )
        .unwrap();
        let sysmon = rsigma_eval::resolve_builtin_pipeline("sysmon")
            .unwrap()
            .unwrap();
        let binding = ruleset_binding(
            "a",
            &root,
            vec![
                crate::ruleset::PipelineRef::Builtin(sysmon),
                crate::ruleset::PipelineRef::File(pipeline_path.clone()),
            ],
        );
        let mut engine =
            RuntimeEngine::with_rulesets(vec![binding], CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        let first = serde_json::json!({"EventID": 1, "process.path": 1});
        assert_eq!(
            engine.process_batch(&[&rsigma_eval::JsonEvent::borrow(&first)])[0].len(),
            1
        );

        std::fs::write(
            &pipeline_path,
            "name: rename\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      EventID: process.id\n",
        )
        .unwrap();
        engine.load_rules().unwrap();

        let value = serde_json::json!({"EventID": 1, "process.id": 1});
        let event = rsigma_eval::JsonEvent::borrow(&value);
        assert_eq!(engine.process_batch(&[&event])[0].len(), 1);

        let without_event_id = serde_json::json!({"process.id": 1});
        assert_eq!(
            engine.process_batch(&[&rsigma_eval::JsonEvent::borrow(&without_event_id)])[0].len(),
            0,
            "the builtin sysmon pipeline must survive the reload"
        );
    }

    #[test]
    fn correlation_state_survives_reload_per_ruleset() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::write(
            root.join("rules/rule.yml"),
            r#"title: Whoami
id: whoami
logsource:
    product: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Burst
id: burst
correlation:
    type: event_count
    rules: [whoami]
    group-by: [EventID]
    timespan: 5m
    condition:
        gte: 2
"#,
        )
        .unwrap();
        let mut engine = RuntimeEngine::with_rulesets(
            vec![ruleset_binding("a", &root, Vec::new())],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        let first = serde_json::json!({"EventID": 1, "timestamp": "2026-01-01T00:00:00Z"});
        engine.process_batch(&[&rsigma_eval::JsonEvent::borrow(&first)]);
        engine.load_rules().unwrap();
        let second = serde_json::json!({"EventID": 1, "timestamp": "2026-01-01T00:00:30Z"});
        let results = engine.process_batch(&[&rsigma_eval::JsonEvent::borrow(&second)]);
        assert!(
            results[0].iter().any(|result| result.is_correlation()),
            "correlation state did not survive the reload"
        );
    }

    #[test]
    fn mixing_detection_and_correlation_rulesets_disables_concurrent_detection() {
        let dir = tempfile::tempdir().unwrap();
        let detection_root = dir.path().join("detection");
        std::fs::create_dir_all(detection_root.join("rules")).unwrap();
        std::fs::write(detection_root.join("rules/rule.yml"), RULE_YAML).unwrap();
        let correlation_root = dir.path().join("correlation");
        std::fs::create_dir_all(correlation_root.join("rules")).unwrap();
        std::fs::write(
            correlation_root.join("rules/rule.yml"),
            r#"title: Whoami
id: whoami
logsource:
    product: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Burst
id: burst
correlation:
    type: event_count
    rules: [whoami]
    group-by: [EventID]
    timespan: 5m
    condition:
        gte: 2
"#,
        )
        .unwrap();
        let mut engine = RuntimeEngine::with_rulesets(
            vec![
                ruleset_binding("detection", &detection_root, Vec::new()),
                ruleset_binding("correlation", &correlation_root, Vec::new()),
            ],
            CorrelationConfig::default(),
            false,
        );
        engine.load_rules().unwrap();
        assert!(!engine.allows_concurrent_detection());
    }

    /// One rule that leaves event retention to the engine, and one that asks
    /// for its event.
    const RETENTION_RULES_YAML: &str = r#"
title: Plain
id: plain
logsource:
    product: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Keeps
id: keeps
logsource:
    product: test
detection:
    selection:
        EventID: 1
    condition: selection
custom_attributes:
    rsigma.include_event: "true"
"#;

    const RETENTION_CORRELATION_YAML: &str = r#"
---
title: Counted
id: counted
logsource:
    product: test
detection:
    selection:
        EventID: 1
    condition: selection
---
title: Burst
id: burst
correlation:
    type: event_count
    rules: [counted]
    group-by: [EventID]
    timespan: 5m
    condition:
        gte: 100
"#;

    /// Rule id to whether its detection carried the event, for one event.
    fn retained_events(engine: &mut RuntimeEngine) -> Vec<(String, bool)> {
        let value = serde_json::json!({"EventID": 1});
        let event = rsigma_eval::JsonEvent::borrow(&value);
        let mut out: Vec<(String, bool)> = engine.process_batch(&[&event])[0]
            .iter()
            .filter_map(|r| {
                let body = r.as_detection()?;
                Some((r.header.rule_id.clone()?, body.event.is_some()))
            })
            .collect();
        out.sort();
        out
    }

    fn assert_toggle(mut engine: RuntimeEngine) {
        engine.load_rules().unwrap();
        let only_keeps = vec![("keeps".to_string(), true), ("plain".to_string(), false)];
        let both = vec![("keeps".to_string(), true), ("plain".to_string(), true)];
        assert_eq!(retained_events(&mut engine), only_keeps);

        engine.set_include_event(true);
        assert!(engine.include_event());
        assert_eq!(retained_events(&mut engine), both);

        engine.load_rules().unwrap();
        assert_eq!(
            retained_events(&mut engine),
            both,
            "a rule reload keeps the toggled value"
        );

        engine.set_include_event(false);
        assert!(!engine.include_event());
        assert_eq!(retained_events(&mut engine), only_keeps);
    }

    fn write_rules(dir: &Path, yaml: &str) -> PathBuf {
        let rules = dir.join("rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(rules.join("rules.yml"), yaml).unwrap();
        rules
    }

    #[test]
    fn include_event_toggles_on_a_detection_only_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rules = write_rules(dir.path(), RETENTION_RULES_YAML);
        let engine = RuntimeEngine::new(rules, Vec::new(), CorrelationConfig::default(), false);
        assert_toggle(engine);
    }

    #[test]
    fn include_event_toggles_on_a_correlation_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rules = write_rules(
            dir.path(),
            &format!("{RETENTION_RULES_YAML}{RETENTION_CORRELATION_YAML}"),
        );
        let mut engine = RuntimeEngine::new(rules, Vec::new(), CorrelationConfig::default(), false);
        engine.load_rules().unwrap();
        assert!(matches!(engine.engine, EngineVariant::WithCorrelations(_)));
        assert_toggle(engine);
    }

    #[test]
    fn include_event_toggles_on_a_routed_engine() {
        let dir = tempfile::tempdir().unwrap();
        let rules = write_rules(
            dir.path(),
            &format!("{RETENTION_RULES_YAML}{RETENTION_CORRELATION_YAML}"),
        );
        let mut engine = RuntimeEngine::new(rules, Vec::new(), CorrelationConfig::default(), false);
        engine.set_routing(Some(default_routing_spec()));
        engine.load_rules().unwrap();
        assert!(matches!(engine.engine, EngineVariant::Routed(_)));
        assert_toggle(engine);
    }

    fn default_routing_spec() -> RoutingSpec {
        RoutingSpec {
            classifier: SchemaClassifier::builtin(),
            plan: RoutingPlan::from_config(&rsigma_eval::RoutingConfig::default()),
            pipeline_sets: vec![Vec::new()],
            partition_rules: false,
        }
    }

    #[test]
    fn include_event_toggles_on_ruleset_engines() {
        let dir = tempfile::tempdir().unwrap();
        let detection_root = dir.path().join("detection");
        write_rules(&detection_root, RETENTION_RULES_YAML);
        let correlation_root = dir.path().join("correlation");
        write_rules(
            &correlation_root,
            &format!("{RETENTION_RULES_YAML}{RETENTION_CORRELATION_YAML}"),
        );

        let engine = RuntimeEngine::with_rulesets(
            vec![ruleset_binding("detection", &detection_root, Vec::new())],
            CorrelationConfig::default(),
            false,
        );
        assert_toggle(engine);

        let engine = RuntimeEngine::with_rulesets(
            vec![ruleset_binding(
                "correlation",
                &correlation_root,
                Vec::new(),
            )],
            CorrelationConfig::default(),
            false,
        );
        assert_toggle(engine);

        let mut engine = RuntimeEngine::with_rulesets(
            vec![ruleset_binding(
                "correlation",
                &correlation_root,
                Vec::new(),
            )],
            CorrelationConfig::default(),
            false,
        );
        engine.set_routing(Some(default_routing_spec()));
        engine.load_rules().unwrap();
        match &engine.engine {
            EngineVariant::Rulesets(engines) => {
                assert!(matches!(engines.units()[0].engine, UnitEngine::Routed(_)))
            }
            _ => panic!("expected ruleset engines"),
        }
        assert_toggle(engine);
    }
}
