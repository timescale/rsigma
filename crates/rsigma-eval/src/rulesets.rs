//! Several named rulesets evaluated side by side.
//!
//! Each [`RulesetUnit`] owns its own compiled engine, pipelines, and
//! correlation state. Units never share a router or a correlation store:
//! routing answers "which one pipeline set does this event belong to", while a
//! ruleset fan-out sends an event to several independent rule sets, and a
//! shared correlation store would double-count a rule that appears in more than
//! one ruleset.
//!
//! [`RulesetEngines`] fans an event out to the units that accept it, stamps the
//! ruleset name on every result, and keeps per-unit skip and route counters.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

use crate::SchemaClassifier;
use crate::correlation_engine::CorrelationEngine;
use crate::event::Event;
use crate::fields::RuleFieldSet;
use crate::result::EvaluationResult;
use crate::router::{RouteOutcome, SchemaRouter};
use crate::rule_metadata::RuleMetadataLookup;
use crate::tenant::{TenantId, tenant_at};
use crate::{CorrelationSnapshot, CorrelationStateSnapshot, Engine, ProcessResult};

/// The compiled engine behind one ruleset unit.
#[non_exhaustive]
pub enum UnitEngine {
    /// A stateless detection engine.
    Detection(Box<Engine>),
    /// A stateful detection and correlation engine.
    Correlation(Box<CorrelationEngine>),
    /// A schema router over one pipeline set.
    Routed(Box<SchemaRouter>),
}

impl UnitEngine {
    /// The rules that fill `expand` placeholders from event fields at match
    /// time in this unit.
    pub fn rules_with_runtime_placeholders(&self) -> Vec<crate::RuntimePlaceholderRule> {
        match self {
            UnitEngine::Detection(engine) => engine.rules_with_runtime_placeholders(),
            UnitEngine::Correlation(engine) => engine.rules_with_runtime_placeholders(),
            UnitEngine::Routed(router) => router.rules_with_runtime_placeholders(),
        }
    }

    /// Set global `include_event` on the engine. Takes effect for the next
    /// event evaluated.
    pub fn set_include_event(&mut self, include: bool) {
        match self {
            UnitEngine::Detection(engine) => engine.set_include_event(include),
            UnitEngine::Correlation(engine) => engine.set_include_event(include),
            UnitEngine::Routed(router) => router.set_include_event(include),
        }
    }

    /// Set the runtime placeholder budget of the unit's engines.
    pub fn set_runtime_placeholder_budget(&mut self, steps: u64) {
        match self {
            UnitEngine::Detection(engine) => engine.set_runtime_placeholder_budget(steps),
            UnitEngine::Correlation(engine) => engine.set_runtime_placeholder_budget(steps),
            UnitEngine::Routed(router) => router.set_runtime_placeholder_budget(steps),
        }
    }

    /// The rules whose runtime placeholder matches ran out of budget in the
    /// unit's engines.
    pub fn runtime_placeholder_budget_exceeded_rules(&self) -> Vec<crate::BudgetRunOut> {
        match self {
            UnitEngine::Detection(engine) => engine.runtime_placeholder_budget_exceeded_rules(),
            UnitEngine::Correlation(engine) => engine.runtime_placeholder_budget_exceeded_rules(),
            UnitEngine::Routed(router) => router.runtime_placeholder_budget_exceeded_rules(),
        }
    }
}

/// One named ruleset unit: its name, schema bindings, engine, and the field
/// set its rules reference after pipelines.
pub struct RulesetUnit {
    /// Ruleset name, stamped on every result the unit produces.
    pub name: Arc<str>,
    /// Schema names that admit an event to this unit. Empty means every event.
    pub when_schemas: Vec<String>,
    /// Tenant ids admitted to this unit. Empty means every tenant.
    pub tenants: Vec<TenantId>,
    /// The compiled engine for this unit.
    pub engine: UnitEngine,
    /// Post-pipeline field set for this unit's collection.
    pub field_set: RuleFieldSet,
}

/// Whether a ruleset bound to `bound` evaluates events of `tenant`: an
/// unbound ruleset takes every event, and a bound one only events of a tenant
/// it names, so an untenanted event reaches only unbound rulesets.
pub fn ruleset_admits_tenant(bound: &[TenantId], tenant: Option<&TenantId>) -> bool {
    bound.is_empty() || tenant.is_some_and(|tenant| bound.contains(tenant))
}

/// Whether a ruleset bound to `bound` is visible to a reader scoped to
/// `reader`: a reader scoped to no tenant (an `all_tenants` caller, or a
/// daemon without tenancy) sees every ruleset, and a scoped reader sees the
/// unbound rulesets and those bound to its tenant.
pub fn ruleset_visible_to(bound: &[TenantId], reader: Option<&TenantId>) -> bool {
    reader.is_none() || ruleset_admits_tenant(bound, reader)
}

/// One ruleset's loaded rule counts and schema bindings, for status and stats.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RulesetStats {
    /// Ruleset name.
    pub name: Arc<str>,
    /// Loaded detection rules.
    pub detection_rules: usize,
    /// Loaded correlation rules.
    pub correlation_rules: usize,
    /// Schema names that admit an event to this ruleset.
    pub when_schemas: Vec<String>,
    /// Tenant ids admitted to this ruleset. Empty means every tenant.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tenants: Vec<TenantId>,
}

/// Routing outcomes counted across a single routed unit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteCounts {
    /// Events with an unrecognized schema that were evaluated against the
    /// default set.
    pub unknown: u64,
    /// Events dropped without evaluation.
    pub dropped: u64,
    /// Events dropped and flagged as an error.
    pub errored: u64,
}

impl RouteCounts {
    fn record(&mut self, outcome: RouteOutcome) {
        match outcome {
            RouteOutcome::Evaluated => {}
            RouteOutcome::EvaluatedUnknown => self.unknown += 1,
            RouteOutcome::Dropped => self.dropped += 1,
            RouteOutcome::Errored => self.errored += 1,
        }
    }
}

/// Introspection of one ruleset's correlation state, as returned per ruleset
/// by [`RulesetEngines::introspect`].
pub type CorrelationIntrospection = CorrelationStateSnapshot;

/// Construction errors for [`RulesetEngines`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RulesetEnginesError {
    /// No rulesets were supplied.
    #[error("at least one ruleset is required")]
    Empty,
    /// Two rulesets share a name.
    #[error("duplicate ruleset name '{0}'")]
    DuplicateName(String),
    /// A routed unit was supplied alongside another unit.
    #[error("schema routing supports exactly one ruleset, found {0}")]
    RoutedWithOthers(usize),
    /// A routed unit carries a `when` binding.
    #[error("ruleset '{0}' cannot use `when` with schema routing")]
    RoutedWithWhen(String),
    /// A unit carries `when` but no classifier is configured.
    #[error("ruleset '{0}' has `when` but no schema classifier is configured")]
    WhenWithoutClassifier(String),
    /// A `when` schema is not known to the classifier.
    #[error(
        "ruleset '{name}' references unknown schema '{schema}'; known schemas: {}",
        known.join(", ")
    )]
    UnknownSchema {
        /// Ruleset name.
        name: String,
        /// Unknown schema name.
        schema: String,
        /// Known schema names.
        known: Vec<String>,
    },
}

/// A fan-out over independent named rulesets.
pub struct RulesetEngines {
    units: Vec<RulesetUnit>,
    classifier: Option<Arc<SchemaClassifier>>,
    skipped: Vec<AtomicU64>,
    unreported_skips: Vec<AtomicU64>,
    route_counts: RouteCounts,
}

impl RulesetEngines {
    /// Build a fan-out from units and an optional schema classifier.
    ///
    /// Validation fails on an empty list, duplicate names, a routed unit with
    /// other units or with `when`, `when` without a classifier, and `when`
    /// schemas the classifier does not know.
    pub fn new(
        units: Vec<RulesetUnit>,
        classifier: Option<Arc<SchemaClassifier>>,
    ) -> Result<Self, RulesetEnginesError> {
        if units.is_empty() {
            return Err(RulesetEnginesError::Empty);
        }

        let mut names = std::collections::HashSet::new();
        for unit in &units {
            if !names.insert(unit.name.clone()) {
                return Err(RulesetEnginesError::DuplicateName(unit.name.to_string()));
            }
        }

        if let Some(unit) = units
            .iter()
            .find(|unit| matches!(unit.engine, UnitEngine::Routed(_)))
        {
            if units.len() != 1 {
                return Err(RulesetEnginesError::RoutedWithOthers(units.len()));
            }
            if !unit.when_schemas.is_empty() {
                return Err(RulesetEnginesError::RoutedWithWhen(unit.name.to_string()));
            }
        }

        if units.iter().any(|unit| !unit.when_schemas.is_empty()) {
            let Some(classifier) = &classifier else {
                let name = units
                    .iter()
                    .find(|unit| !unit.when_schemas.is_empty())
                    .map(|unit| unit.name.to_string())
                    .unwrap_or_default();
                return Err(RulesetEnginesError::WhenWithoutClassifier(name));
            };
            let known: Vec<String> = classifier
                .schema_names()
                .into_iter()
                .map(str::to_string)
                .collect();
            for unit in &units {
                for schema in &unit.when_schemas {
                    if !known
                        .iter()
                        .any(|known| classifier.satisfies(known, schema))
                    {
                        return Err(RulesetEnginesError::UnknownSchema {
                            name: unit.name.to_string(),
                            schema: schema.clone(),
                            known: known.clone(),
                        });
                    }
                }
            }
        }

        let skipped = units.iter().map(|_| AtomicU64::new(0)).collect::<Vec<_>>();
        let unreported_skips = units.iter().map(|_| AtomicU64::new(0)).collect::<Vec<_>>();

        Ok(Self {
            units,
            classifier,
            skipped,
            unreported_skips,
            route_counts: RouteCounts::default(),
        })
    }

    /// The configured units, in declaration order.
    pub fn units(&self) -> &[RulesetUnit] {
        &self.units
    }

    /// Set global `include_event` on every unit's engine. Takes effect for
    /// the next event evaluated.
    pub fn set_include_event(&mut self, include: bool) {
        for unit in &mut self.units {
            unit.engine.set_include_event(include);
        }
    }

    /// Set the runtime placeholder budget of every unit (see
    /// [`crate::Engine::set_runtime_placeholder_budget`]).
    pub fn set_runtime_placeholder_budget(&mut self, steps: u64) {
        for unit in &mut self.units {
            unit.engine.set_runtime_placeholder_budget(steps);
        }
    }

    /// Runtime placeholder matches that ran out of budget across units.
    pub fn runtime_placeholder_budget_exceeded_total(&self) -> u64 {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Detection(engine) => engine.runtime_placeholder_budget_exceeded_total(),
                UnitEngine::Correlation(engine) => {
                    engine.runtime_placeholder_budget_exceeded_total()
                }
                UnitEngine::Routed(router) => router.runtime_placeholder_budget_exceeded_total(),
            })
            .sum()
    }

    /// Loaded rule counts and schema bindings for every unit.
    pub fn ruleset_stats(&self) -> Vec<RulesetStats> {
        self.units
            .iter()
            .map(|unit| RulesetStats {
                name: unit.name.clone(),
                detection_rules: unit_detection_rule_count(unit),
                correlation_rules: unit_correlation_rule_count(unit),
                when_schemas: unit.when_schemas.clone(),
                tenants: unit.tenants.clone(),
            })
            .collect()
    }

    /// Cumulative events refused by each unit's `when` binding.
    pub fn skipped_totals(&self) -> Vec<(Arc<str>, u64)> {
        self.units
            .iter()
            .zip(&self.skipped)
            .map(|(unit, skipped)| (unit.name.clone(), skipped.load(Ordering::Relaxed)))
            .collect()
    }

    /// Events refused by each unit's `when` binding since the previous call.
    ///
    /// Each call drains the counters, so concurrent callers report every skip
    /// exactly once. [`Self::skipped_totals`] keeps counting cumulatively.
    pub fn take_skipped(&self) -> Vec<(Arc<str>, u64)> {
        self.units
            .iter()
            .zip(&self.unreported_skips)
            .map(|(unit, pending)| (unit.name.clone(), pending.swap(0, Ordering::Relaxed)))
            .collect()
    }

    /// Routing outcomes counted by [`Self::process_event`] and
    /// [`Self::process_batch_counted`] for a routed unit.
    ///
    /// The other batch methods do not update these counts; a routed unit reports its
    /// outcomes through its router on those paths.
    pub fn route_counts(&self) -> RouteCounts {
        self.route_counts
    }

    /// Summed detection rule count across units.
    pub fn detection_rule_count(&self) -> usize {
        self.units.iter().map(unit_detection_rule_count).sum()
    }

    /// Summed correlation rule count across units.
    pub fn correlation_rule_count(&self) -> usize {
        self.units.iter().map(unit_correlation_rule_count).sum()
    }

    /// Summed live correlation state entries across units.
    pub fn state_entries(&self) -> usize {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.state_count(),
                UnitEngine::Routed(router) => router.state_count(),
            })
            .sum()
    }

    /// Whether concurrent stateless detection is available.
    pub fn allows_concurrent_detection(&self) -> bool {
        self.units
            .iter()
            .all(|unit| matches!(unit.engine, UnitEngine::Detection(_)))
    }

    /// Static per-schema logsource pruning summary, summed over routed units.
    pub fn schema_pruning_summary(&self) -> Vec<crate::SchemaPruning> {
        let mut out = Vec::new();
        for unit in &self.units {
            if let UnitEngine::Routed(router) = &unit.engine {
                out.extend(router.schema_pruning_summary());
            }
        }
        out
    }

    /// Total rule candidates pruned by logsource across units.
    pub fn logsource_pruned_total(&self) -> u64 {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Detection(engine) => engine.logsource_pruned_total(),
                UnitEngine::Correlation(engine) => engine.logsource_pruned_total(),
                UnitEngine::Routed(router) => router.logsource_pruned_total(),
            })
            .sum()
    }

    /// Total evaluate calls with no extractable event logsource across units.
    pub fn logsource_absent_total(&self) -> u64 {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Detection(engine) => engine.logsource_absent_total(),
                UnitEngine::Correlation(engine) => engine.logsource_absent_total(),
                UnitEngine::Routed(router) => router.logsource_absent_total(),
            })
            .sum()
    }

    /// Fields the cross-rule AC index left without an automaton, summed over
    /// every unit's engines. Available behind the `daachorse-index` Cargo
    /// feature.
    #[cfg(feature = "daachorse-index")]
    pub fn cross_rule_ac_unindexed_fields(&self) -> usize {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Detection(engine) => engine.cross_rule_ac_unindexed_fields(),
                UnitEngine::Correlation(engine) => engine.cross_rule_ac_unindexed_fields(),
                UnitEngine::Routed(router) => router.cross_rule_ac_unindexed_fields(),
            })
            .sum()
    }

    /// Total events evaluated without their schema's implied logsource
    /// because the classification was ambiguous, across routed units.
    pub fn logsource_ambiguous_total(&self) -> u64 {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Routed(router) => router.logsource_ambiguous_total(),
                UnitEngine::Detection(_) | UnitEngine::Correlation(_) => 0,
            })
            .sum()
    }

    /// Whether any unit carries correlation state.
    pub fn has_correlations(&self) -> bool {
        self.units.iter().any(|unit| match &unit.engine {
            UnitEngine::Detection(_) => false,
            UnitEngine::Correlation(_) => true,
            UnitEngine::Routed(router) => router.has_correlations(),
        })
    }

    /// Union of every unit's post-pipeline rule field set.
    pub fn rule_field_set(&self) -> RuleFieldSet {
        let mut set = RuleFieldSet::default();
        for unit in &self.units {
            set.extend(unit.field_set.clone());
        }
        set
    }

    /// Resolve a rule key across every unit. Differently overlaid copies of the
    /// same rule report [`RuleMetadataLookup::Ambiguous`].
    pub fn rule_metadata(&self, key: &str) -> RuleMetadataLookup {
        self.collect_metadata(key, |_| true)
    }

    /// Resolve a rule key across the units that evaluate events of `tenant`
    /// (see [`ruleset_admits_tenant`]), so documentation for one tenant's
    /// incident never comes from a ruleset bound only to other tenants.
    pub fn rule_metadata_for_tenant(
        &self,
        key: &str,
        tenant: Option<&TenantId>,
    ) -> RuleMetadataLookup {
        self.collect_metadata(key, |unit| ruleset_admits_tenant(&unit.tenants, tenant))
    }

    fn collect_metadata(
        &self,
        key: &str,
        include: impl Fn(&RulesetUnit) -> bool,
    ) -> RuleMetadataLookup {
        let mut variants = Vec::new();
        for unit in self.units.iter().filter(|unit| include(unit)) {
            match &unit.engine {
                UnitEngine::Detection(engine) => engine.collect_rule_metadata(key, &mut variants),
                UnitEngine::Correlation(engine) => engine.collect_rule_metadata(key, &mut variants),
                UnitEngine::Routed(router) => {
                    variants.extend(router.rule_metadata(key).variants().iter().cloned())
                }
            }
        }
        RuleMetadataLookup::from_variants(variants)
    }

    /// Process one event through every unit that accepts it.
    pub fn process_event<E: Event>(&mut self, event: &E) -> ProcessResult {
        self.process_event_for_tenant(event, None)
    }

    /// Process one event as `tenant` through every unit that accepts it.
    ///
    /// A unit bound to tenants accepts only events carrying one of them; an
    /// unbound unit accepts every tenant.
    pub fn process_event_for_tenant<E: Event>(
        &mut self,
        event: &E,
        tenant: Option<&TenantId>,
    ) -> ProcessResult {
        let accepted = self.acceptance(event, tenant);
        let mut results = Vec::new();
        let units = &mut self.units;
        for (index, unit) in units.iter_mut().enumerate() {
            if !accepted[index] {
                count_skip(&self.skipped, &self.unreported_skips, index);
                continue;
            }
            let mut batch = match &mut unit.engine {
                UnitEngine::Detection(engine) => engine.evaluate(event),
                UnitEngine::Correlation(engine) => engine.process_event_for_tenant(event, tenant),
                UnitEngine::Routed(router) => {
                    let routed = router.route_for_tenant(event, tenant);
                    self.route_counts.record(routed.outcome);
                    routed.results
                }
            };
            stamp_results(&unit.name, &mut batch);
            results.extend(batch);
        }
        results
    }

    /// Process a batch through every unit that accepts each event.
    ///
    /// Results are scattered back to their event positions in unit declaration
    /// order.
    pub fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
        self.process_batch_for_tenants(events, &[])
    }

    /// Process a batch and accumulate [`Self::route_counts`] as if each
    /// accepted event had been passed to [`Self::process_event`].
    pub fn process_batch_counted<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
        self.process_batch_inner(events, &[], true)
    }

    /// Process a batch with a parallel tenant slice, scattering results back
    /// to their event positions.
    ///
    /// `tenants` is empty (every event untenanted) or exactly parallel to
    /// `events`; any other length logs and returns empty results.
    pub fn process_batch_for_tenants<E: Event + Sync>(
        &mut self,
        events: &[&E],
        tenants: &[Option<TenantId>],
    ) -> Vec<ProcessResult> {
        self.process_batch_inner(events, tenants, false)
    }

    fn process_batch_inner<E: Event + Sync>(
        &mut self,
        events: &[&E],
        tenants: &[Option<TenantId>],
        count_routes: bool,
    ) -> Vec<ProcessResult> {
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

        let accepted = self.batch_acceptance(events, tenants);

        let mut output: Vec<ProcessResult> = vec![Vec::new(); events.len()];
        let units = &mut self.units;
        for (unit_index, unit) in units.iter_mut().enumerate() {
            let indices: Vec<usize> = accepted[unit_index]
                .iter()
                .enumerate()
                .filter_map(|(event_index, accepted)| accepted.then_some(event_index))
                .collect();
            if indices.is_empty() {
                continue;
            }
            let sub_events: Vec<&E> = indices.iter().map(|index| events[*index]).collect();
            let sub_tenants: Vec<Option<TenantId>> = if tenants.is_empty() {
                Vec::new()
            } else {
                indices
                    .iter()
                    .map(|index| tenants[*index].clone())
                    .collect()
            };
            let results = match &mut unit.engine {
                UnitEngine::Detection(engine) => engine.evaluate_batch(&sub_events),
                UnitEngine::Correlation(engine) => {
                    engine.process_batch_for_tenants(&sub_events, &sub_tenants)
                }
                UnitEngine::Routed(router) if count_routes => {
                    debug_assert!(tenants.is_empty());
                    router
                        .process_batch_with_outcomes(&sub_events)
                        .into_iter()
                        .map(|(results, outcome)| {
                            self.route_counts.record(outcome);
                            results
                        })
                        .collect()
                }
                UnitEngine::Routed(router) => {
                    router.process_batch_for_tenants(&sub_events, &sub_tenants)
                }
            };
            for (sub_index, mut batch) in results.into_iter().enumerate() {
                stamp_results(&unit.name, &mut batch);
                output[indices[sub_index]].extend(batch);
            }
        }
        output
    }

    /// Stateless detection for every unit, when every unit is detection-only.
    ///
    /// Returns `None` when any unit carries correlation state or a router.
    pub fn detect_batch<E: Event + Sync>(&self, events: &[&E]) -> Option<Vec<ProcessResult>> {
        self.detect_batch_for_tenants(events, &[])
    }

    /// Like [`detect_batch`](Self::detect_batch) with a parallel tenant slice.
    pub fn detect_batch_for_tenants<E: Event + Sync>(
        &self,
        events: &[&E],
        tenants: &[Option<TenantId>],
    ) -> Option<Vec<ProcessResult>> {
        if self
            .units
            .iter()
            .any(|unit| !matches!(unit.engine, UnitEngine::Detection(_)))
        {
            return None;
        }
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
            return Some(vec![ProcessResult::new(); events.len()]);
        }

        let accepted = self.batch_acceptance(events, tenants);

        let mut output: Vec<ProcessResult> = vec![Vec::new(); events.len()];
        for (unit_index, unit) in self.units.iter().enumerate() {
            let UnitEngine::Detection(engine) = &unit.engine else {
                continue;
            };
            let indices: Vec<usize> = accepted[unit_index]
                .iter()
                .enumerate()
                .filter_map(|(event_index, accepted)| accepted.then_some(event_index))
                .collect();
            if indices.is_empty() {
                continue;
            }
            let sub_events: Vec<&E> = indices.iter().map(|index| events[*index]).collect();
            let results = engine.evaluate_batch(&sub_events);
            for (sub_index, mut batch) in results.into_iter().enumerate() {
                stamp_results(&unit.name, &mut batch);
                output[indices[sub_index]].extend(batch);
            }
        }
        Some(output)
    }

    /// Entries evicted because a tenant hit its correlation quota since the
    /// previous call, summed across units.
    pub fn take_tenant_quota_evictions(&mut self) -> u64 {
        self.units
            .iter_mut()
            .map(|unit| match &mut unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.take_tenant_quota_evictions(),
                UnitEngine::Routed(router) => router.take_tenant_quota_evictions(),
            })
            .sum()
    }

    /// Entries evicted because a correlation store hit `max_state_entries`
    /// since the previous call, summed across units.
    pub fn take_cap_evictions(&mut self) -> u64 {
        self.units
            .iter_mut()
            .map(|unit| match &mut unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.take_cap_evictions(),
                UnitEngine::Routed(router) => router.take_cap_evictions(),
            })
            .sum()
    }

    /// In-window correlation entries dropped by a per-group entry cap since
    /// the previous call, summed across units.
    pub fn take_window_truncations(&mut self) -> u64 {
        self.units
            .iter_mut()
            .map(|unit| match &mut unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.take_window_truncations(),
                UnitEngine::Routed(router) => router.take_window_truncations(),
            })
            .sum()
    }

    /// Events skipped by `require_tenant` since the previous call, summed across
    /// units.
    pub fn take_untenanted_skipped(&mut self) -> u64 {
        self.units
            .iter_mut()
            .map(|unit| match &mut unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.take_untenanted_skipped(),
                UnitEngine::Routed(router) => router.take_untenanted_skipped(),
            })
            .sum()
    }

    /// Events skipped for a future timestamp since the previous call, summed
    /// across units.
    pub fn take_future_skipped(&mut self) -> u64 {
        self.units
            .iter_mut()
            .map(|unit| match &mut unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.take_future_skipped(),
                UnitEngine::Routed(router) => router.take_future_skipped(),
            })
            .sum()
    }

    /// Whether any unit has an absence correlation.
    pub fn has_absence_correlations(&self) -> bool {
        self.units.iter().any(|unit| match &unit.engine {
            UnitEngine::Detection(_) => false,
            UnitEngine::Correlation(engine) => engine.has_absence_correlations(),
            UnitEngine::Routed(router) => router.has_absence_correlations(),
        })
    }

    /// Tenants with a non-empty absence deadline index, across every unit.
    pub fn absence_tenants(&self) -> Vec<Option<TenantId>> {
        let mut tenants = Vec::new();
        for unit in &self.units {
            let unit_tenants = match &unit.engine {
                UnitEngine::Detection(_) => Vec::new(),
                UnitEngine::Correlation(engine) => engine.absence_tenants(),
                UnitEngine::Routed(router) => router.absence_tenants(),
            };
            for tenant in unit_tenants {
                if !tenants.contains(&tenant) {
                    tenants.push(tenant);
                }
            }
        }
        tenants
    }

    /// The tenant's event-time clock: the maximum across units.
    pub fn clock(&self, tenant: Option<&TenantId>) -> Option<i64> {
        self.units
            .iter()
            .filter_map(|unit| match &unit.engine {
                UnitEngine::Detection(_) => None,
                UnitEngine::Correlation(engine) => engine.clock(tenant),
                UnitEngine::Routed(router) => router.clock(tenant),
            })
            .max()
    }

    /// Whether the tenant's latest event took the wall-clock timestamp
    /// fallback in any unit.
    pub fn follows_wall_clock(&self, tenant: Option<&TenantId>) -> bool {
        self.units.iter().any(|unit| match &unit.engine {
            UnitEngine::Detection(_) => false,
            UnitEngine::Correlation(engine) => engine.follows_wall_clock(tenant),
            UnitEngine::Routed(router) => router.follows_wall_clock(tenant),
        })
    }

    /// Every tenant event-time clock, merged with the maximum per tenant across
    /// units.
    pub fn clocks(&self) -> Vec<(Option<TenantId>, i64)> {
        let mut clocks: std::collections::BTreeMap<Option<TenantId>, i64> =
            std::collections::BTreeMap::new();
        for unit in &self.units {
            let unit_clocks = match &unit.engine {
                UnitEngine::Detection(_) => Vec::new(),
                UnitEngine::Correlation(engine) => engine.clocks(),
                UnitEngine::Routed(router) => router.clocks(),
            };
            for (tenant, clock) in unit_clocks {
                let entry = clocks.entry(tenant).or_insert(clock);
                *entry = (*entry).max(clock);
            }
        }
        clocks.into_iter().collect()
    }

    /// Advance a tenant's event-time clock in every unit and fire the deadlines
    /// that pass, stamping each result with its unit name.
    pub fn advance_clock(&mut self, tenant: Option<&TenantId>, to_secs: i64) -> ProcessResult {
        let mut results = Vec::new();
        for unit in &mut self.units {
            let mut batch = match &mut unit.engine {
                UnitEngine::Detection(_) => Vec::new(),
                UnitEngine::Correlation(engine) => engine.advance_clock(tenant, to_secs),
                UnitEngine::Routed(router) => router.advance_clock(tenant, to_secs),
            };
            stamp_results(&unit.name, &mut batch);
            results.extend(batch);
        }
        results
    }

    /// Fire every pending absence obligation in every unit, stamping each
    /// result with its unit name.
    pub fn finalize(&mut self) -> ProcessResult {
        let mut results = Vec::new();
        for unit in &mut self.units {
            let mut batch = match &mut unit.engine {
                UnitEngine::Detection(_) => Vec::new(),
                UnitEngine::Correlation(engine) => engine.finalize(),
                UnitEngine::Routed(router) => router.finalize(),
            };
            stamp_results(&unit.name, &mut batch);
            results.extend(batch);
        }
        results
    }

    /// Number of absence groups with a pending deadline, summed across units.
    pub fn absence_pending(&self) -> usize {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.absence_pending(),
                UnitEngine::Routed(router) => router.absence_pending(),
            })
            .sum()
    }

    /// Drain the absence outcome counters, summed across units.
    pub fn take_absence_counters(&mut self) -> crate::AbsenceCounters {
        let mut total = crate::AbsenceCounters::default();
        for unit in &mut self.units {
            let counters = match &mut unit.engine {
                UnitEngine::Detection(_) => crate::AbsenceCounters::default(),
                UnitEngine::Correlation(engine) => engine.take_absence_counters(),
                UnitEngine::Routed(router) => router.take_absence_counters(),
            };
            total.fired += counters.fired;
            total.cancelled += counters.cancelled;
            total.refused_global_cap += counters.refused_global_cap;
            total.refused_tenant_quota += counters.refused_tenant_quota;
            total.refused_group_cap += counters.refused_group_cap;
            total.evicted_global_cap += counters.evicted_global_cap;
            total.late_negatives += counters.late_negatives;
            total.held += counters.held;
            total.retracted += counters.retracted;
            total.restored += counters.restored;
            total.maintenance_dropped += counters.maintenance_dropped;
            total.maintenance_extended += counters.maintenance_extended;
        }
        total
    }

    /// Drain the correlation outcome counters, summed across units.
    pub fn take_correlation_counters(&mut self) -> crate::CorrelationCounters {
        let mut total = crate::CorrelationCounters::default();
        for unit in &mut self.units {
            let counters = match &mut unit.engine {
                UnitEngine::Detection(_) => crate::CorrelationCounters::default(),
                UnitEngine::Correlation(engine) => engine.take_correlation_counters(),
                UnitEngine::Routed(router) => router.take_correlation_counters(),
            };
            total.maintenance_suppressed += counters.maintenance_suppressed;
            total.reorder_late += counters.reorder_late;
            total.reorder_forced += counters.reorder_forced;
        }
        total
    }

    /// Every tracked source clock for `tenant`, merged with the maximum per
    /// source across units.
    pub fn source_clocks(&self, tenant: Option<&TenantId>) -> Vec<(crate::LogSourceKey, i64)> {
        let mut clocks: std::collections::BTreeMap<crate::LogSourceKey, i64> =
            std::collections::BTreeMap::new();
        for unit in &self.units {
            let unit_clocks = match &unit.engine {
                UnitEngine::Detection(_) => Vec::new(),
                UnitEngine::Correlation(engine) => engine.source_clocks(tenant),
                UnitEngine::Routed(router) => router.source_clocks(tenant),
            };
            for (source, clock) in unit_clocks {
                let entry = clocks.entry(source).or_insert(clock);
                *entry = (*entry).max(clock);
            }
        }
        clocks.into_iter().collect()
    }

    /// The tenant's reorder watermark: the minimum across units.
    pub fn watermark(&self, tenant: Option<&TenantId>) -> Option<i64> {
        self.units
            .iter()
            .filter_map(|unit| match &unit.engine {
                UnitEngine::Detection(_) => None,
                UnitEngine::Correlation(engine) => engine.watermark(tenant),
                UnitEngine::Routed(router) => router.watermark(tenant),
            })
            .min()
    }

    /// Tenants with correlation events held for reordering, across every
    /// unit.
    pub fn reorder_tenants(&self) -> Vec<Option<TenantId>> {
        let mut tenants = Vec::new();
        for unit in &self.units {
            let unit_tenants = match &unit.engine {
                UnitEngine::Detection(_) => Vec::new(),
                UnitEngine::Correlation(engine) => engine.reorder_tenants(),
                UnitEngine::Routed(router) => router.reorder_tenants(),
            };
            for tenant in unit_tenants {
                if !tenants.contains(&tenant) {
                    tenants.push(tenant);
                }
            }
        }
        tenants
    }

    /// Whether any unit holds correlation input for reordering.
    pub fn reorders(&self) -> bool {
        self.units.iter().any(|unit| match &unit.engine {
            UnitEngine::Detection(_) => false,
            UnitEngine::Correlation(engine) => engine.reorders(),
            UnitEngine::Routed(router) => router.reorders(),
        })
    }

    /// Correlation events held for reordering, summed across units.
    pub fn reorder_held(&self) -> usize {
        self.units
            .iter()
            .map(|unit| match &unit.engine {
                UnitEngine::Detection(_) => 0,
                UnitEngine::Correlation(engine) => engine.reorder_held(),
                UnitEngine::Routed(router) => router.reorder_held(),
            })
            .sum()
    }

    /// Replace every window of `origin` in every unit.
    pub fn set_maintenance_windows(
        &mut self,
        origin: crate::MaintenanceOrigin,
        windows: Vec<crate::MaintenanceWindow>,
    ) {
        for unit in &mut self.units {
            match &mut unit.engine {
                UnitEngine::Detection(_) => {}
                UnitEngine::Correlation(engine) => {
                    engine.set_maintenance_windows(origin, windows.clone());
                }
                UnitEngine::Routed(router) => {
                    router.set_maintenance_windows(origin, windows.clone());
                }
            }
        }
    }

    /// Add one window to every unit with correlations, rolling it back if
    /// any unit rejects it.
    pub fn add_maintenance_window(
        &mut self,
        window: crate::MaintenanceWindow,
    ) -> std::result::Result<(), crate::MaintenanceError> {
        window.validate()?;
        let tenant = window.tenant.clone();
        let mut added: Vec<usize> = Vec::new();
        for (index, unit) in self.units.iter_mut().enumerate() {
            let result = match &mut unit.engine {
                UnitEngine::Detection(_) => continue,
                UnitEngine::Correlation(engine) => engine.add_maintenance_window(window.clone()),
                UnitEngine::Routed(router) => router.add_maintenance_window(window.clone()),
            };
            match result {
                Ok(()) => added.push(index),
                Err(crate::MaintenanceError::NoCorrelations) => {}
                Err(error) => {
                    for added_index in added {
                        match &mut self.units[added_index].engine {
                            UnitEngine::Detection(_) => {}
                            UnitEngine::Correlation(engine) => {
                                engine.remove_maintenance_window(tenant.as_ref(), &window.id);
                            }
                            UnitEngine::Routed(router) => {
                                router.remove_maintenance_window(tenant.as_ref(), &window.id);
                            }
                        }
                    }
                    return Err(error);
                }
            }
        }
        if added.is_empty() {
            return Err(crate::MaintenanceError::NoCorrelations);
        }
        Ok(())
    }

    /// Remove `tenant`'s window with `id` from every unit, returning whether it
    /// existed in any of them.
    pub fn remove_maintenance_window(
        &mut self,
        tenant: Option<&crate::TenantId>,
        id: &str,
    ) -> bool {
        let mut removed = false;
        for unit in &mut self.units {
            removed |= match &mut unit.engine {
                UnitEngine::Detection(_) => false,
                UnitEngine::Correlation(engine) => engine.remove_maintenance_window(tenant, id),
                UnitEngine::Routed(router) => router.remove_maintenance_window(tenant, id),
            };
        }
        removed
    }

    /// Every maintenance window, deduplicated by tenant and id across units.
    pub fn maintenance_windows(&self) -> Vec<crate::MaintenanceWindow> {
        let mut windows: Vec<crate::MaintenanceWindow> = Vec::new();
        for unit in &self.units {
            let unit_windows = match &unit.engine {
                UnitEngine::Detection(_) => Vec::new(),
                UnitEngine::Correlation(engine) => engine.maintenance_windows(),
                UnitEngine::Routed(router) => router.maintenance_windows(),
            };
            for window in unit_windows {
                if !windows
                    .iter()
                    .any(|existing| existing.id == window.id && existing.tenant == window.tenant)
                {
                    windows.push(window);
                }
            }
        }
        windows
    }

    /// How many maintenance windows, deduplicated by tenant and id across units, came
    /// from config and from the API, as `(static, api)`.
    pub fn maintenance_window_counts(&self) -> (usize, usize) {
        let mut seen = std::collections::HashSet::new();
        let windows = self
            .units
            .iter()
            .flat_map(|unit| match &unit.engine {
                UnitEngine::Detection(_) => &[][..],
                UnitEngine::Correlation(engine) => engine.maintenance_slice(),
                UnitEngine::Routed(router) => router.maintenance_slice(),
            })
            .filter(|window| seen.insert((window.tenant.as_ref(), window.id.as_str())));
        crate::correlation_engine::origin_counts(windows)
    }

    /// Export per-ruleset correlation state in one snapshot.
    pub fn export_state(&self) -> CorrelationSnapshot {
        let mut rulesets = BTreeMap::new();
        let mut version = 2;
        for unit in &self.units {
            let snapshot = match &unit.engine {
                UnitEngine::Detection(_) => None,
                UnitEngine::Correlation(engine) => Some(engine.export_state()),
                UnitEngine::Routed(router) => router.export_state(),
            };
            if let Some(snapshot) = snapshot {
                version = version.max(snapshot.version);
                rulesets.insert(unit.name.to_string(), snapshot);
            }
        }
        CorrelationSnapshot {
            version,
            windows: HashMap::new(),
            last_alert: HashMap::new(),
            event_buffers: HashMap::new(),
            event_ref_buffers: HashMap::new(),
            tenants: Vec::new(),
            rulesets,
            maintenance: Vec::new(),
        }
    }

    /// Import per-ruleset correlation state by name. Names that no longer exist
    /// are dropped.
    ///
    /// A snapshot exported by a single engine imports into the only unit.
    /// Returns `false` when the version is incompatible, when a single-engine
    /// snapshot meets several units, or when any unit rejects its state.
    pub fn import_state(&mut self, snapshot: &CorrelationSnapshot) -> bool {
        self.import_state_detailed(snapshot).is_some()
    }

    /// Like [`import_state`](Self::import_state), returning the summed counts
    /// of restored and discarded entries across units.
    pub fn import_state_detailed(
        &mut self,
        snapshot: &CorrelationSnapshot,
    ) -> Option<crate::ImportStats> {
        if !(1..=crate::correlation_engine::SNAPSHOT_VERSION).contains(&snapshot.version) {
            return None;
        }
        if snapshot.rulesets.is_empty() {
            if !snapshot.has_collection_state() {
                return Some(crate::ImportStats::default());
            }
            let [unit] = self.units.as_mut_slice() else {
                return None;
            };
            return import_unit_state_detailed(unit, snapshot);
        }
        if snapshot.has_collection_state() {
            return None;
        }
        let mut units: HashMap<String, &mut RulesetUnit> = self
            .units
            .iter_mut()
            .map(|unit| (unit.name.to_string(), unit))
            .collect();
        // Import every unit that fits, so one bad unit does not cost the
        // others their state, then report the failure.
        let mut stats = crate::ImportStats::default();
        let mut failed = false;
        for (name, state) in &snapshot.rulesets {
            let Some(unit) = units.get_mut(name.as_str()) else {
                continue;
            };
            match import_unit_state_detailed(unit, state) {
                Some(unit_stats) => stats += unit_stats,
                None => failed = true,
            }
        }
        (!failed).then_some(stats)
    }

    /// Introspect correlation state for every unit that has it.
    pub fn introspect(&self) -> BTreeMap<String, CorrelationIntrospection> {
        self.introspect_filtered(None, None)
    }

    /// Introspect correlation state with optional id and group filters.
    pub fn introspect_filtered(
        &self,
        id: Option<&str>,
        group: Option<&str>,
    ) -> BTreeMap<String, CorrelationIntrospection> {
        self.introspect_filtered_for_tenant(id, group, None)
    }

    /// Like [`introspect_filtered`](Self::introspect_filtered), scoped to a
    /// reader of `tenant` when it is set: only the rulesets visible to that
    /// reader (see [`ruleset_visible_to`]) contribute definitions, and only
    /// groups owned by `tenant` are kept.
    pub fn introspect_filtered_for_tenant(
        &self,
        id: Option<&str>,
        group: Option<&str>,
        tenant: Option<&TenantId>,
    ) -> BTreeMap<String, CorrelationIntrospection> {
        let mut out = BTreeMap::new();
        for unit in self
            .units
            .iter()
            .filter(|unit| ruleset_visible_to(&unit.tenants, tenant))
        {
            let snapshot = match &unit.engine {
                UnitEngine::Detection(_) => None,
                UnitEngine::Correlation(engine) => {
                    Some(engine.introspect_for_tenant(id, group, tenant))
                }
                UnitEngine::Routed(router) => {
                    router.correlation_introspect_for_tenant(id, group, tenant)
                }
            };
            if let Some(snapshot) = snapshot {
                out.insert(unit.name.to_string(), snapshot);
            }
        }
        out
    }

    /// Per-unit acceptance for a batch, classifying each event once and
    /// counting skips.
    fn batch_acceptance<E: Event>(
        &self,
        events: &[&E],
        tenants: &[Option<TenantId>],
    ) -> Vec<Vec<bool>> {
        let mut accepted = vec![Vec::with_capacity(events.len()); self.units.len()];
        for (index, event) in events.iter().enumerate() {
            let tenant = tenant_at(tenants, index);
            for (unit_index, accepts) in self.acceptance(*event, tenant).into_iter().enumerate() {
                if !accepts {
                    count_skip(&self.skipped, &self.unreported_skips, unit_index);
                }
                accepted[unit_index].push(accepts);
            }
        }
        accepted
    }

    fn acceptance<E: Event>(&self, event: &E, tenant: Option<&TenantId>) -> Vec<bool> {
        let any_when = self.units.iter().any(|unit| !unit.when_schemas.is_empty());
        let classified = if any_when {
            self.classifier.as_ref().and_then(|classifier| {
                classifier
                    .classify(event)
                    .map(|matched| (classifier, matched.name))
            })
        } else {
            None
        };
        self.units
            .iter()
            .map(|unit| {
                let schema_ok = unit.when_schemas.is_empty()
                    || classified.as_ref().is_some_and(|(classifier, schema)| {
                        unit.when_schemas
                            .iter()
                            .any(|name| classifier.satisfies(schema, name))
                    });
                schema_ok && ruleset_admits_tenant(&unit.tenants, tenant)
            })
            .collect()
    }
}

fn count_skip(skipped: &[AtomicU64], unreported: &[AtomicU64], index: usize) {
    skipped[index].fetch_add(1, Ordering::Relaxed);
    unreported[index].fetch_add(1, Ordering::Relaxed);
}

fn import_unit_state_detailed(
    unit: &mut RulesetUnit,
    state: &CorrelationSnapshot,
) -> Option<crate::ImportStats> {
    match &mut unit.engine {
        UnitEngine::Detection(_) => Some(crate::ImportStats::default()),
        UnitEngine::Correlation(engine) => engine.import_state_detailed(state.clone()),
        UnitEngine::Routed(router) => router.import_state_detailed(state.clone()),
    }
}

fn stamp_results(name: &Arc<str>, results: &mut [EvaluationResult]) {
    for result in results {
        result.header.ruleset = Some(name.clone());
    }
}

fn unit_detection_rule_count(unit: &RulesetUnit) -> usize {
    match &unit.engine {
        UnitEngine::Detection(engine) => engine.rule_count(),
        UnitEngine::Correlation(engine) => engine.detection_rule_count(),
        UnitEngine::Routed(router) => router.detection_rule_count(),
    }
}

fn unit_correlation_rule_count(unit: &RulesetUnit) -> usize {
    match &unit.engine {
        UnitEngine::Detection(_) => 0,
        UnitEngine::Correlation(engine) => engine.correlation_rule_count(),
        UnitEngine::Routed(router) => router.correlation_rule_count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CorrelationConfig, JsonEvent, MatchDetailLevel, OnUnknown, Pipeline, RoutingConfig,
        RoutingPlan, SchemaPredicate, SchemaSignature, parse_pipeline,
    };
    use rsigma_parser::parse_sigma_yaml;

    const DETECTION: &str = r#"
title: Whoami
id: whoami
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image: whoami
    condition: selection
"#;

    const CORRELATION: &str = r#"
title: Whoami
id: whoami
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image: whoami
    condition: selection
---
title: Burst
id: burst
correlation:
    type: event_count
    rules: [whoami]
    group-by: [Image]
    timespan: 5m
    condition:
        gte: 2
"#;

    fn pipeline(mapping: &str) -> Pipeline {
        parse_pipeline(&format!(
            "name: p\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      Image: {mapping}\n"
        ))
        .unwrap()
    }

    fn detection_unit(name: &str, pipelines: Vec<Pipeline>) -> RulesetUnit {
        let collection = parse_sigma_yaml(DETECTION).unwrap();
        let mut engine = Engine::new();
        engine.set_match_detail(MatchDetailLevel::Off);
        for pipeline in pipelines {
            engine.add_pipeline(pipeline);
        }
        engine.add_collection(&collection).unwrap();
        RulesetUnit {
            name: Arc::from(name),
            when_schemas: Vec::new(),
            tenants: Vec::new(),
            engine: UnitEngine::Detection(Box::new(engine)),
            field_set: RuleFieldSet::collect(&collection, &[], true),
        }
    }

    fn correlation_unit(name: &str) -> RulesetUnit {
        let collection = parse_sigma_yaml(CORRELATION).unwrap();
        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
        engine.add_collection(&collection).unwrap();
        RulesetUnit {
            name: Arc::from(name),
            when_schemas: Vec::new(),
            tenants: Vec::new(),
            engine: UnitEngine::Correlation(Box::new(engine)),
            field_set: RuleFieldSet::collect(&collection, &[], true),
        }
    }

    fn bound_unit(name: &str, schemas: &[&str]) -> RulesetUnit {
        let mut unit = detection_unit(name, Vec::new());
        unit.when_schemas = schemas.iter().map(|schema| (*schema).to_string()).collect();
        unit
    }

    fn classifier_with(schemas: &[&str]) -> Arc<SchemaClassifier> {
        Arc::new(SchemaClassifier::new(
            schemas
                .iter()
                .map(|name| SchemaSignature {
                    name: (*name).to_string(),
                    predicates: vec![SchemaPredicate::FieldPresent("schema_marker".to_string())],
                    specificity: 10,
                })
                .collect(),
        ))
    }

    fn routed_engine(on_unknown: OnUnknown) -> RulesetEngines {
        let collection = parse_sigma_yaml(DETECTION).unwrap();
        let config = RoutingConfig {
            on_unknown,
            ..Default::default()
        };
        let plan = RoutingPlan::from_config(&config);
        let router = SchemaRouter::build(
            &collection,
            SchemaClassifier::new(Vec::new()),
            plan,
            vec![Vec::new()],
            CorrelationConfig::default(),
            false,
            MatchDetailLevel::Off,
            None,
            false,
        )
        .unwrap();
        RulesetEngines::new(
            vec![RulesetUnit {
                name: Arc::from("routed"),
                when_schemas: Vec::new(),
                tenants: Vec::new(),
                engine: UnitEngine::Routed(Box::new(router)),
                field_set: RuleFieldSet::collect(&collection, &[], true),
            }],
            None,
        )
        .unwrap()
    }

    #[test]
    fn two_units_with_different_pipelines_both_fire_in_order() {
        let mut engines = RulesetEngines::new(
            vec![
                detection_unit("first", vec![pipeline("process.executable")]),
                detection_unit("second", vec![pipeline("process.path")]),
            ],
            None,
        )
        .unwrap();
        let value = serde_json::json!({
            "process.executable": "whoami",
            "process.path": "whoami",
        });
        let event = JsonEvent::borrow(&value);
        let results = engines.process_event(&event);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].header.ruleset.as_deref(), Some("first"));
        assert_eq!(results[1].header.ruleset.as_deref(), Some("second"));
    }

    #[test]
    fn when_routes_only_to_the_bound_unit() {
        let classifier = classifier_with(&["aws_cloudtrail"]);
        let mut engines = RulesetEngines::new(
            vec![
                detection_unit("unbound", Vec::new()),
                bound_unit("cloud", &["aws_cloudtrail"]),
            ],
            Some(classifier),
        )
        .unwrap();
        let cloud_value = serde_json::json!({
            "schema_marker": true,
            "Image": "whoami",
        });
        let cloud = JsonEvent::borrow(&cloud_value);
        let plain_value = serde_json::json!({"Image": "whoami"});
        let plain = JsonEvent::borrow(&plain_value);

        let cloud_results = engines.process_event(&cloud);
        assert_eq!(cloud_results.len(), 2);
        assert_eq!(cloud_results[0].header.ruleset.as_deref(), Some("unbound"));
        assert_eq!(cloud_results[1].header.ruleset.as_deref(), Some("cloud"));

        let plain_results = engines.process_event(&plain);
        assert_eq!(plain_results.len(), 1);
        assert_eq!(plain_results[0].header.ruleset.as_deref(), Some("unbound"));

        let skipped = engines.skipped_totals();
        assert_eq!(skipped[0].1, 0);
        assert_eq!(skipped[1].1, 1);

        let taken = engines.take_skipped();
        assert_eq!(taken[1].1, 1);
        assert_eq!(engines.take_skipped()[1].1, 0);
        assert_eq!(engines.skipped_totals()[1].1, 1);
    }

    #[test]
    fn when_admits_schemas_that_alias_to_the_binding() {
        let engines = || {
            RulesetEngines::new(
                vec![
                    bound_unit("ecs", &["ecs"]),
                    bound_unit("ecs_windows_only", &["ecs_windows"]),
                ],
                Some(Arc::new(SchemaClassifier::builtin())),
            )
            .unwrap()
        };
        let windows = serde_json::json!({
            "ecs.version": "8.11.0",
            "host.os.type": "windows",
            "Image": "whoami",
        });
        let winlog = serde_json::json!({
            "ecs": {"version": "8.11.0"},
            "winlog": {"channel": "Security"},
            "Image": "whoami",
        });
        let linux = serde_json::json!({
            "ecs.version": "8.11.0",
            "host.os.type": "linux",
            "Image": "whoami",
        });
        let plain_ecs = serde_json::json!({"ecs.version": "8.11.0", "Image": "whoami"});
        let rulesets = |results: &ProcessResult| -> Vec<String> {
            results
                .iter()
                .map(|r| r.header.ruleset.as_deref().unwrap_or_default().to_string())
                .collect()
        };

        let cases = [
            (&windows, vec!["ecs", "ecs_windows_only"]),
            (&winlog, vec!["ecs", "ecs_windows_only"]),
            (&linux, vec!["ecs"]),
            (&plain_ecs, vec!["ecs"]),
        ];
        let mut single = engines();
        let mut batch = engines();
        let detect = engines();
        for (value, expected) in &cases {
            let event = JsonEvent::borrow(value);
            assert_eq!(
                rulesets(&single.process_event(&event)),
                *expected,
                "{value}"
            );
            assert_eq!(
                rulesets(&batch.process_batch(&[&event])[0]),
                *expected,
                "{value}"
            );
            assert_eq!(
                rulesets(&detect.detect_batch(&[&event]).unwrap()[0]),
                *expected,
                "{value}"
            );
        }
        for engines in [&single, &batch, &detect] {
            let skipped = engines.skipped_totals();
            assert_eq!(skipped[0].1, 0, "the ecs binding skips no ECS event");
            assert_eq!(skipped[1].1, 2, "only the plain and Linux events skip");
        }
    }

    #[test]
    fn when_resolves_user_aliases_from_the_classifier() {
        let classifier = SchemaClassifier::new(vec![SchemaSignature {
            name: "vendor_edr".to_string(),
            predicates: vec![SchemaPredicate::FieldPresent("schema_marker".to_string())],
            specificity: 10,
        }])
        .with_aliases(&std::collections::HashMap::from([(
            "vendor_edr".to_string(),
            "ecs".to_string(),
        )]));
        let mut engines = RulesetEngines::new(
            vec![bound_unit("ecs", &["ecs"])],
            Some(Arc::new(classifier)),
        )
        .unwrap();
        let value = serde_json::json!({"schema_marker": true, "Image": "whoami"});
        assert_eq!(engines.process_event(&JsonEvent::borrow(&value)).len(), 1);
        assert_eq!(engines.skipped_totals()[0].1, 0);
    }

    /// Counts classifier probes of `schema_marker`; detection never reads it.
    struct CountingEvent<'a> {
        inner: JsonEvent<'a>,
        probes: &'a std::sync::atomic::AtomicUsize,
    }

    impl Event for CountingEvent<'_> {
        fn get_field(&self, path: &str) -> Option<crate::event::EventValue<'_>> {
            if path == "schema_marker" {
                self.probes.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.get_field(path)
        }

        fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
            self.inner.any_string_value(pred)
        }

        fn all_string_values(&self) -> Vec<std::borrow::Cow<'_, str>> {
            self.inner.all_string_values()
        }

        fn to_json(&self) -> serde_json::Value {
            self.inner.to_json()
        }
    }

    #[test]
    fn classification_runs_once_per_event_and_only_with_when() {
        let classifier = classifier_with(&["aws_cloudtrail"]);
        let value = serde_json::json!({"schema_marker": true, "Image": "whoami"});
        let probes = std::sync::atomic::AtomicUsize::new(0);
        let event = CountingEvent {
            inner: JsonEvent::borrow(&value),
            probes: &probes,
        };
        let probed = |run: &dyn Fn()| {
            probes.store(0, Ordering::Relaxed);
            run();
            probes.load(Ordering::Relaxed)
        };

        let bound = || {
            RulesetEngines::new(
                vec![
                    detection_unit("unbound", Vec::new()),
                    bound_unit("cloud", &["aws_cloudtrail"]),
                    bound_unit("cloud_too", &["aws_cloudtrail"]),
                ],
                Some(classifier.clone()),
            )
            .unwrap()
        };
        let single = std::cell::RefCell::new(bound());
        assert_eq!(
            probed(&|| assert_eq!(single.borrow_mut().process_event(&event).len(), 3)),
            1
        );
        let batch = std::cell::RefCell::new(bound());
        assert_eq!(
            probed(&|| assert_eq!(batch.borrow_mut().process_batch(&[&event])[0].len(), 3)),
            1
        );
        let detect = bound();
        assert_eq!(
            probed(&|| assert_eq!(detect.detect_batch(&[&event]).unwrap()[0].len(), 3)),
            1
        );

        let unbound = std::cell::RefCell::new(
            RulesetEngines::new(
                vec![detection_unit("one", Vec::new())],
                Some(classifier.clone()),
            )
            .unwrap(),
        );
        assert_eq!(
            probed(&|| assert_eq!(unbound.borrow_mut().process_event(&event).len(), 1)),
            0
        );
        assert_eq!(
            probed(&|| assert_eq!(unbound.borrow_mut().process_batch(&[&event])[0].len(), 1)),
            0
        );
    }

    fn correlation_rulesets(results: &[EvaluationResult]) -> Vec<&str> {
        results
            .iter()
            .filter(|result| result.is_correlation())
            .map(|result| result.header.ruleset.as_deref().unwrap_or_default())
            .collect()
    }

    fn whoami_at(second: u32) -> serde_json::Value {
        serde_json::json!({
            "Image": "whoami",
            "timestamp": format!("2026-01-01T00:00:0{second}Z"),
        })
    }

    #[test]
    fn correlation_state_is_isolated_per_unit() {
        let mut engines =
            RulesetEngines::new(vec![correlation_unit("a"), correlation_unit("b")], None).unwrap();
        let first = whoami_at(0);
        let results = engines.process_event(&JsonEvent::borrow(&first));
        assert!(
            correlation_rulesets(&results).is_empty(),
            "a shared store would count the event twice and fire the correlation"
        );
        let second = whoami_at(1);
        let results = engines.process_event(&JsonEvent::borrow(&second));
        assert_eq!(correlation_rulesets(&results), ["a", "b"]);
    }

    #[test]
    fn export_and_import_round_trip_by_name() {
        let mut engines =
            RulesetEngines::new(vec![correlation_unit("a"), correlation_unit("b")], None).unwrap();
        let first = whoami_at(0);
        engines.process_event(&JsonEvent::borrow(&first));
        assert_eq!(engines.state_entries(), 2);
        let snapshot = engines.export_state();
        assert_eq!(snapshot.rulesets.len(), 2);
        assert_eq!(snapshot.window_entries(), 2);

        let mut restored = RulesetEngines::new(vec![correlation_unit("a")], None).unwrap();
        assert!(restored.import_state(&snapshot));
        assert_eq!(restored.state_entries(), 1);
        let introspected = restored.introspect();
        assert_eq!(introspected["a"].groups.len(), 1);
        assert!(!introspected.contains_key("b"));

        let second = whoami_at(1);
        let results = restored.process_event(&JsonEvent::borrow(&second));
        assert_eq!(correlation_rulesets(&results), ["a"]);
    }

    fn single_engine_snapshot() -> CorrelationSnapshot {
        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
        engine
            .add_collection(&parse_sigma_yaml(CORRELATION).unwrap())
            .unwrap();
        let first = whoami_at(0);
        engine.process_event(&JsonEvent::borrow(&first));
        let snapshot = engine.export_state();
        assert!(snapshot.has_collection_state());
        snapshot
    }

    #[test]
    fn a_single_engine_snapshot_imports_into_the_only_unit() {
        let snapshot = single_engine_snapshot();
        let mut one = RulesetEngines::new(vec![correlation_unit("a")], None).unwrap();
        assert!(one.import_state(&snapshot));
        assert_eq!(one.state_entries(), 1);

        let mut two =
            RulesetEngines::new(vec![correlation_unit("a"), correlation_unit("b")], None).unwrap();
        assert!(!two.import_state(&snapshot));
        assert_eq!(two.state_entries(), 0);
    }

    #[test]
    fn a_one_ruleset_snapshot_imports_into_a_single_engine() {
        let mut engines = RulesetEngines::new(vec![correlation_unit("a")], None).unwrap();
        let first = whoami_at(0);
        engines.process_event(&JsonEvent::borrow(&first));
        let snapshot = engines.export_state();

        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
        engine
            .add_collection(&parse_sigma_yaml(CORRELATION).unwrap())
            .unwrap();
        assert!(engine.import_state(snapshot));
        assert_eq!(engine.state_count(), 1);

        let mut both =
            RulesetEngines::new(vec![correlation_unit("a"), correlation_unit("b")], None).unwrap();
        both.process_event(&JsonEvent::borrow(&first));
        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
        engine
            .add_collection(&parse_sigma_yaml(CORRELATION).unwrap())
            .unwrap();
        assert!(!engine.import_state(both.export_state()));
        assert_eq!(engine.state_count(), 0);
    }

    #[test]
    fn a_rejected_ruleset_snapshot_fails_the_import() {
        let mut engines = RulesetEngines::new(vec![correlation_unit("a")], None).unwrap();
        let first = whoami_at(0);
        engines.process_event(&JsonEvent::borrow(&first));
        let mut snapshot = engines.export_state();
        snapshot.rulesets.get_mut("a").unwrap().version = 999;

        let mut restored = RulesetEngines::new(vec![correlation_unit("a")], None).unwrap();
        assert!(!restored.import_state(&snapshot));
        assert_eq!(restored.state_entries(), 0);
    }

    #[test]
    fn a_rejected_ruleset_does_not_cost_the_others_their_state() {
        let units = || vec![correlation_unit("a"), correlation_unit("b")];
        let mut engines = RulesetEngines::new(units(), None).unwrap();
        engines.process_event(&JsonEvent::borrow(&whoami_at(0)));
        let mut snapshot = engines.export_state();
        snapshot.rulesets.get_mut("a").unwrap().version = 999;

        let mut restored = RulesetEngines::new(units(), None).unwrap();
        assert!(!restored.import_state(&snapshot));
        assert_eq!(restored.state_entries(), 1, "ruleset b still restores");
    }

    #[test]
    fn detect_batch_rejects_correlation_units() {
        let engines = RulesetEngines::new(
            vec![detection_unit("one", Vec::new()), correlation_unit("two")],
            None,
        )
        .unwrap();
        let value = serde_json::json!({"Image": "whoami"});
        let event = JsonEvent::borrow(&value);
        assert!(engines.detect_batch(&[&event]).is_none());
    }

    #[test]
    fn counted_batch_preserves_nonmatching_outcomes_without_changing_plain_batches() {
        let event = JsonEvent::owned(serde_json::json!({"foo": "bar"}));
        for policy in [OnUnknown::Warn, OnUnknown::Drop, OnUnknown::Error] {
            let mut sequential = routed_engine(policy);
            let mut batched = routed_engine(policy);
            let events = [&event; 16];
            batched.process_batch(&events);
            assert_eq!(batched.route_counts(), RouteCounts::default());
            for e in events {
                sequential.process_event(e);
            }
            let results = batched.process_batch_counted(&events);
            assert_eq!(results.len(), events.len());
            assert_eq!(batched.route_counts(), sequential.route_counts());
        }
    }

    #[test]
    fn routed_unit_counts_route_outcomes() {
        let value = serde_json::json!({"foo": "bar"});
        let event = JsonEvent::borrow(&value);

        let mut unknown = routed_engine(OnUnknown::Warn);
        unknown.process_event(&event);
        assert_eq!(unknown.route_counts().unknown, 1);

        let mut dropped = routed_engine(OnUnknown::Drop);
        dropped.process_event(&event);
        assert_eq!(dropped.route_counts().dropped, 1);

        let mut errored = routed_engine(OnUnknown::Error);
        errored.process_event(&event);
        assert_eq!(errored.route_counts().errored, 1);
    }

    #[test]
    fn construction_errors_are_reported() {
        assert!(matches!(
            RulesetEngines::new(Vec::new(), None),
            Err(RulesetEnginesError::Empty)
        ));
        assert!(matches!(
            RulesetEngines::new(
                vec![
                    detection_unit("a", Vec::new()),
                    detection_unit("a", Vec::new())
                ],
                None
            ),
            Err(RulesetEnginesError::DuplicateName(_))
        ));
        assert!(matches!(
            RulesetEngines::new(
                vec![detection_unit("a", Vec::new()), {
                    let mut routed = routed_engine(OnUnknown::Warn);
                    routed.units.remove(0)
                }],
                None
            ),
            Err(RulesetEnginesError::RoutedWithOthers(2))
        ));
        assert!(
            RulesetEngines::new(
                vec![{
                    let mut routed = routed_engine(OnUnknown::Warn);
                    routed.units.remove(0)
                }],
                None
            )
            .is_ok()
        );
        assert!(matches!(
            RulesetEngines::new(
                vec![{
                    let mut routed = routed_engine(OnUnknown::Warn);
                    let mut unit = routed.units.remove(0);
                    unit.when_schemas = vec!["x".to_string()];
                    unit
                }],
                None
            ),
            Err(RulesetEnginesError::RoutedWithWhen(_))
        ));
        assert!(matches!(
            RulesetEngines::new(vec![bound_unit("a", &["x"])], None),
            Err(RulesetEnginesError::WhenWithoutClassifier(_))
        ));
        assert!(matches!(
            RulesetEngines::new(
                vec![bound_unit("a", &["nope"])],
                Some(classifier_with(&["known"]))
            ),
            Err(RulesetEnginesError::UnknownSchema { .. })
        ));
    }

    #[test]
    fn process_event_and_process_batch_agree() {
        let mut single = RulesetEngines::new(
            vec![
                detection_unit("a", Vec::new()),
                detection_unit("b", Vec::new()),
            ],
            None,
        )
        .unwrap();
        let mut batch = RulesetEngines::new(
            vec![
                detection_unit("a", Vec::new()),
                detection_unit("b", Vec::new()),
            ],
            None,
        )
        .unwrap();
        let values = [
            serde_json::json!({"Image": "whoami"}),
            serde_json::json!({"Image": "hostname"}),
        ];
        let events: Vec<JsonEvent> = values.iter().map(JsonEvent::borrow).collect();
        let refs: Vec<&JsonEvent> = events.iter().collect();
        let batched = batch.process_batch(&refs);
        let mut singles = Vec::new();
        for event in &refs {
            singles.push(single.process_event(*event));
        }
        for (single, batch) in singles.iter().zip(&batched) {
            assert_eq!(
                serde_json::to_string(single).unwrap(),
                serde_json::to_string(batch).unwrap()
            );
        }
    }
}

#[cfg(test)]
mod tenant_tests {
    use super::*;
    use crate::tenant::TenantId;
    use crate::{JsonEvent, SchemaPredicate, SchemaSignature};

    const DETECTION: &str = r#"
title: Whoami
id: whoami
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image: whoami
    condition: selection
"#;

    fn detection_unit(name: &str, schemas: &[&str]) -> RulesetUnit {
        let collection = rsigma_parser::parse_sigma_yaml(DETECTION).unwrap();
        let mut engine = Engine::new();
        engine.add_collection(&collection).unwrap();
        RulesetUnit {
            name: Arc::from(name),
            when_schemas: schemas.iter().map(|schema| (*schema).to_string()).collect(),
            tenants: Vec::new(),
            engine: UnitEngine::Detection(Box::new(engine)),
            field_set: RuleFieldSet::collect(&collection, &[], true),
        }
    }

    fn tenant_bound_unit(name: &str, tenants: &[&str]) -> RulesetUnit {
        let mut unit = detection_unit(name, &[]);
        unit.tenants = tenants
            .iter()
            .map(|tenant| TenantId::new(tenant).unwrap())
            .collect();
        unit
    }

    fn classifier_with(schemas: &[&str]) -> Arc<SchemaClassifier> {
        Arc::new(SchemaClassifier::new(
            schemas
                .iter()
                .map(|name| SchemaSignature {
                    name: (*name).to_string(),
                    predicates: vec![SchemaPredicate::FieldPresent("schema_marker".to_string())],
                    specificity: 10,
                })
                .collect(),
        ))
    }

    fn event() -> serde_json::Value {
        serde_json::json!({"Image": "whoami"})
    }

    #[test]
    fn a_tenant_bound_unit_skips_other_tenants_and_untenanted_events() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let mut engines =
            RulesetEngines::new(vec![tenant_bound_unit("bound", &["a"])], None).unwrap();
        let value = event();
        let event = JsonEvent::borrow(&value);

        assert_eq!(engines.process_event_for_tenant(&event, Some(&a)).len(), 1);
        assert!(
            engines
                .process_event_for_tenant(&event, Some(&b))
                .is_empty()
        );
        assert!(engines.process_event_for_tenant(&event, None).is_empty());

        let skipped = engines.skipped_totals();
        assert_eq!(skipped[0].1, 2);
    }

    #[test]
    fn tenant_admission_and_visibility() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let bound = [a.clone()];
        assert!(ruleset_admits_tenant(&[], None));
        assert!(ruleset_admits_tenant(&[], Some(&b)));
        assert!(ruleset_admits_tenant(&bound, Some(&a)));
        assert!(!ruleset_admits_tenant(&bound, Some(&b)));
        assert!(!ruleset_admits_tenant(&bound, None));
        assert!(ruleset_visible_to(&bound, None));
        assert!(ruleset_visible_to(&bound, Some(&a)));
        assert!(!ruleset_visible_to(&bound, Some(&b)));
        assert!(ruleset_visible_to(&[], Some(&b)));
    }

    #[test]
    fn rule_metadata_for_a_tenant_reads_only_the_rulesets_it_reaches() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let engines = RulesetEngines::new(
            vec![
                tenant_bound_unit("for-a", &["a"]),
                tenant_bound_unit("for-b", &["b"]),
            ],
            None,
        )
        .unwrap();
        let variants = |lookup: RuleMetadataLookup| lookup.variants().len();
        assert_eq!(variants(engines.rule_metadata("whoami")), 1);
        assert_eq!(
            variants(engines.rule_metadata_for_tenant("whoami", Some(&a))),
            1
        );
        assert_eq!(
            variants(engines.rule_metadata_for_tenant("whoami", Some(&b))),
            1
        );
        assert!(matches!(
            engines.rule_metadata_for_tenant("whoami", None),
            RuleMetadataLookup::Missing
        ));
        let c = TenantId::new("c").unwrap();
        assert!(matches!(
            engines.rule_metadata_for_tenant("whoami", Some(&c)),
            RuleMetadataLookup::Missing
        ));
    }

    #[test]
    fn an_unbound_unit_accepts_every_tenant() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let mut engines = RulesetEngines::new(vec![detection_unit("all", &[])], None).unwrap();
        let value = event();
        let event = JsonEvent::borrow(&value);

        for tenant in [Some(&a), Some(&b), None] {
            assert_eq!(engines.process_event_for_tenant(&event, tenant).len(), 1);
        }
        assert_eq!(engines.skipped_totals()[0].1, 0);
    }

    #[test]
    fn when_and_tenants_combine_with_and() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let mut unit = detection_unit("cloud", &["aws_cloudtrail"]);
        unit.tenants = vec![a.clone()];
        let mut engines =
            RulesetEngines::new(vec![unit], Some(classifier_with(&["aws_cloudtrail"]))).unwrap();

        let matching = serde_json::json!({"schema_marker": true, "Image": "whoami"});
        let matching = JsonEvent::borrow(&matching);
        assert_eq!(
            engines.process_event_for_tenant(&matching, Some(&a)).len(),
            1
        );
        assert!(
            engines
                .process_event_for_tenant(&matching, Some(&b))
                .is_empty()
        );

        let other_schema = serde_json::json!({"Image": "whoami"});
        let other_schema = JsonEvent::borrow(&other_schema);
        assert!(
            engines
                .process_event_for_tenant(&other_schema, Some(&a))
                .is_empty()
        );
        assert_eq!(engines.skipped_totals()[0].1, 2);
    }

    #[test]
    fn batch_processing_counts_tenant_skips_and_reports_tenants() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let mut engines =
            RulesetEngines::new(vec![tenant_bound_unit("bound", &["a"])], None).unwrap();
        let values = [event(), event()];
        let events: Vec<JsonEvent> = values.iter().map(JsonEvent::borrow).collect();
        let refs: Vec<&JsonEvent> = events.iter().collect();
        let tenants = vec![Some(a.clone()), Some(b)];

        let output = engines.process_batch_for_tenants(&refs, &tenants);
        assert_eq!(output[0].len(), 1);
        assert!(output[1].is_empty());
        assert_eq!(engines.take_skipped()[0].1, 1);

        let stats = engines.ruleset_stats();
        assert_eq!(stats[0].tenants, vec![a]);
    }

    fn absence_unit(name: &str) -> RulesetUnit {
        let collection = rsigma_parser::parse_sigma_yaml(
            r#"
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
"#,
        )
        .unwrap();
        let mut engine = CorrelationEngine::new(crate::CorrelationConfig::default());
        engine.add_collection(&collection).unwrap();
        RulesetUnit {
            name: Arc::from(name),
            when_schemas: Vec::new(),
            tenants: Vec::new(),
            engine: UnitEngine::Correlation(Box::new(engine)),
            field_set: RuleFieldSet::collect(&collection, &[], true),
        }
    }

    #[test]
    fn absence_forwarding_stamps_each_unit() {
        let mut engines =
            RulesetEngines::new(vec![absence_unit("a"), absence_unit("b")], None).unwrap();
        let event = serde_json::json!({
            "@timestamp": 1000,
            "EventType": "login",
            "User": "alice",
        });
        engines.process_event(&JsonEvent::borrow(&event));
        assert!(engines.has_absence_correlations());
        assert_eq!(engines.absence_pending(), 2);
        assert_eq!(engines.absence_tenants(), vec![None]);
        assert_eq!(engines.clocks(), vec![(None, 1000)]);

        let fired = engines.advance_clock(None, 1061);
        assert_eq!(fired.len(), 2);
        let rulesets: Vec<Option<String>> = fired
            .iter()
            .map(|r| r.header.ruleset.as_ref().map(|name| name.to_string()))
            .collect();
        assert_eq!(rulesets, vec![Some("a".to_string()), Some("b".to_string())]);
        assert_eq!(engines.absence_pending(), 0);
        assert!(engines.finalize().is_empty());
        assert_eq!(engines.take_absence_counters().fired, 2);
    }

    #[test]
    fn maintenance_windows_and_new_counters_forward_to_every_unit() {
        let mut engines =
            RulesetEngines::new(vec![absence_unit("a"), absence_unit("b")], None).unwrap();
        let window = crate::MaintenanceWindow {
            id: "w".into(),
            tenant: None,
            rules: vec!["Login without MFA".into()],
            group: Vec::new(),
            starts_at: Some(0),
            ends_at: Some(10),
            schedule: None,
            comment: None,
            created_by: None,
            origin: crate::MaintenanceOrigin::Api,
        };
        engines.add_maintenance_window(window).unwrap();
        assert_eq!(engines.maintenance_windows().len(), 1);
        assert!(engines.remove_maintenance_window(None, "w"));
        assert!(engines.maintenance_windows().is_empty());

        engines.set_maintenance_windows(
            crate::MaintenanceOrigin::Static,
            vec![crate::MaintenanceWindow {
                id: "s".into(),
                tenant: None,
                rules: vec!["Login without MFA".into()],
                group: Vec::new(),
                starts_at: Some(0),
                ends_at: Some(10),
                schedule: None,
                comment: None,
                created_by: None,
                origin: crate::MaintenanceOrigin::Static,
            }],
        );
        assert_eq!(engines.maintenance_windows().len(), 1);
        assert_eq!(engines.reorder_held(), 0);
        assert!(engines.source_clocks(None).is_empty());
    }

    #[test]
    fn a_window_needs_a_unit_with_correlations() {
        let window = crate::MaintenanceWindow {
            id: "w".into(),
            tenant: None,
            rules: vec!["Login without MFA".into()],
            group: Vec::new(),
            starts_at: Some(0),
            ends_at: Some(10),
            schedule: None,
            comment: None,
            created_by: None,
            origin: crate::MaintenanceOrigin::Api,
        };
        let mut detection = RulesetEngines::new(vec![detection_unit("d", &[])], None).unwrap();
        assert_eq!(
            detection.add_maintenance_window(window.clone()),
            Err(crate::MaintenanceError::NoCorrelations)
        );

        let mut mixed =
            RulesetEngines::new(vec![detection_unit("d", &[]), absence_unit("a")], None).unwrap();
        mixed.add_maintenance_window(window).unwrap();
        assert_eq!(mixed.maintenance_windows().len(), 1);
    }
}
