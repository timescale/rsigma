//! Incident grouping, modeled on Alertmanager.
//!
//! Two modes:
//!
//! - `group_by` (default): group results by equality on an ordered selector
//!   list. The incident identity is the exact [`IdentityKey`] (tenant plus
//!   `(selector -> value)` pairs), and its `incident_id` is a display id
//!   derived from that key, stable across restarts and re-emissions.
//! - `entity_graph` (opt-in): union-find over `(selector, value)` entity pairs.
//!   A result joins (and merges) any open incident sharing an entity value.
//!   Guarded against the giant-component failure by a `stop_values` list and a
//!   per-value `max_value_cardinality` ceiling above which a value stops acting
//!   as a join key.
//!
//! Incidents follow the Alertmanager timers: `group_wait` (initial batching
//! delay before the first emission), `group_interval` (minimum delay before
//! emitting an updated incident), and `repeat_interval` (re-emit cadence for a
//! still-open incident). An incident resolves and is evicted once
//! `resolve_timeout` elapses with no new results.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use rsigma_eval::EvaluationResult;
use rsigma_eval::TenantId;
use rsigma_parser::Level;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::identity::{self, IdentityKey};
use super::strip_event_payloads;
use crate::selector::{Resolution, Selector};

/// Whether the layer groups by key equality or by entity union-find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMode {
    /// Group by equality on the `by` selectors (deterministic incident id).
    GroupBy,
    /// Union-find over `entities` selector values (surrogate UUID id).
    EntityGraph,
}

/// How much contributing-result detail to embed in an `IncidentResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncludeMode {
    /// Lightweight references (rule + level) only.
    Refs,
    /// Full (event-stripped) contributing results.
    Results,
}

/// Bounds on incident growth, with eviction metrics when exceeded.
#[derive(Debug, Clone, Copy)]
pub struct Caps {
    /// Maximum simultaneously-open incidents.
    pub max_open_incidents: usize,
    /// Maximum distinct entity values retained per incident (entity_graph).
    pub max_entities_per_incident: usize,
    /// Maximum contributing results/refs retained per incident.
    pub max_results_per_incident: usize,
    /// Per-value occurrence ceiling above which an entity value stops joining
    /// (entity_graph giant-component guard).
    pub max_value_cardinality: u64,
}

impl Default for Caps {
    fn default() -> Self {
        Caps {
            max_open_incidents: 10_000,
            max_entities_per_incident: 1_000,
            max_results_per_incident: 1_000,
            max_value_cardinality: 10_000,
        }
    }
}

/// Validated grouping configuration.
#[derive(Debug, Clone)]
pub struct GroupConfig {
    pub mode: GroupMode,
    /// `group_by` mode: selectors whose values form the group key.
    pub by: Vec<Selector>,
    /// `entity_graph` mode: selectors whose values form join edges.
    pub entities: Vec<Selector>,
    pub group_wait: Duration,
    pub group_interval: Duration,
    pub repeat_interval: Duration,
    pub resolve_timeout: Duration,
    pub include: IncludeMode,
    pub caps: Caps,
    /// Entity values that never form a join edge (entity_graph).
    pub stop_values: BTreeSet<String>,
    /// Optional NATS subject override for emitted incidents.
    pub nats_subject: Option<String>,
}

/// A lightweight reference to a contributing result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentRef {
    /// Rule id, falling back to the rule title.
    pub rule: String,
    /// Severity, lowercased.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
}

/// The wire shape emitted for an incident. One flat NDJSON object,
/// disambiguated downstream by the presence of `incident_id`.
#[derive(Debug, Clone, Serialize)]
pub struct IncidentResult {
    /// Display id derived from the group identity (group_by) or surrogate
    /// UUIDv4 (entity_graph). Stable across restarts in group_by mode.
    pub incident_id: String,
    /// Tenant that owns this incident, when tenancy is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<TenantId>,
    /// `open` or `resolved`.
    pub state: &'static str,
    /// What produced this emission: `group_wait` / `group_interval` /
    /// `repeat` / `resolved`.
    pub trigger: &'static str,
    /// First and last contributing-result timestamps (unix seconds).
    pub first_seen: i64,
    pub last_seen: i64,
    /// Highest severity seen across contributing results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_level: Option<String>,
    /// Number of contributing results.
    pub result_count: u64,
    /// Contributing results withdrawn by retractions. Skipped when zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub retracted_count: u64,
    /// Per-rule contributing-result counts.
    pub rule_counts: BTreeMap<String, u64>,
    /// group_by mode: the group key field values.
    #[serde(skip_serializing_if = "serde_json::Map::is_empty")]
    pub group_by: serde_json::Map<String, Value>,
    /// entity_graph mode: the entity values that bind the incident.
    #[serde(skip_serializing_if = "serde_json::Map::is_empty")]
    pub entities: serde_json::Map<String, Value>,
    /// Contributing references (`include: refs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refs: Option<Vec<IncidentRef>>,
    /// Contributing results (`include: results`), event payloads stripped and
    /// stored as serialized JSON values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<Value>>,
    /// Which sample kinds the incident actually retained. Snapshot-only: the
    /// emission path omits it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_mode: Option<SampleMode>,
    /// Whether the incident has passed `group_wait` and been emitted at least
    /// once. Snapshot-only, and `false` means the incident is still batching
    /// and its contents may still change before it is first reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_ready: Option<bool>,
}

/// Which sample kinds an incident actually retained.
///
/// Normally this mirrors the configured [`IncludeMode`], but samples are
/// retained at absorb time while the mode is read at emission time. A hot
/// reload that flips `include` mid-incident leaves both kinds behind, and
/// `Mixed` says so rather than hiding whichever kind the new mode does not
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleMode {
    /// Nothing was retained (the per-incident sample cap is zero).
    None,
    /// Lightweight references only.
    Refs,
    /// Full contributing results only.
    Results,
    /// Both kinds, from an `include` change while the incident was open.
    Mixed,
}

/// Internal per-incident state.
///
/// Serializable for persistence: contributing `results` are stored as
/// serialized JSON values (since [`EvaluationResult`] is serialize-only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Incident {
    id: String,
    /// Exact group identity (group_by mode). Snapshots before version 3 lack
    /// it; restore rebuilds it from `group_by`.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "shared_key")]
    key: Option<Arc<IdentityKey>>,
    pub(crate) tenant: Option<TenantId>,
    first_seen: i64,
    last_seen: i64,
    last_emitted: i64,
    emitted_count: u64,
    opened: bool,
    dirty: bool,
    group_by: Vec<(String, Value)>,
    entities: BTreeMap<String, BTreeSet<String>>,
    max_level: Option<Level>,
    rule_counts: BTreeMap<String, u64>,
    result_count: u64,
    refs: Vec<IncidentRef>,
    /// Per-level contributing-result counts, for recomputing `max_level`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    level_counts: BTreeMap<String, u32>,
    /// Absence alerts that contributed to this incident.
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        with = "absence_entries"
    )]
    absence: HashMap<super::dedup::AbsenceKey, AbsenceContribution>,
    /// Contributions withdrawn by retractions.
    #[serde(default)]
    retracted_count: u64,
    /// Finding uids index-aligned with `refs`; in memory only.
    #[serde(skip)]
    ref_uids: Vec<Option<String>>,
    results: Vec<Value>,
    /// Finding uids index-aligned with `results`; in memory only, so a
    /// restored incident starts with none.
    #[serde(skip)]
    result_uids: Vec<Option<String>>,
}

/// A grouping outcome the driver records a metric for.
pub(crate) struct IncidentEmission {
    pub trigger: &'static str,
    pub result: IncidentResult,
    /// Detection Finding uids for `result`, absent from the wire.
    pub links: crate::FindingLinks,
}

/// In-memory incident store, owned single-threaded by the sink task (or shared
/// behind an `RwLock` so the HTTP API can read open incidents).
#[derive(Debug, Default)]
pub struct IncidentStore {
    incidents: HashMap<String, Incident>,
    /// group_by: exact group identity -> incident id.
    group_ids: HashMap<Arc<IdentityKey>, String>,
    /// entity_graph: `(tenant, selector, value)` -> incident id.
    entity_index: HashMap<(Option<TenantId>, String, String), String>,
    /// entity_graph: per-value occurrence count for the cardinality guard.
    value_counts: HashMap<(Option<TenantId>, String, String), u64>,
    /// Open incident ids per tenant, kept in step with `incidents`.
    tenant_ids: HashMap<Option<TenantId>, HashSet<String>>,
}

/// A per-tenant open-incident cap and the callback run for each incident it
/// evicts.
pub(crate) struct TenantCap<F: FnMut()> {
    pub(crate) max: Option<usize>,
    pub(crate) on_evict: F,
}

#[cfg(test)]
impl TenantCap<fn()> {
    /// No per-tenant cap.
    pub(crate) fn none() -> Self {
        TenantCap {
            max: None,
            on_evict: || {},
        }
    }
}

/// A value the cardinality guard or stop-list suppressed, reported via a
/// metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OvermergeGuard {
    StopValue,
    CardinalityCeiling,
}

impl IncidentStore {
    /// Number of open incidents.
    pub fn len(&self) -> usize {
        self.incidents.len()
    }

    /// True when no incidents are open.
    pub fn is_empty(&self) -> bool {
        self.incidents.is_empty()
    }

    /// True when an incident with this id is currently open.
    pub fn contains(&self, id: &str) -> bool {
        self.incidents.contains_key(id)
    }

    /// The id of the open `group_by` incident for `key`, if any.
    pub fn incident_id_for(&self, key: &IdentityKey) -> Option<&str> {
        self.group_ids.get(key).map(String::as_str)
    }

    /// The id a new `group_by` incident for `key` would take: its natural
    /// display id, or the next candidate when another incident holds that
    /// one.
    pub(crate) fn allocate_id(&self, key: &IdentityKey) -> String {
        key.allocate_id(|id| self.incidents.contains_key(id))
    }

    /// True when `assign` would accept a result for this group identity: its
    /// incident is already open, or the store still has room.
    pub fn can_assign(&self, key: &IdentityKey, max_open_incidents: usize) -> bool {
        self.group_ids.contains_key(key) || self.incidents.len() < max_open_incidents
    }

    /// Remove a retracted absence contribution from every incident that
    /// absorbed it. Returns resolved emissions for incidents left with none.
    pub(crate) fn retract(
        &mut self,
        key: &super::dedup::AbsenceKey,
        cfg: &GroupConfig,
    ) -> Vec<IncidentEmission> {
        let ids: Vec<String> = self
            .incidents
            .iter()
            .filter(|(_, incident)| incident.absence.contains_key(key))
            .map(|(id, _)| id.clone())
            .collect();
        let mut out = Vec::new();
        for id in ids {
            let resolved = {
                let Some(incident) = self.incidents.get_mut(&id) else {
                    continue;
                };
                let Some(contribution) = incident.absence.remove(key) else {
                    continue;
                };
                incident.result_count = incident.result_count.saturating_sub(1);
                if let Some(count) = incident.rule_counts.get_mut(&contribution.rule) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        incident.rule_counts.remove(&contribution.rule);
                    }
                }
                if let Some(level) = &contribution.level
                    && let Some(count) = incident.level_counts.get_mut(level)
                {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        incident.level_counts.remove(level);
                    }
                }
                incident.retracted_count += 1;
                incident.dirty = true;
                incident.max_level = incident
                    .level_counts
                    .keys()
                    .filter_map(|level| level.parse::<Level>().ok())
                    .max_by_key(|level| level_rank(*level));
                if let Some(slot) = contribution.sample {
                    incident.withdraw_sample(slot);
                }
                (incident.result_count == 0)
                    .then(|| incident.to_result("resolved", "retracted", cfg.include))
            };
            if let Some((result, links)) = resolved {
                out.push(IncidentEmission {
                    trigger: "retracted",
                    result,
                    links,
                });
                if let Some(incident) = self.remove_incident(&id) {
                    self.release_entities(&incident);
                }
            }
        }
        out
    }

    /// Drop a removed incident's entity values from the join index and the
    /// cardinality counters, where the index still attributes them to it.
    fn release_entities(&mut self, incident: &Incident) {
        for (sel, values) in &incident.entities {
            for value in values {
                self.forget_value(
                    &incident.id,
                    (incident.tenant.clone(), sel.clone(), value.clone()),
                );
            }
        }
    }

    /// A snapshot of every open incident, for the admin API.
    pub fn snapshot(&self, include: IncludeMode) -> Vec<IncidentResult> {
        self.incidents
            .values()
            .map(|inc| inc.to_snapshot(include))
            .collect()
    }

    /// A snapshot of one open incident, or `None` when no incident carries the
    /// id. A resolved incident is evicted, so it is indistinguishable from one
    /// that never existed.
    pub fn snapshot_one(&self, id: &str, include: IncludeMode) -> Option<IncidentResult> {
        self.incidents.get(id).map(|inc| inc.to_snapshot(include))
    }

    /// The rule identities that contributed to the open incident `id` of
    /// `tenant`, or `None` when no such incident is open. Reads only that
    /// incident, so a lookup costs the same however many are open.
    pub fn incident_rule_keys(&self, tenant: Option<&TenantId>, id: &str) -> Option<Vec<String>> {
        self.incidents
            .get(id)
            .filter(|inc| inc.tenant.as_ref() == tenant)
            .map(|inc| inc.rule_counts.keys().cloned().collect())
    }

    /// Assign a result to an incident, returning the incident id to annotate
    /// the pass-through result with, or `None` when it would open a new
    /// incident while `max_open_incidents` is full. Records guard hits via
    /// `on_guard`.
    #[cfg(test)]
    pub(crate) fn assign(
        &mut self,
        cfg: &GroupConfig,
        result: &EvaluationResult,
        now: i64,
        mut on_guard: impl FnMut(OvermergeGuard),
    ) -> Option<String> {
        self.assign_with_finding_uid(
            cfg,
            result,
            None,
            None,
            now,
            &HashMap::new(),
            &mut on_guard,
            TenantCap::none(),
        )
    }

    /// [`Self::assign`], recording the result's OCSF finding uid on the
    /// retained sample. In `group_by` mode, `slot` carries the result's group
    /// identity when the caller already computed it. In `entity_graph` mode,
    /// an entity selector that reads the field of an enricher the result's
    /// `enrichment_status` lists, per `enrichment_fields`, adds no edge.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assign_with_finding_uid(
        &mut self,
        cfg: &GroupConfig,
        result: &EvaluationResult,
        slot: Option<GroupSlot>,
        finding_uid: Option<&str>,
        now: i64,
        enrichment_fields: &HashMap<Vec<String>, Vec<String>>,
        mut on_guard: impl FnMut(OvermergeGuard),
        mut tenant_cap: TenantCap<impl FnMut()>,
    ) -> Option<String> {
        match cfg.mode {
            GroupMode::GroupBy => {
                let slot = slot.unwrap_or_else(|| GroupSlot {
                    key: Arc::new(IdentityKey::group(&cfg.by, result)),
                    id: None,
                });
                self.assign_group_by(cfg, slot, result, finding_uid, now, &mut tenant_cap)
            }
            GroupMode::EntityGraph => self.assign_entity_graph(
                cfg,
                result,
                finding_uid,
                now,
                enrichment_fields,
                &mut on_guard,
                &mut tenant_cap,
            ),
        }
    }

    /// Make room for a new incident of `tenant` under its cap by evicting the
    /// tenant's least recently seen incident.
    fn make_tenant_room(&mut self, tenant: Option<&TenantId>, cap: &mut TenantCap<impl FnMut()>) {
        if let Some(max) = cap.max
            && self.count_for_tenant(tenant) >= max
            && self.evict_tenant_oldest(tenant)
        {
            (cap.on_evict)();
        }
    }

    fn insert_incident(&mut self, incident: Incident) {
        self.tenant_ids
            .entry(incident.tenant.clone())
            .or_default()
            .insert(incident.id.clone());
        if let Some(key) = &incident.key {
            self.group_ids.insert(Arc::clone(key), incident.id.clone());
        }
        self.incidents.insert(incident.id.clone(), incident);
    }

    fn remove_incident(&mut self, id: &str) -> Option<Incident> {
        let incident = self.incidents.remove(id)?;
        if let Some(key) = &incident.key
            && self
                .group_ids
                .get(key.as_ref())
                .is_some_and(|held| held == id)
        {
            self.group_ids.remove(key.as_ref());
        }
        if let Some(ids) = self.tenant_ids.get_mut(&incident.tenant) {
            ids.remove(id);
            if ids.is_empty() {
                self.tenant_ids.remove(&incident.tenant);
            }
        }
        Some(incident)
    }

    fn assign_group_by(
        &mut self,
        cfg: &GroupConfig,
        slot: GroupSlot,
        result: &EvaluationResult,
        finding_uid: Option<&str>,
        now: i64,
        tenant_cap: &mut TenantCap<impl FnMut()>,
    ) -> Option<String> {
        let id = match self.group_ids.get(&slot.key) {
            Some(id) => id.clone(),
            None => {
                let tenant = slot.key.tenant().cloned();
                self.make_tenant_room(tenant.as_ref(), tenant_cap);
                if self.incidents.len() >= cfg.caps.max_open_incidents {
                    return None;
                }
                let id = match slot.id {
                    Some(id) if !self.incidents.contains_key(&id) => id,
                    _ => self.allocate_id(&slot.key),
                };
                let mut incident = Incident::new(
                    id.clone(),
                    tenant,
                    now,
                    identity::display_values(slot.key.names(), &cfg.by, result),
                );
                incident.key = Some(slot.key);
                self.insert_incident(incident);
                id
            }
        };
        let incident = self.incidents.get_mut(&id)?;
        incident.absorb(result, finding_uid, now, cfg);
        Some(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn assign_entity_graph(
        &mut self,
        cfg: &GroupConfig,
        result: &EvaluationResult,
        finding_uid: Option<&str>,
        now: i64,
        enrichment_fields: &HashMap<Vec<String>, Vec<String>>,
        on_guard: &mut impl FnMut(OvermergeGuard),
        tenant_cap: &mut TenantCap<impl FnMut()>,
    ) -> Option<String> {
        // Extract joinable entity pairs, applying the stop-list and
        // per-value cardinality ceiling. Counters only move for values an
        // incident stores, once the result is accepted (below).
        let tenant = result.header.tenant_id.clone();
        let mut pairs: Vec<(Option<TenantId>, String, String)> = Vec::new();
        for sel in &cfg.entities {
            let Resolution::Value(value) = sel.resolve_checked(result, enrichment_fields) else {
                continue;
            };
            let Some(value) = crate::risk::scalar_to_string(&value) else {
                continue;
            };
            if cfg.stop_values.contains(&value) {
                on_guard(OvermergeGuard::StopValue);
                continue;
            }
            let key = (tenant.clone(), sel.as_str().to_string(), value);
            if self.value_counts.get(&key).copied().unwrap_or(0) >= cfg.caps.max_value_cardinality {
                on_guard(OvermergeGuard::CardinalityCeiling);
                continue;
            }
            pairs.push(key);
        }

        // Incidents already touched by any of these entity values. An entry
        // naming an incident that is no longer open is stale: drop it rather
        // than let a merge into a dead id discard a live incident.
        let mut touched: Vec<String> = Vec::new();
        for pair in &pairs {
            let Some(id) = self.entity_index.get(pair) else {
                continue;
            };
            if !self.incidents.contains_key(id) {
                self.entity_index.remove(pair);
                self.value_counts.remove(pair);
            } else if !touched.contains(id) {
                touched.push(id.clone());
            }
        }

        let survivor_id = match touched.first().cloned() {
            None => {
                self.make_tenant_room(tenant.as_ref(), tenant_cap);
                if self.incidents.len() >= cfg.caps.max_open_incidents {
                    return None;
                }
                let id = uuid::Uuid::new_v4().to_string();
                self.insert_incident(Incident::new(id.clone(), tenant.clone(), now, Vec::new()));
                id
            }
            Some(survivor) => {
                // Merge any other touched incidents into the survivor.
                for other in touched.iter().skip(1) {
                    self.merge(&survivor, other, cfg.caps.max_results_per_incident);
                }
                survivor
            }
        };

        // Register the entity values and absorb the result. Only values the
        // incident stores are indexed and counted: resolve and merge evict by
        // the stored set, so anything else would leak and go stale. A merge can
        // leave a set above the cap, so a value already stored still counts.
        let mut stored: Vec<(Option<TenantId>, String, String)> = Vec::with_capacity(pairs.len());
        if let Some(incident) = self.incidents.get_mut(&survivor_id) {
            for (tenant, sel, value) in pairs {
                let set = incident.entities.entry(sel.clone()).or_default();
                if set.contains(&value) || set.len() < cfg.caps.max_entities_per_incident {
                    set.insert(value.clone());
                    stored.push((tenant, sel, value));
                }
            }
            incident.absorb(result, finding_uid, now, cfg);
        }
        for pair in stored {
            *self.value_counts.entry(pair.clone()).or_insert(0) += 1;
            self.entity_index.insert(pair, survivor_id.clone());
        }
        Some(survivor_id)
    }

    /// Merge incident `other` into `survivor`, repointing its entity index.
    fn merge(&mut self, survivor: &str, other: &str, max_results: usize) {
        if survivor == other {
            return;
        }
        let Some(mut victim) = self.remove_incident(other) else {
            return;
        };
        // Repoint entity-index entries from the victim to the survivor.
        for (sel, values) in &victim.entities {
            for value in values {
                self.entity_index.insert(
                    (victim.tenant.clone(), sel.clone(), value.clone()),
                    survivor.to_string(),
                );
            }
        }
        if let Some(inc) = self.incidents.get_mut(survivor) {
            inc.first_seen = inc.first_seen.min(victim.first_seen);
            inc.last_seen = inc.last_seen.max(victim.last_seen);
            inc.result_count += victim.result_count;
            inc.retracted_count += victim.retracted_count;
            inc.dirty = true;
            inc.max_level = max_level(inc.max_level, victim.max_level);
            for (rule, count) in victim.rule_counts {
                *inc.rule_counts.entry(rule).or_insert(0) += count;
            }
            for (level, count) in victim.level_counts {
                *inc.level_counts.entry(level).or_insert(0) += count;
            }
            for (sel, values) in victim.entities {
                inc.entities.entry(sel).or_default().extend(values);
            }
            let refs_before = inc.refs.len();
            let results_before = inc.results.len();
            for (key, mut contribution) in victim.absence {
                contribution.sample = contribution
                    .sample
                    .map(|slot| slot.offset(refs_before, results_before));
                inc.absence.insert(key, contribution);
            }
            inc.bound_absence();
            inc.ref_uids.resize(refs_before, None);
            victim.ref_uids.resize(victim.refs.len(), None);
            inc.refs.append(&mut victim.refs);
            inc.ref_uids.append(&mut victim.ref_uids);
            inc.result_uids.resize(inc.results.len(), None);
            victim.result_uids.resize(victim.results.len(), None);
            inc.results.append(&mut victim.results);
            inc.result_uids.append(&mut victim.result_uids);
            // Keep the per-incident cap after merging two incidents' samples.
            inc.refs.truncate(max_results);
            inc.ref_uids.truncate(max_results);
            inc.results.truncate(max_results);
            inc.result_uids.truncate(max_results);
            inc.drop_truncated_slots();
        }
    }

    /// Advance time: emit incidents due per the Alertmanager timers and evict
    /// resolved ones.
    pub(crate) fn tick(&mut self, cfg: &GroupConfig, now: i64) -> Vec<IncidentEmission> {
        let group_wait = cfg.group_wait.as_secs() as i64;
        let group_interval = cfg.group_interval.as_secs() as i64;
        let repeat = cfg.repeat_interval.as_secs() as i64;
        let resolve = cfg.resolve_timeout.as_secs() as i64;

        let mut out = Vec::new();
        let mut resolved = Vec::new();
        for (id, inc) in self.incidents.iter_mut() {
            if !inc.opened {
                if now - inc.first_seen >= group_wait {
                    let (result, links) = inc.to_result("open", "group_wait", cfg.include);
                    out.push(IncidentEmission {
                        trigger: "group_wait",
                        result,
                        links,
                    });
                    inc.opened = true;
                    inc.dirty = false;
                    inc.last_emitted = now;
                    inc.emitted_count = inc.result_count;
                }
                continue;
            }
            if now - inc.last_seen >= resolve {
                let (result, links) = inc.to_result("resolved", "resolved", cfg.include);
                out.push(IncidentEmission {
                    trigger: "resolved",
                    result,
                    links,
                });
                resolved.push(id.clone());
            } else if inc.dirty && now - inc.last_emitted >= group_interval {
                let (result, links) = inc.to_result("open", "group_interval", cfg.include);
                out.push(IncidentEmission {
                    trigger: "group_interval",
                    result,
                    links,
                });
                inc.dirty = false;
                inc.last_emitted = now;
                inc.emitted_count = inc.result_count;
            } else if repeat > 0 && now - inc.last_emitted >= repeat {
                let (result, links) = inc.to_result("open", "repeat", cfg.include);
                out.push(IncidentEmission {
                    trigger: "repeat",
                    result,
                    links,
                });
                inc.last_emitted = now;
            }
        }
        for id in resolved {
            // Drop the resolved incident's entity values from both the index
            // and the cardinality counters so neither grows unbounded with
            // distinct entity values over time.
            if let Some(inc) = self.remove_incident(&id) {
                self.release_entities(&inc);
            }
        }
        out
    }

    /// Export open incidents for persistence.
    pub(crate) fn export(&self) -> Vec<Incident> {
        self.incidents.values().cloned().collect()
    }

    /// Restore incidents, dropping any already past `resolve_timeout` at `now`
    /// and trimming to `caps` (see [`enforce_caps`](Self::enforce_caps)), then
    /// rebuild the entity index from what remains (the index and cardinality
    /// counters are not themselves persisted). Returns how many incidents the
    /// open-incident cap evicted.
    pub(crate) fn restore(
        &mut self,
        incidents: Vec<Incident>,
        now: i64,
        resolve_secs: i64,
        caps: &Caps,
    ) -> usize {
        for mut inc in incidents {
            if now - inc.last_seen >= resolve_secs || self.incidents.contains_key(&inc.id) {
                continue;
            }
            if inc.key.is_none() {
                inc.key = identity::rebuild_group_key(&inc.id, inc.tenant.as_ref(), &inc.group_by)
                    .map(Arc::new);
            }
            // Snapshots before level counts were kept hold only the highest
            // level, so it stands for every result until they are withdrawn.
            if inc.level_counts.is_empty()
                && inc.result_count > 0
                && let Some(level) = inc.max_level
            {
                inc.level_counts.insert(
                    level.as_str().to_string(),
                    u32::try_from(inc.result_count).unwrap_or(u32::MAX),
                );
            }
            // Two incidents restored under one identity: the most recently
            // seen keeps it, and the other resolves on its own.
            if let Some(key) = &inc.key
                && let Some(held) = self.group_ids.get(key.as_ref()).cloned()
            {
                let held_newer = self
                    .incidents
                    .get(&held)
                    .is_some_and(|other| other.last_seen >= inc.last_seen);
                if held_newer {
                    inc.key = None;
                } else if let Some(other) = self.incidents.get_mut(&held) {
                    other.key = None;
                }
            }
            self.insert_incident(inc);
        }
        let evicted = self.enforce_caps(caps);
        self.entity_index.clear();
        for inc in self.incidents.values() {
            for (sel, values) in &inc.entities {
                for value in values {
                    self.entity_index.insert(
                        (inc.tenant.clone(), sel.clone(), value.clone()),
                        inc.id.clone(),
                    );
                }
            }
        }
        evicted
    }

    /// Bring the store within `caps`: evict the least recently seen incidents
    /// beyond `max_open_incidents` (without a `resolved` emission), and cut
    /// each incident's samples to `max_results_per_incident` and its entity
    /// values to `max_entities_per_incident` per selector. Dropped entity
    /// values stop acting as join keys. Returns how many incidents were
    /// evicted. The live path stays within the caps; this bounds a store
    /// restored or carried across a reload under lower ones.
    pub(crate) fn enforce_caps(&mut self, caps: &Caps) -> usize {
        let excess = self.incidents.len().saturating_sub(caps.max_open_incidents);
        if excess > 0 {
            let mut by_age: Vec<(i64, String)> = self
                .incidents
                .values()
                .map(|inc| (inc.last_seen, inc.id.clone()))
                .collect();
            by_age.sort_unstable();
            for (_, id) in by_age.into_iter().take(excess) {
                if let Some(inc) = self.remove_incident(&id) {
                    let tenant = inc.tenant.clone();
                    for (sel, values) in inc.entities {
                        for value in values {
                            self.forget_value(&id, (tenant.clone(), sel.clone(), value));
                        }
                    }
                }
            }
        }

        #[allow(clippy::type_complexity)]
        let mut dropped: Vec<(String, (Option<TenantId>, String, String))> = Vec::new();
        for inc in self.incidents.values_mut() {
            inc.refs.truncate(caps.max_results_per_incident);
            inc.ref_uids.truncate(caps.max_results_per_incident);
            inc.results.truncate(caps.max_results_per_incident);
            inc.result_uids.truncate(caps.max_results_per_incident);
            inc.drop_truncated_slots();
            let tenant = inc.tenant.clone();
            for (sel, values) in inc.entities.iter_mut() {
                while values.len() > caps.max_entities_per_incident {
                    let Some(value) = values.pop_last() else {
                        break;
                    };
                    dropped.push((inc.id.clone(), (tenant.clone(), sel.clone(), value)));
                }
            }
        }
        for (id, key) in dropped {
            self.forget_value(&id, key);
        }
        excess
    }

    /// Count of open incidents owned by `tenant`.
    pub(crate) fn count_for_tenant(&self, tenant: Option<&TenantId>) -> usize {
        self.tenant_ids
            .get(&tenant.cloned())
            .map_or(0, HashSet::len)
    }

    /// Evict the least recently seen incident owned by `tenant`, dropping its
    /// entity join keys and cardinality counters. Returns whether one was
    /// evicted.
    pub(crate) fn evict_tenant_oldest(&mut self, tenant: Option<&TenantId>) -> bool {
        let victim = self
            .tenant_ids
            .get(&tenant.cloned())
            .into_iter()
            .flatten()
            .filter_map(|id| self.incidents.get(id))
            .min_by_key(|inc| inc.last_seen)
            .map(|inc| inc.id.clone());
        let Some(id) = victim else {
            return false;
        };
        if let Some(inc) = self.remove_incident(&id) {
            let tenant = inc.tenant.clone();
            for (sel, values) in inc.entities {
                for value in values {
                    let key = (tenant.clone(), sel.clone(), value);
                    self.entity_index.remove(&key);
                    self.value_counts.remove(&key);
                }
            }
        }
        true
    }

    /// Evict each tenant's least recently seen incidents until it holds at
    /// most `max`, returning how many were evicted.
    pub(crate) fn enforce_tenant_cap(&mut self, max: usize) -> usize {
        let over: Vec<Option<TenantId>> = self
            .tenant_ids
            .iter()
            .filter(|(_, ids)| ids.len() > max)
            .map(|(tenant, _)| tenant.clone())
            .collect();
        let mut evicted = 0;
        for tenant in over {
            while self.count_for_tenant(tenant.as_ref()) > max
                && self.evict_tenant_oldest(tenant.as_ref())
            {
                evicted += 1;
            }
        }
        evicted
    }

    /// Drop an entity value's index entry and cardinality counter, but only
    /// while the index still attributes the value to incident `id`.
    fn forget_value(&mut self, id: &str, key: (Option<TenantId>, String, String)) {
        if self.entity_index.get(&key).is_some_and(|owner| owner == id) {
            self.entity_index.remove(&key);
            self.value_counts.remove(&key);
        }
    }
}

impl Incident {
    fn new(id: String, tenant: Option<TenantId>, now: i64, group_by: Vec<(String, Value)>) -> Self {
        Incident {
            id,
            key: None,
            tenant,
            first_seen: now,
            last_seen: now,
            last_emitted: now,
            emitted_count: 0,
            opened: false,
            dirty: true,
            group_by,
            entities: BTreeMap::new(),
            max_level: None,
            rule_counts: BTreeMap::new(),
            result_count: 0,
            refs: Vec::new(),
            level_counts: BTreeMap::new(),
            absence: HashMap::new(),
            retracted_count: 0,
            ref_uids: Vec::new(),
            results: Vec::new(),
            result_uids: Vec::new(),
        }
    }

    fn absorb(
        &mut self,
        result: &EvaluationResult,
        finding_uid: Option<&str>,
        now: i64,
        cfg: &GroupConfig,
    ) {
        self.last_seen = now;
        self.dirty = true;
        self.result_count += 1;
        self.max_level = max_level(self.max_level, result.header.level);
        if let Some(level) = result.header.level {
            *self
                .level_counts
                .entry(level.as_str().to_string())
                .or_insert(0) += 1;
        }
        let rule = result
            .header
            .rule_id
            .clone()
            .unwrap_or_else(|| result.header.rule_title.clone());
        *self.rule_counts.entry(rule.clone()).or_insert(0) += 1;
        let opens = result
            .as_correlation()
            .and_then(|body| body.absence.as_ref())
            .is_none_or(|absence| {
                !matches!(
                    absence.status,
                    Some(rsigma_eval::AbsenceStatus::Retracted)
                        | Some(rsigma_eval::AbsenceStatus::Resumed)
                )
            });
        let absence = opens
            .then(|| super::dedup::AbsenceKey::of(result))
            .flatten();
        let mut sample = None;
        match cfg.include {
            IncludeMode::Refs => {
                if self.refs.len() < cfg.caps.max_results_per_incident {
                    self.ref_uids.resize(self.refs.len(), None);
                    sample = Some(SampleSlot::Ref(self.refs.len()));
                    self.refs.push(IncidentRef {
                        rule: rule.clone(),
                        level: result.header.level.map(|l| l.as_str().to_string()),
                    });
                    self.ref_uids.push(finding_uid.map(str::to_string));
                }
            }
            IncludeMode::Results => {
                if self.results.len() < cfg.caps.max_results_per_incident {
                    let mut stripped = result.clone();
                    strip_event_payloads(&mut stripped);
                    self.result_uids.resize(self.results.len(), None);
                    let mut value = serde_json::to_value(&stripped).unwrap_or(Value::Null);
                    super::snapshot::bound_depth(&mut value);
                    sample = Some(SampleSlot::Result(self.results.len()));
                    self.results.push(value);
                    self.result_uids.push(finding_uid.map(str::to_string));
                }
            }
        }
        if let Some(absence) = absence {
            self.absence.insert(
                absence,
                AbsenceContribution {
                    rule,
                    level: result.header.level.map(|l| l.as_str().to_string()),
                    sample,
                },
            );
            self.bound_absence();
        }
    }

    /// Stop tracking the absence alerts with the oldest deadlines beyond
    /// [`MAX_ABSENCE_KEYS`](super::dedup::MAX_ABSENCE_KEYS). Their results
    /// stay counted, so their retractions no longer shrink the incident.
    fn bound_absence(&mut self) {
        while self.absence.len() > super::dedup::MAX_ABSENCE_KEYS {
            let Some(oldest) = self
                .absence
                .keys()
                .min_by_key(|key| key.deadline())
                .cloned()
            else {
                break;
            };
            self.absence.remove(&oldest);
        }
    }

    /// Remove one retained sample and its finding uid, and shift the slots of
    /// the samples after it.
    fn withdraw_sample(&mut self, slot: SampleSlot) {
        match slot {
            SampleSlot::Ref(i) if i < self.refs.len() => {
                self.refs.remove(i);
                if i < self.ref_uids.len() {
                    self.ref_uids.remove(i);
                }
            }
            SampleSlot::Result(i) if i < self.results.len() => {
                self.results.remove(i);
                if i < self.result_uids.len() {
                    self.result_uids.remove(i);
                }
            }
            _ => return,
        }
        for contribution in self.absence.values_mut() {
            contribution.sample = match contribution.sample {
                Some(SampleSlot::Ref(j)) if matches!(slot, SampleSlot::Ref(i) if j > i) => {
                    Some(SampleSlot::Ref(j - 1))
                }
                Some(SampleSlot::Result(j)) if matches!(slot, SampleSlot::Result(i) if j > i) => {
                    Some(SampleSlot::Result(j - 1))
                }
                other => other,
            };
        }
    }

    /// Forget sample slots that a truncation of `refs` or `results` removed.
    fn drop_truncated_slots(&mut self) {
        let (refs, results) = (self.refs.len(), self.results.len());
        for contribution in self.absence.values_mut() {
            if match contribution.sample {
                Some(SampleSlot::Ref(i)) => i >= refs,
                Some(SampleSlot::Result(i)) => i >= results,
                None => false,
            } {
                contribution.sample = None;
            }
        }
    }

    fn to_result(
        &self,
        state: &'static str,
        trigger: &'static str,
        include: IncludeMode,
    ) -> (IncidentResult, crate::FindingLinks) {
        let group_by: serde_json::Map<String, Value> = self.group_by.iter().cloned().collect();
        let entities: serde_json::Map<String, Value> = self
            .entities
            .iter()
            .map(|(sel, values)| {
                (
                    sel.clone(),
                    Value::Array(values.iter().cloned().map(Value::String).collect()),
                )
            })
            .collect();
        // The configured kind is always reported, even when empty, so the wire
        // shape does not depend on how much an incident has absorbed. The other
        // kind appears only when the incident actually retained some, which
        // happens when `include` changed while the incident was open.
        let refs =
            (include == IncludeMode::Refs || !self.refs.is_empty()).then(|| self.refs.clone());
        let results = (include == IncludeMode::Results || !self.results.is_empty())
            .then(|| self.results.clone());
        let links = crate::FindingLinks {
            refs: refs.as_ref().map_or_else(Vec::new, |refs| {
                (0..refs.len())
                    .map(|i| self.ref_uids.get(i).cloned().flatten())
                    .collect()
            }),
            results: results.as_ref().map_or_else(Vec::new, |results| {
                (0..results.len())
                    .map(|i| self.result_uids.get(i).cloned().flatten())
                    .collect()
            }),
        };
        (
            IncidentResult {
                incident_id: self.id.clone(),
                tenant_id: self.tenant.clone(),
                state,
                trigger,
                first_seen: self.first_seen,
                last_seen: self.last_seen,
                max_level: self.max_level.map(|l| l.as_str().to_string()),
                result_count: self.result_count,
                retracted_count: self.retracted_count,
                rule_counts: self.rule_counts.clone(),
                group_by,
                entities,
                refs,
                results,
                sample_mode: None,
                bundle_ready: None,
            },
            links,
        )
    }

    /// The read-only view served by the admin API: the emitted shape plus the
    /// retention and lifecycle facts a caller needs to interpret it.
    /// Finding uids stay off this view.
    fn to_snapshot(&self, include: IncludeMode) -> IncidentResult {
        let (mut out, _) = self.to_result("open", "snapshot", include);
        out.sample_mode = Some(self.sample_mode());
        out.bundle_ready = Some(self.opened);
        out
    }

    fn sample_mode(&self) -> SampleMode {
        match (self.refs.is_empty(), self.results.is_empty()) {
            (false, false) => SampleMode::Mixed,
            (false, true) => SampleMode::Refs,
            (true, false) => SampleMode::Results,
            (true, true) => SampleMode::None,
        }
    }
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// One absence alert an incident absorbed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AbsenceContribution {
    rule: String,
    level: Option<String>,
    /// The sample it left in `refs` or `results`, `None` when the cap kept
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sample: Option<SampleSlot>,
}

/// Position of a retained sample in an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SampleSlot {
    Ref(usize),
    Result(usize),
}

impl SampleSlot {
    fn offset(self, refs: usize, results: usize) -> Self {
        match self {
            SampleSlot::Ref(i) => SampleSlot::Ref(i + refs),
            SampleSlot::Result(i) => SampleSlot::Result(i + results),
        }
    }
}

/// Serde for an incident's absence contributions, persisted as `[key, value]`
/// pairs because JSON object keys must be strings.
mod absence_entries {
    use std::collections::HashMap;

    use serde::{Deserialize, Deserializer, Serializer};

    use super::AbsenceContribution;
    use crate::alert_pipeline::dedup::AbsenceKey;

    pub(super) fn serialize<S: Serializer>(
        map: &HashMap<AbsenceKey, AbsenceContribution>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(map.iter())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<HashMap<AbsenceKey, AbsenceContribution>, D::Error> {
        Ok(
            Vec::<(AbsenceKey, AbsenceContribution)>::deserialize(deserializer)?
                .into_iter()
                .collect(),
        )
    }
}

/// Serde for an incident's shared key, persisted as a plain [`IdentityKey`].
mod shared_key {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::IdentityKey;

    pub(super) fn serialize<S: Serializer>(
        key: &Option<Arc<IdentityKey>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        key.as_deref().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Arc<IdentityKey>>, D::Error> {
        Ok(Option::<IdentityKey>::deserialize(deserializer)?.map(Arc::new))
    }
}

/// A `group_by` result's identity, with the incident id the caller already
/// resolved for it (see [`IncidentStore::allocate_id`]).
pub(crate) struct GroupSlot {
    pub key: Arc<IdentityKey>,
    pub id: Option<String>,
}

/// Rank for severity comparison (`Level` is not `Ord`).
fn level_rank(level: Level) -> u8 {
    match level {
        Level::Informational => 0,
        Level::Low => 1,
        Level::Medium => 2,
        Level::High => 3,
        Level::Critical => 4,
    }
}

/// The higher-severity of two optional levels.
fn max_level(a: Option<Level>, b: Option<Level>) -> Option<Level> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if level_rank(x) >= level_rank(y) { x } else { y }),
        (Some(x), None) => Some(x),
        (None, b) => b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::{DetectionBody, EvaluationResult, FieldMatch, ResultBody, RuleHeader};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn detection(rule: &str, ip: &str, user: &str, level: Level) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: rule.to_string(),
                rule_id: Some(rule.to_string()),
                tenant_id: None,
                level: Some(level),
                tags: vec![],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec![],
                matched_fields: vec![
                    FieldMatch::new("SourceIp", serde_json::json!(ip)),
                    FieldMatch::new("User", serde_json::json!(user)),
                ],
                event: None,
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    fn absence_alert(
        rule: &str,
        level: Level,
        group: &[(&str, &str)],
        window_start: i64,
        status: Option<rsigma_eval::AbsenceStatus>,
    ) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: rule.to_string(),
                rule_id: Some(rule.to_string()),
                tenant_id: None,
                level: Some(level),
                tags: vec![],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Correlation(rsigma_eval::CorrelationBody {
                correlation_type: rsigma_parser::CorrelationType::Temporal,
                group_key: group
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                aggregated_value: 1.0,
                timespan_secs: 60,
                events: None,
                event_refs: None,
                event_sources: None,
                absence: Some(rsigma_eval::AbsenceDetail {
                    missing: vec!["b".to_string()],
                    window_start,
                    deadline: window_start + 60,
                    status,
                }),
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    fn absorb_with_uid(
        store: &mut IncidentStore,
        cfg: &GroupConfig,
        result: &EvaluationResult,
        uid: &str,
        now: i64,
    ) -> String {
        store
            .assign_with_finding_uid(
                cfg,
                result,
                None,
                Some(uid),
                now,
                &HashMap::new(),
                |_| {},
                TenantCap::none(),
            )
            .unwrap()
    }

    fn retract_key(result: &EvaluationResult) -> super::super::dedup::AbsenceKey {
        super::super::dedup::AbsenceKey::of(result).unwrap()
    }

    #[test]
    fn a_retraction_withdraws_its_own_sample_and_uid() {
        let cfg = GroupConfig {
            by: vec![Selector::parse("correlation.group_key.User").unwrap()],
            ..group_by_cfg()
        };
        let mut store = IncidentStore::default();
        let user = [("User", "alice")];
        let a = absence_alert("a", Level::High, &user, 100, None);
        let b = absence_alert("b", Level::Low, &user, 200, None);
        let c = absence_alert("c", Level::Medium, &user, 300, None);
        let id = absorb_with_uid(&mut store, &cfg, &a, "uid-a", 0);
        absorb_with_uid(&mut store, &cfg, &b, "uid-b", 1);
        absorb_with_uid(&mut store, &cfg, &c, "uid-c", 2);

        let samples = |store: &IncidentStore| {
            let inc = &store.incidents[&id];
            let rules: Vec<String> = inc.refs.iter().map(|r| r.rule.clone()).collect();
            let uids: Vec<String> = inc.ref_uids.iter().flatten().cloned().collect();
            (rules, uids, inc.max_level)
        };
        assert!(store.retract(&retract_key(&a), &cfg).is_empty());
        assert_eq!(
            samples(&store),
            (
                vec!["b".to_string(), "c".to_string()],
                vec!["uid-b".to_string(), "uid-c".to_string()],
                Some(Level::Medium)
            )
        );
        assert!(store.retract(&retract_key(&c), &cfg).is_empty());
        assert_eq!(
            samples(&store),
            (
                vec!["b".to_string()],
                vec!["uid-b".to_string()],
                Some(Level::Low)
            )
        );
        assert_eq!(store.incidents[&id].retracted_count, 2);
        assert_eq!(store.incidents[&id].result_count, 1);
    }

    #[test]
    fn a_retracted_sample_the_cap_dropped_leaves_the_kept_ones() {
        let mut cfg = GroupConfig {
            by: vec![Selector::parse("correlation.group_key.User").unwrap()],
            ..group_by_cfg()
        };
        cfg.caps.max_results_per_incident = 1;
        let mut store = IncidentStore::default();
        let user = [("User", "alice")];
        let a = absence_alert("a", Level::High, &user, 100, None);
        let b = absence_alert("b", Level::High, &user, 200, None);
        let id = absorb_with_uid(&mut store, &cfg, &a, "uid-a", 0);
        absorb_with_uid(&mut store, &cfg, &b, "uid-b", 1);
        store.retract(&retract_key(&b), &cfg);
        let inc = &store.incidents[&id];
        assert_eq!(inc.refs.len(), 1);
        assert_eq!(inc.refs[0].rule, "a");
        assert_eq!(inc.ref_uids, vec![Some("uid-a".to_string())]);
    }

    #[test]
    fn a_merge_keeps_the_victims_absence_alerts_retractable() {
        let cfg = GroupConfig {
            entities: vec![
                Selector::parse("correlation.group_key.User").unwrap(),
                Selector::parse("correlation.group_key.Host").unwrap(),
            ],
            ..entity_cfg()
        };
        let mut store = IncidentStore::default();
        let a = absence_alert(
            "a",
            Level::Low,
            &[("User", "alice"), ("Host", "h1")],
            100,
            None,
        );
        let b = absence_alert(
            "b",
            Level::High,
            &[("User", "bob"), ("Host", "h2")],
            100,
            None,
        );
        let c = absence_alert(
            "c",
            Level::Low,
            &[("User", "alice"), ("Host", "h2")],
            100,
            None,
        );
        absorb_with_uid(&mut store, &cfg, &a, "uid-a", 0);
        absorb_with_uid(&mut store, &cfg, &b, "uid-b", 1);
        let id = absorb_with_uid(&mut store, &cfg, &c, "uid-c", 2);
        assert_eq!(store.len(), 1);
        assert_eq!(store.incidents[&id].max_level, Some(Level::High));

        assert!(store.retract(&retract_key(&b), &cfg).is_empty());
        let inc = &store.incidents[&id];
        assert_eq!(inc.result_count, 2);
        assert_eq!(inc.retracted_count, 1);
        assert_eq!(inc.max_level, Some(Level::Low));
        let rules: Vec<&str> = inc.refs.iter().map(|r| r.rule.as_str()).collect();
        assert_eq!(rules.len(), 2);
        assert!(!rules.contains(&"b"));

        store.retract(&retract_key(&a), &cfg);
        let resolved = store.retract(&retract_key(&c), &cfg);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].trigger, "retracted");
        assert_eq!(resolved[0].result.retracted_count, 3);
        assert!(store.is_empty());
        assert!(store.entity_index.is_empty(), "{:?}", store.entity_index);
        assert!(store.value_counts.is_empty(), "{:?}", store.value_counts);
    }

    fn group_by_cfg() -> GroupConfig {
        GroupConfig {
            mode: GroupMode::GroupBy,
            by: vec![Selector::parse("match.SourceIp").unwrap()],
            entities: vec![],
            group_wait: Duration::from_secs(30),
            group_interval: Duration::from_secs(300),
            repeat_interval: Duration::from_secs(0),
            resolve_timeout: Duration::from_secs(3600),
            include: IncludeMode::Refs,
            caps: Caps::default(),
            stop_values: BTreeSet::new(),
            nats_subject: None,
        }
    }

    #[test]
    fn group_by_assigns_same_key_to_one_incident() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        let a = store.assign(
            &cfg,
            &detection("r1", "10.0.0.1", "alice", Level::High),
            0,
            |_| {},
        );
        let b = store.assign(
            &cfg,
            &detection("r2", "10.0.0.1", "bob", Level::Low),
            1,
            |_| {},
        );
        let c = store.assign(
            &cfg,
            &detection("r1", "10.0.0.2", "carol", Level::High),
            2,
            |_| {},
        );
        assert_eq!(a, b, "same SourceIp groups together across rules");
        assert_ne!(a, c, "different SourceIp is a separate incident");
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn snapshot_one_returns_only_the_requested_incident() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        let id = store
            .assign(
                &cfg,
                &detection("r1", "10.0.0.1", "alice", Level::High),
                0,
                |_| {},
            )
            .unwrap();
        store.assign(
            &cfg,
            &detection("r1", "10.0.0.2", "bob", Level::Low),
            0,
            |_| {},
        );

        let one = store.snapshot_one(&id, cfg.include).unwrap();
        assert_eq!(one.incident_id, id);
        assert_eq!(one.result_count, 1);
        assert!(store.snapshot_one("nosuchincident", cfg.include).is_none());
    }

    #[test]
    fn incident_rule_keys_reads_one_incident_of_one_tenant() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        let id = store
            .assign(
                &cfg,
                &detection("r1", "10.0.0.1", "alice", Level::High),
                0,
                |_| {},
            )
            .unwrap();
        store.assign(
            &cfg,
            &detection("r2", "10.0.0.1", "bob", Level::High),
            0,
            |_| {},
        );
        assert_eq!(
            store.incident_rule_keys(None, &id),
            Some(vec!["r1".to_string(), "r2".to_string()])
        );
        let other = TenantId::new("t").unwrap();
        assert_eq!(store.incident_rule_keys(Some(&other), &id), None);
        assert_eq!(store.incident_rule_keys(None, "missing"), None);
    }

    #[test]
    fn a_snapshot_reports_readiness_and_a_resolved_incident_is_gone() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        let id = store
            .assign(
                &cfg,
                &detection("r1", "10.0.0.1", "alice", Level::High),
                0,
                |_| {},
            )
            .unwrap();

        // Still inside group_wait: nothing has been emitted yet.
        let pending = store.snapshot_one(&id, cfg.include).unwrap();
        assert_eq!(pending.bundle_ready, Some(false));

        store.tick(&cfg, 30);
        let ready = store.snapshot_one(&id, cfg.include).unwrap();
        assert_eq!(ready.bundle_ready, Some(true));

        // Past resolve_timeout the incident is emitted once more and evicted,
        // so a later lookup cannot tell it apart from an unknown id.
        store.tick(&cfg, 30 + 3600);
        assert!(store.snapshot_one(&id, cfg.include).is_none());
    }

    #[test]
    fn an_include_change_mid_incident_keeps_both_sample_kinds() {
        let refs_cfg = group_by_cfg();
        let results_cfg = GroupConfig {
            include: IncludeMode::Results,
            ..group_by_cfg()
        };
        let mut store = IncidentStore::default();
        let id = store
            .assign(
                &refs_cfg,
                &detection("r1", "10.0.0.1", "alice", Level::High),
                0,
                |_| {},
            )
            .unwrap();
        // A reload flips `include` while the incident is open.
        store.assign(
            &results_cfg,
            &detection("r2", "10.0.0.1", "bob", Level::Low),
            1,
            |_| {},
        );

        let snap = store.snapshot_one(&id, results_cfg.include).unwrap();
        assert_eq!(snap.sample_mode, Some(SampleMode::Mixed));
        assert_eq!(snap.refs.as_ref().map(Vec::len), Some(1));
        assert_eq!(snap.results.as_ref().map(Vec::len), Some(1));
    }

    #[test]
    fn a_steady_state_snapshot_reports_only_the_configured_kind() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        let id = store
            .assign(
                &cfg,
                &detection("r1", "10.0.0.1", "alice", Level::High),
                0,
                |_| {},
            )
            .unwrap();

        let snap = store.snapshot_one(&id, cfg.include).unwrap();
        assert_eq!(snap.sample_mode, Some(SampleMode::Refs));
        assert!(snap.results.is_none());
    }

    #[test]
    fn emissions_carry_no_snapshot_only_fields() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        store.assign(
            &cfg,
            &detection("r1", "10.0.0.1", "alice", Level::High),
            0,
            |_| {},
        );
        let emissions = store.tick(&cfg, 30);
        let emitted = serde_json::to_value(&emissions[0].result).unwrap();
        assert!(emitted.get("sample_mode").is_none());
        assert!(emitted.get("bundle_ready").is_none());
    }

    #[test]
    fn finding_uids_ride_on_samples_but_never_on_the_wire() {
        let refs_cfg = group_by_cfg();
        let results_cfg = GroupConfig {
            include: IncludeMode::Results,
            ..group_by_cfg()
        };
        let mut store = IncidentStore::default();
        let r1 = detection("r1", "10.0.0.1", "alice", Level::High);
        let id = store
            .assign_with_finding_uid(
                &refs_cfg,
                &r1,
                None,
                Some("uid-1"),
                0,
                &HashMap::new(),
                |_| {},
                TenantCap::none(),
            )
            .unwrap();
        let r2 = detection("r2", "10.0.0.1", "bob", Level::Low);
        store.assign_with_finding_uid(
            &results_cfg,
            &r2,
            None,
            None,
            1,
            &HashMap::new(),
            |_| {},
            TenantCap::none(),
        );
        let r3 = detection("r3", "10.0.0.1", "carol", Level::Low);
        store.assign_with_finding_uid(
            &results_cfg,
            &r3,
            None,
            Some("uid-3"),
            2,
            &HashMap::new(),
            |_| {},
            TenantCap::none(),
        );

        let emissions = store.tick(&results_cfg, 30);
        assert_eq!(emissions[0].links.refs, [Some("uid-1".to_string())]);
        assert_eq!(
            emissions[0].links.results,
            [None, Some("uid-3".to_string())]
        );
        let wire = serde_json::to_string(&emissions[0].result).unwrap();
        assert!(!wire.contains("uid-"), "finding uids leaked: {wire}");
        assert!(!wire.contains("finding_uid"), "{wire}");
        let snap = store.snapshot_one(&id, results_cfg.include).unwrap();
        let snap_wire = serde_json::to_string(&snap).unwrap();
        assert!(
            !snap_wire.contains("uid-"),
            "snapshot leaked uids: {snap_wire}"
        );
    }

    #[test]
    fn merged_result_uids_stay_aligned_with_their_results() {
        let cfg = GroupConfig {
            include: IncludeMode::Results,
            ..entity_cfg()
        };
        let mut store = IncidentStore::default();
        let a = detection("r", "10.0.0.1", "alice", Level::High);
        let none = HashMap::new();
        store.assign_with_finding_uid(
            &cfg,
            &a,
            None,
            Some("uid-a"),
            0,
            &none,
            |_| {},
            TenantCap::none(),
        );
        let b = detection("r", "10.0.0.2", "bob", Level::High);
        store.assign_with_finding_uid(&cfg, &b, None, None, 1, &none, |_| {}, TenantCap::none());
        // Bridges both incidents.
        let c = detection("r", "10.0.0.2", "alice", Level::High);
        let id = store
            .assign_with_finding_uid(
                &cfg,
                &c,
                None,
                Some("uid-c"),
                2,
                &none,
                |_| {},
                TenantCap::none(),
            )
            .unwrap();
        assert_eq!(store.len(), 1);

        let inc = &store.incidents[&id];
        let results = &inc.results;
        assert_eq!(results.len(), inc.result_uids.len());
        let pairs: Vec<(String, Option<String>)> = results
            .iter()
            .zip(&inc.result_uids)
            .map(|(result, uid)| {
                let ip = result["matched_fields"][0]["value"].as_str().unwrap();
                let user = result["matched_fields"][1]["value"].as_str().unwrap();
                (format!("{ip}/{user}"), uid.clone())
            })
            .collect();
        assert!(pairs.contains(&("10.0.0.1/alice".to_string(), Some("uid-a".to_string()))));
        assert!(pairs.contains(&("10.0.0.2/bob".to_string(), None)));
        assert!(pairs.contains(&("10.0.0.2/alice".to_string(), Some("uid-c".to_string()))));
    }

    #[test]
    fn group_by_fingerprint_is_deterministic() {
        let cfg = group_by_cfg();
        let mut s1 = IncidentStore::default();
        let mut s2 = IncidentStore::default();
        let id1 = s1.assign(
            &cfg,
            &detection("r", "1.2.3.4", "x", Level::High),
            0,
            |_| {},
        );
        let id2 = s2.assign(&cfg, &detection("r", "1.2.3.4", "y", Level::Low), 9, |_| {});
        assert_eq!(id1, id2, "same key yields the same id across stores");
    }

    #[test]
    fn group_wait_then_resolve() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        store.assign(
            &cfg,
            &detection("r", "10.0.0.1", "a", Level::High),
            0,
            |_| {},
        );
        assert!(store.tick(&cfg, 10).is_empty(), "before group_wait");
        let opened = store.tick(&cfg, 40);
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].trigger, "group_wait");
        assert_eq!(opened[0].result.state, "open");
        let resolved = store.tick(&cfg, 40 + 3600);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].trigger, "resolved");
        assert!(store.is_empty());
    }

    fn entity_cfg() -> GroupConfig {
        GroupConfig {
            mode: GroupMode::EntityGraph,
            by: vec![],
            entities: vec![
                Selector::parse("match.SourceIp").unwrap(),
                Selector::parse("match.User").unwrap(),
            ],
            group_wait: Duration::from_secs(0),
            group_interval: Duration::from_secs(300),
            repeat_interval: Duration::from_secs(0),
            resolve_timeout: Duration::from_secs(3600),
            include: IncludeMode::Refs,
            caps: Caps::default(),
            stop_values: BTreeSet::new(),
            nats_subject: None,
        }
    }

    #[test]
    fn entity_graph_never_joins_across_tenants() {
        let cfg = entity_cfg();
        let mut store = IncidentStore::default();
        let tenanted = |tenant: &str| {
            let mut r = detection("r", "10.0.0.1", "alice", Level::High);
            r.header.tenant_id = Some(TenantId::new(tenant).unwrap());
            r
        };
        let a = store.assign(&cfg, &tenanted("a"), 0, |_| {}).unwrap();
        let b = store.assign(&cfg, &tenanted("b"), 1, |_| {}).unwrap();
        assert_ne!(a, b, "a shared entity value does not merge tenants");
        assert_eq!(store.len(), 2);
        let again = store.assign(&cfg, &tenanted("a"), 2, |_| {}).unwrap();
        assert_eq!(again, a);
        assert_eq!(
            store.count_for_tenant(Some(&TenantId::new("b").unwrap())),
            1
        );
    }

    #[test]
    fn entity_graph_merges_via_shared_value() {
        let cfg = entity_cfg();
        let mut store = IncidentStore::default();
        // A: ip1 + alice
        let a = store
            .assign(
                &cfg,
                &detection("r", "10.0.0.1", "alice", Level::High),
                0,
                |_| {},
            )
            .unwrap();
        // B: ip2 + bob (separate)
        let b = store
            .assign(
                &cfg,
                &detection("r", "10.0.0.2", "bob", Level::Low),
                1,
                |_| {},
            )
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(store.len(), 2);
        // C: ip2 + alice -> bridges A and B into one incident.
        let c = store
            .assign(
                &cfg,
                &detection("r", "10.0.0.2", "alice", Level::Medium),
                2,
                |_| {},
            )
            .unwrap();
        assert_eq!(store.len(), 1, "the bridge merged the two incidents");
        assert!(c == a || c == b);
    }

    #[test]
    fn entity_graph_null_values_do_not_join() {
        let cfg = entity_cfg();
        let mut store = IncidentStore::default();
        let with_null_user = |ip: &str| {
            let mut r = detection("r", ip, "unused", Level::High);
            if let ResultBody::Detection(d) = &mut r.body {
                d.matched_fields[1] = FieldMatch::new("User", Value::Null);
            }
            r
        };
        let a = store.assign(&cfg, &with_null_user("10.0.0.1"), 0, |_| {});
        let b = store.assign(&cfg, &with_null_user("10.0.0.2"), 1, |_| {});
        assert_ne!(a, b, "a shared null is not an entity");
        let c = store.assign(
            &cfg,
            &detection("r", "10.0.0.3", "null", Level::High),
            2,
            |_| {},
        );
        assert_ne!(c, a, "the string \"null\" does not join a null value");
        assert_ne!(c, b);
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn structured_selector_value_adds_no_join_edge() {
        let cfg = GroupConfig {
            entities: vec![Selector::parse("enrichment.geo").unwrap()],
            ..entity_cfg()
        };
        let mut store = IncidentStore::default();
        let with_geo = |user: &str, geo: Value| {
            let mut r = detection("r", "10.0.0.1", user, Level::High);
            r.header.enrichments = Some(serde_json::Map::from_iter([("geo".to_string(), geo)]));
            r
        };
        for geo in [
            serde_json::json!({"country": "NL"}),
            serde_json::json!(["NL"]),
        ] {
            let a = store.assign(&cfg, &with_geo("alice", geo.clone()), 0, |_| {});
            let b = store.assign(&cfg, &with_geo("bob", geo.clone()), 1, |_| {});
            assert_ne!(a, b, "{geo} is not an entity value");
        }
        assert_eq!(store.len(), 4);
    }

    #[test]
    fn colliding_display_ids_keep_group_incidents_apart() {
        let _forced = identity::force_display_id(identity::colliding_display_id);
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        let a = store
            .assign(
                &cfg,
                &detection("r", "10.0.0.1", "x", Level::High),
                0,
                |_| {},
            )
            .unwrap();
        let b = store
            .assign(
                &cfg,
                &detection("r", "10.0.0.2", "x", Level::Low),
                1,
                |_| {},
            )
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(store.len(), 2);
        let again = store
            .assign(
                &cfg,
                &detection("r", "10.0.0.2", "y", Level::Low),
                2,
                |_| {},
            )
            .unwrap();
        assert_eq!(again, b, "the second identity keeps its own id");
        assert_eq!(store.incidents[&a].result_count, 1);
        assert_eq!(store.incidents[&b].result_count, 2);

        // Once the first incident resolves, the id it held is free again,
        // and the second incident keeps the one it was given.
        store.tick(&cfg, 30);
        store
            .assign(
                &cfg,
                &detection("r", "10.0.0.2", "z", Level::Low),
                3000,
                |_| {},
            )
            .unwrap();
        store.tick(&cfg, 3601);
        assert_eq!(store.len(), 1);
        assert_eq!(
            store
                .assign(
                    &cfg,
                    &detection("r", "10.0.0.2", "z", Level::Low),
                    3602,
                    |_| {}
                )
                .unwrap(),
            b
        );
        let reopened = store
            .assign(
                &cfg,
                &detection("r", "10.0.0.1", "z", Level::Low),
                3603,
                |_| {},
            )
            .unwrap();
        assert_eq!(reopened, a, "a free natural id is reused for its identity");
    }

    #[test]
    fn a_legacy_group_incident_restores_under_its_old_id() {
        let cfg = group_by_cfg();
        let legacy: Incident = serde_json::from_value(serde_json::json!({
            "id": "b82bac56bc57e729",
            "tenant": null,
            "first_seen": 0,
            "last_seen": 0,
            "last_emitted": 0,
            "emitted_count": 0,
            "opened": false,
            "dirty": true,
            "group_by": [["match.SourceIp", "10.0.0.1"], ["match.User", null]],
            "entities": {},
            "max_level": "high",
            "rule_counts": {"r": 1},
            "result_count": 1,
            "refs": [],
            "results": []
        }))
        .unwrap();
        let cfg = GroupConfig {
            by: vec![
                Selector::parse("match.SourceIp").unwrap(),
                Selector::parse("match.User").unwrap(),
            ],
            ..cfg
        };
        let mut store = IncidentStore::default();
        assert_eq!(store.restore(vec![legacy], 1, 3600, &cfg.caps), 0);
        let mut absent_user = detection("r", "10.0.0.1", "x", Level::High);
        if let ResultBody::Detection(d) = &mut absent_user.body {
            d.matched_fields.truncate(1);
        }
        assert_eq!(
            store.assign(&cfg, &absent_user, 2, |_| {}).as_deref(),
            Some("b82bac56bc57e729")
        );
    }

    #[test]
    fn entity_graph_stop_value_does_not_join() {
        let mut cfg = entity_cfg();
        cfg.stop_values.insert("0.0.0.0".to_string());
        let mut store = IncidentStore::default();
        let mut guards = 0;
        // Two results sharing only the stop value 0.0.0.0 must NOT merge.
        store.assign(
            &cfg,
            &detection("r", "0.0.0.0", "alice", Level::High),
            0,
            |_| guards += 1,
        );
        store.assign(
            &cfg,
            &detection("r", "0.0.0.0", "bob", Level::High),
            1,
            |_| guards += 1,
        );
        assert_eq!(store.len(), 2, "stop value must not bridge incidents");
        assert!(guards >= 2, "stop-value guard fired");
    }

    #[test]
    fn cardinality_counter_freed_after_resolve() {
        // A value's occurrence counter must not leak: once its incident
        // resolves, the counter is dropped so the value can join fresh.
        let mut cfg = entity_cfg();
        cfg.caps.max_value_cardinality = 2;
        cfg.entities = vec![Selector::parse("match.SourceIp").unwrap()];
        let mut store = IncidentStore::default();
        let mut guards = 0;
        store.assign(
            &cfg,
            &detection("r", "10.0.0.9", "a", Level::High),
            0,
            |_| guards += 1,
        );
        store.assign(
            &cfg,
            &detection("r", "10.0.0.9", "b", Level::High),
            1,
            |_| guards += 1,
        );
        assert_eq!(guards, 0, "two occurrences are within the ceiling");
        store.tick(&cfg, 0); // group_wait 0 opens the incident
        store.tick(&cfg, 5000); // past resolve_timeout
        assert!(store.is_empty());
        // The counter for 10.0.0.9 was freed on resolve, so a new occurrence
        // joins fresh rather than tripping the ceiling.
        store.assign(
            &cfg,
            &detection("r", "10.0.0.9", "c", Level::High),
            6000,
            |_| guards += 1,
        );
        assert_eq!(guards, 0, "counter reset after resolve");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn entity_graph_cardinality_ceiling_stops_joining() {
        let mut cfg = entity_cfg();
        cfg.caps.max_value_cardinality = 1;
        cfg.entities = vec![Selector::parse("match.SourceIp").unwrap()];
        let mut store = IncidentStore::default();
        let mut guards = 0;
        // First occurrence joins; subsequent ones exceed the ceiling and stop.
        store.assign(
            &cfg,
            &detection("r", "10.0.0.9", "a", Level::High),
            0,
            |_| guards += 1,
        );
        store.assign(
            &cfg,
            &detection("r", "10.0.0.9", "b", Level::High),
            1,
            |_| guards += 1,
        );
        store.assign(
            &cfg,
            &detection("r", "10.0.0.9", "c", Level::High),
            2,
            |_| guards += 1,
        );
        assert!(guards >= 2, "cardinality guard fired after the ceiling");
        // The 2nd and 3rd did not join the 1st, so they each opened their own.
        assert_eq!(store.len(), 3);
    }

    fn assign(
        store: &mut IncidentStore,
        cfg: &GroupConfig,
        ip: &str,
        user: &str,
        now: i64,
    ) -> Option<String> {
        store.assign(cfg, &detection("r", ip, user, Level::High), now, |_| {})
    }

    fn resolve_all(store: &mut IncidentStore, cfg: &GroupConfig, now: i64) {
        store.tick(cfg, now); // group_wait 0 opens every incident
        store.tick(cfg, now + 5000); // past resolve_timeout
        assert!(store.is_empty());
    }

    #[test]
    fn over_cap_values_are_not_indexed_and_resolve_leaves_nothing_behind() {
        let mut cfg = entity_cfg();
        cfg.caps.max_entities_per_incident = 1;
        let mut store = IncidentStore::default();
        let a = assign(&mut store, &cfg, "10.0.0.1", "alice", 0).unwrap();
        // Joins via the IP; `bob` does not fit the incident's User set.
        assert_eq!(assign(&mut store, &cfg, "10.0.0.1", "bob", 1).unwrap(), a);
        assert!(
            !store
                .entity_index
                .contains_key(&(None, "match.User".to_string(), "bob".to_string())),
            "an over-cap value must not become a join key"
        );

        resolve_all(&mut store, &cfg, 2);
        assert!(store.entity_index.is_empty(), "{:?}", store.entity_index);
        assert!(store.value_counts.is_empty(), "{:?}", store.value_counts);
    }

    #[test]
    fn a_merged_victim_leaves_no_entries_after_the_survivor_resolves() {
        let mut cfg = entity_cfg();
        cfg.caps.max_entities_per_incident = 1;
        let mut store = IncidentStore::default();
        assign(&mut store, &cfg, "10.0.0.1", "alice", 0);
        assign(&mut store, &cfg, "10.0.0.1", "bob", 1); // `bob` is over the cap
        assign(&mut store, &cfg, "10.0.0.2", "carol", 2);
        // Bridges the two incidents into one.
        assign(&mut store, &cfg, "10.0.0.2", "alice", 3);
        assert_eq!(store.len(), 1);

        resolve_all(&mut store, &cfg, 4);
        assert!(store.entity_index.is_empty(), "{:?}", store.entity_index);
        assert!(store.value_counts.is_empty(), "{:?}", store.value_counts);
    }

    #[test]
    fn a_stale_index_entry_never_discards_a_live_incident() {
        let cfg = entity_cfg();
        let mut store = IncidentStore::default();
        let live = assign(&mut store, &cfg, "10.0.0.2", "carol", 0).unwrap();
        let stale_key = (None, "match.SourceIp".to_string(), "10.0.0.9".to_string());
        store
            .entity_index
            .insert(stale_key.clone(), "resolved-incident".to_string());
        store.value_counts.insert(stale_key.clone(), 7);

        // The stale id comes first in the touched set (SourceIp before User).
        let got = assign(&mut store, &cfg, "10.0.0.9", "carol", 1).unwrap();
        assert_eq!(got, live, "the live incident absorbs the result");
        assert_eq!(store.len(), 1);
        assert_eq!(store.incidents[&live].result_count, 2);
        assert_eq!(store.entity_index[&stale_key], live);
        assert_eq!(
            store.value_counts[&stale_key], 1,
            "the stale counter is reset"
        );
    }

    #[test]
    fn enforce_caps_evicts_the_oldest_incident_and_its_join_keys() {
        let cfg = entity_cfg();
        let mut store = IncidentStore::default();
        assign(&mut store, &cfg, "10.0.0.1", "alice", 0);
        let newer = assign(&mut store, &cfg, "10.0.0.2", "bob", 1).unwrap();

        let caps = Caps {
            max_open_incidents: 1,
            ..Caps::default()
        };
        assert_eq!(store.enforce_caps(&caps), 1);
        assert_eq!(store.incidents.keys().collect::<Vec<_>>(), [&newer]);
        let mut keys: Vec<&str> = store
            .entity_index
            .keys()
            .map(|(_, _, v)| v.as_str())
            .collect();
        keys.sort();
        assert_eq!(keys, ["10.0.0.2", "bob"]);
        assert_eq!(store.value_counts.len(), 2);
    }

    #[test]
    fn restore_applies_the_per_incident_caps_before_indexing() {
        let cfg = entity_cfg();
        let mut store = IncidentStore::default();
        let id = assign(&mut store, &cfg, "10.0.0.1", "alice", 0).unwrap();
        assign(&mut store, &cfg, "10.0.0.1", "bob", 1);
        assign(&mut store, &cfg, "10.0.0.2", "bob", 2);
        assert_eq!(store.incidents[&id].refs.len(), 3);

        let caps = Caps {
            max_entities_per_incident: 1,
            max_results_per_incident: 2,
            ..Caps::default()
        };
        let mut restored = IncidentStore::default();
        assert_eq!(restored.restore(store.export(), 3, 3600, &caps), 0);
        let inc = &restored.incidents[&id];
        assert_eq!(inc.refs.len(), 2);
        assert!(inc.entities.values().all(|values| values.len() == 1));
        assert_eq!(
            restored.entity_index.len(),
            2,
            "only kept values are join keys"
        );
    }

    #[test]
    fn a_result_rejected_by_max_open_incidents_moves_no_counters() {
        let mut cfg = entity_cfg();
        cfg.caps.max_open_incidents = 1;
        let mut store = IncidentStore::default();
        assign(&mut store, &cfg, "10.0.0.1", "alice", 0).unwrap();
        let before = store.value_counts.clone();
        assert!(assign(&mut store, &cfg, "10.0.0.2", "bob", 1).is_none());
        assert_eq!(store.value_counts, before);
        assert_eq!(store.entity_index.len(), 2);
    }

    fn tenant_detection(rule: &str, ip: &str, user: &str, tenant: &str) -> EvaluationResult {
        let mut r = detection(rule, ip, user, Level::High);
        r.header.tenant_id = Some(TenantId::new(tenant).unwrap());
        r
    }

    #[test]
    fn the_same_group_key_in_two_tenants_is_two_incidents() {
        let cfg = group_by_cfg();
        let mut store = IncidentStore::default();
        let a = tenant_detection("r", "10.0.0.1", "alice", "a");
        let b = tenant_detection("r", "10.0.0.1", "alice", "b");
        let ida = store.assign(&cfg, &a, 0, |_| {}).unwrap();
        let idb = store.assign(&cfg, &b, 0, |_| {}).unwrap();
        assert_ne!(ida, idb, "tenant is part of the incident id");
        assert_eq!(store.len(), 2);

        let emissions = store.tick(&cfg, 30);
        assert_eq!(emissions.len(), 2);
        assert!(emissions.iter().all(|e| e.result.tenant_id.is_some()));
    }
}
