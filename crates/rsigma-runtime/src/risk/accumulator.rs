//! Per-entity sliding-window risk accumulator (stage two).
//!
//! Keyed by `(tenant, entity_type, entity_value)`, each entity keeps exact
//! window aggregates (the risk sum and contribution count per second, and the
//! newest contribution time of each tactic and source), plus a bounded list of sample
//! contributions used only to embed refs or results in an incident. Dropping a
//! sample never changes the aggregates. A [`RiskIncidentResult`] fires when an
//! entity crosses the score or tactic-count threshold, subject to a per-entity
//! cooldown.
//!
//! At `max_open_entities` a new entity reclaims the tracked entity with the
//! lowest window score (then fewest tactics, then least recently seen). An
//! entity at or above a threshold is reclaimed only when every tracked entity
//! is. Expired contributions leave the aggregates before a victim is chosen,
//! so the choice is made on current window scores.
//!
//! State ownership is single-threaded (the sink task), mirroring the alert
//! pipeline; the only shared access is the read-only `GET /api/v1/risk` view
//! behind an `RwLock`.

use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::hash::BuildHasher;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use rsigma_eval::TenantId;

use super::incident::{IncludeMode, RiskEntityView, RiskIncidentResult, RiskRef};
use super::snapshot::{
    BucketSnapshot, EntitySnapshot, RiskStateSnapshot, SNAPSHOT_VERSION, SliceSnapshot,
};
use super::tactics;
use crate::log_throttle::WarnThrottle;

/// Default ceiling on concurrently-tracked entities. Once full, a new entity
/// reclaims the tracked entity with the lowest window score.
pub const DEFAULT_MAX_OPEN_ENTITIES: usize = 100_000;
/// Default ceiling on distinct sources listed in an emitted incident.
pub const DEFAULT_MAX_SOURCES_PER_ENTITY: usize = 1_000;
/// Default ceiling on sample contributions kept per entity (also the embedded
/// refs/results bound). Past it the lowest-score sample is dropped; the window
/// aggregates still count it.
pub const DEFAULT_MAX_RESULTS_PER_INCIDENT: usize = 1_000;

/// Bounds on accumulator growth, with an eviction metric when exceeded.
#[derive(Debug, Clone, Copy)]
pub struct RiskCaps {
    /// Maximum simultaneously-tracked entities. At the cap a new entity
    /// reclaims the tracked entity with the lowest window score. Values below
    /// 1 act as 1.
    pub max_open_entities: usize,
    /// Maximum distinct sources listed per emitted incident.
    pub max_sources_per_entity: usize,
    /// Maximum sample contributions kept per entity (and embedded per
    /// incident). Past it the lowest-score older sample is dropped; the window
    /// score, tactic, source, and result counts are unaffected.
    pub max_results_per_incident: usize,
    /// Maximum simultaneously-tracked entities per tenant. At the cap, that
    /// tenant's lowest-scoring entity is reclaimed. `None` leaves only the
    /// global cap.
    pub max_open_entities_per_tenant: Option<usize>,
}

impl Default for RiskCaps {
    fn default() -> Self {
        RiskCaps {
            max_open_entities: DEFAULT_MAX_OPEN_ENTITIES,
            max_sources_per_entity: DEFAULT_MAX_SOURCES_PER_ENTITY,
            max_results_per_incident: DEFAULT_MAX_RESULTS_PER_INCIDENT,
            max_open_entities_per_tenant: None,
        }
    }
}

/// Validated risk-incident configuration.
#[derive(Debug, Clone)]
pub struct IncidentConfig {
    /// Accumulation window.
    pub window: Duration,
    /// Score threshold (window risk sum). `None` disables the score trigger.
    pub score_threshold: Option<i64>,
    /// Distinct-tactic threshold. `None` disables the tactic trigger.
    pub tactic_count_threshold: Option<u64>,
    /// Per-entity cooldown after a fire.
    pub cooldown: Duration,
    /// How much contributing detail to embed in an incident.
    pub include: IncludeMode,
    /// Optional NATS subject override for emitted incidents.
    pub nats_subject: Option<String>,
    /// Growth bounds.
    pub caps: RiskCaps,
}

impl IncidentConfig {
    pub(crate) fn window_secs(&self) -> i64 {
        i64::try_from(self.window.as_secs()).unwrap_or(i64::MAX)
    }

    /// Contributions at or before the returned second are outside the window
    /// at `now`.
    fn cutoff(&self, now: i64) -> i64 {
        now.saturating_sub(self.window_secs())
    }

    fn cooldown_secs(&self) -> i64 {
        i64::try_from(self.cooldown.as_secs()).unwrap_or(i64::MAX)
    }

    fn thresholds(&self) -> Thresholds {
        Thresholds {
            score: self.score_threshold,
            tactics: self.tactic_count_threshold,
        }
    }
}

/// One contribution from a firing detection to an entity's risk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contribution {
    /// Contribution timestamp (unix seconds).
    pub ts: i64,
    /// The risk score this firing contributed.
    pub score: i64,
    /// Canonical ATT&CK tactic slugs this firing touched.
    pub tactics: Vec<String>,
    /// Rule identity (rule id, falling back to the title).
    pub rule: String,
    /// Severity, lowercased.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub level: Option<String>,
    /// The event-stripped serialized result, retained only for `include: results`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub result: Option<Value>,
    /// OCSF `finding_info.uid` of the Detection Finding minted for this
    /// firing, when known. In memory only: never persisted.
    #[serde(skip)]
    pub finding_uid: Option<String>,
}

/// The configured triggers, which decide whether an entity is protected from
/// reclamation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Thresholds {
    score: Option<i64>,
    tactics: Option<u64>,
}

impl Thresholds {
    fn trigger(&self, score: i64, tactics: u64) -> Option<&'static str> {
        if self.score.is_some_and(|t| score >= t) {
            Some("score")
        } else if self.tactics.is_some_and(|t| tactics >= t) {
            Some("tactic_count")
        } else {
            None
        }
    }
}

type EntityKey = (Option<TenantId>, String, String);
type EntityId = u64;

/// Hashes the sequential, internally assigned [`EntityId`]s with one
/// multiplication, so the per-second expiry steps that look entities up by
/// id stay cheap.
#[derive(Default)]
struct IdHasher(u64);

impl std::hash::Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(8) ^ u64::from(b)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
    }

    fn write_u64(&mut self, id: u64) {
        self.0 = id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

type ById<V> = HashMap<EntityId, V, std::hash::BuildHasherDefault<IdHasher>>;

/// The hash of an entity key, computed from borrowed parts so a lookup
/// allocates nothing.
fn key_hash(hasher: &RandomState, tenant: Option<&TenantId>, kind: &str, value: &str) -> u64 {
    hasher.hash_one((tenant, kind, value))
}
type TacticCounts<T> = [T; tactics::COUNT];

/// Reclamation order: the smallest rank is reclaimed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    protected: bool,
    score: i64,
    tactics: u64,
    last_seen: i64,
    id: EntityId,
}

/// The risk sum and contribution count of one second of an entity's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Slice {
    ts: i64,
    score: i64,
    count: u64,
}

/// A source (rule identity) in an entity's window: the newest time it
/// contributed and the order it first appeared in.
#[derive(Debug)]
struct Source {
    last: i64,
    seen: u64,
}

/// Bounded sample contributions, kept in arrival order with a score index.
#[derive(Debug, Default)]
struct Samples {
    by_seq: BTreeMap<u64, Contribution>,
    by_score: BTreeSet<(i64, u64)>,
}

impl Samples {
    fn len(&self) -> usize {
        self.by_seq.len()
    }

    /// Keep `c`, then drop the lowest-score older samples (the oldest first on
    /// ties) until at most `cap` remain. The newest sample is always kept so
    /// an incident lists the firing that triggered it.
    fn push(&mut self, seq: u64, c: Contribution, cap: usize) {
        if cap == 0 {
            return;
        }
        self.by_score.insert((c.score, seq));
        self.by_seq.insert(seq, c);
        self.trim(cap, Some(seq));
    }

    fn trim(&mut self, cap: usize, keep: Option<u64>) {
        while self.by_seq.len() > cap {
            let Some(victim) = self
                .by_score
                .iter()
                .find(|(_, seq)| Some(*seq) != keep)
                .copied()
            else {
                break;
            };
            self.by_score.remove(&victim);
            self.by_seq.remove(&victim.1);
        }
    }

    fn prune(&mut self, cutoff: i64) {
        while let Some(entry) = self.by_seq.first_entry() {
            if entry.get().ts > cutoff {
                break;
            }
            let (seq, c) = entry.remove_entry();
            self.by_score.remove(&(c.score, seq));
        }
    }

    fn iter(&self) -> impl DoubleEndedIterator<Item = &Contribution> + ExactSizeIterator {
        self.by_seq.values()
    }
}

/// Window statistics of one entity at a cutoff.
struct LiveStats {
    score: i64,
    count: u64,
    tactic_count: u64,
    source_count: u64,
    window_start: i64,
    window_end: i64,
}

/// Per-entity window state.
///
/// The risk sum and contribution count are kept per second, so a
/// contribution leaves them exactly when it passes the window edge, whatever
/// the window length. A tactic or source is in the window while its newest
/// contribution is, so each keeps only that time.
///
/// A source's entry in `source_expiry` holds a time at or before its newest
/// contribution and moves only when the window edge reaches it, so a source
/// contributing every second costs one heap operation per window length.
#[derive(Debug)]
struct Entity {
    id: EntityId,
    key: EntityKey,
    /// One entry per second with contributions, oldest first.
    slices: VecDeque<Slice>,
    score: i64,
    count: u64,
    /// Newest contribution time per tactic, `None` when the tactic is not in
    /// the window.
    tactic_last: TacticCounts<Option<i64>>,
    tactic_seen: TacticCounts<u64>,
    sources: HashMap<Arc<str>, Source>,
    /// One entry per source, keyed at or before its newest contribution time.
    source_expiry: BinaryHeap<Reverse<(i64, Arc<str>)>>,
    samples: Samples,
    seq: u64,
    last_fired: Option<i64>,
    last_seen: i64,
    rank: Rank,
    /// The key of this entity's live entry in `RiskState::expiry`.
    scheduled: Option<i64>,
}

impl Entity {
    fn new(id: EntityId, key: EntityKey, last_seen: i64) -> Self {
        Entity {
            id,
            key,
            slices: VecDeque::new(),
            score: 0,
            count: 0,
            tactic_last: [None; tactics::COUNT],
            tactic_seen: [0; tactics::COUNT],
            sources: HashMap::new(),
            source_expiry: BinaryHeap::new(),
            samples: Samples::default(),
            seq: 0,
            last_fired: None,
            last_seen,
            rank: Rank {
                protected: false,
                score: 0,
                tactics: 0,
                last_seen,
                id,
            },
            scheduled: None,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// A time at or before the oldest contribution time any aggregate still
    /// holds: the entity does not change before the cutoff reaches it.
    fn expiry(&self) -> Option<i64> {
        let slice = self.slices.front().map(|s| s.ts);
        let tactic = self.tactic_last.iter().flatten().min().copied();
        let source = self.source_expiry.peek().map(|Reverse((ts, _))| *ts);
        [slice, tactic, source].into_iter().flatten().min()
    }

    fn tactic_count(&self) -> u64 {
        self.tactic_last.iter().filter(|t| t.is_some()).count() as u64
    }

    /// Add `score` and `count` to the slice of second `ts`.
    fn add_slice(&mut self, ts: i64, score: i64, count: u64) {
        self.score = self.score.wrapping_add(score);
        self.count += count;
        if self.slices.back().is_none_or(|back| back.ts < ts) {
            self.slices.push_back(Slice { ts, score, count });
            return;
        }
        let i = self.slices.partition_point(|s| s.ts < ts);
        match self.slices.get_mut(i) {
            Some(slice) if slice.ts == ts => {
                slice.score = slice.score.wrapping_add(score);
                slice.count += count;
            }
            _ => self.slices.insert(i, Slice { ts, score, count }),
        }
    }

    /// Note that `tactic` contributed at `ts`.
    fn touch_tactic(&mut self, tactic: usize, ts: i64, seq: u64) {
        let last = &mut self.tactic_last[tactic];
        match last {
            Some(prev) => *prev = (*prev).max(ts),
            None => {
                *last = Some(ts);
                self.tactic_seen[tactic] = seq;
            }
        }
    }

    /// Note that `rule` contributed at `ts`.
    fn touch_source(&mut self, rule: &str, ts: i64, seq: u64) {
        if let Some(source) = self.sources.get_mut(rule) {
            source.last = source.last.max(ts);
            return;
        }
        let name: Arc<str> = Arc::from(rule);
        self.source_expiry.push(Reverse((ts, name.clone())));
        self.sources.insert(
            name,
            Source {
                last: ts,
                seen: seq,
            },
        );
    }

    /// Add one contribution to the window aggregates.
    fn add(&mut self, c: &Contribution) {
        let seq = self.next_seq();
        self.touch_source(&c.rule, c.ts, seq);
        let mut touched = [false; tactics::COUNT];
        for slug in &c.tactics {
            if let Some(t) = tactics::index(slug)
                && !touched[t]
            {
                touched[t] = true;
                self.touch_tactic(t, c.ts, seq);
            }
        }
        self.add_slice(c.ts, c.score, 1);
    }

    /// Remove one contribution from the aggregates, and its sample when one
    /// was kept. Returns false when the contribution already left the window.
    ///
    /// A tactic or source keeps only its newest time, so one that the
    /// contribution may have been the newest evidence for is recomputed from
    /// the remaining samples when they still hold every contribution in the
    /// window. Otherwise an older trimmed contribution may carry it, and it
    /// stays until it ages out.
    fn subtract(&mut self, c: &Contribution) -> bool {
        let index = self.slices.partition_point(|slice| slice.ts < c.ts);
        let Some(slice) = self.slices.get_mut(index) else {
            return false;
        };
        if slice.ts != c.ts || slice.count == 0 {
            return false;
        }
        let complete = self.samples.len() as u64 == self.count;
        slice.score = slice.score.wrapping_sub(c.score);
        slice.count -= 1;
        if slice.count == 0 {
            self.slices.remove(index);
        }
        self.score = self.score.wrapping_sub(c.score);
        self.count -= 1;

        let sample = self
            .samples
            .by_seq
            .iter()
            .find(|(_, sample)| {
                sample.ts == c.ts && sample.score == c.score && sample.rule == c.rule
            })
            .map(|(seq, _)| *seq);
        if let Some(seq) = sample {
            self.samples.by_seq.remove(&seq);
            self.samples.by_score.remove(&(c.score, seq));
        }
        if !complete {
            return true;
        }

        let mut touched = [false; tactics::COUNT];
        for slug in &c.tactics {
            let Some(t) = tactics::index(slug) else {
                continue;
            };
            if std::mem::replace(&mut touched[t], true) || self.tactic_last[t] != Some(c.ts) {
                continue;
            }
            self.tactic_last[t] = self
                .samples
                .iter()
                .filter(|sample| sample.tactics.iter().any(|s| tactics::index(s) == Some(t)))
                .map(|sample| sample.ts)
                .max();
        }
        if self
            .sources
            .get(c.rule.as_str())
            .is_some_and(|source| source.last == c.ts)
        {
            let last = self
                .samples
                .iter()
                .filter(|sample| sample.rule == c.rule)
                .map(|sample| sample.ts)
                .max();
            match last {
                Some(last) => {
                    if let Some(source) = self.sources.get_mut(c.rule.as_str()) {
                        source.last = last;
                    }
                }
                None => {
                    self.sources.remove(c.rule.as_str());
                }
            }
        }
        true
    }

    /// Drop every contribution at or before `cutoff` from the aggregates, and
    /// the samples older than the window.
    fn expire(&mut self, cutoff: i64) {
        while let Some(slice) = self.slices.front()
            && slice.ts <= cutoff
        {
            self.score = self.score.wrapping_sub(slice.score);
            self.count = self.count.saturating_sub(slice.count);
            self.slices.pop_front();
        }
        for last in &mut self.tactic_last {
            if last.is_some_and(|ts| ts <= cutoff) {
                *last = None;
            }
        }
        while let Some(Reverse((ts, _))) = self.source_expiry.peek()
            && *ts <= cutoff
        {
            let Some(Reverse((_, name))) = self.source_expiry.pop() else {
                break;
            };
            match self.sources.get(&name) {
                Some(source) if source.last > cutoff => {
                    self.source_expiry.push(Reverse((source.last, name)));
                }
                _ => {
                    self.sources.remove(&name);
                }
            }
        }
        self.samples.prune(cutoff);
    }

    /// The window statistics at `cutoff`, leaving out contributions that
    /// have expired but not been dropped yet. `None` when nothing is left.
    fn live(&self, cutoff: i64) -> Option<LiveStats> {
        let mut score = self.score;
        let mut count = self.count;
        let mut dropped = 0;
        for slice in self.slices.iter().take_while(|s| s.ts <= cutoff) {
            dropped += 1;
            score = score.wrapping_sub(slice.score);
            count = count.saturating_sub(slice.count);
        }
        let first = self.slices.get(dropped)?;
        Some(LiveStats {
            score,
            count,
            tactic_count: self
                .tactic_last
                .iter()
                .filter(|t| t.is_some_and(|ts| ts > cutoff))
                .count() as u64,
            source_count: self.sources.values().filter(|s| s.last > cutoff).count() as u64,
            window_start: first.ts,
            window_end: self.slices.back().map_or(first.ts, |s| s.ts),
        })
    }

    /// The window's distinct tactics, in the order they first appeared.
    fn tactic_list(&self) -> Vec<String> {
        let mut live: Vec<usize> = (0..tactics::COUNT)
            .filter(|&t| self.tactic_last[t].is_some())
            .collect();
        live.sort_by_key(|&t| (self.tactic_seen[t], t));
        live.into_iter()
            .map(|t| tactics::slug(t).to_string())
            .collect()
    }

    /// The window's sources in first-seen order, with their newest times.
    fn sources_in_order(&self) -> Vec<(&Arc<str>, &Source)> {
        let mut names: Vec<(&Arc<str>, &Source)> = self.sources.iter().collect();
        names.sort_by(|a, b| a.1.seen.cmp(&b.1.seen).then_with(|| a.0.cmp(b.0)));
        names
    }

    /// Up to `max` distinct sources in first-seen order, and the true total.
    fn source_list(&self, max: usize) -> (Vec<String>, u64) {
        let names = self.sources_in_order();
        let total = names.len() as u64;
        let listed = names
            .into_iter()
            .take(max)
            .map(|(name, _)| name.to_string())
            .collect();
        (listed, total)
    }

    /// Rebuild the aggregates from a version 4 snapshot, keeping what is
    /// newer than `cutoff`.
    fn restore_window(&mut self, saved: &EntitySnapshot, cutoff: i64) {
        for slice in &saved.slices {
            if slice.ts > cutoff && slice.count > 0 {
                self.add_slice(slice.ts, slice.score, slice.count);
            }
        }
        for (slug, last) in &saved.tactics {
            if let Some(t) = tactics::index(slug)
                && *last > cutoff
            {
                let seq = self.next_seq();
                self.touch_tactic(t, *last, seq);
            }
        }
        for (rule, last) in &saved.sources {
            if *last > cutoff {
                let seq = self.next_seq();
                self.touch_source(rule, *last, seq);
            }
        }
    }

    /// Rebuild the aggregates from a version 3 snapshot's buckets. A bucket
    /// held only its newest contribution time, so its aggregates count until
    /// that time passes the edge, as they did when it was written.
    fn restore_buckets(&mut self, mut buckets: Vec<BucketSnapshot>, cutoff: i64) {
        buckets.sort_by_key(|b| (b.first, b.last));
        for bucket in buckets {
            if bucket.last <= cutoff || bucket.count == 0 || bucket.first > bucket.last {
                continue;
            }
            let seq = self.next_seq();
            self.add_slice(bucket.last, bucket.score, bucket.count);
            for (slug, n) in &bucket.tactics {
                if let Some(t) = tactics::index(slug)
                    && *n > 0
                {
                    self.touch_tactic(t, bucket.last, seq);
                }
            }
            for (rule, n) in &bucket.sources {
                if *n > 0 {
                    self.touch_source(rule, bucket.last, seq);
                }
            }
        }
    }
}

/// Entities reclaimed to bring the store within its caps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapTrim {
    /// Entities reclaimed because their tenant was over
    /// `max_open_entities_per_tenant`.
    pub tenant: usize,
    /// Entities reclaimed because the store was over `max_open_entities`.
    pub global: usize,
}

/// The in-memory accumulator, owned single-threaded by the sink task (shared
/// behind an `RwLock` so `GET /api/v1/risk` can read it).
#[derive(Debug, Default)]
pub struct RiskState {
    entities: ById<Entity>,
    /// The id of each entity, found by hashing its key with `id_hasher` and
    /// comparing the key the entity holds.
    ids: hashbrown::HashTable<EntityId>,
    id_hasher: RandomState,
    /// Reclamation order per tenant, kept in step with `entities`.
    ranks: HashMap<Option<TenantId>, BTreeSet<Rank>>,
    /// Each entity's `scheduled` expiry, earliest first. An entry whose key
    /// is no longer its entity's `scheduled` time is stale and skipped.
    expiry: BinaryHeap<Reverse<(i64, EntityId)>>,
    /// The triggers `ranks` was computed with.
    thresholds: Thresholds,
    next_id: EntityId,
    samples: usize,
    cap_warn: WarnThrottle,
    cap_warn_protected: usize,
    /// Contributions made by fired absence alerts, keyed by the alert, so a
    /// retraction can subtract them.
    absence_ledger: HashMap<crate::alert_pipeline::AbsenceKey, Vec<LedgerEntry>>,
}

/// One risk contribution an absence alert made.
#[derive(Debug, Clone)]
pub(crate) struct LedgerEntry {
    pub tenant: Option<TenantId>,
    pub entity_type: String,
    pub entity_value: String,
    pub contribution: Contribution,
}

/// The outcome of recording one contribution.
pub struct RecordOutcome {
    /// An incident, when the entity crossed a threshold and was not cooling down.
    pub incident: Option<RiskIncidentResult>,
    /// Detection Finding uids for `incident`, when one was emitted.
    pub links: crate::FindingLinks,
    /// Tracked entities reclaimed to make room for a new entity under
    /// `max_open_entities`.
    pub cap_evicted: usize,
    /// Entities dropped because their whole window aged out.
    pub aged_evicted: usize,
    /// True when a tenant's own lowest-scoring entity was reclaimed to make
    /// room under its per-tenant cap.
    pub quota_evicted: bool,
}

fn rank_of(thresholds: Thresholds, entity: &Entity) -> Rank {
    let tactics = entity.tactic_count();
    Rank {
        protected: thresholds.trigger(entity.score, tactics).is_some(),
        score: entity.score,
        tactics,
        last_seen: entity.last_seen,
        id: entity.id,
    }
}

fn rerank(
    ranks: &mut HashMap<Option<TenantId>, BTreeSet<Rank>>,
    thresholds: Thresholds,
    entity: &mut Entity,
) {
    let next = rank_of(thresholds, entity);
    if next == entity.rank {
        return;
    }
    let set = ranks.entry(entity.key.0.clone()).or_default();
    set.remove(&entity.rank);
    set.insert(next);
    entity.rank = next;
}

/// Stale `RiskState::expiry` entries allowed beyond one per entity before
/// the heap is rebuilt.
const EXPIRY_SLACK: usize = 1_024;

/// Schedule `entity` at `at`. A later time is only set after its entry was
/// popped, so the entity's key never passes its expiry.
fn schedule(expiry: &mut BinaryHeap<Reverse<(i64, EntityId)>>, entity: &mut Entity, at: i64) {
    if entity.scheduled != Some(at) {
        entity.scheduled = Some(at);
        expiry.push(Reverse((at, entity.id)));
    }
}

impl RiskState {
    /// Number of tracked entities.
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    /// True when no entities are tracked.
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Count of tracked entities owned by `tenant`.
    pub fn count_for_tenant(&self, tenant: Option<&TenantId>) -> usize {
        self.ranks.get(&tenant.cloned()).map_or(0, BTreeSet::len)
    }

    /// Whether `(tenant, entity_type, entity_value)` is already tracked.
    pub fn contains_entity(
        &self,
        tenant: Option<&TenantId>,
        entity_type: &str,
        entity_value: &str,
    ) -> bool {
        self.find_id(tenant, entity_type, entity_value).is_some()
    }

    /// The id of the entity with this key.
    fn find_id(&self, tenant: Option<&TenantId>, kind: &str, value: &str) -> Option<EntityId> {
        let hash = key_hash(&self.id_hasher, tenant, kind, value);
        self.ids
            .find(hash, |id| {
                self.entities.get(id).is_some_and(|entity| {
                    entity.key.0.as_ref() == tenant && entity.key.1 == kind && entity.key.2 == value
                })
            })
            .copied()
    }

    fn unindex(&mut self, entity: &Entity) {
        let (tenant, kind, value) = &entity.key;
        let hash = key_hash(&self.id_hasher, tenant.as_ref(), kind, value);
        if let Ok(slot) = self.ids.find_entry(hash, |id| *id == entity.id) {
            slot.remove();
        }
    }

    /// Total sample contributions kept across all entities (for the state
    /// gauge).
    pub fn total_entries(&self) -> usize {
        self.samples
    }

    /// Recompute every rank when the triggers changed (a reload).
    fn sync(&mut self, cfg: &IncidentConfig) {
        let thresholds = cfg.thresholds();
        if thresholds == self.thresholds {
            return;
        }
        self.thresholds = thresholds;
        self.ranks.clear();
        for entity in self.entities.values_mut() {
            entity.rank = rank_of(thresholds, entity);
            self.ranks
                .entry(entity.key.0.clone())
                .or_default()
                .insert(entity.rank);
        }
    }

    fn insert_entity(&mut self, mut entity: Entity) {
        entity.rank = rank_of(self.thresholds, &entity);
        self.ranks
            .entry(entity.key.0.clone())
            .or_default()
            .insert(entity.rank);
        if let Some(ts) = entity.expiry() {
            schedule(&mut self.expiry, &mut entity, ts);
        }
        self.samples += entity.samples.len();
        let (tenant, kind, value) = &entity.key;
        let hash = key_hash(&self.id_hasher, tenant.as_ref(), kind, value);
        let (entities, hasher) = (&self.entities, &self.id_hasher);
        self.ids.insert_unique(hash, entity.id, |id| {
            entities.get(id).map_or(0, |e| {
                key_hash(hasher, e.key.0.as_ref(), &e.key.1, &e.key.2)
            })
        });
        self.entities.insert(entity.id, entity);
    }

    fn remove_entity(&mut self, id: EntityId) -> bool {
        let Some(entity) = self.entities.remove(&id) else {
            return false;
        };
        self.unindex(&entity);
        let key = &entity.key;
        if let Some(set) = self.ranks.get_mut(&key.0) {
            set.remove(&entity.rank);
            if set.is_empty() {
                self.ranks.remove(&key.0);
            }
        }
        self.samples -= entity.samples.len();
        self.compact_expiry();
        true
    }

    /// Rebuild `expiry` from the live entries once stale ones dominate.
    fn compact_expiry(&mut self) {
        if self.expiry.len() <= 2 * self.entities.len() + EXPIRY_SLACK {
            return;
        }
        self.expiry = self
            .entities
            .values()
            .filter_map(|entity| Some(Reverse((entity.scheduled?, entity.id))))
            .collect();
    }

    fn allocate_id(&mut self) -> EntityId {
        self.next_id += 1;
        self.next_id
    }

    /// Drop expired contributions from every entity they belong to and remove the
    /// entities left empty, returning how many were removed. `touched` is the
    /// entity being recorded, which the caller reranks.
    fn advance(&mut self, cutoff: i64, touched: Option<EntityId>) -> usize {
        let mut aged = 0;
        while let Some(&Reverse((ts, id))) = self.expiry.peek() {
            if ts > cutoff {
                break;
            }
            self.expiry.pop();
            let Some(entity) = self.entities.get_mut(&id) else {
                continue;
            };
            if entity.scheduled != Some(ts) {
                continue;
            }
            entity.scheduled = None;
            let before = entity.samples.len();
            entity.expire(cutoff);
            self.samples = self.samples - before + entity.samples.len();
            match entity.expiry() {
                Some(next) => {
                    schedule(&mut self.expiry, entity, next);
                    if touched != Some(id) {
                        rerank(&mut self.ranks, self.thresholds, entity);
                    }
                }
                None => {
                    if let Some(entity) = self.entities.remove(&id) {
                        self.unindex(&entity);
                        let key = &entity.key;
                        if let Some(set) = self.ranks.get_mut(&key.0) {
                            set.remove(&entity.rank);
                            if set.is_empty() {
                                self.ranks.remove(&key.0);
                            }
                        }
                        self.samples -= entity.samples.len();
                    }
                    aged += 1;
                }
            }
        }
        aged
    }

    /// The lowest-ranked entity, within `tenant` when given.
    fn lowest(&self, tenant: Option<&Option<TenantId>>) -> Option<Rank> {
        match tenant {
            Some(tenant) => self.ranks.get(tenant)?.first().copied(),
            None => self
                .ranks
                .values()
                .filter_map(BTreeSet::first)
                .min()
                .copied(),
        }
    }

    /// Reclaim the lowest-ranked entity, within `tenant` when given.
    fn evict_lowest(&mut self, tenant: Option<&Option<TenantId>>) -> Option<Rank> {
        let rank = self.lowest(tenant)?;
        self.remove_entity(rank.id).then_some(rank)
    }

    fn warn_cap_evictions(&mut self, victims: &[Rank], cap: usize) {
        self.cap_warn_protected += victims.iter().filter(|r| r.protected).count();
        let mut warn = None;
        for _ in victims {
            if let Some(n) = self.cap_warn.record(Instant::now()) {
                warn = Some(n);
            }
        }
        if let Some(evicted) = warn {
            tracing::warn!(
                evicted,
                above_threshold = std::mem::take(&mut self.cap_warn_protected),
                max_open_entities = cap,
                "Risk accumulator is at max_open_entities; reclaimed the lowest-scoring entities"
            );
        }
    }

    /// Reclaim entities until every tenant is within
    /// `max_open_entities_per_tenant`, the store is within
    /// `max_open_entities`, and each entity keeps at most
    /// `max_results_per_incident` samples. Lowering a cap on reload takes
    /// effect at once through this.
    pub fn enforce_caps(&mut self, cfg: &IncidentConfig) -> CapTrim {
        self.sync(cfg);
        let mut trim = CapTrim::default();
        if let Some(max) = cfg.caps.max_open_entities_per_tenant {
            let max = max.max(1);
            let over: Vec<Option<TenantId>> = self
                .ranks
                .iter()
                .filter(|(_, set)| set.len() > max)
                .map(|(tenant, _)| tenant.clone())
                .collect();
            for tenant in over {
                while self.ranks.get(&tenant).is_some_and(|set| set.len() > max)
                    && self.evict_lowest(Some(&tenant)).is_some()
                {
                    trim.tenant += 1;
                }
            }
        }
        let cap = cfg.caps.max_open_entities.max(1);
        let mut victims = Vec::new();
        while self.entities.len() > cap {
            match self.evict_lowest(None) {
                Some(rank) => victims.push(rank),
                None => break,
            }
        }
        trim.global = victims.len();
        if !victims.is_empty() {
            self.warn_cap_evictions(&victims, cap);
        }
        let max_samples = cfg.caps.max_results_per_incident;
        let mut samples = 0;
        for entity in self.entities.values_mut() {
            entity.samples.trim(max_samples, None);
            samples += entity.samples.len();
        }
        self.samples = samples;
        trim
    }

    /// Record a contribution for an entity, returning an incident when a
    /// threshold is crossed outside the cooldown.
    pub fn record(
        &mut self,
        cfg: &IncidentConfig,
        tenant: Option<&TenantId>,
        entity_type: &str,
        entity_value: &str,
        contribution: Contribution,
        now: i64,
    ) -> RecordOutcome {
        self.sync(cfg);
        let cutoff = cfg.cutoff(now);
        let mut id = self.find_id(tenant, entity_type, entity_value);
        let aged_evicted = self.advance(cutoff, id);
        // The window may have emptied and dropped the entity.
        id = id.filter(|id| self.entities.contains_key(id));

        let mut quota_evicted = false;
        let mut cap_evicted = 0;
        if id.is_none() {
            if let Some(cap) = cfg.caps.max_open_entities_per_tenant
                && self.count_for_tenant(tenant) >= cap.max(1)
            {
                quota_evicted = self.evict_lowest(Some(&tenant.cloned())).is_some();
            }
            let cap = cfg.caps.max_open_entities.max(1);
            let mut victims = Vec::new();
            while self.entities.len() >= cap {
                match self.evict_lowest(None) {
                    Some(rank) => victims.push(rank),
                    None => break,
                }
            }
            cap_evicted = victims.len();
            if !victims.is_empty() {
                self.warn_cap_evictions(&victims, cap);
            }
            let new_id = self.allocate_id();
            let key = (
                tenant.cloned(),
                entity_type.to_string(),
                entity_value.to_string(),
            );
            self.insert_entity(Entity::new(new_id, key, now));
            id = Some(new_id);
        }

        let Some(entity) = id.and_then(|id| self.entities.get_mut(&id)) else {
            return RecordOutcome {
                incident: None,
                links: crate::FindingLinks::default(),
                cap_evicted,
                aged_evicted,
                quota_evicted,
            };
        };
        let samples_before = entity.samples.len();
        let ts = contribution.ts;
        entity.add(&contribution);
        entity.last_seen = entity.last_seen.max(now);
        let seq = entity.seq;
        entity
            .samples
            .push(seq, contribution, cfg.caps.max_results_per_incident);
        entity.samples.prune(cutoff);
        self.samples = self.samples - samples_before + entity.samples.len();
        // The contribution holds `ts` in every aggregate it touched, so the
        // entity now expires no later than `ts`.
        if entity.scheduled.is_none_or(|at| ts < at) {
            schedule(&mut self.expiry, entity, ts);
        }

        let tactic_count = entity.tactic_count();
        let built = self
            .thresholds
            .trigger(entity.score, tactic_count)
            .and_then(|trigger| {
                let cooling = entity
                    .last_fired
                    .is_some_and(|lf| now.saturating_sub(lf) < cfg.cooldown_secs());
                if cooling {
                    return None;
                }
                entity.last_fired = Some(now);
                Some(build_incident(
                    cfg,
                    tenant,
                    entity_type,
                    entity_value,
                    trigger,
                    entity,
                ))
            });
        rerank(&mut self.ranks, self.thresholds, entity);
        self.compact_expiry();
        let (incident, links) = match built {
            Some((incident, links)) => (Some(incident), links),
            None => (None, crate::FindingLinks::default()),
        };

        RecordOutcome {
            incident,
            links,
            cap_evicted,
            aged_evicted,
            quota_evicted,
        }
    }

    /// Remember the contributions a fired absence alert made.
    pub(crate) fn record_absence(
        &mut self,
        key: crate::alert_pipeline::AbsenceKey,
        entry: LedgerEntry,
    ) {
        self.absence_ledger.entry(key).or_default().push(entry);
    }

    /// Subtract the contributions an absence alert made. Returns the ledger
    /// entries and any risk incidents re-emitted as retracted.
    pub(crate) fn subtract_absence(
        &mut self,
        cfg: &IncidentConfig,
        key: &crate::alert_pipeline::AbsenceKey,
    ) -> (
        Vec<LedgerEntry>,
        Vec<(RiskIncidentResult, crate::FindingLinks)>,
    ) {
        self.sync(cfg);
        let entries = self.absence_ledger.remove(key).unwrap_or_default();
        let mut affected: Vec<(EntityId, Option<TenantId>, String, String)> = Vec::new();
        for entry in &entries {
            let Some(id) = self.find_id(
                entry.tenant.as_ref(),
                &entry.entity_type,
                &entry.entity_value,
            ) else {
                continue;
            };
            let Some(entity) = self.entities.get_mut(&id) else {
                continue;
            };
            let samples_before = entity.samples.len();
            if !entity.subtract(&entry.contribution) {
                continue;
            }
            self.samples = self.samples - samples_before + entity.samples.len();
            rerank(&mut self.ranks, self.thresholds, entity);
            if !affected.iter().any(|(seen, ..)| *seen == id) {
                affected.push((
                    id,
                    entry.tenant.clone(),
                    entry.entity_type.clone(),
                    entry.entity_value.clone(),
                ));
            }
        }
        let mut incidents = Vec::new();
        for (id, tenant, entity_type, entity_value) in affected {
            let Some(entity) = self.entities.get_mut(&id) else {
                continue;
            };
            if self
                .thresholds
                .trigger(entity.score, entity.tactic_count())
                .is_none()
                && entity.last_fired.is_some()
            {
                entity.last_fired = None;
                incidents.push(build_incident(
                    cfg,
                    tenant.as_ref(),
                    &entity_type,
                    &entity_value,
                    "retracted",
                    entity,
                ));
            }
        }
        self.compact_expiry();
        (entries, incidents)
    }

    /// Drop expired contributions and remove entities whose windows have fully aged
    /// out at `now`, returning the number removed (for eviction accounting).
    pub fn tick(&mut self, cfg: &IncidentConfig, now: i64) -> usize {
        self.sync(cfg);
        let cutoff = cfg.cutoff(now);
        let aged = self.advance(cutoff, None);
        self.prune_absence_ledger(cutoff);
        aged
    }

    /// Drop ledger entries whose contribution left the window or whose
    /// entity is gone; a retraction has nothing left to subtract for them.
    fn prune_absence_ledger(&mut self, cutoff: i64) {
        if self.absence_ledger.is_empty() {
            return;
        }
        let mut ledger = std::mem::take(&mut self.absence_ledger);
        ledger.retain(|_, entries| {
            entries.retain(|entry| {
                entry.contribution.ts > cutoff
                    && self
                        .find_id(
                            entry.tenant.as_ref(),
                            &entry.entity_type,
                            &entry.entity_value,
                        )
                        .is_some()
            });
            !entries.is_empty()
        });
        self.absence_ledger = ledger;
    }

    /// Capture the accumulator into a versioned persistence snapshot.
    pub fn snapshot(&self) -> RiskStateSnapshot {
        let entities = self
            .entities
            .values()
            .map(
                |entity @ Entity {
                     key: (tenant, entity_type, entity_value),
                     ..
                 }| EntitySnapshot {
                    tenant: tenant.clone(),
                    entity_type: entity_type.clone(),
                    entity_value: entity_value.clone(),
                    last_fired: entity.last_fired,
                    last_seen: entity.last_seen,
                    contributions: entity.samples.iter().cloned().collect(),
                    buckets: Vec::new(),
                    slices: entity
                        .slices
                        .iter()
                        .map(|s| SliceSnapshot {
                            ts: s.ts,
                            score: s.score,
                            count: s.count,
                        })
                        .collect(),
                    tactics: entity
                        .tactic_list()
                        .into_iter()
                        .filter_map(|slug| {
                            let last = entity.tactic_last[tactics::index(&slug)?]?;
                            Some((slug, last))
                        })
                        .collect(),
                    sources: entity
                        .sources_in_order()
                        .into_iter()
                        .map(|(name, source)| (name.to_string(), source.last))
                        .collect(),
                },
            )
            .collect();
        let absence = self
            .absence_ledger
            .iter()
            .flat_map(|(key, entries)| {
                entries.iter().map(|entry| super::snapshot::LedgerSnapshot {
                    key: key.clone(),
                    tenant: entry.tenant.clone(),
                    entity_type: entry.entity_type.clone(),
                    entity_value: entry.entity_value.clone(),
                    contribution: entry.contribution.clone(),
                })
            })
            .collect();
        RiskStateSnapshot {
            version: SNAPSHOT_VERSION,
            entities,
            absence,
        }
    }

    /// Restore a snapshot, dropping contributions already past the window at
    /// `now`, skipping entities left empty, and then reclaiming the
    /// lowest-scoring entities beyond the configured caps. Returns `false` on
    /// a version mismatch (the caller starts fresh).
    pub fn restore(
        &mut self,
        cfg: &IncidentConfig,
        snap: RiskStateSnapshot,
        now: i64,
        tenancy: bool,
    ) -> bool {
        self.restore_detailed(cfg, snap, now, tenancy).is_some()
    }

    /// Like [`restore`](Self::restore), returning the restored and discarded
    /// counts. Accepts versions 1 to 4 and applies the tenant attribution
    /// rule: with `tenancy`, untenanted entities are discarded; without it,
    /// tenanted ones are. Version 1 and 2 snapshots hold no window
    /// aggregates, so they are rebuilt from the saved contributions. A
    /// version 3 bucket counts until its newest contribution leaves the
    /// window, as it did when it was saved.
    pub fn restore_detailed(
        &mut self,
        cfg: &IncidentConfig,
        snap: RiskStateSnapshot,
        now: i64,
        tenancy: bool,
    ) -> Option<rsigma_eval::ImportStats> {
        if !(1..=SNAPSHOT_VERSION).contains(&snap.version) {
            return None;
        }
        self.sync(cfg);
        let mut stats = rsigma_eval::ImportStats::default();
        let cutoff = cfg.cutoff(now);
        let max_samples = cfg.caps.max_results_per_incident;
        for mut saved in snap.entities {
            let keep = if tenancy {
                saved.tenant.is_some()
            } else {
                saved.tenant.is_none()
            };
            if !keep {
                if saved.tenant.is_none() {
                    stats.discarded_untenanted += 1;
                } else {
                    stats.discarded_tenanted += 1;
                }
                continue;
            }
            let key = (
                saved.tenant.take(),
                std::mem::take(&mut saved.entity_type),
                std::mem::take(&mut saved.entity_value),
            );
            if self.find_id(key.0.as_ref(), &key.1, &key.2).is_some() {
                continue;
            }
            let id = self.allocate_id();
            let mut entity = Entity::new(id, key, saved.last_seen);
            entity.last_fired = saved.last_fired;
            if snap.version >= 4 {
                entity.restore_window(&saved, cutoff);
            } else if !saved.buckets.is_empty() {
                entity.restore_buckets(std::mem::take(&mut saved.buckets), cutoff);
            } else {
                for c in saved.contributions.iter().filter(|c| c.ts > cutoff) {
                    entity.add(c);
                }
            }
            if entity.slices.is_empty() {
                continue;
            }
            for c in saved.contributions.into_iter().filter(|c| c.ts > cutoff) {
                let seq = entity.next_seq();
                entity.samples.push(seq, c, max_samples);
            }
            self.insert_entity(entity);
            stats.restored += 1;
        }
        for entry in snap.absence {
            let keep = if tenancy {
                entry.tenant.is_some()
            } else {
                entry.tenant.is_none()
            };
            if keep {
                self.absence_ledger
                    .entry(entry.key)
                    .or_default()
                    .push(LedgerEntry {
                        tenant: entry.tenant,
                        entity_type: entry.entity_type,
                        entity_value: entry.entity_value,
                        contribution: entry.contribution,
                    });
            }
        }
        let trim = self.enforce_caps(cfg);
        self.prune_absence_ledger(cutoff);
        let trimmed = trim.tenant + trim.global;
        if trimmed > 0 {
            tracing::warn!(
                tenant = trim.tenant,
                global = trim.global,
                "Reclaimed the lowest-scoring restored risk entities to fit the configured caps"
            );
        }
        stats.restored = stats.restored.saturating_sub(trimmed);
        Some(stats)
    }

    /// A read-only view of every open entity at `now`, for the admin API.
    pub fn views(&self, cfg: &IncidentConfig, now: i64) -> Vec<RiskEntityView> {
        let cutoff = cfg.cutoff(now);
        let mut out = Vec::new();
        for entity in self.entities.values() {
            let (tenant, entity_type, entity_value) = &entity.key;
            let Some(live) = entity.live(cutoff) else {
                continue;
            };
            out.push(RiskEntityView {
                tenant_id: tenant.clone(),
                entity_type: entity_type.clone(),
                entity_value: entity_value.clone(),
                score: live.score,
                tactic_count: live.tactic_count,
                source_count: live.source_count,
                result_count: live.count,
                window_start: live.window_start,
                window_end: live.window_end,
                last_fired: entity.last_fired,
            });
        }
        out
    }
}

/// Build a [`RiskIncidentResult`] from the entity's current window.
fn build_incident(
    cfg: &IncidentConfig,
    tenant: Option<&TenantId>,
    entity_type: &str,
    entity_value: &str,
    trigger: &'static str,
    entity: &Entity,
) -> (RiskIncidentResult, crate::FindingLinks) {
    let samples = entity.samples.iter();
    let skip = samples
        .len()
        .saturating_sub(cfg.caps.max_results_per_incident);
    let recent: Vec<&Contribution> = samples.skip(skip).collect();

    let (refs, results, links) = match cfg.include {
        IncludeMode::Refs => {
            let refs: Vec<RiskRef> = recent
                .iter()
                .map(|c| RiskRef {
                    rule: c.rule.clone(),
                    level: c.level.clone(),
                    score: c.score,
                    timestamp: c.ts,
                })
                .collect();
            let links = crate::FindingLinks {
                refs: recent.iter().map(|c| c.finding_uid.clone()).collect(),
                results: Vec::new(),
            };
            (Some(refs), None, links)
        }
        IncludeMode::Results => {
            let (results, uids): (Vec<Value>, Vec<Option<String>>) = recent
                .iter()
                .filter_map(|c| Some((c.result.clone()?, c.finding_uid.clone())))
                .unzip();
            (
                None,
                Some(results),
                crate::FindingLinks {
                    refs: Vec::new(),
                    results: uids,
                },
            )
        }
    };

    let tactics = entity.tactic_list();
    let (sources, source_count) = entity.source_list(cfg.caps.max_sources_per_entity);
    let window_start = entity.slices.front().map_or(0, |s| s.ts);
    let window_end = entity.slices.back().map_or(0, |s| s.ts);
    (
        RiskIncidentResult {
            risk_incident_id: Uuid::new_v4().to_string(),
            tenant_id: tenant.cloned(),
            entity_type: entity_type.to_string(),
            entity_value: entity_value.to_string(),
            trigger,
            score: entity.score,
            score_threshold: cfg.score_threshold,
            tactic_count: tactics.len() as u64,
            tactic_count_threshold: cfg.tactic_count_threshold,
            tactics,
            sources,
            source_count,
            window_start,
            window_end,
            result_count: entity.count,
            refs,
            results,
        },
        links,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::RiskSnapshotSkips;

    fn cfg(score: Option<i64>, tactics: Option<u64>) -> IncidentConfig {
        IncidentConfig {
            window: Duration::from_secs(3600),
            score_threshold: score,
            tactic_count_threshold: tactics,
            cooldown: Duration::from_secs(600),
            include: IncludeMode::Refs,
            nats_subject: None,
            caps: RiskCaps::default(),
        }
    }

    fn contrib(ts: i64, score: i64, tactics: &[&str], rule: &str) -> Contribution {
        Contribution {
            ts,
            score,
            tactics: tactics.iter().map(|s| s.to_string()).collect(),
            rule: rule.to_string(),
            level: Some("high".to_string()),
            result: None,
            finding_uid: None,
        }
    }

    fn record(
        st: &mut RiskState,
        c: &IncidentConfig,
        value: &str,
        ts: i64,
        score: i64,
        tactics: &[&str],
    ) -> RecordOutcome {
        st.record(
            c,
            None,
            "user",
            value,
            contrib(ts, score, tactics, "r1"),
            ts,
        )
    }

    fn view(st: &RiskState, c: &IncidentConfig, value: &str, now: i64) -> Option<RiskEntityView> {
        st.views(c, now)
            .into_iter()
            .find(|v| v.entity_value == value)
    }

    /// Every index agrees with the entities, and every entity's aggregates
    /// equal the sum of its slices.
    fn assert_consistent(st: &RiskState) {
        assert_eq!(st.ids.len(), st.entities.len());
        let mut indexed: Vec<EntityId> = st.ids.iter().copied().collect();
        indexed.sort_unstable();
        let mut ids: Vec<EntityId> = st.entities.keys().copied().collect();
        ids.sort_unstable();
        assert_eq!(indexed, ids);
        let ranked: usize = st.ranks.values().map(BTreeSet::len).sum();
        assert_eq!(ranked, st.entities.len());
        assert!(st.expiry.len() <= 2 * st.entities.len() + EXPIRY_SLACK);
        let mut samples = 0;
        for (id, entity) in &st.entities {
            assert_eq!(entity.id, *id);
            assert_eq!(
                st.find_id(entity.key.0.as_ref(), &entity.key.1, &entity.key.2),
                Some(*id)
            );
            let key = &entity.key;
            assert!(st.ranks[&key.0].contains(&entity.rank));
            assert_eq!(entity.rank, rank_of(st.thresholds, entity));
            let at = entity.scheduled.expect("every entity is scheduled");
            assert!(
                at <= entity.expiry().unwrap(),
                "scheduled no later than its expiry"
            );
            assert!(st.expiry.iter().any(|e| e.0 == (at, entity.id)));
            let score: i64 = entity.slices.iter().map(|s| s.score).sum();
            let count: u64 = entity.slices.iter().map(|s| s.count).sum();
            assert_eq!(entity.score, score);
            assert_eq!(entity.count, count);
            assert!(
                entity
                    .slices
                    .iter()
                    .map(|s| s.ts)
                    .is_sorted_by(|a, b| a < b),
                "one slice per second, in order"
            );
            let has_slice = |ts: i64| entity.slices.iter().any(|s| s.ts == ts);
            for last in entity.tactic_last.iter().flatten() {
                assert!(has_slice(*last), "a tactic's newest time has a slice");
            }
            assert_eq!(entity.source_expiry.len(), entity.sources.len());
            for (name, source) in &entity.sources {
                assert!(
                    entity
                        .source_expiry
                        .iter()
                        .any(|Reverse((ts, n))| n == name && *ts <= source.last),
                    "a source's entry is no later than its newest time"
                );
                assert!(has_slice(source.last), "a source's newest time has a slice");
            }
            samples += entity.samples.len();
            assert_eq!(entity.samples.len(), entity.samples.by_score.len());
        }
        assert_eq!(st.total_entries(), samples);
    }

    #[test]
    fn fires_on_score_threshold() {
        let mut st = RiskState::default();
        let c = cfg(Some(100), None);
        let a = st.record(
            &c,
            None,
            "user",
            "alice",
            contrib(0, 60, &["execution"], "r1"),
            0,
        );
        assert!(a.incident.is_none());
        let b = st.record(
            &c,
            None,
            "user",
            "alice",
            contrib(10, 60, &["persistence"], "r2"),
            10,
        );
        let inc = b.incident.expect("threshold crossed");
        assert_eq!(inc.trigger, "score");
        assert_eq!(inc.score, 120);
        assert_eq!(inc.entity_value, "alice");
        assert_eq!(inc.source_count, 2);
        assert_eq!(inc.sources, ["r1", "r2"]);
        assert_eq!(inc.tactics, ["execution", "persistence"]);
        assert_eq!((inc.window_start, inc.window_end), (0, 10));
        assert_eq!(inc.result_count, 2);
        assert_consistent(&st);
    }

    #[test]
    fn fires_on_tactic_count_threshold() {
        let mut st = RiskState::default();
        let c = cfg(None, Some(3));
        record(&mut st, &c, "dc01", 0, 1, &["execution"]);
        record(&mut st, &c, "dc01", 1, 1, &["persistence"]);
        let third = record(&mut st, &c, "dc01", 2, 1, &["impact"]);
        let inc = third.incident.expect("three distinct tactics");
        assert_eq!(inc.trigger, "tactic_count");
        assert_eq!(inc.tactic_count, 3);
    }

    #[test]
    fn cooldown_suppresses_refire() {
        let mut st = RiskState::default();
        let c = cfg(Some(50), None);
        assert!(
            record(&mut st, &c, "bob", 0, 50, &["execution"])
                .incident
                .is_some()
        );
        // Within cooldown: no re-fire even though still over threshold.
        assert!(
            record(&mut st, &c, "bob", 100, 50, &["execution"])
                .incident
                .is_none()
        );
        // After cooldown: fires again.
        assert!(
            record(&mut st, &c, "bob", 700, 50, &["execution"])
                .incident
                .is_some()
        );
    }

    #[test]
    fn window_prunes_old_contributions() {
        let mut st = RiskState::default();
        let c = cfg(Some(100), None);
        record(&mut st, &c, "carol", 0, 60, &["execution"]);
        // The first contribution ages out of the 3600s window by t=4000.
        let later = record(&mut st, &c, "carol", 4000, 60, &["execution"]);
        assert!(
            later.incident.is_none(),
            "old contribution pruned, sum is 60"
        );
        assert_consistent(&st);
    }

    #[test]
    fn a_short_window_edge_is_exact() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(1_000), None);
        c.window = Duration::from_secs(60);
        record(&mut st, &c, "edge", 0, 10, &[]);
        record(&mut st, &c, "edge", 1, 20, &[]);
        assert_eq!(view(&st, &c, "edge", 59).unwrap().score, 30);
        assert_eq!(view(&st, &c, "edge", 60).unwrap().score, 20);
        assert!(view(&st, &c, "edge", 61).is_none());
        assert_eq!(st.tick(&c, 60), 0);
        assert_eq!(st.tick(&c, 61), 1);
        assert_consistent(&st);
    }

    #[test]
    fn a_long_window_edge_is_exact() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(1_000_000), Some(3));
        c.window = Duration::from_secs(24 * 3600);
        let window = 24 * 3600;
        record(&mut st, &c, "edge", 0, 10, &["execution"]);
        record(&mut st, &c, "edge", 1, 20, &["persistence"]);
        record(&mut st, &c, "edge", 59, 40, &["execution"]);
        let at = |st: &RiskState, now: i64| {
            view(st, &c, "edge", now).map(|v| (v.score, v.tactic_count, v.result_count))
        };
        assert_eq!(at(&st, window - 1), Some((70, 2, 3)));
        assert_eq!(
            at(&st, window),
            Some((60, 2, 2)),
            "the first contribution left"
        );
        assert_eq!(
            at(&st, window + 1),
            Some((40, 1, 1)),
            "and so did the second"
        );
        assert_eq!(at(&st, window + 58), Some((40, 1, 1)));
        assert_eq!(at(&st, window + 59), None);

        // The accumulator itself, not only the read-only view, drops each
        // contribution on the second it leaves.
        assert_eq!(st.tick(&c, window), 0);
        assert_consistent(&st);
        let out = st.record(
            &c,
            None,
            "user",
            "edge",
            contrib(window + 1, 1, &["impact"], "r1"),
            window + 1,
        );
        assert!(
            out.incident.is_none(),
            "execution and impact are two tactics, not three"
        );
        assert_eq!(at(&st, window + 1), Some((41, 2, 2)));
        assert_consistent(&st);
    }

    #[test]
    fn aggregates_on_a_long_window_match_a_model_that_keeps_every_contribution() {
        let mut c = cfg(Some(i64::MAX), None);
        c.window = Duration::from_secs(24 * 3600);
        model_check(c, 241, 4_000);
    }

    #[test]
    fn a_clock_step_back_keeps_the_aggregates_consistent() {
        let mut st = RiskState::default();
        let c = cfg(Some(1_000), None);
        record(&mut st, &c, "skew", 100, 10, &["execution"]);
        record(&mut st, &c, "skew", 200, 10, &["impact"]);
        record(&mut st, &c, "skew", 50, 10, &["discovery"]);
        record(&mut st, &c, "skew", 150, 10, &["execution"]);
        assert_consistent(&st);
        let v = view(&st, &c, "skew", 200).unwrap();
        assert_eq!((v.score, v.tactic_count, v.result_count), (40, 3, 4));
        assert_eq!((v.window_start, v.window_end), (50, 200));
        assert_eq!(st.tick(&c, 200 + 3600), 1);
        assert_consistent(&st);
    }

    /// One high-score firing followed by more zero-score firings than the
    /// sample cap: the score and tactic count must hold while the high firing
    /// is in the window.
    #[test]
    fn sample_eviction_does_not_change_the_window_aggregates() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(100), Some(4));
        c.caps.max_results_per_incident = 5;
        c.cooldown = Duration::ZERO;
        let first = st.record(
            &c,
            None,
            "user",
            "mallory",
            contrib(0, 90, &["execution", "persistence"], "high"),
            0,
        );
        assert!(first.incident.is_none());
        for ts in 1..=20 {
            let out = st.record(
                &c,
                None,
                "user",
                "mallory",
                contrib(ts, 0, &["discovery"], &format!("noise-{ts}")),
                ts,
            );
            assert!(out.incident.is_none());
            let v = view(&st, &c, "mallory", ts).unwrap();
            assert_eq!(v.score, 90, "after {ts} zero-score firings");
            assert_eq!(v.tactic_count, 3, "after {ts} zero-score firings");
            assert_eq!(v.result_count, ts as u64 + 1);
            assert_eq!(v.source_count, ts as u64 + 1);
        }
        let last = st.record(
            &c,
            None,
            "user",
            "mallory",
            contrib(21, 10, &["impact"], "closer"),
            21,
        );
        let inc = last.incident.expect("90 + 10 crosses 100");
        assert_eq!(inc.score, 100);
        assert_eq!(inc.tactic_count, 4);
        assert_eq!(inc.result_count, 22);
        let refs = inc.refs.unwrap();
        assert_eq!(refs.len(), 5);
        assert_eq!(refs[0].rule, "high", "the high-score sample is kept");
        assert_eq!(refs[4].rule, "closer", "the newest sample is kept");
        assert_consistent(&st);
    }

    #[test]
    fn sample_eviction_drops_the_lowest_score_then_the_oldest() {
        let mut samples = Samples::default();
        for (seq, score) in [(1, 5), (2, 1), (3, 9), (4, 1)] {
            samples.push(seq, contrib(seq as i64, score, &[], "r"), 3);
        }
        let kept: Vec<i64> = samples.iter().map(|c| c.ts).collect();
        assert_eq!(kept, [1, 3, 4], "the oldest score-1 sample went first");
        samples.push(5, contrib(5, 0, &[], "r"), 3);
        let kept: Vec<i64> = samples.iter().map(|c| c.ts).collect();
        assert_eq!(kept, [1, 3, 5], "the newest sample stays even at score 0");
    }

    #[test]
    fn at_capacity_a_new_entity_reclaims_the_lowest_scoring_one() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(100), None);
        c.caps.max_open_entities = 3;
        record(&mut st, &c, "a", 0, 30, &[]);
        record(&mut st, &c, "b", 1, 10, &[]);
        record(&mut st, &c, "c", 2, 20, &[]);
        let out = record(&mut st, &c, "d", 3, 5, &[]);
        assert_eq!((out.cap_evicted, out.aged_evicted), (1, 0));
        assert_eq!(st.len(), 3);
        assert!(!st.contains_entity(None, "user", "b"), "lowest score went");
        assert!(st.contains_entity(None, "user", "d"));
        // Ties on score go to the least recently seen.
        let out = record(&mut st, &c, "e", 4, 1, &[]);
        assert_eq!(out.cap_evicted, 1);
        assert!(!st.contains_entity(None, "user", "d"));
        assert_consistent(&st);
    }

    /// The store is full of single low-score entities; a fresh entity that
    /// crosses a threshold on its first contribution still fires, and the
    /// room it takes is a cap eviction, not ageing.
    #[test]
    fn a_fresh_entity_crossing_a_threshold_at_the_cap_still_fires() {
        for (c, tactics) in [
            (cfg(Some(100), None), vec![]),
            (
                cfg(None, Some(3)),
                vec!["execution", "persistence", "impact"],
            ),
        ] {
            let mut c = c;
            c.caps.max_open_entities = 50;
            let mut st = RiskState::default();
            for i in 0..50 {
                let out = record(&mut st, &c, &format!("cheap-{i}"), i, 1, &[]);
                assert_eq!(out.cap_evicted, 0);
            }
            let out = record(&mut st, &c, "real", 60, 100, &tactics);
            let incident = out.incident.expect("the fresh entity fires");
            assert_eq!(incident.entity_value, "real");
            assert_eq!((out.cap_evicted, out.aged_evicted), (1, 0));
            assert!(st.contains_entity(None, "user", "real"));
            assert!(!st.contains_entity(None, "user", "cheap-0"));
            assert_eq!(st.len(), 50);
            assert_consistent(&st);
        }
    }

    #[test]
    fn an_entity_above_a_threshold_is_reclaimed_only_when_all_are() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(50), None);
        c.caps.max_open_entities = 2;
        record(&mut st, &c, "hot", 0, 60, &[]);
        record(&mut st, &c, "cold", 1, 40, &[]);
        record(&mut st, &c, "new", 2, 45, &[]);
        assert!(st.contains_entity(None, "user", "hot"));
        assert!(!st.contains_entity(None, "user", "cold"));
        // Raise "new" over the threshold: both tracked entities are now
        // protected, so the lowest-scoring of them makes room.
        record(&mut st, &c, "new", 3, 10, &[]);
        let out = record(&mut st, &c, "newer", 4, 1, &[]);
        assert_eq!(out.cap_evicted, 1);
        assert!(!st.contains_entity(None, "user", "new"));
        assert!(st.contains_entity(None, "user", "hot"));
        assert_consistent(&st);
    }

    #[test]
    fn the_victim_is_chosen_on_current_window_scores() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(1_000), None);
        c.caps.max_open_entities = 2;
        record(&mut st, &c, "faded", 0, 90, &[]);
        record(&mut st, &c, "faded", 3_000, 1, &[]);
        record(&mut st, &c, "steady", 3_000, 50, &[]);
        // At 3_700 the 90 has left the window, so "faded" scores 1.
        let out = record(&mut st, &c, "new", 3_700, 5, &[]);
        assert_eq!(out.cap_evicted, 1);
        assert!(!st.contains_entity(None, "user", "faded"));
        assert!(st.contains_entity(None, "user", "steady"));
        assert_consistent(&st);
    }

    #[test]
    fn a_fully_aged_entity_makes_room_as_ageing_not_as_a_cap_eviction() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(1_000), None);
        c.caps.max_open_entities = 1;
        record(&mut st, &c, "old", 0, 500, &[]);
        let out = record(&mut st, &c, "new", 4_000, 1, &[]);
        assert_eq!((out.cap_evicted, out.aged_evicted), (0, 1));
        assert_eq!(st.len(), 1);
        assert_consistent(&st);
    }

    #[test]
    fn a_threshold_change_reranks_the_entities() {
        let mut st = RiskState::default();
        let mut by_score = cfg(Some(60), None);
        by_score.caps.max_open_entities = 2;
        record(&mut st, &by_score, "x", 0, 70, &[]);
        record(
            &mut st,
            &by_score,
            "y",
            1,
            10,
            &["execution", "persistence", "impact"],
        );
        // Under a tactic-only trigger "y" is protected and "x" is not.
        let mut by_tactics = cfg(None, Some(3));
        by_tactics.caps.max_open_entities = 2;
        let out = record(&mut st, &by_tactics, "z", 2, 1, &[]);
        assert_eq!(out.cap_evicted, 1);
        assert!(!st.contains_entity(None, "user", "x"));
        assert!(st.contains_entity(None, "user", "y"));
        assert_consistent(&st);
    }

    #[test]
    fn enforce_caps_applies_lowered_caps() {
        let mut st = RiskState::default();
        let c = cfg(Some(1_000), None);
        for i in 0..5 {
            for ts in 0..4 {
                record(&mut st, &c, &format!("u{i}"), ts, i, &[]);
            }
        }
        assert_eq!(st.total_entries(), 20);
        let mut lower = c.clone();
        lower.caps.max_open_entities = 3;
        lower.caps.max_results_per_incident = 2;
        let trim = st.enforce_caps(&lower);
        assert_eq!(
            trim,
            CapTrim {
                tenant: 0,
                global: 2
            }
        );
        assert!(!st.contains_entity(None, "user", "u0"));
        assert!(!st.contains_entity(None, "user", "u1"));
        assert_eq!(st.total_entries(), 6);
        assert_eq!(view(&st, &lower, "u4", 3).unwrap().score, 16);
        assert_consistent(&st);
    }

    #[test]
    fn tick_evicts_fully_aged_entities() {
        let mut st = RiskState::default();
        let c = cfg(Some(1000), None);
        record(&mut st, &c, "dan", 0, 10, &["execution"]);
        assert_eq!(st.len(), 1);
        let removed = st.tick(&c, 4000);
        assert_eq!(removed, 1);
        assert!(st.is_empty());
        assert_eq!(st.total_entries(), 0);
        assert_consistent(&st);
    }

    #[test]
    fn views_leave_out_buckets_that_expired_before_a_tick() {
        let mut st = RiskState::default();
        let c = cfg(Some(1_000), None);
        record(&mut st, &c, "v", 0, 10, &["execution"]);
        record(&mut st, &c, "v", 100, 5, &["impact"]);
        let v = view(&st, &c, "v", 3_650).unwrap();
        assert_eq!((v.score, v.tactic_count, v.result_count), (5, 1, 1));
        assert_eq!(v.window_start, 100);
    }

    #[test]
    fn snapshot_round_trips_and_prunes() {
        let mut st = RiskState::default();
        let c = cfg(Some(100), None);
        record(&mut st, &c, "erin", 100, 50, &["execution"]);

        // Round-trip through JSON.
        let json = serde_json::to_string(&st.snapshot()).unwrap();
        let snap: RiskStateSnapshot = serde_json::from_str(&json).unwrap();

        // Restore within the window: the entity comes back and keeps accruing.
        let mut fresh = RiskState::default();
        assert!(fresh.restore(&c, snap, 200, false));
        assert_eq!(fresh.len(), 1);
        let again = record(&mut fresh, &c, "erin", 200, 50, &["execution"]);
        assert_eq!(again.incident.unwrap().score, 100, "restored 50 + new 50");

        // Restore far past the window: the stale contribution is pruned away.
        let snap2: RiskStateSnapshot =
            serde_json::from_str(&serde_json::to_string(&st.snapshot()).unwrap()).unwrap();
        let mut aged = RiskState::default();
        assert!(aged.restore(&c, snap2, 100 + 3600 + 5, false));
        assert!(aged.is_empty(), "stale entity pruned on restore");
    }

    #[test]
    fn a_restore_keeps_the_aggregates_beyond_the_samples() {
        let mut st = RiskState::default();
        let mut c = cfg(Some(1_000), None);
        c.caps.max_results_per_incident = 2;
        record(&mut st, &c, "deep", 0, 90, &["execution", "persistence"]);
        for ts in 1..10 {
            record(&mut st, &c, "deep", ts, 0, &["discovery"]);
        }
        let json = serde_json::to_string(&st.snapshot()).unwrap();
        let snap: RiskStateSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snap.version, 4);
        let mut restored = RiskState::default();
        restored.restore(&c, snap, 10, false);
        let before = view(&st, &c, "deep", 10).unwrap();
        let after = view(&restored, &c, "deep", 10).unwrap();
        assert_eq!(after.score, 90);
        assert_eq!(after.tactic_count, 3);
        assert_eq!(after.result_count, 10);
        assert_eq!(
            (after.window_start, after.window_end, after.source_count),
            (before.window_start, before.window_end, before.source_count)
        );
        assert_eq!(restored.total_entries(), 2);
        assert_consistent(&restored);
    }

    #[test]
    fn one_corrupt_entity_others_restore() {
        let mut st = RiskState::default();
        let c = cfg(Some(1_000), None);
        record(&mut st, &c, "alice", 100, 30, &["execution"]);
        record(&mut st, &c, "bob", 100, 40, &["impact"]);
        let mut json: Value = serde_json::to_value(st.snapshot()).unwrap();
        let entities = json["entities"].as_array_mut().unwrap();
        let broken = entities
            .iter()
            .position(|e| e["entity_value"] == "alice")
            .unwrap();
        entities[broken]["last_seen"] = Value::from("yesterday");

        let (snap, skips) = RiskStateSnapshot::from_json(&json.to_string()).unwrap();
        assert_eq!(
            skips,
            RiskSnapshotSkips {
                entities: 1,
                contributions: 0,
                ledger: 0,
            }
        );
        let mut fresh = RiskState::default();
        let stats = fresh.restore_detailed(&c, snap, 200, false).unwrap();
        assert_eq!(stats.restored, 1);
        assert!(view(&fresh, &c, "alice", 200).is_none());
        assert_eq!(view(&fresh, &c, "bob", 200).unwrap().score, 40);
        assert_consistent(&fresh);
    }

    #[test]
    fn one_corrupt_sample_buckets_restore() {
        let json = serde_json::json!({
            "version": 3,
            "entities": [{
                "entity_type": "user",
                "entity_value": "bucketed",
                "last_seen": 130,
                "contributions": [
                    {"ts": 125, "score": "five", "tactics": ["impact"], "rule": "r3"},
                    {"ts": 130, "score": 5, "tactics": ["impact"], "rule": "r3"}
                ],
                "buckets": [
                    {"start": 60, "first": 60, "last": 119, "score": 30, "count": 3,
                     "tactics": [["execution", 3]], "sources": [["r1", 2], ["r2", 1]]},
                    {"start": 120, "first": 125, "last": 130, "score": 5, "count": 1,
                     "tactics": [["impact", 1]], "sources": [["r3", 1]]}
                ]
            }]
        });
        let (snap, skips) = RiskStateSnapshot::from_json(&json.to_string()).unwrap();
        assert_eq!(
            skips,
            RiskSnapshotSkips {
                entities: 0,
                contributions: 1,
                ledger: 0,
            }
        );
        let c = cfg(Some(1_000), None);
        let mut st = RiskState::default();
        assert_eq!(
            st.restore_detailed(&c, snap, 130, false).unwrap().restored,
            1
        );
        let v = view(&st, &c, "bucketed", 130).unwrap();
        assert_eq!(
            (v.score, v.result_count, v.tactic_count, v.source_count),
            (35, 4, 2, 3)
        );
        assert_eq!(st.total_entries(), 1, "the readable sample restores");
        assert_consistent(&st);

        let mut st = RiskState::default();
        record(&mut st, &c, "sliced", 100, 30, &["execution"]);
        record(&mut st, &c, "sliced", 110, 40, &["impact"]);
        let mut json: Value = serde_json::to_value(st.snapshot()).unwrap();
        json["entities"][0]["contributions"][0]["tactics"] = Value::from(7);
        let (snap, skips) = RiskStateSnapshot::from_json(&json.to_string()).unwrap();
        assert_eq!(skips.contributions, 1);
        let mut fresh = RiskState::default();
        fresh.restore(&c, snap, 120, false);
        let v = view(&fresh, &c, "sliced", 120).unwrap();
        assert_eq!((v.score, v.result_count, v.tactic_count), (70, 2, 2));
        assert_eq!(fresh.total_entries(), 1);
        assert_consistent(&fresh);
    }

    #[test]
    fn a_version_two_snapshot_rebuilds_its_aggregates_from_the_contributions() {
        let snap: RiskStateSnapshot = serde_json::from_value(serde_json::json!({
            "version": 2,
            "entities": [{
                "entity_type": "user",
                "entity_value": "legacy",
                "last_seen": 20,
                "contributions": [
                    {"ts": 10, "score": 30, "tactics": ["execution"], "rule": "r1"},
                    {"ts": 20, "score": 40, "tactics": ["impact"], "rule": "r2"}
                ]
            }]
        }))
        .unwrap();
        let c = cfg(Some(1_000), None);
        let mut st = RiskState::default();
        let stats = st.restore_detailed(&c, snap, 30, false).unwrap();
        assert_eq!(stats.restored, 1);
        let v = view(&st, &c, "legacy", 30).unwrap();
        assert_eq!((v.score, v.tactic_count, v.source_count), (70, 2, 2));
        assert_consistent(&st);
    }

    #[test]
    fn a_version_three_snapshot_restores_its_buckets() {
        let snap: RiskStateSnapshot = serde_json::from_value(serde_json::json!({
            "version": 3,
            "entities": [{
                "entity_type": "user",
                "entity_value": "bucketed",
                "last_seen": 130,
                "contributions": [],
                "buckets": [
                    {"start": 60, "first": 60, "last": 119, "score": 30, "count": 3,
                     "tactics": [["execution", 3]], "sources": [["r1", 2], ["r2", 1]]},
                    {"start": 120, "first": 125, "last": 130, "score": 5, "count": 1,
                     "tactics": [["impact", 1]], "sources": [["r3", 1]]}
                ]
            }]
        }))
        .unwrap();
        let c = cfg(Some(1_000), None);
        let mut st = RiskState::default();
        assert_eq!(
            st.restore_detailed(&c, snap, 130, false).unwrap().restored,
            1
        );
        let v = view(&st, &c, "bucketed", 130).unwrap();
        assert_eq!(
            (v.score, v.result_count, v.tactic_count, v.source_count),
            (35, 4, 2, 3)
        );
        let v = view(&st, &c, "bucketed", 119 + 3600).unwrap();
        assert_eq!((v.score, v.tactic_count, v.source_count), (5, 1, 1));
        assert_consistent(&st);

        let round_trip: RiskStateSnapshot =
            serde_json::from_str(&serde_json::to_string(&st.snapshot()).unwrap()).unwrap();
        let mut again = RiskState::default();
        again.restore(&c, round_trip, 130, false);
        let v = view(&again, &c, "bucketed", 130).unwrap();
        assert_eq!(
            (v.score, v.result_count, v.tactic_count, v.source_count),
            (35, 4, 2, 3)
        );
        assert_consistent(&again);
    }

    #[test]
    fn restore_keeps_the_highest_scoring_entities_within_the_cap() {
        let mut src = RiskState::default();
        let c = cfg(Some(1_000_000), None);
        for i in 0..5 {
            record(
                &mut src,
                &c,
                &format!("u{i}"),
                0,
                10 * (i + 1),
                &["execution"],
            );
        }
        let snap = src.snapshot();

        let mut capped = c.clone();
        capped.caps.max_open_entities = 3;
        let mut restored = RiskState::default();
        let stats = restored.restore_detailed(&capped, snap, 0, false).unwrap();
        assert_eq!(stats.restored, 3);
        assert_eq!(restored.len(), 3);
        for kept in ["u2", "u3", "u4"] {
            assert!(restored.contains_entity(None, "user", kept), "{kept}");
        }
        assert_consistent(&restored);
    }

    #[test]
    fn restore_rejects_version_mismatch() {
        let mut st = RiskState::default();
        let snap = RiskStateSnapshot {
            version: SNAPSHOT_VERSION + 1,
            entities: vec![],
            absence: Vec::new(),
        };
        assert!(!st.restore(&cfg(Some(1), None), snap, 0, false));
    }

    #[test]
    fn the_same_entity_in_two_tenants_is_two_entities() {
        let c = cfg(Some(100), None);
        let mut st = RiskState::default();
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        st.record(
            &c,
            Some(&a),
            "user",
            "alice",
            contrib(0, 60, &["execution"], "r1"),
            0,
        );
        st.record(
            &c,
            Some(&b),
            "user",
            "alice",
            contrib(0, 60, &["execution"], "r1"),
            0,
        );
        assert_eq!(st.len(), 2);
        let views = st.views(&c, 0);
        assert_eq!(views.len(), 2);
        assert!(views.iter().all(|v| v.tenant_id.is_some()));
        assert_consistent(&st);
    }

    #[test]
    fn a_tenanted_incident_carries_the_tenant() {
        let c = cfg(Some(50), None);
        let mut st = RiskState::default();
        let a = TenantId::new("a").unwrap();
        let out = st.record(
            &c,
            Some(&a),
            "user",
            "bob",
            contrib(0, 50, &["execution"], "r1"),
            0,
        );
        assert_eq!(out.incident.unwrap().tenant_id.as_ref(), Some(&a));
    }

    #[test]
    fn snapshot_attribution_discards_the_other_mode() {
        let c = cfg(Some(1000), None);
        let mut st = RiskState::default();
        let a = TenantId::new("a").unwrap();
        st.record(
            &c,
            Some(&a),
            "user",
            "alice",
            contrib(0, 10, &["execution"], "r1"),
            0,
        );
        st.record(
            &c,
            None,
            "user",
            "bob",
            contrib(0, 10, &["execution"], "r1"),
            0,
        );
        let snap = st.snapshot();

        let mut tenanted = RiskState::default();
        let stats = tenanted
            .restore_detailed(&c, snap.clone(), 0, true)
            .unwrap();
        assert_eq!(stats.restored, 1);
        assert_eq!(stats.discarded_untenanted, 1);
        assert_eq!(tenanted.len(), 1);

        let mut untenanted = RiskState::default();
        let stats = untenanted.restore_detailed(&c, snap, 0, false).unwrap();
        assert_eq!(stats.restored, 1);
        assert_eq!(stats.discarded_tenanted, 1);
        assert_eq!(untenanted.len(), 1);
    }

    #[test]
    fn a_tenant_quota_reclaims_only_its_own_lowest_scoring_entity() {
        let mut c = cfg(Some(1_000), None);
        c.caps.max_open_entities_per_tenant = Some(2);
        let mut st = RiskState::default();
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        for (i, score) in [(0, 50), (1, 10), (2, 30)] {
            st.record(
                &c,
                Some(&a),
                "user",
                &format!("a{i}"),
                contrib(i, score, &["execution"], "r1"),
                i,
            );
        }
        st.record(
            &c,
            Some(&b),
            "user",
            "quiet",
            contrib(0, 1, &["execution"], "r1"),
            0,
        );

        assert_eq!(st.count_for_tenant(Some(&a)), 2);
        assert_eq!(st.count_for_tenant(Some(&b)), 1);
        assert_eq!(st.len(), 3);
        assert!(
            !st.contains_entity(Some(&a), "user", "a1"),
            "the lowest-scoring entity went first"
        );
        assert!(st.contains_entity(Some(&a), "user", "a0"));
        assert_consistent(&st);
    }

    #[test]
    fn restored_entities_are_trimmed_to_the_tenant_cap_and_indexed() {
        let c = cfg(Some(1_000), None);
        let mut st = RiskState::default();
        let a = TenantId::new("a").unwrap();
        for i in 0..3 {
            st.record(
                &c,
                Some(&a),
                "user",
                &format!("a{i}"),
                contrib(i, 10, &["execution"], "r1"),
                i,
            );
        }
        let mut restored = RiskState::default();
        restored
            .restore_detailed(&c, st.snapshot(), 3, true)
            .unwrap();
        assert_eq!(restored.count_for_tenant(Some(&a)), 3);
        let mut quota = c.clone();
        quota.caps.max_open_entities_per_tenant = Some(2);
        assert_eq!(restored.enforce_caps(&quota).tenant, 1);
        assert_eq!(restored.count_for_tenant(Some(&a)), 2);
        assert!(!restored.contains_entity(Some(&a), "user", "a0"));

        let mut capped = RiskState::default();
        let stats = capped
            .restore_detailed(&quota, st.snapshot(), 3, true)
            .unwrap();
        assert_eq!(stats.restored, 2);

        assert_eq!(restored.tick(&c, 10_000), 2);
        assert_eq!(restored.count_for_tenant(Some(&a)), 0);
        assert_consistent(&restored);
    }

    /// Against a model that keeps every contribution, the window aggregates
    /// match after every step.
    #[test]
    fn aggregates_match_a_model_that_keeps_every_contribution() {
        let mut c = cfg(Some(i64::MAX), None);
        c.window = Duration::from_secs(300);
        model_check(c, 7, 3_000);
    }

    /// Record `steps` random contributions, `0..max_step` seconds apart,
    /// across six entities, and compare every entity's view with the
    /// contributions inside the window after each one.
    fn model_check(mut c: IncidentConfig, max_step: u64, steps: usize) {
        const TACTIC_POOL: [&str; 5] = [
            "execution",
            "persistence",
            "impact",
            "discovery",
            "collection",
        ];
        c.caps.max_results_per_incident = 3;
        let window = c.window_secs();
        let mut st = RiskState::default();
        let mut model: HashMap<String, Vec<Contribution>> = HashMap::new();
        let mut seed: u64 = 0x5eed;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            seed >> 33
        };
        let mut now = 0i64;
        for _ in 0..steps {
            now += (next() % max_step) as i64;
            let entity = format!("e{}", next() % 6);
            let tactic = TACTIC_POOL[(next() % 5) as usize];
            let rule = format!("r{}", next() % 4);
            let c_ = contrib(now, (next() % 50) as i64 - 10, &[tactic], &rule);
            model.entry(entity.clone()).or_default().push(c_.clone());
            st.record(&c, None, "user", &entity, c_, now);
            if next() % 10 == 0 {
                st.tick(&c, now);
            }
            let cutoff = now - window;
            for (name, all) in &model {
                let live: Vec<&Contribution> = all.iter().filter(|c| c.ts > cutoff).collect();
                let got = view(&st, &c, name, now);
                if live.is_empty() {
                    assert!(got.is_none());
                    continue;
                }
                let got = got.expect("live entity has a view");
                let tactics: std::collections::HashSet<&String> =
                    live.iter().flat_map(|c| &c.tactics).collect();
                let rules: std::collections::HashSet<&String> =
                    live.iter().map(|c| &c.rule).collect();
                assert_eq!(got.score, live.iter().map(|c| c.score).sum::<i64>());
                assert_eq!(got.result_count, live.len() as u64);
                assert_eq!(got.tactic_count, tactics.len() as u64);
                assert_eq!(got.source_count, rules.len() as u64);
                assert_eq!(got.window_start, live.first().unwrap().ts);
                assert_eq!(got.window_end, live.last().unwrap().ts);
            }
        }
        assert_consistent(&st);
    }
}
