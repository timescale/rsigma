use std::collections::{HashMap, HashSet, VecDeque};

use rsigma_parser::{ConditionExpr, CorrelationType, WindowMode};
use serde::Serialize;

use super::CompiledCondition;
use super::distinct::DistinctValues;

// =============================================================================
// Window State
// =============================================================================

/// Per-group mutable state within a time window.
///
/// Each variant matches the type of aggregation being performed. Every deque
/// is kept ordered by timestamp whatever the arrival order, so the front holds
/// the oldest entry and the back the newest.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub enum WindowState {
    /// For `event_count`: timestamps of matching events.
    EventCount { timestamps: VecDeque<i64> },
    /// For `value_count`: each distinct field value with the newest time it
    /// was seen.
    ValueCount(DistinctValues),
    /// For `temporal` / `temporal_ordered`: rule_ref -> list of hit timestamps.
    Temporal {
        rule_hits: HashMap<String, VecDeque<i64>>,
    },
    /// For `value_sum`, `value_avg`, `value_percentile`, `value_median`:
    /// (timestamp, numeric_value) pairs.
    NumericAgg {
        #[serde(deserialize_with = "de_finite_entries")]
        entries: VecDeque<(i64, f64)>,
    },
    /// For an absence correlation: retained positive hits, the latest negated
    /// hit per rule, and the obligations and deadman deadline it tracks.
    Absence {
        #[serde(default)]
        positive_hits: HashMap<String, VecDeque<i64>>,
        #[serde(default)]
        last_negative: HashMap<String, i64>,
        #[serde(default)]
        obligations: VecDeque<Obligation>,
        #[serde(default)]
        deadman: Option<Deadman>,
        #[serde(default)]
        last_fired: Option<(i64, i64)>,
        #[serde(default)]
        fired: VecDeque<FiredRecord>,
        #[serde(default)]
        cancelled_by_child: VecDeque<CancelledRecord>,
    },
}

/// Read numeric window entries, dropping any whose value is missing or not
/// finite. JSON writes NaN and infinities as `null`, so a window that held one
/// would otherwise fail the whole snapshot.
fn de_finite_entries<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<VecDeque<(i64, f64)>, D::Error> {
    let entries: Vec<(i64, Option<f64>)> = serde::Deserialize::deserialize(deserializer)?;
    Ok(entries
        .into_iter()
        .filter_map(|(ts, value)| value.filter(|v| v.is_finite()).map(|v| (ts, v)))
        .collect())
}

/// One pending absence obligation, opened when a positive condition matched
/// and the negated rules must stay absent until `deadline`.
///
/// `cancel_lo` and `deadline` bound the interval in which a negated hit
/// cancels the obligation; both ends are inclusive.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Obligation {
    /// Deduplication key: the sequence start for sliding windows, or the
    /// bucket start for tumbling windows.
    pub key: i64,
    /// Earliest timestamp in the satisfying positive set.
    pub s_min: i64,
    /// Latest timestamp in the satisfying positive set.
    pub s_max: i64,
    /// First timestamp at which a negated hit cancels this obligation.
    pub cancel_lo: i64,
    /// Last second in which the negated rules may still arrive.
    pub deadline: i64,
    /// Number of distinct positive rules in the satisfying set.
    pub positives: u32,
    /// Tenant clock when this obligation opened already overdue, so it waits
    /// for its negated sources to catch up. `None` when it opened on time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_from: Option<i64>,
}

/// An armed deadman entity: a heartbeat was seen and no further heartbeat has
/// arrived by `deadline`.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Deadman {
    /// Latest heartbeat timestamp.
    pub last_heartbeat: i64,
    /// Last second in which another heartbeat can arrive.
    pub deadline: i64,
}

/// One obligation a chained child hit cancelled, kept while the child alert
/// could still be retracted so the cancellation can be undone.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CancelledRecord {
    /// The obligation the child hit cancelled.
    pub obligation: Obligation,
    /// Index of the child correlation that cancelled it.
    pub child_idx: usize,
    /// The child alert's time, which is the hit time it fed the parent.
    pub child_alert_ts: i64,
}

/// One absence alert that has fired and can still be retracted by a late
/// negated hit.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct FiredRecord {
    /// Deduplication key of the obligation, or the heartbeat time of a deadman.
    pub key: i64,
    /// Earliest timestamp in the satisfying positive set.
    #[serde(default)]
    pub s_min: i64,
    /// Latest timestamp in the satisfying positive set.
    #[serde(default)]
    pub s_max: i64,
    /// Start of the interval the alert reported.
    pub window_start: i64,
    /// First timestamp at which a negated hit retracts the alert.
    pub cancel_lo: i64,
    /// Last second in which a negated hit retracts the alert.
    pub deadline: i64,
    /// Whether this record is a deadman alert rather than an obligation.
    pub deadman: bool,
    /// Timestamps of the positive hits that contributed to the alert.
    #[serde(default)]
    pub hits: Vec<i64>,
}

impl WindowState {
    /// Create a new empty window state for the given correlation type.
    pub fn new_for(corr_type: CorrelationType) -> Self {
        match corr_type {
            CorrelationType::EventCount => WindowState::EventCount {
                timestamps: VecDeque::new(),
            },
            CorrelationType::ValueCount => WindowState::ValueCount(DistinctValues::default()),
            CorrelationType::Temporal | CorrelationType::TemporalOrdered => WindowState::Temporal {
                rule_hits: HashMap::new(),
            },
            CorrelationType::ValueSum
            | CorrelationType::ValueAvg
            | CorrelationType::ValuePercentile
            | CorrelationType::ValueMedian => WindowState::NumericAgg {
                entries: VecDeque::new(),
            },
        }
    }

    /// Create a new empty absence window state.
    pub fn new_absence() -> Self {
        WindowState::Absence {
            positive_hits: HashMap::new(),
            last_negative: HashMap::new(),
            obligations: VecDeque::new(),
            deadman: None,
            last_fired: None,
            fired: VecDeque::new(),
            cancelled_by_child: VecDeque::new(),
        }
    }

    /// Remove all entries older than the cutoff timestamp.
    ///
    /// For an absence window, `timespan_secs` also bounds the latest negated
    /// hits: a hit older than `cutoff - timespan_secs` can no longer cancel a
    /// future obligation.
    pub fn evict(&mut self, cutoff: i64, timespan_secs: u64) {
        match self {
            WindowState::EventCount { timestamps } => {
                while timestamps.front().is_some_and(|&t| t < cutoff) {
                    timestamps.pop_front();
                }
            }
            WindowState::ValueCount(values) => values.evict(cutoff),
            WindowState::Temporal { rule_hits } => {
                for timestamps in rule_hits.values_mut() {
                    while timestamps.front().is_some_and(|&t| t < cutoff) {
                        timestamps.pop_front();
                    }
                }
                // Remove empty rule entries
                rule_hits.retain(|_, ts| !ts.is_empty());
            }
            WindowState::NumericAgg { entries } => {
                while entries.front().is_some_and(|(t, _)| *t < cutoff) {
                    entries.pop_front();
                }
            }
            WindowState::Absence {
                positive_hits,
                last_negative,
                ..
            } => {
                for timestamps in positive_hits.values_mut() {
                    while timestamps.front().is_some_and(|&t| t < cutoff) {
                        timestamps.pop_front();
                    }
                }
                positive_hits.retain(|_, ts| !ts.is_empty());
                let negative_cutoff = cutoff.saturating_sub(timespan_secs as i64);
                last_negative.retain(|_, ts| *ts >= negative_cutoff);
            }
        }
    }

    /// Returns true if this state has no entries.
    pub fn is_empty(&self) -> bool {
        match self {
            WindowState::EventCount { timestamps } => timestamps.is_empty(),
            WindowState::ValueCount(values) => values.is_empty(),
            WindowState::Temporal { rule_hits } => rule_hits.is_empty(),
            WindowState::NumericAgg { entries } => entries.is_empty(),
            WindowState::Absence {
                positive_hits,
                last_negative,
                obligations,
                deadman,
                fired,
                cancelled_by_child,
                ..
            } => {
                positive_hits.is_empty()
                    && last_negative.is_empty()
                    && obligations.is_empty()
                    && deadman.is_none()
                    && fired.is_empty()
                    && cancelled_by_child.is_empty()
            }
        }
    }

    /// Whether this absence group has a pending obligation or an armed
    /// deadman, so it occupies a deadline-index entry.
    pub fn absence_pending(&self) -> bool {
        match self {
            WindowState::Absence {
                obligations,
                deadman,
                ..
            } => !obligations.is_empty() || deadman.is_some(),
            _ => false,
        }
    }

    /// The earliest deadline of a pending obligation or the armed deadman,
    /// before any grace, or `None` when the group has neither.
    pub fn next_fire_at(&self) -> Option<i64> {
        match self {
            WindowState::Absence {
                obligations,
                deadman,
                ..
            } => obligations
                .iter()
                .map(|o| o.deadline)
                .chain(deadman.iter().map(|d| d.deadline))
                .min(),
            _ => None,
        }
    }

    /// The interval of the most recently fired obligation, if one has fired.
    pub fn last_fired(&self) -> Option<(i64, i64)> {
        match self {
            WindowState::Absence { last_fired, .. } => *last_fired,
            _ => None,
        }
    }

    /// Returns the most recent timestamp in this window, or `None` if empty.
    pub fn latest_timestamp(&self) -> Option<i64> {
        match self {
            WindowState::EventCount { timestamps } => timestamps.back().copied(),
            WindowState::ValueCount(values) => values.latest(),
            WindowState::Temporal { rule_hits } => {
                rule_hits.values().filter_map(|ts| ts.back().copied()).max()
            }
            WindowState::NumericAgg { entries } => entries.back().map(|(t, _)| *t),
            WindowState::Absence {
                positive_hits,
                last_negative,
                deadman,
                ..
            } => positive_hits
                .values()
                .filter_map(|ts| ts.back().copied())
                .chain(last_negative.values().copied())
                .chain(deadman.iter().map(|d| d.last_heartbeat))
                .max(),
        }
    }

    /// Returns the oldest timestamp in this window, or `None` if empty.
    ///
    /// For temporal state the minimum is taken across all per-rule deques.
    pub fn earliest_timestamp(&self) -> Option<i64> {
        match self {
            WindowState::EventCount { timestamps } => timestamps.front().copied(),
            WindowState::ValueCount(values) => values.earliest(),
            WindowState::Temporal { rule_hits } => rule_hits
                .values()
                .filter_map(|ts| ts.front().copied())
                .min(),
            WindowState::NumericAgg { entries } => entries.front().map(|(t, _)| *t),
            WindowState::Absence {
                positive_hits,
                last_negative,
                deadman,
                ..
            } => positive_hits
                .values()
                .filter_map(|ts| ts.front().copied())
                .chain(last_negative.values().copied())
                .chain(deadman.iter().map(|d| d.last_heartbeat))
                .min(),
        }
    }

    /// Enforce a per-group entry cap by dropping the oldest entries, and
    /// return how many in-window entries were dropped.
    ///
    /// `cap` is the maximum number of retained entries (clamped to at least
    /// 1). For `value_count` an entry is a distinct value, so repeats of a
    /// value never fill the cap. For temporal state the cap applies to each
    /// referenced rule's hits independently, and hits in the same second are
    /// already one entry.
    ///
    /// When `preserve_front` is set (session windows), the session's start
    /// is kept: the oldest entry anchors the session's total-span cap
    /// (`timespan`), so dropping it would silently let the session extend
    /// past the cap. Truncation can only under-count; it never extends a
    /// window.
    pub fn truncate_oldest(&mut self, cap: usize, preserve_front: bool) -> usize {
        let cap = cap.max(1);

        fn truncate_deque<T>(deque: &mut VecDeque<T>, cap: usize, preserve_front: bool) -> usize {
            if deque.len() <= cap {
                return 0;
            }
            if preserve_front {
                let anchor = deque.pop_front().expect("len > cap >= 1");
                // Keep the anchor plus the newest cap - 1 entries.
                let excess = deque.len() - (cap - 1);
                deque.drain(..excess);
                deque.push_front(anchor);
                excess
            } else {
                let excess = deque.len() - cap;
                deque.drain(..excess);
                excess
            }
        }

        match self {
            WindowState::EventCount { timestamps } => {
                truncate_deque(timestamps, cap, preserve_front)
            }
            WindowState::ValueCount(values) => values.truncate(cap, preserve_front),
            WindowState::Temporal { rule_hits } => rule_hits
                .values_mut()
                .map(|timestamps| truncate_deque(timestamps, cap, preserve_front))
                .sum(),
            WindowState::NumericAgg { entries } => truncate_deque(entries, cap, preserve_front),
            WindowState::Absence { positive_hits, .. } => positive_hits
                .values_mut()
                .map(|timestamps| truncate_deque(timestamps, cap, preserve_front))
                .sum(),
        }
    }

    /// Clear all entries from the window state (used by `CorrelationAction::Reset`).
    pub fn clear(&mut self) {
        match self {
            WindowState::EventCount { timestamps } => timestamps.clear(),
            WindowState::ValueCount(values) => values.clear(),
            WindowState::Temporal { rule_hits } => rule_hits.clear(),
            WindowState::NumericAgg { entries } => entries.clear(),
            WindowState::Absence {
                positive_hits,
                last_negative,
                obligations,
                deadman,
                cancelled_by_child,
                ..
            } => {
                positive_hits.clear();
                last_negative.clear();
                obligations.clear();
                *deadman = None;
                cancelled_by_child.clear();
            }
        }
    }

    /// Clear what a tumbling bucket reset clears: the retained positive hits
    /// and the latest negated hits. Pending obligations, the armed deadman, and
    /// the most recently fired interval survive, so a reset cannot drop a
    /// deadline that has not fired yet.
    pub fn clear_window(&mut self) {
        match self {
            WindowState::Absence {
                positive_hits,
                last_negative,
                ..
            } => {
                positive_hits.clear();
                last_negative.clear();
            }
            other => other.clear(),
        }
    }

    /// Record an event_count hit.
    pub fn push_event_count(&mut self, ts: i64) {
        if let WindowState::EventCount { timestamps } = self {
            insert_ordered(timestamps, ts, |&t| t);
        }
    }

    /// Record a value_count hit with the field value.
    pub fn push_value_count(&mut self, ts: i64, value: impl AsRef<str>) {
        if let WindowState::ValueCount(values) = self {
            values.push(ts, value.as_ref());
        }
    }

    /// Record a temporal hit for a specific rule reference. A hit in a second
    /// the rule already has is not stored again.
    pub fn push_temporal(&mut self, ts: i64, rule_ref: &str) {
        if let WindowState::Temporal { rule_hits } = self {
            let hits = match rule_hits.get_mut(rule_ref) {
                Some(hits) => hits,
                None => rule_hits.entry(rule_ref.to_string()).or_default(),
            };
            insert_distinct_second(hits, ts);
        }
    }

    /// Record a numeric aggregation value. Callers pass only finite values,
    /// so one NaN or infinity cannot decide a whole window's sum or average.
    pub fn push_numeric(&mut self, ts: i64, value: f64) {
        debug_assert!(value.is_finite(), "non-finite numeric value {value}");
        if let WindowState::NumericAgg { entries } = self {
            insert_ordered(entries, (ts, value), |(t, _)| *t);
        }
    }

    /// Record a positive hit for an absence correlation.
    pub fn push_positive_hit(&mut self, ts: i64, rule_ref: &str) {
        if let WindowState::Absence { positive_hits, .. } = self {
            let hits = match positive_hits.get_mut(rule_ref) {
                Some(hits) => hits,
                None => positive_hits.entry(rule_ref.to_string()).or_default(),
            };
            insert_distinct_second(hits, ts);
        }
    }

    /// Remember the latest hit of a negated rule, which is all a pre-check
    /// needs: every earlier hit is at or before it.
    pub fn set_last_negative(&mut self, rule_ref: &str, ts: i64) {
        if let WindowState::Absence { last_negative, .. } = self {
            let entry = last_negative.entry(rule_ref.to_string()).or_insert(ts);
            *entry = (*entry).max(ts);
        }
    }

    /// Cancel every pending obligation whose inclusive interval contains `ts`.
    /// Returns how many were cancelled.
    pub fn cancel_obligations_at(&mut self, ts: i64) -> usize {
        if let WindowState::Absence { obligations, .. } = self {
            let before = obligations.len();
            obligations.retain(|o| ts < o.cancel_lo || ts > o.deadline);
            return before - obligations.len();
        }
        0
    }

    /// Add an obligation unless one with the same key is already pending.
    /// Keeps the deque ordered by key. Returns whether it was inserted.
    pub fn push_obligation(&mut self, obligation: Obligation) -> bool {
        if let WindowState::Absence { obligations, .. } = self {
            if obligations.iter().any(|o| o.key == obligation.key) {
                return false;
            }
            let pos = obligations.partition_point(|o| o.key <= obligation.key);
            obligations.insert(pos, obligation);
            return true;
        }
        false
    }

    /// Arm or slide the deadman deadline.
    pub fn arm_deadman(&mut self, last_heartbeat: i64, deadline: i64) {
        if let WindowState::Absence { deadman, .. } = self {
            *deadman = Some(Deadman {
                last_heartbeat,
                deadline,
            });
        }
    }

    /// Record a fired absence alert for possible retraction, dropping the
    /// oldest records past `cap`.
    pub(crate) fn record_fired(&mut self, record: FiredRecord, cap: usize) {
        if let WindowState::Absence { fired, .. } = self {
            fired.push_back(record);
            let cap = cap.max(1);
            while fired.len() > cap {
                fired.pop_front();
            }
        }
    }

    /// Remove and return every fired record a hit at `ts` retracts: an
    /// obligation record whose inclusive interval contains it, or a deadman
    /// record whose half-open heartbeat interval contains it. Records whose
    /// deadline is before `deadline_cutoff` are past their horizon: they are
    /// dropped and never retracted.
    pub(crate) fn retract_fired(
        &mut self,
        ts: i64,
        deadman: bool,
        deadline_cutoff: i64,
    ) -> Vec<FiredRecord> {
        let mut retracted = Vec::new();
        if let WindowState::Absence { fired, .. } = self {
            fired.retain(|record| record.deadline >= deadline_cutoff);
            let mut index = 0;
            while index < fired.len() {
                let matches = match fired.get(index) {
                    Some(record) if record.deadman == deadman => {
                        if deadman {
                            ts > record.window_start && ts <= record.deadline
                        } else {
                            ts >= record.cancel_lo && ts <= record.deadline
                        }
                    }
                    _ => false,
                };
                if matches {
                    if let Some(record) = fired.remove(index) {
                        retracted.push(record);
                    }
                } else {
                    index += 1;
                }
            }
        }
        retracted
    }

    /// Drop every fired record whose deadline is before `deadline_cutoff`.
    pub(crate) fn expire_fired(&mut self, deadline_cutoff: i64) {
        if let WindowState::Absence { fired, .. } = self {
            fired.retain(|record| record.deadline >= deadline_cutoff);
        }
    }

    /// The fired records still eligible for retraction.
    pub fn fired_records(&self) -> Option<&VecDeque<FiredRecord>> {
        match self {
            WindowState::Absence { fired, .. } => Some(fired),
            _ => None,
        }
    }

    /// Keep a cancellation a chained child caused, dropping the oldest past
    /// `cap`.
    pub(crate) fn record_cancelled(&mut self, record: CancelledRecord, cap: usize) {
        if let WindowState::Absence {
            cancelled_by_child, ..
        } = self
        {
            cancelled_by_child.push_back(record);
            let cap = cap.max(1);
            while cancelled_by_child.len() > cap {
                cancelled_by_child.pop_front();
            }
        }
    }

    /// Remove and return the cancellations a child alert at `alert_ts`
    /// caused.
    pub(crate) fn take_cancelled(&mut self, child_idx: usize, alert_ts: i64) -> Vec<Obligation> {
        let mut restored = Vec::new();
        if let WindowState::Absence {
            cancelled_by_child, ..
        } = self
        {
            let mut index = 0;
            while index < cancelled_by_child.len() {
                let matches = cancelled_by_child.get(index).is_some_and(|record| {
                    record.child_idx == child_idx && record.child_alert_ts == alert_ts
                });
                if matches {
                    if let Some(record) = cancelled_by_child.remove(index) {
                        restored.push(record.obligation);
                    }
                } else {
                    index += 1;
                }
            }
        }
        restored
    }

    /// Drop cancellations whose child can no longer retract.
    pub(crate) fn expire_cancelled(&mut self, child_idx: usize, cutoff: i64) {
        if let WindowState::Absence {
            cancelled_by_child, ..
        } = self
        {
            cancelled_by_child
                .retain(|record| record.child_idx != child_idx || record.child_alert_ts >= cutoff);
        }
    }

    /// Remove one `event_count` timestamp, one temporal hit, one value_count
    /// value, or one numeric entry, matching what a chained child added.
    pub(crate) fn remove_hit(&mut self, rule_ref: &str, ts: i64, value: Option<&str>) -> bool {
        match self {
            WindowState::EventCount { timestamps } => remove_one(timestamps, |&t| t == ts),
            WindowState::ValueCount(values) => value.is_some_and(|value| values.remove(ts, value)),
            WindowState::Temporal { rule_hits } => {
                let Some(hits) = rule_hits.get_mut(rule_ref) else {
                    return false;
                };
                let removed = remove_one(hits, |&t| t == ts);
                if hits.is_empty() {
                    rule_hits.remove(rule_ref);
                }
                removed
            }
            WindowState::NumericAgg { entries } => {
                match value.and_then(|v| v.parse::<f64>().ok()) {
                    Some(value) => remove_one(entries, |(t, v)| *t == ts && *v == value),
                    None => remove_one(entries, |(t, _)| *t == ts),
                }
            }
            WindowState::Absence { positive_hits, .. } => {
                let Some(hits) = positive_hits.get_mut(rule_ref) else {
                    return false;
                };
                let removed = remove_one(hits, |&t| t == ts);
                if hits.is_empty() {
                    positive_hits.remove(rule_ref);
                }
                removed
            }
        }
    }

    /// Remove every pending obligation whose satisfying interval contains
    /// `ts` and holds no other `rule_ref` hit, returning them. Call after
    /// removing the hit at `ts`.
    pub(crate) fn take_obligations_at(&mut self, rule_ref: &str, ts: i64) -> Vec<Obligation> {
        let mut removed = Vec::new();
        if let WindowState::Absence {
            obligations,
            positive_hits,
            ..
        } = self
        {
            let hits = positive_hits.get(rule_ref);
            let still_hit = |lo: i64, hi: i64| {
                hits.is_some_and(|hits| hits.iter().any(|&t| t >= lo && t <= hi))
            };
            let mut index = 0;
            while index < obligations.len() {
                let matches = obligations.get(index).is_some_and(|o| {
                    ts >= o.s_min && ts <= o.s_max && !still_hit(o.s_min, o.s_max)
                });
                if matches {
                    if let Some(obligation) = obligations.remove(index) {
                        removed.push(obligation);
                    }
                } else {
                    index += 1;
                }
            }
        }
        removed
    }

    /// Remove every fired record that used the hit at `ts` and holds no other
    /// `rule_ref` hit in its satisfying interval. Call after removing the hit
    /// at `ts`.
    pub(crate) fn retract_fired_at(&mut self, rule_ref: &str, ts: i64) -> Vec<FiredRecord> {
        let mut removed = Vec::new();
        if let WindowState::Absence {
            fired,
            positive_hits,
            ..
        } = self
        {
            let hits = positive_hits.get(rule_ref);
            let still_hit = |lo: i64, hi: i64| {
                hits.is_some_and(|hits| hits.iter().any(|&t| t >= lo && t <= hi))
            };
            let mut index = 0;
            while index < fired.len() {
                let matches = fired.get(index).is_some_and(|record| {
                    ts >= record.s_min
                        && ts <= record.s_max
                        && (record.hits.is_empty() || record.hits.contains(&ts))
                        && !still_hit(record.s_min, record.s_max)
                });
                if matches {
                    if let Some(record) = fired.remove(index) {
                        removed.push(record);
                    }
                } else {
                    index += 1;
                }
            }
        }
        removed
    }

    /// Re-encode non-absence timestamps when importing a legacy snapshot or
    /// presenting state to callers that expect Unix seconds.
    pub(crate) fn map_threshold_timestamps(&mut self, convert: impl Fn(i64) -> i64) {
        match self {
            Self::EventCount { timestamps } => {
                timestamps.iter_mut().for_each(|ts| *ts = convert(*ts))
            }
            Self::ValueCount(values) => {
                let old = std::mem::take(values);
                for (ts, value) in old.iter() {
                    values.push(convert(ts), value);
                }
            }
            Self::Temporal { rule_hits } => rule_hits
                .values_mut()
                .flat_map(|hits| hits.iter_mut())
                .for_each(|ts| *ts = convert(*ts)),
            Self::NumericAgg { entries } => {
                entries.iter_mut().for_each(|(ts, _)| *ts = convert(*ts))
            }
            Self::Absence { .. } => {}
        }
    }

    /// Bring restored state in line with what live processing produces:
    /// drop entries after `drop_after`, clamp entries after `clamp_to` down to
    /// it, and order every deque by timestamp. State from an older release or
    /// another host may break any of these. Absence obligations and deadmen
    /// are judged by the hits that opened them, and keep their deadlines.
    pub(crate) fn bound_restored(&mut self, clamp_to: i64, drop_after: i64) {
        fn bound<T>(
            deque: &mut VecDeque<T>,
            clamp_to: i64,
            drop_after: i64,
            ts_mut: impl Fn(&mut T) -> &mut i64,
            ts: impl Fn(&T) -> i64,
        ) {
            deque.retain_mut(|entry| {
                let t = ts_mut(entry);
                if *t > drop_after {
                    return false;
                }
                *t = (*t).min(clamp_to);
                true
            });
            deque.make_contiguous().sort_by_key(ts);
        }

        match self {
            WindowState::EventCount { timestamps } => {
                bound(timestamps, clamp_to, drop_after, |t| t, |&t| t);
            }
            WindowState::ValueCount(values) => values.bound(clamp_to, drop_after),
            WindowState::Temporal { rule_hits } => {
                for hits in rule_hits.values_mut() {
                    bound(hits, clamp_to, drop_after, |t| t, |&t| t);
                }
                rule_hits.retain(|_, hits| !hits.is_empty());
            }
            WindowState::NumericAgg { entries } => {
                bound(entries, clamp_to, drop_after, |(t, _)| t, |(t, _)| *t);
            }
            WindowState::Absence {
                positive_hits,
                last_negative,
                obligations,
                deadman,
                last_fired,
                fired,
                cancelled_by_child,
            } => {
                for hits in positive_hits.values_mut() {
                    bound(hits, clamp_to, drop_after, |t| t, |&t| t);
                }
                positive_hits.retain(|_, hits| !hits.is_empty());
                last_negative.retain(|_, ts| {
                    if *ts > drop_after {
                        return false;
                    }
                    *ts = (*ts).min(clamp_to);
                    true
                });
                // A deadline lies `timespan` past the hits that opened it, so
                // only those hits are bounded; the deadline and its cancel
                // window stay where the live engine put them.
                obligations.retain(|o| o.s_max <= drop_after);
                for o in obligations.iter_mut() {
                    o.s_min = o.s_min.min(clamp_to);
                    o.s_max = o.s_max.min(clamp_to);
                    if let Some(held) = o.held_from {
                        o.held_from = Some(held.min(clamp_to));
                    }
                }
                obligations.make_contiguous().sort_by_key(|o| o.key);
                if let Some(d) = deadman {
                    if d.last_heartbeat > drop_after {
                        *deadman = None;
                    } else {
                        d.last_heartbeat = d.last_heartbeat.min(clamp_to);
                    }
                }
                if let Some((lo, hi)) = last_fired {
                    *lo = (*lo).min(clamp_to);
                    *hi = (*hi).min(clamp_to);
                }
                fired.retain(|record| record.deadline <= drop_after);
                for record in fired.iter_mut() {
                    record.s_min = record.s_min.min(clamp_to);
                    record.s_max = record.s_max.min(clamp_to);
                    record.window_start = record.window_start.min(clamp_to);
                    record.cancel_lo = record.cancel_lo.min(clamp_to);
                    record.deadline = record.deadline.min(clamp_to);
                }
                cancelled_by_child.retain(|record| record.obligation.s_max <= drop_after);
                for record in cancelled_by_child.iter_mut() {
                    record.child_alert_ts = record.child_alert_ts.min(clamp_to);
                    record.obligation.s_min = record.obligation.s_min.min(clamp_to);
                    record.obligation.s_max = record.obligation.s_max.min(clamp_to);
                }
            }
        }
    }

    /// Evaluate the window state against the correlation condition.
    ///
    /// Returns `Some(aggregated_value)` if the condition is satisfied,
    /// `None` otherwise. A window nothing has contributed to never satisfies
    /// a condition, so an upper bound such as `lt: 3` cannot fire on events
    /// that lack the condition field.
    ///
    /// For temporal correlations with an extended expression, the expression
    /// is evaluated against the set of rules that have fired in the window.
    pub fn check_condition(
        &self,
        condition: &CompiledCondition,
        corr_type: CorrelationType,
        rule_refs: &[String],
        extended_expr: Option<&ConditionExpr>,
    ) -> Option<f64> {
        self.check_condition_in_units(condition, corr_type, rule_refs, extended_expr, 1)
    }

    pub(crate) fn check_condition_in_units(
        &self,
        condition: &CompiledCondition,
        corr_type: CorrelationType,
        rule_refs: &[String],
        extended_expr: Option<&ConditionExpr>,
        units_per_second: i64,
    ) -> Option<f64> {
        if self.entry_count() == 0 {
            return None;
        }
        let value = match (self, corr_type) {
            (WindowState::EventCount { timestamps }, CorrelationType::EventCount) => {
                timestamps.len() as f64
            }
            (WindowState::ValueCount(values), CorrelationType::ValueCount) => values.len() as f64,
            (WindowState::Temporal { rule_hits }, CorrelationType::Temporal) => {
                // If an extended expression is provided, evaluate it
                if let Some(expr) = extended_expr {
                    if eval_temporal_expr(expr, rule_hits) {
                        return Some(count_fired_rules(rule_refs, rule_hits) as f64);
                    } else {
                        return None;
                    }
                }
                count_fired_rules(rule_refs, rule_hits) as f64
            }
            (WindowState::Temporal { rule_hits }, CorrelationType::TemporalOrdered) => {
                // If an extended expression is provided, evaluate it first
                if let Some(expr) = extended_expr
                    && !eval_temporal_expr(expr, rule_hits)
                {
                    return None;
                }
                // Check if all referenced rules fired in order
                if check_temporal_ordered_in_units(rule_refs, rule_hits, units_per_second) {
                    count_distinct_rules(rule_refs) as f64
                } else {
                    0.0
                }
            }
            (WindowState::NumericAgg { entries }, CorrelationType::ValueSum) => {
                entries.iter().map(|(_, v)| v).sum()
            }
            (WindowState::NumericAgg { entries }, CorrelationType::ValueAvg) => {
                if entries.is_empty() {
                    0.0
                } else {
                    let sum: f64 = entries.iter().map(|(_, v)| v).sum();
                    sum / entries.len() as f64
                }
            }
            (WindowState::NumericAgg { entries }, CorrelationType::ValuePercentile) => {
                // The value at the condition's percentile rank (0-100), by
                // linear interpolation; the predicates then apply to it.
                window_percentile(entries, condition.percentile)?
            }
            (WindowState::NumericAgg { entries }, CorrelationType::ValueMedian) => {
                // An empty window has no median. Returning `0.0` here would
                // spuriously satisfy predicates like `lte: 0` or `eq: 0`, so
                // match the percentile branch and skip evaluation.
                window_median(entries)?
            }
            _ => return None, // mismatched state/type
        };

        if condition.check(value) {
            Some(value)
        } else {
            None
        }
    }
}

impl WindowState {
    /// Number of retained entries in this window. For temporal state this is
    /// the total across all per-rule hit deques.
    pub fn entry_count(&self) -> usize {
        match self {
            WindowState::EventCount { timestamps } => timestamps.len(),
            WindowState::ValueCount(values) => values.len(),
            WindowState::Temporal { rule_hits } => rule_hits.values().map(VecDeque::len).sum(),
            WindowState::NumericAgg { entries } => entries.len(),
            WindowState::Absence {
                positive_hits,
                last_negative,
                obligations,
                deadman,
                fired,
                cancelled_by_child,
                ..
            } => {
                positive_hits.values().map(VecDeque::len).sum::<usize>()
                    + last_negative.len()
                    + obligations.len()
                    + usize::from(deadman.is_some())
                    + fired.len()
                    + cancelled_by_child.len()
            }
        }
    }

    /// Compute the current aggregate value for this window *without* applying
    /// the correlation's threshold condition.
    ///
    /// Unlike [`check_condition`](WindowState::check_condition), which returns
    /// `None` when the threshold is not met, this returns the raw "got" value
    /// the introspection surface reports so an operator can see the gap to the
    /// threshold. Returns `None` only when no value is defined (an empty
    /// percentile/median window, or a state/type mismatch).
    pub fn current_value(
        &self,
        corr_type: CorrelationType,
        rule_refs: &[String],
        percentile: Option<u64>,
    ) -> Option<f64> {
        match (self, corr_type) {
            (WindowState::EventCount { timestamps }, CorrelationType::EventCount) => {
                Some(timestamps.len() as f64)
            }
            (WindowState::ValueCount(values), CorrelationType::ValueCount) => {
                Some(values.len() as f64)
            }
            (
                WindowState::Temporal { rule_hits },
                CorrelationType::Temporal | CorrelationType::TemporalOrdered,
            ) => Some(count_fired_rules(rule_refs, rule_hits) as f64),
            (WindowState::NumericAgg { entries }, CorrelationType::ValueSum) => {
                Some(entries.iter().map(|(_, v)| v).sum())
            }
            (WindowState::NumericAgg { entries }, CorrelationType::ValueAvg) => {
                if entries.is_empty() {
                    Some(0.0)
                } else {
                    let sum: f64 = entries.iter().map(|(_, v)| v).sum();
                    Some(sum / entries.len() as f64)
                }
            }
            (WindowState::NumericAgg { entries }, CorrelationType::ValuePercentile) => {
                window_percentile(entries, percentile)
            }
            (WindowState::NumericAgg { entries }, CorrelationType::ValueMedian) => {
                window_median(entries)
            }
            _ => None,
        }
    }
}

/// Remove the first entry matching `pred`, returning whether one was removed.
fn remove_one<T>(deque: &mut VecDeque<T>, pred: impl Fn(&T) -> bool) -> bool {
    if let Some(index) = deque.iter().position(pred) {
        deque.remove(index);
        true
    } else {
        false
    }
}

/// Insert `entry` at its timestamp's position, after any entry with the same
/// timestamp. An in-order arrival appends in O(1).
fn insert_ordered<T>(deque: &mut VecDeque<T>, entry: T, ts: impl Fn(&T) -> i64) {
    let t = ts(&entry);
    if deque.back().is_none_or(|last| ts(last) <= t) {
        deque.push_back(entry);
    } else {
        let pos = deque.partition_point(|e| ts(e) <= t);
        deque.insert(pos, entry);
    }
}

/// Insert `ts` at its position unless a hit in the same second is already
/// there. Temporal conditions only ask whether and when a rule fired, so a
/// second hit in the same second adds nothing.
fn insert_distinct_second(deque: &mut VecDeque<i64>, ts: i64) {
    match deque.back() {
        Some(&last) if last == ts => {}
        None => deque.push_back(ts),
        Some(&last) if last < ts => deque.push_back(ts),
        Some(_) => {
            let pos = deque.partition_point(|&t| t < ts);
            if deque.get(pos) != Some(&ts) {
                deque.insert(pos, ts);
            }
        }
    }
}

/// Oldest timestamp a sliding window keeps when an event at `ts` arrives.
///
/// The window ends at the newer of `ts` and the group's newest entry, so a
/// late arrival neither stretches the window past `timespan_secs` nor keeps
/// entries the newest one has already aged out.
pub fn sliding_cutoff(state: &WindowState, ts: i64, timespan_secs: u64) -> i64 {
    let end = state.latest_timestamp().map_or(ts, |latest| latest.max(ts));
    end - timespan_secs as i64
}

/// Start of the tumbling bucket that contains `ts`, aligned to epoch.
///
/// Uses `rem_euclid` so negative timestamps align to the bucket below them
/// rather than toward zero. A timespan that is not positive gives every
/// timestamp its own bucket.
pub(crate) fn bucket_start(ts: i64, timespan: i64) -> i64 {
    if timespan <= 0 {
        return ts;
    }
    ts - ts.rem_euclid(timespan)
}

/// Outcome of a window's pre-insert maintenance for a new event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowDecision {
    /// The current window continues; push the event into it.
    Extend,
    /// The window rolled over and the state was cleared; push the event into
    /// the fresh window. Callers must also clear any associated event buffers
    /// so they stay in sync with the state.
    Reset,
    /// The event predates the current window (older than a sliding window's
    /// start, in an earlier tumbling bucket, or in a session that already
    /// closed); do not push it and leave the state untouched.
    Discard,
}

/// Apply a correlation window's pre-insert maintenance for a new event at `ts`,
/// before the event is pushed into `state`.
///
/// - `Sliding` evicts entries older than [`sliding_cutoff`] and discards the
///   event when it is older than that too.
/// - `Tumbling` resets the window when `ts` falls in a *later*
///   boundary-aligned bucket than the newest retained entry, and discards
///   events that fall in an *earlier* bucket (a late arrival must not wipe the
///   active bucket's accumulation).
/// - `Session` resets when `ts` is more than `gap` after the newest entry, or
///   when extending would push the total span past `timespan` (the hard cap).
///   An event before the session start joins it only when it is within `gap`
///   of the start and keeps the span under the cap; otherwise it belongs to a
///   closed session and is discarded.
///
/// Out-of-order arrivals are decided against the group's retained entries,
/// whose newest timestamp never moves backwards. The engine bounds event
/// timestamps by the wall clock before they get here, so no entry is anchored
/// in the future.
pub fn apply_window_open(
    state: &mut WindowState,
    ts: i64,
    timespan_secs: u64,
    window: WindowMode,
    gap_secs: Option<u64>,
) -> WindowDecision {
    let timespan = timespan_secs as i64;
    match window {
        WindowMode::Sliding => {
            let cutoff = sliding_cutoff(state, ts, timespan_secs);
            state.evict(cutoff, timespan_secs);
            if ts < cutoff {
                WindowDecision::Discard
            } else {
                WindowDecision::Extend
            }
        }
        WindowMode::Tumbling => {
            if timespan <= 0 {
                return WindowDecision::Extend;
            }
            match state.latest_timestamp() {
                Some(last) if bucket_start(ts, timespan) > bucket_start(last, timespan) => {
                    state.clear_window();
                    WindowDecision::Reset
                }
                Some(last) if bucket_start(ts, timespan) < bucket_start(last, timespan) => {
                    WindowDecision::Discard
                }
                _ => WindowDecision::Extend,
            }
        }
        WindowMode::Session => {
            // `gap` is required for session windows; fall back to `timespan` if
            // it is somehow absent so the window still has a bound.
            let gap = gap_secs.map(|g| g as i64).unwrap_or(timespan);
            let capped = |span: i64| timespan > 0 && span > timespan;
            match (state.earliest_timestamp(), state.latest_timestamp()) {
                (Some(start), Some(last)) if ts >= last => {
                    if (ts - last) > gap || capped(ts - start) {
                        state.clear_window();
                        WindowDecision::Reset
                    } else {
                        WindowDecision::Extend
                    }
                }
                (Some(start), Some(last)) if ts < start => {
                    if (start - ts) > gap || capped(last - ts) {
                        WindowDecision::Discard
                    } else {
                        WindowDecision::Extend
                    }
                }
                _ => WindowDecision::Extend,
            }
        }
    }
}

/// Number of distinct rule references, so a rule listed twice in `rules`
/// counts once.
fn count_distinct_rules(rule_refs: &[String]) -> usize {
    rule_refs.iter().collect::<HashSet<_>>().len()
}

/// Number of distinct referenced rules with at least one hit in the window.
fn count_fired_rules(rule_refs: &[String], rule_hits: &HashMap<String, VecDeque<i64>>) -> usize {
    rule_refs
        .iter()
        .filter(|r| rule_hits.get(r.as_str()).is_some_and(|ts| !ts.is_empty()))
        .collect::<HashSet<_>>()
        .len()
}

/// Check if all referenced rules fired in the correct order within the window.
///
/// For `temporal_ordered`, each rule must have at least one hit, and there
/// must exist a sequence of timestamps (one per rule) that is non-decreasing
/// and follows the rule ordering.
///
/// Taking the earliest hit at or after the previous rule's choice is enough:
/// any valid sequence can swap in that earlier hit and stay valid, so the
/// check is one pass over each rule's hits.
#[cfg(test)]
pub(super) fn check_temporal_ordered(
    rule_refs: &[String],
    rule_hits: &HashMap<String, VecDeque<i64>>,
) -> bool {
    check_temporal_ordered_in_units(rule_refs, rule_hits, 1)
}

fn check_temporal_ordered_in_units(
    rule_refs: &[String],
    rule_hits: &HashMap<String, VecDeque<i64>>,
    units_per_second: i64,
) -> bool {
    let mut previous = i64::MIN;
    for rule_ref in rule_refs {
        let earliest = rule_hits.get(rule_ref.as_str()).and_then(|hits| {
            hits.iter()
                .map(|&ts| ts.div_euclid(units_per_second))
                .filter(|&second| second >= previous)
                .min()
        });
        match earliest {
            Some(ts) => previous = ts,
            None => return false,
        }
    }
    true
}

/// Compute the satisfying positive set for an unordered (`temporal`) absence
/// obligation, and its earliest and latest timestamps and ref count.
///
/// Each positive ref contributes its latest retained hit, then refs are dropped
/// in ascending timestamp order when doing so keeps the positive condition
/// true. The ref of the hit being applied is never dropped.
pub(crate) fn satisfying_set_unordered(
    positive: &ConditionExpr,
    hits: &HashMap<String, VecDeque<i64>>,
    applied_ref: &str,
) -> Option<(i64, i64, u32)> {
    let mut latest: Vec<(&str, i64)> = hits
        .iter()
        .filter_map(|(rule_ref, ts)| ts.back().map(|&t| (rule_ref.as_str(), t)))
        .collect();
    if latest.is_empty() || !eval_temporal_expr(positive, hits) {
        return None;
    }
    latest.sort_by_key(|&(_, ts)| ts);

    let mut kept: Vec<(&str, i64)> = latest.clone();
    for (rule_ref, _) in latest {
        if rule_ref == applied_ref {
            continue;
        }
        let candidate: Vec<(&str, i64)> = kept
            .iter()
            .copied()
            .filter(|&(r, _)| r != rule_ref)
            .collect();
        let map = latest_map(&candidate);
        if eval_temporal_expr(positive, &map) {
            kept = candidate;
        }
    }

    let s_min = kept.iter().map(|&(_, ts)| ts).min()?;
    let s_max = kept.iter().map(|&(_, ts)| ts).max()?;
    Some((s_min, s_max, kept.len() as u32))
}

/// Build a hit map from a `(rule_ref, timestamp)` set, for evaluating a
/// condition against it.
fn latest_map(entries: &[(&str, i64)]) -> HashMap<String, VecDeque<i64>> {
    entries
        .iter()
        .map(|&(rule_ref, ts)| (rule_ref.to_string(), VecDeque::from([ts])))
        .collect()
}

/// Compute the satisfying positive sequence for an ordered
/// (`temporal_ordered`) absence obligation.
///
/// Each stage takes its latest hit at or before the next stage's choice,
/// starting from the last stage's latest hit, so the sequence starts as late as
/// possible. Returns `None` when any stage has no such hit.
pub(crate) fn satisfying_set_ordered(
    positive_refs: &[String],
    hits: &HashMap<String, VecDeque<i64>>,
) -> Option<(i64, i64, u32)> {
    if positive_refs.is_empty() {
        return None;
    }
    let mut chosen: Vec<i64> = vec![0; positive_refs.len()];
    let mut next = i64::MAX;
    for (index, rule_ref) in positive_refs.iter().enumerate().rev() {
        let ts = hits
            .get(rule_ref.as_str())?
            .iter()
            .copied()
            .filter(|&t| t <= next)
            .max()?;
        chosen[index] = ts;
        next = ts;
    }
    let s_min = *chosen.first()?;
    let s_max = *chosen.last()?;
    Some((s_min, s_max, positive_refs.len() as u32))
}

/// Build the obligation for one of the four type and window combinations.
///
/// `bucket_start` is the tumbling bucket's start and is ignored for sliding
/// windows.
pub(crate) fn obligation_for(
    ordered: bool,
    tumbling: bool,
    timespan_secs: u64,
    bucket_start: i64,
    s_min: i64,
    s_max: i64,
    positives: u32,
) -> Obligation {
    let timespan = timespan_secs as i64;
    if tumbling {
        let deadline = bucket_start.saturating_add(timespan).saturating_sub(1);
        Obligation {
            key: bucket_start,
            s_min,
            s_max,
            cancel_lo: if ordered {
                s_min.saturating_add(1)
            } else {
                bucket_start
            },
            deadline,
            positives,
            held_from: None,
        }
    } else {
        Obligation {
            key: s_min,
            s_min,
            s_max,
            cancel_lo: if ordered {
                s_min.saturating_add(1)
            } else {
                s_max.saturating_sub(timespan)
            },
            deadline: s_min.saturating_add(timespan),
            positives,
            held_from: None,
        }
    }
}

/// Evaluate a boolean condition expression against the set of rules that have
/// fired within the temporal window.
///
/// Each `Identifier` in the expression is treated as a rule reference — it's
/// `true` if that rule has at least one hit in `rule_hits`.
pub(super) fn eval_temporal_expr(
    expr: &ConditionExpr,
    rule_hits: &HashMap<String, VecDeque<i64>>,
) -> bool {
    match expr {
        ConditionExpr::Identifier(name) => rule_hits
            .get(name.as_str())
            .is_some_and(|ts| !ts.is_empty()),
        ConditionExpr::And(children) => children.iter().all(|c| eval_temporal_expr(c, rule_hits)),
        ConditionExpr::Or(children) => children.iter().any(|c| eval_temporal_expr(c, rule_hits)),
        ConditionExpr::Not(child) => !eval_temporal_expr(child, rule_hits),
        ConditionExpr::Selector { .. } => {
            // Selectors are not meaningful for temporal condition evaluation
            false
        }
    }
}

/// The window's finite values, in arrival order.
fn finite_values(entries: &VecDeque<(i64, f64)>) -> Vec<f64> {
    entries
        .iter()
        .map(|(_, v)| *v)
        .filter(|v| v.is_finite())
        .collect()
}

/// Value at `percentile` (default 50) across the window's finite values, or
/// `None` when there are none.
fn window_percentile(entries: &VecDeque<(i64, f64)>, percentile: Option<u64>) -> Option<f64> {
    let mut values = finite_values(entries);
    if values.is_empty() {
        return None;
    }
    let rank = percentile.map(|p| p as f64).unwrap_or(50.0);
    Some(percentile_linear_interp(&mut values, rank))
}

/// Median of the window's finite values, averaging the two middle values for
/// an even count, or `None` when there are none.
fn window_median(entries: &VecDeque<(i64, f64)>) -> Option<f64> {
    let mut values = finite_values(entries);
    let n = values.len();
    if n == 0 {
        return None;
    }
    let (below, &mut upper, _) = values.select_nth_unstable_by(n / 2, f64::total_cmp);
    if n.is_multiple_of(2) {
        let lower = below.iter().copied().max_by(f64::total_cmp)?;
        Some((lower + upper) / 2.0)
    } else {
        Some(upper)
    }
}

/// Compute the value at a given percentile rank using linear interpolation.
///
/// Returns 0.0 if `values` is empty. `values` may be in any order and is
/// partially reordered in place, which keeps this O(n) on average instead of
/// a full sort per evaluation.
/// `percentile` is from 0.0 to 100.0.
pub(super) fn percentile_linear_interp(values: &mut [f64], percentile: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let n = values.len();
    if n == 1 {
        return values[0];
    }

    // Clamp percentile to [0, 100]
    let p = percentile.clamp(0.0, 100.0) / 100.0;

    // Use the "C = 1" interpolation method (most common in statistics)
    // rank = p * (n - 1)
    let rank = p * (n - 1) as f64;
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;
    let fraction = rank - lower as f64;

    let (_, &mut low, above) = values.select_nth_unstable_by(lower.min(n - 1), f64::total_cmp);
    if lower == upper || upper >= n {
        low
    } else {
        // `above` holds every value ordered after `low`, so its minimum is
        // the next value in sorted order.
        let high = above.iter().copied().min_by(f64::total_cmp).unwrap_or(low);
        low + fraction * (high - low)
    }
}
