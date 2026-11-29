//! Distinct-value state of a `value_count` window.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};

/// The distinct values a `value_count` window has seen, each with the newest
/// time it was seen, ordered by that time for expiry.
///
/// A repeated value refreshes its time instead of adding an entry, so the
/// state, and the per-group entry cap, grow with the number of distinct
/// values and not with the event rate. A value counts while its newest time
/// is inside the window, which gives the same distinct count as keeping
/// every event.
///
/// Serialized as `{"entries": [[ts, value], ...], "start": ts}`, oldest
/// first. Snapshots that listed one entry per event (with repeats) still
/// load: each value keeps its newest time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DistinctValues {
    latest: HashMap<Arc<str>, i64>,
    order: BTreeSet<(i64, Arc<str>)>,
    /// Earliest contribution time still in the window. A session window
    /// keeps it while values are truncated, as the anchor of its span cap.
    start: Option<i64>,
}

impl DistinctValues {
    /// Number of distinct values.
    pub fn len(&self) -> usize {
        self.latest.len()
    }

    /// Whether no value is held.
    pub fn is_empty(&self) -> bool {
        self.latest.is_empty()
    }

    /// Earliest contribution time still in the window.
    pub fn earliest(&self) -> Option<i64> {
        self.start
    }

    /// Newest contribution time.
    pub fn latest(&self) -> Option<i64> {
        self.order.last().map(|(ts, _)| *ts)
    }

    /// The distinct values with their newest times, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = (i64, &str)> {
        self.order.iter().map(|(ts, value)| (*ts, &**value))
    }

    /// Record `value` at `ts`. A value already held keeps the newer of its
    /// two times.
    pub fn push(&mut self, ts: i64, value: &str) {
        self.start = Some(self.start.map_or(ts, |start| start.min(ts)));
        match self.latest.get_key_value(value) {
            Some((key, &seen)) => {
                if ts > seen {
                    let key = key.clone();
                    self.order.remove(&(seen, key.clone()));
                    self.order.insert((ts, key.clone()));
                    self.latest.insert(key, ts);
                }
            }
            None => {
                let key: Arc<str> = Arc::from(value);
                self.order.insert((ts, key.clone()));
                self.latest.insert(key, ts);
            }
        }
    }

    /// Drop every value last seen before `cutoff`.
    pub fn evict(&mut self, cutoff: i64) {
        while self.order.first().is_some_and(|(ts, _)| *ts < cutoff) {
            self.pop_oldest();
        }
        if self.start.is_some_and(|start| start < cutoff) {
            self.start = self.order.first().map(|(ts, _)| *ts);
        }
    }

    /// Keep at most `cap` values, dropping the least recently seen, and
    /// return how many were dropped. With `keep_start` the window's start
    /// stays where it was, as a session window's span anchor.
    pub fn truncate(&mut self, cap: usize, keep_start: bool) -> usize {
        let mut dropped = 0;
        while self.latest.len() > cap {
            self.pop_oldest();
            dropped += 1;
        }
        if dropped > 0 && !keep_start {
            self.start = self.order.first().map(|(ts, _)| *ts);
        }
        dropped
    }

    /// Drop every value.
    pub fn clear(&mut self) {
        self.latest.clear();
        self.order.clear();
        self.start = None;
    }

    /// Drop values seen after `drop_after` and clamp the rest to `clamp_to`.
    pub(crate) fn bound(&mut self, clamp_to: i64, drop_after: i64) {
        let start = self.start;
        let entries: Vec<(i64, Arc<str>)> = std::mem::take(&mut self.order).into_iter().collect();
        self.clear();
        for (ts, value) in entries {
            if ts <= drop_after {
                self.push(ts.min(clamp_to), &value);
            }
        }
        if let Some(start) = start
            && !self.is_empty()
        {
            self.start = Some(start.min(clamp_to).min(self.start.unwrap_or(start)));
        }
    }

    fn pop_oldest(&mut self) {
        if let Some((_, value)) = self.order.pop_first() {
            self.latest.remove(&value);
        }
    }
}

impl Serialize for DistinctValues {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Entries<'a>(&'a BTreeSet<(i64, Arc<str>)>);
        impl Serialize for Entries<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_seq(self.0.iter().map(|(ts, value)| (ts, &**value)))
            }
        }
        let fields = if self.start.is_some() { 2 } else { 1 };
        let mut state = serializer.serialize_struct("DistinctValues", fields)?;
        state.serialize_field("entries", &Entries(&self.order))?;
        if let Some(start) = self.start {
            state.serialize_field("start", &start)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for DistinctValues {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Repr {
            #[serde(default)]
            entries: Vec<(i64, String)>,
            #[serde(default)]
            start: Option<i64>,
        }
        let repr = Repr::deserialize(deserializer)?;
        let mut values = DistinctValues::default();
        for (ts, value) in &repr.entries {
            values.push(*ts, value);
        }
        if let (Some(start), Some(earliest)) = (repr.start, values.start) {
            values.start = Some(start.min(earliest));
        }
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeat_refreshes_its_value_instead_of_adding_one() {
        let mut values = DistinctValues::default();
        for (ts, value) in [(1, "a"), (2, "b"), (3, "a"), (2, "a"), (4, "c")] {
            values.push(ts, value);
        }
        assert_eq!(values.len(), 3);
        assert_eq!(
            values.iter().collect::<Vec<_>>(),
            [(2, "b"), (3, "a"), (4, "c")]
        );
        assert_eq!((values.earliest(), values.latest()), (Some(1), Some(4)));

        values.evict(3);
        assert_eq!(values.iter().collect::<Vec<_>>(), [(3, "a"), (4, "c")]);
        assert_eq!(values.earliest(), Some(3));
    }

    #[test]
    fn truncation_drops_the_least_recently_seen_values() {
        let mut values = DistinctValues::default();
        for (ts, value) in [(1, "a"), (2, "b"), (3, "c"), (4, "a")] {
            values.push(ts, value);
        }
        assert_eq!(values.truncate(2, true), 1);
        assert_eq!(values.iter().collect::<Vec<_>>(), [(3, "c"), (4, "a")]);
        assert_eq!(values.earliest(), Some(1), "a session keeps its anchor");
        assert_eq!(values.truncate(1, false), 1);
        assert_eq!(values.earliest(), Some(4));
        assert_eq!(values.truncate(1, false), 0);
    }

    #[test]
    fn serde_keeps_the_entries_layout_and_reads_repeats() {
        let mut values = DistinctValues::default();
        values.push(5, "x");
        values.push(7, "y");
        let json = serde_json::to_value(&values).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"entries": [[5, "x"], [7, "y"]], "start": 5})
        );
        assert_eq!(
            serde_json::from_value::<DistinctValues>(json).unwrap(),
            values
        );

        let older: DistinctValues = serde_json::from_value(serde_json::json!({
            "entries": [[1, "x"], [2, "y"], [3, "x"], [3, "x"]]
        }))
        .unwrap();
        assert_eq!(older.iter().collect::<Vec<_>>(), [(2, "y"), (3, "x")]);
        assert_eq!(older.earliest(), Some(1));
    }
}
