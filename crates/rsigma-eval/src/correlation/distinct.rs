//! Distinct-value state of a `value_count` window.

use std::collections::{BTreeSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

use hashbrown::HashTable;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize};

/// Process-wide random keys for value hashes, so event data cannot choose
/// values that collide.
static VALUE_KEYS: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// `at` of a queue entry that no longer holds a live value.
const STALE: u32 = u32::MAX;

/// One queue entry: where a value's length-prefixed bytes start in the
/// arena, and the newest time it was seen. Packed to 12 bytes.
#[derive(Debug, Clone, Copy)]
#[repr(C, packed(4))]
struct Slot {
    at: u32,
    last: i64,
}

impl Slot {
    fn live(&self) -> bool {
        self.at() != STALE
    }

    fn at(&self) -> u32 {
        self.at
    }

    fn last(&self) -> i64 {
        self.last
    }
}

/// The distinct values a `value_count` window has seen, each with the newest
/// time it was seen, ordered by that time for expiry.
///
/// A repeated value refreshes its time instead of adding an entry, so the
/// state, and the per-group entry cap, grow with the number of distinct
/// values and not with the event rate. A value counts while its newest time
/// is inside the window, which gives the same distinct count as keeping
/// every event.
///
/// Each value's bytes are stored once, back to back in one buffer, and
/// found through a table keyed by a keyed hash that compares the values in
/// full, so the count is exact whatever the hashes. One window holds at most
/// 4 GiB of value bytes; a value that does not fit is not counted.
///
/// Serialized as `{"entries": [[ts, value], ...], "start": ts}`, oldest
/// first. Snapshots that listed one entry per event (with repeats) still
/// load: each value keeps its newest time.
#[derive(Debug, Clone, Default)]
pub struct DistinctValues {
    /// Each value as a LEB128 length followed by its UTF-8 bytes.
    arena: Vec<u8>,
    /// Bytes of `arena` that no live value uses.
    dead: usize,
    /// Entries in the order they were added. A value refreshed to a newer
    /// time gets a new entry at the back and leaves a stale one behind.
    queue: VecDeque<Slot>,
    /// Sequence number of `queue[0]`; entry `i` has number `head + i`.
    head: u32,
    /// Sequence number of each live value's entry.
    index: HashTable<u32>,
    /// Live entries that were added older than an entry before them, so the
    /// queue front is not the oldest: `(time, sequence number)`.
    late: BTreeSet<(i64, u32)>,
    live: usize,
    stale: usize,
    /// Newest time of any live value.
    newest: i64,
    /// Earliest contribution time still in the window. A session window
    /// keeps it while values are truncated, as the anchor of its span cap.
    start: Option<i64>,
}

impl PartialEq for DistinctValues {
    fn eq(&self, other: &Self) -> bool {
        self.start == other.start && self.iter().eq(other.iter())
    }
}

impl Eq for DistinctValues {}

fn hash_value(value: &[u8]) -> u64 {
    #[cfg(test)]
    if tests::COLLIDE.with(std::cell::Cell::get) {
        return 7;
    }
    VALUE_KEYS.hash_one(value)
}

/// The bytes of the value stored at `at`, and the bytes its entry takes.
fn entry(arena: &[u8], at: u32) -> (&[u8], usize) {
    let mut at = at as usize;
    let begin = at;
    let mut len = 0usize;
    let mut shift = 0;
    while let Some(&byte) = arena.get(at) {
        at += 1;
        len |= usize::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }
    let end = (at + len).min(arena.len());
    (&arena[at..end], end - begin)
}

fn bytes<'a>(arena: &'a [u8], slot: &Slot) -> &'a [u8] {
    entry(arena, slot.at()).0
}

/// A stored value as text. Only UTF-8 values are ever stored.
fn text<'a>(arena: &'a [u8], slot: &Slot) -> &'a str {
    std::str::from_utf8(bytes(arena, slot)).unwrap_or_default()
}

/// Grow a buffer by about an eighth of its size, enough for `extra` more
/// items, instead of doubling it.
fn grow(len: usize, spare: usize, extra: usize) -> Option<usize> {
    (spare < extra).then(|| extra.max(len / 8).max(16))
}

impl DistinctValues {
    /// Number of distinct values.
    pub fn len(&self) -> usize {
        self.live
    }

    /// Whether no value is held.
    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// Earliest contribution time still in the window.
    pub fn earliest(&self) -> Option<i64> {
        self.start
    }

    /// Newest contribution time.
    pub fn latest(&self) -> Option<i64> {
        (self.live > 0).then_some(self.newest)
    }

    /// The distinct values with their newest times, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = (i64, &str)> {
        let mut live: Vec<(i64, u32, &str)> = self
            .queue
            .iter()
            .zip(0u32..)
            .filter(|(slot, _)| slot.live())
            .map(|(slot, i)| (slot.last(), i, text(&self.arena, slot)))
            .collect();
        live.sort_unstable_by_key(|&(last, i, _)| (last, i));
        live.into_iter().map(|(last, _, value)| (last, value))
    }

    fn position(&self, seq: u32) -> usize {
        seq.wrapping_sub(self.head) as usize
    }

    /// Remove the value held at exactly `ts`. Returns whether it was present.
    ///
    /// Rebuilds the structure, so it is meant for the rare retraction path.
    pub(crate) fn remove(&mut self, ts: i64, value: &str) -> bool {
        let entries: Vec<(i64, String)> = self
            .iter()
            .map(|(entry_ts, entry)| (entry_ts, entry.to_string()))
            .collect();
        let Some(position) = entries
            .iter()
            .position(|(entry_ts, entry)| *entry_ts == ts && entry == value)
        else {
            return false;
        };
        self.clear();
        for (index, (entry_ts, entry)) in entries.into_iter().enumerate() {
            if index != position {
                self.push(entry_ts, &entry);
            }
        }
        true
    }

    /// Record `value` at `ts`. A value already held keeps the newer of its
    /// two times.
    pub fn push(&mut self, ts: i64, value: &str) {
        self.start = Some(self.start.map_or(ts, |start| start.min(ts)));
        let value = value.as_bytes();
        let hash = hash_value(value);
        let Self {
            arena,
            queue,
            head,
            index,
            ..
        } = self;
        let found = index
            .find(hash, |&seq| {
                bytes(arena, &queue[seq.wrapping_sub(*head) as usize]) == value
            })
            .copied();
        let slot = match found {
            Some(seq) => {
                let pos = self.position(seq);
                let old = self.queue[pos];
                if ts <= old.last() {
                    return;
                }
                self.queue[pos].at = STALE;
                self.late.remove(&(old.last(), seq));
                self.stale += 1;
                self.live -= 1;
                Slot {
                    at: old.at(),
                    last: ts,
                }
            }
            None => {
                let need = value.len() + 10;
                if self.arena.len() + need >= STALE as usize {
                    self.compact();
                    if self.arena.len() + need >= STALE as usize {
                        return;
                    }
                }
                if let Some(extra) = grow(
                    self.arena.len(),
                    self.arena.capacity() - self.arena.len(),
                    need,
                ) {
                    self.arena.reserve_exact(extra);
                }
                let at = self.arena.len() as u32;
                let mut len = value.len();
                loop {
                    let byte = (len & 0x7f) as u8;
                    len >>= 7;
                    if len == 0 {
                        self.arena.push(byte);
                        break;
                    }
                    self.arena.push(byte | 0x80);
                }
                self.arena.extend_from_slice(value);
                Slot { at, last: ts }
            }
        };
        let seq = self.head.wrapping_add(self.queue.len() as u32);
        if self.live == 0 || ts >= self.newest {
            self.newest = ts;
        } else {
            self.late.insert((ts, seq));
        }
        if let Some(extra) = grow(
            self.queue.len(),
            self.queue.capacity() - self.queue.len(),
            1,
        ) {
            self.queue.reserve_exact(extra);
        }
        self.queue.push_back(slot);
        self.live += 1;
        let Self {
            arena,
            queue,
            head,
            index,
            ..
        } = self;
        match found {
            Some(old) => {
                if let Ok(entry) = index.find_entry(hash, |&s| s == old) {
                    *entry.into_mut() = seq;
                }
            }
            None => {
                index.insert_unique(hash, seq, |&s| {
                    hash_value(bytes(arena, &queue[s.wrapping_sub(*head) as usize]))
                });
            }
        }
        if self.queue_waste() {
            self.compact_queue();
        }
    }

    /// Drop every value last seen before `cutoff`.
    pub fn evict(&mut self, cutoff: i64) {
        while let Some(last) = self.oldest() {
            if last >= cutoff {
                break;
            }
            self.pop_oldest();
        }
        if self.start.is_some_and(|start| start < cutoff) {
            self.start = self.oldest();
        }
        self.trim();
    }

    /// Keep at most `cap` values, dropping the least recently seen, and
    /// return how many were dropped. With `keep_start` the window's start
    /// stays where it was, as a session window's span anchor.
    pub fn truncate(&mut self, cap: usize, keep_start: bool) -> usize {
        let mut dropped = 0;
        while self.live > cap {
            self.pop_oldest();
            dropped += 1;
        }
        if dropped > 0 {
            if !keep_start {
                self.start = self.oldest();
            }
            self.trim();
        }
        dropped
    }

    /// Drop every value.
    pub fn clear(&mut self) {
        *self = DistinctValues::default();
    }

    /// Drop values seen after `drop_after` and clamp the rest to `clamp_to`.
    pub(crate) fn bound(&mut self, clamp_to: i64, drop_after: i64) {
        let start = self.start;
        let entries: Vec<(i64, String)> = self
            .iter()
            .filter(|(ts, _)| *ts <= drop_after)
            .map(|(ts, value)| (ts.min(clamp_to), value.to_owned()))
            .collect();
        *self = DistinctValues::default();
        for (ts, value) in &entries {
            self.push(*ts, value);
        }
        if let Some(start) = start
            && !self.is_empty()
        {
            self.start = Some(start.min(clamp_to).min(self.start.unwrap_or(start)));
        }
    }

    /// The oldest live time, and drop stale entries at the queue front.
    fn oldest(&mut self) -> Option<i64> {
        while self.queue.front().is_some_and(|s| !s.live()) {
            self.queue.pop_front();
            self.head = self.head.wrapping_add(1);
            self.stale -= 1;
        }
        let front = self.queue.front().map(Slot::last);
        let late = self.late.first().map(|(ts, _)| *ts);
        match (front, late) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Drop the least recently seen value.
    fn pop_oldest(&mut self) {
        let Some(oldest) = self.oldest() else {
            return;
        };
        let seq = match self.late.first() {
            Some(&(ts, seq)) if ts == oldest => {
                self.late.pop_first();
                seq
            }
            _ => self.head,
        };
        let pos = self.position(seq);
        let slot = self.queue[pos];
        let (value, size) = entry(&self.arena, slot.at());
        let hash = hash_value(value);
        if let Ok(found) = self.index.find_entry(hash, |&s| s == seq) {
            found.remove();
        }
        self.dead += size;
        self.queue[pos].at = STALE;
        self.stale += 1;
        self.live -= 1;
        if pos == 0 {
            self.queue.pop_front();
            self.head = self.head.wrapping_add(1);
            self.stale -= 1;
        }
    }

    /// Release memory that dropped values left once it is a large share.
    fn trim(&mut self) {
        if self.dead > 4096 && self.dead * 4 > self.arena.len() {
            self.compact();
        } else if self.queue_waste() {
            self.compact_queue();
        }
    }

    /// Whether stale entries make up enough of the queue to renumber it.
    /// Renumbering visits the queue and every table bucket, so it waits for
    /// stale entries in proportion to both; a refresh then costs O(1)
    /// amortized whatever the size of the values.
    fn queue_waste(&self) -> bool {
        self.stale > 64 && self.stale > (self.live + self.index.capacity()) / 2
    }

    /// Drop the stale entries from the queue. Values stay where they are in
    /// the arena and the table; only the sequence numbers that point into the
    /// queue change, so no value is copied or hashed again.
    fn compact_queue(&mut self) {
        let head = self.head;
        let mut renumbered = Vec::with_capacity(self.queue.len());
        let mut next = head;
        for slot in &self.queue {
            if slot.live() {
                renumbered.push(next);
                next = next.wrapping_add(1);
            } else {
                renumbered.push(STALE);
            }
        }
        #[cfg(test)]
        tests::COMPACTION_ENTRIES
            .with(|w| w.set(w.get() + self.queue.len() + self.index.capacity() + self.late.len()));
        self.queue.retain(Slot::live);
        if self.queue.capacity() > 2 * self.queue.len() + 16 {
            self.queue.shrink_to_fit();
        }
        let renumber = |seq: u32| renumbered[seq.wrapping_sub(head) as usize];
        for seq in self.index.iter_mut() {
            *seq = renumber(*seq);
        }
        self.late = self
            .late
            .iter()
            .map(|&(ts, seq)| (ts, renumber(seq)))
            .collect();
        self.stale = 0;
    }

    /// Rebuild every buffer from the live values, oldest first, to release
    /// the arena bytes of dropped values.
    fn compact(&mut self) {
        let start = self.start;
        let mut entries: Vec<(i64, u32, Slot)> = self
            .queue
            .iter()
            .zip(0u32..)
            .filter(|(slot, _)| slot.live())
            .map(|(slot, i)| (slot.last(), i, *slot))
            .collect();
        entries.sort_unstable_by_key(|&(last, i, _)| (last, i));
        let size: usize = entries
            .iter()
            .map(|(_, _, s)| entry(&self.arena, s.at()).1)
            .sum();
        #[cfg(test)]
        {
            tests::COMPACTION_BYTES.with(|w| w.set(w.get() + size));
            tests::COMPACTION_ENTRIES.with(|w| w.set(w.get() + entries.len()));
        }
        let mut fresh = DistinctValues {
            arena: Vec::with_capacity(size),
            queue: VecDeque::with_capacity(entries.len()),
            index: HashTable::with_capacity(entries.len()),
            ..DistinctValues::default()
        };
        for (last, _, slot) in &entries {
            fresh.push(*last, text(&self.arena, slot));
        }
        fresh.start = start;
        *self = fresh;
    }
}

impl Serialize for DistinctValues {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Entries<'a>(&'a DistinctValues);
        impl Serialize for Entries<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_seq(self.0.iter())
            }
        }
        let fields = if self.start.is_some() { 2 } else { 1 };
        let mut state = serializer.serialize_struct("DistinctValues", fields)?;
        state.serialize_field("entries", &Entries(self))?;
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

    thread_local! {
        /// Give every value the same hash, to exercise collision chains.
        pub(super) static COLLIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Value bytes compaction has copied and hashed on this thread.
        pub(super) static COMPACTION_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Queue entries and table buckets compaction has visited on this thread.
        pub(super) static COMPACTION_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Refresh one small value `refreshes` times beside `others` values of
    /// `len` bytes that are never refreshed, and return the value bytes and
    /// the entries compaction touched meanwhile. Stops early once the bytes
    /// pass `byte_limit`.
    fn refresh_work(
        others: usize,
        len: usize,
        refreshes: i64,
        byte_limit: usize,
    ) -> (usize, usize) {
        let mut values = DistinctValues::default();
        let filler = "x".repeat(len);
        for i in 0..others {
            values.push(0, &format!("{i:03}{filler}"));
        }
        COMPACTION_BYTES.with(|w| w.set(0));
        COMPACTION_ENTRIES.with(|w| w.set(0));
        for ts in 1..=refreshes {
            values.push(ts, "small");
            if COMPACTION_BYTES.with(std::cell::Cell::get) > byte_limit {
                break;
            }
        }
        assert_eq!(values.len(), others + 1);
        (
            COMPACTION_BYTES.with(std::cell::Cell::get),
            COMPACTION_ENTRIES.with(std::cell::Cell::get),
        )
    }

    #[test]
    fn refresh_cost_flat_with_large_values() {
        let refreshes = 1_000_000;
        let (large_bytes, large_entries) = refresh_work(100, 64 * 1024, refreshes, 0);
        assert_eq!(large_bytes, 0, "refreshes never copy a value");
        let (_, small_entries) = refresh_work(100, 1, refreshes, usize::MAX);
        assert_eq!(
            large_entries, small_entries,
            "value size does not change the work"
        );

        // One unit per push plus one per entry compaction visits, against the
        // same refreshes with no other values held.
        let (_, alone_entries) = refresh_work(0, 0, refreshes, usize::MAX);
        let units = |entries: usize| refreshes as usize + entries;
        assert!(
            units(large_entries) < 2 * units(alone_entries),
            "{} units beside large values, {} alone",
            units(large_entries),
            units(alone_entries)
        );
    }

    #[test]
    fn colliding_hashes_keep_counts_exact() {
        COLLIDE.with(|c| c.set(true));
        let mut values = DistinctValues::default();
        let mut model: std::collections::HashMap<String, i64> = Default::default();
        let mut step = |values: &mut DistinctValues, ts: i64, v: String| {
            values.push(ts, &v);
            let last = model.entry(v).or_insert(ts);
            *last = (*last).max(ts);
        };
        for i in 0..200 {
            step(&mut values, i, format!("v{i}"));
            step(&mut values, i, format!("v{}", i / 3));
        }
        let check = |values: &DistinctValues, model: &std::collections::HashMap<String, i64>| {
            let mut got: Vec<(i64, String)> =
                values.iter().map(|(ts, v)| (ts, v.to_owned())).collect();
            let mut want: Vec<(i64, String)> =
                model.iter().map(|(v, ts)| (*ts, v.clone())).collect();
            got.sort();
            want.sort();
            assert_eq!(got, want);
        };
        check(&values, &model);
        values.evict(150);
        model.retain(|_, ts| *ts >= 150);
        check(&values, &model);
        let before = values.len();
        assert_eq!(values.truncate(10, false), before - 10);
        assert_eq!(values.len(), 10);
        values.push(500, "brand new");
        assert_eq!(values.len(), 11);
        COLLIDE.with(|c| c.set(false));
    }

    /// Random pushes (late ones included), evictions, and truncations
    /// against a map of each value's newest time, with and without hash
    /// collisions.
    #[test]
    fn matches_a_model_of_newest_times() {
        for collide in [false, true] {
            COLLIDE.with(|c| c.set(collide));
            let mut seed: u64 = 0xd15;
            let mut next = move || {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                seed >> 33
            };
            let mut values = DistinctValues::default();
            let mut model: std::collections::HashMap<String, i64> = Default::default();
            let mut now = 1_000i64;
            for _ in 0..20_000 {
                match next() % 20 {
                    0 => {
                        let cutoff = now - (next() % 200) as i64;
                        values.evict(cutoff);
                        model.retain(|_, ts| *ts >= cutoff);
                    }
                    1 => {
                        let cap = (next() % 300) as usize;
                        let before = model.len();
                        let kept_before: Vec<(i64, String)> =
                            values.iter().map(|(t, v)| (t, v.to_owned())).collect();
                        let dropped = values.truncate(cap, next() % 2 == 0);
                        assert_eq!(dropped, before.saturating_sub(cap));
                        let kept: std::collections::HashSet<String> =
                            values.iter().map(|(_, v)| v.to_owned()).collect();
                        let min_kept = values.iter().map(|(t, _)| t).min();
                        for (t, v) in &kept_before {
                            if !kept.contains(v) {
                                assert!(min_kept.is_none_or(|m| *t <= m));
                                model.remove(v);
                            }
                        }
                    }
                    _ => {
                        now += (next() % 3) as i64;
                        let ts = now - (next() % 40) as i64;
                        let v = format!("v{}", next() % 500);
                        values.push(ts, &v);
                        let last = model.entry(v).or_insert(ts);
                        *last = (*last).max(ts);
                    }
                }
                assert_eq!(values.len(), model.len());
                assert_eq!(values.latest(), model.values().max().copied());
            }
            let mut got: Vec<(i64, String)> =
                values.iter().map(|(t, v)| (t, v.to_owned())).collect();
            let mut want: Vec<(i64, String)> = model.iter().map(|(v, t)| (*t, v.clone())).collect();
            got.sort();
            want.sort();
            assert_eq!(got, want);
            assert!(values.iter().map(|(t, _)| t).is_sorted());
        }
        COLLIDE.with(|c| c.set(false));
    }

    #[test]
    fn compaction_keeps_values_and_frees_space() {
        let mut values = DistinctValues::default();
        let long = "x".repeat(100);
        for i in 0..10_000 {
            values.push(i, &format!("{long}{i}"));
        }
        values.evict(9_900);
        assert_eq!(values.len(), 100);
        assert!(values.arena.len() < 20_000, "{}", values.arena.len());
        assert!(values.queue.len() <= 200);
        assert!(values.iter().all(|(ts, v)| *v == format!("{long}{ts}")));
        values.push(20_000, &format!("{long}9950"));
        assert_eq!(values.len(), 100);
        assert_eq!(values.latest(), Some(20_000));
    }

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
