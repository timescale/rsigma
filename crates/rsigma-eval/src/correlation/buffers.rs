use std::collections::VecDeque;
use std::io::{Read as IoRead, Write as IoWrite};
use std::sync::Arc;

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde::Serialize;

use crate::event::extract_event_id;
use crate::result::EventSource;

// =============================================================================
// Compressed Event Buffer
// =============================================================================

/// Default compression level — fast compression (level 1) for minimal latency.
/// Deflate level 1 still achieves ~2-3x compression on JSON while being very fast.
const COMPRESSION_LEVEL: Compression = Compression::fast();

/// One retained event body: the sequence number the event was processed with,
/// its timestamp, its deflate-compressed JSON, and where it came from.
#[derive(Debug, Clone)]
pub(crate) struct FullEntry {
    pub(crate) seq: u64,
    pub(crate) ts: i64,
    pub(crate) data: Vec<u8>,
    /// Referenced rule the event matched.
    pub(crate) rule: Option<Arc<str>>,
    /// Child correlation that delivered the event to this buffer.
    pub(crate) via: Option<Arc<str>>,
}

impl FullEntry {
    /// Convert this entry to a reference entry, keeping its sequence number
    /// and source.
    pub(crate) fn to_ref(&self) -> Option<RefEntry> {
        let event = decompress_event(&self.data)?;
        Some(RefEntry {
            r: EventRef {
                timestamp: self.ts,
                id: extract_event_id(&event),
            },
            seq: self.seq,
            rule: self.rule.clone(),
            via: self.via.clone(),
        })
    }
}

fn event_source(rule: &Option<Arc<str>>, via: &Option<Arc<str>>) -> EventSource {
    EventSource {
        rule: rule.as_deref().map(str::to_owned),
        via: via.as_deref().map(str::to_owned),
    }
}

/// Compressed event storage for correlation event inclusion.
///
/// Stores event JSON payloads as individually deflate-compressed blobs alongside
/// their timestamps. This enables per-event eviction (matching `WindowState`
/// eviction) while keeping memory usage low.
///
/// # Memory Model
///
/// Each stored event costs approximately `compressed_size + 24` bytes
/// (8 for timestamp, 16 for Vec overhead). Typical JSON events (500B–5KB)
/// compress to 100B–1KB with deflate, giving 3–5x memory savings.
///
/// The buffer enforces a hard cap (`max_events`) so memory is bounded at:
///   `max_events × (avg_compressed_size + 24)` bytes per group key.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct EventBuffer {
    /// (timestamp, deflate-compressed event JSON) pairs, ordered by timestamp.
    #[serde(with = "event_buffer_serde")]
    entries: VecDeque<FullEntry>,
    /// Maximum number of events to retain. When exceeded, the oldest event is
    /// evicted regardless of the time window.
    max_events: usize,
}

/// Custom serde for EventBuffer entries: encodes compressed bytes as base64
/// instead of JSON number arrays, cutting snapshot size ~3x.
mod event_buffer_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::VecDeque;
    use std::sync::Arc;

    use super::FullEntry;

    #[derive(Serialize, Deserialize)]
    struct Entry {
        ts: i64,
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        #[serde(default)]
        seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule: Option<Arc<str>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        via: Option<Arc<str>>,
    }

    mod base64_bytes {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use serde::{Deserializer, Serializer};

        pub fn serialize<S: Serializer>(bytes: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&STANDARD.encode(bytes))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
            let s: String = serde::Deserialize::deserialize(d)?;
            STANDARD.decode(s).map_err(serde::de::Error::custom)
        }
    }

    pub fn serialize<S: Serializer>(
        entries: &VecDeque<FullEntry>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let v: Vec<Entry> = entries
            .iter()
            .map(|e| Entry {
                ts: e.ts,
                data: e.data.clone(),
                seq: e.seq,
                rule: e.rule.clone(),
                via: e.via.clone(),
            })
            .collect();
        v.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VecDeque<FullEntry>, D::Error> {
        let v: Vec<Entry> = Vec::deserialize(d)?;
        Ok(v.into_iter()
            .map(|e| FullEntry {
                seq: e.seq,
                ts: e.ts,
                data: e.data,
                rule: e.rule,
                via: e.via,
            })
            .collect())
    }
}

impl EventBuffer {
    /// Create a new event buffer with the given capacity cap.
    pub fn new(max_events: usize) -> Self {
        EventBuffer {
            entries: VecDeque::with_capacity(max_events.min(64)),
            max_events,
        }
    }

    /// Compress and store an event with sequence number 0, meaning unsequenced,
    /// and no source.
    pub fn push(&mut self, ts: i64, event: &serde_json::Value) {
        self.push_seq(0, ts, event, None);
    }

    /// Compress and store an event under its processing sequence number and
    /// the referenced rule it matched. Evicts the oldest entry if at capacity.
    pub(crate) fn push_seq(
        &mut self,
        seq: u64,
        ts: i64,
        event: &serde_json::Value,
        rule: Option<Arc<str>>,
    ) {
        // Compress the event JSON with deflate
        if let Some(compressed) = compress_event(event) {
            let entry = FullEntry {
                seq,
                ts,
                data: compressed,
                rule,
                via: None,
            };
            insert_capped(&mut self.entries, entry, self.max_events, |e| (e.ts, e.seq));
        }
    }

    /// Remove all entries older than the cutoff timestamp.
    pub fn evict(&mut self, cutoff: i64) {
        while self.entries.front().is_some_and(|e| e.ts < cutoff) {
            self.entries.pop_front();
        }
    }

    pub(crate) fn map_timestamps(&mut self, convert: impl Fn(i64) -> i64) {
        for entry in &mut self.entries {
            entry.ts = convert(entry.ts);
        }
    }

    /// Drop entries after `drop_after`, clamp entries after `clamp_to` down
    /// to it, and restore `(timestamp, seq)` order, as for
    /// [`WindowState`](super::WindowState) on restore.
    pub(crate) fn bound_restored(&mut self, clamp_to: i64, drop_after: i64) {
        bound_restored(
            &mut self.entries,
            clamp_to,
            drop_after,
            |e| &mut e.ts,
            |e| (e.ts, e.seq),
        );
    }

    /// Decompress and return all stored events.
    pub fn decompress_all(&self) -> Vec<serde_json::Value> {
        self.entries
            .iter()
            .filter_map(|e| decompress_event(&e.data))
            .collect()
    }

    /// Returns true if there are no stored events.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clear all stored events.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Total compressed bytes stored (for monitoring/diagnostics).
    pub fn compressed_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.data.len()).sum()
    }

    /// Number of stored events.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Snapshot of the retained entries, for a parent correlation to merge.
    pub(crate) fn retained(&self) -> Retained {
        Retained::Full(self.entries.iter().cloned().collect())
    }

    /// Merge entries delivered by the firing child correlation `via` into this
    /// buffer.
    ///
    /// Entries are inserted in `(timestamp, seq)` order with `via` as their
    /// source, an entry with a nonzero seq that is already present is skipped
    /// and keeps its existing source, and the oldest entries above the cap are
    /// dropped.
    pub(crate) fn merge(&mut self, entries: &[FullEntry], via: Option<&Arc<str>>) {
        for entry in entries {
            // An event is processed once with one timestamp, so a nonzero seq
            // always comes with the same `ts` and a duplicate sorts right
            // before the insertion point.
            let pos = self
                .entries
                .partition_point(|e| (e.ts, e.seq) <= (entry.ts, entry.seq));
            if entry.seq != 0 && pos > 0 && self.entries[pos - 1].seq == entry.seq {
                continue;
            }
            let mut entry = entry.clone();
            entry.via = via.cloned();
            self.entries.insert(pos, entry);
        }
        while self.entries.len() > self.max_events {
            self.entries.pop_front();
        }
    }

    /// Decompress the newest `n` entries, oldest first, with their sources
    /// index for index.
    pub(crate) fn newest_events(
        &self,
        n: usize,
        stable_within_second: bool,
    ) -> (Vec<serde_json::Value>, Vec<EventSource>) {
        newest_entries(&self.entries, n, stable_within_second, |entry| {
            (entry.ts, entry.seq)
        })
        .into_iter()
        .filter_map(|e| Some((decompress_event(&e.data)?, event_source(&e.rule, &e.via))))
        .unzip()
    }

    /// Convert the newest `n` entries to event references, oldest first, with
    /// their sources index for index.
    pub(crate) fn newest_refs(
        &self,
        n: usize,
        stable_within_second: bool,
    ) -> (Vec<EventRef>, Vec<EventSource>) {
        newest_entries(&self.entries, n, stable_within_second, |entry| {
            (entry.ts, entry.seq)
        })
        .into_iter()
        .filter_map(FullEntry::to_ref)
        .map(|e| {
            let source = event_source(&e.rule, &e.via);
            (e.r, source)
        })
        .unzip()
    }

    /// Decompress the newest `n` entries whose timestamps fall in `[lo, hi]`,
    /// oldest first, with their sources index for index.
    pub(crate) fn newest_events_between(
        &self,
        n: usize,
        lo: i64,
        hi: i64,
    ) -> (Vec<serde_json::Value>, Vec<EventSource>) {
        let selected: Vec<&FullEntry> = self
            .entries
            .iter()
            .filter(|e| e.ts >= lo && e.ts <= hi)
            .collect();
        let start = selected.len().saturating_sub(n);
        selected[start..]
            .iter()
            .filter_map(|e| Some((decompress_event(&e.data)?, event_source(&e.rule, &e.via))))
            .unzip()
    }

    /// Convert the newest `n` entries whose timestamps fall in `[lo, hi]` to
    /// event references, oldest first, with their sources index for index.
    pub(crate) fn newest_refs_between(
        &self,
        n: usize,
        lo: i64,
        hi: i64,
    ) -> (Vec<EventRef>, Vec<EventSource>) {
        let selected: Vec<&FullEntry> = self
            .entries
            .iter()
            .filter(|e| e.ts >= lo && e.ts <= hi)
            .collect();
        let start = selected.len().saturating_sub(n);
        selected[start..]
            .iter()
            .filter_map(|e| e.to_ref())
            .map(|e| {
                let source = event_source(&e.rule, &e.via);
                (e.r, source)
            })
            .unzip()
    }

    /// Highest sequence number currently retained.
    pub(crate) fn max_seq(&self) -> u64 {
        self.entries.iter().map(|e| e.seq).max().unwrap_or(0)
    }

    /// Assign fresh sequence numbers to entries restored without one.
    pub(crate) fn sequence_unsequenced(&mut self, next: &mut u64) {
        for entry in &mut self.entries {
            if entry.seq == 0 {
                entry.seq = *next;
                *next = next.saturating_add(1);
            }
        }
    }
}

/// Compress an event JSON value using deflate.
pub(super) fn compress_event(event: &serde_json::Value) -> Option<Vec<u8>> {
    let json_bytes = serde_json::to_vec(event).ok()?;
    let mut encoder = DeflateEncoder::new(Vec::new(), COMPRESSION_LEVEL);
    encoder.write_all(&json_bytes).ok()?;
    encoder.finish().ok()
}

/// Decompress a deflate-compressed event back to a JSON value.
pub(super) fn decompress_event(compressed: &[u8]) -> Option<serde_json::Value> {
    let mut decoder = DeflateDecoder::new(compressed);
    let mut json_bytes = Vec::new();
    decoder.read_to_end(&mut json_bytes).ok()?;
    serde_json::from_slice(&json_bytes).ok()
}

// =============================================================================
// Event Reference (lightweight mode)
// =============================================================================

/// A lightweight event reference: timestamp plus optional event ID.
///
/// Used in `Refs` mode for memory-efficient correlation event tracking.
/// Each ref costs ~40 bytes (vs. 100–1000+ bytes for compressed events),
/// making this mode suitable for high-volume correlations where only
/// traceability is needed.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct EventRef {
    /// Event timestamp (epoch seconds).
    pub timestamp: i64,
    /// Event ID extracted from common fields (`id`, `_id`, `event_id`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// One retained event reference: the reference plus the sequence number the
/// event was processed with and where it came from.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub(crate) struct RefEntry {
    #[serde(flatten)]
    pub(crate) r: EventRef,
    #[serde(default)]
    pub(crate) seq: u64,
    /// Referenced rule the event matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rule: Option<Arc<str>>,
    /// Child correlation that delivered the event to this buffer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) via: Option<Arc<str>>,
}

/// Lightweight event reference buffer for `Refs` mode.
///
/// Stores only timestamps and optional event IDs — no event payload,
/// no compression. This is the minimal-memory alternative to `EventBuffer`.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct EventRefBuffer {
    /// Event references, ordered by timestamp.
    entries: VecDeque<RefEntry>,
    /// Maximum number of refs to retain.
    max_events: usize,
}

impl EventRefBuffer {
    /// Create a new ref buffer with the given capacity cap.
    pub fn new(max_events: usize) -> Self {
        EventRefBuffer {
            entries: VecDeque::with_capacity(max_events.min(64)),
            max_events,
        }
    }

    /// Store a reference to an event with sequence number 0, meaning
    /// unsequenced, and no source.
    pub fn push(&mut self, ts: i64, event: &serde_json::Value) {
        self.push_seq(0, ts, event, None);
    }

    /// Store a reference to an event under its processing sequence number and
    /// the referenced rule it matched. Evicts the oldest ref if at capacity.
    pub(crate) fn push_seq(
        &mut self,
        seq: u64,
        ts: i64,
        event: &serde_json::Value,
        rule: Option<Arc<str>>,
    ) {
        self.push_id_seq(seq, ts, extract_event_id(event), rule);
    }

    /// Store a reference to an event by its already-extracted id under its
    /// processing sequence number and the referenced rule it matched. Evicts
    /// the oldest ref if at capacity.
    pub(crate) fn push_id_seq(
        &mut self,
        seq: u64,
        ts: i64,
        id: Option<String>,
        rule: Option<Arc<str>>,
    ) {
        let entry = RefEntry {
            r: EventRef { timestamp: ts, id },
            seq,
            rule,
            via: None,
        };
        insert_capped(&mut self.entries, entry, self.max_events, |e| {
            (e.r.timestamp, e.seq)
        });
    }

    /// Remove all refs older than the cutoff timestamp.
    pub fn evict(&mut self, cutoff: i64) {
        while self.entries.front().is_some_and(|e| e.r.timestamp < cutoff) {
            self.entries.pop_front();
        }
    }

    pub(crate) fn map_timestamps(&mut self, convert: impl Fn(i64) -> i64) {
        for entry in &mut self.entries {
            entry.r.timestamp = convert(entry.r.timestamp);
        }
    }

    /// Drop refs after `drop_after`, clamp refs after `clamp_to` down to it,
    /// and restore `(timestamp, seq)` order, as for
    /// [`WindowState`](super::WindowState) on restore.
    pub(crate) fn bound_restored(&mut self, clamp_to: i64, drop_after: i64) {
        bound_restored(
            &mut self.entries,
            clamp_to,
            drop_after,
            |e| &mut e.r.timestamp,
            |e| (e.r.timestamp, e.seq),
        );
    }

    /// Return cloned refs.
    pub fn refs(&self) -> Vec<EventRef> {
        self.entries.iter().map(|e| e.r.clone()).collect()
    }

    /// Returns true if there are no stored refs.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clear all stored refs.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Number of stored refs.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Snapshot of the retained entries, for a parent correlation to merge.
    pub(crate) fn retained(&self) -> Retained {
        Retained::Refs(self.entries.iter().cloned().collect())
    }

    /// Merge entries delivered by the firing child correlation `via` into this
    /// buffer.
    ///
    /// Entries are inserted in `(timestamp, seq)` order with `via` as their
    /// source, an entry with a nonzero seq that is already present is skipped
    /// and keeps its existing source, and the oldest entries above the cap are
    /// dropped.
    pub(crate) fn merge(&mut self, entries: &[RefEntry], via: Option<&Arc<str>>) {
        for entry in entries {
            // See `EventBuffer::merge`: a duplicate sorts right before the
            // insertion point.
            let pos = self
                .entries
                .partition_point(|e| (e.r.timestamp, e.seq) <= (entry.r.timestamp, entry.seq));
            if entry.seq != 0 && pos > 0 && self.entries[pos - 1].seq == entry.seq {
                continue;
            }
            let mut entry = entry.clone();
            entry.via = via.cloned();
            self.entries.insert(pos, entry);
        }
        while self.entries.len() > self.max_events {
            self.entries.pop_front();
        }
    }

    /// Clone the newest `n` entries, oldest first, with their sources index
    /// for index.
    pub(crate) fn newest_refs(
        &self,
        n: usize,
        stable_within_second: bool,
    ) -> (Vec<EventRef>, Vec<EventSource>) {
        newest_entries(&self.entries, n, stable_within_second, |entry| {
            (entry.r.timestamp, entry.seq)
        })
        .into_iter()
        .map(|e| (e.r.clone(), event_source(&e.rule, &e.via)))
        .unzip()
    }

    /// Clone the newest `n` entries whose timestamps fall in `[lo, hi]`, oldest
    /// first, with their sources index for index.
    pub(crate) fn newest_refs_between(
        &self,
        n: usize,
        lo: i64,
        hi: i64,
    ) -> (Vec<EventRef>, Vec<EventSource>) {
        let selected: Vec<&RefEntry> = self
            .entries
            .iter()
            .filter(|e| e.r.timestamp >= lo && e.r.timestamp <= hi)
            .collect();
        let start = selected.len().saturating_sub(n);
        selected[start..]
            .iter()
            .map(|e| (e.r.clone(), event_source(&e.rule, &e.via)))
            .unzip()
    }

    /// Highest sequence number currently retained.
    pub(crate) fn max_seq(&self) -> u64 {
        self.entries.iter().map(|e| e.seq).max().unwrap_or(0)
    }

    /// Assign fresh sequence numbers to entries restored without one.
    pub(crate) fn sequence_unsequenced(&mut self, next: &mut u64) {
        for entry in &mut self.entries {
            if entry.seq == 0 {
                entry.seq = *next;
                *next = next.saturating_add(1);
            }
        }
    }
}

fn newest_entries<T>(
    entries: &VecDeque<T>,
    n: usize,
    stable_within_second: bool,
    time_and_sequence: impl Fn(&T) -> (i64, u64),
) -> Vec<&T> {
    let mut newest: Vec<_> = entries
        .iter()
        .skip(entries.len().saturating_sub(n))
        .collect();
    if stable_within_second {
        // Preserve the reported ordering of events in the same whole second
        // while using their precise timestamps for retention and eviction.
        newest.sort_by_key(|entry| {
            let (ts, seq) = time_and_sequence(entry);
            (crate::timestamp::millis_to_seconds(ts), seq)
        });
    }
    newest
}

/// Insert `entry` in `key` order, then drop the oldest entries above `cap`.
/// A cap of zero still keeps the newest entry.
fn insert_capped<T>(
    entries: &mut VecDeque<T>,
    entry: T,
    cap: usize,
    key: impl Fn(&T) -> (i64, u64),
) {
    let k = key(&entry);
    if entries.back().is_none_or(|last| key(last) <= k) {
        entries.push_back(entry);
    } else {
        let pos = entries.partition_point(|e| key(e) <= k);
        entries.insert(pos, entry);
    }
    while entries.len() > cap.max(1) {
        entries.pop_front();
    }
}

/// Shared body of the buffers' `bound_restored`.
fn bound_restored<T>(
    entries: &mut VecDeque<T>,
    clamp_to: i64,
    drop_after: i64,
    ts_mut: impl Fn(&mut T) -> &mut i64,
    key: impl Fn(&T) -> (i64, u64),
) {
    entries.retain_mut(|entry| {
        let ts = ts_mut(entry);
        if *ts > drop_after {
            return false;
        }
        *ts = (*ts).min(clamp_to);
        true
    });
    entries.make_contiguous().sort_by_key(key);
}

/// Retained entries captured from a correlation that fired.
#[derive(Debug, Clone)]
pub(crate) enum Retained {
    /// Compressed event bodies.
    Full(Vec<FullEntry>),
    /// Lightweight event references.
    Refs(Vec<RefEntry>),
}
