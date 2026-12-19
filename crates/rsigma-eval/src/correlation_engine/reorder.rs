//! Event-time reordering for correlation input.
//!
//! With a reorder window configured, correlation input is held until the
//! tenant's watermark, `max_seen - window`, passes it, so a bounded amount of
//! out-of-order input is applied in event-time order. Detections are emitted
//! at once.

use std::collections::{BTreeMap, HashMap};

use rsigma_parser::LogSource;

use super::RuleIdentity;

/// One correlation input held until the watermark passes its timestamp.
#[derive(Debug, Clone)]
pub(crate) struct HeldEvent {
    pub(crate) ts: i64,
    pub(crate) millis: u16,
    pub(crate) seq: u64,
    pub(crate) event: serde_json::Value,
    pub(crate) identities: Vec<RuleIdentity>,
    /// Router field map, so a released routed event is re-wrapped exactly as
    /// it was when it arrived.
    pub(crate) mapping: Option<std::sync::Arc<HashMap<String, Vec<String>>>>,
    /// The event logsource the router resolved, when it had an extractor.
    pub(crate) logsource: Option<LogSource>,
}

impl HeldEvent {
    pub(super) fn time(&self) -> super::EventTime {
        super::EventTime(
            crate::timestamp::seconds_to_millis(self.ts).saturating_add(i64::from(self.millis)),
        )
    }
}

/// Per-tenant reorder state: the newest event time, the watermark, and the
/// held events ordered by `(ts, seq)`.
#[derive(Debug, Default)]
pub(crate) struct ReorderState {
    pub(crate) max_seen: i64,
    pub(crate) watermark: i64,
    pub(crate) held: BTreeMap<(i64, u64), HeldEvent>,
    pub(crate) next_seq: u64,
}

impl ReorderState {
    /// Raise `max_seen` to `ts` and return the new watermark.
    pub(crate) fn advance_max_seen(&mut self, ts: i64, window: i64) -> i64 {
        self.max_seen = self.max_seen.max(ts);
        self.watermark = self.watermark.max(self.max_seen - window);
        self.watermark
    }

    /// Raise the watermark to `to` without moving `max_seen`.
    pub(crate) fn raise_watermark(&mut self, to: i64) -> i64 {
        self.watermark = self.watermark.max(to);
        self.watermark
    }

    pub(crate) fn hold(&mut self, mut event: HeldEvent) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        event.seq = self.next_seq;
        self.held.insert((event.ts, event.seq), event);
        self.next_seq
    }

    /// Remove and return every held event at or before `watermark`, in
    /// `(ts, seq)` order.
    pub(crate) fn pop_due(&mut self, watermark: i64) -> Vec<HeldEvent> {
        let mut due = Vec::new();
        while let Some(entry) = self.held.first_entry() {
            if entry.key().0 > watermark {
                break;
            }
            let (_, event) = entry.remove_entry();
            due.push(event);
        }
        due
    }

    /// Remove and return the oldest held event.
    pub(crate) fn pop_oldest(&mut self) -> Option<HeldEvent> {
        let entry = self.held.first_entry()?;
        Some(entry.remove_entry().1)
    }

    pub(crate) fn drain(&mut self) -> Vec<HeldEvent> {
        let held = std::mem::take(&mut self.held);
        held.into_values().collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.held.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(ts: i64) -> HeldEvent {
        HeldEvent {
            ts,
            millis: 0,
            seq: 0,
            event: serde_json::Value::Null,
            identities: Vec::new(),
            mapping: None,
            logsource: None,
        }
    }

    #[test]
    fn due_events_release_in_time_order() {
        let mut state = ReorderState::default();
        state.hold(held(30));
        state.hold(held(10));
        state.hold(held(20));
        let due = state.pop_due(20);
        assert_eq!(due.iter().map(|e| e.ts).collect::<Vec<_>>(), vec![10, 20]);
        assert_eq!(state.len(), 1);
    }

    #[test]
    fn the_watermark_is_monotonic() {
        let mut state = ReorderState::default();
        assert_eq!(state.advance_max_seen(100, 10), 90);
        assert_eq!(state.advance_max_seen(50, 10), 90);
        assert_eq!(state.raise_watermark(95), 95);
    }
}
