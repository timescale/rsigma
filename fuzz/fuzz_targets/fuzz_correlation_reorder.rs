//! Fuzz the correlation reorder buffer.
//!
//! The held count never passes the cap, finalize drains it, and a snapshot
//! round trip exports identical state. Every event fires its own `Each`
//! alert, so the alerts record the release order: when no event was late or
//! released by the cap and finalize ran only at the end, that order is the
//! arrivals sorted by timestamp, ties in arrival order.

#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rsigma_eval::{CorrelationConfig, CorrelationEngine, EvaluationResult, JsonEvent};
use serde_json::json;

const BASE: i64 = 1_000_000;

const RULES: &str = r#"
title: A
id: a-rule
logsource:
    category: test
detection:
    selection:
        Action: a
    condition: selection
---
title: Two
correlation:
    type: event_count
    rules: [a-rule]
    group-by: [User]
    timespan: 60s
    condition:
        gte: 2
---
title: Each
correlation:
    type: event_count
    rules: [a-rule]
    group-by: [Seq]
    timespan: 60s
    condition:
        gte: 1
"#;

#[derive(Debug, Arbitrary)]
enum Op {
    Event { dt: i8 },
    Advance { dt: u8 },
    Finalize,
    SnapshotRoundTrip,
}

#[derive(Debug)]
struct Input {
    window: u8,
    max_events: u8,
    ops: Vec<Op>,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let window = u.arbitrary::<u8>()? % 31;
        let max_events = u.arbitrary::<u8>()? % 64 + 1;
        let mut ops = Vec::new();
        while !u.is_empty() && ops.len() < 128 {
            let kind = u.arbitrary::<u8>()?;
            let op = match kind % 4 {
                0 => Op::Event {
                    dt: u.arbitrary::<i8>()?,
                },
                1 => Op::Advance {
                    dt: u.arbitrary::<u8>()?,
                },
                2 => Op::Finalize,
                _ => Op::SnapshotRoundTrip,
            };
            ops.push(op);
        }
        Ok(Input {
            window,
            max_events,
            ops,
        })
    }
}

fn make_engine(window: u8, max_events: usize) -> CorrelationEngine {
    let collection = rsigma_parser::parse_sigma_yaml(RULES).unwrap();
    let mut engine = CorrelationEngine::new(CorrelationConfig {
        reorder_window: u64::from(window),
        max_reorder_events: max_events,
        emit_detections: true,
        ..CorrelationConfig::default()
    });
    engine.add_collection(&collection).unwrap();
    engine
}

/// Snapshot JSON with per-group entries sorted, since groups export in hash
/// order.
fn canonical(snapshot: &rsigma_eval::CorrelationSnapshot) -> serde_json::Value {
    fn sort_groups(object: &mut serde_json::Value) {
        for key in ["windows", "last_alert", "event_buffers", "event_ref_buffers"] {
            let Some(map) = object.get_mut(key).and_then(|v| v.as_object_mut()) else {
                continue;
            };
            for entries in map.values_mut().filter_map(|v| v.as_array_mut()) {
                entries.sort_by_key(|entry| entry[0].to_string());
            }
        }
    }
    let mut value = serde_json::to_value(snapshot).unwrap();
    sort_groups(&mut value);
    if let Some(tenants) = value.get_mut("tenants").and_then(|v| v.as_array_mut()) {
        tenants.iter_mut().for_each(sort_groups);
    }
    value
}

/// The `Seq` of each `Each` alert, in emission order.
fn released(results: &[EvaluationResult], into: &mut Vec<u64>) {
    for result in results {
        if result.header.rule_title != "Each" {
            continue;
        }
        let body = result.as_correlation().expect("Each is a correlation");
        let (_, seq) = &body.group_key[0];
        into.push(seq.parse().expect("Seq is a number"));
    }
}

fn run(input: Input) {
    let max_events = input.max_events as usize;
    let mut engine = make_engine(input.window, max_events);
    let mut arrivals: Vec<(i64, u64)> = Vec::new();
    let mut order = Vec::new();
    let mut finalized_early = false;
    for op in input.ops {
        match op {
            Op::Event { dt } => {
                let ts = BASE + dt as i64;
                let seq = arrivals.len() as u64;
                arrivals.push((ts, seq));
                let event = json!({
                    "@timestamp": ts,
                    "Action": "a",
                    "User": "alice",
                    "Seq": seq,
                });
                released(
                    &engine.process_event_at(&JsonEvent::borrow(&event), ts),
                    &mut order,
                );
            }
            Op::Advance { dt } => {
                released(&engine.advance_clock(None, BASE + dt as i64), &mut order);
            }
            Op::Finalize => {
                released(&engine.finalize(), &mut order);
                assert_eq!(engine.reorder_held(), 0, "finalize must drain held events");
                finalized_early = true;
            }
            Op::SnapshotRoundTrip => {
                let snapshot = engine.export_state();
                let json = canonical(&snapshot);
                let decoded: rsigma_eval::CorrelationSnapshot =
                    serde_json::from_value(json.clone()).unwrap();
                let mut restored = make_engine(input.window, max_events);
                assert!(restored.import_state(decoded));
                assert_eq!(canonical(&restored.export_state()), json);
            }
        }
        assert!(
            engine.reorder_held() <= max_events.max(1),
            "the held count never exceeds the cap"
        );
    }
    released(&engine.finalize(), &mut order);
    assert_eq!(engine.reorder_held(), 0, "finalize must drain held events");

    let mut sorted = arrivals.clone();
    sorted.sort_by_key(|&(ts, seq)| (ts, seq));
    let expected: Vec<u64> = sorted.iter().map(|&(_, seq)| seq).collect();
    let mut seen = order.clone();
    seen.sort_unstable();
    assert_eq!(
        seen,
        (0..arrivals.len() as u64).collect::<Vec<_>>(),
        "every event is released exactly once"
    );
    let counters = engine.take_correlation_counters();
    if input.window > 0
        && !finalized_early
        && counters.reorder_late == 0
        && counters.reorder_forced == 0
    {
        assert_eq!(order, expected, "in-window events release in timestamp order");
    }
}

fuzz_target!(|input: Input| {
    run(input);
});
