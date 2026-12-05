#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rsigma_eval::{CorrelationConfig, CorrelationEngine, JsonEvent};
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

fn run(input: Input) {
    let max_events = input.max_events as usize;
    let mut engine = make_engine(input.window, max_events);
    for op in input.ops {
        match op {
            Op::Event { dt } => {
                let ts = BASE + dt as i64;
                let event = json!({
                    "@timestamp": ts,
                    "Action": "a",
                    "User": "alice",
                });
                let _ = engine.process_event_at(&JsonEvent::borrow(&event), ts);
            }
            Op::Advance { dt } => {
                let _ = engine.advance_clock(None, BASE + dt as i64);
            }
            Op::Finalize => {
                let _ = engine.finalize();
                assert_eq!(engine.reorder_held(), 0, "finalize must drain held events");
            }
            Op::SnapshotRoundTrip => {
                let snapshot = engine.export_state();
                let json = serde_json::to_value(&snapshot).unwrap();
                let decoded: rsigma_eval::CorrelationSnapshot =
                    serde_json::from_value(json.clone()).unwrap();
                let mut restored = make_engine(input.window, max_events);
                assert!(restored.import_state(decoded));
                assert_eq!(
                    serde_json::to_value(restored.export_state()).unwrap(),
                    json
                );
            }
        }
        assert!(
            engine.reorder_held() <= max_events.max(1),
            "the held count never exceeds the cap"
        );
    }
}

fuzz_target!(|input: Input| {
    run(input);
});
