//! Absence deadline index benchmarks for rsigma-eval.
//!
//! Measures one deadman heartbeat, which slides its group's deadline in the
//! tenant deadline index, while 1k, 10k, and 100k other groups are pending.
//! The cost should stay flat as the number of pending groups grows.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use rsigma_eval::{CorrelationConfig, CorrelationEngine, JsonEvent};
use rsigma_parser::parse_sigma_yaml;

/// A heartbeat rule and a deadman over it, with a window long enough that no
/// deadline passes while the benchmark runs.
const DEADMAN: &str = r#"
title: Heartbeat
id: heartbeat
logsource:
    category: test
detection:
    selection:
        Action: heartbeat
    condition: selection
---
title: Silent Host
correlation:
    type: temporal
    group-by: [Host]
    timespan: 365d
    condition: not heartbeat
"#;

const BASE_TS: i64 = 1_000_000;

fn heartbeat(host: usize) -> serde_json::Value {
    serde_json::json!({"Action": "heartbeat", "Host": format!("host-{host}")})
}

fn armed_engine(pending: usize) -> CorrelationEngine {
    let collection = parse_sigma_yaml(DEADMAN).unwrap();
    let mut engine = CorrelationEngine::new(CorrelationConfig {
        max_state_entries: 1_000_000,
        max_absence_entries: 1_000_000,
        ..CorrelationConfig::default()
    });
    engine.add_collection(&collection).unwrap();
    for host in 0..pending {
        let event = heartbeat(host);
        engine.process_event_at(&JsonEvent::borrow(&event), BASE_TS);
    }
    assert_eq!(engine.absence_pending(), pending);
    engine
}

fn bench_heartbeat(c: &mut Criterion) {
    let mut group = c.benchmark_group("absence_index");
    group.sample_size(20);

    for pending in [1_000, 10_000, 100_000] {
        let mut engine = armed_engine(pending);
        let events: Vec<serde_json::Value> = (0..1_000).map(heartbeat).collect();
        let mut tick = 0usize;
        group.bench_function(BenchmarkId::new("heartbeat", pending), |b| {
            b.iter(|| {
                tick += 1;
                let event = &events[tick % events.len()];
                let ts = BASE_TS + tick as i64;
                black_box(engine.process_event_at(&JsonEvent::borrow(event), ts));
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_heartbeat);
criterion_main!(benches);
