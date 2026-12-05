//! Event-time reordering for correlation input.

use rsigma_eval::correlation_engine::{CorrelationConfig, CorrelationEngine};
use rsigma_eval::event::JsonEvent;
use rsigma_eval::result::ProcessResultExt;
use rsigma_parser::parse_sigma_yaml;
use serde_json::json;

fn engine(rules: &str, window: u64, max_events: usize) -> CorrelationEngine {
    let collection = parse_sigma_yaml(rules).unwrap();
    let mut engine = CorrelationEngine::new(CorrelationConfig {
        reorder_window: window,
        max_reorder_events: max_events,
        ..CorrelationConfig::default()
    });
    engine.add_collection(&collection).unwrap();
    engine
}

fn event(user: &str, action: &str, ts: i64) -> serde_json::Value {
    json!({"User": user, "Action": action, "@timestamp": ts})
}

fn feed(
    engine: &mut CorrelationEngine,
    value: &serde_json::Value,
) -> Vec<rsigma_eval::EvaluationResult> {
    engine.process_event(&JsonEvent::borrow(value))
}

const TUMBLING: &str = r#"
title: A
id: a
logsource:
    product: alpha
detection:
    selection:
        Action: a
    condition: selection
---
title: Two
correlation:
    type: event_count
    rules: [a]
    group-by: [User]
    timespan: 60s
    window: tumbling
    condition:
        gte: 2
"#;

#[test]
fn shuffled_input_within_the_window_gives_in_order_results() {
    let mut engine = engine(TUMBLING, 10, 100);
    assert!(feed(&mut engine, &event("alice", "a", 20)).is_empty());
    assert!(feed(&mut engine, &event("alice", "a", 10)).is_empty());
    let results = engine.advance_clock(None, 20);
    assert_eq!(results.correlations().count(), 1);
    assert_eq!(engine.reorder_held(), 0);
}

#[test]
fn a_sliding_window_counts_a_shuffled_event_within_the_window() {
    let rules = r#"
title: A
id: a
logsource:
    product: alpha
detection:
    selection:
        Action: a
    condition: selection
---
title: Two
correlation:
    type: event_count
    rules: [a]
    group-by: [User]
    timespan: 60s
    condition:
        gte: 2
"#;
    let mut reordered = engine(rules, 10, 100);
    feed(&mut reordered, &event("alice", "a", 20));
    feed(&mut reordered, &event("alice", "a", 10));
    let results = reordered.advance_clock(None, 20);
    assert_eq!(results.correlations().count(), 1);

    let mut immediate = engine(rules, 0, 100);
    let mut total = feed(&mut immediate, &event("alice", "a", 20))
        .correlations()
        .count();
    total += feed(&mut immediate, &event("alice", "a", 10))
        .correlations()
        .count();
    total += immediate.advance_clock(None, 20).correlations().count();
    assert_eq!(total, 1);
}

#[test]
fn an_absence_obligation_is_cancelled_by_an_earlier_negated_event() {
    let rules = r#"
title: A
id: a
logsource:
    product: alpha
detection:
    selection:
        Action: a
    condition: selection
---
title: B
id: b
logsource:
    product: beta
detection:
    selection:
        Action: b
    condition: selection
---
title: Missing
correlation:
    type: temporal
    rules: [a, b]
    group-by: [User]
    timespan: 60s
    condition: a and not b
"#;
    let mut engine = engine(rules, 10, 100);
    feed(&mut engine, &event("alice", "a", 10));
    feed(&mut engine, &event("alice", "b", 5));
    let results = engine.advance_clock(None, 100);
    assert_eq!(results.correlations().count(), 0);
}

#[test]
fn an_event_behind_the_watermark_is_applied_at_once_and_counted() {
    let mut engine = engine(TUMBLING, 10, 100);
    feed(&mut engine, &event("alice", "a", 100));
    let results = feed(&mut engine, &event("alice", "a", 50));
    assert!(results.is_empty());
    assert_eq!(engine.take_correlation_counters().reorder_late, 1);
}

#[test]
fn the_cap_releases_the_oldest_held_event_early() {
    let mut engine = engine(TUMBLING, 1_000, 2);
    feed(&mut engine, &event("alice", "a", 100));
    feed(&mut engine, &event("alice", "a", 200));
    feed(&mut engine, &event("alice", "a", 300));
    assert!(engine.reorder_held() <= 2);
    assert_eq!(engine.take_correlation_counters().reorder_forced, 1);
}

#[test]
fn idle_advance_releases_held_events() {
    let mut engine = engine(TUMBLING, 10, 100);
    feed(&mut engine, &event("alice", "a", 100));
    assert_eq!(engine.reorder_held(), 1);
    engine.advance_clock(None, 100);
    assert_eq!(engine.reorder_held(), 0);
}

#[test]
fn finalize_drains_every_held_event() {
    let mut engine = engine(TUMBLING, 10, 100);
    feed(&mut engine, &event("alice", "a", 100));
    feed(&mut engine, &event("alice", "a", 110));
    engine.finalize();
    assert_eq!(engine.reorder_held(), 0);
}

#[test]
fn a_zero_window_matches_todays_behavior() {
    let mut engine = engine(TUMBLING, 0, 100);
    feed(&mut engine, &event("alice", "a", 20));
    let results = feed(&mut engine, &event("alice", "a", 10));
    assert_eq!(results.correlations().count(), 1);
    assert!(engine.reorder_held() == 0);
}
