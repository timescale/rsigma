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
fn a_session_window_joins_a_shuffled_event_into_one_session() {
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
title: Three in a session
correlation:
    type: event_count
    rules: [a]
    group-by: [User]
    window: session
    gap: 30s
    timespan: 3600s
    condition:
        gte: 3
"#;
    let run = |window| {
        let mut engine = engine(rules, window, 100);
        let mut total = 0;
        for ts in [10, 70, 40] {
            total += feed(&mut engine, &event("alice", "a", ts))
                .correlations()
                .count();
        }
        total + engine.advance_clock(None, 70).correlations().count()
    };
    assert_eq!(run(60), 1, "10, 40, 70 are 30s apart, one session");
    assert_eq!(run(0), 0, "applied as it arrives, 70 opens a new session");
}

#[test]
fn a_shuffled_negated_hit_cancels_an_obligation_a_later_event_would_fire() {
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
    // Bob's event moves the clock past Alice's deadline before her negated
    // hit arrives, so only reordering lets that hit cancel her obligation.
    let run = |window| {
        let mut engine = engine(rules, window, 100);
        let mut fired = Vec::new();
        for value in [
            event("alice", "a", 10),
            event("bob", "a", 75),
            event("alice", "b", 30),
        ] {
            fired.extend(feed(&mut engine, &value));
        }
        fired.extend(engine.advance_clock(None, 200));
        let mut users: Vec<String> = fired
            .correlations()
            .map(|r| r.as_correlation().unwrap().group_key[0].1.clone())
            .collect();
        users.sort();
        users
    };
    assert_eq!(run(60), vec!["bob"]);
    assert_eq!(run(0), vec!["alice", "bob"]);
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
    assert_eq!(engine.reorder_held(), 2);
    assert_eq!(engine.take_correlation_counters().reorder_forced, 1);
}

#[test]
fn the_cap_spans_every_tenant() {
    let mut engine = engine(TUMBLING, 1_000, 2);
    let acme = rsigma_eval::TenantId::new("acme").unwrap();
    let globex = rsigma_eval::TenantId::new("globex").unwrap();
    for ts in [100, 200] {
        let value = event("alice", "a", ts);
        engine.process_event_for_tenant(&JsonEvent::borrow(&value), Some(&acme));
    }
    assert_eq!(engine.reorder_held(), 2);

    let value = event("bob", "a", 150);
    engine.process_event_for_tenant(&JsonEvent::borrow(&value), Some(&globex));
    assert_eq!(
        engine.reorder_held(),
        2,
        "a second tenant cannot grow past the cap"
    );
    assert_eq!(engine.take_correlation_counters().reorder_forced, 1);
    assert_eq!(engine.reorder_tenants(), vec![Some(acme)]);
}

#[test]
fn an_event_without_a_timestamp_is_applied_at_once() {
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
title: One
correlation:
    type: event_count
    rules: [a]
    group-by: [User]
    timespan: 60s
    condition:
        gte: 1
"#;
    let mut engine = engine(rules, 10, 100);
    let results = feed(&mut engine, &json!({"User": "alice", "Action": "a"}));
    assert_eq!(results.correlations().count(), 1);
    assert_eq!(engine.reorder_held(), 0);
    assert_eq!(engine.take_correlation_counters().reorder_late, 0);

    feed(&mut engine, &event("bob", "a", 100));
    feed(&mut engine, &json!({"User": "carol", "Action": "a"}));
    assert_eq!(
        engine.watermark(None),
        Some(90),
        "the wall clock never moves the watermark"
    );
}

#[test]
fn a_forced_release_never_moves_the_clock_back() {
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
    let mut engine = engine(rules, 1_000, 2);
    feed(&mut engine, &event("alice", "a", 100));
    feed(&mut engine, &event("alice", "a", 200));
    feed(&mut engine, &event("alice", "a", 300));
    assert_eq!(engine.take_correlation_counters().reorder_forced, 1);
    assert_eq!(engine.clocks(), vec![(None, 100)]);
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

#[test]
fn held_events_restored_without_a_reorder_window_apply_before_the_next_event() {
    let mut holding = engine(TUMBLING, 10, 100);
    assert!(feed(&mut holding, &event("alice", "a", 20)).is_empty());
    assert_eq!(holding.reorder_held(), 1);
    let snapshot = holding.export_state();

    let mut plain = engine(TUMBLING, 0, 100);
    assert!(plain.import_state(snapshot));
    let results = feed(&mut plain, &event("alice", "a", 25));
    assert_eq!(
        results.correlations().count(),
        1,
        "the restored event counts toward the window"
    );
    assert_eq!(plain.reorder_held(), 0);
}

#[test]
fn held_events_restored_without_a_reorder_window_apply_on_finalize() {
    let mut holding = engine(TUMBLING, 10, 100);
    feed(&mut holding, &event("alice", "a", 20));
    feed(&mut holding, &event("alice", "a", 21));
    let snapshot = holding.export_state();

    let mut plain = engine(TUMBLING, 0, 100);
    assert!(plain.import_state(snapshot));
    assert_eq!(plain.finalize().correlations().count(), 1);
    assert_eq!(plain.reorder_held(), 0);
}

#[test]
fn a_hit_feeding_no_correlation_advances_its_source_clock_to_the_watermark() {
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
title: Other beta
id: other
logsource:
    product: beta
detection:
    selection:
        Action: o
    condition: selection
---
title: Missing
correlation:
    type: temporal
    rules: [a, b]
    group-by: [User]
    timespan: 60s
    condition: a and not b
rsigma.absence_max_lag: 10m
"#;
    let mut engine = engine(rules, 10, 100);
    let results = feed(&mut engine, &event("alice", "o", 200));
    assert_eq!(results.len(), 1, "the detection still emits at once");
    let clocks = engine.source_clocks(None);
    assert_eq!(clocks.len(), 1);
    assert_eq!(clocks[0].1, 190, "capped at the watermark");
}
