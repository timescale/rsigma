#![no_main]

//! Chained correlations: parents of every type over child correlations.
//!
//! The input selects an embedded collection or supplies its own, then feeds a
//! stream of events. Invariants: no panic; processing the stream one event at a
//! time and in batches yields the same results; and a `value_count` result
//! never reports fewer than one distinct value, since a window nothing
//! contributed to cannot fire.

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rsigma_eval::{
    CorrelationConfig, CorrelationEngine, JsonEvent, ProcessResult, ResultBody,
};
use rsigma_parser::CorrelationType;
use serde_json::{Value, json};

const BASE: i64 = 1_000_000;

const DETECTION: &str = r#"
title: Transfer
id: det-transfer
logsource:
    category: test
detection:
    selection:
        action: transfer
    condition: selection
---
title: Login
id: det-login
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
---
title: Child
id: child
correlation:
    type: event_count
    rules: [det-transfer]
    group-by: [User, SourceIp, Bytes]
    timespan: 60s
    condition:
        gte: 1
"#;

const PARENTS: &[&str] = &[
    r#"title: Parent
correlation:
    type: value_count
    rules: [child]
    group-by: [User]
    timespan: 5m
    condition:
        field: SourceIp
        gte: 3"#,
    r#"title: Parent
correlation:
    type: value_count
    rules: [child]
    group-by: [User]
    timespan: 5m
    condition:
        field: [SourceIp, Bytes]
        lt: 3"#,
    r#"title: Parent
correlation:
    type: value_sum
    rules: [child]
    group-by: [User]
    timespan: 5m
    condition:
        field: Bytes
        gte: 500"#,
    r#"title: Parent
correlation:
    type: value_avg
    rules: [child]
    group-by: [User]
    timespan: 5m
    window: tumbling
    condition:
        field: Bytes
        lte: 50"#,
    r#"title: Parent
correlation:
    type: value_percentile
    rules: [child]
    group-by: [User]
    timespan: 5m
    window: session
    gap: 30s
    condition:
        field: Bytes
        percentile: 90
        gt: 100"#,
    r#"title: Parent
correlation:
    type: value_median
    rules: [child]
    group-by: [User]
    timespan: 5m
    condition:
        field: Bytes
        lt: 100"#,
    r#"title: Parent
correlation:
    type: event_count
    rules: [child]
    aliases:
        account:
            child: User
    group-by: [account]
    timespan: 5m
    condition:
        gte: 2"#,
    r#"title: Parent
name: parent
correlation:
    type: temporal
    rules: [child, det-login]
    group-by: [User]
    timespan: 5m
    condition: child and det-login
---
title: Grandparent
correlation:
    type: value_count
    rules: [parent]
    group-by: [User]
    timespan: 10m
    condition:
        field: User
        gte: 1"#,
];

#[derive(Debug)]
struct Hit {
    login: bool,
    user: u8,
    ip: u8,
    bytes: u8,
    dt: i8,
}

#[derive(Debug)]
struct Input {
    parent: u8,
    rule_yaml: Option<String>,
    batch: u8,
    hits: Vec<Hit>,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let parent = u.arbitrary()?;
        let rule_yaml = if u.arbitrary::<bool>()? {
            Some(u.arbitrary::<String>()?)
        } else {
            None
        };
        let batch = u.arbitrary()?;
        let mut hits = Vec::new();
        while !u.is_empty() && hits.len() < 128 {
            hits.push(Hit {
                login: u.arbitrary()?,
                user: u.arbitrary()?,
                ip: u.arbitrary()?,
                bytes: u.arbitrary()?,
                dt: u.arbitrary()?,
            });
        }
        Ok(Input {
            parent,
            rule_yaml,
            batch,
            hits,
        })
    }
}

fn engine(yaml: &str) -> Option<CorrelationEngine> {
    let collection = rsigma_parser::parse_sigma_yaml(yaml).ok()?;
    if collection.correlations.is_empty() {
        return None;
    }
    let mut engine = CorrelationEngine::new(CorrelationConfig {
        emit_detections: true,
        ..CorrelationConfig::default()
    });
    engine.add_collection(&collection).ok()?;
    Some(engine)
}

fn event(hit: &Hit, step: usize) -> Value {
    json!({
        "@timestamp": BASE + step as i64 * 5 + hit.dt as i64,
        "action": if hit.login { "login" } else { "transfer" },
        "User": format!("u{}", hit.user % 3),
        "SourceIp": format!("10.0.0.{}", hit.ip % 5),
        "Bytes": (hit.bytes % 8) as u64 * 40,
    })
}

fn check(results: &ProcessResult) {
    for result in results {
        if let ResultBody::Correlation(body) = &result.body {
            assert!(body.aggregated_value.is_finite());
            if body.correlation_type == CorrelationType::ValueCount {
                assert!(
                    body.aggregated_value >= 1.0,
                    "value_count fired on an empty window: {body:?}"
                );
            }
        }
    }
}

fuzz_target!(|input: Input| {
    let fallback = format!(
        "{DETECTION}---\n{}",
        PARENTS[input.parent as usize % PARENTS.len()]
    );
    let yaml = match input.rule_yaml.as_deref() {
        Some(text) if engine(text).is_some() => text.to_string(),
        _ => fallback,
    };
    let (Some(mut single), Some(mut batched)) = (engine(&yaml), engine(&yaml)) else {
        return;
    };

    let events: Vec<Value> = input
        .hits
        .iter()
        .enumerate()
        .map(|(step, hit)| event(hit, step))
        .collect();

    let mut one_by_one = Vec::with_capacity(events.len());
    for value in &events {
        let results = single.process_event(&JsonEvent::borrow(value));
        check(&results);
        one_by_one.push(serde_json::to_value(&results).expect("results serialize"));
    }

    let chunk = (input.batch as usize % 8) + 1;
    let mut in_batches = Vec::with_capacity(events.len());
    for values in events.chunks(chunk) {
        let wrapped: Vec<JsonEvent> = values.iter().map(JsonEvent::borrow).collect();
        let refs: Vec<&JsonEvent> = wrapped.iter().collect();
        for results in batched.process_batch(&refs) {
            in_batches.push(serde_json::to_value(&results).expect("results serialize"));
        }
    }

    assert_eq!(
        one_by_one, in_batches,
        "single-event and batch processing must agree"
    );
});
