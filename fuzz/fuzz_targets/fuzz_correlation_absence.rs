#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;

use rsigma_eval::{
    AbsenceStatus, CorrelationConfig, CorrelationEngine, EvaluationResult, JsonEvent,
    LogSourceExtractor, TenantId,
};
use serde_json::json;

const BASE: i64 = 1_000_000;

/// Detection rules shared by every seed, each on its own product so absence
/// gates track a separate source clock per rule.
const DETECTIONS: &str = r#"
title: A
id: a-rule
logsource:
    product: pa
detection:
    selection:
        Action: a
    condition: selection
---
title: B
id: b-rule
logsource:
    product: pb
detection:
    selection:
        Action: b
    condition: selection
---
title: C
id: c-rule
logsource:
    product: pc
detection:
    selection:
        Action: c
    condition: selection
---
title: D
id: d-rule
logsource:
    product: pd
detection:
    selection:
        Action: d
    condition: selection
"#;

const SEED_CORRELATIONS: &[&str] = &[
    // Ordered login without MFA.
    r#"
title: Login without MFA
correlation:
    type: temporal_ordered
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: 60s
    condition: a-rule and not b-rule
rsigma.absence_max_lag: 10m
rsigma.absence_retract: 1h
"#,
    // Temporal with a negated hit before the positive one.
    r#"
title: A without B
correlation:
    type: temporal
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: 60s
    condition: a-rule and not b-rule
rsigma.absence_max_lag: 30s
"#,
    // Tumbling bucket.
    r#"
title: Tumbling
correlation:
    type: temporal
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: 60s
    window: tumbling
    condition: a-rule and not b-rule
rsigma.absence_retract: 5m
"#,
    // Deadman.
    r#"
title: Silent
correlation:
    type: temporal
    group-by: [User]
    timespan: 60s
    condition: not a-rule
rsigma.absence_retract: 5m
"#,
    // Negated disjunction over two sources.
    r#"
title: A without B or D
correlation:
    type: temporal
    rules: [a-rule, b-rule, d-rule]
    group-by: [User]
    timespan: 60s
    condition: a-rule and not (b-rule or d-rule)
rsigma.absence_max_lag: 2m
rsigma.absence_retract: 10m
"#,
    // Positive disjunction.
    r#"
title: A or C without B
correlation:
    type: temporal
    rules: [a-rule, b-rule, c-rule]
    group-by: [User]
    timespan: 60s
    condition: (a-rule or c-rule) and not b-rule
"#,
    // Chained parent over an absence child.
    r#"
title: Missing
name: missing
correlation:
    type: temporal_ordered
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: 60s
    condition: a-rule and not b-rule
rsigma.absence_retract: 1h
---
title: Parent
correlation:
    type: event_count
    rules: [missing]
    group-by: [User]
    timespan: 5m
    condition:
        gte: 1
"#,
    // Absence parent over a retractable absence child.
    r#"
title: Missing
name: missing
correlation:
    type: temporal
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: 60s
    condition: a-rule and not b-rule
rsigma.absence_max_lag: 1m
rsigma.absence_retract: 1h
---
title: Missing without C
correlation:
    type: temporal
    rules: [missing, c-rule]
    group-by: [User]
    timespan: 5m
    condition: missing and not c-rule
rsigma.absence_retract: 1h
"#,
];

/// Products events carry; the last matches no rule.
const PRODUCTS: [&str; 5] = ["pa", "pb", "pc", "pd", "other"];

#[derive(Debug, Arbitrary)]
enum Op {
    Hit {
        ref_idx: u8,
        group: u8,
        tenant: u8,
        dt: i8,
        source: u8,
    },
    AddWindow {
        start: i8,
        end: i8,
    },
    RemoveWindow,
    Advance {
        tenant: u8,
        dt: u8,
    },
    Finalize,
    SnapshotRoundTrip,
}

#[derive(Debug)]
struct Input {
    rule_selector: u8,
    rule_yaml: Option<String>,
    ops: Vec<Op>,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let rule_selector = u.arbitrary::<u8>()?;
        let has_yaml = u.arbitrary::<bool>()?;
        let rule_yaml = if has_yaml {
            Some(u.arbitrary::<String>()?)
        } else {
            None
        };
        let mut ops = Vec::new();
        while !u.is_empty() && ops.len() < 128 {
            let kind = u.arbitrary::<u8>()?;
            let op = match kind % 6 {
                0 => Op::Hit {
                    ref_idx: u.arbitrary::<u8>()?,
                    group: u.arbitrary::<u8>()?,
                    tenant: u.arbitrary::<u8>()?,
                    dt: u.arbitrary::<i8>()?,
                    source: u.arbitrary::<u8>()?,
                },
                4 => Op::AddWindow {
                    start: u.arbitrary::<i8>()?,
                    end: u.arbitrary::<i8>()?,
                },
                5 => Op::RemoveWindow,
                1 => Op::Advance {
                    tenant: u.arbitrary::<u8>()?,
                    dt: u.arbitrary::<u8>()?,
                },
                2 => Op::Finalize,
                _ => Op::SnapshotRoundTrip,
            };
            ops.push(op);
        }
        Ok(Input {
            rule_selector,
            rule_yaml,
            ops,
        })
    }
}

fn tenant(index: u8) -> TenantId {
    TenantId::new(&format!("t{}", index % 4)).expect("valid tenant")
}

fn engine(yaml: &str) -> Option<CorrelationEngine> {
    let collection = rsigma_parser::parse_sigma_yaml(yaml).ok()?;
    if collection.correlations.is_empty() {
        return None;
    }
    let mut engine = new_engine();
    engine.add_collection(&collection).ok()?;
    Some(engine)
}

fn new_engine() -> CorrelationEngine {
    CorrelationEngine::with_logsource_extractor(
        CorrelationConfig {
            require_tenant: true,
            emit_detections: true,
            ..CorrelationConfig::default()
        },
        LogSourceExtractor::new(),
    )
}

/// An absence alert: its correlation, tenant, group, and interval.
type AlertKey = (String, String, Vec<(String, String)>, i64, i64);

/// How often each absence alert fired and was retracted.
#[derive(Default)]
struct Ledger(HashMap<AlertKey, (u32, u32)>);

impl Ledger {
    /// A retraction withdraws an alert that fired, and never more often than
    /// the alert fired.
    fn record(&mut self, results: &[EvaluationResult]) {
        for result in results {
            let Some(body) = result.as_correlation() else {
                continue;
            };
            let Some(absence) = &body.absence else {
                continue;
            };
            let key = (
                result.header.rule_title.clone(),
                format!("{:?}", result.header.tenant_id),
                body.group_key.clone(),
                absence.window_start,
                absence.deadline,
            );
            match absence.status {
                None => self.0.entry(key).or_default().0 += 1,
                Some(AbsenceStatus::Retracted) => {
                    let (fired, retracted) = self.0.entry(key.clone()).or_default();
                    *retracted += 1;
                    assert!(
                        *retracted <= *fired,
                        "{key:?} retracted {retracted} times but fired {fired}"
                    );
                }
                Some(AbsenceStatus::Stalled | AbsenceStatus::Resumed) => {}
            }
        }
    }
}

fn absence_pending_from_introspection(engine: &CorrelationEngine) -> usize {
    engine
        .introspect()
        .groups
        .iter()
        .filter(|group| {
            group
                .absence
                .as_ref()
                .is_some_and(|absence| absence.pending > 0 || absence.deadman_deadline.is_some())
        })
        .count()
}

fn check_invariants(engine: &CorrelationEngine) {
    engine.assert_absence_index_consistent();
    assert_eq!(
        engine.absence_pending(),
        absence_pending_from_introspection(engine)
    );
}

fn canonical_snapshot(mut value: serde_json::Value) -> serde_json::Value {
    fn canonicalize(value: &mut serde_json::Value) {
        let Some(object) = value.as_object_mut() else {
            return;
        };
        for key in [
            "windows",
            "last_alert",
            "event_buffers",
            "event_ref_buffers",
        ] {
            if let Some(map) = object.get_mut(key).and_then(|value| value.as_object_mut()) {
                for entries in map.values_mut().filter_map(|value| value.as_array_mut()) {
                    entries.sort_by_key(|entry| {
                        serde_json::to_string(entry.get(0).unwrap_or(&serde_json::Value::Null))
                            .unwrap_or_default()
                    });
                }
            }
        }
        if let Some(tenants) = object.get_mut("tenants").and_then(|value| value.as_array_mut()) {
            for tenant in tenants {
                canonicalize(tenant);
            }
        }
        if let Some(rulesets) = object.get_mut("rulesets").and_then(|value| value.as_object_mut()) {
            for inner in rulesets.values_mut() {
                canonicalize(inner);
            }
        }
    }
    canonicalize(&mut value);
    value
}

fn run(input: Input) {
    let fallback = format!(
        "{DETECTIONS}---{}",
        SEED_CORRELATIONS[input.rule_selector as usize % SEED_CORRELATIONS.len()]
    );
    let yaml_text = match input.rule_yaml.as_deref() {
        Some(text) if engine(text).is_some() => text,
        _ => fallback.as_str(),
    };
    let Some(mut engine) = engine(yaml_text) else {
        return;
    };
    check_invariants(&engine);
    let mut ledger = Ledger::default();

    let actions = ["a", "b", "c", "d"];
    for op in input.ops {
        match op {
            Op::Hit {
                ref_idx,
                group,
                tenant: tenant_idx,
                dt,
                source,
            } => {
                let event = json!({
                    "@timestamp": BASE + dt as i64,
                    "Action": actions[ref_idx as usize % actions.len()],
                    "User": format!("g{}", group % 4),
                    "product": PRODUCTS[source as usize % PRODUCTS.len()],
                });
                let tenant = tenant(tenant_idx);
                ledger.record(&engine.process_event_at_for_tenant(
                    &JsonEvent::borrow(&event),
                    BASE + dt as i64,
                    Some(&tenant),
                ));
            }
            Op::Advance { tenant: tenant_idx, dt } => {
                let tenant = tenant(tenant_idx);
                ledger.record(&engine.advance_clock(Some(&tenant), BASE + dt as i64));
            }
            Op::AddWindow { start, end } => {
                let start = BASE + start as i64;
                let end = (BASE + end as i64).max(start + 1);
                let window = rsigma_eval::MaintenanceWindow {
                    id: format!("w{start}"),
                    tenant: None,
                    rules: Vec::new(),
                    group: vec![("User".to_string(), "g0".to_string())],
                    starts_at: Some(start),
                    ends_at: Some(end),
                    schedule: None,
                    comment: None,
                    created_by: None,
                    origin: rsigma_eval::MaintenanceOrigin::Api,
                };
                let _ = engine.add_maintenance_window(window);
            }
            Op::RemoveWindow => {
                let windows = engine.maintenance_windows();
                if let Some(window) = windows.first() {
                    engine.remove_maintenance_window(window.tenant.as_ref(), &window.id);
                }
            }
            Op::Finalize => {
                ledger.record(&engine.finalize());
                for group in engine.introspect().groups {
                    if let Some(absence) = group.absence {
                        assert_eq!(absence.pending, 0, "finalize must clear obligations");
                    }
                }
            }
            Op::SnapshotRoundTrip => {
                let snapshot = engine.export_state();
                let json = canonical_snapshot(
                    serde_json::to_value(&snapshot).expect("snapshot serializes"),
                );
                let decoded: rsigma_eval::CorrelationSnapshot =
                    serde_json::from_value(json.clone()).expect("snapshot deserializes");
                let mut restored = new_engine();
                let collection =
                    rsigma_parser::parse_sigma_yaml(yaml_text).expect("the chosen rule parses");
                restored.add_collection(&collection).expect("the chosen rule compiles");
                assert!(restored.import_state(decoded));
                assert_eq!(
                    canonical_snapshot(
                        serde_json::to_value(restored.export_state()).expect("re-export serializes")
                    ),
                    json,
                    "a snapshot round trip must export identical JSON"
                );
                check_invariants(&restored);
            }
        }
        check_invariants(&engine);
    }
}

fuzz_target!(|input: Input| {
    run(input);
});
