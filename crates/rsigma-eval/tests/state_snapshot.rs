mod helpers;

use helpers::{corr_engine, corr_engine_with_config, process};
use rsigma_eval::{
    CorrelationConfig, CorrelationEventMode, CorrelationSnapshot, JsonEvent, ProcessResultExt,
    RuleFieldSet, RulesetEngines, RulesetUnit, TenantId, UnitEngine,
};
use rsigma_parser::parse_sigma_yaml;
use serde_json::json;
use std::sync::Arc;

const EVENT_COUNT_YAML: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: Many Logins
id: many-logins
correlation:
    type: event_count
    rules:
        - login-rule
    group-by:
        - User
    timespan: 300s
    condition:
        gte: 3
level: high
"#;

const VALUE_COUNT_YAML: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: Many Sources
id: many-sources
correlation:
    type: value_count
    rules:
        - login-rule
    group-by:
        - User
    timespan: 300s
    condition:
        field: SourceIP
        gte: 3
level: high
"#;

const TEMPORAL_YAML: &str = r#"
title: Recon
id: recon-rule
logsource:
    category: network
detection:
    selection:
        EventType: recon
    condition: selection
---
title: Exploit
id: exploit-rule
logsource:
    category: network
detection:
    selection:
        EventType: exploit
    condition: selection
---
title: Recon Then Exploit
id: recon-exploit
correlation:
    type: temporal
    rules:
        - recon-rule
        - exploit-rule
    group-by:
        - Host
    timespan: 120s
    condition:
        gte: 2
level: critical
"#;

fn login_event(user: &str) -> serde_json::Value {
    json!({"EventType": "login", "User": user})
}

fn login_event_with_ip(user: &str, ip: &str) -> serde_json::Value {
    json!({"EventType": "login", "User": user, "SourceIP": ip})
}

// =============================================================================
// Snapshot round-trip serialization
// =============================================================================

#[test]
fn snapshot_empty_engine_exports_empty() {
    let engine = corr_engine(EVENT_COUNT_YAML);
    let snapshot = engine.export_state();
    assert!(snapshot.tenants.is_empty());
    assert!(snapshot.windows.is_empty());
    assert!(snapshot.last_alert.is_empty());
    assert!(snapshot.event_buffers.is_empty());
    assert!(snapshot.event_ref_buffers.is_empty());
}

#[test]
fn snapshot_json_round_trip() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1001);

    let snapshot = engine.export_state();
    let json = serde_json::to_string(&snapshot).unwrap();
    let restored: CorrelationSnapshot = serde_json::from_str(&json).unwrap();

    assert_eq!(snapshot.tenants.len(), restored.tenants.len());
    assert_eq!(snapshot.window_entries(), restored.window_entries());
}

#[test]
fn snapshot_uses_stable_ids_not_indices() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    process(&mut engine, login_event("admin"), 1000);

    let snapshot = engine.export_state();
    let tenant = snapshot
        .tenants
        .first()
        .expect("an untenanted export entry");
    assert!(tenant.tenant.is_none());
    assert!(
        tenant.windows.contains_key("many-logins"),
        "snapshot should use correlation id as key, got: {:?}",
        tenant.windows.keys().collect::<Vec<_>>()
    );
}

// =============================================================================
// Export → import preserves state
// =============================================================================

#[test]
fn export_import_preserves_event_count_state() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    // Feed 2 events (below threshold of 3)
    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1001);
    assert_eq!(engine.state_count(), 1);

    let snapshot = engine.export_state();

    // Create a fresh engine and import the snapshot
    let mut engine2 = corr_engine(EVENT_COUNT_YAML);
    assert_eq!(engine2.state_count(), 0);
    engine2.import_state(snapshot);
    assert_eq!(engine2.state_count(), 1);

    // One more event should trigger the correlation (2 restored + 1 new = 3)
    let result = process(&mut engine2, login_event("admin"), 1002);
    assert_eq!(
        result.correlation_count(),
        1,
        "correlation should fire with restored state + new event"
    );
    assert_eq!(
        result
            .correlations()
            .next()
            .unwrap()
            .as_correlation()
            .unwrap()
            .aggregated_value,
        3.0
    );
}

#[test]
fn export_import_preserves_value_count_state() {
    let mut engine = corr_engine(VALUE_COUNT_YAML);
    process(&mut engine, login_event_with_ip("admin", "10.0.0.1"), 1000);
    process(&mut engine, login_event_with_ip("admin", "10.0.0.2"), 1001);

    let snapshot = engine.export_state();
    let mut engine2 = corr_engine(VALUE_COUNT_YAML);
    engine2.import_state(snapshot);

    // Third distinct SourceIP should trigger value_count >= 3
    let result = process(&mut engine2, login_event_with_ip("admin", "10.0.0.3"), 1002);
    assert_eq!(result.correlation_count(), 1);
    assert_eq!(
        result
            .correlations()
            .next()
            .unwrap()
            .as_correlation()
            .unwrap()
            .aggregated_value,
        3.0
    );
}

#[test]
fn export_import_preserves_temporal_state() {
    let mut engine = corr_engine(TEMPORAL_YAML);
    process(
        &mut engine,
        json!({"EventType": "recon", "Host": "srv1"}),
        1000,
    );

    let snapshot = engine.export_state();
    let mut engine2 = corr_engine(TEMPORAL_YAML);
    engine2.import_state(snapshot);

    // Exploit after recon should trigger temporal correlation
    let result = process(
        &mut engine2,
        json!({"EventType": "exploit", "Host": "srv1"}),
        1010,
    );
    assert_eq!(
        result.correlation_count(),
        1,
        "temporal correlation should fire with restored recon + new exploit"
    );
}

#[test]
fn export_import_preserves_multiple_groups() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1001);
    process(&mut engine, login_event("bob"), 1000);
    assert_eq!(engine.state_count(), 2);

    let snapshot = engine.export_state();
    let mut engine2 = corr_engine(EVENT_COUNT_YAML);
    engine2.import_state(snapshot);
    assert_eq!(engine2.state_count(), 2);

    // admin: 2 restored + 1 = 3 → fires
    let r = process(&mut engine2, login_event("admin"), 1002);
    assert_eq!(r.correlation_count(), 1);

    // bob: 1 restored + 1 = 2 → doesn't fire
    let r = process(&mut engine2, login_event("bob"), 1002);
    assert!(r.correlation_count() == 0);
}

// =============================================================================
// Suppression state persistence
// =============================================================================

#[test]
fn export_import_preserves_suppression_state() {
    let config = CorrelationConfig {
        suppress: Some(60),
        ..CorrelationConfig::default()
    };
    let mut engine = corr_engine_with_config(EVENT_COUNT_YAML, config.clone());

    // Trigger correlation
    for i in 0..3 {
        process(&mut engine, login_event("admin"), 1000 + i);
    }
    // Should be suppressed now
    let r = process(&mut engine, login_event("admin"), 1004);
    assert!(r.correlation_count() == 0, "should be suppressed");

    let snapshot = engine.export_state();
    assert!(
        snapshot.tenants.iter().any(|t| !t.last_alert.is_empty()),
        "last_alert should be populated"
    );

    let mut engine2 = corr_engine_with_config(EVENT_COUNT_YAML, config);
    engine2.import_state(snapshot);

    // Should still be suppressed in the restored engine (within 60s window)
    for i in 0..3 {
        process(&mut engine2, login_event("admin"), 1010 + i);
    }
    let r = process(&mut engine2, login_event("admin"), 1013);
    assert!(
        r.correlation_count() == 0,
        "suppression should survive restore"
    );
}

// =============================================================================
// Event buffer persistence
// =============================================================================

#[test]
fn export_import_preserves_event_buffers_full_mode() {
    let config = CorrelationConfig {
        correlation_event_mode: CorrelationEventMode::Full,
        max_correlation_events: 10,
        ..CorrelationConfig::default()
    };
    let mut engine = corr_engine_with_config(EVENT_COUNT_YAML, config.clone());

    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1001);

    let snapshot = engine.export_state();
    assert!(
        snapshot.tenants.iter().any(|t| !t.event_buffers.is_empty()),
        "event_buffers should be populated in Full mode"
    );

    // Serialize and deserialize the snapshot (simulates SQLite round-trip)
    let json = serde_json::to_string(&snapshot).unwrap();
    let restored: CorrelationSnapshot = serde_json::from_str(&json).unwrap();

    let mut engine2 = corr_engine_with_config(EVENT_COUNT_YAML, config);
    engine2.import_state(restored);

    // Third event triggers correlation with events from buffer
    let r = process(&mut engine2, login_event("admin"), 1002);
    assert_eq!(r.correlation_count(), 1);
    assert!(
        r.correlations()
            .next()
            .unwrap()
            .as_correlation()
            .unwrap()
            .events
            .is_some(),
        "events should be included from restored buffer"
    );
}

#[test]
fn export_import_preserves_event_ref_buffers() {
    let config = CorrelationConfig {
        correlation_event_mode: CorrelationEventMode::Refs,
        max_correlation_events: 10,
        ..CorrelationConfig::default()
    };
    let mut engine = corr_engine_with_config(EVENT_COUNT_YAML, config.clone());

    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1001);

    let snapshot = engine.export_state();
    assert!(
        snapshot
            .tenants
            .iter()
            .any(|t| !t.event_ref_buffers.is_empty()),
        "event_ref_buffers should be populated in Refs mode"
    );

    let json = serde_json::to_string(&snapshot).unwrap();
    let restored: CorrelationSnapshot = serde_json::from_str(&json).unwrap();

    let mut engine2 = corr_engine_with_config(EVENT_COUNT_YAML, config);
    engine2.import_state(restored);

    let r = process(&mut engine2, login_event("admin"), 1002);
    assert_eq!(r.correlation_count(), 1);
    assert!(
        r.correlations()
            .next()
            .unwrap()
            .as_correlation()
            .unwrap()
            .event_refs
            .is_some(),
        "event_refs should be included from restored buffer"
    );
}

// =============================================================================
// Edge cases
// =============================================================================

#[test]
fn import_drops_unknown_correlation_ids() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    process(&mut engine, login_event("admin"), 1000);

    let mut snapshot = engine.export_state();
    // Rename the correlation id to something that doesn't exist
    let tenant = snapshot.tenants.first_mut().expect("untenanted entry");
    let entries = tenant.windows.remove("many-logins").unwrap();
    tenant
        .windows
        .insert("nonexistent-rule".to_string(), entries);

    let mut engine2 = corr_engine(EVENT_COUNT_YAML);
    engine2.import_state(snapshot);
    assert_eq!(
        engine2.state_count(),
        0,
        "unknown correlation ids should be dropped"
    );
}

#[test]
fn import_into_empty_engine_is_noop() {
    let yaml = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
"#;
    // Engine with only detection rules, no correlations
    let mut engine = corr_engine(yaml);
    let snapshot = CorrelationSnapshot {
        version: 1,
        windows: Default::default(),
        last_alert: Default::default(),
        event_buffers: Default::default(),
        event_ref_buffers: Default::default(),
        tenants: Vec::new(),
        rulesets: Default::default(),
        maintenance: Vec::new(),
    };
    assert!(engine.import_state(snapshot));
    assert_eq!(engine.state_count(), 0);
}

#[test]
fn snapshot_without_rulesets_deserializes() {
    let snapshot: CorrelationSnapshot = serde_json::from_str(
        r#"{"version":1,"windows":{},"last_alert":{},"event_buffers":{},"event_ref_buffers":{}}"#,
    )
    .unwrap();
    assert!(snapshot.rulesets.is_empty());
}

#[test]
fn expired_state_not_restored_after_window() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1001);

    let snapshot = engine.export_state();

    let mut engine2 = corr_engine(EVENT_COUNT_YAML);
    engine2.import_state(snapshot);

    // Process event far in the future (past the 300s window)
    // The restored timestamps (1000, 1001) should be evicted
    let r = process(&mut engine2, login_event("admin"), 2000);
    assert!(
        r.correlation_count() == 0,
        "old restored events should be evicted by the time window"
    );
}

#[test]
fn import_rejects_incompatible_version() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1001);

    let mut snapshot = engine.export_state();
    snapshot.version = 999;

    let mut engine2 = corr_engine(EVENT_COUNT_YAML);
    assert!(
        !engine2.import_state(snapshot),
        "import should reject incompatible version"
    );
    assert_eq!(engine2.state_count(), 0, "no state should be imported");
}

const SESSION_YAML: &str = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: Login Session
id: login-session
correlation:
    type: event_count
    rules:
        - login-rule
    group-by:
        - User
    window: session
    gap: 30s
    timespan: 3600s
    condition:
        gte: 3
level: high
"#;

#[test]
fn export_import_preserves_session_window() {
    // A session window's state is the per-group timestamp deque, which is what
    // the snapshot already serializes; the window mode is re-derived from the
    // rule on reload. Two events in the session survive the round-trip, and a
    // third within the gap fires the correlation.
    let mut engine = corr_engine(SESSION_YAML);
    process(&mut engine, login_event("admin"), 1000);
    process(&mut engine, login_event("admin"), 1010);

    let snapshot = engine.export_state();
    let json = serde_json::to_string(&snapshot).unwrap();
    let restored: CorrelationSnapshot = serde_json::from_str(&json).unwrap();

    let mut engine2 = corr_engine(SESSION_YAML);
    engine2.import_state(restored);

    // t=1030 is within the 30s gap of t=1010 -> same session, count reaches 3.
    let r = process(&mut engine2, login_event("admin"), 1030);
    assert_eq!(r.correlation_count(), 1);
}

// =============================================================================
// Version 2 and tenant attribution
// =============================================================================

const V1_FIXTURE: &str = r#"{"version":1,"windows":{"many-logins":[[["admin"],{"EventCount":{"timestamps":[1000,1001]}}]]},"last_alert":{},"event_buffers":{},"event_ref_buffers":{}}"#;

#[test]
fn a_v1_fixture_imports_with_tenancy_off() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    let snapshot: CorrelationSnapshot = serde_json::from_str(V1_FIXTURE).unwrap();
    let stats = engine.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 1);
    assert_eq!(stats.discarded_untenanted, 0);
    assert_eq!(stats.discarded_tenanted, 0);
    assert_eq!(engine.state_count(), 1);

    let result = process(&mut engine, login_event("admin"), 1002);
    assert_eq!(result.correlation_count(), 1);
}

#[test]
fn a_v1_fixture_is_discarded_when_tenancy_is_required() {
    let mut engine = corr_engine_with_config(
        EVENT_COUNT_YAML,
        CorrelationConfig {
            require_tenant: true,
            ..Default::default()
        },
    );
    let snapshot: CorrelationSnapshot = serde_json::from_str(V1_FIXTURE).unwrap();
    let stats = engine.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 0);
    assert_eq!(stats.discarded_untenanted, 1);
    assert_eq!(engine.state_count(), 0);
}

fn tenant_engine_snapshot() -> CorrelationSnapshot {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    let a = TenantId::new("a").unwrap();
    let b = TenantId::new("b").unwrap();
    for ts in [1000, 1001] {
        let value = login_event("admin");
        let event = JsonEvent::borrow(&value);
        engine.process_event_at_for_tenant(&event, ts, Some(&a));
    }
    let value = login_event("admin");
    let event = JsonEvent::borrow(&value);
    engine.process_event_at_for_tenant(&event, 1000, Some(&b));
    engine.export_state()
}

#[test]
fn a_v2_snapshot_with_tenants_round_trips() {
    let snapshot = tenant_engine_snapshot();
    assert_eq!(snapshot.version, 2);
    assert_eq!(snapshot.tenants.len(), 2);
    assert_eq!(snapshot.window_entries(), 2);

    let json = serde_json::to_string(&snapshot).unwrap();
    let restored: CorrelationSnapshot = serde_json::from_str(&json).unwrap();

    let mut engine = corr_engine_with_config(
        EVENT_COUNT_YAML,
        CorrelationConfig {
            require_tenant: true,
            ..Default::default()
        },
    );
    let stats = engine.import_state_detailed(restored).unwrap();
    assert_eq!(stats.restored, 2);
    assert_eq!(engine.state_count(), 2);

    let a = TenantId::new("a").unwrap();
    let b = TenantId::new("b").unwrap();
    let value = login_event("admin");
    let event = JsonEvent::borrow(&value);
    assert_eq!(
        engine
            .process_event_at_for_tenant(&event, 1002, Some(&a))
            .correlation_count(),
        1
    );
    let value = login_event("admin");
    let event = JsonEvent::borrow(&value);
    assert_eq!(
        engine
            .process_event_at_for_tenant(&event, 1002, Some(&b))
            .correlation_count(),
        0
    );
}

#[test]
fn a_v2_snapshot_with_tenants_is_discarded_with_tenancy_off() {
    let snapshot = tenant_engine_snapshot();
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    let stats = engine.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 0);
    assert_eq!(stats.discarded_tenanted, 2);
    assert_eq!(engine.state_count(), 0);
}

#[test]
fn a_v1_per_ruleset_snapshot_imports_into_ruleset_engines() {
    let collection = parse_sigma_yaml(EVENT_COUNT_YAML).unwrap();
    let mut correlation = rsigma_eval::CorrelationEngine::new(CorrelationConfig::default());
    correlation.add_collection(&collection).unwrap();
    let unit = RulesetUnit {
        name: Arc::from("a"),
        when_schemas: Vec::new(),
        tenants: Vec::new(),
        engine: UnitEngine::Correlation(Box::new(correlation)),
        field_set: RuleFieldSet::collect(&collection, &[], true),
    };
    let mut engines = RulesetEngines::new(vec![unit], None).unwrap();

    let outer = format!(r#"{{"version":1,"rulesets":{{"a":{}}}}}"#, V1_FIXTURE);
    let snapshot: CorrelationSnapshot = serde_json::from_str(&outer).unwrap();
    let stats = engines.import_state_detailed(&snapshot).unwrap();
    assert_eq!(stats.restored, 1);
    assert_eq!(engines.state_entries(), 1);
}

#[test]
fn an_unknown_snapshot_version_is_rejected() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    let mut snapshot: CorrelationSnapshot = serde_json::from_str(V1_FIXTURE).unwrap();
    snapshot.version = 999;
    assert!(engine.import_state_detailed(snapshot).is_none());
}

/// Detection, a child counting logins per user, and a parent counting the
/// child's firings. `{parent_attrs}` is the parent's trailing YAML.
fn chain_yaml(parent_attrs: &str) -> String {
    format!(
        r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: Login Burst
id: login-burst
correlation:
    type: event_count
    rules:
        - login-rule
    group-by:
        - User
    timespan: 300s
    condition:
        gte: 2
level: medium
---
title: Repeated Bursts
id: repeated-bursts
correlation:
    type: event_count
    rules:
        - login-burst
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 2
level: high
{parent_attrs}
"#
    )
}

const PARENT_FULL: &str = "custom_attributes:\n    rsigma.correlation_event_mode: full";

fn numbered_login(n: i64) -> serde_json::Value {
    json!({"EventType": "login", "User": "alice", "n": n})
}

fn parent_events(
    result: &[rsigma_eval::EvaluationResult],
) -> (Vec<i64>, Vec<rsigma_eval::EventSource>) {
    let body = result
        .correlations()
        .find(|c| c.header.rule_title == "Repeated Bursts")
        .expect("parent fires")
        .as_correlation()
        .unwrap();
    let ns = body
        .events
        .as_ref()
        .unwrap()
        .iter()
        .map(|e| e["n"].as_i64().unwrap())
        .collect();
    (ns, body.event_sources.clone().unwrap())
}

#[test]
fn chained_parent_events_survive_export_and_import() {
    let yaml = chain_yaml(PARENT_FULL);
    let mut engine = corr_engine(&yaml);
    process(&mut engine, numbered_login(1), 1000);
    process(&mut engine, numbered_login(2), 1001);

    let json = serde_json::to_string(&engine.export_state()).unwrap();
    let snapshot: CorrelationSnapshot = serde_json::from_str(&json).unwrap();
    let mut restored = corr_engine(&yaml);
    assert!(restored.import_state(snapshot));

    // The child hands over clicks 1 and 2 again; the parent already holds
    // them from before the export and keeps one copy.
    let r = process(&mut restored, numbered_login(3), 1002);
    let (ns, sources) = parent_events(&r);
    assert_eq!(ns, [1, 2, 3]);
    assert!(sources.iter().all(|s| {
        s.rule.as_deref() == Some("login-rule") && s.via.as_deref() == Some("login-burst")
    }));
}

#[test]
fn snapshot_from_before_chained_events_feeds_a_retaining_parent() {
    // An older binary buffered only correlations with their own event mode,
    // and wrote entries without `seq`, `rule`, or `via`.
    let child_full = chain_yaml("").replace(
        "level: medium\n",
        "level: medium\ncustom_attributes:\n    rsigma.correlation_event_mode: full\n",
    );
    let mut old = corr_engine(&child_full);
    process(&mut old, numbered_login(1), 1000);
    process(&mut old, numbered_login(2), 1001);
    let mut value = serde_json::to_value(old.export_state()).unwrap();
    strip_entry_keys(&mut value);
    let snapshot: CorrelationSnapshot = serde_json::from_value(value).unwrap();

    let mut engine = corr_engine(&chain_yaml(PARENT_FULL));
    assert!(engine.import_state(snapshot));

    let r = process(&mut engine, numbered_login(3), 1002);
    assert_eq!(parent_events(&r).0, [1, 2, 3]);

    // The child re-fires with every login it holds; the restored entries got
    // sequence numbers on import, so the parent does not duplicate them.
    let r = process(&mut engine, numbered_login(4), 1003);
    let (ns, sources) = parent_events(&r);
    assert_eq!(ns, [1, 2, 3, 4]);
    assert_eq!(sources[0].rule, None, "restored entries carry no rule");
    assert_eq!(sources[0].via.as_deref(), Some("login-burst"));
    assert_eq!(sources[3].rule.as_deref(), Some("login-rule"));
}

/// Remove the per-entry `seq`, `rule`, and `via` keys an older binary did not write.
fn strip_entry_keys(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if map.contains_key("ts") && map.contains_key("data") {
                for key in ["seq", "rule", "via"] {
                    map.remove(key);
                }
            }
            map.values_mut().for_each(strip_entry_keys);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_entry_keys),
        _ => {}
    }
}

// =============================================================================
// Version 3: absence state and tenant clocks
// =============================================================================

const ABSENCE_YAML: &str = r#"
title: A
id: a-rule
logsource:
    category: test
detection:
    selection:
        Action: a
    condition: selection
---
title: B
id: b-rule
logsource:
    category: test
detection:
    selection:
        Action: b
    condition: selection
---
title: Missing
id: missing
correlation:
    type: temporal
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: 60s
    condition: a-rule and not b-rule
---
title: Silent
id: silent
correlation:
    type: temporal
    group-by: [User]
    timespan: 60s
    condition: not a-rule
"#;

fn action_event(action: &str, user: &str) -> serde_json::Value {
    json!({"Action": action, "User": user})
}

#[test]
fn a_v3_snapshot_round_trips_absence_state_and_clocks() {
    let mut engine = corr_engine(ABSENCE_YAML);
    process(&mut engine, action_event("a", "alice"), 1000);
    process(&mut engine, action_event("a", "bob"), 1010);

    let snapshot = engine.export_state();
    assert_eq!(snapshot.version, 3);
    assert!(
        snapshot
            .tenants
            .iter()
            .any(|tenant| tenant.clock == Some(1010)),
        "clock is exported"
    );

    let json = serde_json::to_string(&snapshot).unwrap();
    let restored: CorrelationSnapshot = serde_json::from_str(&json).unwrap();
    let mut engine2 = corr_engine(ABSENCE_YAML);
    assert!(engine2.import_state(restored));
    assert_eq!(engine2.absence_pending(), 4);

    let fired = engine2.advance_clock(None, 1071);
    let titles: Vec<&str> = fired.iter().map(|r| r.header.rule_title.as_str()).collect();
    assert_eq!(titles, ["Missing", "Silent", "Missing", "Silent"]);
}

#[test]
fn a_snapshot_without_absence_state_stays_version_two() {
    let mut engine = corr_engine(EVENT_COUNT_YAML);
    process(&mut engine, login_event("admin"), 1000);
    assert_eq!(engine.export_state().version, 2);
}

#[test]
fn a_kind_mismatch_drops_the_group_only() {
    let threshold_yaml = ABSENCE_YAML.replace(
        "condition: a-rule and not b-rule",
        "condition:\n        gte: 1",
    );
    let mut threshold = corr_engine(&threshold_yaml);
    process(&mut threshold, action_event("a", "alice"), 1000);
    process(&mut threshold, action_event("a", "bob"), 1010);
    let snapshot = threshold.export_state();
    assert_eq!(snapshot.window_entries(), 4);

    let mut absence = corr_engine(ABSENCE_YAML);
    let stats = absence.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 2, "the two threshold windows are dropped");
    assert_eq!(absence.state_count(), 2, "the two deadman windows remain");
}

#[test]
fn a_pending_obligation_survives_hot_reload_and_fires() {
    let mut engine = corr_engine(ABSENCE_YAML);
    process(&mut engine, action_event("a", "alice"), 1000);

    let snapshot = engine.export_state();
    let mut reloaded = corr_engine(ABSENCE_YAML);
    assert!(reloaded.import_state(snapshot));
    let fired = reloaded.advance_clock(None, 1061);
    assert_eq!(
        fired
            .iter()
            .filter(|r| r.header.rule_title == "Missing")
            .count(),
        1
    );
}

#[test]
fn a_v2_fixture_without_a_clock_imports_unchanged() {
    let mut engine = corr_engine(ABSENCE_YAML);
    let snapshot: CorrelationSnapshot = serde_json::from_str(
        r#"{"version":2,"tenants":[{"tenant":null,"windows":{"missing":[[["alice"],{"Absence":{"positive_hits":{"a-rule":[1000]},"obligations":[{"key":1000,"s_min":1000,"s_max":1000,"cancel_lo":940,"deadline":1060,"positives":1}]}}]]},"last_alert":{},"event_buffers":{},"event_ref_buffers":{}}]}"#,
    )
    .unwrap();
    let stats = engine.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 1);
    let fired = engine.advance_clock(None, 1061);
    assert_eq!(fired.len(), 1);
}

/// `ABSENCE_YAML` with windows longer than `max_future_skew`, so a deadline
/// for an event at the wall clock lies past the skew bound.
fn long_absence_yaml() -> String {
    ABSENCE_YAML.replace("timespan: 60s", "timespan: 2h")
}

fn reload(engine: &rsigma_eval::CorrelationEngine, yaml: &str) -> rsigma_eval::CorrelationEngine {
    let json = serde_json::to_string(&engine.export_state()).unwrap();
    let snapshot: CorrelationSnapshot = serde_json::from_str(&json).unwrap();
    let mut reloaded = corr_engine(yaml);
    assert!(reloaded.import_state(snapshot));
    reloaded
}

fn fired_titled(
    engine: &mut rsigma_eval::CorrelationEngine,
    title: &str,
    clock: i64,
) -> Vec<rsigma_eval::EvaluationResult> {
    engine
        .advance_clock(None, clock)
        .into_iter()
        .filter(|r| r.header.rule_title == title)
        .collect()
}

fn absence_deadline(result: &rsigma_eval::EvaluationResult) -> i64 {
    result
        .as_correlation()
        .and_then(|body| body.absence.as_ref())
        .expect("absence result")
        .deadline
}

#[test]
fn absence_obligation_survives_reload_with_long_timespan() {
    let yaml = long_absence_yaml();
    let now = chrono::Utc::now().timestamp();
    let mut engine = corr_engine(&yaml);
    process(&mut engine, action_event("a", "alice"), now);

    let mut reloaded = reload(&engine, &yaml);
    assert!(fired_titled(&mut reloaded, "Missing", now + 7200).is_empty());
    let fired = fired_titled(&mut reloaded, "Missing", now + 7201);
    assert_eq!(fired.len(), 1);
    assert_eq!(absence_deadline(&fired[0]), now + 7200);
}

#[test]
fn negated_hit_after_reload_cancels() {
    let yaml = long_absence_yaml();
    let now = chrono::Utc::now().timestamp();
    let mut engine = corr_engine(&yaml);
    process(&mut engine, action_event("a", "alice"), now);

    let mut reloaded = reload(&engine, &yaml);
    assert_eq!(reloaded.absence_pending(), 2);
    process(&mut reloaded, action_event("b", "alice"), now);
    assert!(fired_titled(&mut reloaded, "Missing", now + 7201).is_empty());
}

#[test]
fn deadman_survives_reload() {
    let yaml = long_absence_yaml();
    let now = chrono::Utc::now().timestamp();
    let mut engine = corr_engine(&yaml);
    process(&mut engine, action_event("a", "alice"), now);

    let mut reloaded = reload(&engine, &yaml);
    assert_eq!(reloaded.absence_pending(), 2);
    assert!(fired_titled(&mut reloaded, "Silent", now + 7200).is_empty());
    let fired = fired_titled(&mut reloaded, "Silent", now + 7201);
    assert_eq!(fired.len(), 1);
    assert_eq!(absence_deadline(&fired[0]), now + 7200);
}

#[test]
fn obligation_only_group_restores_and_fires() {
    let mut engine = corr_engine(ABSENCE_YAML);
    let snapshot: CorrelationSnapshot = serde_json::from_str(
        r#"{"version":3,"tenants":[{"tenant":null,"windows":{"missing":[[["alice"],{"Absence":{"obligations":[{"key":1000,"s_min":1000,"s_max":1000,"cancel_lo":940,"deadline":1060,"positives":1}]}}]]},"last_alert":{},"event_buffers":{},"event_ref_buffers":{}}]}"#,
    )
    .unwrap();
    let stats = engine.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 1);
    assert_eq!(stats.discarded_future, 0);
    assert_eq!(engine.absence_pending(), 1);
    assert_eq!(fired_titled(&mut engine, "Missing", 1061).len(), 1);
}

#[test]
fn a_restored_clock_ahead_of_the_wall_clock_is_clamped() {
    let mut engine = corr_engine(ABSENCE_YAML);
    let now = chrono::Utc::now().timestamp();
    let json = format!(
        r#"{{"version":3,"tenants":[{{"tenant":null,"windows":{{}},"last_alert":{{}},"event_buffers":{{}},"event_ref_buffers":{{}},"clock":{}}}]}}"#,
        now + 3600
    );
    let snapshot: CorrelationSnapshot = serde_json::from_str(&json).unwrap();
    assert!(engine.import_state(snapshot));
    let clock = engine.clock(None).expect("clock restored");
    assert!(clock <= chrono::Utc::now().timestamp(), "{clock}");
    assert!(clock >= now);
}

#[test]
fn obligation_anchored_past_the_skew_bound_is_dropped() {
    let mut engine = corr_engine(ABSENCE_YAML);
    let ahead = chrono::Utc::now().timestamp() + 3600;
    let json = format!(
        r#"{{"version":3,"tenants":[{{"tenant":null,"windows":{{"missing":[[["alice"],{{"Absence":{{"obligations":[{{"key":{ahead},"s_min":{ahead},"s_max":{ahead},"cancel_lo":{lo},"deadline":{hi},"positives":1}}]}}}}]]}},"last_alert":{{}},"event_buffers":{{}},"event_ref_buffers":{{}}}}]}}"#,
        lo = ahead - 60,
        hi = ahead + 60,
    );
    let snapshot: CorrelationSnapshot = serde_json::from_str(&json).unwrap();
    let stats = engine.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 0);
    assert_eq!(stats.discarded_future, 1);
    assert_eq!(engine.absence_pending(), 0);
}

const SUM_YAML: &str = r#"
title: Upload
id: upload
logsource:
    category: web
detection:
    selection:
        action: upload
    condition: selection
---
title: Large Upload
id: large-upload
correlation:
    type: value_sum
    rules: [upload]
    group-by: [User]
    timespan: 300s
    condition:
        field: bytes
        gte: 100
"#;

#[test]
fn snapshot_with_null_numeric_entry_restores_other_groups() {
    let snapshot: CorrelationSnapshot = serde_json::from_str(
        r#"{"version":2,"tenants":[{"tenant":null,"windows":{"large-upload":[
            [["alice"],{"NumericAgg":{"entries":[[1000,null],[1001,50.0]]}}],
            [["bob"],{"NumericAgg":{"entries":[[1000,60.0]]}}]
        ]},"last_alert":{},"event_buffers":{},"event_ref_buffers":{}}]}"#,
    )
    .unwrap();
    let mut engine = corr_engine(SUM_YAML);
    let stats = engine.import_state_detailed(snapshot).unwrap();
    assert_eq!(stats.restored, 2);

    let upload = |user: &str, bytes: i64| json!({"action": "upload", "User": user, "bytes": bytes});
    let sum = |result: &rsigma_eval::ProcessResult| {
        result
            .correlations()
            .next()
            .map(|r| r.as_correlation().unwrap().aggregated_value)
    };
    assert_eq!(
        sum(&process(&mut engine, upload("alice", 50), 1002)),
        Some(100.0)
    );
    assert_eq!(
        sum(&process(&mut engine, upload("bob", 40), 1002)),
        Some(100.0)
    );
}

// =========================================================================
// Version 4
// =========================================================================

const ABSENCE_V4_YAML: &str = r#"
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
id: missing
correlation:
    type: temporal
    rules: [a, b]
    group-by: [User]
    timespan: 60s
    condition: a and not b
rsigma.absence_max_lag: 10m
rsigma.absence_retract: 1h
"#;

fn extracted_engine(yaml: &str, config: CorrelationConfig) -> rsigma_eval::CorrelationEngine {
    let collection = parse_sigma_yaml(yaml).unwrap();
    let mut engine = rsigma_eval::CorrelationEngine::with_logsource_extractor(
        config,
        rsigma_eval::LogSourceExtractor::new(),
    );
    engine.add_collection(&collection).unwrap();
    engine
}

fn tick(engine: &mut rsigma_eval::CorrelationEngine, product: &str, ts: i64) {
    let value = json!({"product": product, "Action": "z", "User": "alice"});
    let event = JsonEvent::borrow(&value);
    engine.process_event_at(&event, ts);
}

#[test]
fn source_clocks_round_trip_and_untracked_sources_are_dropped() {
    let mut engine = extracted_engine(ABSENCE_V4_YAML, CorrelationConfig::default());
    tick(&mut engine, "beta", 50);
    let snapshot = engine.export_state();
    assert_eq!(snapshot.version, 4);
    let clocks = engine.source_clocks(None);
    assert_eq!(clocks.len(), 1);

    let mut restored = extracted_engine(ABSENCE_V4_YAML, CorrelationConfig::default());
    assert!(restored.import_state(snapshot));
    assert_eq!(restored.source_clocks(None), clocks);

    let without_lag = ABSENCE_V4_YAML.replace("rsigma.absence_max_lag: 10m\n", "");
    let mut untracked = extracted_engine(&without_lag, CorrelationConfig::default());
    let snapshot = engine.export_state();
    assert!(untracked.import_state(snapshot));
    assert!(untracked.source_clocks(None).is_empty());
}

#[test]
fn fired_records_and_held_obligations_round_trip() {
    let mut engine = extracted_engine(ABSENCE_V4_YAML, CorrelationConfig::default());
    tick(&mut engine, "beta", 50);
    tick(&mut engine, "alpha", 1_000);
    let a = json!({"Action": "a", "User": "alice"});
    engine.process_event_at(&JsonEvent::borrow(&a), 100);
    tick(&mut engine, "alpha", 1_601);
    let a = json!({"Action": "a", "User": "bob"});
    engine.process_event_at(&JsonEvent::borrow(&a), 100);

    let snapshot = engine.export_state();
    assert_eq!(snapshot.version, 4);
    let mut restored = extracted_engine(ABSENCE_V4_YAML, CorrelationConfig::default());
    assert!(restored.import_state(snapshot));

    let groups = restored.introspect().groups;
    let alice = groups
        .iter()
        .find(|g| g.group_key_display.contains("alice"))
        .and_then(|g| g.window.fired_records())
        .expect("alice keeps her fired record");
    assert_eq!(alice.len(), 1);
    let bob = groups
        .iter()
        .find(|g| g.group_key_display.contains("bob"))
        .expect("bob is restored");
    match &bob.window {
        rsigma_eval::WindowState::Absence { obligations, .. } => {
            assert_eq!(obligations.len(), 1);
            assert_eq!(obligations[0].held_from, Some(1_601));
        }
        other => panic!("unexpected state: {other:?}"),
    }
}

#[test]
fn api_maintenance_windows_survive_and_static_ones_do_not() {
    let mut engine = corr_engine(ABSENCE_V4_YAML);
    let mut api = rsigma_eval::MaintenanceWindow {
        id: "api".into(),
        tenant: None,
        rules: vec!["Missing".into()],
        group: Vec::new(),
        starts_at: Some(0),
        ends_at: Some(10),
        schedule: None,
        comment: None,
        created_by: None,
        origin: rsigma_eval::MaintenanceOrigin::Api,
    };
    engine.add_maintenance_window(api.clone()).unwrap();
    api.id = "static".into();
    api.origin = rsigma_eval::MaintenanceOrigin::Static;
    engine.add_maintenance_window(api).unwrap();

    let snapshot = engine.export_state();
    let mut restored = corr_engine(ABSENCE_V4_YAML);
    assert!(restored.import_state(snapshot));
    let ids: Vec<_> = restored
        .maintenance_windows()
        .into_iter()
        .map(|w| w.id)
        .collect();
    assert_eq!(ids, vec!["api".to_string()]);
}

#[test]
fn held_events_survive_and_release_in_order_after_import() {
    let config = CorrelationConfig {
        reorder_window: 100,
        ..CorrelationConfig::default()
    };
    // Only 10, 40, 70 in order form one session; applied as they arrive, 70
    // opens a session of its own.
    let yaml = r#"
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
    let mut engine = corr_engine_with_config(yaml, config.clone());
    for ts in [10, 70, 40] {
        let value = json!({"Action": "a", "User": "alice"});
        engine.process_event_at(&JsonEvent::borrow(&value), ts);
    }
    assert_eq!(engine.reorder_held(), 3);

    let snapshot = engine.export_state();
    assert_eq!(snapshot.version, 4);
    let exported = serde_json::to_value(&snapshot).unwrap();
    let mut restored = corr_engine_with_config(yaml, config);
    assert!(restored.import_state(snapshot));
    assert_eq!(restored.reorder_held(), 3);
    assert_eq!(
        serde_json::to_value(restored.export_state()).unwrap(),
        exported,
        "held events keep their arrival sequence"
    );
    let results = restored.advance_clock(None, 200);
    assert_eq!(results.correlations().count(), 1);
    assert_eq!(restored.reorder_held(), 0);
}

#[test]
fn a_snapshot_without_new_state_stays_three_or_two() {
    let mut plain = corr_engine(EVENT_COUNT_YAML);
    let value = json!({"EventType": "login", "User": "admin"});
    process(&mut plain, value, 1_000);
    assert_eq!(plain.export_state().version, 2);

    let mut absence = corr_engine(ABSENCE_V4_YAML);
    let value = json!({"Action": "a", "User": "alice"});
    process(&mut absence, value, 1_000);
    assert_eq!(absence.export_state().version, 3);
}

const CHAINED_ABSENCE_YAML: &str = r#"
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
title: C
id: c
logsource:
    product: gamma
detection:
    selection:
        Action: c
    condition: selection
---
title: Child
id: child
correlation:
    type: temporal
    rules: [b, c]
    group-by: [User]
    timespan: 60s
    condition: b and not c
rsigma.absence_retract: 1h
---
title: Parent
id: parent
correlation:
    type: temporal
    rules: [a, child]
    group-by: [User]
    timespan: 60s
    condition: a and not child
rsigma.absence_retract: 1h
"#;

#[test]
fn a_cancelled_by_child_record_survives_a_reload() {
    let mut engine = extracted_engine(CHAINED_ABSENCE_YAML, CorrelationConfig::default());
    let b = json!({"Action": "b", "User": "alice"});
    engine.process_event_at(&JsonEvent::borrow(&b), 50);
    let a = json!({"Action": "a", "User": "alice"});
    engine.process_event_at(&JsonEvent::borrow(&a), 100);
    tick(&mut engine, "alpha", 111);

    let snapshot = engine.export_state();
    let mut restored = extracted_engine(CHAINED_ABSENCE_YAML, CorrelationConfig::default());
    assert!(restored.import_state(snapshot));

    let c = json!({"Action": "c", "User": "alice"});
    restored.process_event_at(&JsonEvent::borrow(&c), 70);
    let results = restored.advance_clock(None, 161);
    assert!(
        results.iter().any(|r| r.header.rule_title == "Parent"),
        "the restored obligation fires after the reload"
    );
}
