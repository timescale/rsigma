//! Golden wire-shape tests for the alert pipeline's dedup summary records.
//!
//! These pin the NDJSON shape of the `repeat` and `resolved` records so a
//! downstream consumer's parser cannot be broken by an accidental field
//! rename or reordering.

use std::collections::HashMap;
use std::sync::Arc;

use rsigma_eval::{
    AbsenceDetail, AbsenceStatus, CorrelationBody, DetectionBody, EvaluationResult, FieldMatch,
    ResultBody, RuleHeader,
};
use rsigma_parser::{CorrelationType, Level};
use rsigma_runtime::{AlertPipelineState, NoopMetrics, parse_alert_pipeline_config};

fn detection() -> EvaluationResult {
    EvaluationResult {
        header: RuleHeader {
            rule_title: "Malware execution".to_string(),
            rule_id: Some("rule-1".to_string()),
            tenant_id: None,
            level: Some(Level::High),
            tags: vec!["attack.t1059".to_string()],
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![FieldMatch::new(
                "CommandLine",
                serde_json::json!("malware.exe"),
            )],
            event: Some(serde_json::json!({"CommandLine": "malware.exe"})),
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

#[test]
fn dedup_repeat_and_resolved_wire_shape() {
    let pipeline = parse_alert_pipeline_config(
        "dedup:\n  fingerprint: [rule, match.CommandLine]\n  repeat_interval: 10s\n  resolve_timeout: 30s\n",
    )
    .unwrap();
    let mut st = AlertPipelineState::default();
    let m = NoopMetrics;

    // First fire opens the alert; a second fire folds in.
    let _ = pipeline.process(vec![detection()], &mut st, 1000, &m);
    let _ = pipeline.process(vec![detection()], &mut st, 1005, &m);

    // Expected wire shape, compared as a parsed value so the assertion is
    // robust to JSON object key ordering (serde_json's `preserve_order`
    // feature flips map order under feature unification). The fingerprint is a
    // deterministic SHA-256 display id, so it is pinned exactly.
    let expected = |state: &str| {
        serde_json::json!({
            "rule_title": "Malware execution",
            "rule_id": "rule-1",
            "level": "high",
            "tags": ["attack.t1059"],
            "enrichments": {
                "dedup_state": state,
                "dedup_fingerprint": "5ba0a3578eb33b46c5884eef27001ebb",
                "dedup_fire_count": 2,
                "dedup_first_seen": 1000,
                "dedup_last_seen": 1005,
                "dedup_fields": {"rule": "rule-1", "match.CommandLine": "malware.exe"}
            },
            "matched_selections": ["selection"],
            "matched_fields": [{"field": "CommandLine", "value": "malware.exe"}]
        })
    };

    // A repeat re-emit is due at +11s with two fires accumulated.
    let repeat = pipeline.tick(&mut st, 1011, &m).dedup_lines;
    assert_eq!(repeat.len(), 1);
    let repeat_value = repeat[0].clone();
    assert_eq!(repeat_value, expected("repeat"));
    // The raw event payload is stripped from the summary record.
    assert!(repeat_value.get("event").is_none());

    // After resolve_timeout of no fires, the alert resolves and evicts.
    let resolved = pipeline.tick(&mut st, 1040, &m).dedup_lines;
    assert_eq!(resolved.len(), 1);
    let resolved_value = resolved[0].clone();
    assert_eq!(resolved_value, expected("resolved"));
    assert!(st.dedup.is_empty());
}

#[test]
fn incident_wire_shape() {
    let pipeline = parse_alert_pipeline_config(
        "group:\n  by: [match.CommandLine]\n  group_wait: 0s\n  resolve_timeout: 1h\n",
    )
    .unwrap();
    let mut st = AlertPipelineState::default();
    let m = NoopMetrics;

    let _ = pipeline.process(vec![detection()], &mut st, 1000, &m);
    let out = pipeline.tick(&mut st, 1000, &m);
    assert_eq!(out.incidents.len(), 1);
    let json = serde_json::to_string(&out.incidents[0]).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "incident_id": "6112491905cfd189ee15d93938676ee0",
            "state": "open",
            "trigger": "group_wait",
            "first_seen": 1000,
            "last_seen": 1000,
            "max_level": "high",
            "result_count": 1,
            "rule_counts": {"rule-1": 1},
            "group_by": {"match.CommandLine": "malware.exe"},
            "refs": [{"rule": "rule-1", "level": "high"}]
        })
    );
}

fn tenanted_detection() -> EvaluationResult {
    let mut d = detection();
    d.header.tenant_id = Some(rsigma_eval::TenantId::new("tenant-a").unwrap());
    d
}

#[test]
fn tenanted_incident_wire_shape() {
    let pipeline = parse_alert_pipeline_config(
        "group:\n  by: [match.CommandLine]\n  group_wait: 0s\n  resolve_timeout: 1h\n",
    )
    .unwrap();
    let mut st = AlertPipelineState::default();
    let m = NoopMetrics;

    let _ = pipeline.process(vec![tenanted_detection()], &mut st, 1000, &m);
    let out = pipeline.tick(&mut st, 1000, &m);
    assert_eq!(out.incidents.len(), 1);
    let json = serde_json::to_string(&out.incidents[0]).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "incident_id": "24a6ab2de82e2bfd560f927cc716a445",
            "tenant_id": "tenant-a",
            "state": "open",
            "trigger": "group_wait",
            "first_seen": 1000,
            "last_seen": 1000,
            "max_level": "high",
            "result_count": 1,
            "rule_counts": {"rule-1": 1},
            "group_by": {"match.CommandLine": "malware.exe"},
            "refs": [{"rule": "rule-1", "level": "high"}]
        })
    );
}

fn absence(status: Option<AbsenceStatus>) -> EvaluationResult {
    EvaluationResult {
        header: RuleHeader {
            rule_title: "Login without MFA".to_string(),
            rule_id: Some("login-without-mfa".to_string()),
            tenant_id: None,
            level: Some(Level::High),
            tags: Vec::new(),
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Correlation(CorrelationBody {
            correlation_type: CorrelationType::TemporalOrdered,
            group_key: vec![("User".to_string(), "alice".to_string())],
            aggregated_value: 0.0,
            timespan_secs: 60,
            events: None,
            event_refs: None,
            event_sources: None,
            absence: Some(AbsenceDetail {
                missing: vec!["mfa".to_string()],
                window_start: 100,
                deadline: 160,
                status,
            }),
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

/// The fired alert is enriched and its retraction is not: resolution follows
/// the absence key, not the fingerprint.
#[test]
fn a_dedup_summary_resolved_by_retraction_carries_the_reason() {
    let pipeline = parse_alert_pipeline_config(
        "dedup:\n  fingerprint: [rule, enrichment.geo.country]\n  resolve_timeout: 1h\n",
    )
    .unwrap();
    let mut st = AlertPipelineState::default();
    let m = NoopMetrics;
    let mut fired = absence(None);
    fired.header.enrichments = Some(
        serde_json::json!({"geo": {"country": "NL"}})
            .as_object()
            .unwrap()
            .clone(),
    );
    let _ = pipeline.process(vec![fired], &mut st, 1_000, &m);
    let kept = pipeline.process(
        vec![absence(Some(AbsenceStatus::Retracted))],
        &mut st,
        1_010,
        &m,
    );
    assert_eq!(kept.len(), 1);
    let resolved = st.take_resolved();
    assert_eq!(resolved.dedup_lines.len(), 1);
    assert_eq!(
        resolved.dedup_lines[0],
        serde_json::json!({
            "rule_title": "Login without MFA",
            "rule_id": "login-without-mfa",
            "level": "high",
            "tags": [],
            "enrichments": {
                "geo": {"country": "NL"},
                "dedup_state": "resolved",
                "dedup_resolved_by": "retraction",
                "dedup_fingerprint": "caa2819c7a21c506cde4aebd2ca1854d",
                "dedup_fire_count": 1,
                "dedup_first_seen": 1000,
                "dedup_last_seen": 1000,
                "dedup_fields": {"rule": "login-without-mfa", "enrichment.geo.country": "NL"}
            },
            "correlation_type": "temporal_ordered",
            "group_key": [["User", "alice"]],
            "aggregated_value": 0.0,
            "timespan_secs": 60,
            "absence": {"missing": ["mfa"], "window_start": 100, "deadline": 160}
        })
    );
    assert!(st.dedup.is_empty());
}

#[test]
fn a_retracted_incident_reports_its_withdrawn_contribution() {
    let pipeline = parse_alert_pipeline_config(
        "dedup:\n  fingerprint: [rule]\n  resolve_timeout: 1h\ngroup:\n  by: [rule]\n  group_wait: 0s\n  group_interval: 0s\n",
    )
    .unwrap();
    let mut st = AlertPipelineState::default();
    let m = NoopMetrics;
    let _ = pipeline.process(vec![absence(None)], &mut st, 1_000, &m);
    let _ = pipeline.process(
        vec![absence(Some(AbsenceStatus::Retracted))],
        &mut st,
        1_010,
        &m,
    );
    let resolved = st.take_resolved();
    assert_eq!(resolved.incidents.len(), 1);
    let value = serde_json::to_value(&resolved.incidents[0]).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "incident_id": "b275d1bee8fb677bc4f88fce5101ba0b",
            "state": "resolved",
            "trigger": "retracted",
            "first_seen": 1000,
            "last_seen": 1000,
            "result_count": 0,
            "retracted_count": 1,
            "rule_counts": {},
            "group_by": {"rule": "login-without-mfa"},
            "refs": []
        })
    );
}
