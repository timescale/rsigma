//! Golden NDJSON snapshot tests for the unified `EvaluationResult` wire shape.
//!
//! These tests pin the exact byte-for-byte serialization of one detection
//! result and one correlation result. They guarantee:
//!
//! 1. Both kinds serialize to a single flat top-level JSON object.
//! 2. Detection lines carry `matched_fields` / `matched_selections` and no
//!    `correlation_type` field; correlation lines carry `correlation_type`
//!    and no `matched_fields` field. Downstream NDJSON consumers
//!    disambiguate by these fields.
//! 3. `skip_serializing_if` behavior and field set match what every
//!    existing sink (file, stdout, NATS) has always emitted.
//!
//! If a future refactor changes the wire shape, these tests fail loudly.
//! Updating them is intentional, never automatic.

use std::collections::HashMap;
use std::sync::Arc;

use rsigma_eval::{
    AbsenceDetail, AbsenceStatus, CorrelationBody, DetectionBody, EvaluationResult, EventRef,
    EventSource, FieldMatch, MatcherKind, ResultBody, RuleHeader,
};
use rsigma_parser::{CorrelationType, Level};

fn header(title: &str) -> RuleHeader {
    RuleHeader {
        rule_title: title.to_string(),
        rule_id: Some(format!("{title}-id")),
        tenant_id: None,
        level: Some(Level::High),
        tags: vec![
            "attack.execution".to_string(),
            "attack.t1059.001".to_string(),
        ],
        custom_attributes: Arc::new(HashMap::new()),
        enrichments: None,
        ruleset: None,
    }
}

#[test]
fn detection_golden_ndjson_line() {
    let result = EvaluationResult {
        header: header("Suspicious PowerShell Encoded Command"),
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection_image".to_string(), "selection_args".to_string()],
            matched_fields: vec![
                FieldMatch::new(
                    "Image",
                    serde_json::json!("C:\\Windows\\System32\\powershell.exe"),
                ),
                FieldMatch::new(
                    "CommandLine",
                    serde_json::json!("powershell -nop -w hidden -enc JAB..."),
                ),
            ],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Suspicious PowerShell Encoded Command","rule_id":"Suspicious PowerShell Encoded Command-id","level":"high","tags":["attack.execution","attack.t1059.001"],"matched_selections":["selection_image","selection_args"],"matched_fields":[{"field":"Image","value":"C:\\Windows\\System32\\powershell.exe"},{"field":"CommandLine","value":"powershell -nop -w hidden -enc JAB..."}]}"#;
    assert_eq!(
        actual, expected,
        "Detection NDJSON wire shape drift detected. If this change is intentional, update the golden string in this test and document it in the CHANGELOG."
    );

    // Downstream-disambiguation contract: a detection line carries
    // matched_fields and does NOT carry correlation_type.
    let parsed: serde_json::Value = serde_json::from_str(&actual).unwrap();
    assert!(parsed.get("matched_fields").is_some());
    assert!(parsed.get("correlation_type").is_none());
}

#[test]
fn ruleset_is_optional_on_the_wire() {
    let mut result = EvaluationResult {
        header: header("Whoami"),
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![FieldMatch::new("Image", serde_json::json!("whoami.exe"))],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };
    let without = serde_json::to_string(&result).unwrap();
    assert!(!without.contains("\"ruleset\""), "{without}");

    result.header.ruleset = Some(Arc::from("linux_edge"));
    let with = serde_json::to_string(&result).unwrap();
    assert!(with.contains("\"ruleset\":\"linux_edge\""), "{with}");
}

/// Wire-shape snapshot at `Summary`: enrichment fields appear after
/// `field`/`value`, the keyword entry has no `pattern`, and `None`
/// enrichment values are skipped.
#[test]
fn detection_summary_golden_ndjson_line() {
    let result = EvaluationResult {
        header: header("Suspicious PowerShell Encoded Command"),
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection_args".to_string(), "keywords".to_string()],
            matched_fields: vec![
                FieldMatch {
                    field: "CommandLine".to_string(),
                    value: serde_json::json!("powershell -nop -w hidden -enc JAB..."),
                    selection: Some("selection_args".to_string()),
                    matcher: Some(MatcherKind::Contains),
                    pattern: None,
                    case_sensitive: Some(false),
                    negated: false,
                },
                FieldMatch {
                    field: "keyword".to_string(),
                    value: serde_json::json!("powershell -nop -w hidden -enc JAB..."),
                    selection: Some("keywords".to_string()),
                    matcher: Some(MatcherKind::Keyword),
                    pattern: None,
                    case_sensitive: None,
                    negated: false,
                },
            ],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Suspicious PowerShell Encoded Command","rule_id":"Suspicious PowerShell Encoded Command-id","level":"high","tags":["attack.execution","attack.t1059.001"],"matched_selections":["selection_args","keywords"],"matched_fields":[{"field":"CommandLine","value":"powershell -nop -w hidden -enc JAB...","selection":"selection_args","matcher":"contains","case_sensitive":false},{"field":"keyword","value":"powershell -nop -w hidden -enc JAB...","selection":"keywords","matcher":"keyword"}]}"#;
    assert_eq!(
        actual, expected,
        "Summary detection wire shape drift. If intentional, update this golden and the CHANGELOG."
    );
}

/// Wire-shape snapshot at `Full`: same as `Summary` plus the `pattern` key,
/// and a negated entry emits `negated: true`.
#[test]
fn detection_full_golden_ndjson_line() {
    let result = EvaluationResult {
        header: header("Suspicious PowerShell Encoded Command"),
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection_args".to_string()],
            matched_fields: vec![
                FieldMatch {
                    field: "CommandLine".to_string(),
                    value: serde_json::json!("powershell -nop -w hidden -enc JAB..."),
                    selection: Some("selection_args".to_string()),
                    matcher: Some(MatcherKind::Contains),
                    pattern: Some("-enc".to_string()),
                    case_sensitive: Some(false),
                    negated: false,
                },
                FieldMatch {
                    field: "Image".to_string(),
                    value: serde_json::json!("C:\\Windows\\notepad.exe"),
                    selection: Some("selection_args".to_string()),
                    matcher: Some(MatcherKind::EndsWith),
                    pattern: Some("\\powershell.exe".to_string()),
                    case_sensitive: Some(false),
                    negated: true,
                },
            ],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Suspicious PowerShell Encoded Command","rule_id":"Suspicious PowerShell Encoded Command-id","level":"high","tags":["attack.execution","attack.t1059.001"],"matched_selections":["selection_args"],"matched_fields":[{"field":"CommandLine","value":"powershell -nop -w hidden -enc JAB...","selection":"selection_args","matcher":"contains","pattern":"-enc","case_sensitive":false},{"field":"Image","value":"C:\\Windows\\notepad.exe","selection":"selection_args","matcher":"endswith","pattern":"\\powershell.exe","case_sensitive":false,"negated":true}]}"#;
    assert_eq!(
        actual, expected,
        "Full detection wire shape drift. If intentional, update this golden and the CHANGELOG."
    );
}

#[test]
fn correlation_golden_ndjson_line() {
    let result = EvaluationResult {
        header: header("SSH brute force from single source"),
        body: ResultBody::Correlation(CorrelationBody {
            correlation_type: CorrelationType::EventCount,
            group_key: vec![
                ("SourceIP".to_string(), "203.0.113.4".to_string()),
                ("User".to_string(), "root".to_string()),
            ],
            aggregated_value: 73.0,
            timespan_secs: 300,
            events: None,
            event_refs: None,
            event_sources: None,
            absence: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"SSH brute force from single source","rule_id":"SSH brute force from single source-id","level":"high","tags":["attack.execution","attack.t1059.001"],"correlation_type":"event_count","group_key":[["SourceIP","203.0.113.4"],["User","root"]],"aggregated_value":73.0,"timespan_secs":300}"#;
    assert_eq!(
        actual, expected,
        "Correlation NDJSON wire shape drift detected. If this change is intentional, update the golden string in this test and document it in the CHANGELOG."
    );

    // Downstream-disambiguation contract: a correlation line carries
    // correlation_type and does NOT carry matched_fields.
    let parsed: serde_json::Value = serde_json::from_str(&actual).unwrap();
    assert!(parsed.get("correlation_type").is_some());
    assert!(parsed.get("matched_fields").is_none());
}

/// A correlation carrying retained events emits `events` and then
/// `event_sources`, one source per event, after the aggregate fields.
#[test]
fn correlation_with_events_golden_ndjson_line() {
    let result = EvaluationResult {
        header: header("Repeated brute force bursts"),
        body: ResultBody::Correlation(CorrelationBody {
            correlation_type: CorrelationType::EventCount,
            group_key: vec![("User".to_string(), "alice".to_string())],
            aggregated_value: 2.0,
            timespan_secs: 3600,
            events: Some(vec![
                serde_json::json!({"User": "alice", "action": "login_failed"}),
                serde_json::json!({"User": "alice", "action": "login_failed"}),
            ]),
            event_refs: None,
            event_sources: Some(vec![
                EventSource {
                    rule: Some("failed_login".to_string()),
                    via: Some("brute-burst".to_string()),
                },
                EventSource::default(),
            ]),
            absence: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Repeated brute force bursts","rule_id":"Repeated brute force bursts-id","level":"high","tags":["attack.execution","attack.t1059.001"],"correlation_type":"event_count","group_key":[["User","alice"]],"aggregated_value":2.0,"timespan_secs":3600,"events":[{"User":"alice","action":"login_failed"},{"User":"alice","action":"login_failed"}],"event_sources":[{"rule":"failed_login","via":"brute-burst"},{}]}"#;
    assert_eq!(
        actual, expected,
        "Correlation-with-events wire shape drift. If intentional, update this golden and the CHANGELOG."
    );
}

/// `tenant_id` is `None` by default and must be skipped from serialization.
#[test]
fn tenant_id_none_is_skipped() {
    let result = EvaluationResult {
        header: header("Untenanted"),
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };
    let json = serde_json::to_string(&result).unwrap();
    assert!(!json.contains("\"tenant_id\""), "{json}");
}

/// A tenanted result carries `tenant_id` directly after `rule_id`.
#[test]
fn tenant_id_golden_ndjson_line() {
    let mut h = header("Suspicious PowerShell Encoded Command");
    h.tenant_id = Some(rsigma_eval::TenantId::new("tenant-a").unwrap());
    let result = EvaluationResult {
        header: h,
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![FieldMatch::new(
                "CommandLine",
                serde_json::json!("powershell -enc ..."),
            )],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Suspicious PowerShell Encoded Command","rule_id":"Suspicious PowerShell Encoded Command-id","tenant_id":"tenant-a","level":"high","tags":["attack.execution","attack.t1059.001"],"matched_selections":["selection"],"matched_fields":[{"field":"CommandLine","value":"powershell -enc ..."}]}"#;
    assert_eq!(
        actual, expected,
        "Tenant wire shape drift. If this change is intentional, update this golden."
    );
}

/// `enrichments` is `None` by default and must be skipped from serialization.
#[test]
fn enrichments_none_is_skipped() {
    let result = EvaluationResult {
        header: header("Detection With No Enrichments"),
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };
    let json = serde_json::to_string(&result).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(
        parsed.get("enrichments").is_none(),
        "enrichments key must be omitted when None"
    );
}

/// When a downstream consumer populates the map, the field is emitted at
/// the top level (flattened from `RuleHeader`).
#[test]
fn enrichments_some_serializes_at_top_level() {
    let mut enrichments = serde_json::Map::new();
    enrichments.insert(
        "asset_info".to_string(),
        serde_json::json!({"hostname": "dc01", "owner": "IT-Ops"}),
    );
    enrichments.insert(
        "runbook_url".to_string(),
        serde_json::json!("https://wiki.internal/runbooks/abc123"),
    );

    let mut h = header("Detection With Enrichments");
    h.enrichments = Some(enrichments);
    let result = EvaluationResult {
        header: h,
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };
    let json = serde_json::to_string(&result).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    let enr = parsed.get("enrichments").expect("enrichments at top level");
    assert_eq!(enr["asset_info"]["hostname"], "dc01");
    assert_eq!(
        enr["runbook_url"].as_str(),
        Some("https://wiki.internal/runbooks/abc123")
    );
}

/// With a non-empty `custom_attributes` map, the field flattens from
/// `RuleHeader` and is emitted between the rule-header fields and the
/// kind-specific body fields rather than at the end of the line.
///
/// JSON objects are unordered per spec, so compliant consumers do not
/// care; this test pins the actual byte ordering so any future change
/// is intentional, never silent.
#[test]
fn detection_with_custom_attributes_emits_after_tags_before_body() {
    let mut custom = HashMap::new();
    custom.insert("severity_score".to_string(), serde_json::json!(42));

    let mut h = header("Detection With Custom Attributes");
    h.custom_attributes = Arc::new(custom);

    let result = EvaluationResult {
        header: h,
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![FieldMatch::new("EventID", serde_json::json!(1))],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Detection With Custom Attributes","rule_id":"Detection With Custom Attributes-id","level":"high","tags":["attack.execution","attack.t1059.001"],"custom_attributes":{"severity_score":42},"matched_selections":["selection"],"matched_fields":[{"field":"EventID","value":1}]}"#;
    assert_eq!(
        actual, expected,
        "Custom-attributes detection ordering drift. If intentional, update this test."
    );
}

/// An absence correlation result carries `absence` after the event fields,
/// with the missing rules, the interval start, and the deadline.
#[test]
fn absence_golden_ndjson_line() {
    let result = EvaluationResult {
        header: header("Login without MFA"),
        body: ResultBody::Correlation(CorrelationBody {
            correlation_type: CorrelationType::TemporalOrdered,
            group_key: vec![("user.name".to_string(), "alice".to_string())],
            aggregated_value: 1.0,
            timespan_secs: 300,
            events: None,
            event_refs: Some(vec![EventRef {
                timestamp: 1_735_689_600,
                id: None,
            }]),
            event_sources: Some(vec![EventSource {
                rule: Some("login_success".to_string()),
                via: None,
            }]),
            absence: Some(AbsenceDetail {
                missing: vec!["mfa_success".to_string()],
                window_start: 1_735_689_600,
                deadline: 1_735_689_900,
                status: None,
            }),
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Login without MFA","rule_id":"Login without MFA-id","level":"high","tags":["attack.execution","attack.t1059.001"],"correlation_type":"temporal_ordered","group_key":[["user.name","alice"]],"aggregated_value":1.0,"timespan_secs":300,"event_refs":[{"timestamp":1735689600}],"event_sources":[{"rule":"login_success"}],"absence":{"missing":["mfa_success"],"window_start":1735689600,"deadline":1735689900}}"#;
    assert_eq!(
        actual, expected,
        "Absence wire shape drift. If this change is intentional, update this golden and the CHANGELOG."
    );
}

/// A retraction carries the absence status and zero aggregate, with the late
/// event as its only evidence.
#[test]
fn absence_retracted_golden_ndjson_line() {
    let result = EvaluationResult {
        header: header("Login without MFA"),
        body: ResultBody::Correlation(CorrelationBody {
            correlation_type: CorrelationType::TemporalOrdered,
            group_key: vec![("user.name".to_string(), "alice".to_string())],
            aggregated_value: 0.0,
            timespan_secs: 300,
            events: None,
            event_refs: Some(vec![EventRef {
                timestamp: 1_735_689_650,
                id: None,
            }]),
            event_sources: Some(vec![EventSource {
                rule: Some("mfa_success".to_string()),
                via: None,
            }]),
            absence: Some(AbsenceDetail {
                missing: vec!["mfa_success".to_string()],
                window_start: 1_735_689_600,
                deadline: 1_735_689_900,
                status: Some(AbsenceStatus::Retracted),
            }),
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    };

    let actual = serde_json::to_string(&result).unwrap();
    let expected = r#"{"rule_title":"Login without MFA","rule_id":"Login without MFA-id","level":"high","tags":["attack.execution","attack.t1059.001"],"correlation_type":"temporal_ordered","group_key":[["user.name","alice"]],"aggregated_value":0.0,"timespan_secs":300,"event_refs":[{"timestamp":1735689650}],"event_sources":[{"rule":"mfa_success"}],"absence":{"missing":["mfa_success"],"window_start":1735689600,"deadline":1735689900,"status":"retracted"}}"#;
    assert_eq!(
        actual, expected,
        "Retracted absence wire shape drift. If this change is intentional, update this golden."
    );
}
