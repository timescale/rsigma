use super::*;
use crate::event::JsonEvent;
use rsigma_ir::encoding::{base64_offset_patterns, windash_variants};
use rsigma_ir::{IrPattern, IrPatternPart};
use rsigma_parser::{FieldSpec, Modifier, SigmaString, SigmaValue};
use serde_json::json;

/// Windash variants of a plain value.
fn expand_windash(input: &str) -> Result<Vec<String>> {
    let pattern = IrPattern {
        parts: vec![IrPatternPart::Literal(input.to_string())],
    };
    Ok(windash_variants(&pattern)?
        .into_iter()
        .filter_map(|p| p.as_plain())
        .collect())
}

fn make_field_spec(name: &str, modifiers: &[Modifier]) -> FieldSpec {
    FieldSpec::new(Some(name.to_string()), modifiers.to_vec())
}

fn make_item(name: &str, modifiers: &[Modifier], values: Vec<SigmaValue>) -> DetectionItem {
    DetectionItem {
        field: make_field_spec(name, modifiers),
        values,
    }
}

#[test]
fn test_compile_exact_match() {
    let item = make_item(
        "CommandLine",
        &[],
        vec![SigmaValue::String(SigmaString::new("whoami"))],
    );
    let compiled = compile_detection_item(&item).unwrap();
    assert_eq!(compiled.field, Some("CommandLine".into()));

    let ev = json!({"CommandLine": "whoami"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"CommandLine": "WHOAMI"});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(eval_detection_item(&compiled, &event2)); // case-insensitive
}

#[test]
fn test_compile_contains() {
    let item = make_item(
        "CommandLine",
        &[Modifier::Contains],
        vec![SigmaValue::String(SigmaString::new("whoami"))],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"CommandLine": "cmd /c whoami /all"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"CommandLine": "ipconfig"});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(!eval_detection_item(&compiled, &event2));
}

#[test]
fn test_compile_endswith() {
    let item = make_item(
        "Image",
        &[Modifier::EndsWith],
        vec![SigmaValue::String(SigmaString::new(".exe"))],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"Image": "C:\\Windows\\cmd.exe"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"Image": "C:\\Windows\\cmd.bat"});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(!eval_detection_item(&compiled, &event2));
}

#[test]
fn test_compile_contains_all() {
    let item = make_item(
        "CommandLine",
        &[Modifier::Contains, Modifier::All],
        vec![
            SigmaValue::String(SigmaString::new("net")),
            SigmaValue::String(SigmaString::new("user")),
        ],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"CommandLine": "net user admin"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"CommandLine": "net localgroup"});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(!eval_detection_item(&compiled, &event2)); // missing "user"
}

#[test]
fn test_all_modifier_single_value_is_redundant() {
    let item = make_item(
        "CommandLine",
        &[Modifier::Contains, Modifier::All],
        vec![SigmaValue::String(SigmaString::new("net"))],
    );
    let compiled = compile_detection_item(&item).unwrap();
    let matching = json!({"CommandLine": "net user"});
    assert!(eval_detection_item(
        &compiled,
        &JsonEvent::borrow(&matching)
    ));
    let non_matching = json!({"CommandLine": "whoami"});
    assert!(!eval_detection_item(
        &compiled,
        &JsonEvent::borrow(&non_matching)
    ));
}

#[test]
fn test_all_modifier_empty_values_rejected() {
    let item = make_item("CommandLine", &[Modifier::Contains, Modifier::All], vec![]);
    let result = compile_detection_item(&item);
    assert!(result.is_err());
}

#[test]
fn test_all_modifier_multiple_values_accepted() {
    // Two values with |all is valid
    let item = make_item(
        "CommandLine",
        &[Modifier::Contains, Modifier::All],
        vec![
            SigmaValue::String(SigmaString::new("net")),
            SigmaValue::String(SigmaString::new("user")),
        ],
    );
    assert!(compile_detection_item(&item).is_ok());
}

#[test]
fn test_compile_regex() {
    let item = make_item(
        "CommandLine",
        &[Modifier::Re],
        vec![SigmaValue::String(SigmaString::from_raw(r"cmd\.exe.*/c"))],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"CommandLine": "cmd.exe /c whoami"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));
}

#[test]
fn test_regex_case_sensitive_by_default() {
    // Sigma spec: "|re" is case-sensitive by default
    let item = make_item(
        "User",
        &[Modifier::Re],
        vec![SigmaValue::String(SigmaString::from_raw("Admin"))],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev_match = json!({"User": "Admin"});
    assert!(eval_detection_item(
        &compiled,
        &JsonEvent::borrow(&ev_match)
    ));

    let ev_no_match = json!({"User": "admin"});
    assert!(!eval_detection_item(
        &compiled,
        &JsonEvent::borrow(&ev_no_match)
    ));
}

#[test]
fn test_regex_case_insensitive_with_i_modifier() {
    // |re|i enables case-insensitive matching
    let item = make_item(
        "User",
        &[Modifier::Re, Modifier::IgnoreCase],
        vec![SigmaValue::String(SigmaString::from_raw("Admin"))],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev_exact = json!({"User": "Admin"});
    assert!(eval_detection_item(
        &compiled,
        &JsonEvent::borrow(&ev_exact)
    ));

    let ev_lower = json!({"User": "admin"});
    assert!(eval_detection_item(
        &compiled,
        &JsonEvent::borrow(&ev_lower)
    ));
}

#[test]
fn test_compile_cidr() {
    let item = make_item(
        "SourceIP",
        &[Modifier::Cidr],
        vec![SigmaValue::String(SigmaString::new("10.0.0.0/8"))],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"SourceIP": "10.1.2.3"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"SourceIP": "192.168.1.1"});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(!eval_detection_item(&compiled, &event2));
}

#[test]
fn test_compile_exists() {
    let item = make_item(
        "SomeField",
        &[Modifier::Exists],
        vec![SigmaValue::Bool(true)],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"SomeField": "value"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"OtherField": "value"});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(!eval_detection_item(&compiled, &event2));
}

#[test]
fn test_compile_wildcard() {
    let item = make_item(
        "Image",
        &[],
        vec![SigmaValue::String(SigmaString::new(r"*\cmd.exe"))],
    );
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"Image": "C:\\Windows\\System32\\cmd.exe"});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"Image": "C:\\Windows\\powershell.exe"});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(!eval_detection_item(&compiled, &event2));
}

fn wildcard_item_matches(modifiers: &[Modifier], value: &str, field_value: &str) -> bool {
    let item = make_item(
        "F",
        modifiers,
        vec![SigmaValue::String(SigmaString::new(value))],
    );
    let compiled = compile_detection_item(&item).unwrap();
    let ev = json!({ "F": field_value });
    eval_detection_item(&compiled, &JsonEvent::borrow(&ev))
}

#[test]
fn test_startswith_wildcard_anchors_at_start_only() {
    let m = &[Modifier::StartsWith];
    assert!(wildcard_item_matches(m, "a?c", "abc"));
    assert!(wildcard_item_matches(m, "a?c", "abcdef"));
    assert!(!wildcard_item_matches(m, "a?c", "xabc"));
}

#[test]
fn test_endswith_wildcard_anchors_at_end_only() {
    let m = &[Modifier::EndsWith];
    assert!(wildcard_item_matches(m, "a?c", "abc"));
    assert!(wildcard_item_matches(m, "a?c", "xyzabc"));
    assert!(!wildcard_item_matches(m, "a?c", "abcx"));
}

#[test]
fn test_wildcards_match_newlines() {
    assert!(wildcard_item_matches(&[], "a*c", "a\nb\nc"));
    assert!(wildcard_item_matches(&[], "a?c", "a\nc"));
    assert!(wildcard_item_matches(
        &[Modifier::Contains],
        "a*c",
        "x\na\n\nc"
    ));
    assert!(wildcard_item_matches(&[Modifier::Cased], "a*c", "a\nc"));
}

#[test]
fn test_compile_numeric_comparison() {
    let item = make_item("EventID", &[Modifier::Gte], vec![SigmaValue::Integer(4688)]);
    let compiled = compile_detection_item(&item).unwrap();

    let ev = json!({"EventID": 4688});
    let event = JsonEvent::borrow(&ev);
    assert!(eval_detection_item(&compiled, &event));

    let ev2 = json!({"EventID": 1000});
    let event2 = JsonEvent::borrow(&ev2);
    assert!(!eval_detection_item(&compiled, &event2));
}

#[test]
fn test_windash_expansion() {
    // Two dashes → 5^2 = 25 variants
    let variants = expand_windash("-param -value").unwrap();
    assert_eq!(variants.len(), 25);
    // Original and slash variants
    assert!(variants.contains(&"-param -value".to_string()));
    assert!(variants.contains(&"/param -value".to_string()));
    assert!(variants.contains(&"-param /value".to_string()));
    assert!(variants.contains(&"/param /value".to_string()));
    // En dash (U+2013)
    assert!(variants.contains(&"\u{2013}param \u{2013}value".to_string()));
    // Em dash (U+2014)
    assert!(variants.contains(&"\u{2014}param \u{2014}value".to_string()));
    // Horizontal bar (U+2015)
    assert!(variants.contains(&"\u{2015}param \u{2015}value".to_string()));
    // Mixed: slash + en dash
    assert!(variants.contains(&"/param \u{2013}value".to_string()));
}

#[test]
fn test_windash_no_dash() {
    let variants = expand_windash("nodash").unwrap();
    assert_eq!(variants.len(), 1);
    assert_eq!(variants[0], "nodash");
}

#[test]
fn test_windash_single_dash() {
    // One dash → 5 variants
    let variants = expand_windash("-v").unwrap();
    assert_eq!(variants.len(), 5);
    assert!(variants.contains(&"-v".to_string()));
    assert!(variants.contains(&"/v".to_string()));
    assert!(variants.contains(&"\u{2013}v".to_string()));
    assert!(variants.contains(&"\u{2014}v".to_string()));
    assert!(variants.contains(&"\u{2015}v".to_string()));
}

#[test]
fn test_windash_expands_every_dash_character_in_the_value() {
    for input in ["/f", "\u{2013}f", "\u{2014}f", "\u{2015}f"] {
        let variants = expand_windash(input).unwrap();
        assert_eq!(variants.len(), 5, "{input:?}");
        assert!(variants.contains(&"-f".to_string()), "{input:?}");
        assert!(variants.contains(&"/f".to_string()), "{input:?}");
    }
    assert_eq!(expand_windash("a/b-c").unwrap().len(), 25);
}

#[test]
fn test_windash_keeps_wildcards() {
    let pattern = IrPattern {
        parts: vec![
            IrPatternPart::Literal("dir".into()),
            IrPatternPart::WildcardMulti,
            IrPatternPart::Literal("-s".into()),
        ],
    };
    let variants = windash_variants(&pattern).unwrap();
    assert_eq!(variants.len(), 5);
    for v in &variants {
        assert_eq!(v.parts[1], IrPatternPart::WildcardMulti);
    }
    assert!(wildcard_item_matches(
        &[Modifier::Contains, Modifier::WindAsh],
        "dir*-s",
        "cmd /c dir C:\\ /s"
    ));
    assert!(!wildcard_item_matches(
        &[Modifier::Contains, Modifier::WindAsh],
        "dir*-s",
        "cmd /c dir* -x"
    ));
}

#[test]
fn test_windash_rejects_too_many_positions() {
    assert_eq!(expand_windash("a/b/c/d").unwrap().len(), 125);
    assert!(expand_windash("a/b/c/d/e/f/g/h/i/j").is_err());
}

#[test]
fn test_base64_offset_patterns() {
    // Reference values from pySigma's base64offset modifier.
    let cases: &[(&[u8], [&str; 3])] = &[
        (b"Test", ["VGVzd", "Rlc3", "UZXN0"]),
        (b"ab", ["YW", "Fi", "hY"]),
        (b"abc", ["YWJj", "FiY", "hYm"]),
        (b"abcd", ["YWJjZ", "FiY2", "hYmNk"]),
        (b"/bin/sh", ["L2Jpbi9za", "9iaW4vc2", "vYmluL3No"]),
        (
            b"powershell -enc",
            [
                "cG93ZXJzaGVsbCAtZW5j",
                "Bvd2Vyc2hlbGwgLWVuY",
                "wb3dlcnNoZWxsIC1lbm",
            ],
        ),
        (b"p\0i\0n\0g\0", ["cABpAG4AZw", "AAaQBuAGcA", "wAGkAbgBnA"]),
    ];
    for (value, expected) in cases {
        assert_eq!(base64_offset_patterns(value), expected, "{value:?}");
    }
}

#[test]
fn test_eval_condition_and() {
    let items_sel = vec![make_item(
        "CommandLine",
        &[Modifier::Contains],
        vec![SigmaValue::String(SigmaString::new("whoami"))],
    )];
    let items_filter = vec![make_item(
        "User",
        &[],
        vec![SigmaValue::String(SigmaString::new("SYSTEM"))],
    )];

    let mut detections = HashMap::new();
    detections.insert(
        "selection".into(),
        compile_detection(&Detection::AllOf(items_sel)).unwrap(),
    );
    detections.insert(
        "filter".into(),
        compile_detection(&Detection::AllOf(items_filter)).unwrap(),
    );

    let cond = ConditionExpr::And(vec![
        ConditionExpr::Identifier("selection".into()),
        ConditionExpr::Not(Box::new(ConditionExpr::Identifier("filter".into()))),
    ]);

    let ev = json!({"CommandLine": "whoami", "User": "admin"});
    let event = JsonEvent::borrow(&ev);
    let mut matched = Vec::new();
    assert!(eval_condition(&cond, &detections, &event, &mut matched));

    let ev2 = json!({"CommandLine": "whoami", "User": "SYSTEM"});
    let event2 = JsonEvent::borrow(&ev2);
    let mut matched2 = Vec::new();
    assert!(!eval_condition(&cond, &detections, &event2, &mut matched2));
}

#[test]
fn boolean_condition_pass_agrees_with_detail_pass() {
    use rsigma_parser::SelectorPattern;

    let mut detections = HashMap::new();
    for (name, field, value) in [
        ("selection_a", "a", "one"),
        ("selection_b", "b", "two"),
        ("filter", "blocked", "yes"),
    ] {
        detections.insert(
            name.to_string(),
            compile_detection(&Detection::AllOf(vec![make_item(
                field,
                &[],
                vec![SigmaValue::String(SigmaString::new(value))],
            )]))
            .unwrap(),
        );
    }

    let selector = |quantifier| ConditionExpr::Selector {
        quantifier,
        pattern: SelectorPattern::Pattern("selection_*".to_string()),
    };
    let conditions = [
        selector(Quantifier::Any),
        selector(Quantifier::All),
        selector(Quantifier::Count(std::num::NonZeroU64::new(2).unwrap())),
        selector(Quantifier::Count(std::num::NonZeroU64::new(3).unwrap())),
        ConditionExpr::Not(Box::new(selector(Quantifier::Any))),
    ];
    let events = [
        json!({}),
        json!({"a": "one"}),
        json!({"a": "one", "b": "two"}),
        json!({"a": "no", "b": "two", "blocked": "yes"}),
    ];

    for condition in &conditions {
        for value in &events {
            let event = JsonEvent::borrow(value);
            let fast = eval_condition_matches_with_bloom(
                condition,
                &detections,
                &event,
                &crate::engine::bloom_index::NoBloom,
                &EvalCx::new(crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET),
            )
            .is_match();
            let detailed = eval_condition(condition, &detections, &event, &mut Vec::new());
            assert_eq!(fast, detailed, "condition={condition:?}, event={value}");
        }
    }
}

#[test]
fn test_compile_expand_modifier() {
    let items = vec![make_item(
        "path",
        &[Modifier::Expand],
        vec![SigmaValue::String(SigmaString::new(
            "C:\\Users\\\\%username%\\Downloads",
        ))],
    )];
    let detection = compile_detection(&Detection::AllOf(items)).unwrap();

    let mut detections = HashMap::new();
    detections.insert("selection".into(), detection);

    let cond = ConditionExpr::Identifier("selection".into());

    // Match: field matches after placeholder resolution
    let ev = json!({
        "path": "C:\\Users\\admin\\Downloads",
        "username": "admin"
    });
    let event = JsonEvent::borrow(&ev);
    let mut matched = Vec::new();
    assert!(eval_condition(&cond, &detections, &event, &mut matched));

    // No match: different user
    let ev2 = json!({
        "path": "C:\\Users\\admin\\Downloads",
        "username": "guest"
    });
    let event2 = JsonEvent::borrow(&ev2);
    let mut matched2 = Vec::new();
    assert!(!eval_condition(&cond, &detections, &event2, &mut matched2));
}

#[test]
fn test_compile_timestamp_hour_modifier() {
    let items = vec![make_item(
        "timestamp",
        &[Modifier::Hour],
        vec![SigmaValue::Integer(3)],
    )];
    let detection = compile_detection(&Detection::AllOf(items)).unwrap();

    let mut detections = HashMap::new();
    detections.insert("selection".into(), detection);

    let cond = ConditionExpr::Identifier("selection".into());

    // Match: timestamp at 03:xx UTC
    let ev = json!({"timestamp": "2024-07-10T03:30:00Z"});
    let event = JsonEvent::borrow(&ev);
    let mut matched = Vec::new();
    assert!(eval_condition(&cond, &detections, &event, &mut matched));

    // No match: timestamp at 12:xx UTC
    let ev2 = json!({"timestamp": "2024-07-10T12:30:00Z"});
    let event2 = JsonEvent::borrow(&ev2);
    let mut matched2 = Vec::new();
    assert!(!eval_condition(&cond, &detections, &event2, &mut matched2));
}

#[test]
fn test_compile_timestamp_month_modifier() {
    let items = vec![make_item(
        "created",
        &[Modifier::Month],
        vec![SigmaValue::Integer(12)],
    )];
    let detection = compile_detection(&Detection::AllOf(items)).unwrap();

    let mut detections = HashMap::new();
    detections.insert("selection".into(), detection);

    let cond = ConditionExpr::Identifier("selection".into());

    // Match: December
    let ev = json!({"created": "2024-12-25T10:00:00Z"});
    let event = JsonEvent::borrow(&ev);
    let mut matched = Vec::new();
    assert!(eval_condition(&cond, &detections, &event, &mut matched));

    // No match: July
    let ev2 = json!({"created": "2024-07-10T10:00:00Z"});
    let event2 = JsonEvent::borrow(&ev2);
    let mut matched2 = Vec::new();
    assert!(!eval_condition(&cond, &detections, &event2, &mut matched2));
}

fn make_test_sigma_rule(
    title: &str,
    custom_attributes: HashMap<String, yaml_serde::Value>,
) -> SigmaRule {
    use rsigma_parser::{Detections, LogSource};
    SigmaRule {
        sigma_version: None,
        title: title.to_string(),
        id: Some("test-id".to_string()),
        name: None,
        related: vec![],
        taxonomy: None,
        status: None,
        level: Some(Level::Medium),
        description: None,
        license: None,
        author: None,
        references: vec![],
        date: None,
        modified: None,
        tags: vec![],
        scope: vec![],
        logsource: LogSource {
            category: Some("test".to_string()),
            product: None,
            service: None,
            definition: None,
            custom: HashMap::new(),
        },
        detection: Detections {
            named: {
                let mut m = HashMap::new();
                m.insert(
                    "selection".to_string(),
                    Detection::AllOf(vec![make_item(
                        "action",
                        &[],
                        vec![SigmaValue::String(SigmaString::new("login"))],
                    )]),
                );
                m
            },
            conditions: vec![ConditionExpr::Identifier("selection".to_string())],
            condition_strings: vec!["selection".to_string()],
            timeframe: None,
        },
        fields: vec![],
        falsepositives: vec![],
        custom_attributes,
    }
}

#[test]
fn test_include_event_custom_attribute() {
    let mut attrs = HashMap::new();
    attrs.insert(
        "rsigma.include_event".to_string(),
        yaml_serde::Value::String("true".to_string()),
    );
    let rule = make_test_sigma_rule("Include Event Test", attrs);

    let compiled = compile_rule(&rule).unwrap();
    assert!(compiled.include_event);

    let ev = json!({"action": "login", "user": "alice"});
    let event = JsonEvent::borrow(&ev);
    let result = evaluate_rule(&compiled, &event).unwrap();
    let det = result.as_detection().unwrap();
    assert!(det.event.is_some());
    assert_eq!(det.event.as_ref().unwrap(), &ev);
}

#[test]
fn test_no_include_event_by_default() {
    let rule = make_test_sigma_rule("No Include Event Test", HashMap::new());

    let compiled = compile_rule(&rule).unwrap();
    assert!(!compiled.include_event);

    let ev = json!({"action": "login", "user": "alice"});
    let event = JsonEvent::borrow(&ev);
    let result = evaluate_rule(&compiled, &event).unwrap();
    assert!(result.as_detection().unwrap().event.is_none());
}

#[test]
fn test_custom_attributes_propagate_to_match_result() {
    let yaml = r#"
title: Rule With Custom Attrs
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
level: medium
my_custom_field: some_value
severity_score: 42
"#;
    let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
    let rule = &collection.rules[0];

    let compiled = compile_rule(rule).unwrap();

    assert_eq!(
        compiled.custom_attributes.get("my_custom_field"),
        Some(&serde_json::Value::String("some_value".to_string()))
    );
    assert_eq!(
        compiled.custom_attributes.get("severity_score"),
        Some(&serde_json::json!(42))
    );

    assert!(!compiled.custom_attributes.contains_key("title"));
    assert!(!compiled.custom_attributes.contains_key("level"));

    let ev = json!({"action": "login"});
    let event = JsonEvent::borrow(&ev);
    let result = evaluate_rule(&compiled, &event).unwrap();

    assert_eq!(
        result.header.custom_attributes.get("my_custom_field"),
        Some(&serde_json::Value::String("some_value".to_string()))
    );
    assert_eq!(
        result.header.custom_attributes.get("severity_score"),
        Some(&serde_json::json!(42))
    );
}

#[test]
fn test_empty_custom_attributes() {
    let rule = make_test_sigma_rule("No Custom Attrs", HashMap::new());
    let compiled = compile_rule(&rule).unwrap();
    assert!(compiled.custom_attributes.is_empty());

    let ev = json!({"action": "login"});
    let event = JsonEvent::borrow(&ev);
    let result = evaluate_rule(&compiled, &event).unwrap();
    assert!(result.header.custom_attributes.is_empty());
}

#[test]
fn test_pipeline_set_custom_attribute_overrides_rule_yaml() {
    // The YAML sets `rsigma.include_event: false`; the pipeline then writes
    // "true" via `SetCustomAttribute` -- last-write-wins.
    let yaml = r#"
title: Override Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
level: low
custom_attributes:
    rsigma.include_event: "false"
"#;
    let pipeline_yaml = r#"
name: override
transformations:
  - type: set_custom_attribute
    attribute: rsigma.include_event
    value: "true"
"#;
    let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
    let mut rule = collection.rules[0].clone();
    let pipeline = crate::pipeline::parse_pipeline(pipeline_yaml).unwrap();
    crate::pipeline::apply_pipelines(&[pipeline], &mut rule).unwrap();

    assert_eq!(
        rule.custom_attributes
            .get("rsigma.include_event")
            .and_then(|v| v.as_str()),
        Some("true")
    );

    let compiled = compile_rule(&rule).unwrap();
    assert!(compiled.include_event);
}

// =============================================================================
// Property-based tests
// =============================================================================

mod proptests {
    use super::*;
    use proptest::prelude::*;

    // -------------------------------------------------------------------------
    // 1. Windash expansion: count is always 5^n for n dashes
    // -------------------------------------------------------------------------
    proptest! {
        #[test]
        fn windash_count_is_5_pow_n(
            // Generate a string with 0-3 dashes embedded in alphabetic text
            prefix in "[a-z]{0,5}",
            dashes in prop::collection::vec(Just('-'), 0..=3),
            suffix in "[a-z]{0,5}",
        ) {
            let mut input = prefix;
            for d in &dashes {
                input.push(*d);
            }
            input.push_str(&suffix);

            let n = input.chars().filter(|c| *c == '-').count();
            let variants = expand_windash(&input).unwrap();
            let expected = 5usize.pow(n as u32);
            prop_assert_eq!(variants.len(), expected,
                "expand_windash({:?}) should produce {} variants, got {}",
                input, expected, variants.len());
        }
    }

    // -------------------------------------------------------------------------
    // 2. Windash expansion: no duplicates
    // -------------------------------------------------------------------------
    proptest! {
        #[test]
        fn windash_no_duplicates(
            prefix in "[a-z]{0,4}",
            dashes in prop::collection::vec(Just('-'), 0..=2),
            suffix in "[a-z]{0,4}",
        ) {
            let mut input = prefix;
            for d in &dashes {
                input.push(*d);
            }
            input.push_str(&suffix);

            let variants = expand_windash(&input).unwrap();
            let unique: std::collections::HashSet<&String> = variants.iter().collect();
            prop_assert_eq!(variants.len(), unique.len(),
                "expand_windash({:?}) produced duplicates", input);
        }
    }

    // -------------------------------------------------------------------------
    // 3. Windash expansion: original string is always in the output
    // -------------------------------------------------------------------------
    proptest! {
        #[test]
        fn windash_contains_original(
            prefix in "[a-z]{0,5}",
            dashes in prop::collection::vec(Just('-'), 0..=3),
            suffix in "[a-z]{0,5}",
        ) {
            let mut input = prefix;
            for d in &dashes {
                input.push(*d);
            }
            input.push_str(&suffix);

            let variants = expand_windash(&input).unwrap();
            prop_assert!(variants.contains(&input),
                "expand_windash({:?}) should contain the original", input);
        }
    }

    // -------------------------------------------------------------------------
    // 4. Windash expansion: all variants have same length minus multi-byte diffs
    //    (each dash position gets replaced by a char, non-dash parts stay the same)
    // -------------------------------------------------------------------------
    proptest! {
        #[test]
        fn windash_variants_preserve_non_dash_chars(
            prefix in "[a-z]{1,5}",
            suffix in "[a-z]{1,5}",
        ) {
            let input = format!("{prefix}-{suffix}");
            let variants = expand_windash(&input).unwrap();
            for variant in &variants {
                // The prefix and suffix parts should be preserved
                prop_assert!(variant.starts_with(&prefix),
                    "variant {:?} should start with {:?}", variant, prefix);
                prop_assert!(variant.ends_with(&suffix),
                    "variant {:?} should end with {:?}", variant, suffix);
            }
        }
    }

    // -------------------------------------------------------------------------
    // 5. Windash with no dashes: returns single-element vec with original
    // -------------------------------------------------------------------------
    proptest! {
        #[test]
        fn windash_no_dashes_passthrough(text in "[a-zA-Z0-9]{1,20}") {
            prop_assume!(!text.contains('-'));
            let variants = expand_windash(&text).unwrap();
            prop_assert_eq!(variants.len(), 1);
            prop_assert_eq!(&variants[0], &text);
        }
    }
}

// =============================================================================
// Modifier validation
// =============================================================================

#[cfg(test)]
mod modifier_validation_tests {
    use super::*;

    fn assert_rejects(modifiers: &[Modifier], values: Vec<SigmaValue>, needle: &str) {
        let item = make_item("Field", modifiers, values);
        let err = compile_detection_item(&item)
            .err()
            .unwrap_or_else(|| panic!("expected rejection for modifiers {modifiers:?}"));
        let msg = err.to_string();
        assert!(
            msg.contains(needle),
            "error message should mention {needle:?}; got: {msg}"
        );
    }

    fn assert_accepts(modifiers: &[Modifier], values: Vec<SigmaValue>) {
        let item = make_item("Field", modifiers, values);
        compile_detection_item(&item).unwrap_or_else(|e| {
            panic!("expected accept for modifiers {modifiers:?}, got: {e}");
        });
    }

    // ── Multiple-operator rejections ──────────────────────────────────

    #[test]
    fn rejects_re_with_contains() {
        assert_rejects(
            &[Modifier::Re, Modifier::Contains],
            vec![SigmaValue::String(SigmaString::new("foo.*"))],
            "at most one operator",
        );
    }

    #[test]
    fn rejects_cidr_with_contains() {
        assert_rejects(
            &[Modifier::Cidr, Modifier::Contains],
            vec![SigmaValue::String(SigmaString::new("10.0.0.0/8"))],
            "at most one operator",
        );
    }

    #[test]
    fn rejects_contains_with_startswith() {
        assert_rejects(
            &[Modifier::Contains, Modifier::StartsWith],
            vec![SigmaValue::String(SigmaString::new("admin"))],
            "at most one operator",
        );
    }

    #[test]
    fn rejects_endswith_with_startswith() {
        assert_rejects(
            &[Modifier::EndsWith, Modifier::StartsWith],
            vec![SigmaValue::String(SigmaString::new("admin"))],
            "at most one operator",
        );
    }

    #[test]
    fn rejects_gt_with_contains() {
        assert_rejects(
            &[Modifier::Gt, Modifier::Contains],
            vec![SigmaValue::Integer(5)],
            "at most one operator",
        );
    }

    #[test]
    fn rejects_gt_with_lt() {
        assert_rejects(
            &[Modifier::Gt, Modifier::Lt],
            vec![SigmaValue::Integer(5)],
            "at most one operator",
        );
    }

    #[test]
    fn rejects_exists_with_contains() {
        assert_rejects(
            &[Modifier::Exists, Modifier::Contains],
            vec![SigmaValue::Bool(true)],
            "at most one operator",
        );
    }

    #[test]
    fn rejects_fieldref_with_re() {
        assert_rejects(
            &[Modifier::FieldRef, Modifier::Re],
            vec![SigmaValue::String(SigmaString::new("OtherField"))],
            "at most one operator",
        );
    }

    #[test]
    fn accepts_fieldref_contains() {
        let item = make_item(
            "Image",
            &[Modifier::FieldRef, Modifier::Contains],
            vec![SigmaValue::String(SigmaString::new("ParentImage"))],
        );
        assert!(compile_detection_item(&item).is_ok());
    }

    #[test]
    fn rejects_contains_before_fieldref() {
        assert_rejects(
            &[Modifier::Contains, Modifier::FieldRef],
            vec![SigmaValue::String(SigmaString::new("ParentImage"))],
            "must follow |fieldref",
        );
    }

    #[test]
    fn rejects_fieldref_wildcard() {
        let item = make_item(
            "Image",
            &[Modifier::FieldRef],
            vec![SigmaValue::String(SigmaString::new("Other*"))],
        );
        let err = compile_detection_item(&item).unwrap_err();
        assert!(
            err.to_string().contains("must not contain wildcards"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_two_timestamp_parts() {
        assert_rejects(
            &[Modifier::Hour, Modifier::Day],
            vec![SigmaValue::Integer(3)],
            "at most one operator",
        );
    }

    // ── UTF-16 encoding rejections ────────────────────────────────────

    #[test]
    fn rejects_wide_with_utf16() {
        assert_rejects(
            &[Modifier::Wide, Modifier::Utf16],
            vec![SigmaValue::String(SigmaString::new("test"))],
            "mutually exclusive UTF-16 encodings",
        );
    }

    #[test]
    fn rejects_utf16_with_utf16be() {
        assert_rejects(
            &[Modifier::Utf16, Modifier::Utf16be],
            vec![SigmaValue::String(SigmaString::new("test"))],
            "mutually exclusive UTF-16 encodings",
        );
    }

    // ── base64 vs base64offset rejection ──────────────────────────────

    #[test]
    fn rejects_base64_with_base64offset() {
        assert_rejects(
            &[Modifier::Base64, Modifier::Base64Offset],
            vec![SigmaValue::String(SigmaString::new("test"))],
            "mutually exclusive base64 strategies",
        );
    }

    // ── Transformation + non-string-operator rejections ───────────────

    #[test]
    fn rejects_base64_with_cidr() {
        assert_rejects(
            &[Modifier::Cidr, Modifier::Base64],
            vec![SigmaValue::String(SigmaString::new("10.0.0.0/8"))],
            "value transformations",
        );
    }

    #[test]
    fn rejects_wide_with_numeric_gt() {
        assert_rejects(
            &[Modifier::Gt, Modifier::Wide],
            vec![SigmaValue::Integer(5)],
            "value transformations",
        );
    }

    #[test]
    fn rejects_windash_with_re() {
        assert_rejects(
            &[Modifier::Re, Modifier::WindAsh],
            vec![SigmaValue::String(SigmaString::new("foo"))],
            "value transformations",
        );
    }

    #[test]
    fn rejects_expand_with_exists() {
        assert_rejects(
            &[Modifier::Exists, Modifier::Expand],
            vec![SigmaValue::Bool(true)],
            "value transformations",
        );
    }

    // ── Regex-flag rejections ─────────────────────────────────────────

    #[test]
    fn rejects_ignore_case_without_re() {
        assert_rejects(
            &[Modifier::IgnoreCase],
            vec![SigmaValue::String(SigmaString::new("foo"))],
            "without |re",
        );
    }

    #[test]
    fn rejects_multiline_without_re() {
        assert_rejects(
            &[Modifier::Multiline],
            vec![SigmaValue::String(SigmaString::new("foo"))],
            "without |re",
        );
    }

    #[test]
    fn rejects_dotall_without_re() {
        assert_rejects(
            &[Modifier::DotAll],
            vec![SigmaValue::String(SigmaString::new("foo"))],
            "without |re",
        );
    }

    // ── Acceptance tests for legal combinations ───────────────────────

    #[test]
    fn accepts_re_with_ignore_case() {
        assert_accepts(
            &[Modifier::Re, Modifier::IgnoreCase],
            vec![SigmaValue::String(SigmaString::new("Foo.*"))],
        );
    }

    #[test]
    fn accepts_re_with_multiline_and_dotall() {
        assert_accepts(
            &[Modifier::Re, Modifier::Multiline, Modifier::DotAll],
            vec![SigmaValue::String(SigmaString::new("Foo.*"))],
        );
    }

    #[test]
    fn accepts_base64_with_wide() {
        assert_accepts(
            &[Modifier::Base64, Modifier::Wide],
            vec![SigmaValue::String(SigmaString::new("test"))],
        );
    }

    #[test]
    fn accepts_contains_with_cased() {
        assert_accepts(
            &[Modifier::Contains, Modifier::Cased],
            vec![SigmaValue::String(SigmaString::new("admin"))],
        );
    }

    #[test]
    fn accepts_contains_with_all_multi_value() {
        assert_accepts(
            &[Modifier::Contains, Modifier::All],
            vec![
                SigmaValue::String(SigmaString::new("admin")),
                SigmaValue::String(SigmaString::new("root")),
            ],
        );
    }

    #[test]
    fn accepts_contains_with_neq() {
        // `|neq` negates the comparison: "Field does not contain X".
        assert_accepts(
            &[Modifier::Contains, Modifier::Neq],
            vec![SigmaValue::String(SigmaString::new("admin"))],
        );
    }

    #[test]
    fn accepts_re_with_neq() {
        assert_accepts(
            &[Modifier::Re, Modifier::Neq],
            vec![SigmaValue::String(SigmaString::new("foo.*"))],
        );
        let item = make_item(
            "CommandLine",
            &[Modifier::Re, Modifier::Neq],
            vec![SigmaValue::String(SigmaString::new("foo.*"))],
        );
        let compiled = compile_detection_item(&item).unwrap();
        assert!(
            matches!(compiled.matcher, CompiledMatcher::Not(ref inner) if matches!(**inner, CompiledMatcher::Regex(_))),
            "re|neq must negate the regex, got {:?}",
            compiled.matcher
        );
    }

    #[test]
    fn accepts_single_timestamp_part() {
        assert_accepts(&[Modifier::Hour], vec![SigmaValue::Integer(3)]);
    }
}

// =============================================================================
// windash: one regex instead of one matcher per dash combination
// =============================================================================

mod windash_regex {
    use super::value::{compile_encoded, compile_str, compile_windash};
    use crate::event::EventValue;
    use crate::matcher::CompiledMatcher;
    use proptest::prelude::*;
    use rsigma_ir::encoding::expand_encoded;
    use rsigma_ir::{IrEncoding, IrPattern, IrPatternPart, IrStrOp};
    use rsigma_parser::validate::WINDASH_CHARS;

    /// The matcher windash compiled to before: every expanded variant compiled
    /// on its own, any of which matches.
    fn expanded(
        encodings: &[IrEncoding],
        op: IrStrOp,
        pattern: &IrPattern,
        ci: bool,
    ) -> CompiledMatcher {
        CompiledMatcher::AnyOf(
            expand_encoded(encodings, op, pattern)
                .unwrap()
                .iter()
                .map(|(op, p)| compile_str(*op, p, ci).unwrap())
                .collect(),
        )
    }

    /// Characters chosen to stress case folding: Unicode letters whose
    /// lowercase depends on context (final sigma), expands (dotted capital I),
    /// or folds onto ASCII (Kelvin sign, long s), next to every dash.
    const ALPHABET: &[char] = &[
        'a', 'B', 'k', 'K', 's', 'S', ' ', '.', '\\', 'Σ', 'σ', 'ς', 'İ', 'i', '\u{212a}', 'ſ',
        '-', '/', '\u{2013}', '\u{2014}', '\u{2015}', '\0',
    ];
    const ASCII: &[char] = &['a', 'B', 'k', 'S', ' ', '.', '-', '/', 'x', 'Q'];

    #[derive(Debug, Clone)]
    enum Part {
        Text(Vec<usize>),
        Multi,
        Single,
    }

    fn parts(alphabet: usize) -> impl Strategy<Value = Vec<Part>> {
        prop::collection::vec(
            prop_oneof![
                6 => prop::collection::vec(0..alphabet, 1..6).prop_map(Part::Text),
                1 => Just(Part::Multi),
                1 => Just(Part::Single),
            ],
            1..5,
        )
    }

    fn op() -> impl Strategy<Value = IrStrOp> {
        prop_oneof![
            Just(IrStrOp::Exact),
            Just(IrStrOp::Contains),
            Just(IrStrOp::StartsWith),
            Just(IrStrOp::EndsWith),
        ]
    }

    fn pattern(parts: &[Part], alphabet: &[char], wildcards: bool) -> IrPattern {
        let mut out = Vec::new();
        for part in parts {
            match part {
                Part::Text(chars) => {
                    let text: String = chars.iter().map(|&i| alphabet[i]).collect();
                    match out.last_mut() {
                        Some(IrPatternPart::Literal(prev)) => prev.push_str(&text),
                        _ => out.push(IrPatternPart::Literal(text)),
                    }
                }
                Part::Multi if wildcards => out.push(IrPatternPart::WildcardMulti),
                Part::Single if wildcards => out.push(IrPatternPart::WildcardSingle),
                _ => {}
            }
        }
        IrPattern { parts: out }
    }

    /// A haystack built from the pattern: dashes swapped, letters re-cased,
    /// wildcards filled, and noise around it, plus the same with a cut.
    fn haystacks(
        pattern: &IrPattern,
        picks: &[usize],
        noise: &[usize],
        alphabet: &[char],
        utf16: Option<IrEncoding>,
    ) -> Vec<String> {
        let mut pick = picks.iter().cycle();
        let mut body = String::new();
        if utf16 == Some(IrEncoding::Utf16) {
            body.push('\u{feff}');
        }
        let push = |c: char, body: &mut String| match utf16 {
            Some(IrEncoding::Utf16Be) => {
                body.push('\0');
                body.push(c);
            }
            Some(_) => {
                body.push(c);
                body.push('\0');
            }
            None => body.push(c),
        };
        for part in &pattern.parts {
            match part {
                IrPatternPart::Literal(text) => {
                    for c in text.chars() {
                        let p = *pick.next().unwrap_or(&0);
                        let c = if WINDASH_CHARS.contains(&c) {
                            WINDASH_CHARS[p % 5]
                        } else if p.is_multiple_of(3) {
                            c.to_uppercase().next().unwrap_or(c)
                        } else if p % 3 == 1 {
                            c.to_lowercase().next().unwrap_or(c)
                        } else {
                            c
                        };
                        push(c, &mut body);
                    }
                }
                IrPatternPart::WildcardMulti => {
                    for &n in noise.iter().take(3) {
                        body.push(alphabet[n]);
                    }
                }
                IrPatternPart::WildcardSingle => {
                    body.push(alphabet[noise.first().copied().unwrap_or(0)])
                }
            }
        }
        let noise: String = noise.iter().map(|&n| alphabet[n]).collect();
        let half = noise.chars().count() / 2;
        let before: String = noise.chars().take(half).collect();
        let after: String = noise.chars().skip(half).collect();
        let cut: String = body.chars().skip(1).collect();
        vec![
            body.clone(),
            format!("{before}{body}"),
            format!("{body}{after}"),
            format!("{before}{body}{after}"),
            cut,
            noise,
            String::new(),
        ]
    }

    fn agree(
        encodings: &[IrEncoding],
        op: IrStrOp,
        pattern: &IrPattern,
        ci: bool,
        haystacks: &[String],
    ) -> Result<(), TestCaseError> {
        let old = expanded(encodings, op, pattern, ci);
        let new = compile_encoded(encodings, op, pattern, ci).unwrap();
        let event = serde_json::json!({});
        let event = crate::event::JsonEvent::borrow(&event);
        for haystack in haystacks {
            prop_assert_eq!(
                old.matches_str(haystack),
                new.matches_str(haystack),
                "pattern {:?} op {:?} ci {} haystack {:?} new {:?}",
                pattern,
                op,
                ci,
                haystack,
                new
            );
            let value = EventValue::Str(haystack.as_str().into());
            prop_assert_eq!(old.matches(&value, &event), new.matches(&value, &event));
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(3000))]

        #[test]
        fn single_regex_matches_like_expanded_variants(
            parts in parts(ALPHABET.len()),
            op in op(),
            ci in any::<bool>(),
            wildcards in any::<bool>(),
            picks in prop::collection::vec(0usize..15, 1..12),
            noise in prop::collection::vec(0..ALPHABET.len(), 0..10),
        ) {
            let pattern = pattern(&parts, ALPHABET, wildcards);
            let dashes = pattern.parts.iter().map(|p| match p {
                IrPatternPart::Literal(t) => t.chars().filter(|c| WINDASH_CHARS.contains(c)).count(),
                _ => 0,
            }).sum::<usize>();
            prop_assume!(dashes <= 4);
            let haystacks = haystacks(&pattern, &picks, &noise, ALPHABET, None);
            agree(&[IrEncoding::Windash], op, &pattern, ci, &haystacks)?;
        }

        #[test]
        fn single_regex_matches_like_expanded_utf16_variants(
            parts in parts(ASCII.len()),
            op in op(),
            ci in any::<bool>(),
            wildcards in any::<bool>(),
            encoding in prop_oneof![
                Just(IrEncoding::Wide),
                Just(IrEncoding::Utf16),
                Just(IrEncoding::Utf16Be),
            ],
            picks in prop::collection::vec(0usize..15, 1..12),
            noise in prop::collection::vec(0..ASCII.len(), 0..10),
        ) {
            let pattern = pattern(&parts, ASCII, wildcards);
            let dashes = pattern.parts.iter().map(|p| match p {
                IrPatternPart::Literal(t) => t.chars().filter(|c| WINDASH_CHARS.contains(c)).count(),
                _ => 0,
            }).sum::<usize>();
            prop_assume!(dashes <= 4);
            let haystacks = haystacks(&pattern, &picks, &noise, ASCII, Some(encoding));
            agree(&[encoding, IrEncoding::Windash], op, &pattern, ci, &haystacks)?;
        }
    }

    #[test]
    fn regex_replaces_combinations() {
        let pattern = IrPattern {
            parts: vec![IrPatternPart::Literal("-a -b -c -d -e -f -g -h".into())],
        };
        let matcher = compile_windash(&[IrEncoding::Windash], IrStrOp::Contains, &pattern, true)
            .unwrap()
            .expect("a value with dashes compiles to a regex");
        let CompiledMatcher::CaseInsensitiveGroup { children, .. } = &matcher else {
            panic!("expected a case-insensitive group, got {matcher:?}");
        };
        assert!(matches!(children.as_slice(), [CompiledMatcher::Regex(_)]));
        assert!(matcher.matches_str("run /A \u{2013}b -C \u{2014}d /e \u{2015}F -g /h now"));
        assert!(!matcher.matches_str("run /A +b -C \u{2014}d /e \u{2015}F -g /h now"));
    }

    #[test]
    fn values_without_dashes_and_base64_keep_the_expansion() {
        let plain = IrPattern {
            parts: vec![IrPatternPart::Literal("whoami".into())],
        };
        assert!(
            compile_windash(&[IrEncoding::Windash], IrStrOp::Contains, &plain, true)
                .unwrap()
                .is_none()
        );
        let dashed = IrPattern {
            parts: vec![IrPatternPart::Literal("-enc".into())],
        };
        assert!(
            compile_windash(
                &[IrEncoding::Base64Offset, IrEncoding::Windash],
                IrStrOp::Contains,
                &dashed,
                true
            )
            .unwrap()
            .is_none()
        );
    }
}
