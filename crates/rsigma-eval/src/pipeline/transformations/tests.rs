use super::*;
use crate::pipeline::conditions::ValueMatch;
use rsigma_parser::{
    ConditionExpr, Detection, DetectionItem, Detections, FieldSpec, LogSource, Modifier,
    SigmaString, SpecialChar, StringPart,
};

fn make_test_rule() -> SigmaRule {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![
            DetectionItem {
                field: FieldSpec::new(Some("CommandLine".to_string()), vec![Modifier::Contains]),
                values: vec![SigmaValue::String(SigmaString::new("whoami"))],
            },
            DetectionItem {
                field: FieldSpec::new(Some("ParentImage".to_string()), vec![Modifier::EndsWith]),
                values: vec![SigmaValue::String(SigmaString::new("\\cmd.exe"))],
            },
        ]),
    );

    SigmaRule {
        sigma_version: None,
        title: "Test Rule".to_string(),
        logsource: LogSource {
            category: Some("process_creation".to_string()),
            product: Some("windows".to_string()),
            service: None,
            definition: None,
            custom: HashMap::new(),
        },
        detection: Detections {
            named,
            conditions: vec![ConditionExpr::Identifier("selection".to_string())],
            condition_strings: vec!["selection".to_string()],
            timeframe: None,
        },
        id: Some("test-001".to_string()),
        name: None,
        related: vec![],
        taxonomy: None,
        status: None,
        description: None,
        license: None,
        author: None,
        references: vec![],
        date: None,
        modified: None,
        fields: vec![],
        falsepositives: vec![],
        level: Some(rsigma_parser::Level::Medium),
        tags: vec![],
        scope: vec![],
        custom_attributes: HashMap::new(),
    }
}

#[test]
fn test_field_name_mapping() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert(
        "CommandLine".to_string(),
        vec!["process.command_line".to_string()],
    );
    mapping.insert(
        "ParentImage".to_string(),
        vec!["process.parent.executable".to_string()],
    );

    let t = Transformation::FieldNameMapping { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(
            items[0].field.name,
            Some("process.command_line".to_string())
        );
        assert_eq!(
            items[1].field.name,
            Some("process.parent.executable".to_string())
        );
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_field_name_mapping_one_to_many_expands_to_anyof() {
    // CommandLine maps to two alternatives; the surrounding AllOf should
    // be restructured into AnyOf of AllOf so semantics become
    //   (cmd_a = ... AND ParentImage = ...) OR (cmd_b = ... AND ParentImage = ...)
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert(
        "CommandLine".to_string(),
        vec!["cmd_a".to_string(), "cmd_b".to_string()],
    );

    let t = Transformation::FieldNameMapping { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    let Detection::AnyOf(branches) = det else {
        panic!("Expected AnyOf, got {det:?}");
    };
    assert_eq!(branches.len(), 2);

    let mut seen_first_fields: Vec<Option<String>> = Vec::new();
    for branch in branches {
        let Detection::AllOf(items) = branch else {
            panic!("Expected AllOf in each branch, got {branch:?}");
        };
        assert_eq!(items.len(), 2);
        // Other (untouched) item is preserved across both branches.
        assert_eq!(items[1].field.name, Some("ParentImage".to_string()));
        seen_first_fields.push(items[0].field.name.clone());
    }
    seen_first_fields.sort();
    assert_eq!(
        seen_first_fields,
        vec![Some("cmd_a".to_string()), Some("cmd_b".to_string())]
    );
}

#[test]
fn test_field_name_mapping_one_to_many_cartesian_when_two_items_expand() {
    // Both items expand → 2 × 2 Cartesian product.
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert(
        "CommandLine".to_string(),
        vec!["cmd_a".to_string(), "cmd_b".to_string()],
    );
    mapping.insert(
        "ParentImage".to_string(),
        vec!["parent_x".to_string(), "parent_y".to_string()],
    );

    let t = Transformation::FieldNameMapping { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    let Detection::AnyOf(branches) = det else {
        panic!("Expected AnyOf, got {det:?}");
    };
    assert_eq!(branches.len(), 4);

    let mut combos: Vec<(Option<String>, Option<String>)> = branches
        .iter()
        .map(|b| {
            let Detection::AllOf(items) = b else {
                panic!("Expected AllOf");
            };
            (items[0].field.name.clone(), items[1].field.name.clone())
        })
        .collect();
    combos.sort();
    assert_eq!(
        combos,
        vec![
            (Some("cmd_a".to_string()), Some("parent_x".to_string())),
            (Some("cmd_a".to_string()), Some("parent_y".to_string())),
            (Some("cmd_b".to_string()), Some("parent_x".to_string())),
            (Some("cmd_b".to_string()), Some("parent_y".to_string())),
        ]
    );
}

#[test]
fn test_field_name_mapping_cartesian_expansion_capped() {
    // 2 detection items × 7 alternatives each = 49 < 4096 — fine.
    // Bump to 5 items × 7 alts = 16807 > 4096 → must be rejected.
    // We construct that detection inline so the test is independent of
    // make_test_rule's shape.
    use rsigma_parser::{Detection, Detections, FieldSpec, LogSource, Modifier};
    let alts: Vec<String> = (0..7).map(|i| format!("alt_{i}")).collect();
    let mut mapping = HashMap::new();
    let mut items = Vec::new();
    for i in 0..5 {
        let name = format!("Field{i}");
        mapping.insert(name.clone(), alts.clone());
        items.push(DetectionItem {
            field: FieldSpec::new(Some(name), vec![Modifier::Contains]),
            values: vec![SigmaValue::String(SigmaString::new("x"))],
        });
    }
    let mut named = HashMap::new();
    named.insert("selection".to_string(), Detection::AllOf(items));
    let mut rule = SigmaRule {
        sigma_version: None,
        title: "Cartesian Bomb".to_string(),
        logsource: LogSource {
            category: None,
            product: None,
            service: None,
            definition: None,
            custom: HashMap::new(),
        },
        detection: Detections {
            named,
            conditions: vec![ConditionExpr::Identifier("selection".to_string())],
            condition_strings: vec!["selection".to_string()],
            timeframe: None,
        },
        id: None,
        name: None,
        related: vec![],
        taxonomy: None,
        status: None,
        description: None,
        license: None,
        author: None,
        references: vec![],
        date: None,
        modified: None,
        fields: vec![],
        falsepositives: vec![],
        level: None,
        tags: vec![],
        scope: vec![],
        custom_attributes: HashMap::new(),
    };

    let mut state = PipelineState::default();
    let t = Transformation::FieldNameMapping { mapping };
    let err = t
        .apply(&mut rule, &mut state, &[], &[], false)
        .expect_err("expansion above cap must error");
    let msg = format!("{err}");
    assert!(msg.contains("16807"), "expected total in error: {msg}");
    assert!(msg.contains("4096"), "expected limit in error: {msg}");
    assert!(
        msg.contains("Cartesian Bomb"),
        "expected rule title in error: {msg}"
    );
}

#[test]
fn test_field_name_mapping_single_alternative_in_list_uses_fast_path() {
    // A single-element Vec should behave identically to a string mapping —
    // the fast path stays in AllOf rather than promoting to AnyOf.
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert("CommandLine".to_string(), vec!["cmd".to_string()]);

    let t = Transformation::FieldNameMapping { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    let Detection::AllOf(items) = det else {
        panic!("Expected AllOf (no expansion), got {det:?}");
    };
    assert_eq!(items[0].field.name, Some("cmd".to_string()));
}

#[test]
fn test_field_name_prefix() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::FieldNamePrefix {
        prefix: "winlog.event_data.".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(
            items[0].field.name,
            Some("winlog.event_data.CommandLine".to_string())
        );
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_field_name_suffix() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::FieldNameSuffix {
        suffix: ".keyword".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items[0].field.name, Some("CommandLine.keyword".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_change_logsource() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::ChangeLogsource {
        category: Some("endpoint".to_string()),
        product: Some("elastic".to_string()),
        service: None,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    assert_eq!(rule.logsource.category, Some("endpoint".to_string()));
    assert_eq!(rule.logsource.product, Some("elastic".to_string()));
}

#[test]
fn test_replace_string() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::ReplaceString {
        regex: r"whoami".to_string(),
        replacement: "REPLACED".to_string(),
        skip_special: false,
        interpret_special: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "REPLACED");
        } else {
            panic!("Expected String value");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_add_condition() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut conds = HashMap::new();
    conds.insert(
        "index".to_string(),
        vec![SigmaValue::String(SigmaString::new("windows-*"))],
    );
    let t = Transformation::AddCondition {
        conditions: conds,
        field_refs: HashMap::new(),
        negated: false,
        prepend: false,
        name: None,
        template: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    // Check that a new detection was added
    assert!(
        rule.detection
            .named
            .keys()
            .any(|k| k.starts_with("__pipeline_cond_"))
    );
    // Check that conditions were wrapped, with the original selection
    // first and the added condition second (default append).
    assert_eq!(rule.detection.conditions.len(), 1);
    if let ConditionExpr::And(parts) = &rule.detection.conditions[0] {
        assert_eq!(parts.len(), 2);
        assert!(
            matches!(&parts[1], ConditionExpr::Identifier(id) if id.starts_with("__pipeline_cond_")),
            "appended condition should be the second AND operand",
        );
    } else {
        panic!("Expected And condition");
    }
}

#[test]
fn test_add_condition_prepend_puts_added_condition_first() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut conds = HashMap::new();
    conds.insert(
        "evt.name".to_string(),
        vec![SigmaValue::String(SigmaString::new("CreateProcess"))],
    );
    let t = Transformation::AddCondition {
        conditions: conds,
        field_refs: HashMap::new(),
        negated: false,
        prepend: true,
        name: None,
        template: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    assert_eq!(rule.detection.conditions.len(), 1);
    if let ConditionExpr::And(parts) = &rule.detection.conditions[0] {
        assert_eq!(parts.len(), 2);
        // prepend => the injected discriminator is the first operand.
        assert!(
            matches!(&parts[0], ConditionExpr::Identifier(id) if id.starts_with("__pipeline_cond_")),
            "prepended condition should be the first AND operand, got: {:?}",
            parts[0],
        );
    } else {
        panic!("Expected And condition");
    }
}

#[test]
fn test_set_state() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::SetState {
        key: "index".to_string(),
        value: serde_json::Value::String("windows".to_string()),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert!(state.state_matches("index", "windows"));
}

#[test]
fn test_drop_detection_item_with_field_condition() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    let field_conds = vec![FieldNameCondition::IncludeFields {
        matcher: super::super::conditions::FieldMatcher::Plain(vec!["ParentImage".to_string()]),
    }];

    let t = Transformation::DropDetectionItem;
    t.apply(&mut rule, &mut state, &[], &field_conds, false)
        .unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items.len(), 1); // ParentImage was dropped
        assert_eq!(items[0].field.name, Some("CommandLine".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_field_name_mapping_with_conditions() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // Only map CommandLine, not ParentImage
    let field_conds = vec![FieldNameCondition::IncludeFields {
        matcher: super::super::conditions::FieldMatcher::Plain(vec!["CommandLine".to_string()]),
    }];

    let mut mapping = HashMap::new();
    mapping.insert("CommandLine".to_string(), vec!["process.args".to_string()]);
    mapping.insert(
        "ParentImage".to_string(),
        vec!["process.parent".to_string()],
    );

    let t = Transformation::FieldNameMapping { mapping };
    t.apply(&mut rule, &mut state, &[], &field_conds, false)
        .unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items[0].field.name, Some("process.args".to_string()));
        // ParentImage should NOT have been mapped (field condition didn't match)
        assert_eq!(items[1].field.name, Some("ParentImage".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_rule_failure() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::RuleFailure {
        message: "Unsupported rule".to_string(),
    };
    let result = t.apply(&mut rule, &mut state, &[], &[], false);
    assert!(result.is_err());
}

#[test]
fn test_value_placeholders() {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("User".to_string()), vec![Modifier::Expand]),
            values: vec![SigmaValue::String(SigmaString::new("%admin_users%"))],
        }]),
    );

    let mut rule = SigmaRule {
        sigma_version: None,
        title: "Test".to_string(),
        logsource: LogSource::default(),
        detection: Detections {
            named,
            conditions: vec![ConditionExpr::Identifier("selection".to_string())],
            condition_strings: vec!["selection".to_string()],
            timeframe: None,
        },
        id: None,
        name: None,
        related: vec![],
        taxonomy: None,
        status: None,
        description: None,
        license: None,
        author: None,
        references: vec![],
        date: None,
        modified: None,
        fields: vec![],
        falsepositives: vec![],
        level: None,
        tags: vec![],
        scope: vec![],
        custom_attributes: HashMap::new(),
    };

    let mut state = PipelineState::default();
    state.vars.insert(
        "admin_users".to_string(),
        vec!["root".to_string(), "admin".to_string()],
    );

    let t = Transformation::ValuePlaceholders {
        allow_unresolved: false,
        include: None,
        exclude: None,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // Should have expanded to 2 values
        assert_eq!(items[0].values.len(), 2);
    } else {
        panic!("Expected AllOf");
    }
}

/// Expand `raw` on an `|expand` item with `vars`, handling only the
/// placeholders named in `include`, and return the expanded source texts.
fn expand_with(raw: &str, vars: &[(&str, &str)], include: Option<&[&str]>) -> Vec<String> {
    let mut rule = make_test_rule();
    rule.detection.named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("Path".to_string()), vec![Modifier::Expand]),
            values: vec![SigmaValue::String(SigmaString::new(raw))],
        }]),
    );
    let mut state = PipelineState::default();
    for (name, value) in vars {
        state.vars.insert(name.to_string(), vec![value.to_string()]);
    }
    let t = Transformation::ValuePlaceholders {
        allow_unresolved: false,
        include: include.map(|names| names.iter().map(|n| n.to_string()).collect()),
        exclude: None,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    let Detection::AllOf(items) = &rule.detection.named["selection"] else {
        panic!("Expected AllOf");
    };
    items[0]
        .values
        .iter()
        .map(|value| match value {
            SigmaValue::String(s) => s.original.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_value_ending_in_a_backslash_does_not_escape_what_follows() {
    let expanded = expand_with("%dir%*", &[("dir", r"C:\Windows\")], None);
    assert_eq!(expanded, [r"C:\Windows\\*"]);
    let parsed = SigmaString::new(&expanded[0]);
    assert_eq!(
        parsed.parts,
        [
            StringPart::Plain(r"C:\Windows\".to_string()),
            StringPart::Special(SpecialChar::WildcardMulti)
        ]
    );

    let expanded = expand_with("%dir%%glob%", &[("dir", r"a\"), ("glob", "*")], None);
    assert!(
        SigmaString::new(&expanded[0]).contains_wildcards(),
        "{expanded:?}"
    );

    let expanded = expand_with("%dir%%user%", &[("dir", r"a\")], Some(&["dir"]));
    assert_eq!(expanded, [r"a\\%user%"]);
    assert_eq!(
        SigmaString::new(&expanded[0]).expand_placeholders(),
        ["user"]
    );

    let expanded = expand_with(r"%dir%\*", &[("dir", r"a\")], None);
    assert_eq!(
        SigmaString::new(&expanded[0]).parts,
        [StringPart::Plain(r"a\*".to_string())]
    );
}

#[test]
fn empty_placeholder_expansion_matches_nothing() {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("DestinationIp".to_string()), vec![Modifier::Expand]),
            values: vec![SigmaValue::String(SigmaString::new("%c2_ips%"))],
        }]),
    );
    let mut rule = SigmaRule {
        sigma_version: None,
        title: "Empty feed".to_string(),
        logsource: LogSource::default(),
        detection: Detections {
            named,
            conditions: vec![ConditionExpr::Identifier("selection".to_string())],
            condition_strings: vec!["selection".to_string()],
            timeframe: None,
        },
        id: None,
        name: None,
        related: vec![],
        taxonomy: None,
        status: None,
        description: None,
        license: None,
        author: None,
        references: vec![],
        date: None,
        modified: None,
        fields: vec![],
        falsepositives: vec![],
        level: None,
        tags: vec![],
        scope: vec![],
        custom_attributes: HashMap::new(),
    };
    let mut state = PipelineState::default();
    state.vars.insert("c2_ips".to_string(), Vec::new());
    Transformation::ValuePlaceholders {
        allow_unresolved: false,
        include: None,
        exclude: None,
    }
    .apply(&mut rule, &mut state, &[], &[], false)
    .unwrap();

    let compiled = crate::compiler::compile_rule(&rule).unwrap();
    let missing = serde_json::json!({});
    let present = serde_json::json!({"DestinationIp": "198.51.100.7"});
    assert!(
        crate::compiler::evaluate_rule(&compiled, &crate::event::JsonEvent::borrow(&missing))
            .is_none()
    );
    assert!(
        crate::compiler::evaluate_rule(&compiled, &crate::event::JsonEvent::borrow(&present))
            .is_none()
    );
}

#[test]
fn test_field_name_transform_lowercase() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::FieldNameTransform {
        transform_func: "lower".to_string(),
        mapping: HashMap::new(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items[0].field.name, Some("commandline".to_string()));
        assert_eq!(items[1].field.name, Some("parentimage".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_field_name_transform_with_mapping_override() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert("CommandLine".to_string(), "cmd_line".to_string());
    let t = Transformation::FieldNameTransform {
        transform_func: "lower".to_string(),
        mapping,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // CommandLine → override from mapping
        assert_eq!(items[0].field.name, Some("cmd_line".to_string()));
        // ParentImage → lowercase (no override)
        assert_eq!(items[1].field.name, Some("parentimage".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_field_name_transform_snake_case() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::FieldNameTransform {
        transform_func: "snake_case".to_string(),
        mapping: HashMap::new(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items[0].field.name, Some("command_line".to_string()));
        assert_eq!(items[1].field.name, Some("parent_image".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

fn hashes_rule(values: &[&str]) -> SigmaRule {
    let mut rule = make_test_rule();
    rule.detection.named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![
            DetectionItem {
                field: FieldSpec::new(Some("Image".to_string()), vec![Modifier::EndsWith]),
                values: vec![SigmaValue::String(SigmaString::new("\\x.exe"))],
            },
            DetectionItem {
                field: FieldSpec::new(Some("Hashes".to_string()), vec![Modifier::Contains]),
                values: values
                    .iter()
                    .map(|v| SigmaValue::String(SigmaString::new(v)))
                    .collect(),
            },
        ]),
    );
    rule
}

fn hashes_transformation(algos: &[&str], prefix: &str) -> Transformation {
    Transformation::HashesFields {
        valid_hash_algos: algos.iter().map(|a| a.to_string()).collect(),
        field_prefix: prefix.to_string(),
        drop_algo_prefix: false,
        field_to_parse: vec!["Hashes".to_string(), "Hash".to_string()],
    }
}

fn single_item(detection: &Detection) -> (&str, Vec<&str>) {
    let Detection::AllOf(items) = detection else {
        panic!("expected AllOf, got {detection:?}");
    };
    assert_eq!(items.len(), 1);
    assert!(items[0].field.modifiers.is_empty());
    let values = items[0]
        .values
        .iter()
        .map(|v| match v {
            SigmaValue::String(s) => s.original.as_str(),
            other => panic!("expected string, got {other:?}"),
        })
        .collect();
    (items[0].field.name.as_deref().unwrap(), values)
}

#[test]
fn test_hashes_fields_decomposition() {
    let mut rule = hashes_rule(&["SHA1=abc123", "MD5=def456", "md5|0011"]);
    let mut state = PipelineState::default();
    hashes_transformation(&["SHA1", "MD5"], "File")
        .apply(&mut rule, &mut state, &[], &[], false)
        .unwrap();

    let Detection::And(parts) = &rule.detection.named["selection"] else {
        panic!("expected And");
    };
    let Detection::AllOf(kept) = &parts[0] else {
        panic!("expected the kept items first");
    };
    assert_eq!(kept[0].field.name.as_deref(), Some("Image"));
    let Detection::AnyOf(groups) = &parts[1] else {
        panic!("expected an OR over hash fields");
    };
    assert_eq!(single_item(&groups[0]), ("FileSHA1", vec!["abc123"]));
    assert_eq!(single_item(&groups[1]), ("FileMD5", vec!["def456", "0011"]));
}

/// The detection a `Hashes` item with `modifiers` becomes, and the modifiers
/// of each per-algorithm item in it.
fn split_hashes(modifiers: &[Modifier]) -> (Detection, Vec<Vec<Modifier>>) {
    let mut rule = make_test_rule();
    rule.detection.named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("Hashes".to_string()), modifiers.to_vec()),
            values: ["MD5=aa", "SHA1=bb", "MD5=cc"]
                .iter()
                .map(|v| SigmaValue::String(SigmaString::new(v)))
                .collect(),
        }]),
    );
    let mut state = PipelineState::default();
    hashes_transformation(&["SHA1", "MD5"], "File")
        .apply(&mut rule, &mut state, &[], &[], false)
        .unwrap();
    let detection = rule.detection.named.remove("selection").unwrap();
    let (Detection::AnyOf(groups) | Detection::And(groups)) = &detection else {
        panic!("expected a group over hash fields, got {detection:?}");
    };
    let item_modifiers = groups
        .iter()
        .map(|group| match group {
            Detection::AllOf(items) => items[0].field.modifiers.clone(),
            other => panic!("expected AllOf, got {other:?}"),
        })
        .collect();
    (detection, item_modifiers)
}

#[test]
fn test_hashes_fields_keeps_the_item_logic() {
    use Modifier::{All, Cased, Contains, Neq};

    let (detection, modifiers) = split_hashes(&[Contains]);
    assert!(matches!(detection, Detection::AnyOf(_)));
    assert_eq!(modifiers, vec![vec![], vec![]]);

    // not (md5 or sha1) is (not md5) and (not sha1).
    let (detection, modifiers) = split_hashes(&[Contains, Neq]);
    assert!(matches!(detection, Detection::And(_)));
    assert_eq!(modifiers, vec![vec![Neq], vec![Neq]]);

    // Every value must match; `all` stays only where a field has several.
    let (detection, modifiers) = split_hashes(&[Contains, All]);
    assert!(matches!(detection, Detection::And(_)));
    assert_eq!(modifiers, vec![vec![All], vec![]]);

    // not (md5 and sha1) is (not md5) or (not sha1).
    let (detection, modifiers) = split_hashes(&[Contains, All, Neq]);
    assert!(matches!(detection, Detection::AnyOf(_)));
    assert_eq!(modifiers, vec![vec![All, Neq], vec![Neq]]);

    let (_, modifiers) = split_hashes(&[Cased]);
    assert_eq!(modifiers, vec![vec![Cased], vec![Cased]]);
}

#[test]
fn test_hashes_fields_infers_algorithm_from_length_and_strips_wildcards() {
    let md5 = "0123456789abcdef0123456789abcdef";
    let sha256 = "0".repeat(64);
    let mut rule = hashes_rule(&[&format!("*{md5}*"), &sha256, "SHA512=short"]);
    let mut state = PipelineState::default();
    hashes_transformation(&["MD5", "SHA256"], "")
        .apply(&mut rule, &mut state, &[], &[], false)
        .unwrap();

    let Detection::And(parts) = &rule.detection.named["selection"] else {
        panic!("expected And");
    };
    let Detection::AnyOf(groups) = &parts[1] else {
        panic!("expected an OR over hash fields");
    };
    assert_eq!(groups.len(), 2);
    assert_eq!(single_item(&groups[0]), ("MD5", vec![md5]));
    assert_eq!(single_item(&groups[1]), ("SHA256", vec![sha256.as_str()]));
}

#[test]
fn test_hashes_fields_without_valid_algorithm_is_an_error() {
    let mut rule = hashes_rule(&["SHA256=abc123", "IMPHASH=def456"]);
    let mut state = PipelineState::default();
    let err = hashes_transformation(&[], "File")
        .apply(&mut rule, &mut state, &[], &[], false)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("no valid hash algorithm found in field 'Hashes'"),
        "{err}"
    );
}

#[test]
fn test_hashes_fields_honors_field_to_parse_and_item_conditions() {
    let mut rule = hashes_rule(&["MD5=abc"]);
    let mut state = PipelineState::default();
    let only_hash = Transformation::HashesFields {
        valid_hash_algos: vec!["MD5".to_string()],
        field_prefix: String::new(),
        drop_algo_prefix: false,
        field_to_parse: vec!["Hash".to_string()],
    };
    only_hash
        .apply(&mut rule, &mut state, &[], &[], false)
        .unwrap();
    assert!(matches!(
        rule.detection.named["selection"],
        Detection::AllOf(_)
    ));

    let excluded = vec![FieldNameCondition::ExcludeFields {
        matcher: crate::pipeline::conditions::FieldMatcher::Plain(vec!["Hashes".to_string()]),
    }];
    hashes_transformation(&["MD5"], "")
        .apply(&mut rule, &mut state, &[], &excluded, false)
        .unwrap();
    assert!(matches!(
        rule.detection.named["selection"],
        Detection::AllOf(_)
    ));
}

#[test]
fn test_map_string() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert("whoami".to_string(), vec!["who_am_i".to_string()]);
    let t = Transformation::MapString { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "who_am_i");
        } else {
            panic!("Expected String value");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_map_string_no_match() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert("nonexistent".to_string(), vec!["replaced".to_string()]);
    let t = Transformation::MapString { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    // Values should be unchanged
    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det
        && let SigmaValue::String(s) = &items[0].values[0]
    {
        assert_eq!(s.original, "whoami");
    }
}

#[test]
fn test_set_value() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::SetValue {
        value: SigmaValue::String(SigmaString::new("FIXED")),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        for item in items {
            assert_eq!(item.values.len(), 1);
            if let SigmaValue::String(s) = &item.values[0] {
                assert_eq!(s.original, "FIXED");
            }
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_convert_type_string_to_int() {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("EventID".to_string()), vec![]),
            values: vec![SigmaValue::String(SigmaString::new("4688"))],
        }]),
    );
    let mut rule = make_test_rule();
    rule.detection.named = named;

    let mut state = PipelineState::default();
    let t = Transformation::ConvertType {
        target_type: "int".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert!(matches!(items[0].values[0], SigmaValue::Integer(4688)));
    } else {
        panic!("Expected AllOf");
    }
}

fn convert(
    target_type: &str,
    field: FieldSpec,
    values: Vec<SigmaValue>,
) -> Result<Vec<SigmaValue>> {
    let mut rule = make_test_rule();
    rule.detection.named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem { field, values }]),
    );
    let t = Transformation::ConvertType {
        target_type: target_type.to_string(),
    };
    t.apply(&mut rule, &mut PipelineState::default(), &[], &[], false)?;
    let Detection::AllOf(items) = &rule.detection.named["selection"] else {
        panic!("expected AllOf");
    };
    Ok(items[0].values.clone())
}

fn plain_field(name: &str) -> FieldSpec {
    FieldSpec::new(Some(name.to_string()), vec![])
}

#[test]
fn test_convert_type_num() {
    let values = convert(
        "num",
        plain_field("EventID"),
        vec![
            SigmaValue::String(SigmaString::new("4688")),
            SigmaValue::String(SigmaString::new(" 4.5 ")),
            SigmaValue::Integer(7),
            SigmaValue::Null,
        ],
    )
    .unwrap();
    assert_eq!(
        values,
        vec![
            SigmaValue::Integer(4688),
            SigmaValue::Float(4.5),
            SigmaValue::Integer(7),
            SigmaValue::Null,
        ]
    );
}

#[test]
fn test_convert_type_rejects_unconvertible_values() {
    for (target, value) in [
        ("num", SigmaValue::String(SigmaString::new("foo"))),
        ("num", SigmaValue::String(SigmaString::new("4*"))),
        ("num", SigmaValue::Bool(true)),
        ("int", SigmaValue::String(SigmaString::new("4.5"))),
        ("float", SigmaValue::String(SigmaString::new("x"))),
        ("bool", SigmaValue::String(SigmaString::new("maybe"))),
    ] {
        let err = convert(target, plain_field("F"), vec![value.clone()])
            .expect_err("unconvertible value should be rejected");
        let msg = format!("{err}");
        assert!(
            msg.contains("can't be converted") && msg.contains(target) && msg.contains("Test Rule"),
            "{target} {value:?}: {msg}"
        );
    }
}

#[test]
fn test_convert_type_skips_typed_values() {
    for (modifier, value) in [
        (Modifier::Re, SigmaValue::from_raw_string("^a.*$")),
        (
            Modifier::Cidr,
            SigmaValue::String(SigmaString::new("10.0.0.0/8")),
        ),
        (
            Modifier::FieldRef,
            SigmaValue::String(SigmaString::new("Other")),
        ),
        (Modifier::Exists, SigmaValue::Bool(true)),
    ] {
        let field = FieldSpec::new(Some("F".to_string()), vec![modifier]);
        let values = convert("num", field, vec![value.clone()]).unwrap();
        assert_eq!(values, vec![value]);
    }
}

#[test]
fn parse_convert_type_target_type() {
    use crate::pipeline::parse_pipeline;

    let pipeline = |target: &str| {
        parse_pipeline(&format!(
            "name: t\ntransformations:\n  - type: convert_type\n{target}"
        ))
    };
    let Transformation::ConvertType { target_type } =
        &pipeline("").unwrap().transformations[0].transformation
    else {
        panic!("expected ConvertType");
    };
    assert_eq!(target_type, "str");
    assert!(pipeline("    target_type: num\n").is_ok());
    for bad in ["    target_type: number\n", "    target_type: 5\n"] {
        let err = pipeline(bad).expect_err("invalid target_type should be rejected");
        assert!(format!("{err}").contains("target_type"), "{err}");
    }
}

#[test]
fn test_convert_type_int_to_string() {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("EventID".to_string()), vec![]),
            values: vec![SigmaValue::Integer(4688)],
        }]),
    );
    let mut rule = make_test_rule();
    rule.detection.named = named;

    let mut state = PipelineState::default();
    let t = Transformation::ConvertType {
        target_type: "str".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "4688");
        } else {
            panic!("Expected String");
        }
    }
}

#[test]
fn test_convert_type_to_bool() {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("Enabled".to_string()), vec![]),
            values: vec![SigmaValue::String(SigmaString::new("true"))],
        }]),
    );
    let mut rule = make_test_rule();
    rule.detection.named = named;

    let mut state = PipelineState::default();
    let t = Transformation::ConvertType {
        target_type: "bool".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert!(matches!(items[0].values[0], SigmaValue::Bool(true)));
    }
}

#[test]
fn test_regex_noop() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::Regex;
    let result = t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert!(!result); // no-op returns false
}

#[test]
fn test_add_field() {
    let mut rule = make_test_rule();
    assert!(rule.fields.is_empty());

    let mut state = PipelineState::default();
    let t = Transformation::AddField {
        field: "EventID".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(rule.fields, vec!["EventID".to_string()]);

    // Adding again should not duplicate
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(rule.fields, vec!["EventID".to_string()]);
}

#[test]
fn test_remove_field() {
    let mut rule = make_test_rule();
    rule.fields = vec!["EventID".to_string(), "CommandLine".to_string()];

    let mut state = PipelineState::default();
    let t = Transformation::RemoveField {
        field: "EventID".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(rule.fields, vec!["CommandLine".to_string()]);
}

#[test]
fn test_set_field() {
    let mut rule = make_test_rule();
    rule.fields = vec!["old".to_string()];

    let mut state = PipelineState::default();
    let t = Transformation::SetField {
        fields: vec!["new1".to_string(), "new2".to_string()],
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(rule.fields, vec!["new1".to_string(), "new2".to_string()]);
}

#[test]
fn test_set_custom_attribute() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::SetCustomAttribute {
        attribute: "custom.key".to_string(),
        value: "custom_value".to_string(),
    };
    let result = t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert!(result);
    assert_eq!(
        rule.custom_attributes
            .get("custom.key")
            .and_then(|v| v.as_str()),
        Some("custom_value")
    );
}

#[test]
fn test_case_transformation_lower() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::CaseTransformation {
        case_type: "lower".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // "whoami" is already lowercase
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "whoami");
        }
        // "\\cmd.exe" stays the same
        if let SigmaValue::String(s) = &items[1].values[0] {
            assert_eq!(s.original, "\\cmd.exe");
        }
    }
}

#[test]
fn test_case_transformation_upper() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::CaseTransformation {
        case_type: "upper".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "WHOAMI");
        }
        if let SigmaValue::String(s) = &items[1].values[0] {
            assert_eq!(s.original, "\\CMD.EXE");
        }
    }
}

/// A rule with one plain item and one `re`, `cidr`, and `fieldref` item.
fn make_typed_value_rule() -> SigmaRule {
    let mut rule = make_test_rule();
    let item = |field: &str, modifiers: Vec<Modifier>, value: SigmaValue| DetectionItem {
        field: FieldSpec::new(Some(field.to_string()), modifiers),
        values: vec![value],
    };
    rule.detection.named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![
            item(
                "CommandLine",
                vec![],
                SigmaValue::String(SigmaString::new("run 10")),
            ),
            item(
                "CommandLine",
                vec![Modifier::Re],
                SigmaValue::from_raw_string(r"^run \d+$"),
            ),
            item(
                "SourceIp",
                vec![Modifier::Cidr],
                SigmaValue::String(SigmaString::new("10.0.0.0/8")),
            ),
            item(
                "User",
                vec![Modifier::FieldRef],
                SigmaValue::String(SigmaString::new("run")),
            ),
        ]),
    );
    rule
}

fn item_strings(rule: &SigmaRule) -> Vec<String> {
    let Detection::AllOf(items) = &rule.detection.named["selection"] else {
        panic!("expected AllOf");
    };
    items
        .iter()
        .map(|item| match &item.values[0] {
            SigmaValue::String(s) => s.original.clone(),
            other => panic!("expected a string value, got {other:?}"),
        })
        .collect()
}

#[test]
fn test_string_value_transformations_skip_typed_values() {
    let typed = [r"^run \d+$", "10.0.0.0/8", "run"];
    let cases = [
        (
            Transformation::CaseTransformation {
                case_type: "upper".to_string(),
            },
            "RUN 10",
        ),
        (
            Transformation::ReplaceString {
                regex: "run|10|d".to_string(),
                replacement: "x".to_string(),
                skip_special: false,
                interpret_special: false,
            },
            "x x",
        ),
        (
            Transformation::MapString {
                mapping: [r"^run \d+$", "10.0.0.0/8", "run", "run 10"]
                    .into_iter()
                    .map(|k| (k.to_string(), vec!["mapped".to_string()]))
                    .collect(),
            },
            "mapped",
        ),
    ];
    for (t, plain) in cases {
        let mut rule = make_typed_value_rule();
        let mut state = PipelineState::default();
        t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
        let values = item_strings(&rule);
        assert_eq!(values[0], plain, "{t:?} should rewrite the plain value");
        assert_eq!(values[1..], typed, "{t:?} should leave typed values alone");
    }
}

#[test]
fn test_nest_transformation() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // Create a nested pipeline: prefix + suffix in one nest
    let items = vec![
        super::super::TransformationItem {
            id: Some("inner_prefix".to_string()),
            transformation: Transformation::FieldNamePrefix {
                prefix: "winlog.".to_string(),
            },
            rule_conditions: Default::default(),
            detection_item_conditions: Default::default(),
            field_name_conditions: Default::default(),
        },
        super::super::TransformationItem {
            id: Some("inner_suffix".to_string()),
            transformation: Transformation::FieldNameSuffix {
                suffix: ".keyword".to_string(),
            },
            rule_conditions: Default::default(),
            detection_item_conditions: Default::default(),
            field_name_conditions: Default::default(),
        },
    ];

    let t = Transformation::Nest { items };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(
            items[0].field.name,
            Some("winlog.CommandLine.keyword".to_string())
        );
        assert_eq!(
            items[1].field.name,
            Some("winlog.ParentImage.keyword".to_string())
        );
    } else {
        panic!("Expected AllOf");
    }

    // Check inner items were tracked
    assert!(state.was_applied("inner_prefix"));
    assert!(state.was_applied("inner_suffix"));
}

// =========================================================================
// Untested transformation types
// =========================================================================

#[test]
fn test_field_name_prefix_mapping() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert("Command".to_string(), "process.".to_string());
    mapping.insert("Parent".to_string(), "process.parent.".to_string());

    let t = Transformation::FieldNamePrefixMapping { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // "CommandLine" starts with "Command" → "process." + "Line"
        assert_eq!(items[0].field.name, Some("process.Line".to_string()));
        // "ParentImage" starts with "Parent" → "process.parent." + "Image"
        assert_eq!(
            items[1].field.name,
            Some("process.parent.Image".to_string())
        );
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_field_name_prefix_mapping_no_match() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert("NoMatch".to_string(), "replaced.".to_string());

    let t = Transformation::FieldNamePrefixMapping { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    // Fields should be unchanged — no prefix matched
    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items[0].field.name, Some("CommandLine".to_string()));
        assert_eq!(items[1].field.name, Some("ParentImage".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_wildcard_placeholders_replaces_unresolved() {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("User".to_string()), vec![Modifier::Expand]),
            values: vec![SigmaValue::String(SigmaString::new("%unknown_var%"))],
        }]),
    );

    let mut rule = SigmaRule {
        sigma_version: None,
        title: "Test".to_string(),
        logsource: LogSource::default(),
        detection: Detections {
            named,
            conditions: vec![ConditionExpr::Identifier("selection".to_string())],
            condition_strings: vec!["selection".to_string()],
            timeframe: None,
        },
        id: None,
        name: None,
        related: vec![],
        taxonomy: None,
        status: None,
        description: None,
        license: None,
        author: None,
        references: vec![],
        date: None,
        modified: None,
        fields: vec![],
        falsepositives: vec![],
        level: None,
        tags: vec![],
        scope: vec![],
        custom_attributes: HashMap::new(),
    };

    let mut state = PipelineState::default();
    // No vars set — placeholder should be replaced with wildcard
    let t = Transformation::WildcardPlaceholders {
        include: None,
        exclude: None,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "*", "unresolved placeholder should become *");
        } else {
            panic!("Expected String value");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_wildcard_placeholders_replace_known_var() {
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![DetectionItem {
            field: FieldSpec::new(Some("User".to_string()), vec![Modifier::Expand]),
            values: vec![SigmaValue::String(SigmaString::new("%admin%"))],
        }]),
    );

    let mut rule = SigmaRule {
        sigma_version: None,
        title: "Test".to_string(),
        logsource: LogSource::default(),
        detection: Detections {
            named,
            conditions: vec![ConditionExpr::Identifier("selection".to_string())],
            condition_strings: vec!["selection".to_string()],
            timeframe: None,
        },
        id: None,
        name: None,
        related: vec![],
        taxonomy: None,
        status: None,
        description: None,
        license: None,
        author: None,
        references: vec![],
        date: None,
        modified: None,
        fields: vec![],
        falsepositives: vec![],
        level: None,
        tags: vec![],
        scope: vec![],
        custom_attributes: HashMap::new(),
    };

    let mut state = PipelineState::default();
    state
        .vars
        .insert("admin".to_string(), vec!["root".to_string()]);

    // WildcardPlaceholders replaces every handled placeholder, even known vars.
    let t = Transformation::WildcardPlaceholders {
        include: None,
        exclude: None,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "*");
        } else {
            panic!("Expected String value");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_detection_item_failure_fires_on_match() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // Condition that matches the "whoami" value in CommandLine
    let det_conds = vec![DetectionItemCondition::MatchString {
        regex: regex::Regex::new(r"\*whoami").unwrap(),
        negate: false,
        cond: ValueMatch::Any,
    }];

    let t = Transformation::DetectionItemFailure {
        message: "Unsupported detection item".to_string(),
    };
    let result = t.apply(&mut rule, &mut state, &det_conds, &[], false);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("Unsupported detection item"));
}

#[test]
fn test_detection_item_failure_skips_on_no_match() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // Condition that does NOT match any value
    let det_conds = vec![DetectionItemCondition::MatchString {
        regex: regex::Regex::new("nonexistent_value").unwrap(),
        negate: false,
        cond: ValueMatch::Any,
    }];

    let t = Transformation::DetectionItemFailure {
        message: "Should not fire".to_string(),
    };
    let result = t.apply(&mut rule, &mut state, &det_conds, &[], false);
    assert!(result.is_ok());
    assert!(!result.unwrap()); // returns false (not applied)
}

#[test]
fn test_query_expression_placeholders_stores_in_state() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::QueryExpressionPlaceholders {
        expression: "{field}={value}".to_string(),
    };
    let result = t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert!(result);
    let stored = state.get_state("query_expression_template").unwrap();
    assert_eq!(stored.as_str().unwrap(), "{field}={value}");
}

// =========================================================================
// Edge cases: add_condition negated
// =========================================================================

#[test]
fn test_add_condition_negated() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut conds = HashMap::new();
    conds.insert(
        "User".to_string(),
        vec![SigmaValue::String(SigmaString::new("SYSTEM"))],
    );
    let t = Transformation::AddCondition {
        conditions: conds,
        field_refs: HashMap::new(),
        negated: true,
        prepend: false,
        name: None,
        template: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    // The condition should be AND NOT (negated)
    assert_eq!(rule.detection.conditions.len(), 1);
    if let ConditionExpr::And(parts) = &rule.detection.conditions[0] {
        assert_eq!(parts.len(), 2);
        // Second part should be Not(...)
        assert!(
            matches!(&parts[1], ConditionExpr::Not(_)),
            "Expected negated condition, got: {:?}",
            parts[1]
        );
    } else {
        panic!("Expected And condition");
    }
}

#[test]
fn test_add_condition_negated_multi_value() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut conds = HashMap::new();
    conds.insert(
        "EventID".to_string(),
        vec![
            SigmaValue::Integer(1),
            SigmaValue::Integer(2),
            SigmaValue::Integer(3),
        ],
    );
    let t = Transformation::AddCondition {
        conditions: conds,
        field_refs: HashMap::new(),
        negated: true,
        prepend: false,
        name: None,
        template: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    // The condition should be AND NOT (EventID 1 OR 2 OR 3)
    assert_eq!(rule.detection.conditions.len(), 1);
    if let ConditionExpr::And(parts) = &rule.detection.conditions[0] {
        assert_eq!(parts.len(), 2);
        // Second part should be Not(...)
        assert!(
            matches!(&parts[1], ConditionExpr::Not(_)),
            "Expected negated condition, got: {:?}",
            parts[1]
        );
    } else {
        panic!("Expected And condition");
    }

    // The injected named detection carries a single DetectionItem with 3
    // integer values (OR-linked per add_condition multi-value semantics)
    let added = rule
        .detection
        .named
        .iter()
        .find(|(k, _)| k.starts_with("__pipeline_cond_"))
        .map(|(_, v)| v)
        .expect("pipeline condition detection added");
    let Detection::AllOf(items) = added else {
        panic!("expected AllOf, got: {added:?}");
    };
    assert_eq!(items.len(), 1);
    let id_item = &items[0];
    assert_eq!(id_item.field.name.as_deref(), Some("EventID"));
    assert_eq!(id_item.values.len(), 3);
    assert_eq!(&id_item.values[0], &SigmaValue::Integer(1));
    assert_eq!(&id_item.values[1], &SigmaValue::Integer(2));
    assert_eq!(&id_item.values[2], &SigmaValue::Integer(3));
}

#[test]
fn test_add_condition_field_refs_lowers_to_fieldref_modifier() {
    use rsigma_parser::{Detection, Modifier};

    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut field_refs = HashMap::new();
    field_refs.insert("evt.pid".to_string(), "thread.pid".to_string());
    let t = Transformation::AddCondition {
        conditions: HashMap::new(),
        field_refs,
        // Negated so this expresses an inequality (`evt.pid != thread.pid`),
        // the shape the Fibratus create_remote_thread macro needs.
        negated: true,
        prepend: true,
        name: None,
        template: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    // The injected named detection carries a single fieldref item whose
    // value is the *target field name*, not a string literal.
    let added = rule
        .detection
        .named
        .iter()
        .find(|(k, _)| k.starts_with("__pipeline_cond_"))
        .map(|(_, v)| v)
        .expect("pipeline condition detection added");
    let Detection::AllOf(items) = added else {
        panic!("expected AllOf, got: {added:?}");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].field.name.as_deref(), Some("evt.pid"));
    assert!(items[0].field.has_modifier(Modifier::FieldRef));
    assert_eq!(
        items[0].values,
        vec![SigmaValue::String(SigmaString::new("thread.pid"))],
    );

    // The reference is wrapped under a NOT (negated inequality).
    if let ConditionExpr::And(parts) = &rule.detection.conditions[0] {
        assert!(
            matches!(&parts[0], ConditionExpr::Not(_)),
            "prepended negated fieldref should be the first AND operand, got: {:?}",
            parts[0],
        );
    } else {
        panic!("Expected And condition");
    }
}

#[test]
fn parse_add_condition_with_field_refs() {
    use crate::pipeline::parse_pipeline;

    let yaml = r#"
name: t
priority: 1
transformations:
  - id: add_remote
    type: add_condition
    prepend: true
    negated: true
    field_refs:
      evt.pid: thread.pid
"#;
    let pipeline = parse_pipeline(yaml).unwrap();
    let Transformation::AddCondition {
        field_refs,
        negated,
        prepend,
        ..
    } = &pipeline.transformations[0].transformation
    else {
        panic!("expected AddCondition");
    };
    assert!(*negated);
    assert!(*prepend);
    assert_eq!(
        field_refs.get("evt.pid").map(String::as_str),
        Some("thread.pid")
    );
}

// =========================================================================
// Edge cases: detection_item_conditions with transformations
// =========================================================================

#[test]
fn test_replace_string_with_detection_item_condition() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // Only replace in items where value matches "whoami"
    let det_conds = vec![DetectionItemCondition::MatchString {
        regex: regex::Regex::new(r"\*whoami").unwrap(),
        negate: false,
        cond: ValueMatch::Any,
    }];

    let t = Transformation::ReplaceString {
        regex: r"whoami".to_string(),
        replacement: "REPLACED".to_string(),
        skip_special: false,
        interpret_special: false,
    };
    t.apply(&mut rule, &mut state, &det_conds, &[], false)
        .unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // CommandLine value matches → replaced
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "REPLACED");
        }
        // ParentImage value "\\cmd.exe" does NOT match → unchanged
        if let SigmaValue::String(s) = &items[1].values[0] {
            assert_eq!(s.original, "\\cmd.exe");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_set_value_with_is_null_condition() {
    // Create a rule with a null value
    let mut named = HashMap::new();
    named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![
            DetectionItem {
                field: FieldSpec::new(Some("FieldA".to_string()), vec![]),
                values: vec![SigmaValue::Null],
            },
            DetectionItem {
                field: FieldSpec::new(Some("FieldB".to_string()), vec![]),
                values: vec![SigmaValue::String(SigmaString::new("value"))],
            },
        ]),
    );

    let mut rule = make_test_rule();
    rule.detection.named = named;
    let mut state = PipelineState::default();

    // Only apply set_value to items with null values
    let det_conds = vec![DetectionItemCondition::IsNull {
        negate: false,
        cond: ValueMatch::Any,
    }];

    let t = Transformation::SetValue {
        value: SigmaValue::String(SigmaString::new("DEFAULT")),
    };
    t.apply(&mut rule, &mut state, &det_conds, &[], false)
        .unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // FieldA had null → should be replaced
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "DEFAULT");
        } else {
            panic!("Expected String after set_value on null");
        }
        // FieldB had "value" → should be unchanged
        if let SigmaValue::String(s) = &items[1].values[0] {
            assert_eq!(s.original, "value");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_drop_detection_item_with_match_string_condition() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // Drop items where values match "whoami"
    let det_conds = vec![DetectionItemCondition::MatchString {
        regex: regex::Regex::new(r"\*whoami").unwrap(),
        negate: false,
        cond: ValueMatch::Any,
    }];

    let t = Transformation::DropDetectionItem;
    t.apply(&mut rule, &mut state, &det_conds, &[], false)
        .unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items.len(), 1);
        // Only ParentImage should remain
        assert_eq!(items[0].field.name, Some("ParentImage".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

// =========================================================================
// Edge case: field_name_cond_not (negated field name conditions)
// =========================================================================

#[test]
fn test_field_name_mapping_with_cond_not() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // IncludeFields for CommandLine, but negated → apply to everything EXCEPT CommandLine
    let field_conds = vec![FieldNameCondition::IncludeFields {
        matcher: super::super::conditions::FieldMatcher::Plain(vec!["CommandLine".to_string()]),
    }];

    let mut mapping = HashMap::new();
    mapping.insert("CommandLine".to_string(), vec!["cmd".to_string()]);
    mapping.insert("ParentImage".to_string(), vec!["parent".to_string()]);

    let t = Transformation::FieldNameMapping { mapping };
    // field_name_cond_not = true → negate the field condition
    t.apply(&mut rule, &mut state, &[], &field_conds, true)
        .unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // CommandLine should NOT be mapped (negated: included fields are excluded)
        assert_eq!(items[0].field.name, Some("CommandLine".to_string()));
        // ParentImage SHOULD be mapped (not in include list, negated = applies)
        assert_eq!(items[1].field.name, Some("parent".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

// =========================================================================
// Edge cases: empty inputs
// =========================================================================

#[test]
fn test_field_name_mapping_empty() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::FieldNameMapping {
        mapping: HashMap::new(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    // Fields should be unchanged
    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items[0].field.name, Some("CommandLine".to_string()));
        assert_eq!(items[1].field.name, Some("ParentImage".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_field_name_prefix_mapping_empty() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::FieldNamePrefixMapping {
        mapping: HashMap::new(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        assert_eq!(items[0].field.name, Some("CommandLine".to_string()));
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_map_string_empty_mapping() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::MapString {
        mapping: HashMap::new(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det
        && let SigmaValue::String(s) = &items[0].values[0]
    {
        assert_eq!(s.original, "whoami");
    }
}

#[test]
fn test_hashes_fields_drop_algo_prefix() {
    let mut rule = hashes_rule(&["MD5=abc123"]);
    let mut state = PipelineState::default();

    let t = Transformation::HashesFields {
        valid_hash_algos: vec!["MD5".to_string()],
        field_prefix: "Hash".to_string(),
        drop_algo_prefix: true,
        field_to_parse: vec!["Hashes".to_string()],
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let Detection::And(parts) = &rule.detection.named["selection"] else {
        panic!("expected And");
    };
    let Detection::AnyOf(groups) = &parts[1] else {
        panic!("expected an OR over hash fields");
    };
    assert_eq!(single_item(&groups[0]), ("Hash", vec!["abc123"]));
}

// =========================================================================
// Edge case: invalid regex in replace_string
// =========================================================================

#[test]
fn test_replace_string_invalid_regex() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::ReplaceString {
        regex: r"[invalid".to_string(), // unclosed bracket
        replacement: "x".to_string(),
        skip_special: false,
        interpret_special: false,
    };
    let result = t.apply(&mut rule, &mut state, &[], &[], false);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("bad regex"),
        "error should mention regex: {err}"
    );
}

// =========================================================================
// Edge case: detection_item_conditions with negate
// =========================================================================

#[test]
fn test_case_transformation_with_negated_match_string() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();

    // Negate: transform items that do NOT match "whoami"
    let det_conds = vec![DetectionItemCondition::MatchString {
        regex: regex::Regex::new(r"\*whoami").unwrap(),
        negate: true,
        cond: ValueMatch::Any,
    }];

    let t = Transformation::CaseTransformation {
        case_type: "upper".to_string(),
    };
    t.apply(&mut rule, &mut state, &det_conds, &[], false)
        .unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // CommandLine has "whoami" → negate means NOT matched → unchanged
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "whoami");
        }
        // ParentImage has "\\cmd.exe" → negate means matched → uppercased
        if let SigmaValue::String(s) = &items[1].values[0] {
            assert_eq!(s.original, "\\CMD.EXE");
        }
    } else {
        panic!("Expected AllOf");
    }
}

// =========================================================================
// Integration: multi-transformation chaining pipeline (YAML)
// =========================================================================

#[test]
fn test_multi_transformation_chaining_pipeline() {
    use crate::pipeline::parse_pipeline;

    let yaml = r#"
name: Multi-step Pipeline
transformations:
  - id: step1_map
    type: field_name_mapping
    mapping:
      CommandLine: process.command_line
      ParentImage: process.parent.executable
  - id: step2_prefix
    type: field_name_prefix
    prefix: "winlog."
    rule_conditions:
      - type: logsource
        product: windows
  - id: step3_case
    type: case_transformation
    case_type: upper
    field_name_conditions:
      - type: include_fields
        fields:
          - winlog.process.command_line
  - id: step4_attr
    type: set_custom_attribute
    attribute: rsigma.processed
    value: "true"
"#;
    let pipeline = parse_pipeline(yaml).unwrap();

    let mut rule = make_test_rule(); // Windows process_creation rule
    let mut state = PipelineState::new(pipeline.vars.clone());
    pipeline.apply(&mut rule, &mut state).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // step1: CommandLine → process.command_line
        // step2: process.command_line → winlog.process.command_line
        assert_eq!(
            items[0].field.name,
            Some("winlog.process.command_line".to_string())
        );
        // step3: case upper only on winlog.process.command_line
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "WHOAMI");
        }

        // ParentImage → process.parent.executable → winlog.process.parent.executable
        assert_eq!(
            items[1].field.name,
            Some("winlog.process.parent.executable".to_string())
        );
        // step3 does NOT apply to this field → value unchanged
        if let SigmaValue::String(s) = &items[1].values[0] {
            assert_eq!(s.original, "\\cmd.exe");
        }
    } else {
        panic!("Expected AllOf");
    }

    // step4: custom attribute was set
    assert_eq!(
        rule.custom_attributes
            .get("rsigma.processed")
            .and_then(|v| v.as_str()),
        Some("true")
    );

    // All steps should be tracked
    assert!(state.was_applied("step1_map"));
    assert!(state.was_applied("step2_prefix"));
    assert!(state.was_applied("step3_case"));
    assert!(state.was_applied("step4_attr"));
}

// =========================================================================
// MapString one-to-many tests
// =========================================================================

#[test]
fn test_map_string_one_to_many() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert(
        "whoami".to_string(),
        vec!["who".to_string(), "am_i".to_string(), "test".to_string()],
    );
    let t = Transformation::MapString { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // Original single value should expand to 3 values
        assert_eq!(items[0].values.len(), 3);
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "who");
        }
        if let SigmaValue::String(s) = &items[0].values[1] {
            assert_eq!(s.original, "am_i");
        }
        if let SigmaValue::String(s) = &items[0].values[2] {
            assert_eq!(s.original, "test");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_map_string_one_to_many_mixed() {
    // Test that non-matching values remain and only matching ones expand
    let yaml = r#"
title: Test Rule
logsource:
    product: windows
detection:
    selection:
        CommandLine:
            - whoami
            - ipconfig
    condition: selection
level: medium
"#;
    let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
    let mut rule = collection.rules[0].clone();
    let mut state = PipelineState::default();
    let mut mapping = HashMap::new();
    mapping.insert(
        "whoami".to_string(),
        vec!["who".to_string(), "am_i".to_string()],
    );
    // ipconfig is not in the mapping, should remain unchanged
    let t = Transformation::MapString { mapping };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        // "whoami" expanded to 2 + "ipconfig" stays = 3 total
        assert_eq!(items[0].values.len(), 3);
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "who");
        }
        if let SigmaValue::String(s) = &items[0].values[1] {
            assert_eq!(s.original, "am_i");
        }
        if let SigmaValue::String(s) = &items[0].values[2] {
            assert_eq!(s.original, "ipconfig");
        }
    } else {
        panic!("Expected AllOf");
    }
}

// =========================================================================
// ReplaceString skip_special tests
// =========================================================================

#[test]
fn test_replace_string_skip_special_preserves_wildcards() {
    // Value with wildcards written directly in YAML: "*whoami*"
    let yaml = r#"
title: Test Rule
logsource:
    product: windows
detection:
    selection:
        CommandLine: '*whoami*'
    condition: selection
level: medium
"#;
    let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
    let mut rule = collection.rules[0].clone();
    let mut state = PipelineState::default();
    let t = Transformation::ReplaceString {
        regex: r"whoami".to_string(),
        replacement: "REPLACED".to_string(),
        skip_special: true,
        interpret_special: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        let s = match &items[0].values[0] {
            SigmaValue::String(s) => s,
            _ => panic!("Expected String"),
        };
        // Wildcards should be preserved, plain part replaced
        assert!(s.contains_wildcards(), "Wildcards should be preserved");
        assert!(
            s.original.contains("REPLACED"),
            "Plain part should be replaced, got: {}",
            s.original
        );
        assert!(
            !s.original.contains("whoami"),
            "Original text should be gone"
        );
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_replace_string_skip_special_false_replaces_whole() {
    // Without skip_special, the entire original is replaced (wildcards treated as text)
    let yaml = r#"
title: Test Rule
logsource:
    product: windows
detection:
    selection:
        CommandLine: '*whoami*'
    condition: selection
level: medium
"#;
    let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
    let mut rule = collection.rules[0].clone();
    let mut state = PipelineState::default();
    let t = Transformation::ReplaceString {
        regex: r"\*".to_string(),
        replacement: "STAR".to_string(),
        skip_special: false,
        interpret_special: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        let s = match &items[0].values[0] {
            SigmaValue::String(s) => s,
            _ => panic!("Expected String"),
        };
        // skip_special=false replaces on the original string (which has literal * chars)
        assert!(
            s.original.contains("STAR"),
            "Wildcards in original should be replaced as text, got: {}",
            s.original
        );
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_replace_string_skip_special_plain_string() {
    // Plain string (no wildcards) with skip_special=true → should still replace
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let t = Transformation::ReplaceString {
        regex: r"whoami".to_string(),
        replacement: "REPLACED".to_string(),
        skip_special: true,
        interpret_special: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det
        && let SigmaValue::String(s) = &items[0].values[0]
    {
        assert_eq!(s.original, "REPLACED");
    }
}

// =========================================================================
// CaseTransformation snake_case tests
// =========================================================================

#[test]
fn test_case_transformation_snake_case() {
    let yaml = r#"
title: Test Rule
logsource:
    product: windows
detection:
    selection:
        CommandLine: CommandAndControl
    condition: selection
level: medium
"#;
    let collection = rsigma_parser::parse_sigma_yaml(yaml).unwrap();
    let mut rule = collection.rules[0].clone();
    let mut state = PipelineState::default();
    let t = Transformation::CaseTransformation {
        case_type: "snake_case".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det {
        if let SigmaValue::String(s) = &items[0].values[0] {
            assert_eq!(s.original, "command_and_control");
        } else {
            panic!("Expected String");
        }
    } else {
        panic!("Expected AllOf");
    }
}

#[test]
fn test_case_transformation_snake_case_already_lowercase() {
    let mut rule = make_test_rule(); // "whoami" is already lowercase
    let mut state = PipelineState::default();
    let t = Transformation::CaseTransformation {
        case_type: "snake_case".to_string(),
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let det = &rule.detection.named["selection"];
    if let Detection::AllOf(items) = det
        && let SigmaValue::String(s) = &items[0].values[0]
    {
        assert_eq!(s.original, "whoami"); // unchanged
    }
}

#[test]
fn parse_add_condition_with_list_values() {
    use crate::pipeline::parse_pipeline;

    let yaml = r#"
name: t
priority: 1
transformations:
  - id: add_list
    type: add_condition
    conditions:
      field_a: [val1, val2]
      field_b: single_val
"#;
    let pipeline = parse_pipeline(yaml).unwrap();
    let Transformation::AddCondition { conditions, .. } =
        &pipeline.transformations[0].transformation
    else {
        panic!("expected AddCondition");
    };
    let a = conditions.get("field_a").unwrap();
    assert_eq!(a.len(), 2);
    assert!(matches!(&a[0], SigmaValue::String(s) if s.original == "val1"));
    assert!(matches!(&a[1], SigmaValue::String(s) if s.original == "val2"));
    let b = conditions.get("field_b").unwrap();
    assert_eq!(b.len(), 1);
    assert!(matches!(&b[0], SigmaValue::String(s) if s.original == "single_val"));
}

#[test]
fn parse_add_condition_with_empty_sequence() {
    use crate::pipeline::parse_pipeline;

    let yaml = r#"
name: t
priority: 1
transformations:
  - id: add_empty
    type: add_condition
    conditions:
      field_a: []
      field_b: val
"#;
    let err = parse_pipeline(yaml).expect_err("empty sequence should be rejected");
    let msg = format!("{err}");
    assert!(
        msg.contains("empty sequence"),
        "error message should mention empty sequence: {err}"
    );
    assert!(
        msg.contains("field_a"),
        "error message should name the offending field 'field_a': {err}"
    );
}

#[test]
fn parse_add_condition_with_non_scalar_value() {
    use crate::pipeline::parse_pipeline;

    // A mapping and a nested sequence both stringify to a debug
    // representation that can never match, so both are rejected.
    for value in ["\n        nested: 1", "\n      - [1, 2]"] {
        let yaml = format!(
            r#"
name: t
priority: 1
transformations:
  - id: add_non_scalar
    type: add_condition
    conditions:
      field_a:{value}
"#
        );
        let err = parse_pipeline(&yaml).expect_err("non-scalar value should be rejected");
        let msg = format!("{err}");
        assert!(
            msg.contains("non-scalar") && msg.contains("field_a"),
            "error should name the offending field: {err}"
        );
    }
}

fn added_items(rule: &SigmaRule, name: &str) -> Vec<DetectionItem> {
    match rule.detection.named.get(name) {
        Some(Detection::AllOf(items)) => items.clone(),
        other => panic!("expected AllOf detection '{name}', got: {other:?}"),
    }
}

#[test]
fn test_add_condition_splits_modifier_key() {
    let mut rule = make_test_rule();
    let mut state = PipelineState::default();
    let mut conds = HashMap::new();
    conds.insert(
        "IpAddress|cidr".to_string(),
        vec![SigmaValue::String(SigmaString::new("209.0.0.0/16"))],
    );
    let t = Transformation::AddCondition {
        conditions: conds,
        field_refs: HashMap::new(),
        negated: true,
        prepend: false,
        name: Some("exclusion_range".to_string()),
        template: false,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let items = added_items(&rule, "exclusion_range");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].field.name.as_deref(), Some("IpAddress"));
    assert_eq!(items[0].field.modifiers, vec![Modifier::Cidr]);
    assert_eq!(
        items[0].values,
        vec![SigmaValue::String(SigmaString::new("209.0.0.0/16"))]
    );
}

#[test]
fn test_add_condition_template_keeps_regex_raw() {
    let mut rule = make_test_rule();
    rule.logsource.service = Some("sshd".to_string());
    let mut state = PipelineState::default();
    let mut conds = HashMap::new();
    conds.insert(
        "Path|re".to_string(),
        vec![SigmaValue::from_raw_string("^/var/log/$service/.*")],
    );
    conds.insert(
        "Image|endswith".to_string(),
        vec![SigmaValue::String(SigmaString::new("*\\$product.exe"))],
    );
    let t = Transformation::AddCondition {
        conditions: conds,
        field_refs: HashMap::new(),
        negated: false,
        prepend: false,
        name: Some("templated".to_string()),
        template: true,
    };
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    let items = added_items(&rule, "templated");
    let path = items
        .iter()
        .find(|i| i.field.name.as_deref() == Some("Path"))
        .unwrap();
    assert_eq!(path.field.modifiers, vec![Modifier::Re]);
    assert_eq!(
        path.values,
        vec![SigmaValue::from_raw_string("^/var/log/sshd/.*")]
    );
    let image = items
        .iter()
        .find(|i| i.field.name.as_deref() == Some("Image"))
        .unwrap();
    assert_eq!(image.field.modifiers, vec![Modifier::EndsWith]);
    assert_eq!(
        image.values,
        vec![SigmaValue::String(SigmaString::new("*\\windows.exe"))]
    );
}

#[test]
fn parse_add_condition_with_modifier_keys() {
    use crate::pipeline::parse_pipeline;

    let yaml = r#"
name: t
priority: 1
transformations:
  - id: add_modifiers
    type: add_condition
    conditions:
      CommandLine|contains|all: ['-enc', '*bypass*']
      Path|re: 'C:\\Users\\.*\.exe'
"#;
    let pipeline = parse_pipeline(yaml).unwrap();
    let Transformation::AddCondition { conditions, .. } =
        &pipeline.transformations[0].transformation
    else {
        panic!("expected AddCondition");
    };
    assert_eq!(
        conditions.get("CommandLine|contains|all").unwrap(),
        &vec![
            SigmaValue::String(SigmaString::new("-enc")),
            SigmaValue::String(SigmaString::new("*bypass*")),
        ]
    );
    // A regex keeps `*` and `?` literal instead of parsing them as wildcards.
    assert_eq!(
        conditions.get("Path|re").unwrap(),
        &vec![SigmaValue::from_raw_string(r"C:\\Users\\.*\.exe")]
    );
}

#[test]
fn parse_map_cidr_accepts_networks() {
    use crate::pipeline::parse_pipeline;

    let yaml = r#"
name: t
priority: 1
transformations:
  - id: widen
    type: map_cidr
    mapping:
      '10.0.0.0/8': '10.1.0.0/16'
      '192.168.0.0/16':
        - '192.168.0.0/16'
        - '208.118.0.0/16'
      'fc00::/7': ['fc00::/7', '2001:db8::/32']
      'fe80::/10': 'fe80::/10'
"#;
    let pipeline = parse_pipeline(yaml).unwrap();
    let Transformation::MapCidr { mapping } = &pipeline.transformations[0].transformation else {
        panic!("expected MapCidr");
    };
    let expected: HashMap<ipnet::IpNet, Vec<ipnet::IpNet>> = [
        (
            "10.0.0.0/8".parse().unwrap(),
            vec!["10.1.0.0/16".parse().unwrap()],
        ),
        (
            "192.168.0.0/16".parse().unwrap(),
            vec![
                "192.168.0.0/16".parse().unwrap(),
                "208.118.0.0/16".parse().unwrap(),
            ],
        ),
        (
            "fc00::/7".parse().unwrap(),
            vec![
                "fc00::/7".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ],
        ),
        (
            "fe80::/10".parse().unwrap(),
            vec!["fe80::/10".parse().unwrap()],
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(mapping, &expected);
}

#[test]
fn parse_map_cidr_rejects_invalid_input() {
    use crate::pipeline::parse_pipeline;

    let cases = [
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n",
            "map_cidr requires 'mapping'",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping: {}\n",
            "map_cidr 'mapping' must be a non-empty map of networks",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping: [a]\n",
            "map_cidr 'mapping' must be a non-empty map of networks",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      42: '10.0.0.0/8'\n",
            "map_cidr mapping keys must be strings",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      '10.0.0.1/8': '10.0.0.0/8'\n",
            "map_cidr mapping: invalid CIDR expression '10.0.0.1/8': host bits set",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      '10.0.0.0/8': 'nope/8'\n",
            "map_cidr mapping '10.0.0.0/8': invalid CIDR expression 'nope/8'",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      '10.0.0.0/8': '10.0.0.0/33'\n",
            "map_cidr mapping '10.0.0.0/8': invalid CIDR expression '10.0.0.0/33'",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      '10.0.0.0/8': []\n",
            "map_cidr mapping '10.0.0.0/8' must be a network or a non-empty list of networks",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      '10.0.0.0/8': 42\n",
            "map_cidr mapping '10.0.0.0/8' must be a network or a non-empty list of networks",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      '10.0.0.0/8':\n        - '10.0.0.0/8'\n        - 42\n",
            "map_cidr mapping '10.0.0.0/8' must be a network or a non-empty list of networks",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mapping:\n      'fe80::/10': 'fe80::/10'\n      'fe80:0::/10': '2001:db8::/32'\n",
            "map_cidr mapping lists fe80::/10 twice",
        ),
        (
            "transformations:\n  - id: widen\n    type: map_cidr\n    mappings:\n      '10.0.0.0/8': '10.0.0.0/8'\n",
            "unknown key 'mappings' in transformation item",
        ),
    ];
    for (body, expected) in cases {
        let yaml = format!("name: t\npriority: 1\n{body}");
        let err = parse_pipeline(&yaml).expect_err("should be rejected");
        let msg = format!("{err}");
        assert!(msg.contains(expected), "expected '{expected}' in '{msg}'");
    }
}

#[test]
fn parse_add_condition_rejects_invalid_modifier() {
    use crate::pipeline::parse_pipeline;

    for key in ["IpAddress|cidrr", "User|not"] {
        let yaml = format!(
            r#"
name: t
priority: 1
transformations:
  - id: add_invalid
    type: add_condition
    conditions:
      {key}: value
"#
        );
        let err = parse_pipeline(&yaml).expect_err("invalid modifier should be rejected");
        let msg = format!("{err}");
        assert!(
            msg.contains("add_condition") && msg.contains(key),
            "error should name the offending key: {err}"
        );
    }
}

#[test]
fn field_name_mapping_branches_are_capped_per_rule() {
    // 12 items with 2 alternatives each give 4096 branches per selection, at
    // the per-selection cap. Four selections fit the per-rule cap, five do
    // not.
    let mapping: HashMap<String, Vec<String>> = (0..12)
        .map(|i| (format!("F{i}"), vec![format!("a{i}"), format!("b{i}")]))
        .collect();
    let rule_with = |selections: usize| {
        let mut yaml =
            String::from("title: Many Selections\nlogsource:\n  product: windows\ndetection:\n");
        for s in 0..selections {
            yaml.push_str(&format!("  sel{s}:\n"));
            for i in 0..12 {
                yaml.push_str(&format!("    F{i}: v{s}\n"));
            }
        }
        yaml.push_str("  condition: 1 of sel*\n");
        rsigma_parser::parse_sigma_yaml(&yaml)
            .unwrap()
            .rules
            .remove(0)
    };
    let transformation = Transformation::FieldNameMapping { mapping };

    let mut fits = rule_with(4);
    transformation
        .apply(&mut fits, &mut PipelineState::default(), &[], &[], false)
        .unwrap();

    let mut over = rule_with(5);
    let message = transformation
        .apply(&mut over, &mut PipelineState::default(), &[], &[], false)
        .expect_err("five selections exceed the per-rule cap")
        .to_string();
    assert!(message.contains("16384"), "{message}");
    assert!(message.contains("Many Selections"), "{message}");
}

#[test]
fn placeholder_values_are_capped_per_rule() {
    let rule_with = |values: usize| {
        let mut yaml = String::from(
            "title: Many Placeholders\nlogsource:\n  product: windows\ndetection:\n  sel:\n    User|expand:\n",
        );
        for _ in 0..values {
            yaml.push_str("      - '%big%'\n");
        }
        yaml.push_str("  condition: sel\n");
        rsigma_parser::parse_sigma_yaml(&yaml)
            .unwrap()
            .rules
            .remove(0)
    };
    let mut state = PipelineState::default();
    state.vars.insert(
        "big".to_string(),
        (0..MAX_PLACEHOLDER_COMBINATIONS)
            .map(|i| format!("user{i}"))
            .collect(),
    );
    let transformation = Transformation::ValuePlaceholders {
        allow_unresolved: false,
        include: None,
        exclude: None,
    };

    let mut fits = rule_with(16);
    transformation
        .apply(&mut fits, &mut state, &[], &[], false)
        .unwrap();

    let mut over = rule_with(17);
    let message = transformation
        .apply(&mut over, &mut state, &[], &[], false)
        .expect_err("17 full expansions exceed the per-rule cap")
        .to_string();
    assert!(message.contains("65536"), "{message}");
    assert!(message.contains("Many Placeholders"), "{message}");
}

// ============================================================================
// MapCidr tests
// ============================================================================

/// A rule with a single `cidr` item listing the given networks.
fn make_cidr_rule(field: &str, modifiers: Vec<Modifier>, values: Vec<&str>) -> SigmaRule {
    let mut rule = make_test_rule();
    let item = DetectionItem {
        field: FieldSpec::new(Some(field.to_string()), modifiers),
        values: values
            .into_iter()
            .map(|value| SigmaValue::String(SigmaString::new(value)))
            .collect(),
    };
    rule.detection
        .named
        .insert("selection".to_string(), Detection::AllOf(vec![item]));
    rule
}

fn map_cidr(entries: &[(&str, &[&str])]) -> Transformation {
    Transformation::MapCidr {
        mapping: entries
            .iter()
            .map(|(key, values)| {
                (
                    key.parse::<ipnet::IpNet>().unwrap(),
                    values
                        .iter()
                        .map(|value| value.parse::<ipnet::IpNet>().unwrap())
                        .collect(),
                )
            })
            .collect(),
    }
}

fn cidr_item_originals(rule: &SigmaRule) -> Vec<String> {
    let Detection::AllOf(items) = &rule.detection.named["selection"] else {
        panic!("expected AllOf");
    };
    items[0]
        .values
        .iter()
        .map(|value| match value {
            SigmaValue::String(s) => s.original.clone(),
            other => panic!("expected a string value, got {other:?}"),
        })
        .collect()
}

#[test]
fn test_map_cidr_one_to_one() {
    let mut rule = make_cidr_rule("SourceIp", vec![Modifier::Cidr], vec!["10.0.0.0/8"]);
    let mut state = PipelineState::default();
    let t = map_cidr(&[("10.0.0.0/8", &["10.1.0.0/16"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(cidr_item_originals(&rule), ["10.1.0.0/16"]);
}

#[test]
fn test_map_cidr_one_to_many_inserts_after_matched_value() {
    let mut rule = make_cidr_rule(
        "SourceIp",
        vec![Modifier::Cidr],
        vec!["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"],
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[(
        "192.168.0.0/16",
        &["192.168.0.0/16", "208.118.0.0/16", "208.120.0.0/16"],
    )]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(
        cidr_item_originals(&rule),
        [
            "10.0.0.0/8",
            "192.168.0.0/16",
            "208.118.0.0/16",
            "208.120.0.0/16",
            "172.16.0.0/12"
        ]
    );
}

#[test]
fn test_map_cidr_matches_ipv6_spelling_equality() {
    let mut rule = make_cidr_rule("SourceIp", vec![Modifier::Cidr], vec!["fe80:0::/10"]);
    let mut state = PipelineState::default();
    let t = map_cidr(&[("fe80::/10", &["2001:db8::/32"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(cidr_item_originals(&rule), ["2001:db8::/32"]);
}

#[test]
fn test_map_cidr_does_not_match_by_containment() {
    for (key, value) in [("10.0.0.0/8", "10.1.0.0/16"), ("10.1.0.0/16", "10.0.0.0/8")] {
        let mut rule = make_cidr_rule("SourceIp", vec![Modifier::Cidr], vec![value]);
        let mut state = PipelineState::default();
        let t = map_cidr(&[(key, &["203.0.113.0/24"])]);
        t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
        assert_eq!(cidr_item_originals(&rule), [value], "{key} vs {value}");
    }
}

#[test]
fn test_map_cidr_leaves_non_cidr_items_alone() {
    let mut rule = make_test_rule();
    let items = vec![
        DetectionItem {
            field: FieldSpec::new(Some("CommandLine".to_string()), vec![]),
            values: vec![SigmaValue::String(SigmaString::new("10.0.0.0/8"))],
        },
        DetectionItem {
            field: FieldSpec::new(Some("CommandLine".to_string()), vec![Modifier::Re]),
            values: vec![SigmaValue::from_raw_string("10.0.0.0/8")],
        },
        DetectionItem {
            field: FieldSpec::new(Some("User".to_string()), vec![Modifier::FieldRef]),
            values: vec![SigmaValue::String(SigmaString::new("10.0.0.0/8"))],
        },
    ];
    rule.detection
        .named
        .insert("selection".to_string(), Detection::AllOf(items));
    let mut state = PipelineState::default();
    let t = map_cidr(&[("10.0.0.0/8", &["203.0.113.0/24"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(
        item_strings(&rule),
        ["10.0.0.0/8", "10.0.0.0/8", "10.0.0.0/8"]
    );
}

#[test]
fn test_map_cidr_deduplicates_replacements_already_listed() {
    let mut rule = make_cidr_rule(
        "SourceIp",
        vec![Modifier::Cidr],
        vec!["10.0.0.0/8", "192.168.0.0/16", "209.0.0.0/16"],
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[("192.168.0.0/16", &["192.168.0.0/16", "209.0.0.0/16"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(
        cidr_item_originals(&rule),
        ["10.0.0.0/8", "192.168.0.0/16", "209.0.0.0/16"]
    );
}

#[test]
fn test_map_cidr_matched_value_drops_when_first_replacement_seen_earlier() {
    let mut rule = make_cidr_rule(
        "SourceIp",
        vec![Modifier::Cidr],
        vec!["209.0.0.0/16", "192.168.0.0/16"],
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[("192.168.0.0/16", &["209.0.0.0/16"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(cidr_item_originals(&rule), ["209.0.0.0/16"]);
}

#[test]
fn test_map_cidr_ignores_items_without_matching_values() {
    let mut rule = make_cidr_rule(
        "SourceIp",
        vec![Modifier::Cidr],
        vec!["fe80:0::/10", "2001:db8::/32"],
    );
    let original = cidr_item_originals(&rule);
    let mut state = PipelineState::default();
    let t = map_cidr(&[("203.0.113.0/24", &["198.51.100.0/24"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(cidr_item_originals(&rule), original);
}

#[test]
fn test_map_cidr_expands_neq_items() {
    let mut rule = make_cidr_rule(
        "SourceIp",
        vec![Modifier::Cidr, Modifier::Neq],
        vec!["10.0.0.0/8"],
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[("10.0.0.0/8", &["10.0.0.0/8", "203.0.113.0/24"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(cidr_item_originals(&rule), ["10.0.0.0/8", "203.0.113.0/24"]);
}

#[test]
fn test_map_cidr_field_name_conditions_limit_the_change() {
    let mut rule = make_test_rule();
    let item = |field: &str| DetectionItem {
        field: FieldSpec::new(Some(field.to_string()), vec![Modifier::Cidr]),
        values: vec![SigmaValue::String(SigmaString::new("10.0.0.0/8"))],
    };
    rule.detection.named.insert(
        "selection".to_string(),
        Detection::AllOf(vec![item("DestinationIp"), item("SourceIp")]),
    );
    let mut state = PipelineState::default();
    let field_conds = vec![FieldNameCondition::IncludeFields {
        matcher: super::super::conditions::FieldMatcher::Plain(vec!["DestinationIp".to_string()]),
    }];
    let t = map_cidr(&[("10.0.0.0/8", &["203.0.113.0/24"])]);
    t.apply(&mut rule, &mut state, &[], &field_conds, false)
        .unwrap();
    let Detection::AllOf(items) = &rule.detection.named["selection"] else {
        panic!("expected AllOf");
    };
    let originals: Vec<String> = items
        .iter()
        .map(|item| match &item.values[0] {
            SigmaValue::String(s) => s.original.clone(),
            other => panic!("expected a string value, got {other:?}"),
        })
        .collect();
    assert_eq!(originals, ["203.0.113.0/24", "10.0.0.0/8"]);
}

#[test]
fn test_map_cidr_maps_items_nested_in_anyof_and_array_match() {
    let item = |field: &str| DetectionItem {
        field: FieldSpec::new(Some(field.to_string()), vec![Modifier::Cidr]),
        values: vec![SigmaValue::String(SigmaString::new("10.0.0.0/8"))],
    };
    let mut rule = make_test_rule();
    rule.detection.named.insert(
        "any_of".to_string(),
        Detection::AnyOf(vec![Detection::AllOf(vec![item("SourceIp")])]),
    );
    rule.detection.named.insert(
        "block".to_string(),
        Detection::ArrayMatch {
            field: "Connections".to_string(),
            quantifier: rsigma_parser::ArrayQuantifier::Any,
            body: Box::new(Detection::AllOf(vec![item("DestinationIp")])),
        },
    );
    rule.detection.named.insert(
        "conditional".to_string(),
        Detection::Conditional {
            named: HashMap::from([(
                "inner".to_string(),
                Detection::AllOf(vec![item("SourceIp")]),
            )]),
            condition: ConditionExpr::Identifier("inner".to_string()),
        },
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[("10.0.0.0/8", &["203.0.113.0/24"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();

    fn values_in(detection: &Detection) -> Vec<String> {
        match detection {
            Detection::AllOf(items) => items
                .iter()
                .flat_map(|item| &item.values)
                .map(|value| match value {
                    SigmaValue::String(s) => s.original.clone(),
                    other => panic!("expected a string value, got {other:?}"),
                })
                .collect(),
            Detection::AnyOf(subs) => subs.iter().flat_map(values_in).collect(),
            Detection::ArrayMatch { body, .. } => values_in(body),
            Detection::Conditional { named, .. } => named.values().flat_map(values_in).collect(),
            other => panic!("unexpected detection {other:?}"),
        }
    }
    for name in ["any_of", "block", "conditional"] {
        assert_eq!(
            values_in(&rule.detection.named[name]),
            ["203.0.113.0/24"],
            "{name}"
        );
    }
}

#[test]
fn test_map_cidr_leaves_unparseable_values_in_place() {
    let mut rule = make_cidr_rule(
        "SourceIp",
        vec![Modifier::Cidr],
        vec!["not-a-network", "10.0.0.0/8"],
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[("10.0.0.0/8", &["10.0.0.0/8", "203.0.113.0/24"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(
        cidr_item_originals(&rule),
        ["not-a-network", "10.0.0.0/8", "203.0.113.0/24"]
    );
}

#[test]
fn test_map_cidr_all_item_rejects_one_to_many() {
    let mut rule = make_cidr_rule(
        "DestinationIp",
        vec![Modifier::Cidr, Modifier::All],
        vec!["192.168.0.0/16"],
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[("192.168.0.0/16", &["192.168.0.0/16", "208.118.0.0/16"])]);
    let message = t
        .apply(&mut rule, &mut state, &[], &[], false)
        .unwrap_err()
        .to_string();
    assert!(message.contains("192.168.0.0/16"), "{message}");
    assert!(message.contains("cidr|all"), "{message}");
    assert!(message.contains("Test Rule"), "{message}");
}

#[test]
fn test_map_cidr_all_item_accepts_one_to_one() {
    let mut rule = make_cidr_rule(
        "DestinationIp",
        vec![Modifier::Cidr, Modifier::All],
        vec!["192.168.0.0/16"],
    );
    let mut state = PipelineState::default();
    let t = map_cidr(&[("192.168.0.0/16", &["208.118.0.0/16"])]);
    t.apply(&mut rule, &mut state, &[], &[], false).unwrap();
    assert_eq!(cidr_item_originals(&rule), ["208.118.0.0/16"]);
}
