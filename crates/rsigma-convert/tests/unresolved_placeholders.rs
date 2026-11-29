//! Every native backend and output format reports `expand` placeholders the
//! pipelines left unresolved with one error, before backend-specific checks.

use std::collections::HashMap;

use rsigma_convert::backend::Backend;
use rsigma_convert::backends::fibratus::FibratusBackend;
use rsigma_convert::backends::lynxdb::LynxDbBackend;
use rsigma_convert::backends::postgres::PostgresBackend;
use rsigma_convert::backends::test::TextQueryTestBackend;
use rsigma_convert::{ConvertError, convert_collection};
use rsigma_eval::parse_pipeline;
use rsigma_eval::pipeline::Pipeline;
use rsigma_parser::parse_sigma_yaml;

fn backends() -> Vec<(&'static str, Box<dyn Backend>)> {
    let jsonb = HashMap::from([("json_field".to_string(), "data".to_string())]);
    vec![
        ("test", Box::new(TextQueryTestBackend::new())),
        ("postgres", Box::new(PostgresBackend::new())),
        (
            "postgres jsonb",
            Box::new(PostgresBackend::from_options(&jsonb)),
        ),
        ("lynxdb", Box::new(LynxDbBackend::new())),
        (
            "fibratus",
            Box::new(FibratusBackend::from_options(&HashMap::new())),
        ),
    ]
}

/// The unresolved placeholder errors of every rule in `yaml`, for every
/// backend and format, as `(rule title, placeholders, locations)`.
fn check(yaml: &str, pipelines: &[Pipeline], expected: &[(&str, &[&str], &[&str])]) {
    let collection = parse_sigma_yaml(yaml).expect("rules parse");
    assert!(collection.errors().next().is_none(), "{yaml}");
    for (label, backend) in backends() {
        for (format, _) in backend.formats() {
            let output = convert_collection(backend.as_ref(), &collection, pipelines, format)
                .unwrap_or_else(|e| panic!("{label} {format}: {e}"));
            let found: Vec<(String, Vec<String>, Vec<String>)> = output
                .errors
                .iter()
                .filter_map(|(title, error)| match error {
                    ConvertError::UnresolvedPlaceholder {
                        placeholders,
                        locations,
                    } => Some((title.clone(), placeholders.clone(), locations.clone())),
                    _ => None,
                })
                .collect();
            let expected: Vec<(String, Vec<String>, Vec<String>)> = expected
                .iter()
                .map(|(title, names, locations)| {
                    (
                        title.to_string(),
                        names.iter().map(|n| n.to_string()).collect(),
                        locations.iter().map(|l| l.to_string()).collect(),
                    )
                })
                .collect();
            assert_eq!(found, expected, "{label} {format}");
            for (title, error) in &output.errors {
                if let ConvertError::UnresolvedPlaceholder { .. } = error {
                    let message = error.to_string();
                    assert!(
                        message.starts_with("unresolved placeholder(s) %"),
                        "{label} {format} {title}: {message}"
                    );
                    assert!(message.contains("value_placeholders"), "{message}");
                }
            }
            assert!(
                output
                    .queries
                    .iter()
                    .all(|q| !expected.iter().any(|(t, _, _)| *t == q.rule_title)),
                "{label} {format}: a rule with an unresolved placeholder produced a query"
            );
        }
    }
}

#[test]
fn field_items() {
    check(
        "title: One\nlogsource: {category: test}\ndetection:\n  sel:\n    F|expand: '%x%'\n  condition: sel\n",
        &[],
        &[("One", &["x"], &["field 'F' in selection 'sel'"])],
    );
    check(
        "title: Two\nlogsource: {category: test}\ndetection:\n  sel:\n    F|startswith|expand: '%b%-%a%'\n    G: plain\n  condition: sel\n",
        &[],
        &[("Two", &["a", "b"], &["field 'F' in selection 'sel'"])],
    );
}

#[test]
fn not_filters_and_keywords() {
    check(
        "title: Filtered\nlogsource: {category: test}\ndetection:\n  selection:\n    EventID: 4886\n  filter_main:\n    Attributes|contains|expand: '%known_cdcs%'\n  condition: selection and not 1 of filter_main*\n",
        &[],
        &[(
            "Filtered",
            &["known_cdcs"],
            &["field 'Attributes' in selection 'filter_main'"],
        )],
    );
    check(
        "title: Keyword\nlogsource: {category: test}\ndetection:\n  kw:\n    '|expand': '%x%'\n  words:\n    - '%y%'\n  condition: kw or words\n",
        &[],
        &[("Keyword", &["x"], &["keyword in selection 'kw'"])],
    );
}

#[test]
fn array_blocks() {
    check(
        "title: Array\nsigma-version: 3\nlogsource: {category: test}\ndetection:\n  sel:\n    conns[any]:\n      proto|expand: '%x%'\n  condition: sel\n",
        &[],
        &[("Array", &["x"], &["field 'proto' in selection 'sel'"])],
    );
}

#[test]
fn filter_rules_name_the_filter() {
    check(
        r#"
title: Base Rule
id: 0f8d5a9e-5d9a-4d43-9c9a-2a1a4e0c7a11
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\cmd.exe'
    condition: selection
---
title: Allowed Parents
logsource:
    category: process_creation
    product: windows
filter:
    rules:
        - 0f8d5a9e-5d9a-4d43-9c9a-2a1a4e0c7a11
    selection:
        ParentImage|startswith|expand: '%allowed_parent%'
    condition: not selection
"#,
        &[],
        &[(
            "Base Rule",
            &["allowed_parent"],
            &["field 'ParentImage' in selection 'selection' of filter rule 'Allowed Parents'"],
        )],
    );
}

#[test]
fn correlation_base_rules() {
    check(
        r#"
title: Base
id: 3b4d9a50-1f57-4d0b-9a5c-0d3a6f2b6c10
name: base
logsource:
    category: test
detection:
    sel:
        User|expand: '%u%'
    condition: sel
---
title: Many
correlation:
    type: event_count
    rules:
        - base
    group-by:
        - Host
    timespan: 5m
    condition:
        gte: 3
"#,
        &[],
        &[("Base", &["u"], &["field 'User' in selection 'sel'"])],
    );
}

#[test]
fn placeholders_left_by_allow_unresolved_and_pipeline_field_names() {
    let pipeline = parse_pipeline(
        "name: p\nvars:\n  a: [one]\ntransformations:\n  - type: value_placeholders\n    allow_unresolved: true\n  - type: field_name_mapping\n    mapping:\n      F: Mapped\n",
    )
    .unwrap();
    check(
        "title: Left\nlogsource: {category: test}\ndetection:\n  sel:\n    F|expand: '%a%-%b%'\n  condition: sel\n",
        &[pipeline],
        &[("Left", &["b"], &["field 'Mapped' in selection 'sel'"])],
    );
}

#[test]
fn resolved_placeholders_convert() {
    let pipeline = parse_pipeline(
        "name: p\nvars:\n  x: [one, two]\ntransformations:\n  - type: value_placeholders\n",
    )
    .unwrap();
    check(
        "title: Resolved\nlogsource: {category: test}\ndetection:\n  sel:\n    F|expand: '%x%'\n  condition: sel\n",
        &[pipeline],
        &[],
    );
    let wildcard =
        parse_pipeline("name: p\ntransformations:\n  - type: wildcard_placeholders\n").unwrap();
    check(
        "title: Wildcard\nlogsource: {category: test}\ndetection:\n  sel:\n    F|expand: '%a%-%b%'\n  condition: sel\n",
        &[wildcard],
        &[],
    );
}

#[test]
fn direct_backend_calls_report_the_field() {
    let collection = parse_sigma_yaml(
        "title: Direct\nlogsource: {category: test}\ndetection:\n  sel:\n    F|contains|expand: '%x%'\n  condition: sel\n",
    )
    .unwrap();
    let err = TextQueryTestBackend::new()
        .convert_rule(&collection.rules[0], "default", &Default::default())
        .unwrap_err();
    match err {
        ConvertError::UnresolvedPlaceholder {
            placeholders,
            locations,
        } => {
            assert_eq!(placeholders, ["x"]);
            assert_eq!(locations, ["field 'F'"]);
        }
        other => panic!("unexpected error: {other}"),
    }
}
