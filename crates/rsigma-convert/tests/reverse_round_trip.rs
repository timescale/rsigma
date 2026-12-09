//! Reverse conversion only returns a rule whose emitted YAML reads back as
//! the same rule, whatever the query's field names, values, and the caller's
//! title contain.

use rsigma_convert::{LuceneFrontend, ReverseCtx, reverse_collection};

fn ctx(title: &str) -> ReverseCtx {
    ReverseCtx {
        title: Some(title.to_string()),
        product: Some("windows".to_string()),
        ..Default::default()
    }
}

#[test]
fn every_returned_rule_reads_back_the_same() {
    let queries: Vec<String> = [
        r#"Image:"C:\\a: b # c""#,
        r#"CommandLine:"line\nbreak""#,
        r#"User:"it's \"quoted\"""#,
        r"a\:b:x",
        r"a\|b:x",
        r"a\ b:x",
        r"a\#b:x",
        r#"Name:"---""#,
        r#"Name:"...""#,
    ]
    .iter()
    .map(|query| query.to_string())
    .collect();
    for title in ["Plain", "Title\n---\nlevel: low # x", "a\u{2028}b: c"] {
        let output = reverse_collection(&LuceneFrontend, &queries, &ctx(title));
        assert_eq!(
            output.rules.len() + output.errors.len(),
            queries.len(),
            "{title:?}"
        );
        for result in &output.rules {
            let collection = rsigma_parser::parse_sigma_yaml(&result.yaml).unwrap();
            assert!(!collection.has_errors(), "{}", result.yaml);
            assert_eq!(collection.rules.len(), 1, "{}", result.yaml);
            assert_eq!(collection.rules[0].title, title, "{}", result.yaml);
            assert_eq!(
                collection.rules[0].detection.named, result.rule.detection.named,
                "{}",
                result.yaml
            );
        }
    }
}

#[test]
fn and_on_one_field_matches_only_events_with_every_term() {
    use rsigma_eval::{Engine, JsonEvent};
    use serde_json::json;

    let cases = [
        (
            "CommandLine:*vssadmin* AND CommandLine:*shadows*",
            json!({"CommandLine": "vssadmin delete shadows /all"}),
            json!({"CommandLine": "vssadmin list writers"}),
        ),
        (
            "EventID:4624 AND EventID:4625",
            json!({"EventID": [4624, 4625]}),
            json!({"EventID": 4624}),
        ),
        (
            "Port:[1 TO 10] AND Port:[5 TO 20]",
            json!({"Port": 7}),
            json!({"Port": 3}),
        ),
    ];
    for (query, hit, miss) in cases {
        let output = reverse_collection(&LuceneFrontend, &[query.to_string()], &ctx("T"));
        assert!(output.errors.is_empty(), "{query}: {:?}", output.errors);
        let mut engine = Engine::new();
        engine.add_rule(&output.rules[0].rule).unwrap();
        assert_eq!(
            engine.evaluate(&JsonEvent::borrow(&hit)).len(),
            1,
            "{query} should match {hit}"
        );
        assert!(
            engine.evaluate(&JsonEvent::borrow(&miss)).is_empty(),
            "{query} should not match {miss}"
        );
    }
}
