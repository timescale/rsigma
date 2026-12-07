//! Lowered documents evaluate like the YAML they came from, and their source
//! text parses back to the same IR.

use std::path::PathBuf;

use rsigma_eval::event::JsonEvent;
use rsigma_eval::{CorrelationConfig, CorrelationEngine, EvaluationResult};
use rsigma_ir::document::RuleSources;
use rsigma_ir::lower::lower_correlation;
use rsigma_ir::{IrDocument, LowerOptions, decode_document_json, encode_document_json, lower_rule};
use rsigma_parser::{SigmaCollection, parse_sigma_yaml};
use serde_json::Value;

const FIXTURES: &[&str] = &[
    "modifiers_all.yml",
    "keywords.yml",
    "selectors.yml",
    "array_paths.yml",
    "correlation_types.yml",
    "extended_temporal.yml",
    "chained.yml",
    "session_window.yml",
];

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/document")
}

fn lower_collection(collection: &SigmaCollection) -> IrDocument {
    let rules = collection
        .rules
        .iter()
        .map(|rule| lower_rule(rule, &LowerOptions::default()).unwrap())
        .collect();
    let correlations = collection
        .correlations
        .iter()
        .map(|correlation| lower_correlation(correlation).unwrap())
        .collect();
    IrDocument::new(rules, correlations, Some("test".into()))
}

fn evaluate(collection: &SigmaCollection, events: &[Value]) -> Vec<Vec<EvaluationResult>> {
    let mut engine = CorrelationEngine::new(CorrelationConfig::default());
    engine.add_collection(collection).unwrap();
    events
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let event = JsonEvent::borrow(value);
            engine.process_event_at(&event, 1000 + index as i64)
        })
        .collect()
}

fn events() -> Vec<Value> {
    std::fs::read_to_string(fixture_dir().join("events.ndjson"))
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn lowered_documents_evaluate_like_yaml() {
    let events = events();
    for name in FIXTURES {
        let text = std::fs::read_to_string(fixture_dir().join(name)).unwrap();
        let collection = parse_sigma_yaml(&text).unwrap();
        let document = lower_collection(&collection);
        let encoded = encode_document_json(&document, true).unwrap();
        let decoded = decode_document_json(&encoded).unwrap();
        assert_eq!(decoded, document, "{name} did not round-trip through JSON");

        let raised = decoded.into_collection().unwrap();
        let yaml_results = evaluate(&collection, &events);
        let document_results = evaluate(&raised, &events);
        assert_eq!(
            serde_json::to_value(&yaml_results).unwrap(),
            serde_json::to_value(&document_results).unwrap(),
            "{name} evaluated differently from its document"
        );
    }
}

#[test]
fn rule_sources_reparse_to_same_ir() {
    for name in FIXTURES {
        let text = std::fs::read_to_string(fixture_dir().join(name)).unwrap();
        let collection = parse_sigma_yaml(&text).unwrap();
        let document = lower_collection(&collection);
        let sources = RuleSources::from_document(&document).unwrap();
        let reparsed = parse_sigma_yaml(&sources.yaml).unwrap_or_else(|error| {
            panic!("{name} source did not parse: {error}\n{}", sources.yaml)
        });
        let relowered = lower_collection(&reparsed);
        assert_eq!(relowered.rules, document.rules, "{name} rules changed");
        assert_eq!(
            relowered.correlations, document.correlations,
            "{name} correlations changed"
        );
    }
}
