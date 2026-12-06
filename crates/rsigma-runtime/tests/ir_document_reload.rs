//! Reloading IR documents through the runtime engine.

use rsigma_eval::CorrelationConfig;
use rsigma_ir::{IrDocument, LowerOptions, encode_document_json, lower_rule};
use rsigma_parser::parse_sigma_yaml;
use rsigma_runtime::RuntimeEngine;

fn document_text(titles: &[&str]) -> String {
    let rules = titles
        .iter()
        .map(|title| {
            let yaml = format!(
                "title: {title}\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"
            );
            let collection = parse_sigma_yaml(&yaml).unwrap();
            lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap()
        })
        .collect();
    encode_document_json(&IrDocument::new(rules, Vec::new(), None), false).unwrap()
}

#[test]
fn rules_file_reloads_document() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    std::fs::write(&path, document_text(&["One"])).unwrap();
    let mut engine = RuntimeEngine::new(path.clone(), vec![], CorrelationConfig::default(), false);
    let stats = engine.load_rules().unwrap();
    assert_eq!(stats.detection_rules, 1);

    std::fs::write(&path, document_text(&["One", "Two"])).unwrap();
    let stats = engine.load_rules().unwrap();
    assert_eq!(stats.detection_rules, 2);
}

#[test]
fn rules_directory_reloads_document() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("a.json"), document_text(&["One"])).unwrap();
    let mut engine = RuntimeEngine::new(rules.clone(), vec![], CorrelationConfig::default(), false);
    let stats = engine.load_rules().unwrap();
    assert_eq!(stats.detection_rules, 1);

    std::fs::write(rules.join("b.json"), document_text(&["Two"])).unwrap();
    let stats = engine.load_rules().unwrap();
    assert_eq!(stats.detection_rules, 2);
}
