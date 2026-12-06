#![no_main]

use libfuzzer_sys::fuzz_target;
use rsigma_eval::CorrelationConfig;
use rsigma_eval::correlation_engine::CorrelationEngine;
use rsigma_eval::event::JsonEvent;
use rsigma_ir::document::{
    RuleSources, decode_document_stream, document_entry_ranges, encode_document_json,
    fix_document, format_document,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    for (_, range) in document_entry_ranges(text) {
        assert!(range.start <= range.end);
        assert!(range.end <= text.len());
        assert!(text.is_char_boundary(range.start));
        assert!(text.is_char_boundary(range.end));
    }

    if let Ok(document) = decode_document_stream(text) {
        let encoded = encode_document_json(&document, true).expect("encode");
        let decoded = decode_document_stream(&encoded).expect("re-decode");
        assert_eq!(document, decoded);

        if let Ok(collection) = document.into_collection() {
            let mut engine = CorrelationEngine::new(CorrelationConfig::default());
            let _ = engine.add_collection(&collection);
            let event = serde_json::json!({"EventID": 1, "User": "fuzz"});
            let event = JsonEvent::borrow(&event);
            let _ = engine.process_event_at(&event, 1000);
        }

        if let Ok(sources) = RuleSources::from_document(&document) {
            let _ = rsigma_parser::lint::lint_yaml_str_with_config(
                &sources.yaml,
                &rsigma_parser::LintConfig::default(),
            );
        }
    }

    if let Ok(formatted) = format_document(text) {
        let again = format_document(&formatted.text).expect("format again");
        assert_eq!(formatted.text, again.text);
    }

    if let Ok(fixed) = fix_document(text, &rsigma_parser::LintConfig::default()) {
        decode_document_stream(&fixed.text).expect("fixed document decodes");
    }
});
