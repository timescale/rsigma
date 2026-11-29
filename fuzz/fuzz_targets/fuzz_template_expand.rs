#![no_main]
use libfuzzer_sys::fuzz_target;
use rsigma_eval::Pipeline;
use rsigma_eval::pipeline::sources::{DynamicSource, ErrorPolicy, RefreshPolicy, SourceType};
use rsigma_parser::SigmaString;
use rsigma_runtime::TemplateExpander;
use std::collections::HashMap;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    let Some((template, json_str)) = s.split_once('\0') else {
        return;
    };

    let Ok(resolved_data) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return;
    };

    let resolved: HashMap<String, serde_json::Value> = match resolved_data {
        serde_json::Value::Object(map) => map.into_iter().collect(),
        _ => return,
    };

    let mut vars = HashMap::new();
    vars.insert("fuzz_var".to_string(), vec![template.to_string()]);

    let pipeline = Pipeline {
        name: "fuzz".to_string(),
        priority: 0,
        vars,
        apply_modifiers: Default::default(),
        transformations: vec![],
        finalizers: vec![],
        source_refs: vec![],
    };

    let _ = TemplateExpander::expand(&pipeline, &resolved);

    for (id, value) in &resolved {
        literal_unless_wildcards(id, value, &resolved);
    }
});

/// A source value spliced into a variable matches only its own text, unless
/// its source keeps wildcards, which passes it through unchanged.
fn literal_unless_wildcards(
    id: &str,
    value: &serde_json::Value,
    resolved: &HashMap<String, serde_json::Value>,
) {
    let serde_json::Value::String(text) = value else {
        return;
    };
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return;
    }
    let mut vars = HashMap::new();
    vars.insert("v".to_string(), vec![format!("${{source.{id}}}")]);
    let pipeline = Pipeline {
        name: "fuzz".to_string(),
        priority: 0,
        vars,
        apply_modifiers: Default::default(),
        transformations: vec![],
        finalizers: vec![],
        source_refs: vec![],
    };
    let literal = TemplateExpander::expand(&pipeline, resolved);
    let parsed = SigmaString::new(&literal.vars["v"][0]);
    assert_eq!(
        parsed.as_plain().as_deref(),
        Some(text.as_str()),
        "{text:?}"
    );

    let source = DynamicSource {
        id: id.to_string(),
        source_type: SourceType::Watchlist {
            max_indicators: 1,
            max_value_length: 1,
            default_ttl: None,
        },
        refresh: RefreshPolicy::Once,
        timeout: None,
        on_error: ErrorPolicy::Fail,
        required: true,
        default: None,
        wildcards: true,
    };
    let patterns = TemplateExpander::expand_with_sources(&pipeline, resolved, &[source]);
    assert_eq!(patterns.vars["v"], [text.clone()]);
}
