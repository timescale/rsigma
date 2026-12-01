#![no_main]
//! A source value spliced after author text that ends in backslashes keeps
//! its own meaning: a value from a literal source matches as text, and one
//! from a `wildcards: true` source keeps its wildcards, both in the pipeline
//! variable a `${source.*}` template expands to and in the `|expand` value a
//! `%name%` placeholder then fills.
//!
//! Inputs hold no `%`, so a `|expand` value reads the way `SigmaString::new`
//! does: a backslash escapes `*`, `?`, and itself and is literal elsewhere.

use std::collections::HashMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use rsigma_eval::event::JsonEvent;
use rsigma_eval::pipeline::sources::{DynamicSource, ErrorPolicy, RefreshPolicy, SourceType};
use rsigma_eval::{Engine, apply_pipelines, parse_pipeline};
use rsigma_parser::{Detection, SigmaString, SigmaValue, SpecialChar, StringPart};
use rsigma_runtime::sources::TemplateExpander;
use serde_json::json;

#[derive(Debug, Arbitrary)]
struct Input {
    /// Author text before the trailing backslashes and the template.
    prefix: String,
    /// How many backslashes end the author text, 1 to 4.
    backslashes: u8,
    /// The value's first character: `*`, `?`, or `\`.
    lead: u8,
    value: String,
    /// Author text after the template.
    suffix: String,
    wildcards: bool,
    /// Rule text around the `%v%` placeholder.
    rule_prefix: String,
    rule_suffix: String,
}

/// Up to 16 characters of `text` with no `%`, and no `$` so it holds no template.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, '%' | '$'))
        .take(16)
        .collect()
}

fn parts(text: &str) -> Vec<StringPart> {
    SigmaString::new(text).parts
}

/// Join adjacent plain parts, so two parsings of the same text compare equal.
fn merged(parts: impl IntoIterator<Item = StringPart>) -> Vec<StringPart> {
    let mut out: Vec<StringPart> = Vec::new();
    for part in parts {
        match (out.last_mut(), part) {
            (Some(StringPart::Plain(last)), StringPart::Plain(text)) => last.push_str(&text),
            (_, part) => out.push(part),
        }
    }
    out
}

/// A string the parts match: each `*` matches nothing and each `?` an `x`.
fn witness(parts: &[StringPart]) -> String {
    parts
        .iter()
        .map(|part| match part {
            StringPart::Plain(text) => text.as_str(),
            StringPart::Special(SpecialChar::WildcardMulti) => "",
            StringPart::Special(SpecialChar::WildcardSingle) => "x",
        })
        .collect()
}

fn ends_in_odd_backslashes(text: &str) -> bool {
    text.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

fuzz_target!(|input: Input| {
    let author = format!(
        "{}{}",
        clean(&input.prefix),
        "\\".repeat(usize::from(input.backslashes % 4) + 1)
    );
    let value = format!(
        "{}{}",
        ['*', '?', '\\'][usize::from(input.lead % 3)],
        clean(&input.value)
    );
    let suffix = clean(&input.suffix);

    // Stage 1: the `${source.v}` template in a pipeline variable.
    let mut pipeline =
        parse_pipeline("name: p\ntransformations:\n  - type: value_placeholders\n").unwrap();
    pipeline.vars = HashMap::from([(
        "v".to_string(),
        vec![format!("{author}${{source.v}}{suffix}")],
    )]);
    let source = DynamicSource {
        id: "v".to_string(),
        source_type: SourceType::Watchlist {
            max_indicators: 1,
            max_value_length: 64,
            default_ttl: None,
        },
        refresh: RefreshPolicy::OnDemand,
        timeout: None,
        on_error: ErrorPolicy::Fail,
        required: true,
        default: None,
        wildcards: input.wildcards,
    };
    let resolved = HashMap::from([("v".to_string(), json!(value))]);
    let expanded = TemplateExpander::expand_with_sources(&pipeline, &resolved, &[source]);
    let var = expanded.vars["v"][0].clone();
    let value_parts = if input.wildcards {
        parts(&value)
    } else {
        vec![StringPart::Plain(value.clone())]
    };
    let var_parts = merged(
        parts(&author)
            .into_iter()
            .chain(value_parts)
            .chain(parts(&suffix)),
    );
    assert_eq!(
        merged(parts(&var)),
        var_parts,
        "author {author:?}, value {value:?}, suffix {suffix:?}: expanded to {var:?}"
    );

    // Stage 2: the `%v%` placeholder in an `|expand` rule value.
    let mut rule_prefix = clean(&input.rule_prefix);
    if ends_in_odd_backslashes(&rule_prefix) {
        // A backslash right before `%v%` would escape the placeholder.
        rule_prefix.push('\\');
    }
    let rule_suffix = clean(&input.rule_suffix);
    let raw = format!("{rule_prefix}%v%{rule_suffix}");
    let yaml = format!(
        "title: fuzz\nlogsource:\n  category: test\ndetection:\n  sel:\n    F|expand: {}\n  condition: sel\n",
        serde_json::to_string(&raw).unwrap()
    );
    let Ok(collection) = rsigma_parser::parse_sigma_yaml(&yaml) else {
        return;
    };
    let Some(mut rule) = collection.rules.into_iter().next() else {
        return;
    };
    let value_of = |rule: &rsigma_parser::SigmaRule| match &rule.detection.named["sel"] {
        Detection::AllOf(items) => match items[0].values.first() {
            Some(SigmaValue::String(s)) => Some(s.original.clone()),
            _ => None,
        },
        _ => None,
    };
    if value_of(&rule).as_deref() != Some(raw.as_str()) {
        return;
    }
    apply_pipelines(&[expanded], &mut rule).expect("one placeholder with one value expands");
    let filled = value_of(&rule).expect("an expanded string value");
    let expected = merged(
        parts(&rule_prefix)
            .into_iter()
            .chain(var_parts)
            .chain(parts(&rule_suffix)),
    );
    assert_eq!(
        merged(parts(&filled)),
        expected,
        "rule {raw:?} with v = {var:?} filled to {filled:?}"
    );

    let mut engine = Engine::new();
    engine.add_rule(&rule).expect("the filled rule compiles");
    let event = json!({ "F": witness(&expected) });
    assert_eq!(
        engine.evaluate(&JsonEvent::borrow(&event)).len(),
        1,
        "{filled:?} must match {event}"
    );
});
