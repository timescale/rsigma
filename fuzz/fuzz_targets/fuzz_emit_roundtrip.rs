#![no_main]

//! Emitted Sigma YAML reads back as the document it was emitted from.
//!
//! Text that parses as Sigma without errors must emit, per document, one YAML
//! document that verifies with `verify_emitted` and re-emits byte for byte.
//! A rule built from arbitrary custom attributes (tags, non-scalar and long
//! mapping keys, nested values) and logsource keys must parse back equal.

use std::collections::HashMap;

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rsigma_parser::ruleset::DocumentKind;
use rsigma_parser::{
    SigmaRule, count_yaml_documents, emit_correlation_yaml, emit_filter_yaml, emit_rule_yaml,
    parse_sigma_yaml, verify_emitted,
};
use yaml_serde::Value;
use yaml_serde::value::{Tag, TaggedValue};

const MAX_DEPTH: usize = 6;
const MAX_NODES: usize = 256;
const MAX_TEXT_BYTES: usize = 2048;

/// Text that can grow past YAML's 1024-byte implicit key limit from a short
/// input: `chunk` repeated `1 + times` times.
#[derive(Debug, Arbitrary)]
struct Text {
    chunk: String,
    times: u8,
}

impl Text {
    fn build(&self) -> String {
        let mut text = self.chunk.repeat(usize::from(self.times) + 1);
        if text.len() > MAX_TEXT_BYTES {
            let mut end = MAX_TEXT_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        text
    }
}

#[derive(Debug, Arbitrary)]
enum Node {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Text),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
    Tagged(Text, Box<Node>),
}

impl Node {
    /// The YAML value for this node, limited in depth and size to values a
    /// YAML reader can produce: no tag directly on a tagged value, and no NUL
    /// in a tag (libyaml ends a tag there).
    fn build(&self, depth: usize, nodes: &mut usize) -> Value {
        *nodes += 1;
        if depth >= MAX_DEPTH || *nodes > MAX_NODES {
            return Value::Null;
        }
        match self {
            Node::Null => Value::Null,
            Node::Bool(b) => Value::Bool(*b),
            Node::Int(n) => Value::Number((*n).into()),
            Node::Float(f) => Value::Number((*f).into()),
            Node::Str(text) => Value::String(text.build()),
            Node::Seq(items) => Value::Sequence(
                items
                    .iter()
                    .map(|item| item.build(depth + 1, nodes))
                    .collect(),
            ),
            Node::Map(entries) => Value::Mapping(
                entries
                    .iter()
                    .map(|(k, v)| (k.build(depth + 1, nodes), v.build(depth + 1, nodes)))
                    .collect(),
            ),
            Node::Tagged(tag, inner) => {
                let mut tag = tag.build().replace('\0', "");
                if tag.is_empty() {
                    tag.push('t');
                }
                let value = match inner.build(depth + 1, nodes) {
                    Value::Tagged(tagged) => tagged.value,
                    value => value,
                };
                Value::Tagged(Box::new(TaggedValue {
                    tag: Tag::new(tag),
                    value,
                }))
            }
        }
    }
}

#[derive(Debug, Arbitrary)]
struct BuiltRule {
    attributes: Vec<(Text, Node)>,
    logsource: Vec<(Text, Text)>,
}

fn check(kind: DocumentKind, rule: &dyn Emitted, yaml: &str) {
    assert_eq!(count_yaml_documents(yaml), Ok(1), "{yaml}");
    if let Err(error) = verify_emitted(
        kind,
        rule.id(),
        rule.name(),
        rule.title(),
        rule.custom_attributes(),
        yaml,
    ) {
        panic!("{error}\n{yaml}");
    }
}

trait Emitted {
    fn id(&self) -> Option<&str>;
    fn name(&self) -> Option<&str>;
    fn title(&self) -> &str;
    fn custom_attributes(&self) -> &HashMap<String, Value>;
}

macro_rules! emitted {
    ($($ty:ty),*) => {$(
        impl Emitted for $ty {
            fn id(&self) -> Option<&str> { self.id.as_deref() }
            fn name(&self) -> Option<&str> { self.name.as_deref() }
            fn title(&self) -> &str { &self.title }
            fn custom_attributes(&self) -> &HashMap<String, Value> { &self.custom_attributes }
        }
    )*};
}
emitted!(
    rsigma_parser::SigmaRule,
    rsigma_parser::CorrelationRule,
    rsigma_parser::FilterRule
);

/// Every document of a cleanly parsed text emits text that verifies and
/// re-emits unchanged.
fn check_parsed(text: &str) {
    let Ok(collection) = parse_sigma_yaml(text) else {
        return;
    };
    if collection.has_errors() {
        return;
    }
    for rule in &collection.rules {
        let yaml = emit_rule_yaml(rule);
        check(DocumentKind::Detection, rule, &yaml);
        let again = parse_sigma_yaml(&yaml).expect("verified");
        assert_eq!(emit_rule_yaml(&again.rules[0]), yaml);
    }
    for rule in &collection.correlations {
        let yaml = emit_correlation_yaml(rule);
        check(DocumentKind::Correlation, rule, &yaml);
        let again = parse_sigma_yaml(&yaml).expect("verified");
        assert_eq!(emit_correlation_yaml(&again.correlations[0]), yaml);
    }
    for rule in &collection.filters {
        let yaml = emit_filter_yaml(rule);
        check(DocumentKind::Filter, rule, &yaml);
        let again = parse_sigma_yaml(&yaml).expect("verified");
        assert_eq!(emit_filter_yaml(&again.filters[0]), yaml);
    }
}

fn base_rule() -> SigmaRule {
    parse_sigma_yaml(
        "title: T\nlogsource:\n    category: test\ndetection:\n    selection:\n        a: b\n    condition: selection\n",
    )
    .expect("base rule parses")
    .rules
    .remove(0)
}

/// A rule with arbitrary custom attributes and logsource keys parses back
/// equal to itself.
fn check_built(built: &BuiltRule) {
    let mut rule = base_rule();
    let mut nodes = 0;
    for (name, node) in &built.attributes {
        let name = name.build();
        // `rsigma.*` attributes are settings the parser validates.
        if name.starts_with("rsigma.") {
            continue;
        }
        let value = node.build(0, &mut nodes);
        rule.custom_attributes.insert(name, value);
    }
    for (key, value) in &built.logsource {
        let key = key.build();
        // The parser reads these keys into their own fields and skips an
        // empty one.
        if matches!(
            key.as_str(),
            "" | "category" | "product" | "service" | "definition"
        ) {
            continue;
        }
        rule.logsource.custom.insert(key, value.build());
    }
    let yaml = emit_rule_yaml(&rule);
    check(DocumentKind::Detection, &rule, &yaml);
    let reparsed = parse_sigma_yaml(&yaml).expect("verified");
    assert_eq!(reparsed.rules, [rule], "{yaml}");
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        check_parsed(text);
    }
    if let Ok(built) = BuiltRule::arbitrary(&mut Unstructured::new(data)) {
        check_built(&built);
    }
});
