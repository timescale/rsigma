//! Runtime `expand` placeholder and `fieldref` benchmarks.
//!
//! Measures the per-event cost of the two matchers that read other event
//! fields: the common case where every side is a scalar string, and array
//! values on one or both sides at growing sizes (the candidate product for
//! `expand`, and the pairwise, hash-set, and Aho-Corasick paths of
//! `fieldref`). `matcher` runs the matchers alone, with throughput in array
//! elements, `expand_many` puts three and four array placeholders in one
//! value, and `matcher_compile` measures building the matchers from a rule.
//! `parse_json` compares event parsing with serde_json's.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rsigma_eval::event::EventValue;
use rsigma_eval::matcher::{CompiledMatcher, parse_expand_template};
use rsigma_eval::{Engine, JsonEvent, compile_rule};
use rsigma_ir::IrStrOp;
use rsigma_parser::parse_sigma_yaml;
use serde_json::{Value, json};

fn make_engine(rule_yaml: &str) -> Engine {
    let collection = parse_sigma_yaml(rule_yaml).unwrap();
    let mut engine = Engine::new();
    engine.add_collection(&collection).unwrap();
    engine
}

fn rule(detection: &str) -> String {
    format!("title: bench\nlogsource: {{category: test}}\ndetection:\n{detection}\n")
}

/// A bench case: its name, the detection block, and labelled events.
type Case = (String, String, Vec<(String, Value)>);

fn run(c: &mut Criterion, group: &str, cases: &[Case]) {
    let mut g = c.benchmark_group(group);
    for (name, detection, events) in cases {
        let engine = make_engine(&rule(detection));
        for (label, event) in events {
            g.bench_with_input(
                BenchmarkId::new(name.as_str(), label.as_str()),
                event,
                |b, event| {
                    let event = JsonEvent::borrow(event);
                    b.iter(|| black_box(engine.evaluate(&event)))
                },
            );
        }
    }
    g.finish();
}

fn list(prefix: &str, len: usize) -> Vec<String> {
    (0..len).map(|i| format!("{prefix}{i}")).collect()
}

fn bench_expand(c: &mut Criterion) {
    let filter = "  selection:\n    Attributes|contains: 'cdc:'\n  filter:\n    Attributes|contains|expand: 'cdc:%known%'\n  condition: selection and not filter".to_string();
    let pair =
        "  selection:\n    Account|expand: '%user%@%domain%'\n  condition: selection".to_string();
    let attributes = "rmd:dc0.lab\ncdc:dc7.lab\nccm:dc0.lab";
    let mut filter_events = vec![
        (
            "scalar".to_string(),
            json!({"Attributes": attributes, "known": "dc1.lab"}),
        ),
        ("missing".to_string(), json!({"Attributes": attributes})),
    ];
    for len in [4, 64, 1024] {
        filter_events.push((
            format!("array_{len}"),
            json!({"Attributes": attributes, "known": list("dc", len).iter().map(|d| format!("{d}.x")).collect::<Vec<_>>()}),
        ));
    }
    let mut pair_events = vec![(
        "scalar".to_string(),
        json!({"Account": "u3@d3", "user": "u3", "domain": "d3"}),
    )];
    for len in [8, 64, 512] {
        pair_events.push((
            format!("array_{len}x{len}"),
            json!({"Account": format!("u{}@d{}", len - 1, len - 1), "user": list("u", len), "domain": list("d", len)}),
        ));
    }
    run(
        c,
        "expand",
        &[
            ("contains_filter".to_string(), filter, filter_events),
            ("exact_two_placeholders".to_string(), pair, pair_events),
        ],
    );
}

fn bench_fieldref(c: &mut Criterion) {
    let exact = "  selection:\n    User|fieldref: TargetUser\n  condition: selection".to_string();
    let contains =
        "  selection:\n    CommandLine|fieldref|contains: User\n  condition: selection".to_string();
    let mut exact_events = vec![(
        "scalar".to_string(),
        json!({"User": "Alice", "TargetUser": "alice"}),
    )];
    let mut contains_events = vec![(
        "scalar".to_string(),
        json!({"CommandLine": "runas /user:alice cmd", "User": "Alice"}),
    )];
    for len in [8, 64, 1024] {
        exact_events.push((
            format!("array_{len}x{len}"),
            json!({"User": list("user", len), "TargetUser": list("target", len)}),
        ));
        contains_events.push((
            format!("array_{len}x{len}"),
            json!({"CommandLine": list("command line number ", len), "User": list("account", len)}),
        ));
    }
    run(
        c,
        "fieldref",
        &[
            ("exact".to_string(), exact, exact_events),
            ("contains".to_string(), contains, contains_events),
        ],
    );
}

fn bench_parse_json(c: &mut Criterion) {
    let typical = r#"{"EventID": 4688, "Computer": "WS01.corp.local", "CommandLine": "C:\\Windows\\System32\\cmd.exe /c whoami", "ProcessId": 4242, "ts": 1.7e9, "tags": ["a", "b"], "nested": {"user": {"name": "alice", "id": 1001}}}"#;
    let large_integer = r#"{"EventID": 4688, "Size": 9.007199254740993e15, "Ratio": 0.25}"#;
    let mut g = c.benchmark_group("parse_json");
    for (label, text) in [("typical", typical), ("exponent_integer", large_integer)] {
        g.bench_with_input(BenchmarkId::new("serde_json", label), text, |b, text| {
            b.iter(|| black_box(serde_json::from_str::<Value>(text).unwrap()))
        });
        g.bench_with_input(BenchmarkId::new("parse_json", label), text, |b, text| {
            b.iter(|| black_box(rsigma_eval::event::parse_json(text).unwrap()))
        });
    }
    g.finish();
}

/// The matchers on their own, built once and run against one event, with
/// throughput in array elements so the per-element cost stays visible. Every
/// case misses, so every element is compared. Length 1 is a scalar field.
fn bench_matcher(c: &mut Criterion) {
    let contains = CompiledMatcher::Expand {
        template: parse_expand_template("cdc:%known%"),
        op: IrStrOp::Contains,
        case_insensitive: true,
    };
    let pair = CompiledMatcher::Expand {
        template: parse_expand_template("%user%@%domain%"),
        op: IrStrOp::Exact,
        case_insensitive: true,
    };
    let fieldref = |field: &str, op| CompiledMatcher::FieldRef {
        field: field.to_string(),
        op,
        case_insensitive: true,
    };
    let fieldref_exact = fieldref("TargetUser", IrStrOp::Exact);
    let fieldref_contains = fieldref("User", IrStrOp::Contains);
    let values = |prefix: &str, len: usize| -> Value {
        if len == 1 {
            json!(format!("{prefix}0"))
        } else {
            json!(list(prefix, len))
        }
    };
    let mut g = c.benchmark_group("matcher");
    for len in [1, 8, 64, 512, 4096] {
        g.throughput(Throughput::Elements(len as u64));
        let mut cases: Vec<(&str, &CompiledMatcher, Value, Value)> = vec![
            (
                "expand_contains",
                &contains,
                json!("rmd:dc0.lab\ncdc:dc7.lab\nccm:dc0.lab"),
                json!({"known": values("host", len)}),
            ),
            (
                "expand_exact_two_placeholders",
                &pair,
                json!("nobody@nowhere"),
                json!({"user": values("u", len), "domain": values("d", len)}),
            ),
            (
                "fieldref_exact",
                &fieldref_exact,
                values("user", len),
                json!({"TargetUser": values("target", len)}),
            ),
        ];
        if len <= 512 {
            cases.push((
                "fieldref_contains",
                &fieldref_contains,
                values("command line number ", len),
                json!({"User": values("account", len)}),
            ));
        }
        for (name, matcher, value, event) in &cases {
            let value = EventValue::from(value);
            let event = JsonEvent::borrow(event);
            g.bench_function(BenchmarkId::new(*name, len), |b| {
                b.iter(|| black_box(matcher.matches(&value, &event)))
            });
        }
    }
    g.finish();
}

/// Three and four array placeholders in one value, each with `len` values,
/// against a value that matches every placeholder but the last, so every
/// combination prefix is live. Throughput is in values per placeholder: an
/// exact algorithm stays near linear, a product of the candidates would
/// grow as its third or fourth power.
fn bench_expand_many(c: &mut Criterion) {
    let mut g = c.benchmark_group("expand_many");
    g.sample_size(20);
    for placeholders in [3usize, 4] {
        let names: Vec<char> = ('a'..='d').take(placeholders).collect();
        let template = names
            .iter()
            .map(|n| format!("%{n}%"))
            .collect::<Vec<_>>()
            .join("-");
        for len in [8usize, 32, 128] {
            let mut event = serde_json::Map::new();
            for n in &names {
                event.insert(n.to_string(), json!(list(&n.to_string(), len)));
            }
            let event = Value::Object(event);
            let last = len - 1;
            let near: String = names
                .iter()
                .take(placeholders - 1)
                .map(|n| format!("{n}{last}"))
                .chain(std::iter::once("x".to_string()))
                .collect::<Vec<_>>()
                .join("-");
            let padding = "C:\\Windows\\System32\\cmd.exe /c ";
            g.throughput(Throughput::Elements(len as u64));
            for (op_name, op, value) in [
                ("exact", IrStrOp::Exact, near.clone()),
                (
                    "contains",
                    IrStrOp::Contains,
                    format!("{padding}{near} {padding}"),
                ),
                (
                    "startswith",
                    IrStrOp::StartsWith,
                    format!("{near} {padding}"),
                ),
                ("endswith", IrStrOp::EndsWith, format!("{padding}{near}")),
            ] {
                for (case, case_insensitive) in [("ci", true), ("cased", false)] {
                    let matcher = CompiledMatcher::Expand {
                        template: parse_expand_template(&template),
                        op,
                        case_insensitive,
                    };
                    let value = EventValue::Str(value.clone().into());
                    let event = JsonEvent::borrow(&event);
                    g.bench_function(
                        BenchmarkId::new(format!("{placeholders}x_{op_name}_{case}"), len),
                        |b| b.iter(|| black_box(matcher.matches(&value, &event))),
                    );
                }
            }
        }
    }
    g.finish();
}

/// Building the matchers, which happens once per rule.
fn bench_matcher_compile(c: &mut Criterion) {
    let mut g = c.benchmark_group("matcher_compile");
    for (name, detection) in [
        (
            "expand",
            "  selection:\n    Account|expand: '%user%@%domain%'\n  condition: selection",
        ),
        (
            "fieldref",
            "  selection:\n    CommandLine|fieldref|contains: User\n  condition: selection",
        ),
    ] {
        let collection = parse_sigma_yaml(&rule(detection)).unwrap();
        let parsed = &collection.rules[0];
        g.bench_function(name, |b| {
            b.iter(|| black_box(compile_rule(parsed).unwrap()))
        });
    }
    g.finish();
}

criterion_group!(
    benches,
    bench_expand,
    bench_fieldref,
    bench_parse_json,
    bench_matcher,
    bench_expand_many,
    bench_matcher_compile
);
criterion_main!(benches);
