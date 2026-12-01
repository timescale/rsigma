//! The runtime placeholder budget across a whole rule evaluation: array
//! members share one budget, a run-out leaves the verdict undecided instead
//! of false, an undecided rule fires with a marker, and an undecided filter
//! does not exclude.

use rsigma_eval::{Engine, EvaluationResult, JsonEvent};
use rsigma_parser::parse_sigma_yaml;
use serde_json::{Value, json};

fn engine(yaml: &str, budget: Option<u64>) -> Engine {
    let mut engine = Engine::new();
    if let Some(steps) = budget {
        engine.set_runtime_placeholder_budget(steps);
    }
    engine
        .add_collection(&parse_sigma_yaml(yaml).unwrap())
        .unwrap();
    engine
}

fn run(engine: &Engine, event: &Value) -> Vec<EvaluationResult> {
    engine.evaluate(&JsonEvent::borrow(event))
}

fn evaluation(result: &EvaluationResult) -> Value {
    serde_json::to_value(result).unwrap()["evaluation"].clone()
}

fn pairs(event: &mut Value, len: usize) {
    event["users"] = json!((0..len).map(|i| format!("user{i}")).collect::<Vec<_>>());
    event["hosts"] = json!((0..len).map(|i| format!("host{i}")).collect::<Vec<_>>());
}

const BASE: &str = r#"
title: Base
id: 00000000-0000-0000-0000-00000000f001
sigma-version: 3
logsource: {category: test}
detection:
    sel:
        EventID: 1
    condition: sel
"#;

fn with_filter(selection: &str, condition: &str) -> String {
    format!(
        "{BASE}---\ntitle: Known Pairs\nsigma-version: 3\nlogsource: {{category: test}}\nfilter:\n    rules: [00000000-0000-0000-0000-00000000f001]\n    selection:\n{selection}    condition: {condition}\n"
    )
}

#[test]
fn budget_spans_array_members() {
    let yaml = r#"
title: Known Member
sigma-version: 3
logsource: {category: test}
detection:
    selection:
        members[any]:
            name|expand: '%users%@%hosts%'
    condition: selection
"#;
    let mut one = json!({"members": [{"name": "userA@hostB"}]});
    pairs(&mut one, 64);
    let mut many = one.clone();
    many["members"] = json!(vec![json!({"name": "userA@hostB"}); 200]);

    let engine = engine(yaml, Some(2_000));
    assert!(run(&engine, &one).is_empty());
    assert_eq!(engine.runtime_placeholder_budget_exceeded_total(), 0);
    let fired = run(&engine, &many);
    assert_eq!(
        fired.len(),
        1,
        "a budget that runs out over the members fires"
    );
    assert_eq!(evaluation(&fired[0]), "undecided_budget");
    assert_eq!(engine.runtime_placeholder_budget_exceeded_total(), 1);
}

#[test]
fn rule_runout_fires_with_undecided_marker() {
    let yaml = r#"
title: Known Pair Used
id: 00000000-0000-0000-0000-0000000000b2
logsource: {category: test}
detection:
    selection:
        CommandLine|contains|expand: '%users%@%hosts%'
    condition: selection
"#;
    let mut miss = json!({"CommandLine": "net use \\\\server nobody@nowhere"});
    pairs(&mut miss, 64);
    let mut hit = miss.clone();
    hit["CommandLine"] = json!("net use \\\\server user7@host9");

    let decided = engine(yaml, None);
    assert!(run(&decided, &miss).is_empty());
    let fired = run(&decided, &hit);
    assert_eq!(fired.len(), 1);
    assert_eq!(evaluation(&fired[0]), Value::Null);

    let starved = engine(yaml, Some(50));
    for event in [&miss, &hit] {
        let fired = run(&starved, event);
        assert_eq!(fired.len(), 1, "{event}");
        assert_eq!(evaluation(&fired[0]), "undecided_budget");
        let line = serde_json::to_string(&fired[0]).unwrap();
        assert!(
            line.contains(r#""evaluation":"undecided_budget""#),
            "{line}"
        );
    }
}

#[test]
fn expand_under_none_runout_does_not_exclude() {
    let yaml = with_filter(
        "        members[none]:\n            .|expand: '%users%@%hosts%'\n",
        "not selection",
    );
    let mut event = json!({"EventID": 1, "members": ["someone@somewhere"]});
    pairs(&mut event, 64);

    assert!(run(&engine(&yaml, None), &event).is_empty());
    let fired = run(&engine(&yaml, Some(50)), &event);
    assert_eq!(fired.len(), 1, "an undecided filter does not exclude");
    assert_eq!(evaluation(&fired[0]), "undecided_budget");
}

#[test]
fn expand_under_block_not_runout_does_not_exclude() {
    let yaml = with_filter(
        "        members[any]:\n            condition: not known\n            known:\n                name|expand: '%users%@%hosts%'\n",
        "not selection",
    );
    let mut event = json!({"EventID": 1, "members": [{"name": "someone@somewhere"}]});
    pairs(&mut event, 64);

    assert!(run(&engine(&yaml, None), &event).is_empty());
    let fired = run(&engine(&yaml, Some(50)), &event);
    assert_eq!(fired.len(), 1, "an undecided filter does not exclude");
    assert_eq!(evaluation(&fired[0]), "undecided_budget");
}

#[test]
fn expand_under_double_condition_not_runout_does_not_exclude() {
    let yaml = with_filter(
        "        Host|expand: '%users%@%hosts%'\n",
        "not (not selection)",
    );
    let mut event = json!({"EventID": 1, "Host": "someone@somewhere"});
    pairs(&mut event, 64);

    assert!(run(&engine(&yaml, None), &event).is_empty());
    let fired = run(&engine(&yaml, Some(50)), &event);
    assert_eq!(fired.len(), 1, "an undecided filter does not exclude");
    assert_eq!(evaluation(&fired[0]), "undecided_budget");
}

const PAIR_RULE: &str = r#"
title: Pair
logsource: {category: test}
detection:
    selection:
        CommandLine|OP|expand: '%users%@%hosts%'
    condition: selection
"#;

#[test]
fn long_tail_prefix_matches_default_budget() {
    let engine_for = |op: &str| engine(&PAIR_RULE.replace("OP", op), None);
    let tail = "x".repeat(1 << 20);
    let mut prefix = json!({"CommandLine": format!("user7@host9 {tail}")});
    pairs(&mut prefix, 64);
    let mut suffix = prefix.clone();
    suffix["CommandLine"] = json!(format!("{tail} user7@host9"));

    for (op, event) in [("startswith", &prefix), ("endswith", &suffix)] {
        let engine = engine_for(op);
        let fired = run(&engine, event);
        assert_eq!(fired.len(), 1, "{op}");
        assert_eq!(evaluation(&fired[0]), Value::Null, "{op} is decided");
        assert_eq!(
            engine.runtime_placeholder_budget_exceeded_total(),
            0,
            "{op}"
        );
    }
    let mut miss = prefix.clone();
    miss["CommandLine"] = json!(format!("nobody@nowhere {tail}"));
    assert!(run(&engine_for("startswith"), &miss).is_empty());
}

#[test]
fn padded_value_still_matches() {
    let pad = "x".repeat(600_000);
    let mut event = json!({"CommandLine": format!("{pad}user7@host9{pad}")});
    pairs(&mut event, 64);
    let fired = run(&engine(&PAIR_RULE.replace("OP", "contains"), None), &event);
    assert_eq!(fired.len(), 1, "padding cannot make the rule miss");

    let exact = engine(&PAIR_RULE.replace("|OP", ""), None);
    assert!(
        run(&exact, &event).is_empty(),
        "a value longer than any expansion is decided without spending"
    );
    assert_eq!(exact.runtime_placeholder_budget_exceeded_total(), 0);
}

#[test]
fn unrelated_values_do_not_suppress() {
    let yaml = r#"
title: Keyword Pair
logsource: {category: test}
detection:
    keywords:
        '|contains|expand': '%users%@%hosts%'
    condition: keywords
"#;
    let mut event = json!({"zz_msg": "net use user7@host9"});
    pairs(&mut event, 64);
    for i in 0..200 {
        event[format!("f{i:03}")] = json!(format!("{i} {}", "q".repeat(3_000)));
    }
    let engine = engine(yaml, None);
    let fired = run(&engine, &event);
    assert_eq!(fired.len(), 1, "unrelated values cannot hide the match");
    assert_eq!(evaluation(&fired[0]), Value::Null);
}
