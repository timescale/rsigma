//! Filter rules are compiled once and shared by every rule they target, and a
//! rule takes at most 64 filters.

use rsigma_eval::{CompiledDetection, Engine, JsonEvent};
use rsigma_parser::parse_sigma_yaml;
use serde_json::json;

fn corpus(rules: usize, filters: usize) -> String {
    let mut yaml = String::new();
    for r in 0..rules {
        yaml.push_str(&format!(
            "title: Rule {r}\nid: 00000000-0000-4000-8000-{r:012}\nlogsource: {{category: test}}\ndetection:\n    sel:\n        EventID: {r}\n    condition: sel\n---\n"
        ));
    }
    for f in 0..filters {
        yaml.push_str(&format!(
            "title: Filter {f}\nid: 00000000-0000-4000-9000-{f:012}\nlogsource: {{category: test}}\nfilter:\n    rules: any\n    selection:\n        User: admin{f}\n    condition: not selection\n---\n"
        ));
    }
    yaml
}

fn items(detection: &CompiledDetection) -> usize {
    match detection {
        CompiledDetection::AllOf(items) => items.len(),
        CompiledDetection::AnyOf(dets) | CompiledDetection::And(dets) => {
            dets.iter().map(items).sum()
        }
        CompiledDetection::Keywords(_) => 1,
        CompiledDetection::ArrayMatch { body, .. } => items(body),
        CompiledDetection::Conditional { named, .. } => named.values().map(items).sum(),
    }
}

#[test]
fn filters_are_compiled_once() {
    let (rules, filters) = (1_000, 50);
    let mut engine = Engine::new();
    engine
        .add_collection(&parse_sigma_yaml(&corpus(rules, filters)).unwrap())
        .unwrap();
    assert_eq!(engine.rule_count(), rules);

    let mut distinct = std::collections::HashMap::new();
    let mut compiled = 0;
    for rule in engine.rules() {
        compiled += rule.detections.values().map(items).sum::<usize>();
        assert_eq!(rule.filters.len(), filters);
        for filter in &rule.filters {
            distinct.insert(std::sync::Arc::as_ptr(filter), filter.clone());
        }
    }
    assert_eq!(distinct.len(), filters);
    for filter in distinct.values() {
        assert_eq!(std::sync::Arc::strong_count(filter), rules + 1);
        compiled += filter.detections.values().map(items).sum::<usize>();
    }
    assert_eq!(compiled, rules + filters);

    let event = |id: u32, user: &str| json!({"EventID": id, "User": user});
    let fired = |e| engine.evaluate(&JsonEvent::borrow(&e)).len();
    assert_eq!(fired(event(7, "alice")), 1);
    assert_eq!(fired(event(7, "admin3")), 0);
    assert_eq!(fired(event(rules as u32, "alice")), 0);
}

pub const TOO_MANY_FILTERS: &str = "rule '00000000-0000-4000-8000-000000000000' has more than 64 filters: filter '00000000-0000-4000-9000-000000000064' is one too many";

#[test]
fn too_many_filters_per_rule_is_rejected() {
    let collection = parse_sigma_yaml(&corpus(1, 65)).unwrap();
    let error = Engine::new().add_collection(&collection).unwrap_err();
    assert_eq!(error.to_string(), TOO_MANY_FILTERS);

    let mut engine = Engine::new();
    engine.add_rules(&collection.rules);
    let mut errors = collection
        .filters
        .iter()
        .filter_map(|f| engine.apply_filter(f).err());
    assert_eq!(errors.next().unwrap().to_string(), TOO_MANY_FILTERS);
    assert!(errors.next().is_none());
    assert_eq!(engine.rules()[0].filters.len(), 64);

    let at_limit = parse_sigma_yaml(&corpus(1, 64)).unwrap();
    Engine::new().add_collection(&at_limit).unwrap();
}
