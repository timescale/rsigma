//! Shared options for commands that read Windows Event Logs.

use clap::{Args, ValueEnum};
use rsigma_eval::{
    CompiledCorrelation, CompiledDetection, CompiledMatcher, CompiledRule, CorrelationConfig,
    CorrelationEngine, Engine, GroupByField, SchemaRouter, matcher::ExpandPart,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Args, Clone, Copy, Debug, Default)]
pub(crate) struct EvtxArgs {
    /// EVTX fields: flat Sigma names, nested Event.* paths, or both.
    #[cfg(feature = "evtx")]
    #[arg(long, value_enum, default_value_t)]
    pub evtx_shape: EvtxShape,
}

// Keep the config schema available even in binaries built without the reader.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, Deserialize, Serialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub(crate) enum EvtxShape {
    #[default]
    Flat,
    Nested,
    Both,
}

#[cfg(feature = "evtx")]
impl From<EvtxShape> for rsigma_runtime::EvtxShape {
    fn from(shape: EvtxShape) -> Self {
        match shape {
            EvtxShape::Flat => Self::Flat,
            EvtxShape::Nested => Self::Nested,
            EvtxShape::Both => Self::Both,
        }
    }
}

/// Hold defaults out of the engine during compilation. Otherwise a rule or
/// pipeline explicitly naming a built-in field is discarded as a duplicate.
#[derive(Default)]
pub(super) struct TimestampOrder {
    explicit: Vec<String>,
    defaults: Vec<String>,
}

impl TimestampOrder {
    pub fn prepare(shape: Option<EvtxShape>, config: &mut CorrelationConfig) -> Self {
        if !matches!(shape, Some(EvtxShape::Flat | EvtxShape::Both)) {
            return Self::default();
        }
        let mut defaults = CorrelationConfig::default().timestamp_fields;
        if !config.timestamp_fields.ends_with(&defaults) {
            // A fully custom field list replaces the defaults.
            return Self::default();
        }
        let mut explicit = std::mem::take(&mut config.timestamp_fields);
        explicit.truncate(explicit.len() - defaults.len());
        defaults.retain(|field| field != "TimeCreated");
        defaults.insert(0, "TimeCreated".into());
        Self { explicit, defaults }
    }

    pub fn apply(&self, fields: &mut Vec<String>) {
        if self.defaults.is_empty() {
            return;
        }
        // Explicit CLI/config fields, then loaded rule attributes, then defaults.
        let mut ordered = self.explicit.clone();
        for field in fields.iter().chain(&self.defaults) {
            if !ordered.contains(field) {
                ordered.push(field.clone());
            }
        }
        *fields = ordered;
    }
}

/// One diagnostic per invocation, even with multiple files or rulesets.
#[derive(Default)]
pub(super) struct NestedWarning {
    emitted: bool,
}

impl NestedWarning {
    pub fn check(&mut self, shape: Option<EvtxShape>, uses_nested: impl FnOnce() -> bool) {
        if shape == Some(EvtxShape::Flat) && !self.emitted && uses_nested() {
            eprintln!(
                "warning: loaded rules reference Event.* fields unavailable in flat EVTX input; use --evtx-shape nested or --evtx-shape both"
            );
            self.emitted = true;
        }
    }
}

pub(super) fn detection_uses_nested(engine: &Engine) -> bool {
    engine.rules().iter().any(uses_nested_fields)
}

pub(super) fn correlation_uses_nested(engine: &CorrelationEngine) -> bool {
    detection_uses_nested(engine.engine()) || correlations_use_nested(engine.correlations(), nested)
}

pub(super) fn router_uses_nested(router: &SchemaRouter) -> bool {
    router.any_detection_rule(uses_nested_fields)
        || router.any_correlation_binding(|rules, mapping| {
            correlations_use_nested(rules, |name| {
                mapping.get(name).map_or_else(
                    || nested(name),
                    |targets| targets.iter().any(|field| nested(field)),
                )
            })
        })
}

fn correlations_use_nested(rules: &[CompiledCorrelation], check: impl Fn(&str) -> bool) -> bool {
    rules.iter().any(|rule| {
        rule.group_by.iter().any(|group| match group {
            GroupByField::Direct(field) => check(field),
            GroupByField::Aliased { mapping, .. } => mapping.values().any(|field| check(field)),
        }) || rule
            .condition
            .field
            .iter()
            .flatten()
            .any(|field| check(field))
            || timestamp_field(&rule.custom_attributes).is_some_and(&check)
    })
}

fn timestamp_field(attrs: &std::collections::HashMap<String, serde_json::Value>) -> Option<&str> {
    attrs.get("rsigma.timestamp_field")?.as_str()
}

fn nested(field: &str) -> bool {
    field.starts_with("Event.")
}

pub(super) fn uses_nested_fields(rule: &CompiledRule) -> bool {
    timestamp_field(&rule.custom_attributes).is_some_and(nested)
        || rule.detections.values().any(detection_uses_path)
        || rule
            .filters
            .iter()
            .any(|filter| filter.detections.values().any(detection_uses_path))
}

fn detection_uses_path(detection: &CompiledDetection) -> bool {
    match detection {
        CompiledDetection::AllOf(items) => items.iter().any(|item| {
            item.field.as_deref().is_some_and(nested) || matcher_uses_path(&item.matcher)
        }),
        CompiledDetection::AnyOf(subs) | CompiledDetection::And(subs) => {
            subs.iter().any(detection_uses_path)
        }
        // The body reads fields on the array member, not the EVTX root.
        CompiledDetection::ArrayMatch { field, .. } => nested(field),
        CompiledDetection::Conditional { named, .. } => named.values().any(detection_uses_path),
        CompiledDetection::Keywords(matcher) => matcher_uses_path(matcher),
    }
}

fn matcher_uses_path(matcher: &CompiledMatcher) -> bool {
    match matcher {
        CompiledMatcher::FieldRef { field, .. } => nested(field),
        CompiledMatcher::Expand { template, .. } => template
            .iter()
            .any(|part| matches!(part, ExpandPart::Placeholder(field) if nested(field))),
        CompiledMatcher::Not(inner) | CompiledMatcher::TimestampPart { inner, .. } => {
            matcher_uses_path(inner)
        }
        CompiledMatcher::AnyOf(children)
        | CompiledMatcher::AllOf(children)
        | CompiledMatcher::CaseInsensitiveGroup { children, .. } => {
            children.iter().any(matcher_uses_path)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::{JsonEvent, TimestampFallback, parse_pipeline};
    use rsigma_parser::parse_sigma_yaml;
    use serde_json::json;

    const RULES: &str = r#"
title: Login
id: login
logsource:
    product: windows
detection:
    selection:
        EventID: 4624
    condition: selection
---
title: Repeated login
correlation:
    type: event_count
    rules: [login]
    group-by: [Computer]
    timespan: 10s
    condition:
        gte: 2
"#;

    fn engine(
        shape: Option<EvtxShape>,
        mut config: CorrelationConfig,
        rules: &str,
    ) -> CorrelationEngine {
        let order = TimestampOrder::prepare(shape, &mut config);
        let mut engine = CorrelationEngine::new(config);
        engine
            .add_collection(&parse_sigma_yaml(rules).unwrap())
            .unwrap();
        order.apply(engine.timestamp_fields_mut());
        engine
    }

    fn fires(engine: &mut CorrelationEngine, events: [serde_json::Value; 2]) -> bool {
        events.iter().any(|value| {
            engine
                .process_event(&JsonEvent::borrow(value))
                .iter()
                .any(|result| result.is_correlation())
        })
    }

    #[test]
    fn only_flat_and_both_prefer_windows_event_time() {
        let events = [
            json!({"EventID": 4624, "Computer": "a", "TimeCreated": 100, "@timestamp": 100}),
            json!({"EventID": 4624, "Computer": "a", "TimeCreated": 101, "@timestamp": 200}),
        ];
        for (shape, expected) in [
            (Some(EvtxShape::Flat), true),
            (Some(EvtxShape::Both), true),
            (Some(EvtxShape::Nested), false),
            (None, false),
        ] {
            let mut engine = engine(shape, CorrelationConfig::default(), RULES);
            assert_eq!(fires(&mut engine, events.clone()), expected, "{shape:?}");
        }
    }

    #[test]
    fn explicit_fields_and_builtin_rule_overrides_beat_evtx_defaults() {
        let rules = format!("{RULES}\nrsigma.timestamp_field: '@timestamp'\n");
        let mut config = CorrelationConfig::default();
        config.timestamp_fields.insert(0, "First".into());
        let mut engine = engine(Some(EvtxShape::Flat), config, &rules);
        assert_eq!(
            &engine.timestamp_fields_mut()[..3],
            ["First", "@timestamp", "TimeCreated"]
        );
        assert!(!fires(
            &mut engine,
            [
                json!({"EventID": 4624, "Computer": "a", "TimeCreated": 100, "@timestamp": 100}),
                json!({"EventID": 4624, "Computer": "a", "TimeCreated": 101, "@timestamp": 200}),
            ]
        ));
    }

    #[test]
    fn custom_timestamp_list_without_the_defaults_is_not_rewritten() {
        let config = CorrelationConfig {
            timestamp_fields: vec!["custom".into()],
            timestamp_fallback: TimestampFallback::Skip,
            ..Default::default()
        };
        let mut engine = engine(Some(EvtxShape::Both), config, RULES);
        let event =
            json!({"EventID": 4624, "Computer": "a", "TimeCreated": 100, "@timestamp": 101});
        assert!(!fires(&mut engine, [event.clone(), event]));
        assert_eq!(engine.state_count(), 0);
    }

    #[test]
    fn absent_or_invalid_time_created_preserves_other_fields_and_fallback() {
        let config = CorrelationConfig {
            timestamp_fallback: TimestampFallback::Skip,
            ..Default::default()
        };
        let mut skip = engine(Some(EvtxShape::Both), config, RULES);
        let missing = json!({"EventID": 4624, "Computer": "a"});
        assert!(!fires(&mut skip, [missing.clone(), missing.clone()]));
        assert_eq!(skip.state_count(), 0);
        assert!(fires(
            &mut skip,
            [
                json!({"EventID": 4624, "Computer": "a", "@timestamp": 100}),
                json!({"EventID": 4624, "Computer": "a", "TimeCreated": "invalid", "@timestamp": 101}),
            ]
        ));
        let mut wall = engine(Some(EvtxShape::Flat), CorrelationConfig::default(), RULES);
        assert!(fires(&mut wall, [missing.clone(), missing]));
    }

    #[test]
    fn warning_checks_transformed_fields_and_only_emits_once_for_flat() {
        let mapped = |from: &str, to: &str| {
            let mut engine = Engine::new();
            engine.add_pipeline(parse_pipeline(&format!(
                "name: map\ntransformations:\n  - type: field_name_mapping\n    mapping:\n      {from}: {to}\n"
            )).unwrap());
            engine
                .add_collection(&parse_sigma_yaml(&RULES.replace("EventID", from)).unwrap())
                .unwrap();
            detection_uses_nested(&engine)
        };
        assert!(!mapped("Event.System.EventID", "EventID"));
        assert!(!mapped("EventID", "Other.Event.System.EventID"));
        assert!(mapped("EventID", "Event.System.EventID"));
        let mut warning = NestedWarning::default();
        for shape in [None, Some(EvtxShape::Nested), Some(EvtxShape::Both)] {
            warning.check(shape, || panic!("unaffected shape"));
        }
        warning.check(Some(EvtxShape::Flat), || false);
        assert!(!warning.emitted);
        warning.check(Some(EvtxShape::Flat), || true);
        assert!(warning.emitted);
        warning.check(Some(EvtxShape::Flat), || panic!("already warned"));
    }

    #[test]
    fn warning_includes_filters_fieldrefs_and_correlation_fields() {
        let filter = r#"---
title: Exclude local logins
logsource:
    product: windows
filter:
    rules: [login]
    selection:
        Event.System.Computer: localhost
    condition: not selection
"#;
        for rules in [
            format!("{RULES}{filter}"),
            RULES.replace("EventID: 4624", "Computer|fieldref: Event.System.Computer"),
            RULES.replace("[Computer]", "[Event.System.Computer]"),
        ] {
            let engine = engine(Some(EvtxShape::Flat), CorrelationConfig::default(), &rules);
            assert!(correlation_uses_nested(&engine));
        }
    }
}
