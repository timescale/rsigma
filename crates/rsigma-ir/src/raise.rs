//! Raising: HIR → parser AST.
//!
//! [`raise_rule`] is the inverse of [`lower_rule`](crate::lower_rule): it turns
//! an [`IrRule`] back into a [`SigmaRule`] so it can be emitted as Sigma YAML
//! (via [`rsigma_parser::emit_rule_yaml`]). Where lowering absorbs modifier
//! interpretation into explicit [`IrMatcher`] variants, raising reconstructs the
//! `field|modifier` surface those variants imply.
//!
//! Raising is faithful for every matcher and detection shape the lowering
//! produces: `lower_rule` then `raise_rule` yields a rule that lowers again to
//! the same HIR. It is the pivot the reverse converter uses to turn a
//! frontend-built [`IrRule`] into an idiomatic Sigma rule.
//!
//! Two constructs have no single-item Sigma spelling and are handled explicitly:
//! a `Not` matcher (from `|neq`) re-attaches the `neq` modifier to its inner
//! leaf, and a numeric [`IrNumber::DynamicSourceRef`] cannot become a static
//! value and is rejected.

use rsigma_parser::{
    ConditionExpr, CorrelationCondition, CorrelationRule, CorrelationType, Detection,
    DetectionItem, Detections, FieldSpec, Modifier, SigmaRule, SigmaString, SigmaValue,
    SpecialChar, StringPart, Timespan, WindowMode,
};

use crate::error::IrError;
use crate::{
    IrCondition, IrCorrelation, IrDetection, IrDetectionItem, IrEncoding, IrExpandPart, IrMatcher,
    IrNumber, IrPattern, IrPatternPart, IrRule, IrStrOp, IrTimePart, NumericLiteral,
};

type Result<T> = std::result::Result<T, IrError>;

/// Options controlling how an [`IrRule`] is raised to a [`SigmaRule`].
#[derive(Debug, Clone)]
pub struct RaiseOptions {
    /// Emit the rule's `custom_attributes` back as top-level keys. Defaults to
    /// `true`; disable to produce a metadata-clean skeleton.
    pub include_custom_attributes: bool,
}

impl Default for RaiseOptions {
    fn default() -> Self {
        RaiseOptions {
            include_custom_attributes: true,
        }
    }
}

/// Reconstruct a parser [`SigmaString`] from a faithful [`IrPattern`].
///
/// The literal segments and wildcards round-trip exactly; the `original` field
/// is a plain concatenation, which downstream emission re-escapes from `parts`.
pub fn ir_pattern_to_sigma(pattern: &IrPattern) -> SigmaString {
    let mut original = String::new();
    let parts = pattern
        .parts
        .iter()
        .map(|part| match part {
            IrPatternPart::Literal(text) => {
                original.push_str(text);
                StringPart::Plain(text.clone())
            }
            IrPatternPart::WildcardMulti => {
                original.push('*');
                StringPart::Special(SpecialChar::WildcardMulti)
            }
            IrPatternPart::WildcardSingle => {
                original.push('?');
                StringPart::Special(SpecialChar::WildcardSingle)
            }
        })
        .collect();
    SigmaString { parts, original }
}

/// Raise an [`IrRule`] back to a [`SigmaRule`].
pub fn raise_rule(rule: &IrRule, opts: &RaiseOptions) -> Result<SigmaRule> {
    let mut named = std::collections::HashMap::new();
    for (name, detection) in &rule.detections {
        named.insert(name.clone(), raise_detection(detection)?);
    }

    let conditions: Vec<ConditionExpr> = rule.conditions.iter().map(raise_condition).collect();
    let condition_strings = conditions.iter().map(|c| c.to_string()).collect();

    let meta = &rule.metadata;
    let custom_attributes = if opts.include_custom_attributes {
        meta.custom_attributes
            .iter()
            .map(|(k, v)| Ok((k.clone(), json_to_yaml(k, v)?)))
            .collect::<Result<_>>()?
    } else {
        std::collections::HashMap::new()
    };

    Ok(SigmaRule {
        title: meta.title.clone(),
        logsource: rule.logsource.clone(),
        detection: Detections {
            named,
            conditions,
            condition_strings,
            timeframe: None,
        },
        sigma_version: rule.sigma_version,
        id: meta.id.clone(),
        name: meta.name.clone(),
        related: meta.related.clone(),
        taxonomy: meta.taxonomy.clone(),
        status: meta.status,
        description: meta.description.clone(),
        license: meta.license.clone(),
        author: meta.author.clone(),
        references: meta.references.clone(),
        date: meta.date.clone(),
        modified: meta.modified.clone(),
        fields: meta.fields.clone(),
        falsepositives: meta.falsepositives.clone(),
        level: meta.level,
        tags: meta.tags.clone(),
        scope: meta.scope.clone(),
        custom_attributes,
    })
}

// =============================================================================
// Detections and conditions
// =============================================================================

fn raise_condition(condition: &IrCondition) -> ConditionExpr {
    match condition {
        IrCondition::Detection(name) => ConditionExpr::Identifier(name.clone()),
        IrCondition::And(parts) => ConditionExpr::And(parts.iter().map(raise_condition).collect()),
        IrCondition::Or(parts) => ConditionExpr::Or(parts.iter().map(raise_condition).collect()),
        IrCondition::Not(inner) => ConditionExpr::Not(Box::new(raise_condition(inner))),
        IrCondition::Selector {
            quantifier,
            pattern,
        } => ConditionExpr::Selector {
            quantifier: quantifier.clone(),
            pattern: pattern.clone(),
        },
    }
}

fn raise_detection(detection: &IrDetection) -> Result<Detection> {
    match detection {
        IrDetection::AllOf(items) => Ok(Detection::AllOf(
            items
                .iter()
                .map(raise_detection_item)
                .collect::<Result<Vec<_>>>()?,
        )),
        IrDetection::AnyOf(dets) => Ok(Detection::AnyOf(
            dets.iter()
                .map(raise_detection)
                .collect::<Result<Vec<_>>>()?,
        )),
        IrDetection::And(dets) => Ok(Detection::And(
            dets.iter()
                .map(raise_detection)
                .collect::<Result<Vec<_>>>()?,
        )),
        IrDetection::Keywords(matcher) => Ok(Detection::Keywords(raise_keywords(matcher)?)),
        IrDetection::ArrayMatch {
            field,
            quantifier,
            body,
        } => Ok(Detection::ArrayMatch {
            field: field.clone(),
            quantifier: *quantifier,
            body: Box::new(raise_detection(body)?),
        }),
        IrDetection::Conditional { named, condition } => {
            let mut raised = std::collections::HashMap::new();
            for (name, det) in named {
                raised.insert(name.clone(), raise_detection(det)?);
            }
            Ok(Detection::Conditional {
                named: raised,
                condition: raise_condition(condition),
            })
        }
    }
}

fn raise_detection_item(item: &IrDetectionItem) -> Result<DetectionItem> {
    let (modifiers, values) = raise_matcher(&item.matcher)?;
    Ok(DetectionItem {
        field: FieldSpec::new(item.field.clone(), modifiers),
        values,
    })
}

/// Extract the value list from a keyword detection matcher (a single leaf or an
/// `AnyOf` of leaves).
fn raise_keywords(matcher: &IrMatcher) -> Result<Vec<SigmaValue>> {
    match matcher {
        IrMatcher::AnyOf(subs) => subs.iter().map(keyword_value).collect(),
        single => Ok(vec![keyword_value(single)?]),
    }
}

fn keyword_value(matcher: &IrMatcher) -> Result<SigmaValue> {
    match matcher {
        IrMatcher::Str { pattern, .. } => Ok(SigmaValue::String(ir_pattern_to_sigma(pattern))),
        IrMatcher::NumericEq(n) => number_value(n),
        IrMatcher::BoolEq(b) => Ok(SigmaValue::Bool(*b)),
        IrMatcher::Null => Ok(SigmaValue::Null),
        other => Err(IrError::Lowering(format!(
            "cannot raise keyword matcher: {other:?}"
        ))),
    }
}

// =============================================================================
// Matchers → (modifiers, values)
// =============================================================================

/// Reconstruct the `field` modifiers and values a matcher implies. The modifiers
/// are shared across every value (Sigma detection items are homogeneous).
fn raise_matcher(matcher: &IrMatcher) -> Result<(Vec<Modifier>, Vec<SigmaValue>)> {
    match matcher {
        IrMatcher::Str {
            op,
            pattern,
            case_insensitive,
        } => {
            let mut modifiers = op_modifiers(*op);
            if !case_insensitive {
                modifiers.push(Modifier::Cased);
            }
            Ok((
                modifiers,
                vec![SigmaValue::String(ir_pattern_to_sigma(pattern))],
            ))
        }
        IrMatcher::Encoded {
            encodings,
            op,
            pattern,
            case_insensitive,
        } => {
            let mut modifiers: Vec<Modifier> =
                encodings.iter().map(|e| encoding_modifier(*e)).collect();
            modifiers.extend(op_modifiers(*op));
            if !case_insensitive {
                modifiers.push(Modifier::Cased);
            }
            Ok((
                modifiers,
                vec![SigmaValue::String(ir_pattern_to_sigma(pattern))],
            ))
        }
        IrMatcher::Regex {
            pattern,
            case_insensitive,
            multiline,
            dotall,
            cased,
        } => {
            let mut modifiers = vec![Modifier::Re];
            if *case_insensitive {
                modifiers.push(Modifier::IgnoreCase);
            }
            if *multiline {
                modifiers.push(Modifier::Multiline);
            }
            if *dotall {
                modifiers.push(Modifier::DotAll);
            }
            if *cased {
                modifiers.push(Modifier::Cased);
            }
            Ok((
                modifiers,
                vec![SigmaValue::String(SigmaString::from_raw(pattern))],
            ))
        }
        IrMatcher::Cidr { network } => Ok((
            vec![Modifier::Cidr],
            vec![SigmaValue::String(SigmaString::from_raw(network))],
        )),
        IrMatcher::NumericEq(n) => Ok((vec![], vec![number_value(n)?])),
        IrMatcher::NumericGt(n) => Ok((vec![Modifier::Gt], vec![number_value(n)?])),
        IrMatcher::NumericGte(n) => Ok((vec![Modifier::Gte], vec![number_value(n)?])),
        IrMatcher::NumericLt(n) => Ok((vec![Modifier::Lt], vec![number_value(n)?])),
        IrMatcher::NumericLte(n) => Ok((vec![Modifier::Lte], vec![number_value(n)?])),
        IrMatcher::Exists(expect) => Ok((vec![Modifier::Exists], vec![SigmaValue::Bool(*expect)])),
        IrMatcher::FieldRef {
            field,
            op,
            case_insensitive,
        } => {
            let mut modifiers = vec![Modifier::FieldRef];
            match op {
                IrStrOp::Contains => modifiers.push(Modifier::Contains),
                IrStrOp::StartsWith => modifiers.push(Modifier::StartsWith),
                IrStrOp::EndsWith => modifiers.push(Modifier::EndsWith),
                IrStrOp::Exact => {}
            }
            if !case_insensitive {
                modifiers.push(Modifier::Cased);
            }
            Ok((
                modifiers,
                vec![SigmaValue::String(SigmaString::from_raw(field))],
            ))
        }
        IrMatcher::Null => Ok((vec![], vec![SigmaValue::Null])),
        IrMatcher::BoolEq(b) => Ok((vec![], vec![SigmaValue::Bool(*b)])),
        IrMatcher::Expand {
            template,
            op,
            case_insensitive,
        } => {
            let mut modifiers = op_modifiers(*op);
            modifiers.push(Modifier::Expand);
            if !case_insensitive {
                modifiers.push(Modifier::Cased);
            }
            Ok((
                modifiers,
                vec![SigmaValue::String(SigmaString::new(&expand_source(
                    template,
                )))],
            ))
        }
        IrMatcher::TimestampPart { part, inner } => {
            let mut modifiers = vec![time_modifier(*part)];
            let (inner_modifiers, values) = raise_matcher(inner)?;
            modifiers.extend(inner_modifiers);
            Ok((modifiers, values))
        }
        IrMatcher::Not(inner) => {
            if let IrMatcher::Not(positive) = inner.as_ref() {
                return raise_matcher(positive);
            }
            let (mut modifiers, values) = raise_matcher(inner)?;
            modifiers.push(Modifier::Neq);
            Ok((modifiers, values))
        }
        IrMatcher::AnyOf(subs) => raise_value_list(subs, false),
        IrMatcher::AllOf(subs) => raise_value_list(subs, true),
    }
}

/// Collapse an `AnyOf`/`AllOf` of homogeneous leaves into one item's value list.
/// `all` appends the `|all` linking modifier (AND across values).
fn raise_value_list(subs: &[IrMatcher], all: bool) -> Result<(Vec<Modifier>, Vec<SigmaValue>)> {
    let mut shared: Option<Vec<Modifier>> = None;
    let mut values = Vec::with_capacity(subs.len());
    for sub in subs {
        let (modifiers, mut sub_values) = raise_matcher(sub)?;
        if sub_values.len() != 1 {
            return Err(IrError::Lowering(
                "cannot raise a nested value list to a single detection item".into(),
            ));
        }
        match &shared {
            None => shared = Some(modifiers),
            Some(prev) if *prev == modifiers => {}
            Some(_) => {
                return Err(IrError::Lowering(
                    "cannot raise a heterogeneous value list to a single detection item".into(),
                ));
            }
        }
        values.append(&mut sub_values);
    }
    let mut modifiers = shared.unwrap_or_default();
    if all {
        modifiers.push(Modifier::All);
    }
    Ok((modifiers, values))
}

fn op_modifiers(op: IrStrOp) -> Vec<Modifier> {
    match op {
        IrStrOp::Exact => vec![],
        IrStrOp::Contains => vec![Modifier::Contains],
        IrStrOp::StartsWith => vec![Modifier::StartsWith],
        IrStrOp::EndsWith => vec![Modifier::EndsWith],
    }
}

fn encoding_modifier(encoding: IrEncoding) -> Modifier {
    match encoding {
        IrEncoding::Wide => Modifier::Wide,
        IrEncoding::Utf16 => Modifier::Utf16,
        IrEncoding::Utf16Be => Modifier::Utf16be,
        IrEncoding::Base64 => Modifier::Base64,
        IrEncoding::Base64Offset => Modifier::Base64Offset,
        IrEncoding::Windash => Modifier::WindAsh,
    }
}

fn time_modifier(part: IrTimePart) -> Modifier {
    match part {
        IrTimePart::Minute => Modifier::Minute,
        IrTimePart::Hour => Modifier::Hour,
        IrTimePart::Day => Modifier::Day,
        IrTimePart::Week => Modifier::Week,
        IrTimePart::Month => Modifier::Month,
        IrTimePart::Year => Modifier::Year,
    }
}

fn number_value(number: &IrNumber) -> Result<SigmaValue> {
    match number {
        IrNumber::Literal(NumericLiteral::Integer(n)) => Ok(SigmaValue::Integer(*n)),
        IrNumber::Literal(NumericLiteral::Float(f)) => Ok(SigmaValue::Float(*f)),
        IrNumber::DynamicSourceRef { source_id, .. } => Err(IrError::Lowering(format!(
            "cannot raise a dynamic source reference (${{source.{source_id}}}) to a static value"
        ))),
    }
}

/// Raw source text of an `expand` template, with literal `\`, `*`, `?`, and
/// `%` escaped.
fn expand_source(template: &[IrExpandPart]) -> String {
    let mut out = String::new();
    for part in template {
        match part {
            IrExpandPart::Literal(text) => {
                for c in text.chars() {
                    if matches!(c, '\\' | '*' | '?' | '%') {
                        out.push('\\');
                    }
                    out.push(c);
                }
            }
            IrExpandPart::Placeholder(name) => {
                out.push('%');
                out.push_str(name);
                out.push('%');
            }
        }
    }
    out
}

/// Convert a `serde_json::Value` (how the HIR stores custom attributes) back
/// into a `yaml_serde::Value`, for the attribute named `key`.
///
/// Serializing into the YAML value, rather than re-parsing JSON text as YAML,
/// keeps values nested deeper than the YAML parser's recursion limit.
fn json_to_yaml(key: &str, value: &serde_json::Value) -> Result<yaml_serde::Value> {
    yaml_serde::to_value(value)
        .map_err(|error| IrError::CustomAttribute(key.to_string(), error.to_string()))
}

/// Raise an [`IrCorrelation`] back to a [`CorrelationRule`].
///
/// Recomputes `timespan` and, when present, `gap` from their original strings
/// and rejects a document whose count, unit, or seconds disagree. Like the
/// parser, it rejects a zero timespan, a threshold condition without
/// predicates, a `value_*` correlation without a field, and an extended
/// condition identifier that is not in `rules`, with the parser's messages.
/// `rsigma.window` and `rsigma.gap` custom attributes resolve exactly as they
/// do after a pipeline; then a session window must have a gap and any other
/// window must not.
pub fn raise_correlation(
    correlation: &IrCorrelation,
    opts: &RaiseOptions,
) -> Result<CorrelationRule> {
    let timespan = Timespan::parse(&correlation.timespan.original)?;
    if timespan.count != correlation.timespan.count
        || timespan.unit != correlation.timespan.unit
        || timespan.seconds != correlation.timespan.seconds
    {
        return Err(IrError::Parser(
            rsigma_parser::SigmaParserError::InvalidCorrelation(format!(
                "timespan '{}' does not match its count, unit, and seconds",
                correlation.timespan.original
            )),
        ));
    }
    if timespan.seconds == 0 {
        return Err(invalid_correlation(
            "Correlation timeframe must be greater than zero".into(),
        ));
    }
    if let CorrelationCondition::Threshold {
        predicates, field, ..
    } = &correlation.condition
    {
        if predicates.is_empty() {
            return Err(invalid_correlation(
                "Correlation condition must have an operator (lt, lte, gt, gte, eq, neq)".into(),
            ));
        }
        let needs_field = matches!(
            correlation.correlation_type,
            CorrelationType::ValueCount
                | CorrelationType::ValueSum
                | CorrelationType::ValueAvg
                | CorrelationType::ValuePercentile
                | CorrelationType::ValueMedian
        );
        if needs_field && field.as_ref().is_none_or(Vec::is_empty) {
            return Err(invalid_correlation(format!(
                "{} correlation condition requires 'field'",
                correlation.correlation_type.as_str()
            )));
        }
    }
    let gap = match &correlation.gap {
        Some(gap) => {
            let parsed = Timespan::parse(&gap.original)?;
            if parsed.count != gap.count || parsed.unit != gap.unit || parsed.seconds != gap.seconds
            {
                return Err(IrError::Parser(
                    rsigma_parser::SigmaParserError::InvalidCorrelation(format!(
                        "gap '{}' does not match its count, unit, and seconds",
                        gap.original
                    )),
                ));
            }
            Some(parsed)
        }
        None => None,
    };
    if let CorrelationCondition::Extended(expression) = &correlation.condition {
        for identifier in condition_identifiers(expression) {
            if !correlation.rules.iter().any(|rule| rule == identifier) {
                return Err(IrError::Parser(
                    rsigma_parser::SigmaParserError::InvalidCorrelation(format!(
                        "condition references '{identifier}', which is not in correlation.rules"
                    )),
                ));
            }
        }
    }

    let metadata = &correlation.metadata;
    let custom_attributes = if opts.include_custom_attributes {
        metadata
            .custom_attributes
            .iter()
            .map(|(key, value)| Ok((key.clone(), json_to_yaml(key, value)?)))
            .collect::<Result<_>>()?
    } else {
        std::collections::HashMap::new()
    };
    let mut rule = CorrelationRule {
        title: metadata.title.clone(),
        sigma_version: correlation.sigma_version,
        id: metadata.id.clone(),
        name: metadata.name.clone(),
        status: metadata.status,
        description: metadata.description.clone(),
        author: metadata.author.clone(),
        date: metadata.date.clone(),
        modified: metadata.modified.clone(),
        related: metadata.related.clone(),
        references: metadata.references.clone(),
        taxonomy: metadata.taxonomy.clone(),
        license: metadata.license.clone(),
        tags: metadata.tags.clone(),
        fields: metadata.fields.clone(),
        falsepositives: metadata.falsepositives.clone(),
        level: metadata.level,
        scope: metadata.scope.clone(),
        correlation_type: correlation.correlation_type,
        rules: correlation.rules.clone(),
        group_by: correlation.group_by.clone(),
        timespan,
        window: correlation.window,
        gap,
        condition: correlation.condition.clone(),
        aliases: correlation.aliases.clone(),
        generate: correlation.generate,
        custom_attributes,
    };
    rule.apply_window_attributes()?;
    if rule.window == WindowMode::Session && rule.gap.is_none() {
        return Err(IrError::Parser(
            rsigma_parser::SigmaParserError::InvalidCorrelation(
                "window: session requires a gap (gap: or rsigma.gap:, e.g. 5m)".into(),
            ),
        ));
    }
    if rule.window != WindowMode::Session && rule.gap.is_some() {
        return Err(IrError::Parser(
            rsigma_parser::SigmaParserError::InvalidCorrelation(format!(
                "'gap' is only valid with window: session, not window: {}",
                rule.window.as_str()
            )),
        ));
    }
    Ok(rule)
}

fn invalid_correlation(message: String) -> IrError {
    IrError::Parser(rsigma_parser::SigmaParserError::InvalidCorrelation(message))
}

/// Collect the identifiers of an extended correlation condition, iteratively.
fn condition_identifiers(expression: &ConditionExpr) -> Vec<&str> {
    let mut identifiers = Vec::new();
    let mut stack = vec![expression];
    while let Some(node) = stack.pop() {
        match node {
            ConditionExpr::And(args) | ConditionExpr::Or(args) => stack.extend(args),
            ConditionExpr::Not(arg) => stack.push(arg),
            ConditionExpr::Identifier(identifier) => identifiers.push(identifier.as_str()),
            ConditionExpr::Selector { .. } => {}
        }
    }
    identifiers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LowerOptions, lower_rule};
    use rsigma_parser::parse_sigma_yaml;

    /// `parse → lower → raise → lower` must reproduce the original HIR for the
    /// given rule (the faithful round-trip through the parser AST).
    fn assert_hir_round_trips(yaml: &str) {
        let collection = parse_sigma_yaml(yaml).expect("input parses");
        let rule = &collection.rules[0];
        let hir = lower_rule(rule, &LowerOptions::default()).expect("lowers");

        let raised = raise_rule(&hir, &RaiseOptions::default()).expect("raises");
        let relowered = lower_rule(&raised, &LowerOptions::default()).expect("re-lowers");

        assert_eq!(hir, relowered, "HIR changed across raise:\n{yaml}");
    }

    #[test]
    fn round_trips_string_operators() {
        assert_hir_round_trips(
            "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\\\cmd.exe'\n        CommandLine|contains: whoami\n        User|startswith: adm\n        Path: 'C:\\\\Windows'\n    condition: selection\n",
        );
    }

    #[test]
    fn round_trips_case_sensitive_and_value_lists() {
        assert_hir_round_trips(
            "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        User|cased: Admin\n        Image|endswith:\n            - '\\\\a.exe'\n            - '\\\\b.exe'\n        Cmd|contains|all:\n            - foo\n            - bar\n    condition: selection\n",
        );
    }

    #[test]
    fn round_trips_typed_and_special_matchers() {
        assert_hir_round_trips(
            "title: T\nlogsource:\n    product: net\ndetection:\n    selection:\n        Port|gt: 1024\n        Ratio: 0.5\n        Enabled: true\n        Extra: null\n        Src|cidr: 10.0.0.0/8\n        Pattern|re: 'ab.*c'\n        Peer|fieldref: DestinationIp\n        Field|exists: true\n    condition: selection\n",
        );
    }

    #[test]
    fn round_trips_encodings_and_neq_and_keywords() {
        assert_hir_round_trips(
            "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        CommandLine|base64offset|contains: 'IEX'\n        Name|windash|contains: '-enc'\n        Status|neq: disabled\n    keywords:\n        - mimikatz\n        - 4688\n    condition: selection and keywords\n",
        );
    }

    #[test]
    fn round_trips_encoded_wildcards_and_expand() {
        let yaml = "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Name|windash|contains: 'dir*-s'\n        Data|wide: 'c?d'\n        Path|contains|expand: '100\\%/%user%'\n        Home|expand: 'C:\\Users\\\\%user%\\x'\n    condition: selection\n";
        assert_hir_round_trips(yaml);

        let collection = parse_sigma_yaml(yaml).unwrap();
        let hir = lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap();
        let raised = raise_rule(&hir, &RaiseOptions::default()).unwrap();
        let emitted = rsigma_parser::emit_rule_yaml(&raised);
        let reparsed = parse_sigma_yaml(&emitted).expect("emitted YAML parses");
        let relowered = lower_rule(&reparsed.rules[0], &LowerOptions::default()).unwrap();
        assert_eq!(hir, relowered, "HIR changed across emit:\n{emitted}");
    }

    #[test]
    fn double_negation_raises_without_a_repeated_neq() {
        let positive = IrMatcher::Null;
        let doubled = IrMatcher::Not(Box::new(IrMatcher::Not(Box::new(positive.clone()))));
        assert_eq!(
            raise_matcher(&doubled).unwrap(),
            raise_matcher(&positive).unwrap()
        );
    }

    #[test]
    fn round_trips_selector_and_anyof_selections() {
        assert_hir_round_trips(
            "title: T\nlogsource:\n    category: test\ndetection:\n    selection_a:\n        Image|endswith: '\\\\a.exe'\n    selection_b:\n        Image|endswith: '\\\\b.exe'\n    filter:\n        - User: system\n        - User: network\n    condition: 1 of selection_* and not filter\n",
        );
    }

    #[test]
    fn round_trips_through_yaml_emission() {
        // The full reverse pivot: parse → lower → raise → emit → parse → lower
        // must land on the same HIR.
        let yaml = "title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\\\cmd.exe'\n        CommandLine|contains: whoami\n    condition: selection\nlevel: high\n";
        let collection = parse_sigma_yaml(yaml).unwrap();
        let hir = lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap();
        let raised = raise_rule(&hir, &RaiseOptions::default()).unwrap();
        let emitted = rsigma_parser::emit_rule_yaml(&raised);
        let reparsed = parse_sigma_yaml(&emitted).expect("emitted YAML parses");
        let relowered = lower_rule(&reparsed.rules[0], &LowerOptions::default()).unwrap();
        assert_eq!(hir, relowered, "HIR changed across emit:\n{emitted}");
    }
}

#[cfg(test)]
mod correlation_tests {
    use super::*;
    use crate::hir::{IrCorrelation, IrRuleMetadata};
    use rsigma_parser::{
        ConditionOperator, CorrelationCondition, CorrelationType, FieldAlias, Quantifier,
        SelectorPattern, Timespan, WindowMode,
    };
    use std::collections::HashMap;

    fn metadata(title: &str) -> IrRuleMetadata {
        IrRuleMetadata {
            title: title.to_string(),
            ..Default::default()
        }
    }

    fn threshold(gte: u64) -> CorrelationCondition {
        CorrelationCondition::Threshold {
            predicates: vec![(ConditionOperator::Gte, gte)],
            field: None,
            percentile: None,
        }
    }

    fn correlation(title: &str) -> IrCorrelation {
        IrCorrelation {
            metadata: metadata(title),
            sigma_version: None,
            correlation_type: CorrelationType::EventCount,
            rules: vec!["base".to_string()],
            group_by: vec!["User".to_string()],
            timespan: Timespan::parse("5m").unwrap(),
            window: WindowMode::Sliding,
            gap: None,
            condition: threshold(2),
            aliases: Vec::new(),
            generate: false,
        }
    }

    #[test]
    fn raise_correlation_rejects_timespan_mismatch() {
        let mut correlation = correlation("Timespan");
        correlation.timespan.seconds = 60;
        let error = raise_correlation(&correlation, &RaiseOptions::default()).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("timespan '5m' does not match"),
            "{message}"
        );
    }

    #[test]
    fn raise_correlation_rejects_gap_mismatch() {
        let mut correlation = correlation("Gap");
        correlation.window = WindowMode::Session;
        let mut gap = Timespan::parse("1m").unwrap();
        gap.seconds = 30;
        correlation.gap = Some(gap);
        let error = raise_correlation(&correlation, &RaiseOptions::default()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("gap '1m' does not match"), "{message}");
    }

    #[test]
    fn raise_correlation_rejects_unknown_extended_reference() {
        let mut correlation = correlation("Extended");
        correlation.correlation_type = CorrelationType::Temporal;
        correlation.condition = CorrelationCondition::Extended(ConditionExpr::And(vec![
            ConditionExpr::Identifier("base".to_string()),
            ConditionExpr::Identifier("missing".to_string()),
        ]));
        let error = raise_correlation(&correlation, &RaiseOptions::default()).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("condition references 'missing', which is not in correlation.rules"),
            "{message}"
        );
    }

    #[test]
    fn raise_correlation_allows_selector_in_extended_condition() {
        let mut correlation = correlation("Selector");
        correlation.correlation_type = CorrelationType::Temporal;
        correlation.rules = vec!["base".to_string()];
        correlation.condition = CorrelationCondition::Extended(ConditionExpr::Selector {
            quantifier: Quantifier::Any,
            pattern: SelectorPattern::Pattern("base*".to_string()),
        });
        let raised = raise_correlation(&correlation, &RaiseOptions::default()).unwrap();
        assert_eq!(raised.correlation_type, CorrelationType::Temporal);
    }

    #[test]
    fn raise_correlation_resolves_window_attributes() {
        let mut correlation = correlation("Window");
        correlation
            .metadata
            .custom_attributes
            .insert("rsigma.window".to_string(), serde_json::json!("session"));
        correlation
            .metadata
            .custom_attributes
            .insert("rsigma.gap".to_string(), serde_json::json!("2m"));
        let raised = raise_correlation(&correlation, &RaiseOptions::default()).unwrap();
        assert_eq!(raised.window, WindowMode::Session);
        assert_eq!(raised.gap.as_ref().unwrap().seconds, 120);
    }

    #[test]
    fn raise_correlation_rejects_session_without_gap() {
        let mut correlation = correlation("Session");
        correlation.window = WindowMode::Session;
        let error = raise_correlation(&correlation, &RaiseOptions::default()).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("window: session requires a gap (gap: or rsigma.gap:, e.g. 5m)"),
            "{message}"
        );
    }

    #[test]
    fn raise_correlation_rejects_gap_without_session() {
        let mut correlation = correlation("GapWithoutSession");
        correlation.gap = Some(Timespan::parse("1m").unwrap());
        let error = raise_correlation(&correlation, &RaiseOptions::default()).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("'gap' is only valid with window: session, not window: sliding"),
            "{message}"
        );
    }

    fn rejection(correlation: &IrCorrelation) -> String {
        raise_correlation(correlation, &RaiseOptions::default())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn raise_correlation_rejects_zero_timespan() {
        let mut correlation = correlation("Zero");
        correlation.timespan = Timespan::parse("0s").unwrap();
        let message = rejection(&correlation);
        assert!(
            message.contains("Correlation timeframe must be greater than zero"),
            "{message}"
        );
    }

    #[test]
    fn raise_correlation_rejects_threshold_without_predicates() {
        let mut correlation = correlation("Predicates");
        correlation.condition = CorrelationCondition::Threshold {
            predicates: Vec::new(),
            field: None,
            percentile: None,
        };
        let message = rejection(&correlation);
        assert!(
            message.contains(
                "Correlation condition must have an operator (lt, lte, gt, gte, eq, neq)"
            ),
            "{message}"
        );
    }

    #[test]
    fn raise_correlation_rejects_value_correlation_without_field() {
        for field in [None, Some(Vec::new())] {
            let mut correlation = correlation("Field");
            correlation.correlation_type = CorrelationType::ValueCount;
            correlation.condition = CorrelationCondition::Threshold {
                predicates: vec![(ConditionOperator::Gte, 2)],
                field,
                percentile: None,
            };
            let message = rejection(&correlation);
            assert!(
                message.contains("value_count correlation condition requires 'field'"),
                "{message}"
            );
        }
    }

    #[test]
    fn raise_correlation_lets_attributes_turn_a_gap_into_a_session() {
        let mut correlation = correlation("Attribute session");
        correlation.gap = Some(Timespan::parse("2m").unwrap());
        correlation
            .metadata
            .custom_attributes
            .insert("rsigma.window".to_string(), serde_json::json!("session"));
        let raised = raise_correlation(&correlation, &RaiseOptions::default()).unwrap();
        assert_eq!(raised.window, WindowMode::Session);
        assert_eq!(raised.gap.as_ref().unwrap().seconds, 120);
    }

    #[test]
    fn raise_keeps_custom_attributes_deeper_than_the_yaml_parser_reads() {
        let mut value = serde_json::json!("leaf");
        for _ in 0..200 {
            value = serde_json::json!({ "next": value });
        }
        let mut correlation = correlation("Deep attribute");
        correlation
            .metadata
            .custom_attributes
            .insert("deep".to_string(), value.clone());
        let raised = raise_correlation(&correlation, &RaiseOptions::default()).unwrap();
        let relowered = crate::lower::lower_correlation(&raised).unwrap();
        assert_eq!(relowered.metadata.custom_attributes["deep"], value);
    }

    #[test]
    fn raise_correlation_round_trips() {
        let mut cases = Vec::new();
        for correlation_type in [
            CorrelationType::EventCount,
            CorrelationType::ValueCount,
            CorrelationType::Temporal,
            CorrelationType::TemporalOrdered,
            CorrelationType::ValueSum,
            CorrelationType::ValueAvg,
            CorrelationType::ValuePercentile,
            CorrelationType::ValueMedian,
        ] {
            let mut correlation = correlation("Round trip");
            correlation.correlation_type = correlation_type;
            if correlation_type != CorrelationType::EventCount {
                correlation.condition = CorrelationCondition::Threshold {
                    predicates: vec![(ConditionOperator::Gte, 2)],
                    field: Some(vec!["User".to_string()]),
                    percentile: None,
                };
            }
            cases.push(correlation);
        }
        let mut extended = correlation("Extended");
        extended.correlation_type = CorrelationType::Temporal;
        extended.rules = vec!["a".to_string(), "b".to_string()];
        extended.condition = CorrelationCondition::Extended(ConditionExpr::And(vec![
            ConditionExpr::Identifier("a".to_string()),
            ConditionExpr::Identifier("b".to_string()),
        ]));
        extended.aliases = vec![FieldAlias {
            alias: "user".to_string(),
            mapping: HashMap::from([("a".to_string(), "User".to_string())]),
        }];
        cases.push(extended);

        let mut session = correlation("Session");
        session.window = WindowMode::Session;
        session.gap = Some(Timespan::parse("1m").unwrap());
        cases.push(session);

        for correlation in cases {
            let raised = raise_correlation(&correlation, &RaiseOptions::default()).unwrap();
            let relowered = crate::lower::lower_correlation(&raised).unwrap();
            assert_eq!(relowered, correlation);
        }
    }
}
