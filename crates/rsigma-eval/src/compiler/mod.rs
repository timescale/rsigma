//! Compile parsed Sigma rules into optimized in-memory representations.
//!
//! The primary entry point, [`compile_rule`], lowers a `SigmaRule` to HIR via
//! `rsigma_ir::lower_rule` and then materializes the physical forms
//! (`CompiledRule`, `CompiledDetection`, `CompiledDetectionItem`) with
//! [`compile_to_compiled`], which builds the concrete `CompiledMatcher`
//! variants (regex, Aho-Corasick, `IpNet`, lowercased patterns) that evaluate
//! efficiently against events. Modifier interpretation happens during lowering;
//! this module turns the resolved matchers into executable artifacts.

mod array;
mod from_ir;
mod helpers;
#[doc(hidden)]
pub mod optimizer;
#[cfg(test)]
mod tests;
mod value;

pub(crate) use array::{
    array_quantifier_from_member_matches, array_quantifier_matches_empty, decisive_member_verdict,
    element_field, eval_array_body, eval_array_item, eval_array_quantified,
    select_recorded_member_indices,
};

pub use from_ir::compile_to_compiled;

// Re-export so equivalence proptests in other modules and the fuzz target
// can drive the optimizer directly.
#[cfg(test)]
pub(crate) use optimizer::optimize_any_of as optimize_any_of_for_test;

use std::collections::HashMap;
use std::sync::Arc;

#[cfg(test)]
use rsigma_parser::DetectionItem;
use rsigma_parser::{
    ArrayQuantifier, ConditionExpr, Detection, Level, LogSource, Quantifier, SigmaRule,
};

use crate::error::Result;
use crate::event::{Event, EventValue};
use crate::matcher::budget::EvalCx;
use crate::matcher::{CompiledMatcher, Outcome};
use crate::result::{
    DetectionBody, EvaluationResult, FieldMatch, MatchDetailLevel, MatcherKind, ResultBody,
    RuleHeader,
};

pub(crate) use helpers::{yaml_to_json, yaml_to_json_map};

// =============================================================================
// Compiled types
// =============================================================================

/// A compiled Sigma rule, ready for evaluation.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub title: String,
    pub id: Option<String>,
    pub name: Option<String>,
    pub level: Option<Level>,
    pub tags: Vec<String>,
    /// The rule's `description`. Retained because it carries the ADS goal
    /// section, which downstream consumers surface alongside a match.
    pub description: Option<String>,
    /// The rule's `falsepositives`, retained as the ADS false-positives
    /// section carrier.
    pub falsepositives: Vec<String>,
    pub logsource: LogSource,
    /// Compiled named detections, keyed by detection name.
    pub detections: HashMap<String, CompiledDetection>,
    /// Condition expression trees (usually one, but can be multiple).
    pub conditions: Vec<ConditionExpr>,
    /// Whether to include the full event JSON in the match result.
    /// Controlled by the `rsigma.include_event` custom attribute.
    pub include_event: bool,
    /// Custom attributes from the original Sigma rule (merged view of
    /// arbitrary top-level keys, the explicit `custom_attributes:` block,
    /// and pipeline `SetCustomAttribute` additions). Propagated to match
    /// results. Wrapped in `Arc` so per-match cloning is a pointer bump.
    pub custom_attributes: Arc<HashMap<String, serde_json::Value>>,
    /// The filter rules applied to this rule, at most
    /// [`MAX_FILTERS_PER_RULE`](crate::MAX_FILTERS_PER_RULE). The rule fires
    /// only when its condition and every filter's condition hold. A filter
    /// is compiled once and shared by every rule it applies to.
    pub filters: Vec<Arc<CompiledFilter>>,
    /// The `|windash` variants of the rule's own detections, which its
    /// filters' variants add to.
    pub(crate) windash_variants: u64,
}

/// A compiled filter rule, shared by every rule it applies to.
#[derive(Debug)]
pub struct CompiledFilter {
    pub title: String,
    pub id: Option<String>,
    pub name: Option<String>,
    /// Compiled filter detections, keyed by their namespaced name
    /// (`__filter_<n>_v_<name>`, or `__filter_<n>_h_<name>` for names that
    /// start with `_`).
    pub detections: HashMap<String, CompiledDetection>,
    /// The filter condition over `detections`.
    pub condition: ConditionExpr,
    /// The `|windash` variants of the filter's detections.
    pub(crate) windash_variants: u64,
}

/// A compiled detection definition.
#[derive(Debug, Clone)]
pub enum CompiledDetection {
    /// AND-linked detection items (from a YAML mapping).
    AllOf(Vec<CompiledDetectionItem>),
    /// OR-linked sub-detections (from a YAML list of mappings).
    AnyOf(Vec<CompiledDetection>),
    /// Keyword detection: match values across all event fields.
    Keywords(CompiledMatcher),
    /// Array object-scope match: evaluate `body` against the members of the
    /// array at `field`, with `any`/`all` quantification. Within `body`, a
    /// detection item with `field == None` matches the array member itself.
    ArrayMatch {
        field: String,
        quantifier: ArrayQuantifier,
        body: Box<CompiledDetection>,
    },
    /// AND of heterogeneous sub-detections (a mapping mixing plain items with
    /// array object-scope blocks).
    And(Vec<CompiledDetection>),
    /// Extended array object-scope body: named element-scoped sub-selections
    /// combined by `condition` (and/or/not), evaluated against a single array
    /// member. Appears only as an [`ArrayMatch`](CompiledDetection::ArrayMatch)
    /// body.
    Conditional {
        named: HashMap<String, CompiledDetection>,
        condition: ConditionExpr,
    },
}

/// A compiled detection item: a field + matcher.
#[derive(Debug, Clone)]
pub struct CompiledDetectionItem {
    /// The field name to check (`None` for keyword items).
    pub field: Option<String>,
    /// The compiled matcher combining all values with appropriate logic.
    pub matcher: CompiledMatcher,
    /// If `Some(true)`, field must exist; `Some(false)`, must not exist.
    pub exists: Option<bool>,
    /// Pre-computed flag set when the matcher is a positive substring
    /// assertion eligible for bloom-filter pre-filtering. Recomputing the
    /// recursive `is_positive_substring_matcher` walk for every event would
    /// dominate the eval cost on rule sets where most items don't qualify.
    pub bloom_eligible: bool,
}

/// A loaded rule that fills `expand` placeholders from event fields at match
/// time, as listed by [`Engine::rules_with_runtime_placeholders`](crate::Engine::rules_with_runtime_placeholders).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuntimePlaceholderRule {
    /// The rule title.
    pub title: String,
    /// The rule id, when it has one.
    pub id: Option<String>,
    /// The placeholder names, sorted.
    pub placeholders: Vec<String>,
}

impl RuntimePlaceholderRule {
    /// The [`EvalError::RuntimePlaceholder`](crate::EvalError::RuntimePlaceholder)
    /// that refuses this rule.
    pub fn to_error(&self) -> crate::EvalError {
        crate::EvalError::RuntimePlaceholder {
            rule: self.title.clone(),
            placeholders: self.placeholders.clone(),
        }
    }

    /// Merge lists from several engines: one entry per rule, with the union
    /// of its placeholders, in first-seen order.
    pub fn merge(lists: impl IntoIterator<Item = Vec<RuntimePlaceholderRule>>) -> Vec<Self> {
        let mut merged: Vec<RuntimePlaceholderRule> = Vec::new();
        for entry in lists.into_iter().flatten() {
            match merged
                .iter_mut()
                .find(|m| m.title == entry.title && m.id == entry.id)
            {
                Some(existing) => {
                    existing.placeholders.extend(entry.placeholders);
                    existing.placeholders.sort();
                    existing.placeholders.dedup();
                }
                None => merged.push(entry),
            }
        }
        merged
    }
}

/// A rule whose runtime placeholder matches ran out of their step budget,
/// as listed by [`Engine::runtime_placeholder_budget_exceeded_rules`](crate::Engine::runtime_placeholder_budget_exceeded_rules).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BudgetRunOut {
    /// The rule title.
    pub title: String,
    /// The rule id, when it has one.
    pub id: Option<String>,
    /// The evaluations of the rule, one per event, in which a runtime
    /// placeholder match ran out.
    pub evaluations: u64,
}

impl BudgetRunOut {
    /// Merge lists from several engines: one entry per rule, with the sum of
    /// its evaluations, in first-seen order.
    pub fn merge(lists: impl IntoIterator<Item = Vec<BudgetRunOut>>) -> Vec<Self> {
        let mut merged: Vec<BudgetRunOut> = Vec::new();
        for entry in lists.into_iter().flatten() {
            match merged
                .iter_mut()
                .find(|m| m.title == entry.title && m.id == entry.id)
            {
                Some(existing) => existing.evaluations += entry.evaluations,
                None => merged.push(entry),
            }
        }
        merged
    }
}

impl CompiledRule {
    /// This rule's [`RuntimePlaceholderRule`] entry, or `None` when every
    /// placeholder was resolved.
    pub fn runtime_placeholder_rule(&self) -> Option<RuntimePlaceholderRule> {
        let placeholders = self.runtime_placeholders();
        (!placeholders.is_empty()).then(|| RuntimePlaceholderRule {
            title: self.title.clone(),
            id: self.id.clone(),
            placeholders: placeholders.into_iter().map(str::to_string).collect(),
        })
    }

    /// The placeholder names left in this rule's `expand` values, which are
    /// filled from event fields at match time, sorted and deduplicated.
    ///
    /// Covers every detection, including keyword items, array blocks, and
    /// the detections of the filters applied to the rule. Empty when the
    /// pipelines resolved every placeholder.
    pub fn runtime_placeholders(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for detection in self.detections.values() {
            detection.collect_placeholders(&mut names);
        }
        for filter in &self.filters {
            filter.collect_placeholders(&mut names);
        }
        names.sort_unstable();
        names.dedup();
        names
    }

    /// The rule's id, else its title, to name it in messages.
    pub(crate) fn label(&self) -> &str {
        self.id.as_deref().unwrap_or(&self.title)
    }
}

impl CompiledFilter {
    /// Append the runtime placeholder names this filter uses to `out`.
    pub(crate) fn collect_placeholders<'a>(&'a self, out: &mut Vec<&'a str>) {
        for detection in self.detections.values() {
            detection.collect_placeholders(out);
        }
    }

    /// Whether this filter fills a placeholder from the event.
    pub(crate) fn reads_runtime_placeholders(&self) -> bool {
        self.detections
            .values()
            .any(CompiledDetection::reads_runtime_placeholders)
    }
}

impl CompiledDetection {
    /// Whether this detection fills a placeholder from the event.
    pub(crate) fn reads_runtime_placeholders(&self) -> bool {
        let mut names = Vec::new();
        self.collect_placeholders(&mut names);
        !names.is_empty()
    }

    /// Append the runtime placeholder names this detection uses to `out`.
    pub(crate) fn collect_placeholders<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            CompiledDetection::AllOf(items) => {
                for item in items {
                    item.matcher.collect_placeholders(out);
                }
            }
            CompiledDetection::AnyOf(dets) | CompiledDetection::And(dets) => {
                for det in dets {
                    det.collect_placeholders(out);
                }
            }
            CompiledDetection::Keywords(matcher) => matcher.collect_placeholders(out),
            CompiledDetection::ArrayMatch { body, .. } => body.collect_placeholders(out),
            CompiledDetection::Conditional { named, .. } => {
                for det in named.values() {
                    det.collect_placeholders(out);
                }
            }
        }
    }
}

// =============================================================================
// Public API
// =============================================================================

/// Compile a parsed `SigmaRule` into a `CompiledRule`.
///
/// Routes through the IR layer: `lower_rule` → [`compile_to_compiled`].
pub fn compile_rule(rule: &SigmaRule) -> Result<CompiledRule> {
    let ir = rsigma_ir::lower_rule(rule, &rsigma_ir::LowerOptions::default())?;
    compile_to_compiled(&ir)
}

/// Evaluate a compiled rule against an event, returning an
/// [`EvaluationResult`] if it matches.
///
/// This is the public entry point for one-shot rule evaluation. It does no
/// bloom pre-filtering; every detection item is evaluated directly. Engines
/// that maintain a per-field bloom index should call the crate-private
/// `evaluate_rule_with_bloom` variant via the `Engine` API instead.
///
/// The evaluation runs under
/// [`DEFAULT_RUNTIME_PLACEHOLDER_BUDGET`](crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET);
/// a rule whose verdict the budget leaves undecided fires with
/// [`Evaluation::UndecidedBudget`](crate::Evaluation::UndecidedBudget).
pub fn evaluate_rule(rule: &CompiledRule, event: &impl Event) -> Option<EvaluationResult> {
    evaluate_rule_with_bloom(
        rule,
        event,
        &crate::engine::bloom_index::NoBloom,
        MatchDetailLevel::Off,
        crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET,
        &mut FilterVerdicts::default(),
    )
    .result
}

/// The verdicts of the filters evaluated against one event, kept so a
/// filter shared by several rules is evaluated once per event.
#[derive(Default)]
pub(crate) struct FilterVerdicts {
    /// Built when the first rule with filters fires on the event.
    verdicts: Option<HashMap<usize, (Outcome, bool)>>,
}

impl FilterVerdicts {
    /// The verdict of `filter` against `event` with a budget of `limit`
    /// steps, and whether that budget ran out.
    fn verdict<E: Event>(
        &mut self,
        filter: &CompiledFilter,
        event: &E,
        limit: u64,
    ) -> (Outcome, bool) {
        *self
            .verdicts
            .get_or_insert_default()
            .entry(std::ptr::from_ref(filter) as usize)
            .or_insert_with(|| {
                let cx = EvalCx::new(limit);
                let outcome = eval_condition_matches_with_bloom(
                    &filter.condition,
                    &filter.detections,
                    event,
                    &crate::engine::bloom_index::NoBloom,
                    &cx,
                );
                (outcome, cx.ran_out())
            })
    }
}

/// What evaluating a rule against an event found.
pub(crate) struct RuleEvaluation {
    /// The detection, when the rule fires.
    pub result: Option<EvaluationResult>,
    /// Whether the budget of the rule, or of a filter applied to it, ran out.
    pub ran_out: bool,
}

/// Evaluate a compiled rule against an event with bloom pre-filtering.
///
/// `bloom` provides per-field verdicts for positive substring matchers.
/// When `bloom.verdict_for_field(field)` returns `DefinitelyNoMatch`, any
/// positive substring item targeting that field is short-circuited to
/// `false` without invoking its matcher. The pre-filter is purely an
/// optimization: it never changes the eval result vs `evaluate_rule`.
///
/// The rule's condition is evaluated under one budget of `limit` steps,
/// and each filter applied to the rule under one of its own, kept in
/// `filters` for the other rules the filter applies to. The rule fires when
/// its condition holds or is undecided and no filter condition fails; the
/// result then carries [`Evaluation::UndecidedBudget`](crate::Evaluation::UndecidedBudget)
/// unless every verdict was decided.
pub(crate) fn evaluate_rule_with_bloom<E, B>(
    rule: &CompiledRule,
    event: &E,
    bloom: &B,
    level: MatchDetailLevel,
    limit: u64,
    filters: &mut FilterVerdicts,
) -> RuleEvaluation
where
    E: Event,
    B: crate::engine::bloom_index::BloomLookup,
{
    let cx = EvalCx::new(limit);
    let mut deciding = None;
    for (index, condition) in rule.conditions.iter().enumerate() {
        match eval_condition_matches_with_bloom(condition, &rule.detections, event, bloom, &cx) {
            Outcome::Match => {
                deciding = Some((index, Outcome::Match));
                break;
            }
            Outcome::Undecided if deciding.is_none() => {
                deciding = Some((index, Outcome::Undecided));
            }
            Outcome::Undecided | Outcome::NoMatch => {}
        }
    }
    let mut ran_out = cx.ran_out();
    let Some((index, condition_outcome)) = deciding else {
        return RuleEvaluation {
            result: None,
            ran_out,
        };
    };
    let mut outcome = condition_outcome;
    let mut holding = Vec::new();
    for filter in &rule.filters {
        let (verdict, filter_ran_out) = filters.verdict(filter, event, limit);
        ran_out |= filter_ran_out;
        outcome = outcome.and(verdict);
        if outcome == Outcome::NoMatch {
            return RuleEvaluation {
                result: None,
                ran_out,
            };
        }
        if verdict == Outcome::Match {
            holding.push(filter.as_ref());
        }
    }

    // The detail pass replays the boolean pass on a fresh budget, so it
    // spends the same steps up to the deciding condition. It does not
    // short-circuit, so once the budget runs out it can reach a branch the
    // boolean pass skipped with less left; the verdict above stands, and
    // the detail only records what matched.
    let detail_cx = EvalCx::new(limit);
    for condition in &rule.conditions[..index] {
        eval_condition_matches_with_bloom(condition, &rule.detections, event, bloom, &detail_cx);
    }
    let mut detail = Vec::new();
    let replayed = eval_condition_detail(
        &rule.conditions[index],
        &rule.detections,
        event,
        bloom,
        level,
        &mut detail,
        &detail_cx,
    );
    debug_assert!(
        replayed == condition_outcome || cx.ran_out() || detail_cx.ran_out(),
        "detail pass must agree with boolean pass"
    );
    for filter in holding {
        let filter_cx = EvalCx::new(limit);
        let replayed = eval_condition_detail(
            &filter.condition,
            &filter.detections,
            event,
            &crate::engine::bloom_index::NoBloom,
            level,
            &mut detail,
            &filter_cx,
        );
        debug_assert!(
            replayed == Outcome::Match || filter_cx.ran_out(),
            "filter detail pass must agree"
        );
    }
    let (matched_selections, matched_fields) = flatten_detail(detail);

    let event_data = if rule.include_event {
        Some(event.to_json())
    } else {
        None
    };

    RuleEvaluation {
        result: Some(EvaluationResult {
            header: RuleHeader {
                rule_title: rule.title.clone(),
                rule_id: rule.id.clone(),
                tenant_id: None,
                level: rule.level,
                tags: rule.tags.clone(),
                custom_attributes: rule.custom_attributes.clone(),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections,
                matched_fields,
                event: event_data,
                evaluation: (outcome == Outcome::Undecided)
                    .then_some(crate::result::Evaluation::UndecidedBudget),
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }),
        ran_out,
    }
}

// =============================================================================
// Detection compilation
// =============================================================================

/// Compile a parsed detection tree into a [`CompiledDetection`].
///
/// Routes through the IR layer like [`compile_rule`]: `lower_detection` →
/// the HIR compiler. Returns an error if the detection tree is empty or
/// contains invalid items.
pub fn compile_detection(detection: &Detection) -> Result<CompiledDetection> {
    let opts = rsigma_ir::LowerOptions {
        permissive_placeholders: true,
    };
    from_ir::compile_ir_detection(&rsigma_ir::lower::lower_detection(detection, &opts)?)
}

/// Compile a filter detection with `opts`, returning it with its `|windash`
/// variant count.
pub(crate) fn compile_filter_detection(
    detection: &Detection,
    opts: &rsigma_ir::LowerOptions,
) -> Result<(CompiledDetection, u64)> {
    let ir = rsigma_ir::lower::lower_detection(detection, opts)?;
    Ok((
        from_ir::compile_ir_detection(&ir)?,
        from_ir::windash_variants(&ir),
    ))
}

#[cfg(test)]
fn compile_detection_item(item: &DetectionItem) -> Result<CompiledDetectionItem> {
    let ir = rsigma_ir::lower::lower_detection_item(item, &rsigma_ir::LowerOptions::default())?;
    from_ir::compile_ir_detection_item(&ir)
}

// =============================================================================
// Condition evaluation
// =============================================================================

/// Evaluate a condition expression against the event using compiled detections.
///
/// Returns `true` if the condition is satisfied. Appends to
/// `matched_selections`, once each, the matched detections that decide the
/// result: for `(a and b) or c` firing on `c` alone, only `c`, and for
/// `a and not b`, only `a`. Runtime placeholder and `fieldref` comparisons
/// run under
/// [`DEFAULT_RUNTIME_PLACEHOLDER_BUDGET`](crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET),
/// and a condition the budget leaves undecided is not satisfied.
pub fn eval_condition(
    expr: &ConditionExpr,
    detections: &HashMap<String, CompiledDetection>,
    event: &impl Event,
    matched_selections: &mut Vec<String>,
) -> bool {
    let mut detail = Vec::new();
    let result = eval_condition_detail(
        expr,
        detections,
        event,
        &crate::engine::bloom_index::NoBloom,
        MatchDetailLevel::Off,
        &mut detail,
        &EvalCx::new(crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET),
    );
    matched_selections.extend(flatten_detail(detail).0);
    result.is_match()
}

/// The verdict of a selector quantifier from the verdicts of the
/// detections its pattern selects, stopping once it is decided.
pub(crate) fn quantified(
    quantifier: &Quantifier,
    verdicts: impl IntoIterator<Item = Outcome>,
) -> Outcome {
    match quantifier {
        Quantifier::Any => Outcome::any(verdicts, |o| o),
        Quantifier::All => Outcome::all(verdicts, |o| o),
        Quantifier::Count(required) => {
            let (mut matched, mut undecided) = (0u64, 0u64);
            for verdict in verdicts {
                match verdict {
                    Outcome::Match => matched += 1,
                    Outcome::Undecided => undecided += 1,
                    Outcome::NoMatch => {}
                }
                if matched >= required.get() {
                    return Outcome::Match;
                }
            }
            if matched + undecided >= required.get() {
                Outcome::Undecided
            } else {
                Outcome::NoMatch
            }
        }
    }
}

/// Evaluate a condition without collecting match details.
///
/// This is the production fast path for the common nonmatch case. Selectors
/// can stop as soon as their quantifier is decided; matching rules run the
/// detail-collecting evaluator once afterward.
fn eval_condition_matches_with_bloom<'a, E, B>(
    expr: &'a ConditionExpr,
    detections: &'a HashMap<String, CompiledDetection>,
    event: &'a E,
    bloom: &B,
    cx: &EvalCx<'a>,
) -> Outcome
where
    E: Event,
    B: crate::engine::bloom_index::BloomLookup,
{
    match expr {
        ConditionExpr::Identifier(name) => match detections.get(name) {
            Some(det) => eval_detection_with_bloom(det, event, bloom, cx),
            None => Outcome::NoMatch,
        },
        ConditionExpr::And(exprs) => Outcome::all(exprs, |e| {
            eval_condition_matches_with_bloom(e, detections, event, bloom, cx)
        }),
        ConditionExpr::Or(exprs) => Outcome::any(exprs, |e| {
            eval_condition_matches_with_bloom(e, detections, event, bloom, cx)
        }),
        ConditionExpr::Not(inner) => {
            !eval_condition_matches_with_bloom(inner, detections, event, bloom, cx)
        }
        ConditionExpr::Selector {
            quantifier,
            pattern,
        } => quantified(
            quantifier,
            detections
                .iter()
                .filter(|(name, _)| pattern.matches_detection_name(name))
                .map(|(_, det)| eval_detection_with_bloom(det, event, bloom, cx)),
        ),
    }
}

/// A matched selection and the field matches it recorded.
struct SelectionDetail {
    name: String,
    fields: Vec<FieldMatch>,
}

/// Selection names, once each in first-seen order, and their field matches.
fn flatten_detail(detail: Vec<SelectionDetail>) -> (Vec<String>, Vec<FieldMatch>) {
    let mut seen = std::collections::HashSet::new();
    let mut names = Vec::new();
    let mut fields = Vec::new();
    for selection in detail {
        if seen.insert(selection.name.clone()) {
            names.push(selection.name);
            fields.extend(selection.fields);
        }
    }
    (names, fields)
}

/// The detail pass: evaluate `expr` and record in `out` the matched
/// selections that decide its value, each with the field matches it produced
/// while being evaluated.
fn eval_condition_detail<'a, E, B>(
    expr: &'a ConditionExpr,
    detections: &'a HashMap<String, CompiledDetection>,
    event: &'a E,
    bloom: &B,
    level: MatchDetailLevel,
    out: &mut Vec<SelectionDetail>,
    cx: &EvalCx<'a>,
) -> Outcome
where
    E: Event,
    B: crate::engine::bloom_index::BloomLookup,
{
    match expr {
        ConditionExpr::Identifier(name) => {
            let Some(det) = detections.get(name) else {
                return Outcome::NoMatch;
            };
            let mut fields = Vec::new();
            let result = eval_detection_recording(name, det, event, bloom, level, &mut fields, cx);
            if result.is_match() {
                out.push(SelectionDetail {
                    name: name.clone(),
                    fields,
                });
            }
            result
        }

        // A false `and` is explained by its failing child alone, and a true
        // `or` by its true child alone, so drop what the other children
        // recorded. `not` keeps its child's names unchanged: they explain the
        // child's value, which decides the negation.
        ConditionExpr::And(exprs) => {
            let mark = out.len();
            let mut acc = Outcome::Match;
            for e in exprs {
                let child_mark = out.len();
                match eval_condition_detail(e, detections, event, bloom, level, out, cx) {
                    Outcome::NoMatch => {
                        out.drain(mark..child_mark);
                        return Outcome::NoMatch;
                    }
                    Outcome::Undecided => acc = Outcome::Undecided,
                    Outcome::Match => {}
                }
            }
            acc
        }

        ConditionExpr::Or(exprs) => {
            let mark = out.len();
            let mut acc = Outcome::NoMatch;
            for e in exprs {
                let child_mark = out.len();
                match eval_condition_detail(e, detections, event, bloom, level, out, cx) {
                    Outcome::Match => {
                        out.drain(mark..child_mark);
                        return Outcome::Match;
                    }
                    Outcome::Undecided => acc = Outcome::Undecided,
                    Outcome::NoMatch => {}
                }
            }
            acc
        }

        ConditionExpr::Not(inner) => {
            !eval_condition_detail(inner, detections, event, bloom, level, out, cx)
        }

        ConditionExpr::Selector {
            quantifier,
            pattern,
        } => {
            let mut verdicts = Vec::new();
            let mut matched = Vec::new();
            for (name, det) in detections
                .iter()
                .filter(|(name, _)| pattern.matches_detection_name(name))
            {
                let mut fields = Vec::new();
                let verdict =
                    eval_detection_recording(name, det, event, bloom, level, &mut fields, cx);
                if verdict.is_match() {
                    matched.push(SelectionDetail {
                        name: name.clone(),
                        fields,
                    });
                }
                verdicts.push(verdict);
            }

            let holds = quantified(quantifier, verdicts);
            // Matched members explain a quantifier that holds; when it fails,
            // only the members that did not match do, and those report nothing.
            if holds != Outcome::NoMatch {
                out.extend(matched);
            }
            holds
        }
    }
}

/// Evaluate a compiled detection item against an event without bloom
/// pre-filtering. Used only by the in-crate compiler tests; the production
/// paths run through `eval_detection_item_with_bloom` from
/// `evaluate_rule_with_bloom`.
#[cfg(test)]
fn eval_detection_item(item: &CompiledDetectionItem, event: &impl Event) -> bool {
    eval_detection_item_with_bloom(
        item,
        event,
        &crate::engine::bloom_index::NoBloom,
        &EvalCx::new(crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET),
    )
    .is_match()
}

/// Evaluate a single compiled detection item against an event without bloom
/// pre-filtering. Used by the [`crate::explain`] recording evaluator so each
/// per-item verdict matches the production engine exactly.
pub(crate) fn eval_detection_item_no_bloom<'a>(
    item: &'a CompiledDetectionItem,
    event: &'a impl Event,
    cx: &EvalCx<'a>,
) -> Outcome {
    eval_detection_item_with_bloom(item, event, &crate::engine::bloom_index::NoBloom, cx)
}

/// Evaluate a compiled detection against an event with a bloom lookup.
fn eval_detection_with_bloom<'a, E, B>(
    detection: &'a CompiledDetection,
    event: &'a E,
    bloom: &B,
    cx: &EvalCx<'a>,
) -> Outcome
where
    E: Event,
    B: crate::engine::bloom_index::BloomLookup,
{
    match detection {
        CompiledDetection::AllOf(items) => Outcome::all(items, |item| {
            eval_detection_item_with_bloom(item, event, bloom, cx)
        }),
        CompiledDetection::AnyOf(dets) => {
            Outcome::any(dets, |d| eval_detection_with_bloom(d, event, bloom, cx))
        }
        CompiledDetection::Keywords(matcher) => matcher.matches_keyword_cx(event, cx),
        CompiledDetection::ArrayMatch {
            field,
            quantifier,
            body,
        } => match event.get_field(field) {
            Some(value) => eval_array_quantified(&value, *quantifier, body, event, cx),
            None => Outcome::from_bool(array_quantifier_matches_empty(*quantifier)),
        },
        CompiledDetection::And(dets) => {
            Outcome::all(dets, |d| eval_detection_with_bloom(d, event, bloom, cx))
        }
        // Only produced as an `ArrayMatch` body (evaluated via
        // `eval_array_condition`). At the top level it degenerates to a
        // sub-rule over the event, which reuses the condition evaluator.
        CompiledDetection::Conditional { named, condition } => {
            eval_condition_matches_with_bloom(condition, named, event, bloom, cx)
        }
    }
}

/// Evaluate a single detection item with bloom pre-filtering.
///
/// When the matcher targets a single field and is a positive substring
/// matcher (not under negation), the bloom verdict is consulted first. A
/// `DefinitelyNoMatch` verdict guarantees the matcher would return `false`,
/// so we return early without invoking it.
fn eval_detection_item_with_bloom<'a, E, B>(
    item: &'a CompiledDetectionItem,
    event: &'a E,
    bloom: &B,
    cx: &EvalCx<'a>,
) -> Outcome
where
    E: Event,
    B: crate::engine::bloom_index::BloomLookup,
{
    if let Some(expect_exists) = item.exists {
        if let Some(field) = &item.field {
            return Outcome::from_bool(event.get_field(field).is_some() == expect_exists);
        }
        return Outcome::from_bool(!expect_exists);
    }

    match &item.field {
        Some(field_name) => {
            if let Some(value) = event.get_field(field_name) {
                if item.bloom_eligible
                    && bloom.verdict_for_field(field_name)
                        == crate::engine::bloom_index::BloomVerdict::DefinitelyNoMatch
                {
                    return Outcome::NoMatch;
                }
                item.matcher.matches_cx(&value, event, cx)
            } else {
                Outcome::from_bool(item.matcher.matches_absent())
            }
        }
        None => item.matcher.matches_keyword_cx(event, cx),
    }
}

/// Cap on the number of keyword-match entries recorded per keyword detection
/// at `Summary` / `Full`. A single high-cardinality event (many string
/// leaves) cannot blow up the output line.
const MAX_KEYWORD_MATCHES: usize = 16;

/// Evaluate a detection, recording its field matches in `out` when it holds.
///
/// At [`MatchDetailLevel::Off`] the entries keep the historical shape: one
/// `{ field, value }` per field-present `AllOf` item, with keyword and
/// absence matches omitted. At `Summary` / `Full` they carry the matcher
/// descriptor, and keyword and `Null`-on-absent matches are reported too. A
/// detection that does not hold, or is undecided, leaves `out` unchanged.
fn eval_detection_recording<'a, E, B>(
    selection: &str,
    detection: &'a CompiledDetection,
    event: &'a E,
    bloom: &B,
    level: MatchDetailLevel,
    out: &mut Vec<FieldMatch>,
    cx: &EvalCx<'a>,
) -> Outcome
where
    E: Event,
    B: crate::engine::bloom_index::BloomLookup,
{
    let mark = out.len();
    let outcome = match detection {
        CompiledDetection::AllOf(items) => Outcome::all(items, |item| {
            eval_item_recording(selection, item, event, bloom, level, out, cx)
        }),
        CompiledDetection::AnyOf(dets) => {
            // Every matching branch reports its fields, so evaluate them all.
            let mut any = Outcome::NoMatch;
            for d in dets {
                any = any.or(eval_detection_recording(
                    selection, d, event, bloom, level, out, cx,
                ));
            }
            any
        }
        CompiledDetection::And(dets) => Outcome::all(dets, |d| {
            eval_detection_recording(selection, d, event, bloom, level, out, cx)
        }),
        CompiledDetection::Keywords(matcher) => {
            let matched = matcher.matches_keyword_cx(event, cx);
            if matched.is_match() && level != MatchDetailLevel::Off {
                collect_keyword_matches(selection, matcher, event, level, out);
            }
            matched
        }
        CompiledDetection::ArrayMatch {
            field,
            quantifier,
            body,
        } => {
            let value = event.get_field(field);
            let Some(value) = value.as_ref() else {
                return Outcome::from_bool(array_quantifier_matches_empty(*quantifier));
            };
            let (scalar, members) = array_members(value);
            let verdicts: Vec<Outcome> = members
                .iter()
                .map(|m| array::eval_array_body(body, m, event, cx))
                .collect();
            let holds = array::array_quantifier_from_member_matches(*quantifier, &verdicts);
            if holds.is_match() {
                record_array_members(
                    selection,
                    field.clone(),
                    body,
                    value,
                    scalar,
                    &members,
                    &verdicts,
                    event,
                    level,
                    out,
                    cx,
                );
            }
            holds
        }
        // Only produced as an array body, where members are recorded by
        // `collect_array_body_fields`.
        CompiledDetection::Conditional { named, condition } => {
            eval_condition_matches_with_bloom(condition, named, event, bloom, cx)
        }
    };
    if !outcome.is_match() {
        out.truncate(mark);
    }
    outcome
}

/// Evaluate one `AllOf` item, recording its field match in `out` when it holds.
fn eval_item_recording<'a, E, B>(
    selection: &str,
    item: &'a CompiledDetectionItem,
    event: &'a E,
    bloom: &B,
    level: MatchDetailLevel,
    out: &mut Vec<FieldMatch>,
    cx: &EvalCx<'a>,
) -> Outcome
where
    E: Event,
    B: crate::engine::bloom_index::BloomLookup,
{
    let Some(field_name) = &item.field else {
        let matched = match item.exists {
            Some(expect) => Outcome::from_bool(!expect),
            None => item.matcher.matches_keyword_cx(event, cx),
        };
        if matched.is_match() && level != MatchDetailLevel::Off {
            collect_keyword_matches(selection, &item.matcher, event, level, out);
        }
        return matched;
    };

    match event.get_field(field_name) {
        Some(value) => {
            let matched = match item.exists {
                Some(expect) => Outcome::from_bool(expect),
                None if item.bloom_eligible
                    && bloom.verdict_for_field(field_name)
                        == crate::engine::bloom_index::BloomVerdict::DefinitelyNoMatch =>
                {
                    Outcome::NoMatch
                }
                None => item.matcher.matches_cx(&value, event, cx),
            };
            if matched.is_match() {
                out.push(make_field_match(
                    selection,
                    field_name,
                    value.to_json(),
                    &item.matcher,
                    level,
                ));
            }
            matched
        }
        None => {
            let matched = match item.exists {
                Some(expect) => !expect,
                None => item.matcher.matches_absent(),
            };
            // Absent-field matches are never reported at `Off`, which keeps
            // the historical wire shape.
            if matched && level != MatchDetailLevel::Off {
                out.push(make_field_match(
                    selection,
                    field_name,
                    serde_json::Value::Null,
                    &item.matcher,
                    level,
                ));
            }
            Outcome::from_bool(matched)
        }
    }
}

/// The members of an array-match value and whether it is a scalar treated as
/// one member. A null value has no members.
fn array_members<'v>(value: &'v EventValue<'v>) -> (bool, Vec<&'v EventValue<'v>>) {
    match value {
        EventValue::Null => (false, Vec::new()),
        EventValue::Array(items) => (false, items.iter().collect()),
        single => (true, vec![single]),
    }
}

/// Record the binding members of a nested `ArrayMatch` inside a matched
/// array member.
#[allow(clippy::too_many_arguments)]
fn collect_array_match_fields<'a, E: Event>(
    selection: &str,
    field: &str,
    body: &'a CompiledDetection,
    value: Option<&EventValue>,
    outer: &'a E,
    level: MatchDetailLevel,
    path_prefix: &str,
    out: &mut Vec<FieldMatch>,
    cx: &EvalCx<'a>,
) {
    let Some(value) = value else {
        return;
    };
    let (scalar, members) = array_members(value);
    let verdicts: Vec<Outcome> = members
        .iter()
        .map(|m| array::eval_array_body(body, m, outer, cx))
        .collect();
    let container_path = if path_prefix.is_empty() {
        field.to_string()
    } else {
        array::join_member_field(path_prefix, Some(field))
    };
    record_array_members(
        selection,
        container_path,
        body,
        value,
        scalar,
        &members,
        &verdicts,
        outer,
        level,
        out,
        cx,
    );
}

/// Record the binding members of a matched `ArrayMatch` from its per-member
/// body verdicts.
///
/// Matching members are emitted with indexed paths (`field[i].leaf`) up to
/// [`array::ARRAY_MEMBER_CAP`]. A scalar treated as one member uses the
/// un-indexed path so it still resolves through [`Event::get_field`]. With no
/// binding member (`[none]`, vacuous `[all_or_empty]`, or a null or empty
/// array), the container is recorded.
#[allow(clippy::too_many_arguments)]
fn record_array_members<'a, E: Event>(
    selection: &str,
    container_path: String,
    body: &'a CompiledDetection,
    value: &EventValue,
    scalar: bool,
    members: &[&EventValue],
    verdicts: &[Outcome],
    outer: &'a E,
    level: MatchDetailLevel,
    out: &mut Vec<FieldMatch>,
    cx: &EvalCx<'a>,
) {
    let binding: Vec<usize> = verdicts
        .iter()
        .enumerate()
        .filter(|(_, verdict)| verdict.is_match())
        .map(|(i, _)| i)
        .take(array::ARRAY_MEMBER_CAP)
        .collect();

    if binding.is_empty() {
        out.push(FieldMatch::new(container_path, value.to_json()));
        return;
    }

    for i in binding {
        let member_path = array::array_member_path(&container_path, i, scalar);
        let before = out.len();
        collect_array_body_fields(
            selection,
            body,
            members[i],
            outer,
            level,
            &member_path,
            out,
            cx,
        );
        // A binding member whose body produced no leaf entries (e.g. only
        // `not` branches matched) is still recorded as a whole. At `Off` the
        // only leafless cases are level-gated ones (keywords, absent-field
        // matches), which top-level selections also suppress, so the fallback
        // must not resurrect them.
        if out.len() == before && level != MatchDetailLevel::Off {
            out.push(FieldMatch::new(member_path, members[i].to_json()));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_array_body_fields<'a, E: Event>(
    selection: &str,
    body: &'a CompiledDetection,
    member: &EventValue,
    outer: &'a E,
    level: MatchDetailLevel,
    member_path: &str,
    out: &mut Vec<FieldMatch>,
    cx: &EvalCx<'a>,
) {
    match body {
        CompiledDetection::AllOf(items) => {
            for item in items {
                if !array::eval_array_item(item, member, outer, cx).is_match() {
                    continue;
                }
                let relative = item.field.as_deref();
                let absent =
                    relative.is_some_and(|name| array::element_field(member, name).is_none());
                if absent && level == MatchDetailLevel::Off {
                    continue;
                }
                let path = array::join_member_field(member_path, relative);
                let value = match relative {
                    Some(name) => array::element_field(member, name)
                        .map(|v| v.to_json())
                        .unwrap_or(serde_json::Value::Null),
                    None => member.to_json(),
                };
                out.push(make_field_match(
                    selection,
                    &path,
                    value,
                    &item.matcher,
                    level,
                ));
            }
        }
        CompiledDetection::AnyOf(dets) | CompiledDetection::And(dets) => {
            for d in dets {
                if array::eval_array_body(d, member, outer, cx).is_match() {
                    collect_array_body_fields(
                        selection,
                        d,
                        member,
                        outer,
                        level,
                        member_path,
                        out,
                        cx,
                    );
                }
            }
        }
        CompiledDetection::ArrayMatch {
            field, body: inner, ..
        } => {
            collect_array_match_fields(
                selection,
                field,
                inner,
                array::element_field(member, field),
                outer,
                level,
                member_path,
                out,
                cx,
            );
        }
        CompiledDetection::Keywords(matcher) => {
            if level != MatchDetailLevel::Off && matcher.matches_cx(member, outer, cx).is_match() {
                let d = matcher.describe();
                out.push(FieldMatch {
                    field: member_path.to_string(),
                    value: member.to_json(),
                    selection: Some(selection.to_string()),
                    matcher: Some(MatcherKind::Keyword),
                    pattern: if level == MatchDetailLevel::Full {
                        d.pattern
                    } else {
                        None
                    },
                    case_sensitive: d.case_sensitive,
                    negated: d.negated,
                });
            }
        }
        CompiledDetection::Conditional { named, condition } => {
            collect_array_condition_fields(
                selection,
                condition,
                named,
                member,
                outer,
                level,
                member_path,
                out,
                cx,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_array_condition_fields<'a, E: Event>(
    selection: &str,
    expr: &'a ConditionExpr,
    named: &'a HashMap<String, CompiledDetection>,
    member: &EventValue,
    outer: &'a E,
    level: MatchDetailLevel,
    member_path: &str,
    out: &mut Vec<FieldMatch>,
    cx: &EvalCx<'a>,
) {
    match expr {
        ConditionExpr::Identifier(name) => {
            if let Some(det) = named.get(name)
                && array::eval_array_body(det, member, outer, cx).is_match()
            {
                collect_array_body_fields(
                    selection,
                    det,
                    member,
                    outer,
                    level,
                    member_path,
                    out,
                    cx,
                );
            }
        }
        ConditionExpr::And(exprs) | ConditionExpr::Or(exprs) => {
            for e in exprs {
                collect_array_condition_fields(
                    selection,
                    e,
                    named,
                    member,
                    outer,
                    level,
                    member_path,
                    out,
                    cx,
                );
            }
        }
        ConditionExpr::Not(_) => {}
        ConditionExpr::Selector { pattern, .. } => {
            let mut names: Vec<&String> = named
                .keys()
                .filter(|n| pattern.matches_detection_name(n))
                .collect();
            names.sort();
            for name in names {
                if let Some(det) = named.get(name)
                    && array::eval_array_body(det, member, outer, cx).is_match()
                {
                    collect_array_body_fields(
                        selection,
                        det,
                        member,
                        outer,
                        level,
                        member_path,
                        out,
                        cx,
                    );
                }
            }
        }
    }
}

/// Build a [`FieldMatch`] at the requested detail level. `Off` yields the
/// bare `{ field, value }` shape; `Summary` adds the matcher descriptor;
/// `Full` additionally records the pattern.
fn make_field_match(
    selection: &str,
    field: &str,
    value: serde_json::Value,
    matcher: &CompiledMatcher,
    level: MatchDetailLevel,
) -> FieldMatch {
    match level {
        MatchDetailLevel::Off => FieldMatch::new(field, value),
        MatchDetailLevel::Summary | MatchDetailLevel::Full => {
            let d = matcher.describe();
            FieldMatch {
                field: field.to_string(),
                value,
                selection: Some(selection.to_string()),
                matcher: Some(d.kind),
                pattern: if level == MatchDetailLevel::Full {
                    d.pattern
                } else {
                    None
                },
                case_sensitive: d.case_sensitive,
                negated: d.negated,
            }
        }
    }
}

/// Record the individual event string values that satisfied a keyword
/// matcher, capped at [`MAX_KEYWORD_MATCHES`]. Each entry uses the sentinel
/// field name `"keyword"`. An `AllOf` reports the values of each child, and a
/// negation has no satisfying value to report.
fn collect_keyword_matches(
    selection: &str,
    matcher: &CompiledMatcher,
    event: &impl Event,
    level: MatchDetailLevel,
    out: &mut Vec<FieldMatch>,
) {
    match matcher {
        CompiledMatcher::AllOf(children)
        | CompiledMatcher::CaseInsensitiveGroup {
            children,
            mode: crate::matcher::GroupMode::All,
        } => {
            for child in children {
                collect_keyword_matches(selection, child, event, level, out);
            }
            return;
        }
        CompiledMatcher::Not(_) => return,
        _ => {}
    }
    let descriptor = matcher.describe();
    let mut count = 0;
    for s in event.all_string_values() {
        if count >= MAX_KEYWORD_MATCHES {
            break;
        }
        if matcher.matches_str(&s) {
            count += 1;
            out.push(FieldMatch {
                field: "keyword".to_string(),
                value: serde_json::Value::String(s.into_owned()),
                selection: Some(selection.to_string()),
                matcher: Some(MatcherKind::Keyword),
                pattern: if level == MatchDetailLevel::Full {
                    descriptor.pattern.clone()
                } else {
                    None
                },
                case_sensitive: descriptor.case_sensitive,
                negated: descriptor.negated,
            });
        }
    }
}
