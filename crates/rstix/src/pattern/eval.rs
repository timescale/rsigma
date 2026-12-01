//! STIX pattern evaluator (Levels 1–3).
//!
//! Observation expressions are flattened into a node table. Whether a node
//! matches at one observation index is computed at most once per evaluation,
//! so nested `AND`, `OR`, and `FOLLOWEDBY` cost at most a few passes over the
//! observations per node instead of re-evaluating their subtrees.

mod observed_data;
pub use observed_data::evaluate_observed_data;

use crate::core::{QueryableStixObject, StixTimestamp};
use crate::model::Bundle;
use crate::model::sco::ScoObject;
use crate::pattern::ast::{
    Comparison, ComparisonOp, ComparisonTree, Duration, ObservationExpr, PatternAst,
    PatternConstant, PatternScoType, TimeUnit,
};
use crate::pattern::context::{ObservationContext, TimestampedObservation};
use crate::pattern::error::PatternMatchError;
use crate::pattern::lexer::MAX_OBSERVATIONS;
use crate::pattern::normalize;
use crate::pattern::path::{self, FieldValue};
use crate::pattern::security::{self, ScanMeter, Steps};

/// Evaluate a parsed pattern against timestamped observations.
pub fn evaluate(ast: &PatternAst, ctx: &ObservationContext<'_>) -> Result<bool, PatternMatchError> {
    if ctx.observations.is_empty() {
        if requires_timestamps(ast) {
            return Err(PatternMatchError::MissingTimestamp);
        }
        return Ok(false);
    }
    ensure_observation_count(ctx)?;
    ensure_observation_timestamps(ast, ctx)?;
    let mut evaluator = Evaluator::new(ast, ctx, Steps::new());
    evaluator.eval_node(0)
}

/// Evaluate a single observation expression against one SCO (Level 1 shortcut).
pub fn matches_single(ast: &PatternAst, sco: &ScoObject) -> Result<bool, PatternMatchError> {
    matches_single_with_bundle(ast, sco, None)
}

/// Level 1 shortcut with optional bundle for `_ref` dereference.
pub fn matches_single_with_bundle(
    ast: &PatternAst,
    sco: &ScoObject,
    bundle: Option<&Bundle>,
) -> Result<bool, PatternMatchError> {
    let PatternAst::Observation(obs) = ast else {
        return Err(PatternMatchError::NotSingleObservation);
    };
    let mut leaf = Leaf {
        bundle,
        steps: Steps::new(),
    };
    leaf.observation_matches(obs, sco)
}

fn requires_timestamps(ast: &PatternAst) -> bool {
    match ast {
        PatternAst::Within { .. }
        | PatternAst::Repeats { .. }
        | PatternAst::StartStop { .. }
        | PatternAst::FollowedBy { .. } => true,
        PatternAst::And { left, right, .. } | PatternAst::Or { left, right, .. } => {
            requires_timestamps(left) || requires_timestamps(right)
        }
        PatternAst::Observation(_) => false,
    }
}

fn ensure_observation_count(ctx: &ObservationContext<'_>) -> Result<(), PatternMatchError> {
    if ctx.observations.len() > MAX_OBSERVATIONS {
        return Err(PatternMatchError::TooManyObservations {
            count: ctx.observations.len(),
            max: MAX_OBSERVATIONS,
        });
    }
    Ok(())
}

fn ensure_observation_timestamps(
    ast: &PatternAst,
    ctx: &ObservationContext<'_>,
) -> Result<(), PatternMatchError> {
    if !requires_timestamps(ast) {
        return Ok(());
    }
    if ctx.observations.iter().any(|entry| entry.at.is_none()) {
        return Err(PatternMatchError::MissingTimestamp);
    }
    Ok(())
}

fn observation_time<'a>(
    entry: &'a TimestampedObservation<'a>,
) -> Result<&'a StixTimestamp, PatternMatchError> {
    entry.at.as_ref().ok_or(PatternMatchError::MissingTimestamp)
}

/// One observation-expression node, with children as indexes into the table.
#[derive(Clone, Copy)]
enum Kind<'p> {
    Observation(&'p ObservationExpr),
    And(usize, usize),
    Or(usize, usize),
    FollowedBy(usize, usize),
    Within(usize, f64),
    Repeats(usize, usize),
    StartStop(usize),
}

/// A node and the `START`/`STOP` window it is evaluated in. The window comes
/// from the nearest enclosing `START`/`STOP`, so it is fixed per node.
struct Node<'p> {
    kind: Kind<'p>,
    start: Option<&'p StixTimestamp>,
    stop: Option<&'p StixTimestamp>,
}

fn flatten<'p>(
    ast: &'p PatternAst,
    start: Option<&'p StixTimestamp>,
    stop: Option<&'p StixTimestamp>,
    nodes: &mut Vec<Node<'p>>,
) -> usize {
    let id = nodes.len();
    nodes.push(Node {
        kind: Kind::Or(0, 0),
        start,
        stop,
    });
    let kind = match ast {
        PatternAst::Observation(obs) => Kind::Observation(obs),
        PatternAst::And { left, right, .. } => Kind::And(
            flatten(left, start, stop, nodes),
            flatten(right, start, stop, nodes),
        ),
        PatternAst::Or { left, right, .. } => Kind::Or(
            flatten(left, start, stop, nodes),
            flatten(right, start, stop, nodes),
        ),
        PatternAst::FollowedBy { left, right, .. } => Kind::FollowedBy(
            flatten(left, start, stop, nodes),
            flatten(right, start, stop, nodes),
        ),
        PatternAst::Within {
            inner, duration, ..
        } => Kind::Within(
            flatten(inner, start, stop, nodes),
            duration_seconds(duration),
        ),
        PatternAst::Repeats { inner, count, .. } => {
            Kind::Repeats(flatten(inner, start, stop, nodes), *count as usize)
        }
        PatternAst::StartStop {
            inner,
            start: window_start,
            stop: window_stop,
            ..
        } => Kind::StartStop(flatten(inner, Some(window_start), Some(window_stop), nodes)),
    };
    nodes[id].kind = kind;
    id
}

const UNKNOWN: u8 = 0;
const NO: u8 = 1;
const YES: u8 = 2;

struct Evaluator<'p, 'c, 'a> {
    nodes: Vec<Node<'p>>,
    ctx: &'c ObservationContext<'a>,
    leaf: Leaf<'a>,
    /// Per node and observation index: whether the node matches there.
    cells: Vec<Vec<u8>>,
    /// Per observation node and index: whether the bracketed expression
    /// matches the SCO, before the window applies.
    leaves: Vec<Vec<u8>>,
    /// Per `FOLLOWEDBY` node: the indexes that appear in one of its witnesses.
    witness_members: Vec<Option<Vec<bool>>>,
}

impl<'p, 'c, 'a> Evaluator<'p, 'c, 'a> {
    fn new(ast: &'p PatternAst, ctx: &'c ObservationContext<'a>, steps: Steps) -> Self {
        let mut nodes = Vec::new();
        flatten(ast, None, None, &mut nodes);
        let count = ctx.observations.len();
        let cells = vec![vec![UNKNOWN; count]; nodes.len()];
        let leaves = vec![vec![UNKNOWN; count]; nodes.len()];
        let witness_members = (0..nodes.len()).map(|_| None).collect();
        Self {
            nodes,
            ctx,
            leaf: Leaf {
                bundle: ctx.bundle,
                steps,
            },
            cells,
            leaves,
            witness_members,
        }
    }

    fn len(&self) -> usize {
        self.ctx.observations.len()
    }

    fn time(&self, idx: usize) -> Result<&'c StixTimestamp, PatternMatchError> {
        observation_time(&self.ctx.observations[idx])
    }

    fn window(&self, id: usize) -> (Option<&'p StixTimestamp>, Option<&'p StixTimestamp>) {
        (self.nodes[id].start, self.nodes[id].stop)
    }

    fn eval_node(&mut self, id: usize) -> Result<bool, PatternMatchError> {
        let (start, stop) = self.window(id);
        match self.nodes[id].kind {
            Kind::Observation(obs) => {
                for idx in 0..self.len() {
                    if !self.leaf_matches(id, obs, idx)? {
                        continue;
                    }
                    if !timestamp_in_window(self.ctx.observations[idx].at.as_ref(), start, stop) {
                        continue;
                    }
                    return Ok(true);
                }
                Ok(false)
            }
            Kind::And(left, right) => {
                for i in 0..self.len() {
                    if !self.matches_at(left, i)? {
                        continue;
                    }
                    for j in 0..self.len() {
                        if i != j && self.matches_at(right, j)? {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Kind::Or(left, right) => Ok(self.eval_node(left)? || self.eval_node(right)?),
            Kind::FollowedBy(left, right) => self.eval_followed_by(id, left, right),
            Kind::Within(inner, max_secs) => self.any_witness_within(inner, max_secs),
            Kind::Repeats(inner, count) => self.witness_count_at_least(inner, count),
            Kind::StartStop(inner) => self.eval_node(inner),
        }
    }

    fn eval_followed_by(
        &mut self,
        id: usize,
        left: usize,
        right: usize,
    ) -> Result<bool, PatternMatchError> {
        let (start, stop) = self.window(id);
        if let Kind::Repeats(inner, count) = self.nodes[right].kind {
            for i in 0..self.len() {
                if !self.matches_at(left, i)? {
                    continue;
                }
                let t_left = self.time(i)?;
                let mut hits = 0usize;
                for j in 0..self.len() {
                    if i == j {
                        continue;
                    }
                    let t_right = self.time(j)?;
                    if t_right < t_left {
                        continue;
                    }
                    if !timestamp_in_window(Some(t_right), start, stop) {
                        continue;
                    }
                    if self.matches_at(inner, j)? {
                        hits += 1;
                    }
                }
                if hits >= count {
                    return Ok(true);
                }
            }
            return Ok(false);
        }

        for i in 0..self.len() {
            if !self.matches_at(left, i)? {
                continue;
            }
            for j in 0..self.len() {
                if i == j {
                    continue;
                }
                if !self.matches_at(right, j)? {
                    continue;
                }
                if self.time(i)? <= self.time(j)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Short-circuit witness search for WITHIN (existence + span check, no cartesian enumeration).
    fn any_witness_within(&mut self, id: usize, max_secs: f64) -> Result<bool, PatternMatchError> {
        match self.nodes[id].kind {
            Kind::Observation(_) => {
                for i in 0..self.len() {
                    if !self.matches_at(id, i)? {
                        continue;
                    }
                    if self.witness_timestamp_span(&[i])? <= max_secs {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Kind::And(left, right) => {
                for i in 0..self.len() {
                    if !self.matches_at(left, i)? {
                        continue;
                    }
                    for j in 0..self.len() {
                        if i == j {
                            continue;
                        }
                        if !self.matches_at(right, j)? {
                            continue;
                        }
                        if self.witness_timestamp_span(&[i, j])? <= max_secs {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Kind::Or(left, right) => Ok(self.any_witness_within(left, max_secs)?
                || self.any_witness_within(right, max_secs)?),
            Kind::FollowedBy(left, right) => {
                for witness in self.followed_by_witnesses(left, right)? {
                    if self.witness_timestamp_span(&witness)? <= max_secs {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Kind::Within(inner, _) | Kind::Repeats(inner, _) | Kind::StartStop(inner) => {
                self.any_witness_within(inner, max_secs)
            }
        }
    }

    /// Count disjoint witnesses up to `need`, stopping early once the threshold is met.
    fn witness_count_at_least(
        &mut self,
        id: usize,
        need: usize,
    ) -> Result<bool, PatternMatchError> {
        if need == 0 {
            return Ok(true);
        }
        match self.nodes[id].kind {
            Kind::Observation(_) => {
                let mut found = 0usize;
                for i in 0..self.len() {
                    if self.matches_at(id, i)? {
                        found += 1;
                        if found >= need {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Kind::And(left, right) => {
                let mut found = 0usize;
                for i in 0..self.len() {
                    if !self.matches_at(left, i)? {
                        continue;
                    }
                    for j in 0..self.len() {
                        if i == j {
                            continue;
                        }
                        if self.matches_at(right, j)? {
                            found += 1;
                            if found >= need {
                                return Ok(true);
                            }
                        }
                    }
                }
                Ok(false)
            }
            Kind::Or(left, right) => Ok(self.witness_count_at_least(left, need)?
                || self.witness_count_at_least(right, need)?),
            Kind::Within(inner, _) | Kind::Repeats(inner, _) | Kind::StartStop(inner) => {
                self.witness_count_at_least(inner, need)
            }
            Kind::FollowedBy(left, right) => {
                Ok(self.followed_by_witnesses(left, right)?.len() >= need)
            }
        }
    }

    /// Observation index sets that satisfy `left FOLLOWEDBY right`.
    fn followed_by_witnesses(
        &mut self,
        left: usize,
        right: usize,
    ) -> Result<Vec<Vec<usize>>, PatternMatchError> {
        let mut out = Vec::new();
        if let Kind::Repeats(inner, count) = self.nodes[right].kind {
            for i in 0..self.len() {
                if !self.matches_at(left, i)? {
                    continue;
                }
                let mut rhs = Vec::new();
                for j in 0..self.len() {
                    if i == j {
                        continue;
                    }
                    if self.time(j)? < self.time(i)? {
                        continue;
                    }
                    if self.matches_at(inner, j)? {
                        rhs.push(j);
                    }
                }
                if rhs.len() >= count {
                    let mut witness = vec![i];
                    witness.extend(rhs.into_iter().take(count));
                    out.push(witness);
                }
            }
            return Ok(out);
        }
        for i in 0..self.len() {
            if !self.matches_at(left, i)? {
                continue;
            }
            for j in 0..self.len() {
                if i == j {
                    continue;
                }
                if !self.matches_at(right, j)? {
                    continue;
                }
                if self.time(i)? <= self.time(j)? {
                    out.push(vec![i, j]);
                }
            }
        }
        Ok(out)
    }

    fn witness_timestamp_span(&self, indices: &[usize]) -> Result<f64, PatternMatchError> {
        let Some((&first, rest)) = indices.split_first() else {
            return Ok(f64::INFINITY);
        };
        let mut min_ts = self.time(first)?;
        let mut max_ts = min_ts;
        for &idx in rest {
            let ts = self.time(idx)?;
            if ts < min_ts {
                min_ts = ts;
            }
            if ts > max_ts {
                max_ts = ts;
            }
        }
        Ok(duration_between(min_ts, max_ts))
    }

    /// Whether node `id` matches at observation `idx`, computed once per evaluation.
    fn matches_at(&mut self, id: usize, idx: usize) -> Result<bool, PatternMatchError> {
        match self.cells[id][idx] {
            YES => return Ok(true),
            NO => return Ok(false),
            _ => {}
        }
        self.leaf.steps.spend(1)?;
        let (start, stop) = self.window(id);
        let matched = if !timestamp_in_window(self.ctx.observations[idx].at.as_ref(), start, stop) {
            false
        } else {
            match self.nodes[id].kind {
                Kind::Observation(obs) => self.leaf_matches(id, obs, idx)?,
                Kind::And(left, right) => self.witness_includes_index_and(left, right, idx)?,
                Kind::FollowedBy(left, right) => self.witness_members(id, left, right)?[idx],
                Kind::Or(left, right) => {
                    self.matches_at(left, idx)? || self.matches_at(right, idx)?
                }
                Kind::Within(inner, _) | Kind::Repeats(inner, _) | Kind::StartStop(inner) => {
                    self.matches_at(inner, idx)?
                }
            }
        };
        self.cells[id][idx] = if matched { YES } else { NO };
        Ok(matched)
    }

    fn witness_includes_index_and(
        &mut self,
        left: usize,
        right: usize,
        idx: usize,
    ) -> Result<bool, PatternMatchError> {
        if self.matches_at(left, idx)? {
            for j in 0..self.len() {
                if j != idx && self.matches_at(right, j)? {
                    return Ok(true);
                }
            }
        }
        if self.matches_at(right, idx)? {
            for j in 0..self.len() {
                if j != idx && self.matches_at(left, j)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn witness_members(
        &mut self,
        id: usize,
        left: usize,
        right: usize,
    ) -> Result<&[bool], PatternMatchError> {
        if self.witness_members[id].is_none() {
            let mut members = vec![false; self.len()];
            for witness in self.followed_by_witnesses(left, right)? {
                for idx in witness {
                    members[idx] = true;
                }
            }
            self.witness_members[id] = Some(members);
        }
        Ok(self.witness_members[id].as_deref().unwrap_or_default())
    }

    fn leaf_matches(
        &mut self,
        id: usize,
        obs: &ObservationExpr,
        idx: usize,
    ) -> Result<bool, PatternMatchError> {
        match self.leaves[id][idx] {
            YES => return Ok(true),
            NO => return Ok(false),
            _ => {}
        }
        let sco = self.ctx.observations[idx].sco;
        let matched = self.leaf.observation_matches(obs, sco)?;
        self.leaves[id][idx] = if matched { YES } else { NO };
        Ok(matched)
    }
}

fn timestamp_in_window(
    at: Option<&StixTimestamp>,
    start: Option<&StixTimestamp>,
    stop: Option<&StixTimestamp>,
) -> bool {
    // No START/STOP (or outer WITHIN window) active — timestamps are not required.
    if start.is_none() && stop.is_none() {
        return true;
    }
    let Some(at) = at else {
        return false;
    };
    if let Some(start) = start
        && at < start
    {
        return false;
    }
    if let Some(stop) = stop
        && at >= stop
    {
        return false;
    }
    true
}

fn duration_between(start: &StixTimestamp, end: &StixTimestamp) -> f64 {
    (end.as_datetime().unix_timestamp() - start.as_datetime().unix_timestamp()) as f64
}

fn duration_seconds(duration: &Duration) -> f64 {
    let factor = match duration.unit {
        TimeUnit::Seconds => 1.0,
        TimeUnit::Minutes => 60.0,
        TimeUnit::Hours => 3_600.0,
        TimeUnit::Days => 86_400.0,
        TimeUnit::Months => 2_592_000.0,
        TimeUnit::Years => 31_536_000.0,
    };
    duration.value * factor
}

/// Matches one bracketed observation expression against one SCO.
struct Leaf<'a> {
    bundle: Option<&'a Bundle>,
    steps: Steps,
}

impl Leaf<'_> {
    fn observation_matches(
        &mut self,
        obs: &ObservationExpr,
        sco: &ScoObject,
    ) -> Result<bool, PatternMatchError> {
        self.steps.spend(1)?;
        if !sco_type_matches(&obs.object_type, sco) {
            return Ok(false);
        }
        self.eval_comparison_tree(&obs.root, sco)
    }

    fn eval_comparison_tree(
        &mut self,
        tree: &ComparisonTree,
        sco: &ScoObject,
    ) -> Result<bool, PatternMatchError> {
        let result = match tree {
            ComparisonTree::Cmp(cmp) => self.eval_comparison(cmp, sco)?,
            ComparisonTree::And { left, right, .. } => {
                self.eval_comparison_tree(left, sco)? && self.eval_comparison_tree(right, sco)?
            }
            ComparisonTree::Or { left, right, .. } => {
                self.eval_comparison_tree(left, sco)? || self.eval_comparison_tree(right, sco)?
            }
            ComparisonTree::Not { inner, .. } => !self.eval_comparison_tree(inner, sco)?,
        };
        Ok(result)
    }

    fn eval_comparison(
        &mut self,
        cmp: &Comparison,
        sco: &ScoObject,
    ) -> Result<bool, PatternMatchError> {
        let values = path::resolve_path_values(sco, &cmp.path, self.bundle, &mut self.steps)?;
        if cmp.op == ComparisonOp::Exists {
            let result = !values.is_empty();
            return Ok(if cmp.negated { !result } else { result });
        }
        let Some(constant) = cmp.value.as_ref() else {
            return Ok(false);
        };
        let mut matched = false;
        for value in &values {
            if self.compare_values(cmp.op, value, constant)? {
                matched = true;
                break;
            }
        }
        Ok(if cmp.negated { !matched } else { matched })
    }

    fn compare_values(
        &mut self,
        op: ComparisonOp,
        left: &FieldValue,
        right: &PatternConstant,
    ) -> Result<bool, PatternMatchError> {
        Ok(match op {
            ComparisonOp::Eq => equals_value(left, right),
            ComparisonOp::NotEq => !equals_value(left, right),
            ComparisonOp::Gt => compare_order(left, right).is_gt(),
            ComparisonOp::Lt => compare_order(left, right).is_lt(),
            ComparisonOp::Gte => {
                let ord = compare_order(left, right);
                ord.is_gt() || ord.is_eq()
            }
            ComparisonOp::Lte => {
                let ord = compare_order(left, right);
                ord.is_lt() || ord.is_eq()
            }
            ComparisonOp::In => match right {
                PatternConstant::List(items) => {
                    self.steps.spend(items.len() as u64)?;
                    items.iter().any(|item| equals_value(left, item))
                }
                _ => false,
            },
            ComparisonOp::Like => match (field_value_str(left), right) {
                (Some(s), PatternConstant::String(pat)) => {
                    self.steps.spend_scan(s.len() + pat.len())?;
                    let s = normalize::nfc(s);
                    let pat = normalize::nfc(pat.as_str());
                    like_bytes(s.as_bytes(), pat.as_bytes(), &mut self.steps)?
                }
                _ => false,
            },
            ComparisonOp::Matches => match (left, right) {
                (FieldValue::Str(s), PatternConstant::String(re)) => {
                    let regex = security::matches_regex(re, &mut self.steps)?;
                    regex.is_match(&normalize::nfc(s), &mut self.steps)?
                }
                (FieldValue::Bytes(b), PatternConstant::String(re)) => {
                    let regex = security::matches_regex(re, &mut self.steps)?;
                    let haystack: String = b.iter().map(|&b| b as char).collect();
                    regex.is_match(&haystack, &mut self.steps)?
                }
                _ => false,
            },
            ComparisonOp::IsSubset => match (field_value_str(left), right) {
                (Some(s), PatternConstant::String(net)) => path::cidr_subset(s, net.as_str()),
                _ => false,
            },
            ComparisonOp::IsSuperset => match (field_value_str(left), right) {
                (Some(s), PatternConstant::String(net)) => path::cidr_superset(s, net.as_str()),
                _ => false,
            },
            ComparisonOp::Exists => false,
        })
    }
}

fn sco_type_matches(expected: &PatternScoType, sco: &ScoObject) -> bool {
    match expected {
        PatternScoType::Known(kind) => QueryableStixObject::type_name(sco) == kind.as_str(),
        PatternScoType::Custom(name) => QueryableStixObject::type_name(sco) == name,
    }
}

fn equals_value(left: &FieldValue, right: &PatternConstant) -> bool {
    if let Some(s) = field_value_str(left) {
        return equals_str(s, right);
    }
    match (left, right) {
        (FieldValue::Int(a), PatternConstant::String(b)) => b.parse::<i64>().is_ok_and(|n| n == *a),
        (FieldValue::Float(a), PatternConstant::String(b)) => {
            b.parse::<f64>().is_ok_and(|n| (a - n).abs() < f64::EPSILON)
        }
        (FieldValue::Bool(a), PatternConstant::String(b)) => match b.as_str() {
            "true" => *a,
            "false" => !a,
            _ => false,
        },
        (FieldValue::Bytes(b), PatternConstant::Hex(h)) => b == h,
        (FieldValue::Bytes(b), PatternConstant::Binary(bin)) => b == bin,
        (FieldValue::Int(a), PatternConstant::Int(b)) => a == b,
        (FieldValue::Float(a), PatternConstant::Float(b)) => (a - b).abs() < f64::EPSILON,
        (FieldValue::Bool(a), PatternConstant::Bool(b)) => a == b,
        (FieldValue::Timestamp(a), PatternConstant::Timestamp(b)) => a == b,
        (FieldValue::Int(a), PatternConstant::Float(b)) => ((*a as f64) - b).abs() < f64::EPSILON,
        (FieldValue::Float(a), PatternConstant::Int(b)) => (a - (*b as f64)).abs() < f64::EPSILON,
        _ => false,
    }
}

fn field_value_str(field: &FieldValue) -> Option<&str> {
    match field {
        FieldValue::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn equals_str(s: &str, right: &PatternConstant) -> bool {
    match right {
        // STIX §9.6: `=` is exact string equality; CIDR containment is ISSUBSET/ISSUPERSET only.
        PatternConstant::String(v) => s == v,
        PatternConstant::Hex(h) => hex_string_eq(s, h),
        PatternConstant::Binary(b) => base64_decode(s).is_some_and(|decoded| decoded == *b),
        _ => false,
    }
}

fn compare_order(left: &FieldValue, right: &PatternConstant) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (left, right) {
        (FieldValue::Int(a), PatternConstant::Int(b)) => a.cmp(b),
        (FieldValue::Float(a), PatternConstant::Float(b)) => {
            a.partial_cmp(b).unwrap_or(Ordering::Equal)
        }
        (FieldValue::Int(a), PatternConstant::Float(b)) => {
            (*a as f64).partial_cmp(b).unwrap_or(Ordering::Equal)
        }
        (FieldValue::Float(a), PatternConstant::Int(b)) => {
            a.partial_cmp(&(*b as f64)).unwrap_or(Ordering::Equal)
        }
        (FieldValue::Timestamp(a), PatternConstant::Timestamp(b)) => a.cmp(b),
        _ => Ordering::Equal,
    }
}

fn hex_string_eq(value: &str, expected: &[u8]) -> bool {
    decode_hex(value).is_some_and(|decoded| decoded == expected)
        || value.eq_ignore_ascii_case(&encode_hex(expected))
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = hex_nibble(pair.first()?)?;
            let lo = hex_nibble(pair.get(1)?)?;
            Some(hi << 4 | lo)
        })
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_nibble(byte: &u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn base64_decode(value: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(value).ok()
}

/// `%`/`_` wildcard match over bytes. Every `%`-separated segment has a fixed
/// length, so placing each middle segment at its leftmost match is optimal and
/// the match is one forward pass per segment. Bytes compared are charged to
/// `steps` as the scan goes.
fn like_bytes(value: &[u8], pattern: &[u8], steps: &mut Steps) -> Result<bool, PatternMatchError> {
    let mut meter = ScanMeter::new(steps);
    let segments: Vec<&[u8]> = pattern.split(|&b| b == b'%').collect();
    let (first, rest) = segments.split_first().unwrap_or((&pattern, &[]));
    let Some((last, middle)) = rest.split_last() else {
        return Ok(value.len() == first.len() && segment_at(value, 0, first, &mut meter)?);
    };
    if value.len() < first.len() + last.len() {
        return Ok(false);
    }
    let end = value.len() - last.len();
    if !segment_at(value, 0, first, &mut meter)? || !segment_at(value, end, last, &mut meter)? {
        return Ok(false);
    }
    let mut pos = first.len();
    for segment in middle.iter().filter(|segment| !segment.is_empty()) {
        let mut found = None;
        let mut at = pos;
        while at + segment.len() <= end {
            if segment_at(value, at, segment, &mut meter)? {
                found = Some(at);
                break;
            }
            at += 1;
        }
        let Some(at) = found else {
            return Ok(false);
        };
        pos = at + segment.len();
    }
    Ok(true)
}

/// Whether `segment` (with `_` matching any byte) matches `value` at `at`.
fn segment_at(
    value: &[u8],
    at: usize,
    segment: &[u8],
    meter: &mut ScanMeter<'_>,
) -> Result<bool, PatternMatchError> {
    let mut compared = 0;
    let mut matched = true;
    for (&v, &p) in value[at..at + segment.len()].iter().zip(segment) {
        compared += 1;
        if p != b'_' && p != v {
            matched = false;
            break;
        }
    }
    meter.add(compared + 1)?;
    Ok(matched)
}

#[cfg(all(test, feature = "serde"))]
mod level1 {
    use super::*;
    use crate::model::sco::ScoObject;
    use crate::pattern::Pattern;

    fn parse(s: &str) -> Pattern {
        Pattern::parse(s).expect("parse")
    }

    fn ipv4(json: &str) -> ScoObject {
        ScoObject::Ipv4Addr(serde_json::from_str(json).expect("ipv4"))
    }

    fn file(json: &str) -> ScoObject {
        ScoObject::File(serde_json::from_str(json).expect("file"))
    }

    fn process(json: &str) -> ScoObject {
        ScoObject::Process(serde_json::from_str(json).expect("process"))
    }

    #[test]
    fn ipv4_equality_true() {
        let sco = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let pattern = parse("[ipv4-addr:value = '198.51.100.3']");
        assert!(pattern.matches_single(&sco).expect("eval"));
    }

    #[test]
    fn ipv4_equality_false() {
        let sco = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let pattern = parse("[ipv4-addr:value = '10.0.0.1']");
        assert!(!pattern.matches_single(&sco).expect("eval"));
    }

    #[test]
    fn file_hash_md5() {
        let sco = file(include_str!(
            "../../tests/fixtures/spec/sco/file-basic.json"
        ));
        let pattern = parse(
            "[file:hashes.'SHA-256' = 'fe90a7e910cb3a4739bed9180e807e93fa70c90f25a8915476f5e4bfbac681db']",
        );
        assert!(pattern.matches_single(&sco).expect("eval"));
    }

    #[test]
    fn process_name_from_command_line() {
        let sco = process(include_str!(
            "../../tests/fixtures/spec/sco/process-basic.json"
        ));
        let pattern = parse("[process:name = 'gedit-bin']");
        assert!(pattern.matches_single(&sco).expect("eval"));
    }

    #[test]
    fn not_negates_comparison() {
        let sco = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let pattern = parse("[ipv4-addr:value != '10.0.0.1']");
        assert!(pattern.matches_single(&sco).expect("eval"));
    }

    #[test]
    fn email_multipart_ref_name_with_bundle() {
        use crate::model::Bundle;
        let sco = ScoObject::parse_str(include_str!(
            "../../tests/fixtures/pattern/eval/spec-9-8-email-bundle-email-message.json"
        ))
        .expect("email");
        let bundle = Bundle::parse(include_str!(
            "../../tests/fixtures/pattern/eval/spec-9-8-email-bundle.json"
        ))
        .expect("bundle");
        let from_eq = parse("[email-message:from_ref.value = 'from@example.com']");
        assert!(
            from_eq
                .matches_single_with_bundle(&sco, Some(&bundle))
                .expect("from eq"),
            "from_ref.value equality"
        );
        let from_pat = parse("[email-message:from_ref.value MATCHES '.+\\\\@example\\\\.com$']");
        assert!(
            from_pat
                .matches_single_with_bundle(&sco, Some(&bundle))
                .expect("from eval"),
            "from_ref.value regex"
        );
        let body_pat = parse(
            "[email-message:body_multipart[*].body_raw_ref.name MATCHES '^Final Report.+\\\\.exe$']",
        );
        assert!(
            body_pat
                .matches_single_with_bundle(&sco, Some(&bundle))
                .expect("body eval"),
            "body_raw_ref.name regex"
        );
        let pattern = parse(
            "[email-message:from_ref.value MATCHES '.+\\\\@example\\\\.com$' AND email-message:body_multipart[*].body_raw_ref.name MATCHES '^Final Report.+\\\\.exe$']",
        );
        assert!(
            pattern
                .matches_single_with_bundle(&sco, Some(&bundle))
                .expect("eval")
        );
    }

    #[test]
    fn matches_operator_regex() {
        let sco = process(include_str!(
            "../../tests/fixtures/spec/sco/process-basic.json"
        ));
        let pattern = parse("[process:command_line MATCHES '\\\\./gedit-bin.*']");
        assert!(pattern.matches_single(&sco).expect("eval"));
    }

    #[test]
    fn like_nfc_normalizes_both_operands() {
        let nfd = "cafe\u{0301}";
        let nfc = "caf\u{00E9}";
        let sco = process(&format!(
            r#"{{"type":"process","spec_version":"2.1","id":"process--00000000-0000-4000-8000-000000000001","command_line":"{nfd}"}}"#
        ));
        let pattern = parse(&format!("[process:command_line LIKE '%{nfc}%']"));
        assert!(
            pattern.matches_single(&sco).expect("eval"),
            "NFD field value must match NFC LIKE pattern after §9.6.1 normalization"
        );
    }

    #[test]
    fn matches_nfc_normalizes_both_operands() {
        let nfd = "cafe\u{0301}";
        let nfc = "caf\u{00E9}";
        let sco = process(&format!(
            r#"{{"type":"process","spec_version":"2.1","id":"process--00000000-0000-4000-8000-000000000001","command_line":"{nfd}"}}"#
        ));
        let pattern = parse(&format!("[process:command_line MATCHES '.*{nfc}.*']"));
        assert!(
            pattern.matches_single(&sco).expect("eval"),
            "NFD field value must match NFC MATCHES regex after §9.6.1 normalization"
        );

        let sco_nfc = process(&format!(
            r#"{{"type":"process","spec_version":"2.1","id":"process--00000000-0000-4000-8000-000000000002","command_line":"{nfc}"}}"#
        ));
        let pattern_nfd = parse(&format!("[process:command_line MATCHES '.*{nfd}.*']"));
        assert!(
            pattern_nfd.matches_single(&sco_nfc).expect("eval"),
            "NFC field value must match NFD MATCHES regex after §9.6.1 normalization"
        );
    }

    #[test]
    fn matches_rejects_multi_observation() {
        let pattern =
            parse("[ipv4-addr:value = '1.1.1.1'] AND [domain-name:value = 'example.com']");
        let sco = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        assert_eq!(
            pattern.matches_single(&sco).unwrap_err(),
            PatternMatchError::NotSingleObservation
        );
    }
}

#[cfg(all(test, feature = "serde"))]
mod level2 {
    use crate::core::StixTimestamp;
    use crate::model::sco::ScoObject;
    use crate::pattern::Pattern;
    use crate::pattern::context::{ObservationContext, TimestampedObservation};

    fn ts(s: &str) -> StixTimestamp {
        StixTimestamp::parse(s).expect("ts")
    }

    fn ipv4(json: &str) -> ScoObject {
        ScoObject::Ipv4Addr(serde_json::from_str(json).expect("ipv4"))
    }

    fn domain(json: &str) -> ScoObject {
        ScoObject::DomainName(serde_json::from_str(json).expect("domain"))
    }

    #[test]
    fn and_requires_distinct_observations() {
        let ipv4 = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let domain = domain(include_str!(
            "../../tests/fixtures/spec/sco/domain-name-basic.json"
        ));
        let observations = [
            TimestampedObservation {
                sco: &ipv4,
                at: Some(ts("2024-01-01T00:00:00.000Z")),
            },
            TimestampedObservation {
                sco: &domain,
                at: Some(ts("2024-01-01T00:00:01.000Z")),
            },
        ];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern = Pattern::parse(
            "[ipv4-addr:value = '198.51.100.3'] AND [domain-name:value = 'example.com']",
        )
        .expect("parse");
        assert!(pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn or_matches_either_observation() {
        let ipv4 = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let domain = domain(include_str!(
            "../../tests/fixtures/spec/sco/domain-name-basic.json"
        ));
        let observations = [
            TimestampedObservation {
                sco: &ipv4,
                at: Some(ts("2024-01-01T00:00:00.000Z")),
            },
            TimestampedObservation {
                sco: &domain,
                at: Some(ts("2024-01-01T00:00:01.000Z")),
            },
        ];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern =
            Pattern::parse("[ipv4-addr:value = '10.0.0.1'] OR [domain-name:value = 'example.com']")
                .expect("parse");
        assert!(pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn followedby_requires_distinct_observations() {
        let ipv4 = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let observations = [TimestampedObservation {
            sco: &ipv4,
            at: Some(ts("2024-01-01T00:00:00.000Z")),
        }];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern = Pattern::parse(
            "[ipv4-addr:value = '198.51.100.3'] FOLLOWEDBY [ipv4-addr:value = '198.51.100.3']",
        )
        .expect("parse");
        assert!(!pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn followedby_ordering() {
        let ipv4 = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let domain = domain(include_str!(
            "../../tests/fixtures/spec/sco/domain-name-basic.json"
        ));
        let observations = [
            TimestampedObservation {
                sco: &ipv4,
                at: Some(ts("2024-01-01T00:00:00.000Z")),
            },
            TimestampedObservation {
                sco: &domain,
                at: Some(ts("2024-01-01T00:00:01.000Z")),
            },
        ];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern = Pattern::parse(
            "[ipv4-addr:value = '198.51.100.3'] FOLLOWEDBY [domain-name:value = 'example.com']",
        )
        .expect("parse");
        assert!(pattern.evaluate(&ctx).expect("eval"));
    }
}

#[cfg(all(test, feature = "serde"))]
mod level3 {
    use super::PatternMatchError;
    use crate::core::StixTimestamp;
    use crate::model::sco::ScoObject;
    use crate::pattern::Pattern;
    use crate::pattern::context::{ObservationContext, TimestampedObservation};

    fn ts(s: &str) -> StixTimestamp {
        StixTimestamp::parse(s).expect("ts")
    }

    fn ipv4(json: &str) -> ScoObject {
        ScoObject::Ipv4Addr(serde_json::from_str(json).expect("ipv4"))
    }

    fn domain(json: &str) -> ScoObject {
        ScoObject::DomainName(serde_json::from_str(json).expect("domain"))
    }

    #[test]
    fn within_single_observation() {
        let sco = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let observations = [TimestampedObservation {
            sco: &sco,
            at: Some(ts("2024-01-01T00:00:00.000Z")),
        }];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern =
            Pattern::parse("[ipv4-addr:value = '198.51.100.3'] WITHIN 5 MINUTES").expect("parse");
        assert!(pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn within_and_pair_in_window() {
        let ipv4 = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let domain = domain(include_str!(
            "../../tests/fixtures/spec/sco/domain-name-basic.json"
        ));
        let observations = [
            TimestampedObservation {
                sco: &ipv4,
                at: Some(ts("2024-01-01T00:00:00.000Z")),
            },
            TimestampedObservation {
                sco: &domain,
                at: Some(ts("2024-01-01T00:01:00.000Z")),
            },
        ];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern = Pattern::parse(
            "([ipv4-addr:value = '198.51.100.3'] AND [domain-name:value = 'example.com']) WITHIN 120 SECONDS",
        )
        .expect("parse");
        assert!(pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn repeats_requires_distinct_observations() {
        let ipv4 = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-single.json"
        ));
        let observations = [TimestampedObservation {
            sco: &ipv4,
            at: Some(ts("2024-01-01T00:00:00.000Z")),
        }];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern =
            Pattern::parse("[ipv4-addr:value = '198.51.100.3'] REPEATS 2 TIMES").expect("parse");
        assert!(!pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn start_stop_window() {
        let sco = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-cidr.json"
        ));
        let observations = [TimestampedObservation {
            sco: &sco,
            at: Some(ts("2014-06-15T00:00:00.000Z")),
        }];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern = Pattern::parse(
            "[ipv4-addr:value = '198.51.100.0/24'] START t'2014-06-01T00:00:00Z' STOP t'2014-07-01T00:00:00Z'",
        )
        .expect("parse");
        assert!(pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn start_stop_excludes_stop_boundary() {
        let sco = ipv4(include_str!(
            "../../tests/fixtures/spec/sco/ipv4-addr-cidr.json"
        ));
        let observations = [TimestampedObservation {
            sco: &sco,
            at: Some(ts("2014-07-01T00:00:00.000Z")),
        }];
        let ctx = ObservationContext::from_scos(&observations);
        let pattern = Pattern::parse(
            "[ipv4-addr:value = '198.51.100.0/24'] START t'2014-06-01T00:00:00Z' STOP t'2014-07-01T00:00:00Z'",
        )
        .expect("parse");
        assert!(!pattern.evaluate(&ctx).expect("eval"));
    }

    #[test]
    fn missing_timestamp_on_empty_context() {
        let ctx = ObservationContext::from_scos(&[]);
        let pattern =
            Pattern::parse("[ipv4-addr:value = '198.51.100.3'] WITHIN 5 MINUTES").expect("parse");
        assert_eq!(
            pattern.evaluate(&ctx).unwrap_err(),
            PatternMatchError::MissingTimestamp
        );
    }
}

#[cfg(all(test, feature = "serde"))]
mod work {
    use super::*;
    use crate::pattern::Pattern;

    fn ipv4(n: usize) -> ScoObject {
        ScoObject::parse_str(&format!(
            r#"{{"type":"ipv4-addr","spec_version":"2.1","id":"ipv4-addr--00000000-0000-4000-8000-{n:012x}","value":"198.51.100.3"}}"#
        ))
        .expect("ipv4")
    }

    /// Left-deep `AND` of `terms` observations whose first term never matches.
    fn and_chain(terms: usize) -> Pattern {
        let mut source = String::from("[ipv4-addr:value = '203.0.113.1']");
        for _ in 1..terms {
            source.push_str(" AND [ipv4-addr:value = '198.51.100.3']");
        }
        Pattern::parse(&source).expect("and chain")
    }

    /// Evaluate and return the result, the steps spent, and how many
    /// (observation expression, observation) pairs were matched.
    fn evaluate_counting(pattern: &Pattern, scos: &[ScoObject]) -> (bool, u64, usize) {
        let at = StixTimestamp::parse("2024-01-01T00:00:00.000Z").expect("ts");
        let observations: Vec<TimestampedObservation<'_>> = scos
            .iter()
            .map(|sco| TimestampedObservation {
                sco,
                at: Some(at.clone()),
            })
            .collect();
        let ctx = ObservationContext::from_scos(&observations);
        let mut evaluator = Evaluator::new(pattern.ast(), &ctx, Steps::new());
        let matched = evaluator.eval_node(0).expect("eval");
        let leaves = evaluator
            .leaves
            .iter()
            .flatten()
            .filter(|cell| **cell != UNKNOWN)
            .count();
        (matched, evaluator.leaf.steps.used(), leaves)
    }

    #[test]
    fn left_deep_and_chain_matches_each_observation_once_per_term() {
        let terms = 256;
        let pattern = and_chain(terms);
        for count in [2usize, 256] {
            let scos: Vec<ScoObject> = (0..count).map(ipv4).collect();
            let (matched, steps, leaves) = evaluate_counting(&pattern, &scos);
            assert!(!matched, "{count} observations");
            assert!(leaves <= terms * count, "{leaves} leaf matches");
            let nodes = (2 * terms - 1) as u64;
            assert!(
                steps <= (nodes + terms as u64) * count as u64 * 2,
                "{steps} steps for {count} observations"
            );
        }
    }

    #[test]
    fn matches_regex_is_compiled_once_for_every_pattern_using_it() {
        let regex = format!("^198\\\\.51\\\\.(?:{})?", uuid::Uuid::new_v4().simple());
        let source =
            format!("[ipv4-addr:value MATCHES '{regex}'] AND [ipv4-addr:value MATCHES '{regex}']");
        let pattern = Pattern::parse(&source).expect("pattern");
        let other = Pattern::parse(&source).expect("same pattern parsed again");
        let before = security::compiles_on_this_thread();
        let scos: Vec<ScoObject> = (0..32).map(ipv4).collect();
        let at = StixTimestamp::parse("2024-01-01T00:00:00.000Z").expect("ts");
        let observations: Vec<TimestampedObservation<'_>> = scos
            .iter()
            .map(|sco| TimestampedObservation {
                sco,
                at: Some(at.clone()),
            })
            .collect();
        let ctx = ObservationContext::from_scos(&observations);
        for _ in 0..3 {
            assert!(pattern.evaluate(&ctx).expect("eval"));
            assert!(pattern.matches_single(&scos[0]).is_err());
            assert!(other.evaluate(&ctx).expect("eval"));
        }
        assert_eq!(security::compiles_on_this_thread() - before, 1);
    }

    /// Steps one evaluation of `pattern` over mutexes named `names` spends.
    fn matches_steps(pattern: &Pattern, names: &[String]) -> u64 {
        let scos: Vec<ScoObject> = names
            .iter()
            .enumerate()
            .map(|(n, name)| {
                ScoObject::parse_str(
                    &serde_json::json!({
                        "type": "mutex",
                        "spec_version": "2.1",
                        "id": format!("mutex--00000000-0000-4000-8000-{n:012x}"),
                        "name": name,
                    })
                    .to_string(),
                )
                .expect("mutex")
            })
            .collect();
        let observations: Vec<TimestampedObservation<'_>> = scos
            .iter()
            .map(|sco| TimestampedObservation { sco, at: None })
            .collect();
        let ctx = ObservationContext::from_scos(&observations);
        let mut evaluator = Evaluator::new(pattern.ast(), &ctx, Steps::new());
        evaluator.eval_node(0).expect("eval");
        evaluator.leaf.steps.used()
    }

    #[test]
    fn repeated_matches_evaluations_charge_the_same_steps() {
        let id = uuid::Uuid::new_v4().simple();
        let pattern = Pattern::parse(&format!(
            "[mutex:name MATCHES '(?i)\\\\b(?:iex|invoke-expression){id}\\\\b'] OR [mutex:name MATCHES '^[a-z]{{12,32}}\\\\.{id}$']"
        ))
        .expect("pattern");
        let names: Vec<String> = (0..32)
            .map(|n| format!("cmd /c payload{n}.exe --run {} Grüße", "x".repeat(n * 97)))
            .collect();
        let compiling = matches_steps(&pattern, &names);
        let first = matches_steps(&pattern, &names);
        assert!(compiling > first, "only the first evaluation compiles");
        for _ in 0..3 {
            assert_eq!(matches_steps(&pattern, &names), first);
        }
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| assert_eq!(matches_steps(&pattern, &names), first));
            }
        });
    }

    #[test]
    fn evaluation_stops_at_the_step_limit() {
        let pattern = and_chain(4);
        let scos: Vec<ScoObject> = (0..16).map(ipv4).collect();
        let at = StixTimestamp::parse("2024-01-01T00:00:00.000Z").expect("ts");
        let observations: Vec<TimestampedObservation<'_>> = scos
            .iter()
            .map(|sco| TimestampedObservation {
                sco,
                at: Some(at.clone()),
            })
            .collect();
        let ctx = ObservationContext::from_scos(&observations);
        let mut evaluator = Evaluator::new(pattern.ast(), &ctx, Steps::with_limit(20));
        assert_eq!(
            evaluator.eval_node(0),
            Err(PatternMatchError::StepLimitExceeded { max: 20 })
        );
    }

    /// Single-backtrack `%`/`_` matcher used as the reference.
    fn like_reference(value: &[u8], pattern: &[u8]) -> bool {
        let (mut v, mut p) = (0usize, 0usize);
        let mut star: Option<usize> = None;
        let mut star_value = 0usize;
        while v < value.len() {
            if p < pattern.len() && (pattern[p] == b'_' || pattern[p] == value[v]) {
                v += 1;
                p += 1;
                continue;
            }
            if p < pattern.len() && pattern[p] == b'%' {
                star = Some(p);
                star_value = v;
                p += 1;
                continue;
            }
            let Some(s) = star else {
                return false;
            };
            p = s + 1;
            star_value += 1;
            v = star_value;
        }
        while p < pattern.len() && pattern[p] == b'%' {
            p += 1;
        }
        p == pattern.len()
    }

    #[test]
    fn like_matches_the_reference_matcher() {
        let alphabet = *b"ab%_";
        let mut patterns: Vec<Vec<u8>> = vec![Vec::new()];
        let mut frontier = patterns.clone();
        for _ in 0..5 {
            frontier = frontier
                .iter()
                .flat_map(|pattern| {
                    alphabet.iter().map(move |&c| {
                        let mut next = pattern.clone();
                        next.push(c);
                        next
                    })
                })
                .collect();
            patterns.extend(frontier.iter().cloned());
        }
        let mut values = vec![Vec::new()];
        for len in 1..=6 {
            for bits in 0..(1u32 << len) {
                values.push(
                    (0..len)
                        .map(|i| if bits >> i & 1 == 1 { b'a' } else { b'b' })
                        .collect(),
                );
            }
        }
        for pattern in &patterns {
            for value in &values {
                let mut steps = Steps::new();
                assert_eq!(
                    like_bytes(value, pattern, &mut steps).expect("like"),
                    like_reference(value, pattern),
                    "value {:?} pattern {:?}",
                    String::from_utf8_lossy(value),
                    String::from_utf8_lossy(pattern),
                );
            }
        }
    }

    #[test]
    fn like_scan_is_charged_and_stops_at_the_limit() {
        let value = vec![b'a'; 4096];
        let mut pattern = b"%".to_vec();
        pattern.extend(std::iter::repeat_n(b'a', 1024));
        pattern.extend(b"b%");
        let mut steps = Steps::with_limit(1_000);
        assert_eq!(
            like_bytes(&value, &pattern, &mut steps),
            Err(PatternMatchError::StepLimitExceeded { max: 1_000 })
        );
    }
}
