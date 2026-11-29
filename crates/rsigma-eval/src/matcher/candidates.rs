//! Text candidates of event values, shared by `fieldref` and `expand`.
//!
//! A value's candidates are its scalar values at any array depth: strings as
//! they are, numbers and booleans as text. Nulls and objects have no text and
//! are skipped. A value with no candidates (missing, null, an object, or an
//! array holding none) cannot be compared, so the item does not match.

use std::borrow::Cow;
use std::cell::OnceCell;

use ahash::AHashSet;
use aho_corasick::{
    AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, Anchored, Input, MatchKind, StartKind,
};
use rsigma_ir::IrStrOp;

use super::ExpandPart;
use super::budget::Steps;
use crate::event::{Event, EventValue};

/// Above this many start offsets times candidates in a template, matching
/// goes through an Aho-Corasick automaton instead of testing every
/// candidate at every offset.
const PAIRWISE_LIMIT: usize = 4096;

/// Above this many `fieldref` substring pairs, the needles go into an
/// Aho-Corasick automaton. Building one costs about as much per needle as a
/// dozen substring searches.
const SUBSTRING_PAIRWISE_LIMIT: usize = 256;

/// The text of a scalar value; `None` for null, arrays, and objects.
pub(super) fn scalar_text<'a>(value: &'a EventValue<'_>) -> Option<Cow<'a, str>> {
    match value {
        EventValue::Str(s) => Some(Cow::Borrowed(s.as_ref())),
        EventValue::Int(n) => Some(Cow::Owned(n.to_string())),
        EventValue::Float(f) => Some(Cow::Owned(f.to_string())),
        EventValue::Bool(b) => Some(Cow::Borrowed(if *b { "true" } else { "false" })),
        EventValue::Null | EventValue::Array(_) | EventValue::Map(_) => None,
    }
}

/// Append the candidates of `value`, in order, to `out`.
pub(super) fn push_candidates<'a>(value: &'a EventValue<'_>, out: &mut Vec<Cow<'a, str>>) {
    match value {
        EventValue::Array(items) => {
            out.reserve(items.len());
            for item in items {
                push_candidates(item, out);
            }
        }
        other => out.extend(scalar_text(other)),
    }
}

/// `text` lowercased, borrowed when lowercasing leaves it unchanged.
fn fold_case(text: Cow<'_, str>) -> Cow<'_, str> {
    if text.is_ascii() && !text.bytes().any(|b| b.is_ascii_uppercase()) {
        return text;
    }
    let lower = text.to_lowercase();
    if lower == text {
        text
    } else {
        Cow::Owned(lower)
    }
}

fn fold_if(text: Cow<'_, str>, case_insensitive: bool) -> Cow<'_, str> {
    if case_insensitive {
        fold_case(text)
    } else {
        text
    }
}

fn lowered(texts: Vec<Cow<'_, str>>, case_insensitive: bool) -> Vec<Cow<'_, str>> {
    if !case_insensitive {
        return texts;
    }
    texts.into_iter().map(fold_case).collect()
}

fn str_cmp(op: IrStrOp, haystack: &str, needle: &str) -> bool {
    match op {
        IrStrOp::Contains => haystack.contains(needle),
        IrStrOp::StartsWith => haystack.starts_with(needle),
        IrStrOp::EndsWith => haystack.ends_with(needle),
        IrStrOp::Exact => haystack == needle,
    }
}

/// Whether any haystack satisfies `op` against any needle. Both sides are
/// already lowercased when the comparison is case-insensitive.
pub(super) fn any_pair(op: IrStrOp, haystacks: &[Cow<'_, str>], needles: &[Cow<'_, str>]) -> bool {
    if haystacks.is_empty() || needles.is_empty() {
        return false;
    }
    let pairs = haystacks.len().saturating_mul(needles.len());
    if op == IrStrOp::Exact {
        if pairs <= 64 {
            return haystacks
                .iter()
                .any(|h| needles.iter().any(|n| h.as_ref() == n.as_ref()));
        }
        let (small, large) = if haystacks.len() <= needles.len() {
            (haystacks, needles)
        } else {
            (needles, haystacks)
        };
        let set: AHashSet<&str> = small.iter().map(AsRef::as_ref).collect();
        return large.iter().any(|t| set.contains(t.as_ref()));
    }
    match (pairs > SUBSTRING_PAIRWISE_LIMIT)
        .then(|| SubstringSet::new(op, needles))
        .flatten()
    {
        Some(set) => haystacks.iter().any(|h| set.matches(h)),
        None => haystacks
            .iter()
            .any(|h| needles.iter().any(|n| str_cmp(op, h, n))),
    }
}

/// One Aho-Corasick automaton answering a substring operator for many
/// needles at once.
struct SubstringSet {
    op: IrStrOp,
    automaton: AhoCorasick,
}

impl SubstringSet {
    fn new(op: IrStrOp, needles: &[Cow<'_, str>]) -> Option<Self> {
        let mut builder = AhoCorasickBuilder::new();
        builder
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::ContiguousNFA));
        let automaton = match op {
            IrStrOp::Contains => builder.build(needles.iter().map(|n| n.as_bytes())),
            IrStrOp::StartsWith => builder
                .start_kind(StartKind::Anchored)
                .build(needles.iter().map(|n| n.as_bytes())),
            IrStrOp::EndsWith => builder
                .start_kind(StartKind::Anchored)
                .build(needles.iter().map(|n| reversed(n))),
            IrStrOp::Exact => return None,
        };
        automaton.ok().map(|automaton| Self { op, automaton })
    }

    fn matches(&self, haystack: &str) -> bool {
        match self.op {
            IrStrOp::Contains => self.automaton.is_match(haystack),
            IrStrOp::StartsWith => self
                .automaton
                .is_match(Input::new(haystack).anchored(Anchored::Yes)),
            IrStrOp::EndsWith => {
                let reversed = reversed(haystack);
                self.automaton
                    .is_match(Input::new(&reversed).anchored(Anchored::Yes))
            }
            IrStrOp::Exact => false,
        }
    }
}

fn reversed(s: &str) -> Vec<u8> {
    s.bytes().rev().collect()
}

/// Whether the `fieldref` comparison holds between the item's value and the
/// referenced field's value.
pub(super) fn field_ref_matches(
    value: &EventValue<'_>,
    referenced: &EventValue<'_>,
    op: IrStrOp,
    case_insensitive: bool,
) -> bool {
    if let (Some(a), Some(b)) = (scalar_text(value), scalar_text(referenced)) {
        return str_cmp(
            op,
            &fold_if(a, case_insensitive),
            &fold_if(b, case_insensitive),
        );
    }
    let mut haystacks = Vec::new();
    push_candidates(value, &mut haystacks);
    let mut needles = Vec::new();
    push_candidates(referenced, &mut needles);
    any_pair(
        op,
        &lowered(haystacks, case_insensitive),
        &lowered(needles, case_insensitive),
    )
}

/// A template part with its placeholder resolved to candidates.
pub(super) enum Segment<'t> {
    Literal(Cow<'t, str>),
    Candidates(Candidates<'t>),
}

/// The candidates of one placeholder, with the automaton or set that tests
/// them, built on first use and kept for every value the template is
/// matched against.
pub(super) struct Candidates<'t> {
    texts: Vec<Cow<'t, str>>,
    /// The candidates' total length, which is what building an automaton or
    /// set over them costs.
    bytes: usize,
    automaton: OnceCell<Option<AhoCorasick>>,
    substrings: OnceCell<Option<SubstringSet>>,
    exact: OnceCell<AHashSet<String>>,
}

impl<'t> Candidates<'t> {
    pub(super) fn new(texts: Vec<Cow<'t, str>>) -> Self {
        let bytes = texts.iter().map(|t| t.len() + 1).sum();
        Self {
            texts,
            bytes,
            automaton: OnceCell::new(),
            substrings: OnceCell::new(),
            exact: OnceCell::new(),
        }
    }

    /// Every match of any candidate in `haystack`, overlapping.
    fn automaton(&self, steps: &Steps) -> Option<&AhoCorasick> {
        if self.automaton.get().is_none() && !steps.charge(self.bytes) {
            return None;
        }
        self.automaton
            .get_or_init(|| {
                AhoCorasickBuilder::new()
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .build(self.texts.iter().map(|t| t.as_bytes()))
                    .ok()
            })
            .as_ref()
    }

    /// Whether `haystack` satisfies `op` against any candidate.
    fn any(&self, op: IrStrOp, haystack: &str, steps: &Steps) -> bool {
        let n = self.texts.len();
        if op == IrStrOp::Exact {
            if n <= 64 {
                return steps.charge(n) && self.texts.iter().any(|t| t.as_ref() == haystack);
            }
            if self.exact.get().is_none() && !steps.charge(self.bytes) {
                return false;
            }
            let set = self
                .exact
                .get_or_init(|| self.texts.iter().map(|t| t.to_string()).collect());
            return steps.charge(1) && set.contains(haystack);
        }
        if n <= SUBSTRING_PAIRWISE_LIMIT {
            return steps.charge(n) && self.texts.iter().any(|t| str_cmp(op, haystack, t));
        }
        if self.substrings.get().is_none() && !steps.charge(self.bytes) {
            return false;
        }
        match self
            .substrings
            .get_or_init(|| SubstringSet::new(op, &self.texts))
        {
            Some(set) => steps.charge(haystack.len()) && set.matches(haystack),
            None => steps.charge(n) && self.texts.iter().any(|t| str_cmp(op, haystack, t)),
        }
    }
}

/// An `expand` template resolved against one event, with every text
/// lowercased when the comparison is case-insensitive.
pub(super) enum ResolvedTemplate<'t> {
    /// Every placeholder had one candidate: the expanded text.
    Single(String),
    /// Some placeholder had several candidates. Matches when any combination
    /// of candidates, in template order, satisfies the operator.
    Product(Vec<Segment<'t>>),
}

/// Whether `template`, resolved from `event`, satisfies `test`; `false` when
/// a placeholder field is missing or has no candidates, and when the match
/// runs out of its [budget](super::budget).
pub(super) fn with_resolved_template(
    template: &[ExpandPart],
    event: &impl Event,
    case_insensitive: bool,
    test: impl FnOnce(&ResolvedTemplate<'_>, &Steps) -> bool,
) -> bool {
    let mut values = Vec::new();
    for part in template {
        if let ExpandPart::Placeholder(name) = part {
            match event.get_field(name) {
                None | Some(EventValue::Null | EventValue::Map(_)) => return false,
                Some(value) => values.push(value),
            }
        }
    }
    let steps = Steps::new();
    let matched = ResolvedTemplate::resolve(template, &values, case_insensitive, &steps)
        .is_some_and(|r| test(&r, &steps));
    steps.finish(matched)
}

impl<'t> ResolvedTemplate<'t> {
    /// Resolve `template` with `values`, the placeholder field values in
    /// template order; `None` when one has no candidates.
    fn resolve(
        template: &'t [ExpandPart],
        values: &'t [EventValue<'_>],
        case_insensitive: bool,
        steps: &Steps,
    ) -> Option<Self> {
        let mut values = values.iter();
        if !values.clone().any(|v| matches!(v, EventValue::Array(_))) {
            let mut text = String::new();
            for part in template {
                match part {
                    ExpandPart::Literal(s) => text.push_str(s),
                    ExpandPart::Placeholder(_) => text.push_str(&scalar_text(values.next()?)?),
                }
            }
            return Some(Self::Single(
                fold_if(Cow::Owned(text), case_insensitive).into_owned(),
            ));
        }
        let mut segments = Vec::with_capacity(template.len());
        for part in template {
            segments.push(match part {
                ExpandPart::Literal(s) => {
                    Segment::Literal(fold_if(Cow::Borrowed(s.as_str()), case_insensitive))
                }
                ExpandPart::Placeholder(_) => {
                    let mut texts = Vec::new();
                    push_candidates(values.next()?, &mut texts);
                    if texts.is_empty() || !steps.charge(texts.len()) {
                        return None;
                    }
                    Segment::Candidates(Candidates::new(lowered(texts, case_insensitive)))
                }
            });
        }
        Some(Self::Product(segments))
    }

    /// Whether `haystack` satisfies `op` against the resolved template.
    pub(super) fn matches(
        &self,
        op: IrStrOp,
        haystack: &str,
        case_insensitive: bool,
        steps: &Steps,
    ) -> bool {
        if steps.exhausted() {
            return false;
        }
        let haystack = fold_if(Cow::Borrowed(haystack), case_insensitive);
        match self {
            Self::Single(text) => steps.charge(1) && str_cmp(op, &haystack, text),
            Self::Product(segments) => {
                if let [Segment::Candidates(candidates)] = segments.as_slice() {
                    return candidates.any(op, &haystack, steps);
                }
                product_matches(op, haystack.as_bytes(), segments, steps)
            }
        }
    }
}

/// Whether some combination of the segments' texts, concatenated in order,
/// satisfies `op` against `haystack`.
///
/// Tracks the haystack offsets each prefix of the template can end at, so
/// the work grows with the haystack and the candidates, not with the number
/// of combinations: each segment costs at most the offsets times its
/// candidates, or one automaton scan of the haystack and its matches.
fn product_matches(op: IrStrOp, haystack: &[u8], segments: &[Segment<'_>], steps: &Steps) -> bool {
    let n = haystack.len();
    let anchored_start = matches!(op, IrStrOp::Exact | IrStrOp::StartsWith);
    let mut reach = vec![!anchored_start; n + 1];
    reach[0] = true;
    let mut next = vec![false; n + 1];
    for segment in segments {
        if !steps.charge(n + 1) {
            return false;
        }
        next.fill(false);
        let mut any = false;
        let reached = reach.iter().filter(|&&r| r).count();
        match segment {
            Segment::Literal(text) => {
                if !steps.charge(reached) {
                    return false;
                }
                let text = text.as_bytes();
                for start in reach_positions(&reach) {
                    if haystack[start..].starts_with(text) {
                        next[start + text.len()] = true;
                        any = true;
                    }
                }
            }
            Segment::Candidates(candidates) => {
                let texts = &candidates.texts;
                let pairs = reached.saturating_mul(texts.len());
                if pairs <= PAIRWISE_LIMIT {
                    if !steps.charge(pairs) {
                        return false;
                    }
                    for start in reach_positions(&reach) {
                        for text in texts {
                            if haystack[start..].starts_with(text.as_bytes()) {
                                next[start + text.len()] = true;
                                any = true;
                            }
                        }
                    }
                } else {
                    let Some(automaton) = candidates.automaton(steps) else {
                        return false;
                    };
                    if !steps.charge(n) {
                        return false;
                    }
                    for found in automaton.find_overlapping_iter(haystack) {
                        if !steps.charge(1) {
                            return false;
                        }
                        if reach[found.start()] {
                            next[found.end()] = true;
                            any = true;
                        }
                    }
                    if texts.iter().any(|t| t.is_empty()) {
                        for start in reach_positions(&reach) {
                            next[start] = true;
                            any = true;
                        }
                    }
                }
            }
        }
        if !any {
            return false;
        }
        std::mem::swap(&mut reach, &mut next);
    }
    match op {
        IrStrOp::Exact | IrStrOp::EndsWith => reach[n],
        IrStrOp::Contains | IrStrOp::StartsWith => true,
    }
}

fn reach_positions(reach: &[bool]) -> impl Iterator<Item = usize> + '_ {
    reach
        .iter()
        .enumerate()
        .filter_map(|(i, &reached)| reached.then_some(i))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn product(op: IrStrOp, haystack: &[u8], segments: &[Segment<'_>]) -> bool {
        product_matches(op, haystack, segments, &Steps::new())
    }

    fn texts(items: &[&str]) -> Vec<Cow<'static, str>> {
        items.iter().map(|t| Cow::Owned((*t).to_owned())).collect()
    }

    fn many_with(extra: &[&str]) -> Vec<Cow<'static, str>> {
        // Enough candidates that every operator takes the automaton path.
        let mut out: Vec<Cow<'static, str>> =
            (0..5000).map(|i| Cow::Owned(format!("n{i}"))).collect();
        out.extend(texts(extra));
        out
    }

    #[test]
    fn empty_candidates_match_like_empty_strings() {
        for (segments_many, label) in [(false, "direct"), (true, "automaton")] {
            let candidates = if segments_many {
                many_with(&[""])
            } else {
                texts(&[""])
            };
            let segments = vec![
                Segment::Literal(Cow::Borrowed("a")),
                Segment::Candidates(Candidates::new(candidates)),
                Segment::Literal(Cow::Borrowed("b")),
            ];
            assert!(product(IrStrOp::Exact, b"ab", &segments), "{label}");
            assert!(product(IrStrOp::Contains, b"xxabyy", &segments), "{label}");
            assert!(!product(IrStrOp::Exact, b"axb", &segments), "{label}");
        }
        let needles = many_with(&[""]);
        let haystacks: Vec<Cow<'_, str>> = (0..300).map(|i| Cow::Owned(format!("h{i}"))).collect();
        for op in [IrStrOp::Contains, IrStrOp::StartsWith, IrStrOp::EndsWith] {
            assert!(any_pair(op, &haystacks, &needles), "{op:?}");
        }
    }

    #[test]
    fn automaton_product_handles_overlaps_and_unicode() {
        let candidates = many_with(&["ä", "äa", "aä"]);
        let segments = vec![
            Segment::Candidates(Candidates::new(candidates.clone())),
            Segment::Literal(Cow::Borrowed("-")),
            Segment::Candidates(Candidates::new(candidates)),
        ];
        assert!(product(IrStrOp::Exact, "äa-aä".as_bytes(), &segments));
        assert!(product(IrStrOp::Exact, "ä-n19".as_bytes(), &segments));
        assert!(product(IrStrOp::EndsWith, "xxn3-ä".as_bytes(), &segments));
        assert!(!product(IrStrOp::Exact, "äb-ä".as_bytes(), &segments));
        assert!(!product(IrStrOp::StartsWith, "xä-ä".as_bytes(), &segments));
    }
}
