//! Text candidates of event values, shared by `fieldref` and `expand`.
//!
//! A value's candidates are its scalar values at any array depth: strings as
//! they are, numbers and booleans as text. Nulls and objects have no text and
//! are skipped. A value with no candidates (missing, null, an object, or an
//! array holding none) cannot be compared, so the item does not match.
//!
//! The candidates an item reads from the event are resolved once per rule
//! evaluation and kept in its [`EvalCx`], with the sets and automata built
//! over them, so every array member and event value the item is tested
//! against reuses them.

use std::borrow::Cow;
use std::cell::OnceCell;

use ahash::AHashSet;
use aho_corasick::{
    AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, Anchored, Input, MatchKind, StartKind,
};
use rsigma_ir::IrStrOp;

use super::budget::EvalCx;
use super::{ExpandPart, Outcome};
use crate::event::{Event, EventValue};

/// Above this many start offsets times candidates in a template, matching
/// goes through an Aho-Corasick automaton instead of testing every
/// candidate at every offset.
const PAIRWISE_LIMIT: usize = 4096;

/// Above this many candidates, a substring operator tests them through an
/// Aho-Corasick automaton. Building one costs about as much per needle as a
/// dozen substring searches.
const SUBSTRING_PAIRWISE_LIMIT: usize = 256;

/// Above this many candidates, equality goes through a hash set.
const EXACT_PAIRWISE_LIMIT: usize = 64;

/// What an `expand` or `fieldref` item resolved from the event, kept for
/// the rest of the rule evaluation.
pub(crate) enum Prepared<'a> {
    /// A field the item reads is missing or has no candidates.
    Unresolved,
    /// Reading the candidates ran out of budget.
    RanOut,
    /// The template of an `expand` item with its placeholders resolved.
    Template(ResolvedTemplate<'a>),
    /// The candidates of the field a `fieldref` item references.
    Referenced(Candidates<'a>),
}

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
fn push_candidates<'a>(value: &'a EventValue<'_>, out: &mut Vec<Cow<'a, str>>) {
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

/// [`push_candidates`] for a value the candidates may keep borrowing from.
fn take_candidates<'a>(value: EventValue<'a>, out: &mut Vec<Cow<'a, str>>) {
    match value {
        EventValue::Array(items) => {
            out.reserve(items.len());
            for item in items {
                take_candidates(item, out);
            }
        }
        EventValue::Str(s) => out.push(s),
        EventValue::Int(n) => out.push(Cow::Owned(n.to_string())),
        EventValue::Float(f) => out.push(Cow::Owned(f.to_string())),
        EventValue::Bool(b) => out.push(Cow::Borrowed(if b { "true" } else { "false" })),
        EventValue::Null | EventValue::Map(_) => {}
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

/// The steps one comparison against a text of `len` bytes costs.
fn compare_cost(len: usize) -> usize {
    1 + len / 64
}

/// The part of `haystack` an anchored operator can match a text of at most
/// `max_len` bytes in: its first or last `max_len` bytes, widened to whole
/// characters. Other operators need all of it.
fn anchored_window(op: IrStrOp, haystack: &str, max_len: usize) -> &str {
    if haystack.len() <= max_len {
        return haystack;
    }
    match op {
        IrStrOp::StartsWith => {
            let mut end = max_len;
            while !haystack.is_char_boundary(end) {
                end += 1;
            }
            &haystack[..end]
        }
        IrStrOp::EndsWith => {
            let mut start = haystack.len() - max_len;
            while !haystack.is_char_boundary(start) {
                start -= 1;
            }
            &haystack[start..]
        }
        IrStrOp::Exact | IrStrOp::Contains => haystack,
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

/// The verdict of a `fieldref` item: whether a candidate of `value`
/// satisfies `op` against a candidate of the referenced `field`.
///
/// `key` names the item within the evaluation. When the item's value and
/// the referenced field are both scalars they are compared directly;
/// otherwise the referenced field's candidates are resolved once for the
/// evaluation and every candidate of `value` is tested against them.
pub(super) fn field_ref_outcome<'a>(
    key: usize,
    value: &EventValue<'_>,
    field: &str,
    op: IrStrOp,
    case_insensitive: bool,
    event: &'a impl Event,
    cx: &EvalCx<'a>,
) -> Outcome {
    let mark = cx.mark();
    let mut fetched = None;
    if let Some(a) = scalar_text(value)
        && !cx.has_prepared(key)
    {
        let Some(referenced) = event.get_field(field) else {
            return Outcome::NoMatch;
        };
        if let Some(b) = scalar_text(&referenced) {
            let matched = cx.charge(compare_cost(a.len().max(b.len())))
                && str_cmp(
                    op,
                    &fold_if(a, case_insensitive),
                    &fold_if(b, case_insensitive),
                );
            return cx.decide(mark, matched);
        }
        fetched = Some(referenced);
    }
    let prepared = cx.prepared(key, || {
        let Some(referenced) = fetched.or_else(|| event.get_field(field)) else {
            return Prepared::Unresolved;
        };
        let mut texts = Vec::new();
        take_candidates(referenced, &mut texts);
        if texts.is_empty() {
            Prepared::Unresolved
        } else if !cx.charge(texts.len()) {
            Prepared::RanOut
        } else {
            Prepared::Referenced(Candidates::new(lowered(texts, case_insensitive)))
        }
    });
    let referenced = match prepared.as_ref() {
        Prepared::Referenced(candidates) => candidates,
        Prepared::RanOut => return Outcome::Undecided,
        Prepared::Unresolved | Prepared::Template(_) => return Outcome::NoMatch,
    };
    let mut haystacks = Vec::new();
    push_candidates(value, &mut haystacks);
    let matched = lowered(haystacks, case_insensitive)
        .iter()
        .any(|h| referenced.any(op, h, cx));
    cx.decide(mark, matched)
}

/// A template part with its placeholder resolved to candidates.
pub(crate) enum Segment<'t> {
    Literal(Cow<'t, str>),
    Candidates(Candidates<'t>),
}

/// The candidates of one placeholder or referenced field, with the
/// automaton or set that tests them, built on first use and kept for every
/// value they are tested against.
pub(crate) struct Candidates<'t> {
    texts: Vec<Cow<'t, str>>,
    /// The candidates' total length, which is what building the automaton
    /// a template walk scans with costs.
    bytes: usize,
    /// What comparing a value with every candidate, or putting every
    /// candidate in a hash set or substring automaton, costs.
    compare_all: usize,
    min_len: usize,
    max_len: usize,
    automaton: OnceCell<Option<AhoCorasick>>,
    substrings: OnceCell<Option<SubstringSet>>,
    exact: OnceCell<AHashSet<String>>,
}

impl<'t> Candidates<'t> {
    pub(super) fn new(texts: Vec<Cow<'t, str>>) -> Self {
        let bytes = texts.iter().map(|t| t.len() + 1).sum();
        let compare_all = texts.iter().map(|t| compare_cost(t.len())).sum();
        let min_len = texts.iter().map(|t| t.len()).min().unwrap_or(0);
        let max_len = texts.iter().map(|t| t.len()).max().unwrap_or(0);
        Self {
            texts,
            bytes,
            compare_all,
            min_len,
            max_len,
            automaton: OnceCell::new(),
            substrings: OnceCell::new(),
            exact: OnceCell::new(),
        }
    }

    /// Every match of any candidate in `haystack`, overlapping.
    fn automaton(&self, cx: &EvalCx<'_>) -> Option<&AhoCorasick> {
        if self.automaton.get().is_none() && !cx.charge_shared(self.bytes) {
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

    /// Whether `haystack` satisfies `op` against any candidate. A haystack
    /// no candidate can fit is rejected without spending a step, and the
    /// anchored operators only read the part a candidate can match in.
    fn any(&self, op: IrStrOp, haystack: &str, cx: &EvalCx<'_>) -> bool {
        if haystack.len() < self.min_len || (op == IrStrOp::Exact && haystack.len() > self.max_len)
        {
            return false;
        }
        let haystack = anchored_window(op, haystack, self.max_len);
        let n = self.texts.len();
        if op == IrStrOp::Exact {
            if n <= EXACT_PAIRWISE_LIMIT {
                return cx.charge(self.compare_all)
                    && self.texts.iter().any(|t| t.as_ref() == haystack);
            }
            if self.exact.get().is_none() && !cx.charge_shared(self.compare_all) {
                return false;
            }
            let set = self
                .exact
                .get_or_init(|| self.texts.iter().map(|t| t.to_string()).collect());
            return cx.charge(compare_cost(haystack.len())) && set.contains(haystack);
        }
        let linear = || {
            let cost = match op {
                IrStrOp::Contains => n.saturating_mul(compare_cost(haystack.len())),
                _ => self.compare_all,
            };
            cx.charge(cost) && self.texts.iter().any(|t| str_cmp(op, haystack, t))
        };
        if n <= SUBSTRING_PAIRWISE_LIMIT {
            return linear();
        }
        if self.substrings.get().is_none() && !cx.charge_shared(self.compare_all) {
            return false;
        }
        match self
            .substrings
            .get_or_init(|| SubstringSet::new(op, &self.texts))
        {
            Some(set) => cx.charge(compare_cost(haystack.len())) && set.matches(haystack),
            None => linear(),
        }
    }
}

/// An `expand` template resolved against one event, with every text
/// lowercased when the comparison is case-insensitive.
pub(crate) enum ResolvedTemplate<'t> {
    /// Every placeholder had one candidate: the expanded text.
    Single(String),
    /// Some placeholder had several candidates. Matches when any combination
    /// of candidates, in template order, satisfies the operator.
    Product {
        segments: Vec<Segment<'t>>,
        /// The shortest and longest combination, in bytes.
        min_len: usize,
        max_len: usize,
    },
}

/// The template of the `expand` item at `key`, resolved from `event` once
/// for the evaluation; [`Prepared::Unresolved`] when a placeholder field is
/// missing or has no candidates.
pub(super) fn resolved_template<'a>(
    key: usize,
    template: &'a [ExpandPart],
    event: &'a impl Event,
    case_insensitive: bool,
    cx: &EvalCx<'a>,
) -> std::rc::Rc<Prepared<'a>> {
    cx.prepared(key, || {
        let mut values = Vec::new();
        for part in template {
            if let ExpandPart::Placeholder(name) = part {
                match event.get_field(name) {
                    None | Some(EventValue::Null | EventValue::Map(_)) => {
                        return Prepared::Unresolved;
                    }
                    Some(value) => values.push(value),
                }
            }
        }
        ResolvedTemplate::resolve(template, values, case_insensitive, cx)
    })
}

impl<'t> ResolvedTemplate<'t> {
    /// Resolve `template` with `values`, the placeholder field values in
    /// template order.
    fn resolve(
        template: &'t [ExpandPart],
        values: Vec<EventValue<'t>>,
        case_insensitive: bool,
        cx: &EvalCx<'_>,
    ) -> Prepared<'t> {
        if !values.iter().any(|v| matches!(v, EventValue::Array(_))) {
            let mut values = values.iter();
            let mut text = String::new();
            for part in template {
                match part {
                    ExpandPart::Literal(s) => text.push_str(s),
                    ExpandPart::Placeholder(_) => {
                        match values.next().and_then(|v| scalar_text(v)) {
                            Some(value) => text.push_str(&value),
                            None => return Prepared::Unresolved,
                        }
                    }
                }
            }
            return Prepared::Template(Self::Single(
                fold_if(Cow::Owned(text), case_insensitive).into_owned(),
            ));
        }
        let mut values = values.into_iter();
        let mut segments = Vec::with_capacity(template.len());
        let (mut min_len, mut max_len) = (0usize, 0usize);
        for part in template {
            segments.push(match part {
                ExpandPart::Literal(s) => {
                    let text = fold_if(Cow::Borrowed(s.as_str()), case_insensitive);
                    min_len += text.len();
                    max_len += text.len();
                    Segment::Literal(text)
                }
                ExpandPart::Placeholder(_) => {
                    let mut texts = Vec::new();
                    if let Some(value) = values.next() {
                        take_candidates(value, &mut texts);
                    }
                    if texts.is_empty() {
                        return Prepared::Unresolved;
                    }
                    if !cx.charge(texts.len()) {
                        return Prepared::RanOut;
                    }
                    let candidates = Candidates::new(lowered(texts, case_insensitive));
                    min_len += candidates.min_len;
                    max_len += candidates.max_len;
                    Segment::Candidates(candidates)
                }
            });
        }
        Prepared::Template(Self::Product {
            segments,
            min_len,
            max_len,
        })
    }

    /// Whether `haystack` satisfies `op` against the resolved template. A
    /// haystack no combination can fit is rejected without spending a step,
    /// and `startswith` and `endswith` only read the part of it a
    /// combination can match in.
    pub(super) fn matches(
        &self,
        op: IrStrOp,
        haystack: &str,
        case_insensitive: bool,
        cx: &EvalCx<'_>,
    ) -> bool {
        let haystack = fold_if(Cow::Borrowed(haystack), case_insensitive);
        match self {
            Self::Single(text) => {
                cx.charge(compare_cost(text.len())) && str_cmp(op, &haystack, text)
            }
            Self::Product {
                segments,
                min_len,
                max_len,
            } => {
                if let [Segment::Candidates(candidates)] = segments.as_slice() {
                    return candidates.any(op, &haystack, cx);
                }
                if haystack.len() < *min_len || (op == IrStrOp::Exact && haystack.len() > *max_len)
                {
                    return false;
                }
                let window = anchored_window(op, &haystack, *max_len);
                product_matches(op, window.as_bytes(), segments, cx)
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
fn product_matches(
    op: IrStrOp,
    haystack: &[u8],
    segments: &[Segment<'_>],
    cx: &EvalCx<'_>,
) -> bool {
    let n = haystack.len();
    let anchored_start = matches!(op, IrStrOp::Exact | IrStrOp::StartsWith);
    let mut reach = vec![!anchored_start; n + 1];
    reach[0] = true;
    let mut next = vec![false; n + 1];
    for segment in segments {
        if !cx.charge(n + 1) {
            return false;
        }
        next.fill(false);
        let mut any = false;
        let reached = reach.iter().filter(|&&r| r).count();
        match segment {
            Segment::Literal(text) => {
                if !cx.charge(reached) {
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
                    if !cx.charge(pairs) {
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
                    let Some(automaton) = candidates.automaton(cx) else {
                        return false;
                    };
                    if !cx.charge(n) {
                        return false;
                    }
                    for found in automaton.find_overlapping_iter(haystack) {
                        if !cx.charge(1) {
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
    use crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET;

    fn product(op: IrStrOp, haystack: &[u8], segments: &[Segment<'_>]) -> bool {
        product_matches(
            op,
            haystack,
            segments,
            &EvalCx::new(DEFAULT_RUNTIME_PLACEHOLDER_BUDGET),
        )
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
        let needles = Candidates::new(many_with(&[""]));
        let cx = EvalCx::new(DEFAULT_RUNTIME_PLACEHOLDER_BUDGET);
        for op in [IrStrOp::Contains, IrStrOp::StartsWith, IrStrOp::EndsWith] {
            assert!(needles.any(op, "h7", &cx), "{op:?}");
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

    #[test]
    fn anchored_windows_keep_whole_characters() {
        let s = "ääää";
        assert_eq!(anchored_window(IrStrOp::StartsWith, s, 3), "ää");
        assert_eq!(anchored_window(IrStrOp::EndsWith, s, 3), "ää");
        assert_eq!(anchored_window(IrStrOp::StartsWith, s, 4), "ää");
        assert_eq!(anchored_window(IrStrOp::Contains, s, 1), s);
        assert_eq!(anchored_window(IrStrOp::Exact, s, 1), s);
        assert_eq!(anchored_window(IrStrOp::EndsWith, s, 100), s);
    }

    #[test]
    fn values_no_candidate_fits_cost_nothing() {
        let candidates = Candidates::new(texts(&["abc", "abcdef"]));
        let cx = EvalCx::new(DEFAULT_RUNTIME_PLACEHOLDER_BUDGET);
        let long = "x".repeat(1 << 20);
        assert!(!candidates.any(IrStrOp::Exact, &long, &cx));
        assert!(!candidates.any(IrStrOp::Contains, "ab", &cx));
        assert_eq!(cx.used(), 0);
        assert!(candidates.any(IrStrOp::StartsWith, &format!("abc{long}"), &cx));
        assert!(candidates.any(IrStrOp::EndsWith, &format!("{long}abcdef"), &cx));
        assert!(cx.used() < 10, "{}", cx.used());
    }
}
