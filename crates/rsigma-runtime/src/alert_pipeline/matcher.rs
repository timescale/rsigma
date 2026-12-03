//! Matcher engine shared by silencing and inhibition.
//!
//! A matcher is `selector <op> value`, where the left-hand side reuses the
//! field-selector namespace and `<op>` is one of the Alertmanager operators:
//! `=` (equals), `!=` (not equals), `=~` (regex match), `!~` (regex no-match).
//! Regex operators compile to anchored patterns. A [`MatcherSet`] ANDs its
//! matchers. A selector that resolves to nothing is treated as the empty
//! string, matching Alertmanager's absent-label semantics.

use std::borrow::Cow;
use std::collections::HashMap;

use regex_automata::MatchKind;
use regex_automata::meta::Regex;
use serde::{Deserialize, Serialize};

use rsigma_eval::EvaluationResult;

use crate::selector::{Selector, SelectorParseError};

/// Matcher operator label, as written in config and over the API.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum MatchOp {
    /// `=`: the resolved value equals `value`.
    #[default]
    #[serde(rename = "=")]
    Eq,
    /// `!=`: the resolved value does not equal `value`.
    #[serde(rename = "!=")]
    Ne,
    /// `=~`: the resolved value matches the `value` regex.
    #[serde(rename = "=~")]
    ReMatch,
    /// `!~`: the resolved value does not match the `value` regex.
    #[serde(rename = "!~")]
    ReNotMatch,
}

/// One matcher as written in config / the API (serializable both ways).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MatcherSpec {
    /// Left-hand selector (e.g. `match.SourceIp`, `rule`, `level`).
    pub selector: String,
    /// Operator. Defaults to `=`.
    #[serde(default)]
    pub op: MatchOp,
    /// Right-hand literal (for `=`/`!=`) or regex (for `=~`/`!~`).
    pub value: String,
}

/// A failure to parse or compile a matcher, naming the offending selector or
/// regex.
#[derive(Debug, Clone)]
pub enum MatcherError {
    /// The selector failed to parse.
    Selector(SelectorParseError),
    /// The regex failed to compile.
    Regex { value: String, message: String },
}

impl std::fmt::Display for MatcherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MatcherError::Selector(e) => write!(f, "{e}"),
            MatcherError::Regex { value, message } => {
                write!(f, "invalid matcher regex '{value}': {message}")
            }
        }
    }
}

impl std::error::Error for MatcherError {}

/// Bounds on compiling a matcher regex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegexLimits {
    /// Most heap bytes the compiled regex may hold. A larger regex is
    /// refused.
    pub size_limit: usize,
    /// Capacity of each lazy DFA cache. Searches fall back to a slower engine
    /// when the cache fills, so this bounds memory without failing a match.
    pub cache_capacity: usize,
    /// Longest resolved value a regex is run against, in bytes. Over it, both
    /// `=~` and `!~` do not match, so the matcher's set does not match.
    /// `None` runs every regex whatever the length.
    pub max_subject_bytes: Option<usize>,
}

impl RegexLimits {
    /// The `regex` crate defaults, used for operator-owned config.
    pub const DEFAULT: RegexLimits = RegexLimits {
        size_limit: 10 * (1 << 20),
        cache_capacity: 2 * (1 << 20),
        max_subject_bytes: None,
    };
}

/// A compiled matcher.
#[derive(Debug, Clone)]
pub struct Matcher {
    selector: Selector,
    op: MatchOp,
    value: String,
    regex: Option<Regex>,
    max_subject_bytes: Option<usize>,
}

impl Matcher {
    /// Compile a matcher from its spec with the default regex limits.
    pub fn compile(spec: &MatcherSpec) -> Result<Self, MatcherError> {
        Self::compile_limited(spec, &RegexLimits::DEFAULT)
    }

    /// Compile a matcher from its spec, refusing a regex over `limits`.
    pub fn compile_limited(spec: &MatcherSpec, limits: &RegexLimits) -> Result<Self, MatcherError> {
        let selector = Selector::parse(&spec.selector).map_err(MatcherError::Selector)?;
        let regex = match spec.op {
            MatchOp::ReMatch | MatchOp::ReNotMatch => Some(anchored_regex(&spec.value, limits)?),
            MatchOp::Eq | MatchOp::Ne => None,
        };
        Ok(Matcher {
            selector,
            op: spec.op,
            value: spec.value.clone(),
            regex,
            max_subject_bytes: limits.max_subject_bytes,
        })
    }

    /// Heap bytes held by the compiled regex, or 0 for `=` and `!=`.
    pub fn regex_bytes(&self) -> usize {
        self.regex.as_ref().map_or(0, Regex::memory_usage)
    }

    /// Recover the spec form for serialization (the GET views).
    pub fn to_spec(&self) -> MatcherSpec {
        MatcherSpec {
            selector: self.selector.as_str(),
            op: self.op,
            value: self.value.clone(),
        }
    }

    /// True when this matcher matches the result.
    #[cfg(test)]
    fn matches(&self, result: &EvaluationResult) -> bool {
        self.matches_in(&mut Resolved::new(result))
    }

    /// True when this matcher matches the result `resolved` belongs to.
    fn matches_in<'s>(&'s self, resolved: &mut Resolved<'s, '_>) -> bool {
        let text = match resolved.text(&self.selector) {
            Text::Value(text) => text.as_ref(),
            Text::Absent => "",
            Text::Unenriched => return false,
        };
        let Some(regex) = &self.regex else {
            return match self.op {
                MatchOp::Ne => text != self.value,
                _ => text == self.value,
            };
        };
        if self.max_subject_bytes.is_some_and(|max| text.len() > max) {
            return false;
        }
        let found = regex.is_match(text);
        #[cfg(test)]
        {
            resolved.regex_searches += 1;
        }
        match self.op {
            MatchOp::ReNotMatch => !found,
            _ => found,
        }
    }

    /// Evaluation rank: `=` rejects most results for the least work, then
    /// `!=`, then the regexes.
    fn rank(&self) -> u8 {
        match self.op {
            MatchOp::Eq => 0,
            MatchOp::Ne => 1,
            MatchOp::ReMatch | MatchOp::ReNotMatch => 2,
        }
    }
}

/// What a selector resolves to, as the text matchers compare.
enum Text<'r> {
    /// A string value as itself, any other value as its JSON text.
    Value(Cow<'r, str>),
    /// The selector resolved to nothing; matchers compare `""`.
    Absent,
    /// The selector reads the field of an enricher that was skipped or shed
    /// for the result; no matcher matches it.
    Unenriched,
}

/// The selector values of one result, each resolved once into the text
/// matchers compare and shared by every matcher evaluated against it.
pub(crate) struct Resolved<'s, 'r> {
    result: &'r EvaluationResult,
    /// The enrichers behind each `inject_field` path, when values that were
    /// not computed are to be told apart.
    fields: Option<&'s HashMap<Vec<String>, Vec<String>>>,
    texts: HashMap<&'s Selector, Text<'r>>,
    unenriched: bool,
    #[cfg(test)]
    pub(crate) resolutions: usize,
    #[cfg(test)]
    pub(crate) regex_searches: usize,
}

impl<'s, 'r> Resolved<'s, 'r> {
    /// A cache that reads every value as written, so a value that was not
    /// computed matches like any other.
    pub(crate) fn new(result: &'r EvaluationResult) -> Self {
        Resolved {
            result,
            fields: None,
            texts: HashMap::new(),
            unenriched: false,
            #[cfg(test)]
            resolutions: 0,
            #[cfg(test)]
            regex_searches: 0,
        }
    }

    /// A cache in which a selector that reads the field of an enricher the
    /// result's `enrichment_status` lists matches nothing. `fields` maps each
    /// `inject_field` path to the ids of the enrichers that write it.
    pub(crate) fn checked(
        result: &'r EvaluationResult,
        fields: &'s HashMap<Vec<String>, Vec<String>>,
    ) -> Self {
        Resolved {
            fields: Some(fields),
            ..Resolved::new(result)
        }
    }

    /// The result this cache resolves against.
    pub(crate) fn result(&self) -> &'r EvaluationResult {
        self.result
    }

    /// Whether a matcher read a selector that was not computed.
    pub(crate) fn read_unenriched(&self) -> bool {
        self.unenriched
    }

    /// What `selector` resolves to.
    fn text(&mut self, selector: &'s Selector) -> &Text<'r> {
        let result = self.result;
        let fields = self.fields;
        #[cfg(test)]
        let resolutions = &mut self.resolutions;
        let text = self.texts.entry(selector).or_insert_with(|| {
            #[cfg(test)]
            {
                *resolutions += 1;
            }
            if fields.is_some_and(|fields| selector.is_unenriched(result, fields)) {
                return Text::Unenriched;
            }
            match selector.resolve_text(result) {
                Some(text) => Text::Value(text),
                None => Text::Absent,
            }
        });
        self.unenriched |= matches!(text, Text::Unenriched);
        text
    }
}

/// Compile `value` as a full-match regex, like Alertmanager, so `=~ "foo"`
/// matches only `foo`.
fn anchored_regex(value: &str, limits: &RegexLimits) -> Result<Regex, MatcherError> {
    let invalid = |message: String| MatcherError::Regex {
        value: value.to_string(),
        message,
    };
    // Parsed on its own first: a value such as `x)|(.*` is not a regex by
    // itself, and wrapped it would close the anchoring group and match
    // anything.
    regex_syntax::ast::parse::Parser::new()
        .parse(value)
        .map_err(|e| invalid(e.to_string()))?;
    let config = Regex::config()
        .match_kind(MatchKind::LeftmostFirst)
        .utf8_empty(true)
        .nfa_size_limit(Some(limits.size_limit))
        .hybrid_cache_capacity(limits.cache_capacity);
    Regex::builder()
        .configure(config)
        .syntax(regex_automata::util::syntax::Config::new().utf8(true))
        .build(&format!("^(?:{value})$"))
        .map_err(|e| match e.size_limit() {
            Some(limit) => invalid(format!(
                "the compiled regex exceeds the {limit}-byte size limit"
            )),
            None => invalid(e.to_string()),
        })
}

/// A conjunction of matchers. Empty sets match nothing (a silence with no
/// matchers is rejected at build time, so this only guards against misuse).
#[derive(Debug, Clone, Default)]
pub struct MatcherSet {
    matchers: Vec<Matcher>,
    /// Indices into `matchers` in evaluation order.
    order: Vec<usize>,
}

impl MatcherSet {
    /// Compile a matcher set from specs. Errors name the offending matcher.
    pub fn compile(specs: &[MatcherSpec]) -> Result<Self, MatcherError> {
        Self::compile_limited(specs, &RegexLimits::DEFAULT)
    }

    /// Compile a matcher set, refusing any regex over `limits`.
    pub fn compile_limited(
        specs: &[MatcherSpec],
        limits: &RegexLimits,
    ) -> Result<Self, MatcherError> {
        let matchers = specs
            .iter()
            .map(|spec| Matcher::compile_limited(spec, limits))
            .collect::<Result<Vec<_>, _>>()?;
        let mut order: Vec<usize> = (0..matchers.len()).collect();
        order.sort_by_key(|&i| matchers[i].rank());
        Ok(MatcherSet { matchers, order })
    }

    /// Heap bytes held by the set's compiled regexes.
    pub fn regex_bytes(&self) -> usize {
        self.matchers.iter().map(Matcher::regex_bytes).sum()
    }

    /// Number of `=~` and `!~` matchers.
    pub fn regex_count(&self) -> usize {
        self.matchers.iter().filter(|m| m.regex.is_some()).count()
    }

    /// True when the set is empty.
    pub fn is_empty(&self) -> bool {
        self.matchers.is_empty()
    }

    /// True when every matcher matches the result (AND). An empty set never
    /// matches, so it cannot accidentally mute everything.
    pub fn matches(&self, result: &EvaluationResult) -> bool {
        self.matches_in(&mut Resolved::new(result))
    }

    /// [`matches`](Self::matches) against the result `resolved` belongs to,
    /// reusing the selector values already resolved for it.
    pub(crate) fn matches_in<'s>(&'s self, resolved: &mut Resolved<'s, '_>) -> bool {
        !self.matchers.is_empty()
            && self
                .order
                .iter()
                .all(|&i| self.matchers[i].matches_in(resolved))
    }

    /// The spec form of every matcher, for serialization.
    pub fn to_specs(&self) -> Vec<MatcherSpec> {
        self.matchers.iter().map(Matcher::to_spec).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::{DetectionBody, EvaluationResult, FieldMatch, ResultBody, RuleHeader};
    use rsigma_parser::Level;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn detection(ip: &str, level: Level) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "t".to_string(),
                rule_id: Some("rule-1".to_string()),
                tenant_id: None,
                level: Some(level),
                tags: vec![],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec![],
                matched_fields: vec![FieldMatch::new("SourceIp", serde_json::json!(ip))],
                event: None,
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    fn spec(selector: &str, op: MatchOp, value: &str) -> MatcherSpec {
        MatcherSpec {
            selector: selector.to_string(),
            op,
            value: value.to_string(),
        }
    }

    #[test]
    fn eq_and_ne() {
        let m = Matcher::compile(&spec("match.SourceIp", MatchOp::Eq, "10.0.0.1")).unwrap();
        assert!(m.matches(&detection("10.0.0.1", Level::High)));
        assert!(!m.matches(&detection("10.0.0.2", Level::High)));
        let n = Matcher::compile(&spec("match.SourceIp", MatchOp::Ne, "10.0.0.1")).unwrap();
        assert!(!n.matches(&detection("10.0.0.1", Level::High)));
        assert!(n.matches(&detection("10.0.0.2", Level::High)));
    }

    #[test]
    fn regex_is_anchored() {
        let m =
            Matcher::compile(&spec("match.SourceIp", MatchOp::ReMatch, r"10\.0\.0\.\d+")).unwrap();
        assert!(m.matches(&detection("10.0.0.5", Level::High)));
        // Anchored: a partial match on a longer string does not match.
        assert!(!m.matches(&detection("10.0.0.5x", Level::High)));
    }

    #[test]
    fn set_ands_matchers() {
        let set = MatcherSet::compile(&[
            spec("match.SourceIp", MatchOp::Eq, "10.0.0.1"),
            spec("level", MatchOp::Eq, "high"),
        ])
        .unwrap();
        assert!(set.matches(&detection("10.0.0.1", Level::High)));
        assert!(!set.matches(&detection("10.0.0.1", Level::Low)));
        assert!(!set.matches(&detection("10.0.0.2", Level::High)));
    }

    #[test]
    fn empty_set_never_matches() {
        let set = MatcherSet::default();
        assert!(!set.matches(&detection("10.0.0.1", Level::High)));
    }

    #[test]
    fn bad_regex_is_rejected() {
        let err = Matcher::compile(&spec("rule", MatchOp::ReMatch, "(")).unwrap_err();
        assert!(matches!(err, MatcherError::Regex { .. }));
    }

    #[test]
    fn a_value_cannot_close_the_anchoring_group() {
        for value in [r"x)|(.*", r".*)|(?:x", "a)"] {
            let err = Matcher::compile(&spec("match.SourceIp", MatchOp::ReMatch, value))
                .expect_err(value);
            assert!(matches!(err, MatcherError::Regex { .. }), "{value}");
        }
    }

    #[test]
    fn a_regex_over_the_size_limit_is_refused() {
        let limits = RegexLimits {
            size_limit: 64 * 1024,
            cache_capacity: 64 * 1024,
            max_subject_bytes: None,
        };
        let big = spec("rule", MatchOp::ReMatch, "a{5000}");
        let err = Matcher::compile_limited(&big, &limits).unwrap_err();
        assert!(err.to_string().contains("size limit"), "{err}");
        // The same regex fits the default limits.
        assert!(Matcher::compile(&big).is_ok());
    }

    #[test]
    fn regex_bytes_counts_only_regex_matchers() {
        let set = MatcherSet::compile(&[
            spec("match.SourceIp", MatchOp::Eq, "10.0.0.1"),
            spec("rule", MatchOp::ReMatch, "r-.*"),
        ])
        .unwrap();
        let eq_only = MatcherSet::compile(&[spec("rule", MatchOp::Eq, "r")]).unwrap();
        assert_eq!(eq_only.regex_bytes(), 0);
        assert!(set.regex_bytes() > 0);
    }

    #[test]
    fn equality_matchers_run_before_regexes_and_specs_keep_their_order() {
        let specs = [
            spec("match.SourceIp", MatchOp::ReMatch, r"10\..*"),
            spec("match.SourceIp", MatchOp::Ne, "10.0.0.1"),
            spec("rule", MatchOp::Eq, "other"),
        ];
        let set = MatcherSet::compile(&specs).unwrap();
        let result = detection("10.0.0.1", Level::High);
        let mut resolved = Resolved::new(&result);
        assert!(!set.matches_in(&mut resolved));
        assert_eq!(
            (resolved.resolutions, resolved.regex_searches),
            (1, 0),
            "the false `=` matcher stops the set before the others run"
        );
        let order: Vec<MatchOp> = set.to_specs().iter().map(|m| m.op).collect();
        assert_eq!(order, [MatchOp::ReMatch, MatchOp::Ne, MatchOp::Eq]);
    }
}
