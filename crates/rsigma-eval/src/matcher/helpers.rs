use std::borrow::Cow;
use std::cmp::Ordering;
use std::net::IpAddr;

use chrono::{Datelike, Timelike};
use ipnet::IpNet;
use rsigma_ir::NumericLiteral;

use super::{ExpandPart, TimePart};
use crate::event::EventValue;
use crate::timestamp::{normalize_epoch, parse_timestamp_str};

/// Lowercase a `&str` with minimal allocation, falling back to full Unicode case
/// folding only when the input contains non-ASCII bytes.
///
/// Three-tier fast path:
/// 1. Pure ASCII with no uppercase letters: returns `Cow::Borrowed(s)` (zero allocation).
/// 2. Pure ASCII with some uppercase: allocates once and folds via `make_ascii_lowercase`.
/// 3. Contains non-ASCII: falls through to `s.to_lowercase()` (full Unicode).
///
/// **Correctness note**: the first branch must require BOTH `s.is_ascii()` AND
/// no ASCII-uppercase bytes. A naive `s.bytes().all(|b| !b.is_ascii_uppercase())`
/// alone returns `true` for non-ASCII input (whose continuation bytes are not
/// in `0x41..=0x5A`), which would silently skip Unicode case folding.
pub fn ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.is_ascii() && s.bytes().all(|b| !b.is_ascii_uppercase()) {
        return Cow::Borrowed(s);
    }
    if s.is_ascii() {
        let mut buf = s.to_owned();
        buf.make_ascii_lowercase();
        return Cow::Owned(buf);
    }
    Cow::Owned(s.to_lowercase())
}

/// Try to extract a string representation from an [`EventValue`] and apply a predicate.
///
/// Handles `Str` directly and coerces numbers/bools to string for comparison.
pub(super) fn match_str_value(value: &EventValue, pred: impl Fn(&str) -> bool) -> bool {
    match_str_value_ref(value, &pred)
}

fn match_str_value_ref(value: &EventValue, pred: &dyn Fn(&str) -> bool) -> bool {
    match value {
        EventValue::Str(s) => pred(s),
        EventValue::Int(n) => pred(&n.to_string()),
        EventValue::Float(f) => pred(&f.to_string()),
        EventValue::Bool(b) => pred(if *b { "true" } else { "false" }),
        EventValue::Array(arr) => arr.iter().any(|v| match_str_value_ref(v, pred)),
        _ => false,
    }
}

/// Comparison operator of a numeric matcher.
#[derive(Debug, Clone, Copy)]
pub(super) enum NumericOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

impl NumericOp {
    fn holds(self, ord: Ordering) -> bool {
        match self {
            Self::Eq => ord == Ordering::Equal,
            Self::Gt => ord == Ordering::Greater,
            Self::Gte => ord != Ordering::Less,
            Self::Lt => ord == Ordering::Less,
            Self::Lte => ord != Ordering::Greater,
        }
    }

    fn holds_f64(self, v: f64, n: f64) -> bool {
        match self {
            Self::Eq => (v - n).abs() < f64::EPSILON,
            Self::Gt => v > n,
            Self::Gte => v >= n,
            Self::Lt => v < n,
            Self::Lte => v <= n,
        }
    }
}

/// Compare a numeric value against a literal.
///
/// Handles numeric values directly and tries to parse strings as numbers. An
/// integer literal compares exactly against integers and floats alike.
pub(super) fn match_numeric_value(value: &EventValue, op: NumericOp, lit: NumericLiteral) -> bool {
    let v = match value {
        EventValue::Int(n) => NumericLiteral::Integer(*n),
        EventValue::Float(f) => NumericLiteral::Float(*f),
        EventValue::Str(s) => match NumericLiteral::parse(s) {
            Some(v) => v,
            None => return false,
        },
        EventValue::Array(arr) => return arr.iter().any(|v| match_numeric_value(v, op, lit)),
        _ => return false,
    };
    match (v, lit) {
        (_, NumericLiteral::Float(n)) => op.holds_f64(v.as_f64(), n),
        (NumericLiteral::Integer(v), NumericLiteral::Integer(n)) => op.holds(v.cmp(&n)),
        (NumericLiteral::Float(v), NumericLiteral::Integer(n)) => {
            cmp_f64_i64(v, n).is_some_and(|ord| op.holds(ord))
        }
    }
}

/// Exact ordering of a float against an integer, `None` for NaN.
fn cmp_f64_i64(f: f64, n: i64) -> Option<Ordering> {
    // 2^63 is exact as an f64 and exceeds every i64.
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if f.is_nan() {
        return None;
    }
    if f >= TWO_POW_63 {
        return Some(Ordering::Greater);
    }
    if f < -TWO_POW_63 {
        return Some(Ordering::Less);
    }
    let floor = f.floor();
    Some(match (floor as i64).cmp(&n) {
        Ordering::Equal if f != floor => Ordering::Greater,
        ord => ord,
    })
}

/// Convert a [`SigmaString`](rsigma_parser::SigmaString) to a regex pattern string.
///
/// Wildcards are converted: `*` → `.*`, `?` → `.`, and both match newlines.
/// Plain text is regex-escaped and the pattern is anchored at both ends.
pub fn sigma_string_to_regex(
    parts: &[rsigma_parser::value::StringPart],
    case_insensitive: bool,
) -> String {
    use rsigma_parser::value::{SpecialChar, StringPart};

    let mut pattern = String::from(if case_insensitive { "(?is)" } else { "(?s)" });
    pattern.push('^');
    for part in parts {
        match part {
            StringPart::Plain(text) => {
                pattern.push_str(&regex::escape(text));
            }
            StringPart::Special(SpecialChar::WildcardMulti) => {
                pattern.push_str(".*");
            }
            StringPart::Special(SpecialChar::WildcardSingle) => {
                pattern.push('.');
            }
        }
    }
    pattern.push('$');
    pattern
}

/// Parse the raw source text of an expand template, like
/// `C:\Users\\%user%\AppData`, into parts.
///
/// A backslash escapes `*`, `?`, `%`, and itself, so `\%` is a plain percent
/// and `\\%user%` is a backslash followed by a placeholder. A placeholder
/// name is non-empty and has no `*`, `?`, or backslash.
pub fn parse_expand_template(s: &str) -> Vec<ExpandPart> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some(&(_, next @ ('*' | '?' | '%' | '\\'))) => {
                    literal.push(next);
                    chars.next();
                }
                _ => literal.push('\\'),
            },
            '%' => {
                let rest = &s[i + 1..];
                match rest.find(['%', '*', '?', '\\']) {
                    Some(len) if len > 0 && rest[len..].starts_with('%') => {
                        if !literal.is_empty() {
                            parts.push(ExpandPart::Literal(std::mem::take(&mut literal)));
                        }
                        parts.push(ExpandPart::Placeholder(rest[..len].to_string()));
                        for _ in rest[..=len].chars() {
                            chars.next();
                        }
                    }
                    _ => literal.push('%'),
                }
            }
            _ => literal.push(c),
        }
    }
    if !literal.is_empty() {
        parts.push(ExpandPart::Literal(literal));
    }
    parts
}

/// Extract a time component from an [`EventValue`] (timestamp string or number).
pub(super) fn extract_timestamp_part(value: &EventValue, part: TimePart) -> Option<i64> {
    let dt = match value {
        EventValue::Str(s) => parse_timestamp_str(s)?,
        EventValue::Int(n) => chrono::DateTime::from_timestamp(normalize_epoch(*n), 0)?,
        EventValue::Float(f) => chrono::DateTime::from_timestamp(normalize_epoch(*f as i64), 0)?,
        _ => return None,
    };
    Some(extract_part_from_datetime(&dt, part))
}

/// Extract a specific time component from a UTC DateTime.
fn extract_part_from_datetime(dt: &chrono::DateTime<chrono::Utc>, part: TimePart) -> i64 {
    match part {
        TimePart::Minute => dt.minute() as i64,
        TimePart::Hour => dt.hour() as i64,
        TimePart::Day => dt.day() as i64,
        TimePart::Week => dt.iso_week().week() as i64,
        TimePart::Month => dt.month() as i64,
        TimePart::Year => dt.year() as i64,
    }
}

/// CIDR network match helper for IP addresses.
pub(super) fn match_cidr(value: &EventValue, net: &IpNet) -> bool {
    match_str_value(value, |s| {
        s.parse::<IpAddr>().is_ok_and(|ip| net.contains(&ip))
    })
}

// =============================================================================
// Property-based tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_against_integer_ordering_is_exact() {
        use Ordering::*;
        // 2^53 + 1 rounds to 2^53 as an f64.
        assert_eq!(
            cmp_f64_i64(9007199254740992.0, 9007199254740993),
            Some(Less)
        );
        assert_eq!(
            cmp_f64_i64(9007199254740994.0, 9007199254740993),
            Some(Greater)
        );
        assert_eq!(
            cmp_f64_i64(9007199254740992.0, 9007199254740992),
            Some(Equal)
        );
        assert_eq!(cmp_f64_i64(-1.5, -2), Some(Greater));
        assert_eq!(cmp_f64_i64(-1.5, -1), Some(Less));
        assert_eq!(cmp_f64_i64(2.5, 2), Some(Greater));
        assert_eq!(cmp_f64_i64(i64::MAX as f64, i64::MAX), Some(Greater));
        assert_eq!(cmp_f64_i64(i64::MIN as f64, i64::MIN), Some(Equal));
        assert_eq!(cmp_f64_i64(f64::INFINITY, i64::MAX), Some(Greater));
        assert_eq!(cmp_f64_i64(f64::NEG_INFINITY, i64::MIN), Some(Less));
        assert_eq!(cmp_f64_i64(f64::NAN, 0), None);
    }
}

#[cfg(test)]
mod proptests {
    use super::super::CompiledMatcher;
    use super::*;
    use crate::event::{EventValue, JsonEvent};
    use proptest::prelude::*;
    use rsigma_parser::value::{SpecialChar, StringPart};
    use serde_json::json;

    fn arb_string_parts() -> impl Strategy<Value = Vec<StringPart>> {
        prop::collection::vec(
            prop_oneof![
                "[[:print:]]{0,20}".prop_map(StringPart::Plain),
                Just(StringPart::Special(SpecialChar::WildcardMulti)),
                Just(StringPart::Special(SpecialChar::WildcardSingle)),
            ],
            0..8,
        )
    }

    proptest! {
        #[test]
        fn expand_template_and_parser_agree_on_placeholders(s in "[ab%\\\\*?é]{0,16}") {
            let ours: Vec<String> = parse_expand_template(&s)
                .into_iter()
                .filter_map(|part| match part {
                    ExpandPart::Placeholder(name) => Some(name),
                    ExpandPart::Literal(_) => None,
                })
                .collect();
            let parser: Vec<&str> = rsigma_parser::value::expand_placeholder_names(&s);
            prop_assert_eq!(ours, parser, "{:?}", s);
        }
    }

    proptest! {
        #[test]
        fn wildcard_regex_always_valid(parts in arb_string_parts(), ci in any::<bool>()) {
            let pattern = sigma_string_to_regex(&parts, ci);
            prop_assert!(regex::Regex::new(&pattern).is_ok(),
                "sigma_string_to_regex produced invalid regex: {}", pattern);
        }
    }

    proptest! {
        #[test]
        fn plain_text_matches_itself(text in "[[:print:]]{1,30}") {
            let parts = vec![StringPart::Plain(text.clone())];
            let pattern = sigma_string_to_regex(&parts, false);
            let re = regex::Regex::new(&pattern).unwrap();
            prop_assert!(re.is_match(&text),
                "plain text should match itself: text={:?}, pattern={}", text, pattern);
        }
    }

    proptest! {
        #[test]
        fn plain_text_rejects_different_string(
            text in "[a-zA-Z0-9]{1,10}",
            other in "[a-zA-Z0-9]{1,10}",
        ) {
            prop_assume!(text != other);
            let parts = vec![StringPart::Plain(text.clone())];
            let pattern = sigma_string_to_regex(&parts, false);
            let re = regex::Regex::new(&pattern).unwrap();
            prop_assert!(!re.is_match(&other),
                "plain {:?} should not match {:?}", text, other);
        }
    }

    proptest! {
        #[test]
        fn exact_ci_symmetric(s in "[[:alpha:]]{1,20}") {
            let m = CompiledMatcher::Exact {
                value: s.to_lowercase(),
                case_insensitive: true,
            };
            let e = json!({});
            let event = JsonEvent::borrow(&e);
            let upper = EventValue::Str(s.to_uppercase().into());
            let lower = EventValue::Str(s.to_lowercase().into());
            prop_assert!(m.matches(&upper, &event),
                "CI exact should match uppercase: {:?}", s.to_uppercase());
            prop_assert!(m.matches(&lower, &event),
                "CI exact should match lowercase: {:?}", s.to_lowercase());
        }
    }

    proptest! {
        #[test]
        fn contains_agrees_with_stdlib(
            haystack in "[[:print:]]{0,30}",
            needle in "[[:print:]]{1,10}",
        ) {
            let expected = haystack.contains(&needle);
            let m = CompiledMatcher::Contains {
                value: needle.clone(),
                case_insensitive: false,
            };
            let e = json!({});
            let event = JsonEvent::borrow(&e);
            let val = EventValue::Str(haystack.clone().into());
            prop_assert_eq!(m.matches(&val, &event), expected,
                "Contains({:?}) on {:?}", needle, haystack);
        }
    }

    proptest! {
        #[test]
        fn startswith_agrees_with_stdlib(
            haystack in "[[:print:]]{0,30}",
            prefix in "[[:print:]]{1,10}",
        ) {
            let expected = haystack.starts_with(&prefix);
            let m = CompiledMatcher::StartsWith {
                value: prefix.clone(),
                case_insensitive: false,
            };
            let e = json!({});
            let event = JsonEvent::borrow(&e);
            let val = EventValue::Str(haystack.clone().into());
            prop_assert_eq!(m.matches(&val, &event), expected,
                "StartsWith({:?}) on {:?}", prefix, haystack);
        }
    }

    proptest! {
        #[test]
        fn endswith_agrees_with_stdlib(
            haystack in "[[:print:]]{0,30}",
            suffix in "[[:print:]]{1,10}",
        ) {
            let expected = haystack.ends_with(&suffix);
            let m = CompiledMatcher::EndsWith {
                value: suffix.clone(),
                case_insensitive: false,
            };
            let e = json!({});
            let event = JsonEvent::borrow(&e);
            let val = EventValue::Str(haystack.clone().into());
            prop_assert_eq!(m.matches(&val, &event), expected,
                "EndsWith({:?}) on {:?}", suffix, haystack);
        }
    }

    proptest! {
        #[test]
        fn ci_contains_agrees_with_lowercased(
            haystack in "[[:alpha:]]{0,20}",
            needle in "[[:alpha:]]{1,8}",
        ) {
            let expected = haystack.to_lowercase().contains(&needle.to_lowercase());
            let m = CompiledMatcher::Contains {
                value: needle.to_lowercase(),
                case_insensitive: true,
            };
            let e = json!({});
            let event = JsonEvent::borrow(&e);
            let val = EventValue::Str(haystack.clone().into());
            prop_assert_eq!(m.matches(&val, &event), expected,
                "CI Contains({:?}) on {:?}", needle, haystack);
        }

        #[test]
        fn ci_startswith_agrees_with_lowercased(
            haystack in "[[:alpha:]]{0,20}",
            prefix in "[[:alpha:]]{1,8}",
        ) {
            let expected = haystack.to_lowercase().starts_with(&prefix.to_lowercase());
            let m = CompiledMatcher::StartsWith {
                value: prefix.to_lowercase(),
                case_insensitive: true,
            };
            let e = json!({});
            let event = JsonEvent::borrow(&e);
            let val = EventValue::Str(haystack.clone().into());
            prop_assert_eq!(m.matches(&val, &event), expected,
                "CI StartsWith({:?}) on {:?}", prefix, haystack);
        }

        #[test]
        fn ci_endswith_agrees_with_lowercased(
            haystack in "[[:alpha:]]{0,20}",
            suffix in "[[:alpha:]]{1,8}",
        ) {
            let expected = haystack.to_lowercase().ends_with(&suffix.to_lowercase());
            let m = CompiledMatcher::EndsWith {
                value: suffix.to_lowercase(),
                case_insensitive: true,
            };
            let e = json!({});
            let event = JsonEvent::borrow(&e);
            let val = EventValue::Str(haystack.clone().into());
            prop_assert_eq!(m.matches(&val, &event), expected,
                "CI EndsWith({:?}) on {:?}", suffix, haystack);
        }
    }

    proptest! {
        #[test]
        fn wildcard_star_matches_anything(s in "[[:print:]]{0,30}") {
            let parts = vec![StringPart::Special(SpecialChar::WildcardMulti)];
            let pattern = sigma_string_to_regex(&parts, false);
            let re = regex::Regex::new(&pattern).unwrap();
            prop_assert!(re.is_match(&s), "* should match any string: {:?}", s);
        }

        #[test]
        fn wildcard_question_matches_single_char(c in proptest::char::range('!', '~')) {
            let parts = vec![StringPart::Special(SpecialChar::WildcardSingle)];
            let pattern = sigma_string_to_regex(&parts, false);
            let re = regex::Regex::new(&pattern).unwrap();
            let s = c.to_string();
            prop_assert!(re.is_match(&s), "? should match single char: {:?}", s);
        }
    }

    // =========================================================================
    // ascii_lowercase_cow correctness
    // =========================================================================

    proptest! {
        #[test]
        fn ascii_lowercase_cow_correct(s in ".{0,40}") {
            let expected = s.to_lowercase();
            let cow = ascii_lowercase_cow(&s);
            prop_assert_eq!(
                cow.as_ref(),
                expected.as_str(),
                "ascii_lowercase_cow disagrees with std to_lowercase on {:?}",
                s
            );
        }

        #[test]
        fn ascii_lowercase_cow_borrows_when_already_lower_ascii(s in "[a-z0-9 _.,/-]{0,40}") {
            let cow = ascii_lowercase_cow(&s);
            // Pure ASCII with no uppercase must hit the zero-alloc branch.
            prop_assert!(matches!(cow, std::borrow::Cow::Borrowed(_)));
        }
    }

    #[test]
    fn ascii_lowercase_cow_handles_unicode_uppercase() {
        // Regression: a non-ASCII string with no ASCII-uppercase bytes must NOT
        // be returned as Borrowed without lowercasing the non-ASCII chars.
        let inputs = ["Ärzte", "ΣΊΓΜΑ", "Über", "España", "ÉCOLE"];
        for input in inputs {
            let cow = ascii_lowercase_cow(input);
            assert_eq!(
                cow.as_ref(),
                input.to_lowercase(),
                "ascii_lowercase_cow failed Unicode lowering for {input:?}"
            );
        }
    }

    // =========================================================================
    // AhoCorasickSet equivalence with AnyOf(Contains)
    // =========================================================================

    proptest! {
        #[test]
        fn ac_agrees_with_anyof_contains(
            needles in prop::collection::vec("[a-z0-9._/]{1,12}", 8..=20),
            haystack in "[[:print:]]{0,80}",
        ) {
            // Build both forms from the same needles. They MUST produce identical
            // results on every haystack.
            let ci_contains: Vec<CompiledMatcher> = needles.iter().map(|n| {
                CompiledMatcher::Contains {
                    value: n.to_lowercase(),
                    case_insensitive: true,
                }
            }).collect();

            let unoptimized = CompiledMatcher::AnyOf(ci_contains.clone());
            let optimized = crate::compiler::optimize_any_of_for_test(ci_contains);

            let event_json = json!({});
            let event = JsonEvent::borrow(&event_json);
            let value = EventValue::Str(haystack.clone().into());

            prop_assert_eq!(
                optimized.matches(&value, &event),
                unoptimized.matches(&value, &event),
                "AC vs AnyOf(Contains) disagree on haystack {:?}", haystack
            );
        }
    }
}
