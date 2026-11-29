//! Any-element matching through SQL/JSON path predicates.
//!
//! A correlated subquery makes a plan parallel-restricted, so a matcher with
//! an exact path predicate tests a field's non-string values through
//! `jsonb_path_exists` instead, which is parallel-safe. Lax mode follows
//! arrays and never enters objects, as the evaluator does: each `[*]` steps
//! one array level down, and the filter unwraps one more level for the item
//! and another for a comparison. Strict `.**` reaches every depth but also
//! enters objects, so it applies only to a value that holds no object.
//!
//! A string matches through `like_regex`, with each letter of a
//! case-insensitive pattern written as the class of the characters that
//! lowercase to the same character, which is how `ILIKE` compares under a
//! libc collation. A boolean matches when the evaluator's text for it
//! matches, decided here. A matcher that can match a number's text has no
//! path predicate, since a path cannot print a number the way the evaluator
//! does; nor do regexes, numeric comparisons, and IPv6 networks.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use regex::Regex;
use rsigma_ir::{IrPattern, IrPatternPart, IrStrOp};

use super::string_literal;
use super::values::ValueMatcher;

/// Array levels the lax path follows: rsigma reads JSON nested at most 128
/// containers deep, the event object included, and the filter adds two.
const LAX_ARRAY_STEPS: usize = 126;

/// The largest magnitude below 1 that `f64` parsing rounds to 1, and the
/// smallest above it: 1 - 2^-54 and 1 + 2^-53, ties to even.
const ONE_LOW: &str = "0.999999999999999944488848768742172978818416595458984375";
const ONE_HIGH: &str = "1.00000000000000011102230246251565404236316680908203125";

/// 2^-1075, half the smallest subnormal `f64`: the largest magnitude that
/// `f64` parsing rounds to zero, ties to even.
const ZERO_BOUND: &str = "2.4703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125E-324";

/// The longest alternation in one `like_regex`, which PostgreSQL refuses as
/// too complex somewhere past 90 KiB of alternatives.
const MAX_REGEX_BYTES: usize = 32 * 1024;

/// An IPv4 octet in decimal without leading zeros, as Rust parses one.
const OCTET: &str = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";

/// Whether `matchers` (any of them) match a non-string value of `x`,
/// through a path predicate. `None` when one of them has none.
pub(super) fn any_element(x: &str, matchers: &[ValueMatcher<'_>]) -> Option<String> {
    let filter = element_filter(matchers)?;
    let lax = format!("lax ${} ? ({filter})", "[*]".repeat(LAX_ARRAY_STEPS));
    let strict = format!("strict $.** ? ({filter})");
    Some(format!(
        "(CASE WHEN jsonb_path_exists({x}, 'strict $.** ? (@.type() == \"object\")') \
         THEN jsonb_path_exists({x}, {}) ELSE jsonb_path_exists({x}, {}) END)",
        string_literal(&lax),
        string_literal(&strict)
    ))
}

/// The filter on one scalar `@` that holds when any of `matchers` matches it.
fn element_filter(matchers: &[ValueMatcher<'_>]) -> Option<String> {
    let mut regexes = Vec::new();
    let mut preds = Vec::new();
    let mut push = |p: String| {
        if !preds.contains(&p) {
            preds.push(p);
        }
    };
    for m in matchers {
        match m {
            ValueMatcher::Str {
                op,
                pattern,
                case_insensitive,
            } => {
                let re = str_regex(*op, pattern, *case_insensitive);
                let matches = Regex::new(&format!("(?s){re}")).ok()?;
                // The evaluator prints a number in digits, `.`, and `-`, or
                // as `inf`, `-inf`, or `NaN`.
                let numeric =
                    literal_chars(pattern).all(|c| c.is_ascii_digit() || c == '.' || c == '-');
                if numeric || ["inf", "-inf", "NaN"].iter().any(|w| matches.is_match(w)) {
                    return None;
                }
                for word in ["true", "false"] {
                    if matches.is_match(word) {
                        push(format!("@ == {word}"));
                    }
                }
                regexes.push(re);
            }
            ValueMatcher::Cidr(net) => regexes.push(ipv4_regex(net)?),
            ValueMatcher::Bool(b) => {
                push(format!("@ == {b}"));
                let words: &[&str] = if *b {
                    &["true", "1", "yes"]
                } else {
                    &["false", "0", "no"]
                };
                let words: Vec<String> = words.iter().map(|w| letters(w, true)).collect();
                regexes.push(format!("^(?:{})$", words.join("|")));
                push(if *b {
                    format!("(@.type() == \"number\" && @ >= {ONE_LOW} && @ <= {ONE_HIGH})")
                } else {
                    format!("(@.type() == \"number\" && @ >= -{ZERO_BOUND} && @ <= {ZERO_BOUND})")
                });
            }
            ValueMatcher::Regex { .. } | ValueMatcher::Num(..) => return None,
        }
    }
    if !regexes.is_empty() {
        let mut chunks: Vec<String> = Vec::new();
        for re in regexes {
            let alternative = format!("(?:{re})");
            match chunks.last_mut() {
                Some(chunk) if chunk.len() + alternative.len() < MAX_REGEX_BYTES => {
                    chunk.push('|');
                    chunk.push_str(&alternative);
                }
                _ => chunks.push(alternative),
            }
        }
        let tests: Vec<String> = chunks
            .iter()
            .map(|c| format!("@ like_regex {} flag \"s\"", path_string(c)))
            .collect();
        let tests = if tests.len() == 1 {
            tests.join("")
        } else {
            format!("({})", tests.join(" || "))
        };
        preds.insert(0, format!("(@.type() == \"string\" && {tests})"));
    }
    Some(preds.join(" || "))
}

/// The literal characters of `pattern`.
fn literal_chars<'a>(pattern: &'a IrPattern) -> impl Iterator<Item = char> + 'a {
    pattern.parts.iter().flat_map(|p| match p {
        IrPatternPart::Literal(s) => s.chars().collect::<Vec<_>>(),
        _ => Vec::new(),
    })
}

/// A regex, valid in Rust and PostgreSQL alike, matching what `ILIKE` (or
/// `LIKE`) matches for the string matcher.
fn str_regex(op: IrStrOp, pattern: &IrPattern, case_insensitive: bool) -> String {
    let mut re = String::new();
    if matches!(op, IrStrOp::Exact | IrStrOp::StartsWith) {
        re.push('^');
    }
    for part in &pattern.parts {
        match part {
            IrPatternPart::Literal(s) => re.push_str(&letters(s, case_insensitive)),
            IrPatternPart::WildcardMulti => re.push_str(".*"),
            IrPatternPart::WildcardSingle => re.push('.'),
        }
    }
    if matches!(op, IrStrOp::Exact | IrStrOp::EndsWith) {
        re.push('$');
    }
    re
}

/// `s` as regex atoms: a metacharacter escaped, and with
/// `case_insensitive` a character with case variants as their class.
fn letters(s: &str, case_insensitive: bool) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match case_insensitive
            .then(|| case_classes().get(&simple_lower(c)))
            .flatten()
        {
            Some(class) => {
                out.push('[');
                out.extend(class);
                out.push(']');
            }
            None => {
                if "\\.+*?()|[]{}^$".contains(c) {
                    out.push('\\');
                }
                out.push(c);
            }
        }
    }
    out
}

/// The Unicode simple lowercase mapping of `c`, which PostgreSQL's `lower`
/// applies per character under a libc collation.
fn simple_lower(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}

/// The characters sharing each simple lowercase mapping, for mappings that
/// more than one character has.
fn case_classes() -> &'static HashMap<char, Vec<char>> {
    static CLASSES: OnceLock<HashMap<char, Vec<char>>> = OnceLock::new();
    CLASSES.get_or_init(|| {
        let mut classes: HashMap<char, Vec<char>> = HashMap::new();
        for c in (0..=0x10FFFF).filter_map(char::from_u32) {
            classes.entry(simple_lower(c)).or_default().push(c);
        }
        classes.retain(|_, chars| chars.len() > 1);
        classes
    })
}

/// A regex matching the IPv4 addresses of `net`, as Rust parses them.
/// `None` for an IPv6 network or a malformed one.
fn ipv4_regex(net: &str) -> Option<String> {
    let (addr, prefix) = match net.split_once('/') {
        Some((addr, prefix)) => (addr.parse::<Ipv4Addr>().ok()?, prefix.parse::<u32>().ok()?),
        None => (net.parse::<Ipv4Addr>().ok()?, 32),
    };
    let mask = u32::MAX.checked_shl(32 - prefix.min(32)).unwrap_or(0);
    if prefix > 32 || u32::from(addr) & !mask != 0 {
        return None;
    }
    let octets: Vec<String> = addr
        .octets()
        .iter()
        .enumerate()
        .map(
            |(i, &octet)| match prefix.saturating_sub(8 * i as u32).min(8) {
                8 => octet.to_string(),
                0 => OCTET.to_string(),
                fixed => {
                    let values: Vec<String> = (octet..=octet | (0xFF >> fixed))
                        .map(|v| v.to_string())
                        .collect();
                    format!("(?:{})", values.join("|"))
                }
            },
        )
        .collect();
    Some(format!("^{}$", octets.join("\\.")))
}

/// `s` as a jsonpath string literal.
fn path_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests;
