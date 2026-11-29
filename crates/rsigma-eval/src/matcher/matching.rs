use regex::RegexSet;

use super::budget;
use super::candidates::{field_ref_matches, with_resolved_template};
use super::helpers::{
    NumericOp, ascii_lowercase_cow, extract_timestamp_part, match_cidr, match_numeric_value,
    match_str_value,
};
use super::{CompiledMatcher, GroupMode};
use crate::event::{Event, EventValue};

/// Reduce a [`RegexSet`] match against `s` according to `mode`.
///
/// `Any` short-circuits via [`RegexSet::is_match`]; `All` requires every
/// pattern in the set to fire, so we materialize the matched-pattern bitset
/// and check its population against the set length.
#[inline]
fn regex_set_matches(set: &RegexSet, mode: GroupMode, s: &str) -> bool {
    match mode {
        GroupMode::Any => set.is_match(s),
        GroupMode::All => {
            let hits = set.matches(s);
            hits.iter().count() == set.len()
        }
    }
}

impl CompiledMatcher {
    /// Whether this matcher holds for a field that is absent from the event.
    ///
    /// Only `null` matches an absent field; negation inverts that, so a
    /// negated item such as `|neq` matches when the field is missing.
    pub fn matches_absent(&self) -> bool {
        match self {
            CompiledMatcher::Null => true,
            CompiledMatcher::Exists(expect) => !expect,
            CompiledMatcher::Not(inner) => !inner.matches_absent(),
            CompiledMatcher::AnyOf(matchers) => matchers.iter().any(Self::matches_absent),
            CompiledMatcher::AllOf(matchers) => matchers.iter().all(Self::matches_absent),
            _ => false,
        }
    }

    /// Check if this matcher matches an [`EventValue`] from an event.
    ///
    /// The `event` parameter is needed for `FieldRef` to access other fields.
    #[inline]
    pub fn matches(&self, value: &EventValue, event: &impl Event) -> bool {
        match self {
            // -- String matchers --
            CompiledMatcher::Exact {
                value: expected,
                case_insensitive,
            } => match_str_value(value, |s| {
                if *case_insensitive {
                    s.to_lowercase() == *expected
                } else {
                    s == expected
                }
            }),

            CompiledMatcher::Contains {
                value: needle,
                case_insensitive,
            } => match_str_value(value, |s| {
                if *case_insensitive {
                    s.to_lowercase().contains(needle.as_str())
                } else {
                    s.contains(needle.as_str())
                }
            }),

            CompiledMatcher::StartsWith {
                value: prefix,
                case_insensitive,
            } => match_str_value(value, |s| {
                if *case_insensitive {
                    s.to_lowercase().starts_with(prefix.as_str())
                } else {
                    s.starts_with(prefix.as_str())
                }
            }),

            CompiledMatcher::EndsWith {
                value: suffix,
                case_insensitive,
            } => match_str_value(value, |s| {
                if *case_insensitive {
                    s.to_lowercase().ends_with(suffix.as_str())
                } else {
                    s.ends_with(suffix.as_str())
                }
            }),

            CompiledMatcher::Regex(re) => match_str_value(value, |s| re.is_match(s)),

            CompiledMatcher::AhoCorasickSet {
                automaton,
                case_insensitive,
                ..
            } => match_str_value(value, |s| {
                if *case_insensitive {
                    automaton.is_match(ascii_lowercase_cow(s).as_ref())
                } else {
                    automaton.is_match(s)
                }
            }),

            CompiledMatcher::RegexSetMatch { set, mode } => {
                match_str_value(value, |s| regex_set_matches(set, *mode, s))
            }

            // -- Network --
            CompiledMatcher::Cidr(net) => match_cidr(value, net),

            // -- Numeric --
            CompiledMatcher::NumericEq(n) => match_numeric_value(value, NumericOp::Eq, *n),
            CompiledMatcher::NumericGt(n) => match_numeric_value(value, NumericOp::Gt, *n),
            CompiledMatcher::NumericGte(n) => match_numeric_value(value, NumericOp::Gte, *n),
            CompiledMatcher::NumericLt(n) => match_numeric_value(value, NumericOp::Lt, *n),
            CompiledMatcher::NumericLte(n) => match_numeric_value(value, NumericOp::Lte, *n),

            // -- Special --
            // A value is present even when it is null.
            CompiledMatcher::Exists(expect) => *expect,

            CompiledMatcher::FieldRef {
                field: ref_field,
                op,
                case_insensitive,
            } => event.get_field(ref_field).is_some_and(|ref_value| {
                field_ref_matches(value, &ref_value, *op, *case_insensitive)
            }),

            CompiledMatcher::Null => value.is_null(),

            CompiledMatcher::BoolEq(expected) => match value {
                EventValue::Bool(b) => b == expected,
                EventValue::Str(s) => match s.to_lowercase().as_str() {
                    "true" | "1" | "yes" => *expected,
                    "false" | "0" | "no" => !*expected,
                    _ => false,
                },
                EventValue::Int(1) => *expected,
                EventValue::Int(0) => !*expected,
                EventValue::Float(f) if *f == 1.0 => *expected,
                EventValue::Float(f) if *f == 0.0 => !*expected,
                EventValue::Array(arr) => arr.iter().any(|v| self.matches(v, event)),
                _ => false,
            },

            // -- Expand --
            CompiledMatcher::Expand {
                template,
                op,
                case_insensitive,
            } => with_resolved_template(template, event, *case_insensitive, |resolved, steps| {
                match_str_value(value, |s| {
                    resolved.matches(*op, s, *case_insensitive, steps)
                })
            }),

            // -- Timestamp --
            CompiledMatcher::TimestampPart { part, inner } => {
                if let EventValue::Array(arr) = value {
                    return arr.iter().any(|v| self.matches(v, event));
                }
                match extract_timestamp_part(value, *part) {
                    Some(n) => {
                        let num_val = EventValue::Int(n);
                        inner.matches(&num_val, event)
                    }
                    None => false,
                }
            }

            // -- Negation --
            CompiledMatcher::Not(inner) => {
                let exceeded = budget::exceeded_count();
                let matched = inner.matches(value, event);
                !matched && budget::exceeded_count() == exceeded
            }

            // -- Composite --
            CompiledMatcher::AnyOf(matchers) => matchers.iter().any(|m| m.matches(value, event)),
            CompiledMatcher::AllOf(matchers) => matchers.iter().all(|m| m.matches(value, event)),

            CompiledMatcher::CaseInsensitiveGroup { children, mode } => {
                match_str_value(value, |s| {
                    let lowered = ascii_lowercase_cow(s);
                    match mode {
                        GroupMode::Any => children
                            .iter()
                            .any(|c| c.matches_pre_lowered(lowered.as_ref())),
                        GroupMode::All => children
                            .iter()
                            .all(|c| c.matches_pre_lowered(lowered.as_ref())),
                    }
                })
            }
        }
    }

    /// Match a haystack that has already been Unicode-lowercased.
    ///
    /// **Precondition**: `lowered_str` was produced by `ascii_lowercase_cow`
    /// (or an equivalent full-Unicode lowercaser) AND every child of the
    /// surrounding [`CompiledMatcher::CaseInsensitiveGroup`] is pre-lowerable
    /// (see `compiler::optimizer::is_pre_lowerable`).
    ///
    /// This method is internal to the crate. Optimizer bugs that violate the
    /// precondition trip a `debug_assert!`; in release the conservative
    /// fallback (`false`) avoids producing a false positive but may miss a
    /// match.
    ///
    /// No `event` parameter: pre-lowerable matchers are pure string predicates
    /// that never reference cross-event state. If a future event-aware matcher
    /// becomes pre-lowerable, the signature gains `event` then.
    pub(crate) fn matches_pre_lowered(&self, lowered_str: &str) -> bool {
        match self {
            CompiledMatcher::Contains {
                value,
                case_insensitive: true,
            } => lowered_str.contains(value.as_str()),
            CompiledMatcher::StartsWith {
                value,
                case_insensitive: true,
            } => lowered_str.starts_with(value.as_str()),
            CompiledMatcher::EndsWith {
                value,
                case_insensitive: true,
            } => lowered_str.ends_with(value.as_str()),
            CompiledMatcher::Exact {
                value,
                case_insensitive: true,
            } => lowered_str == value,
            CompiledMatcher::Regex(re) => re.is_match(lowered_str),
            CompiledMatcher::AhoCorasickSet {
                automaton,
                case_insensitive: true,
                ..
            } => automaton.is_match(lowered_str),
            CompiledMatcher::RegexSetMatch { set, mode } => {
                regex_set_matches(set, *mode, lowered_str)
            }

            CompiledMatcher::Not(inner) => !inner.matches_pre_lowered(lowered_str),
            CompiledMatcher::AnyOf(ms) => ms.iter().any(|m| m.matches_pre_lowered(lowered_str)),
            CompiledMatcher::AllOf(ms) => ms.iter().all(|m| m.matches_pre_lowered(lowered_str)),
            CompiledMatcher::CaseInsensitiveGroup { children, mode } => match mode {
                GroupMode::Any => children.iter().any(|c| c.matches_pre_lowered(lowered_str)),
                GroupMode::All => children.iter().all(|c| c.matches_pre_lowered(lowered_str)),
            },

            other => {
                debug_assert!(
                    false,
                    "matches_pre_lowered called with non-pre-lowerable matcher: {other:?}"
                );
                false
            }
        }
    }

    /// Check if this matcher matches a plain `&str` value.
    ///
    /// Handles the string-matching subset of `CompiledMatcher`. Matchers that
    /// require a full `EventValue` (numeric comparisons, field refs, etc.)
    /// return `false` — those are never used in keyword detection.
    pub(crate) fn matches_str(&self, s: &str) -> bool {
        match self {
            CompiledMatcher::Exact {
                value: expected,
                case_insensitive,
            } => {
                if *case_insensitive {
                    s.to_lowercase() == *expected
                } else {
                    s == expected
                }
            }
            CompiledMatcher::Contains {
                value: needle,
                case_insensitive,
            } => {
                if *case_insensitive {
                    s.to_lowercase().contains(needle.as_str())
                } else {
                    s.contains(needle.as_str())
                }
            }
            CompiledMatcher::StartsWith {
                value: prefix,
                case_insensitive,
            } => {
                if *case_insensitive {
                    s.to_lowercase().starts_with(prefix.as_str())
                } else {
                    s.starts_with(prefix.as_str())
                }
            }
            CompiledMatcher::EndsWith {
                value: suffix,
                case_insensitive,
            } => {
                if *case_insensitive {
                    s.to_lowercase().ends_with(suffix.as_str())
                } else {
                    s.ends_with(suffix.as_str())
                }
            }
            CompiledMatcher::Regex(re) => re.is_match(s),
            CompiledMatcher::AhoCorasickSet {
                automaton,
                case_insensitive,
                ..
            } => {
                if *case_insensitive {
                    automaton.is_match(ascii_lowercase_cow(s).as_ref())
                } else {
                    automaton.is_match(s)
                }
            }
            CompiledMatcher::RegexSetMatch { set, mode } => regex_set_matches(set, *mode, s),
            CompiledMatcher::Not(inner) => !inner.matches_str(s),
            CompiledMatcher::AnyOf(matchers) => matchers.iter().any(|m| m.matches_str(s)),
            CompiledMatcher::AllOf(matchers) => matchers.iter().all(|m| m.matches_str(s)),
            CompiledMatcher::CaseInsensitiveGroup { children, mode } => {
                let lowered = ascii_lowercase_cow(s);
                match mode {
                    GroupMode::Any => children
                        .iter()
                        .any(|c| c.matches_pre_lowered(lowered.as_ref())),
                    GroupMode::All => children
                        .iter()
                        .all(|c| c.matches_pre_lowered(lowered.as_ref())),
                }
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::JsonEvent;
    use crate::matcher::budget;
    use crate::matcher::helpers::parse_expand_template;
    use crate::matcher::{ExpandPart, TimePart};
    use ipnet::IpNet;
    use regex::Regex;
    use rsigma_ir::IrStrOp;
    use serde_json::json;

    fn empty_event() -> serde_json::Value {
        json!({})
    }

    #[test]
    fn test_exact_case_insensitive() {
        let m = CompiledMatcher::Exact {
            value: "whoami".into(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("whoami".into()), &event));
        assert!(m.matches(&EventValue::Str("WHOAMI".into()), &event));
        assert!(m.matches(&EventValue::Str("Whoami".into()), &event));
        assert!(!m.matches(&EventValue::Str("other".into()), &event));
    }

    #[test]
    fn test_exact_case_sensitive() {
        let m = CompiledMatcher::Exact {
            value: "whoami".into(),
            case_insensitive: false,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("whoami".into()), &event));
        assert!(!m.matches(&EventValue::Str("WHOAMI".into()), &event));
    }

    #[test]
    fn test_contains() {
        let m = CompiledMatcher::Contains {
            value: "admin".to_lowercase(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("superadminuser".into()), &event));
        assert!(m.matches(&EventValue::Str("ADMIN".into()), &event));
        assert!(!m.matches(&EventValue::Str("user".into()), &event));
    }

    #[test]
    fn test_starts_with() {
        let m = CompiledMatcher::StartsWith {
            value: "cmd".into(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("cmd.exe".into()), &event));
        assert!(m.matches(&EventValue::Str("CMD.EXE".into()), &event));
        assert!(!m.matches(&EventValue::Str("xcmd".into()), &event));
    }

    #[test]
    fn test_ends_with() {
        let m = CompiledMatcher::EndsWith {
            value: ".exe".into(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("cmd.exe".into()), &event));
        assert!(m.matches(&EventValue::Str("CMD.EXE".into()), &event));
        assert!(!m.matches(&EventValue::Str("cmd.bat".into()), &event));
    }

    #[test]
    fn test_regex() {
        let re = Regex::new("(?i)^test.*value$").unwrap();
        let m = CompiledMatcher::Regex(re);
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("testXYZvalue".into()), &event));
        assert!(m.matches(&EventValue::Str("TESTvalue".into()), &event));
        assert!(!m.matches(&EventValue::Str("notamatch".into()), &event));
    }

    #[test]
    fn test_cidr() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        let m = CompiledMatcher::Cidr(net);
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("10.1.2.3".into()), &event));
        assert!(!m.matches(&EventValue::Str("192.168.1.1".into()), &event));
    }

    #[test]
    fn test_numeric() {
        let m = CompiledMatcher::NumericGte(100.into());
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Int(100), &event));
        assert!(m.matches(&EventValue::Int(200), &event));
        assert!(!m.matches(&EventValue::Int(50), &event));
        assert!(m.matches(&EventValue::Str("150".into()), &event));
    }

    #[test]
    fn test_null() {
        let m = CompiledMatcher::Null;
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Null, &event));
        assert!(!m.matches(&EventValue::Str("".into()), &event));
    }

    #[test]
    fn test_bool() {
        let m = CompiledMatcher::BoolEq(true);
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Bool(true), &event));
        assert!(!m.matches(&EventValue::Bool(false), &event));
        assert!(m.matches(&EventValue::Str("true".into()), &event));
    }

    #[test]
    fn test_bool_accepts_numeric_one_and_zero() {
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        let is_true = CompiledMatcher::BoolEq(true);
        let is_false = CompiledMatcher::BoolEq(false);

        for (value, truthy) in [
            (EventValue::Int(1), true),
            (EventValue::Float(1.0), true),
            (EventValue::Str("1".into()), true),
            (EventValue::Int(0), false),
            (EventValue::Float(0.0), false),
            (EventValue::Float(-0.0), false),
            (EventValue::Str("0".into()), false),
        ] {
            assert_eq!(is_true.matches(&value, &event), truthy, "{value:?}");
            assert_eq!(is_false.matches(&value, &event), !truthy, "{value:?}");
        }

        for value in [
            EventValue::Int(2),
            EventValue::Int(-1),
            EventValue::Float(0.5),
            EventValue::Float(f64::NAN),
        ] {
            assert!(!is_true.matches(&value, &event), "{value:?}");
            assert!(!is_false.matches(&value, &event), "{value:?}");
        }

        let arr = EventValue::Array(vec![EventValue::Int(7), EventValue::Int(1)]);
        assert!(is_true.matches(&arr, &event));
    }

    #[test]
    fn test_field_ref() {
        let e = json!({"src": "10.0.0.1", "dst": "10.0.0.1"});
        let event = JsonEvent::borrow(&e);
        let m = CompiledMatcher::FieldRef {
            field: "dst".into(),
            op: IrStrOp::Exact,
            case_insensitive: true,
        };
        assert!(m.matches(&EventValue::Str("10.0.0.1".into()), &event));
    }

    #[test]
    fn test_field_ref_contains() {
        let e = json!({"user": "Alice", "arn": "arn:aws:iam::123:user/alice"});
        let event = JsonEvent::borrow(&e);
        let m = CompiledMatcher::FieldRef {
            field: "user".into(),
            op: IrStrOp::Contains,
            case_insensitive: true,
        };
        assert!(m.matches(
            &EventValue::Str("arn:aws:iam::123:user/alice".into()),
            &event
        ));
        let cased = CompiledMatcher::FieldRef {
            field: "user".into(),
            op: IrStrOp::Contains,
            case_insensitive: false,
        };
        assert!(!cased.matches(
            &EventValue::Str("arn:aws:iam::123:user/alice".into()),
            &event
        ));
        let missing_type = CompiledMatcher::FieldRef {
            field: "missing".into(),
            op: IrStrOp::StartsWith,
            case_insensitive: true,
        };
        assert!(!missing_type.matches(&EventValue::Str("alice".into()), &event));
    }

    #[test]
    fn test_any_of() {
        let m = CompiledMatcher::AnyOf(vec![
            CompiledMatcher::Exact {
                value: "a".into(),
                case_insensitive: false,
            },
            CompiledMatcher::Exact {
                value: "b".into(),
                case_insensitive: false,
            },
        ]);
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("a".into()), &event));
        assert!(m.matches(&EventValue::Str("b".into()), &event));
        assert!(!m.matches(&EventValue::Str("c".into()), &event));
    }

    #[test]
    fn test_all_of() {
        let m = CompiledMatcher::AllOf(vec![
            CompiledMatcher::Contains {
                value: "admin".into(),
                case_insensitive: false,
            },
            CompiledMatcher::Contains {
                value: "user".into(),
                case_insensitive: false,
            },
        ]);
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("adminuser".into()), &event));
        assert!(!m.matches(&EventValue::Str("admin".into()), &event));
    }

    #[test]
    fn test_array_value_matching() {
        let m = CompiledMatcher::Exact {
            value: "target".into(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        let arr = EventValue::Array(vec![
            EventValue::Str("other".into()),
            EventValue::Str("target".into()),
            EventValue::Str("more".into()),
        ]);
        assert!(m.matches(&arr, &event));
        let arr2 = EventValue::Array(vec![
            EventValue::Str("other".into()),
            EventValue::Str("nope".into()),
        ]);
        assert!(!m.matches(&arr2, &event));
    }

    #[test]
    fn test_number_coercion_to_string() {
        let m = CompiledMatcher::Exact {
            value: "42".into(),
            case_insensitive: false,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Int(42), &event));
    }

    // =========================================================================
    // Unicode case folding tests
    // =========================================================================

    #[test]
    fn test_exact_unicode_case_insensitive() {
        let m = CompiledMatcher::Exact {
            value: "ärzte".to_lowercase(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("ÄRZTE".into()), &event));
        assert!(m.matches(&EventValue::Str("Ärzte".into()), &event));
        assert!(m.matches(&EventValue::Str("ärzte".into()), &event));
    }

    #[test]
    fn test_contains_unicode_case_insensitive() {
        let m = CompiledMatcher::Contains {
            value: "ñ".to_lowercase(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("España".into()), &event));
        assert!(m.matches(&EventValue::Str("ESPAÑA".into()), &event));
    }

    #[test]
    fn test_startswith_unicode_case_insensitive() {
        let m = CompiledMatcher::StartsWith {
            value: "über".to_lowercase(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("Übersicht".into()), &event));
        assert!(m.matches(&EventValue::Str("ÜBERSICHT".into()), &event));
        assert!(!m.matches(&EventValue::Str("not-uber".into()), &event));
    }

    #[test]
    fn test_endswith_unicode_case_insensitive() {
        let m = CompiledMatcher::EndsWith {
            value: "ção".to_lowercase(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("Aplicação".into()), &event));
        assert!(m.matches(&EventValue::Str("APLICAÇÃO".into()), &event));
        assert!(!m.matches(&EventValue::Str("Aplicacao".into()), &event));
    }

    #[test]
    fn test_greek_case_insensitive() {
        let m = CompiledMatcher::Exact {
            value: "σίγμα".to_lowercase(),
            case_insensitive: true,
        };
        let e = empty_event();
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("ΣΊΓΜΑ".into()), &event));
        assert!(m.matches(&EventValue::Str("σίγμα".into()), &event));
    }

    // =========================================================================
    // Expand modifier tests
    // =========================================================================

    #[test]
    fn test_parse_expand_template() {
        let parts = parse_expand_template("C:\\Users\\\\%user%\\AppData");
        assert_eq!(parts.len(), 3);
        assert!(matches!(&parts[0], ExpandPart::Literal(s) if s == "C:\\Users\\"));
        assert!(matches!(&parts[1], ExpandPart::Placeholder(s) if s == "user"));
        assert!(matches!(&parts[2], ExpandPart::Literal(s) if s == "\\AppData"));
    }

    #[test]
    fn test_parse_expand_template_no_placeholders() {
        let parts = parse_expand_template("just a literal");
        assert_eq!(parts.len(), 1);
        assert!(matches!(&parts[0], ExpandPart::Literal(s) if s == "just a literal"));
    }

    #[test]
    fn test_parse_expand_template_escaped_percent() {
        let parts = parse_expand_template("100\\%: %a%\\%b%");
        assert_eq!(parts.len(), 3);
        assert!(matches!(&parts[0], ExpandPart::Literal(s) if s == "100%: "));
        assert!(matches!(&parts[1], ExpandPart::Placeholder(s) if s == "a"));
        assert!(matches!(&parts[2], ExpandPart::Literal(s) if s == "%b%"));

        let parts = parse_expand_template("\\%plain%name%");
        assert_eq!(parts.len(), 2);
        assert!(matches!(&parts[0], ExpandPart::Literal(s) if s == "%plain"));
        assert!(matches!(&parts[1], ExpandPart::Placeholder(s) if s == "name"));

        let parts = parse_expand_template("%%x%");
        assert_eq!(parts.len(), 2);
        assert!(matches!(&parts[0], ExpandPart::Literal(s) if s == "%"));
        assert!(matches!(&parts[1], ExpandPart::Placeholder(s) if s == "x"));
    }

    #[test]
    fn test_parse_expand_template_multiple_placeholders() {
        let parts = parse_expand_template("%a%:%b%");
        assert_eq!(parts.len(), 3);
        assert!(matches!(&parts[0], ExpandPart::Placeholder(s) if s == "a"));
        assert!(matches!(&parts[1], ExpandPart::Literal(s) if s == ":"));
        assert!(matches!(&parts[2], ExpandPart::Placeholder(s) if s == "b"));
    }

    #[test]
    fn test_expand_matcher() {
        let template = parse_expand_template("C:\\Users\\\\%user%\\Downloads");
        let m = CompiledMatcher::Expand {
            template,
            op: IrStrOp::Exact,
            case_insensitive: true,
        };
        let e = json!({"user": "admin", "path": "C:\\Users\\admin\\Downloads"});
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(
            &EventValue::Str("C:\\Users\\admin\\Downloads".into()),
            &event
        ));
        assert!(!m.matches(
            &EventValue::Str("C:\\Users\\other\\Downloads".into()),
            &event
        ));
    }

    #[test]
    fn test_expand_matcher_missing_field() {
        let template = parse_expand_template("%user%@%domain%");
        let m = CompiledMatcher::Expand {
            template,
            op: IrStrOp::Exact,
            case_insensitive: false,
        };
        let e = json!({"user": "admin"});
        let event = JsonEvent::borrow(&e);
        assert!(!m.matches(&EventValue::Str("admin@".into()), &event));
        assert!(!m.matches(&EventValue::Str("admin@corp".into()), &event));
    }

    fn expand(template: &str, op: IrStrOp, case_insensitive: bool) -> CompiledMatcher {
        CompiledMatcher::Expand {
            template: parse_expand_template(template),
            op,
            case_insensitive,
        }
    }

    fn s(v: &str) -> EventValue<'_> {
        EventValue::Str(v.into())
    }

    #[test]
    fn expand_unresolved_never_matches() {
        let missing = json!({"other": "x"});
        let null = json!({"x": null});
        let object = json!({"x": {"a": "b"}});
        let no_scalars = json!({"x": [null, {"a": 1}]});
        let empty = json!({"x": []});
        for e in [&missing, &null, &object, &no_scalars, &empty] {
            let event = JsonEvent::borrow(e);
            for op in [
                IrStrOp::Exact,
                IrStrOp::Contains,
                IrStrOp::StartsWith,
                IrStrOp::EndsWith,
            ] {
                for ci in [true, false] {
                    let m = expand("%x%", op, ci);
                    for haystack in ["", "anything", "DC01.lab.local"] {
                        assert!(!m.matches(&s(haystack), &event), "{e} {op:?} {haystack}");
                    }
                }
            }
            let neq = CompiledMatcher::Not(Box::new(expand("%x%", IrStrOp::Exact, true)));
            assert!(neq.matches(&s("anything"), &event), "{e}");
        }
    }

    #[test]
    fn expand_scalars_resolve_to_text() {
        let e = json!({"n": 42, "f": 1.5, "b": true, "empty": ""});
        let event = JsonEvent::borrow(&e);
        assert!(expand("%n%", IrStrOp::Exact, false).matches(&s("42"), &event));
        assert!(expand("v%f%", IrStrOp::Exact, false).matches(&s("v1.5"), &event));
        assert!(expand("%b%", IrStrOp::Exact, true).matches(&s("TRUE"), &event));
        assert!(expand("%empty%", IrStrOp::Contains, true).matches(&s("abc"), &event));
        assert!(expand("%empty%", IrStrOp::Exact, true).matches(&s(""), &event));
        assert!(!expand("%empty%", IrStrOp::Exact, true).matches(&s("abc"), &event));
    }

    #[test]
    fn expand_array_placeholders_match_any_element() {
        let e = json!({
            "dcs": ["dc1", "dc2"],
            "nested": [["dc1"], ["dc2"]],
            "mixed": ["dc1", 2, true, null, {"k": "v"}],
            "u": ["a", "b"],
            "d": ["x", "y"],
        });
        let event = JsonEvent::borrow(&e);
        let exact = expand("%dcs%", IrStrOp::Exact, false);
        assert!(exact.matches(&s("dc2"), &event));
        assert!(!exact.matches(&s("dc3"), &event));
        assert!(expand("%nested%", IrStrOp::Exact, false).matches(&s("dc2"), &event));
        let mixed = expand("%mixed%", IrStrOp::Exact, true);
        assert!(mixed.matches(&s("2"), &event));
        assert!(mixed.matches(&s("TRUE"), &event));
        assert!(!mixed.matches(&s("v"), &event));
        assert!(!mixed.matches(&s("null"), &event));
        let pair = expand("%u%@%d%", IrStrOp::Exact, false);
        assert!(pair.matches(&s("b@y"), &event));
        assert!(pair.matches(&s("a@x"), &event));
        assert!(!pair.matches(&s("b@z"), &event));
        assert!(!pair.matches(&s("ab@y"), &event));
        let contains = expand("%u%@%d%", IrStrOp::Contains, true);
        assert!(contains.matches(&s("mail B@Y.org"), &event));
        assert!(!contains.matches(&s("mail b@ z"), &event));
        assert!(expand("%u%@%d%", IrStrOp::StartsWith, false).matches(&s("a@yz"), &event));
        assert!(!expand("%u%@%d%", IrStrOp::StartsWith, false).matches(&s("za@y"), &event));
        assert!(expand("%u%@%d%", IrStrOp::EndsWith, false).matches(&s("za@y"), &event));
        assert!(!expand("%u%@%d%", IrStrOp::EndsWith, false).matches(&s("a@yz"), &event));
        let events = EventValue::Array(vec![s("dc9"), s("dc1")]);
        assert!(exact.matches(&events, &event));
        let neq = CompiledMatcher::Not(Box::new(expand("%dcs%", IrStrOp::Exact, false)));
        assert!(!neq.matches(&s("dc1"), &event));
        assert!(neq.matches(&s("dc3"), &event));
    }

    /// Every combination of `parts`, joined in order.
    fn brute_force(parts: &[Vec<String>]) -> Vec<String> {
        parts.iter().fold(vec![String::new()], |acc, options| {
            acc.iter()
                .flat_map(|prefix| options.iter().map(move |o| format!("{prefix}{o}")))
                .collect()
        })
    }

    #[test]
    fn expand_large_products_are_exact() {
        // 65 x 65 = 4225 combinations, more than any enumeration budget.
        let u: Vec<String> = (0..65).map(|i| format!("u{i}")).collect();
        let d: Vec<String> = (0..65).map(|i| format!("d{i}")).collect();
        let e = json!({"u": u, "d": d});
        let event = JsonEvent::borrow(&e);
        let combos = brute_force(&[u.clone(), vec!["@".into()], d.clone()]);
        // The long haystack gives the contains and endswith forms enough start
        // offsets to take the automaton path.
        let long = format!("{}u7@d13{}", "x".repeat(120), "y".repeat(120));
        for haystack in [
            "u64@d64",
            "u7@d13",
            "xu7@d13y",
            "u65@d1",
            "u1@",
            "@d1",
            "u1d1",
            long.as_str(),
        ] {
            for op in [
                IrStrOp::Exact,
                IrStrOp::Contains,
                IrStrOp::StartsWith,
                IrStrOp::EndsWith,
            ] {
                let expected = combos.iter().any(|c| match op {
                    IrStrOp::Exact => haystack == c,
                    IrStrOp::Contains => haystack.contains(c.as_str()),
                    IrStrOp::StartsWith => haystack.starts_with(c.as_str()),
                    IrStrOp::EndsWith => haystack.ends_with(c.as_str()),
                });
                assert_eq!(
                    expand("%u%@%d%", op, false).matches(&s(haystack), &event),
                    expected,
                    "{op:?} {haystack}"
                );
            }
        }
    }

    fn field_ref(field: &str, op: IrStrOp, case_insensitive: bool) -> CompiledMatcher {
        CompiledMatcher::FieldRef {
            field: field.into(),
            op,
            case_insensitive,
        }
    }

    /// Match `a|fieldref: b` (with `op` and case) in `event`.
    fn fieldref_holds(event: &serde_json::Value, op: IrStrOp, case_insensitive: bool) -> bool {
        let ev = JsonEvent::borrow(event);
        let Some(value) = ev.get_field("a") else {
            return false;
        };
        field_ref("b", op, case_insensitive).matches(&value, &ev)
    }

    #[test]
    fn fieldref_matches_any_element_on_either_side() {
        let cases = [
            (json!({"a": "x", "b": ["y", "x"]}), true),
            (json!({"a": ["y", "x"], "b": "x"}), true),
            (json!({"a": ["a", "b"], "b": ["b", "c"]}), true),
            (json!({"a": ["a"], "b": ["a", "b"]}), true),
            (json!({"a": ["a"], "b": ["c"]}), false),
            (json!({"a": [], "b": []}), false),
            (json!({"a": null, "b": null}), false),
            (json!({"a": {"k": "x"}, "b": {"k": "x"}}), false),
            (json!({"a": [{"k": "x"}], "b": "x"}), false),
            (json!({"a": [["x"]], "b": [[["x"]]]}), true),
            (json!({"a": ["x", 5, true], "b": "5"}), true),
            (json!({"a": ["x", 5, true], "b": "TRUE"}), true),
            (json!({"a": 1.0, "b": "1"}), true),
            (
                json!({"a": 1e300, "b": format!("1{}", "0".repeat(300))}),
                true,
            ),
            (json!({"a": 1.5e-7, "b": "0.00000015"}), true),
            (json!({"a": i64::MAX, "b": "9223372036854775807"}), true),
            (
                json!({"a": 9223372036854775808_u64, "b": "9223372036854776000"}),
                true,
            ),
            (json!({"a": "x"}), false),
        ];
        for (event, expected) in &cases {
            assert_eq!(
                fieldref_holds(event, IrStrOp::Exact, true),
                *expected,
                "{event}"
            );
            let ev = JsonEvent::borrow(event);
            if let Some(value) = ev.get_field("a") {
                let neq = CompiledMatcher::Not(Box::new(field_ref("b", IrStrOp::Exact, true)));
                assert_eq!(neq.matches(&value, &ev), !*expected, "neq {event}");
            }
        }
        assert!(fieldref_holds(
            &json!({"a": ["x", 5, true], "b": "true"}),
            IrStrOp::Exact,
            false
        ));
        assert!(!fieldref_holds(
            &json!({"a": ["x", 5, true], "b": "TRUE"}),
            IrStrOp::Exact,
            false
        ));
        assert!(fieldref_holds(
            &json!({"a": 5, "b": "5"}),
            IrStrOp::Exact,
            false
        ));
    }

    #[test]
    fn fieldref_substring_ops_accept_arrays() {
        let e = json!({"a": ["C:\\Tools\\run.exe", "other"], "b": ["\\TOOLS\\", "zzz"]});
        assert!(fieldref_holds(&e, IrStrOp::Contains, true));
        assert!(!fieldref_holds(&e, IrStrOp::Contains, false));
        let e = json!({"a": "C:\\Tools\\run.exe", "b": ["D:", "c:\\"]});
        assert!(fieldref_holds(&e, IrStrOp::StartsWith, true));
        assert!(!fieldref_holds(&e, IrStrOp::StartsWith, false));
        let e = json!({"a": ["x.dll", "run.EXE"], "b": [".exe"]});
        assert!(fieldref_holds(&e, IrStrOp::EndsWith, true));
        assert!(!fieldref_holds(&e, IrStrOp::EndsWith, false));
        let e = json!({"a": "50%_off", "b": "%_"});
        assert!(fieldref_holds(&e, IrStrOp::Contains, true));
        let e = json!({"a": "50 off", "b": "%_"});
        assert!(!fieldref_holds(&e, IrStrOp::Contains, true));
        let e = json!({"a": "abc", "b": null});
        assert!(!fieldref_holds(&e, IrStrOp::Contains, true));
    }

    #[test]
    fn fieldref_large_candidate_sets_agree_with_brute_force() {
        // 65 x 65 pairs exceed the pairwise limit, so this runs the automaton
        // and hash paths against a brute-force reference.
        for size in [65_usize] {
            let a: Vec<String> = (0..size).map(|i| format!("Value-{i}-tail")).collect();
            let hits: Vec<String> = (0..size).map(|i| format!("{}", i * 7 + 3)).collect();
            let misses: Vec<String> = (0..size).map(|i| format!("q{i}q")).collect();
            for (b, label) in [(&hits, "hits"), (&misses, "misses")] {
                let e = json!({"a": a, "b": b});
                for op in [
                    IrStrOp::Exact,
                    IrStrOp::Contains,
                    IrStrOp::StartsWith,
                    IrStrOp::EndsWith,
                ] {
                    for ci in [true, false] {
                        let fold = |t: &String| if ci { t.to_lowercase() } else { t.clone() };
                        let expected = a.iter().any(|x| {
                            b.iter().any(|y| {
                                let (x, y) = (fold(x), fold(y));
                                match op {
                                    IrStrOp::Exact => x == y,
                                    IrStrOp::Contains => x.contains(&y),
                                    IrStrOp::StartsWith => x.starts_with(&y),
                                    IrStrOp::EndsWith => x.ends_with(&y),
                                }
                            })
                        });
                        assert_eq!(
                            fieldref_holds(&e, op, ci),
                            expected,
                            "{size} {label} {op:?} {ci}"
                        );
                    }
                }
            }
        }
        let a: Vec<String> = (0..5000).map(|i| format!("Value-{i}-tail")).collect();
        let hits: Vec<String> = (0..5000).map(|i| format!("{}", i * 7 + 3)).collect();
        let e = json!({"a": a, "b": hits});
        assert!(fieldref_holds(&e, IrStrOp::Contains, false));
        assert!(!fieldref_holds(&e, IrStrOp::StartsWith, true));
        assert!(!fieldref_holds(&e, IrStrOp::EndsWith, true));
        assert!(!fieldref_holds(&e, IrStrOp::Exact, true));
        let e = json!({"a": a, "b": (0..5000).map(|i| format!("{i}-TAIL")).collect::<Vec<_>>()});
        assert!(fieldref_holds(&e, IrStrOp::EndsWith, true));
        assert!(!fieldref_holds(&e, IrStrOp::EndsWith, false));
        let e = json!({"a": ["x-tail", "value-1-TAIL"], "b": (0..5000).map(|i| format!("value-{i}-tail")).collect::<Vec<_>>()});
        assert!(fieldref_holds(&e, IrStrOp::Exact, true));
        assert!(!fieldref_holds(&e, IrStrOp::Exact, false));
        let e = json!({"a": (0..5000).map(|i| format!("pre{i}")).collect::<Vec<_>>(), "b": (0..5000).map(|i| format!("PRE{i}x")).collect::<Vec<_>>()});
        assert!(!fieldref_holds(&e, IrStrOp::StartsWith, true));
        let e = json!({"a": (0..5000).map(|i| format!("pre{i}x")).collect::<Vec<_>>(), "b": (0..5000).map(|i| format!("PRE{i}")).collect::<Vec<_>>()});
        assert!(fieldref_holds(&e, IrStrOp::StartsWith, true));
        assert!(fieldref_holds(&e, IrStrOp::Contains, true));
        assert!(!fieldref_holds(&e, IrStrOp::EndsWith, true));
    }

    // =========================================================================
    // Timestamp part tests
    // =========================================================================

    #[test]
    fn test_timestamp_part_hour() {
        let m = CompiledMatcher::TimestampPart {
            part: TimePart::Hour,
            inner: Box::new(CompiledMatcher::NumericEq(12.into())),
        };
        let e = json!({});
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("2024-07-10T12:30:00Z".into()), &event));
        assert!(!m.matches(&EventValue::Str("2024-07-10T15:30:00Z".into()), &event));
    }

    #[test]
    fn test_timestamp_part_month() {
        let m = CompiledMatcher::TimestampPart {
            part: TimePart::Month,
            inner: Box::new(CompiledMatcher::NumericEq(7.into())),
        };
        let e = json!({});
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("2024-07-10T12:30:00Z".into()), &event));
        assert!(!m.matches(&EventValue::Str("2024-08-10T12:30:00Z".into()), &event));
    }

    #[test]
    fn test_timestamp_part_day() {
        let m = CompiledMatcher::TimestampPart {
            part: TimePart::Day,
            inner: Box::new(CompiledMatcher::NumericEq(10.into())),
        };
        let e = json!({});
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("2024-07-10T12:30:00Z".into()), &event));
        assert!(!m.matches(&EventValue::Str("2024-07-15T12:30:00Z".into()), &event));
    }

    #[test]
    fn test_timestamp_part_year() {
        let m = CompiledMatcher::TimestampPart {
            part: TimePart::Year,
            inner: Box::new(CompiledMatcher::NumericEq(2024.into())),
        };
        let e = json!({});
        let event = JsonEvent::borrow(&e);
        assert!(m.matches(&EventValue::Str("2024-07-10T12:30:00Z".into()), &event));
        assert!(!m.matches(&EventValue::Str("2023-07-10T12:30:00Z".into()), &event));
    }

    #[test]
    fn test_timestamp_part_from_epoch() {
        let m = CompiledMatcher::TimestampPart {
            part: TimePart::Hour,
            inner: Box::new(CompiledMatcher::NumericEq(12.into())),
        };
        let e = json!({});
        let event = JsonEvent::borrow(&e);
        // 2024-07-10T12:30:00Z = 1720614600
        assert!(m.matches(&EventValue::Int(1720614600), &event));
    }

    // =========================================================================
    // Runtime placeholder budget
    // =========================================================================

    /// An event whose placeholders `a`, `b`, ... each hold `len` values
    /// `a0`, `a1`, ...
    fn arrays(names: &[&str], len: usize) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        for name in names {
            let values: Vec<String> = (0..len).map(|i| format!("{name}{i}")).collect();
            map.insert((*name).to_string(), json!(values));
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn four_array_placeholders_of_128_values_take_bounded_steps() {
        let e = arrays(&["a", "b", "c", "d"], 128);
        let event = JsonEvent::borrow(&e);
        let near = "a127-b127-c127-x";
        let padding = "C:\\Windows\\System32\\cmd.exe /c ";
        let hit = "a5-b127-c64-d127";
        for (op, miss, matched) in [
            (IrStrOp::Exact, near.to_string(), hit.to_string()),
            (
                IrStrOp::Contains,
                format!("{padding}{near} {padding}"),
                format!("{padding}{hit} {padding}"),
            ),
            (
                IrStrOp::StartsWith,
                format!("{near} {padding}"),
                format!("{hit} {padding}"),
            ),
            (
                IrStrOp::EndsWith,
                format!("{padding}{near}"),
                format!("{padding}{hit}"),
            ),
        ] {
            for case_insensitive in [true, false] {
                let m = expand("%a%-%b%-%c%-%d%", op, case_insensitive);
                assert!(!m.matches(&s(&miss), &event), "{op:?}");
                let steps = budget::last_used();
                // 128^4 combinations would be 268 million; the walk stays in
                // the thousands.
                assert!(steps < 20_000, "{op:?} {case_insensitive}: {steps} steps");
                assert!(m.matches(&s(&matched), &event), "{op:?}");
            }
        }
    }

    #[test]
    fn a_match_that_runs_out_of_budget_does_not_match_in_either_polarity() {
        let e = arrays(&["a", "b"], 64);
        let event = JsonEvent::borrow(&e);
        let m = expand("%a%-%b%", IrStrOp::Exact, true);
        let value = s("a3-b4");
        let (matched, exceeded) = budget::scoped(10, || m.matches(&value, &event));
        assert!(!matched);
        assert_eq!(exceeded, 1);
        let neq = CompiledMatcher::Not(Box::new(expand("%a%-%b%", IrStrOp::Exact, true)));
        let (matched, exceeded) = budget::scoped(10, || neq.matches(&s("zz"), &event));
        assert!(!matched, "neq of a run-out must not match");
        assert_eq!(exceeded, 1);
        let (matched, exceeded) = budget::scoped(1_000_000, || m.matches(&value, &event));
        assert!(matched);
        assert_eq!(exceeded, 0);
        let (matched, _) = budget::scoped(1_000_000, || neq.matches(&s("zz"), &event));
        assert!(matched);
    }

    #[test]
    fn field_less_expand_shares_one_budget_across_event_values() {
        let mut e = arrays(&["a", "b"], 64);
        for i in 0..50 {
            e[format!("f{i}")] = json!(format!("value {i}"));
        }
        let event = JsonEvent::borrow(&e);
        let m = expand("%a%-%b%", IrStrOp::Contains, true);
        let (matched, exceeded) = budget::scoped(500, || m.matches_keyword(&event));
        assert!(!matched);
        assert_eq!(exceeded, 1);
        let negated = CompiledMatcher::Not(Box::new(expand("%a%-%b%", IrStrOp::Contains, true)));
        let (matched, _) = budget::scoped(500, || negated.matches_keyword(&event));
        assert!(!matched);
    }

    mod brute_force {
        use super::*;
        use proptest::prelude::*;

        fn fold(t: &str, case_insensitive: bool) -> String {
            if case_insensitive {
                t.to_lowercase()
            } else {
                t.to_string()
            }
        }

        /// Every combination of the candidates, in template order.
        fn combinations(slots: &[Vec<String>]) -> Vec<String> {
            let mut out = vec![String::new()];
            for (i, slot) in slots.iter().enumerate() {
                let mut next = Vec::new();
                for prefix in &out {
                    for value in slot {
                        let sep = if i == 0 { "" } else { "-" };
                        next.push(format!("{prefix}{sep}{value}"));
                    }
                }
                out = next;
            }
            out
        }

        fn op_strategy() -> impl Strategy<Value = IrStrOp> {
            prop_oneof![
                Just(IrStrOp::Exact),
                Just(IrStrOp::Contains),
                Just(IrStrOp::StartsWith),
                Just(IrStrOp::EndsWith),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(512))]
            #[test]
            fn expand_matches_the_brute_force_product(
                slots in prop::collection::vec(
                    prop::collection::vec("[aAb-]{0,3}", 1..4),
                    2..5,
                ),
                haystack in "[aAbx-]{0,14}",
                op in op_strategy(),
                case_insensitive in any::<bool>(),
            ) {
                let names = ["a", "b", "c", "d"];
                let mut map = serde_json::Map::new();
                for (name, slot) in names.iter().zip(&slots) {
                    map.insert((*name).to_string(), json!(slot));
                }
                let e = serde_json::Value::Object(map);
                let event = JsonEvent::borrow(&e);
                let template = names[..slots.len()]
                    .iter()
                    .map(|n| format!("%{n}%"))
                    .collect::<Vec<_>>()
                    .join("-");
                let h = fold(&haystack, case_insensitive);
                let expected = combinations(&slots).iter().any(|c| {
                    let c = fold(c, case_insensitive);
                    match op {
                        IrStrOp::Exact => h == c,
                        IrStrOp::Contains => h.contains(&c),
                        IrStrOp::StartsWith => h.starts_with(&c),
                        IrStrOp::EndsWith => h.ends_with(&c),
                    }
                });
                let m = expand(&template, op, case_insensitive);
                prop_assert_eq!(m.matches(&s(&haystack), &event), expected);
            }
        }
    }
}
