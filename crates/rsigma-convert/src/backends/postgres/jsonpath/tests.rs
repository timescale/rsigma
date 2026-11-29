use proptest::prelude::*;
use rsigma_ir::NumericLiteral;

use super::*;
use crate::backends::postgres::values::NumOp;

fn plain(s: &str) -> IrPattern {
    IrPattern {
        parts: vec![IrPatternPart::Literal(s.into())],
    }
}

fn str_matcher(op: IrStrOp, pattern: &IrPattern, case_insensitive: bool) -> ValueMatcher<'_> {
    ValueMatcher::Str {
        op,
        pattern,
        case_insensitive,
    }
}

/// `ILIKE` (or `LIKE`) as PostgreSQL evaluates it under a libc collation:
/// both sides lowered per character, `%` any run and `_` one character.
fn like(text: &str, op: IrStrOp, pattern: &IrPattern, case_insensitive: bool) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum P {
        Char(char),
        Any,
        One,
    }
    let fold = |c: char| if case_insensitive { simple_lower(c) } else { c };
    let mut p = Vec::new();
    if matches!(op, IrStrOp::Contains | IrStrOp::EndsWith) {
        p.push(P::Any);
    }
    for part in &pattern.parts {
        match part {
            IrPatternPart::Literal(s) => p.extend(s.chars().map(|c| P::Char(fold(c)))),
            IrPatternPart::WildcardMulti => p.push(P::Any),
            IrPatternPart::WildcardSingle => p.push(P::One),
        }
    }
    if matches!(op, IrStrOp::Contains | IrStrOp::StartsWith) {
        p.push(P::Any);
    }
    let t: Vec<char> = text.chars().map(fold).collect();
    // reach[j]: the pattern prefix of length j matches the text read so far.
    let mut reach = vec![false; p.len() + 1];
    reach[0] = true;
    for j in 0..p.len() {
        if p[j] == P::Any && reach[j] {
            reach[j + 1] = true;
        }
    }
    for &c in &t {
        let mut next = vec![false; p.len() + 1];
        for j in 0..p.len() {
            if !reach[j] {
                continue;
            }
            match p[j] {
                P::Any => next[j] = true,
                P::One => next[j + 1] = true,
                P::Char(x) if x == c => next[j + 1] = true,
                P::Char(_) => {}
            }
        }
        for j in 0..p.len() {
            if p[j] == P::Any && next[j] {
                next[j + 1] = true;
            }
        }
        reach = next;
    }
    reach[p.len()]
}

#[test]
fn letters_escape_metacharacters_and_spell_out_case_variants() {
    assert_eq!(letters("a.b(c)", false), "a\\.b\\(c\\)");
    assert_eq!(letters("x-1#", true), "[Xx]-1#");
    assert_eq!(letters("k", true), "[Kk\u{212a}]");
    assert_eq!(letters("ǅ", true), "[Ǆǅǆ]");
    assert_eq!(letters("İ", true), "[Ii\u{130}]");
    assert_eq!(letters("ſ", true), "ſ");
    assert_eq!(letters("ß", true), "[ßẞ]");
}

#[test]
fn string_regexes_anchor_by_operator() {
    let p = IrPattern {
        parts: vec![
            IrPatternPart::Literal("a".into()),
            IrPatternPart::WildcardMulti,
            IrPatternPart::Literal("b".into()),
            IrPatternPart::WildcardSingle,
        ],
    };
    assert_eq!(str_regex(IrStrOp::Exact, &p, false), "^a.*b.$");
    assert_eq!(str_regex(IrStrOp::Contains, &p, false), "a.*b.");
    assert_eq!(str_regex(IrStrOp::StartsWith, &p, true), "^[Aa].*[Bb].");
    assert_eq!(str_regex(IrStrOp::EndsWith, &p, true), "[Aa].*[Bb].$");
}

#[test]
fn ipv4_networks_spell_out_their_octets() {
    assert_eq!(
        ipv4_regex("10.0.0.0/8").unwrap(),
        format!("^10\\.{OCTET}\\.{OCTET}\\.{OCTET}$")
    );
    assert_eq!(
        ipv4_regex("172.16.0.0/14").unwrap(),
        format!("^172\\.(?:16|17|18|19)\\.{OCTET}\\.{OCTET}$")
    );
    assert_eq!(ipv4_regex("1.2.3.4/32").unwrap(), "^1\\.2\\.3\\.4$");
    assert_eq!(ipv4_regex("1.2.3.4").unwrap(), "^1\\.2\\.3\\.4$");
    assert_eq!(
        ipv4_regex("0.0.0.0/0").unwrap(),
        format!("^{OCTET}\\.{OCTET}\\.{OCTET}\\.{OCTET}$")
    );
    assert_eq!(ipv4_regex("10.0.0.1/8"), None);
    assert_eq!(ipv4_regex("10.0.0.0/33"), None);
    assert_eq!(ipv4_regex("2001:db8::/32"), None);
    assert_eq!(ipv4_regex("bogus"), None);
}

#[test]
fn matchers_without_an_exact_path_predicate_keep_the_subquery() {
    let p = plain("5");
    assert_eq!(
        element_filter(&[str_matcher(IrStrOp::Exact, &p, true)]),
        None
    );
    let p = plain("1.2-");
    assert_eq!(
        element_filter(&[str_matcher(IrStrOp::Contains, &p, true)]),
        None
    );
    let p = plain("IN");
    assert_eq!(
        element_filter(&[str_matcher(IrStrOp::Contains, &p, true)]),
        None
    );
    let p = plain("an");
    assert_eq!(
        element_filter(&[str_matcher(IrStrOp::Exact, &p, true)]),
        Some("(@.type() == \"string\" && @ like_regex \"(?:^[Aa][Nn]$)\" flag \"s\")".into())
    );
    let p = plain("x");
    let regex = ValueMatcher::Regex {
        pattern: "x".into(),
        case_insensitive: false,
    };
    assert_eq!(
        element_filter(&[str_matcher(IrStrOp::Exact, &p, true), regex]),
        None
    );
    assert_eq!(
        element_filter(&[ValueMatcher::Num(NumOp::Eq, NumericLiteral::Integer(5))]),
        None
    );
    assert_eq!(element_filter(&[ValueMatcher::Cidr("::1/128")]), None);
}

#[test]
fn booleans_match_through_their_text() {
    let p = plain("RU");
    assert_eq!(
        element_filter(&[str_matcher(IrStrOp::Contains, &p, true)]).unwrap(),
        "(@.type() == \"string\" && @ like_regex \"(?:[Rr][Uu])\" flag \"s\") || @ == true"
    );
    let p = plain("RU");
    assert!(
        !element_filter(&[str_matcher(IrStrOp::Contains, &p, false)])
            .unwrap()
            .contains("@ == true")
    );
    let p = IrPattern {
        parts: vec![
            IrPatternPart::WildcardMulti,
            IrPatternPart::Literal("e".into()),
        ],
    };
    let filter = element_filter(&[str_matcher(IrStrOp::Exact, &p, false)]).unwrap();
    assert!(filter.ends_with("|| @ == true || @ == false"), "{filter}");
}

#[test]
fn a_boolean_matcher_reads_words_and_numbers_that_round_to_one_or_zero() {
    let filter = element_filter(&[ValueMatcher::Bool(true)]).unwrap();
    assert_eq!(
        filter,
        format!(
            "(@.type() == \"string\" && @ like_regex \"(?:^(?:[Tt][Rr][Uu][Ee]|1|[Yy][Ee][Ss])$)\" flag \"s\") \
             || @ == true || (@.type() == \"number\" && @ >= {ONE_LOW} && @ <= {ONE_HIGH})"
        )
    );
    let filter = element_filter(&[ValueMatcher::Bool(false)]).unwrap();
    assert!(filter.contains("[Ff][Aa][Ll][Ss][Ee]|0|[Nn][Oo]"));
    assert!(filter.contains(&format!("@ >= -{ZERO_BOUND} && @ <= {ZERO_BOUND}")));
}

#[test]
fn rounding_bounds_are_the_f64_rounding_boundaries() {
    let parse = |s: &str| s.parse::<f64>().unwrap();
    assert_eq!(parse(ONE_LOW), 1.0);
    assert_eq!(parse(ONE_HIGH), 1.0);
    assert!(parse("0.99999999999999994448884876874217297881") < 1.0);
    assert!(parse("1.00000000000000011102230246251565404237") > 1.0);
    assert_eq!(parse(ZERO_BOUND), 0.0);
    assert!(parse(&ZERO_BOUND.replace("125E-324", "126E-324")) > 0.0);
}

#[test]
fn long_value_lists_split_into_bounded_regexes() {
    let patterns: Vec<IrPattern> = (0..4000).map(|i| plain(&format!("hash{i:032}"))).collect();
    let matchers: Vec<ValueMatcher<'_>> = patterns
        .iter()
        .map(|p| str_matcher(IrStrOp::Contains, p, false))
        .collect();
    let filter = element_filter(&matchers).unwrap();
    let regexes: Vec<&str> = filter.split("@ like_regex \"").skip(1).collect();
    assert!(regexes.len() > 1, "{}", regexes.len());
    for re in &regexes {
        let re = &re[..re.find("\" flag \"s\"").unwrap()];
        assert!(re.len() < MAX_REGEX_BYTES, "{}", re.len());
    }
    assert!(filter.starts_with("(@.type() == \"string\" && (@ like_regex \""));
    assert_eq!(filter.matches("(?:").count(), 4000);
}

#[test]
fn path_strings_escape_quotes_backslashes_and_controls() {
    assert_eq!(path_string("a\"b\\c\nd"), "\"a\\\"b\\\\c\\u000ad\"");
}

#[test]
fn the_path_predicate_tests_object_free_values_in_strict_mode() {
    let p = plain("x");
    let sql = any_element("v", &[str_matcher(IrStrOp::Exact, &p, false)]).unwrap();
    assert!(sql.starts_with(
        "(CASE WHEN jsonb_path_exists(v, 'strict $.** ? (@.type() == \"object\")') THEN jsonb_path_exists(v, 'lax $[*][*]"
    ));
    assert_eq!(sql.matches("[*]").count(), LAX_ARRAY_STEPS);
    assert!(sql.ends_with(
        "ELSE jsonb_path_exists(v, 'strict $.** ? ((@.type() == \"string\" && @ like_regex \"(?:^x$)\" flag \"s\"))') END)"
    ));
}

fn pattern_strategy() -> impl Strategy<Value = IrPattern> {
    let part = prop_oneof![
        4 => "[aAkKß.%_ǅǆİi\u{212a}\u{17f}xX(]{1,3}".prop_map(IrPatternPart::Literal),
        1 => Just(IrPatternPart::WildcardMulti),
        1 => Just(IrPatternPart::WildcardSingle),
    ];
    prop::collection::vec(part, 0..5).prop_map(|parts| IrPattern { parts })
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
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn string_regexes_match_what_ilike_matches(
        op in op_strategy(),
        pattern in pattern_strategy(),
        case_insensitive: bool,
        text in "[aAkKß.%_ǅǆİi\u{212a}\u{17f}xX(\n]{0,8}",
    ) {
        let re = Regex::new(&format!("(?s){}", str_regex(op, &pattern, case_insensitive))).unwrap();
        prop_assert_eq!(re.is_match(&text), like(&text, op, &pattern, case_insensitive));
    }

    #[test]
    fn ipv4_regexes_match_the_addresses_of_the_network(
        net in any::<u32>(),
        prefix in 0u32..=32,
        addr in any::<u32>(),
        tweak in prop_oneof![Just(""), Just("0"), Just(" "), Just(".0")],
    ) {
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        let net = Ipv4Addr::from(net & mask);
        let re = Regex::new(&ipv4_regex(&format!("{net}/{prefix}")).unwrap()).unwrap();
        let addr = Ipv4Addr::from(addr);
        prop_assert_eq!(re.is_match(&addr.to_string()), u32::from(addr) & mask == u32::from(net));
        let near = format!("{tweak}{addr}");
        let parsed = near.parse::<Ipv4Addr>().ok();
        prop_assert_eq!(
            re.is_match(&near),
            parsed.is_some_and(|a| u32::from(a) & mask == u32::from(net))
        );
    }
}
