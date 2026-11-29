use super::*;
use proptest::prelude::*;
use regex::Regex;
use regex_syntax::ast::Ast;

/// Whether every bound in `pattern` fits `limit`, the way the engine checks
/// it: PostgreSQL bound by bound, Go's RE2 also through nested products,
/// taking an unbounded repetition's minimum as its count.
fn engine_accepts(pattern: &str, limit: Limit) -> bool {
    fn walk(ast: &Ast, limit: Limit, budget: u64) -> bool {
        match ast {
            Ast::Repetition(rep) => {
                let count = match &rep.op.kind {
                    RepetitionKind::Range(RepetitionRange::Exactly(m)) => (*m, *m),
                    RepetitionKind::Range(RepetitionRange::AtLeast(m)) => (*m, *m),
                    RepetitionKind::Range(RepetitionRange::Bounded(m, n)) => (*m, *n),
                    _ => return walk(&rep.ast, limit, budget),
                };
                match limit {
                    Limit::Bound(n) => {
                        count.0 <= n && count.1 <= n && walk(&rep.ast, limit, budget)
                    }
                    Limit::Product(n) => {
                        let m = u64::from(count.1);
                        if count.0 > n || count.1 > n || m > budget {
                            return false;
                        }
                        let inner = budget.checked_div(m).unwrap_or(budget);
                        walk(&rep.ast, limit, inner)
                    }
                }
            }
            Ast::Group(group) => walk(&group.ast, limit, budget),
            Ast::Alternation(alt) => alt.asts.iter().all(|a| walk(a, limit, budget)),
            Ast::Concat(concat) => concat.asts.iter().all(|a| walk(a, limit, budget)),
            _ => true,
        }
    }
    let ast = ParserBuilder::new().build().parse(pattern).unwrap();
    let budget = match limit {
        Limit::Bound(_) => u64::MAX,
        Limit::Product(n) => u64::from(n),
    };
    walk(&ast, limit, budget)
}

const LIMITS: [Limit; 2] = [
    Limit::Bound(POSTGRES_MAX_BOUND),
    Limit::Product(RE2_MAX_REPEAT),
];

/// Assert that the rewrite of `pattern` is accepted by the engine and
/// matches every haystack exactly when the original does.
fn assert_equivalent(pattern: &str, haystacks: &[String]) {
    let original = Regex::new(pattern).unwrap();
    for limit in LIMITS {
        let rewritten = rewrite(pattern, limit);
        assert!(
            engine_accepts(&rewritten, limit),
            "{limit:?} refuses {rewritten} (from {pattern})"
        );
        let re = Regex::new(&rewritten).unwrap();
        for h in haystacks {
            assert_eq!(
                re.is_match(h),
                original.is_match(h),
                "{limit:?}: {pattern} -> {rewritten} on {} chars",
                h.len()
            );
        }
    }
}

#[test]
fn the_sigmahq_patterns_rewrite_within_the_limits() {
    let csc = r"(?:[Pp]rogram[Dd]ata|%(?:[Ll]ocal)?[Aa]pp[Dd]ata%|\\[Aa]pp[Dd]ata\\(?:[Ll]ocal(?:[Ll]ow)?|[Rr]oaming))\\[^\\]{1,256}$";
    let mut haystacks = Vec::new();
    for n in [0, 1, 255, 256, 257] {
        haystacks.push(format!("C:\\ProgramData\\{}", "x".repeat(n)));
        haystacks.push(format!("%AppData%\\{}", "y".repeat(n)));
    }
    assert_equivalent(csc, &haystacks);
    assert_eq!(
        rewrite(csc, Limit::Bound(POSTGRES_MAX_BOUND)),
        csc.replace(r"[^\\]{1,256}", r"(?:[^\\]){1}(?:[^\\]){0,255}")
    );
    // Go's RE2 accepts 256, so the pattern stays as written.
    assert_eq!(rewrite(csc, Limit::Product(RE2_MAX_REPEAT)), csc);

    let long = ".{1000,}";
    let haystacks: Vec<String> = [0, 999, 1000, 1001, 3000]
        .iter()
        .map(|n| "a".repeat(*n))
        .collect();
    assert_equivalent(long, &haystacks);
    assert_eq!(
        rewrite(long, Limit::Bound(POSTGRES_MAX_BOUND)),
        "(?:(?:.){255}){3}(?:.){235}(?:.)*"
    );
    assert_eq!(rewrite(long, Limit::Product(RE2_MAX_REPEAT)), long);
    assert_eq!(
        rewrite("^d{1001,1002}$", Limit::Product(RE2_MAX_REPEAT)),
        "^(?:d){1000}(?:d)(?:d){0,1}$"
    );
}

#[test]
fn patterns_within_the_limits_are_left_alone() {
    for pattern in [
        r"a{3,255}",
        r"(?i)\bcmd\.exe\b",
        r"x{0,1000}",
        r"[a{300}]",
        "plain",
    ] {
        assert_eq!(rewrite(pattern, Limit::Bound(1000)), pattern);
    }
    assert_eq!(
        rewrite("a{3,255}", Limit::Bound(POSTGRES_MAX_BOUND)),
        "a{3,255}"
    );
    // A pattern the Rust parser refuses is passed through for the engine to
    // judge.
    assert_eq!(rewrite(r"(?<=a)b{300}", Limit::Bound(255)), r"(?<=a)b{300}");
}

#[test]
fn nested_products_past_re2_are_split_into_sequences() {
    let pattern = "^(?:a{100}){20}$";
    let rewritten = rewrite(pattern, Limit::Product(RE2_MAX_REPEAT));
    assert!(
        engine_accepts(&rewritten, Limit::Product(RE2_MAX_REPEAT)),
        "{rewritten}"
    );
    assert_eq!(rewrite(pattern, Limit::Bound(POSTGRES_MAX_BOUND)), pattern);
    let haystacks: Vec<String> = [1999, 2000, 2001].iter().map(|n| "a".repeat(*n)).collect();
    assert_equivalent(pattern, &haystacks);
}

#[test]
fn boundaries_of_every_repetition_form_match_as_before() {
    let counts = [0u32, 1, 255, 256, 1000, 1001];
    for &m in &counts {
        for &n in counts.iter().filter(|&&n| n >= m) {
            let lengths: Vec<usize> = [m, n]
                .iter()
                .flat_map(|&c| [c.saturating_sub(1), c, c + 1])
                .map(|c| c as usize)
                .collect();
            for (pattern, unit, tail) in [
                (format!("^a{{{m},{n}}}$"), "a", ""),
                (format!("^a{{{m}}}$"), "a", ""),
                (format!("^a{{{m},}}$"), "a", ""),
                (format!("^(?:ab){{{m},{n}}}c$"), "ab", "c"),
                (format!("^(x|yz){{{m},{n}}}?$"), "yz", ""),
                (format!("[0-9]{{{m},{n}}}z"), "7", "z"),
            ] {
                let haystacks: Vec<String> = lengths
                    .iter()
                    .map(|&k| format!("{}{tail}", unit.repeat(k)))
                    .collect();
                assert_equivalent(&pattern, &haystacks);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn rewrites_match_the_same_strings(
        m in 0u32..1400,
        extra in prop::option::of(0u32..1400),
        unbounded in any::<bool>(),
        lazy in any::<bool>(),
        k in 0usize..3000,
        noise in "[ab]{0,3}",
    ) {
        let range = match (unbounded, extra) {
            (true, _) => format!("{{{m},}}"),
            (false, None) => format!("{{{m}}}"),
            (false, Some(e)) => format!("{{{m},{}}}", m + e),
        };
        let pattern = format!("^(?:a|bb){range}{}{noise}$", if lazy { "?" } else { "" });
        let haystack = format!("{}{noise}", "a".repeat(k));
        let original = Regex::new(&pattern).unwrap();
        for limit in LIMITS {
            let rewritten = rewrite(&pattern, limit);
            prop_assert!(engine_accepts(&rewritten, limit), "{} {}", pattern, rewritten);
            let re = Regex::new(&rewritten).unwrap();
            prop_assert_eq!(re.is_match(&haystack), original.is_match(&haystack));
        }
    }
}
