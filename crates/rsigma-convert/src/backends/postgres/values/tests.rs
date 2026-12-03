use super::*;

fn key(k: &str) -> Source {
    Source::Key {
        column: "data".into(),
        key: k.into(),
    }
}

fn path(ops: Vec<FieldOp>, root: Option<&str>, first_only: bool) -> Source {
    Source::Path {
        base: "data".into(),
        ops,
        root: root.map(|r| format!("data->'{r}'")),
        first_only,
    }
}

fn plain(s: &str) -> IrPattern {
    IrPattern {
        parts: vec![rsigma_ir::IrPatternPart::Literal(s.into())],
    }
}

#[test]
fn number_text_prints_integers_exactly_and_floats_without_an_exponent() {
    let t = text_of("v");
    assert!(t.starts_with("(CASE jsonb_typeof(v) WHEN 'number' THEN"));
    assert!(t.contains("scale((v)::numeric) = 0 AND (v)::numeric BETWEEN -9223372036854775808 AND 9223372036854775807 THEN (v)::numeric::text"));
    assert!(t.contains("END))::text::numeric::text END) ELSE"));
    assert!(!t.contains("trim_scale"));
    assert!(t.ends_with("ELSE (v) #>> '{}' END)"));
}

#[test]
fn number_text_names_infinities_without_a_numeric_cast() {
    let t = text_of("v");
    let infinity = "WHEN abs((v)::numeric) >= 2::numeric ^ 1024 - 2::numeric ^ 970 \
                    THEN (CASE WHEN (v)::numeric > 0 THEN 'Infinity' ELSE '-Infinity' END) \
                    ELSE ((CASE WHEN";
    let at = t.find(infinity).expect(&t);
    assert!(at < t.find("::text::numeric::text").unwrap(), "{t}");
}

#[test]
fn float8_conversion_saturates_outside_the_float8_range() {
    assert_eq!(
        float8_of("n"),
        "(CASE WHEN n = 0 OR abs(n) BETWEEN 1e-300 AND 1e300 THEN (n)::float8 \
         WHEN abs(n) >= 2::numeric ^ 1024 - 2::numeric ^ 970 THEN sign(n)::float8 * 'Infinity'::float8 \
         WHEN abs(n) * 2::numeric ^ 1075 <= 1 THEN 0::float8 * sign(n)::float8 \
         ELSE (n)::float8 END)"
    );
}

#[test]
fn index_steps_are_guarded_by_an_array_check() {
    let ops = vec![
        FieldOp::Key("a".into()),
        FieldOp::Index(0),
        FieldOp::Key("b".into()),
        FieldOp::Index(-1),
    ];
    assert_eq!(
        index_guards("data", &ops),
        [
            "jsonb_typeof(data->'a') = 'array'",
            "jsonb_typeof(data->'a'->0->'b') = 'array'"
        ]
    );
}

#[test]
fn a_top_level_key_keeps_the_text_predicate_as_its_string_arm() {
    let pattern = plain("1");
    let m = ValueMatcher::Str {
        op: IrStrOp::Contains,
        pattern: &pattern,
        case_insensitive: true,
    };
    let MatchParts::Split {
        inline,
        rest_guard,
        subquery,
    } = match_values_parts(&key("F"), &[m])
    else {
        panic!("a matcher that can match a number's text on a top-level key splits");
    };
    let i64 =
        format!("scale((data->'F')::numeric) = 0 AND (data->'F')::numeric BETWEEN {I64_RANGE}");
    assert_eq!(
        inline,
        format!(
            "((jsonb_typeof(data->'F') = 'string' AND data->>'F' ILIKE '%1%') OR \
             (jsonb_typeof(data->'F') = 'number' AND (CASE WHEN jsonb_typeof(data->'F') = 'number' \
             THEN {i64} AND (data->'F')::numeric::text ILIKE '%1%' END)))"
        )
    );
    assert_eq!(
        rest_guard,
        format!(
            "(jsonb_typeof(data->'F') IN ('number','boolean','array') AND \
             (CASE WHEN jsonb_typeof(data->'F') = 'number' THEN NOT ({i64}) ELSE true END))"
        )
    );
    assert!(
        subquery.starts_with("EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT data->'F' UNION ALL")
    );
    assert!(subquery.ends_with("AND (__sigma_s.t ILIKE '%1%'), false))"));
}

#[test]
fn a_matcher_with_a_path_predicate_needs_no_subquery() {
    let pattern = plain("x");
    let m = ValueMatcher::Str {
        op: IrStrOp::Contains,
        pattern: &pattern,
        case_insensitive: true,
    };
    let MatchParts::Inline(sql) = match_values_parts(&key("F"), std::slice::from_ref(&m)) else {
        panic!("a string matcher that cannot match a number's text needs no subquery");
    };
    assert!(
        sql.starts_with(
            "((jsonb_typeof(data->'F') = 'string' AND data->>'F' ILIKE '%x%') OR \
             (jsonb_typeof(data->'F') IN ('boolean','array') AND (CASE WHEN jsonb_path_exists(data->'F', "
        ),
        "{sql}"
    );
    assert!(!sql.contains("EXISTS ("), "{sql}");
    let MatchParts::Inline(sql) = match_values_parts(&Source::Value("v".into()), &[m]) else {
        panic!("a value source takes the path predicate too");
    };
    assert!(
        sql.starts_with("(CASE WHEN jsonb_typeof(v) = 'string' THEN (v) #>> '{}' ILIKE '%x%' ELSE (CASE WHEN jsonb_path_exists(v, "),
        "{sql}"
    );
    let MatchParts::Inline(sql) = match_values_parts(&key("F"), &[ValueMatcher::Bool(false)])
    else {
        panic!("a boolean matcher takes the path predicate");
    };
    assert!(
        sql.starts_with("(CASE WHEN jsonb_path_exists(data->'F', "),
        "{sql}"
    );
    let src = path(
        vec![FieldOp::Key("a".into()), FieldOp::Key("b".into())],
        None,
        false,
    );
    let m = ValueMatcher::Str {
        op: IrStrOp::Contains,
        pattern: &pattern,
        case_insensitive: true,
    };
    assert!(matches!(
        match_values_parts(&src, &[m]),
        MatchParts::Whole(_)
    ));
}

#[test]
fn a_dotted_path_takes_the_direct_chain_only_without_a_root_key() {
    let pattern = plain("x");
    let m = ValueMatcher::Str {
        op: IrStrOp::Exact,
        pattern: &pattern,
        case_insensitive: true,
    };
    let src = path(
        vec![FieldOp::Key("a".into()), FieldOp::Key("b".into())],
        Some("a.b"),
        false,
    );
    let MatchParts::Whole(sql) = match_values_parts(&src, &[m]) else {
        panic!("a path is one expression");
    };
    assert!(sql.starts_with(&format!(
        "(CASE WHEN jsonb_typeof(data->'a'->'b') = 'string' AND (data->'a.b') IS NULL THEN data->'a'->>'b' ILIKE 'x' \
         WHEN (CASE WHEN jsonb_typeof(data->'a'->'b') = 'number' AND (data->'a.b') IS NULL \
         THEN scale((data->'a'->'b')::numeric) = 0 AND (data->'a'->'b')::numeric BETWEEN {I64_RANGE} ELSE false END) \
         THEN (data->'a'->'b')::numeric::text ILIKE 'x' \
         ELSE EXISTS (WITH RECURSIVE __sigma_w(v, i) AS (SELECT CASE WHEN (data->'a.b') IS NOT NULL THEN data->'a.b' ELSE data END"
    )));
    assert!(!sql.contains("ORDER BY"));
}

#[test]
fn a_path_inside_an_array_element_keeps_the_first_value() {
    let src = path(vec![FieldOp::Key("k".into())], None, true);
    let ctes = src.walker_ctes("__sigma");
    assert!(ctes.contains("WITH ORDINALITY AS __sigma_y(v, n)"));
    assert!(ctes.ends_with("ORDER BY __sigma_w.o LIMIT 1)"));
}

#[test]
fn numeric_matchers_read_every_candidate_as_a_number() {
    let MatchParts::Split {
        inline,
        rest_guard,
        subquery: sql,
    } = match_values_parts(&key("F"), &[ValueMatcher::Num(NumOp::Gt, 4.into())])
    else {
        panic!("an integer literal on a top-level key splits");
    };
    assert!(
        inline.ends_with("AND (data->'F')::numeric > 4 END))"),
        "{inline}"
    );
    assert!(
        rest_guard.starts_with("(jsonb_typeof(data->'F') IN ('number','string','boolean','array')"),
        "{rest_guard}"
    );
    assert!(sql.starts_with("EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT data->'F'"));
    assert!(sql.contains("AS i, "));
    assert!(sql.contains("AS f) AS __sigma_s"));
    assert!(sql.contains(
        "(CASE WHEN __sigma_s.i IS NOT NULL THEN __sigma_s.i > 4 ELSE COALESCE((CASE WHEN __sigma_s.f IS NULL THEN NULL"
    ));
}

#[test]
fn integer_lists_compare_in_one_in_list_and_floats_read_every_candidate() {
    let eq = |n: i64| ValueMatcher::Num(NumOp::Eq, n.into());
    let MatchParts::Split { inline, .. } = match_values_parts(&key("F"), &[eq(4), eq(5)]) else {
        panic!("integer literals on a top-level key split");
    };
    assert!(
        inline.ends_with("AND (data->'F')::numeric IN (4, 5) END))"),
        "{inline}"
    );
    let float = ValueMatcher::Num(NumOp::Gt, NumericLiteral::Float(1.5));
    assert!(matches!(
        match_values_parts(&key("F"), &[float]),
        MatchParts::Whole(sql) if sql.starts_with("EXISTS (")
    ));
}

#[test]
fn float_literals_compare_within_epsilon_and_nan_never_matches() {
    let c = Candidate {
        v: "v",
        t: "t",
        i: "i",
        f: "f",
    };
    assert_eq!(
        numeric_predicate(&c, NumOp::Eq, 0.5.into()),
        "(CASE WHEN abs(COALESCE((i)::float8, f)) < 2 THEN abs(COALESCE((i)::float8, f) - '0.5'::float8) < 2.220446049250313e-16 \
         WHEN abs(COALESCE((i)::float8, f)) = 'Infinity'::float8 THEN false ELSE COALESCE((i)::float8, f) = '0.5'::float8 END)"
    );
    assert_eq!(
        numeric_predicate(&c, NumOp::Lt, 1e300.into()),
        "COALESCE((i)::float8, f) < '1e300'::float8"
    );
    assert_eq!(numeric_predicate(&c, NumOp::Lt, f64::NAN.into()), "false");
    assert_eq!(
        numeric_predicate(&c, NumOp::Gte, f64::INFINITY.into()),
        "COALESCE((i)::float8, f) >= 'inf'::float8"
    );
}

#[test]
fn booleans_accept_the_evaluators_words_and_numbers() {
    let c = Candidate {
        v: "v",
        t: "t",
        i: "i",
        f: "f",
    };
    assert_eq!(
        ValueMatcher::Bool(false).on_candidate(&c),
        "(CASE jsonb_typeof(v) WHEN 'boolean' THEN t = 'false' WHEN 'string' THEN lower(t) IN ('false','0','no') \
         WHEN 'number' THEN (i = 0 OR f = 0) END)"
    );
}

#[test]
fn field_ref_compares_single_strings_directly() {
    let (sql, over_cap) = field_ref(&key("A"), &key("B"), IrStrOp::Exact, true);
    assert_eq!(over_cap, None);
    assert!(sql.starts_with(
        "(CASE WHEN jsonb_typeof(data->'A') = 'string' AND jsonb_typeof(data->'B') = 'string' \
         THEN lower((data->>'A')) = lower((data->>'B')) ELSE EXISTS (WITH RECURSIVE __sigma_a_c(v) AS (SELECT data->'A'"
    ));
    assert!(sql.contains(
        "WHERE jsonb_typeof(__sigma_a_r.v) IN ('string','number','boolean') \
         INTERSECT SELECT __sigma_b_s.t FROM __sigma_b_c AS __sigma_b_r CROSS JOIN LATERAL"
    ));
    assert!(
        sql.ends_with("WHERE jsonb_typeof(__sigma_b_r.v) IN ('string','number','boolean')) END)")
    );
    let (cased, _) = field_ref(&key("A"), &key("B"), IrStrOp::EndsWith, false);
    assert!(cased.contains("THEN right((data->>'A'), char_length((data->>'B'))) = (data->>'B')"));
    assert!(!cased.contains("lower("));
}

#[test]
fn field_ref_substrings_return_their_over_cap_test() {
    let (sql, over_cap) = field_ref(&key("A"), &key("B"), IrStrOp::Contains, true);
    assert!(!sql.contains("INTERSECT"), "{sql}");
    assert!(!sql.contains("LIMIT 1025"), "{sql}");
    assert!(!sql.contains("THEN true"), "{sql}");
    assert!(
        sql.contains("SELECT 1 FROM (SELECT __sigma_a_s.t AS t FROM __sigma_a_c AS __sigma_a_r")
    );
    assert!(sql.contains(
        "WHERE jsonb_typeof(__sigma_a_r.v) IN ('string','number','boolean') LIMIT 1024) AS __sigma_a_l, \
         (SELECT __sigma_b_s.t AS t FROM __sigma_b_c AS __sigma_b_r"
    ));
    assert!(sql.ends_with(
        "WHERE jsonb_typeof(__sigma_b_r.v) IN ('string','number','boolean') LIMIT 1024) AS __sigma_b_l \
         WHERE COALESCE(strpos(__sigma_a_l.t, __sigma_b_l.t) > 0, false)) END)"
    ));

    let over_cap = over_cap.expect("a substring operator has an over-cap test");
    assert!(over_cap.starts_with(
        "(CASE WHEN jsonb_typeof(data->'A') = 'string' AND jsonb_typeof(data->'B') = 'string' \
         THEN false ELSE EXISTS (WITH RECURSIVE __sigma_a_c(v) AS (SELECT data->'A'"
    ));
    assert!(over_cap.contains(
        "SELECT 1 WHERE (SELECT count(*) FROM (SELECT 1 FROM __sigma_a_c AS __sigma_a_r CROSS JOIN LATERAL"
    ));
    assert!(over_cap.contains(
        "WHERE jsonb_typeof(__sigma_a_r.v) IN ('string','number','boolean') LIMIT 1025) AS __sigma_a_n) > 1024 \
         OR (SELECT count(*) FROM (SELECT 1 FROM __sigma_b_c AS __sigma_b_r CROSS JOIN LATERAL"
    ));
    assert!(over_cap.ends_with(
        "WHERE jsonb_typeof(__sigma_b_r.v) IN ('string','number','boolean') LIMIT 1025) AS __sigma_b_n) > 1024) END)"
    ));
    assert!(!over_cap.contains("strpos"), "{over_cap}");
}

#[test]
fn members_of_a_value_and_of_a_path() {
    assert_eq!(
        Source::Value("x".into()).members(),
        "(CASE WHEN x IS NULL OR jsonb_typeof(x) = 'null' THEN '[]'::jsonb \
         WHEN jsonb_typeof(x) = 'array' THEN x ELSE jsonb_build_array(x) END)"
    );
    let m = path(
        vec![FieldOp::Key("a".into()), FieldOp::Key("b".into())],
        Some("a.b"),
        false,
    )
    .members();
    assert!(m.starts_with("(WITH RECURSIVE __sigma_w(v, i) AS"));
    assert!(m.contains("THEN CASE WHEN (jsonb_agg(__sigma_m.v) -> 0) IS NULL"));
    assert!(m.ends_with(
        "ELSE COALESCE(jsonb_agg(__sigma_m.v), '[]'::jsonb) END FROM __sigma_v AS __sigma_m)"
    ));
}
