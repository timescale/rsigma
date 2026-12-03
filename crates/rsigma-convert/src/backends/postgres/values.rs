//! Value matching over JSONB values, the way the evaluator matches event
//! values.
//!
//! A field's values are what the evaluator collects for its path: the value
//! under a root key equal to the whole path, or else the values a walk
//! reaches, where a key step on an array visits every element and an index
//! step selects one element of an array. Each collected value matches
//! through any scalar it holds at any array depth; nulls and objects never
//! match. Strings compare as themselves, and numbers and booleans as the
//! evaluator prints them.

use rsigma_ir::{IrPattern, IrStrOp, NumericLiteral};

use super::jsonb::FieldOp;
use super::{cidr_predicate, jsonpath, str_predicate, string_literal};

/// The `jsonb_typeof` names of the values a matcher can match.
pub(super) const SCALAR_TYPES: &str = "('string','number','boolean')";

/// The `i64` range, as a `BETWEEN` operand.
const I64_RANGE: &str = "-9223372036854775808 AND 9223372036854775807";

/// The midpoint between `f64::MAX` and 2^1024, from which Rust's `f64`
/// parsing rounds a magnitude to an infinity.
const FLOAT8_OVERFLOW: &str = "2::numeric ^ 1024 - 2::numeric ^ 970";

/// The `numeric` `n` as the nearest `float8`, as Rust's `f64` parsing rounds
/// it. A plain cast fails past the `float8` range, where Rust saturates to an
/// infinity or to a zero of the same sign: at or above the midpoint between
/// `f64::MAX` and 2^1024, and at or below half the smallest subnormal,
/// 2^-1075. The infinity test comes first: `numeric` holds magnitudes up to
/// 10^131072, so scaling a larger one by 2^1075 would overflow it.
fn float8_of(n: &str) -> String {
    format!(
        "(CASE WHEN {n} = 0 OR abs({n}) BETWEEN 1e-300 AND 1e300 THEN ({n})::float8 \
         WHEN abs({n}) >= {FLOAT8_OVERFLOW} THEN sign({n})::float8 * 'Infinity'::float8 \
         WHEN abs({n}) * 2::numeric ^ 1075 <= 1 THEN 0::float8 * sign({n})::float8 \
         ELSE ({n})::float8 END)"
    )
}

/// Whether the `numeric` `n` is an integer in the `i64` range, which the
/// evaluator reads as an integer rather than a float.
fn is_i64(n: &str) -> String {
    format!("scale({n}) = 0 AND {n} BETWEEN {I64_RANGE}")
}

/// The text of the jsonb scalar `v` as the evaluator prints it: a string as
/// is, a boolean as `true` or `false`, an `i64` integer in decimal, and any
/// other number as its `f64` value in the shortest round-trip digits without
/// an exponent (`1.0` is `1`, `1e300` is `1` and 300 zeros). The `float8`
/// text is those digits, with no trailing zeros, from PostgreSQL 12 on while
/// `extra_float_digits` is positive, as it is by default; reading it as
/// `numeric` drops the exponent. A number past the `float8` range is
/// `Infinity` or `-Infinity`, which `numeric` cannot read before
/// PostgreSQL 14.
pub(super) fn text_of(v: &str) -> String {
    let n = format!("({v})::numeric");
    format!(
        "(CASE jsonb_typeof({v}) WHEN 'number' THEN (CASE WHEN {} THEN {n}::text \
         WHEN abs({n}) >= {FLOAT8_OVERFLOW} THEN (CASE WHEN {n} > 0 THEN 'Infinity' ELSE '-Infinity' END) \
         ELSE ({})::text::numeric::text END) ELSE ({v}) #>> '{{}}' END)",
        is_i64(&n),
        float8_of(&n)
    )
}

/// The jsonb scalar `v` as an exact integer (`numeric`) when the evaluator
/// reads it as an `i64`: a JSON integer in range, or a string of decimal
/// digits in range. NULL otherwise.
fn int_of(v: &str) -> String {
    let n = format!("({v})::numeric");
    let s = format!("(({v}) #>> '{{}}')");
    format!(
        "(CASE jsonb_typeof({v}) WHEN 'number' THEN (CASE WHEN {} THEN {n} END) \
         WHEN 'string' THEN (CASE WHEN {s} ~ '^[+-]?[0-9]+$' AND length({s}) <= 1001 \
         THEN (CASE WHEN {s}::numeric BETWEEN {I64_RANGE} THEN {s}::numeric END) END) END)",
        is_i64(&n)
    )
}

/// The jsonb scalar `v` as the `f64` the evaluator reads: a JSON number, or
/// a string in Rust's `f64` grammar (`inf` and `infinity` in any case, a
/// decimal with an optional exponent). NaN never matches, so a `nan` string
/// is NULL, as is any other value. An exponent of five or more digits
/// saturates to zero or an infinity, which `numeric` cannot hold; a string
/// longer than 1001 characters is not read, so the cast cannot overflow.
fn float_of(v: &str) -> String {
    let n = format!("({v})::numeric");
    let s = format!("(({v}) #>> '{{}}')");
    format!(
        "(CASE jsonb_typeof({v}) WHEN 'number' THEN {} WHEN 'string' THEN (CASE \
         WHEN {s} ~* '^[+-]?inf(inity)?$' THEN (CASE WHEN left({s}, 1) = '-' THEN '-Infinity' ELSE 'Infinity' END)::float8 \
         WHEN length({s}) <= 1001 AND {s} ~ '^[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?[0-9]+)?$' THEN (CASE \
         WHEN {s} ~ '[eE][+-]?0*[1-9][0-9]{{4,}}$' THEN (CASE WHEN {s} ~ '^[+-]?0*[.]?0*[eE]' OR {s} ~ '[eE]-' THEN 0::float8 \
         WHEN left({s}, 1) = '-' THEN '-Infinity'::float8 ELSE 'Infinity'::float8 END) \
         ELSE {} END) END) END)",
        float8_of(&n),
        float8_of(&format!("{s}::numeric"))
    )
}

/// A numeric comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NumOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

impl NumOp {
    pub(super) fn sql(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
        }
    }
}

/// A float literal as a `float8` constant.
fn float8_literal(x: f64) -> String {
    format!("'{x:?}'::float8")
}

/// A candidate value and the columns derived from it.
pub(super) struct Candidate<'a> {
    /// The jsonb scalar.
    pub v: &'a str,
    /// [`text_of`] the value.
    pub t: &'a str,
    /// [`int_of`] the value.
    pub i: &'a str,
    /// [`float_of`] the value.
    pub f: &'a str,
}

/// Which derived columns a predicate reads.
#[derive(Debug, Clone, Copy, Default)]
struct Needs {
    text: bool,
    numbers: bool,
}

/// A value matcher on a field.
#[derive(Debug, Clone)]
pub(super) enum ValueMatcher<'a> {
    Str {
        op: IrStrOp,
        pattern: &'a IrPattern,
        case_insensitive: bool,
    },
    /// A regex, with its flags applied to the pattern text.
    Regex {
        pattern: String,
        case_insensitive: bool,
    },
    Cidr(&'a str),
    Num(NumOp, NumericLiteral),
    Bool(bool),
}

impl ValueMatcher<'_> {
    /// Whether the matcher compares the value's text, so a string value can
    /// be tested on its text alone.
    pub(super) fn is_textual(&self) -> bool {
        matches!(self, Self::Str { .. } | Self::Regex { .. } | Self::Cidr(_))
    }

    fn needs(&self) -> Needs {
        match self {
            Self::Str { .. } | Self::Regex { .. } | Self::Cidr(_) => Needs {
                text: true,
                numbers: false,
            },
            Self::Num(..) => Needs {
                text: false,
                numbers: true,
            },
            Self::Bool(_) => Needs {
                text: true,
                numbers: true,
            },
        }
    }

    /// The predicate on `t`, the text of a string value. Only for
    /// [`is_textual`](Self::is_textual) matchers.
    pub(super) fn on_text(&self, t: &str) -> String {
        match self {
            Self::Str {
                op,
                pattern,
                case_insensitive,
            } => str_predicate(t, *op, pattern, *case_insensitive),
            Self::Regex {
                pattern,
                case_insensitive,
            } => {
                let op = if *case_insensitive { "~*" } else { "~" };
                format!("{t} {op} {}", string_literal(pattern))
            }
            Self::Cidr(net) => cidr_predicate(t, net, true),
            Self::Num(..) | Self::Bool(_) => unreachable!("not a textual matcher"),
        }
    }

    /// The predicate on a scalar candidate.
    fn on_candidate(&self, c: &Candidate<'_>) -> String {
        match self {
            Self::Str { .. } | Self::Regex { .. } => self.on_text(c.t),
            Self::Cidr(_) => format!(
                "(jsonb_typeof({}) = 'string' AND {})",
                c.v,
                self.on_text(c.t)
            ),
            Self::Num(op, lit) => numeric_predicate(c, *op, *lit),
            Self::Bool(b) => {
                let (word, words, one) = if *b {
                    ("true", "('true','1','yes')", 1)
                } else {
                    ("false", "('false','0','no')", 0)
                };
                format!(
                    "(CASE jsonb_typeof({v}) WHEN 'boolean' THEN {t} = '{word}' \
                     WHEN 'string' THEN lower({t}) IN {words} \
                     WHEN 'number' THEN ({i} = {one} OR {f} = {one}) END)",
                    v = c.v,
                    t = c.t,
                    i = c.i,
                    f = c.f
                )
            }
        }
    }
}

/// A numeric comparison of a candidate with a literal, as the evaluator
/// compares: integers exactly; an integer literal against a float value
/// exactly, through the float's floor (a `float8` to `numeric` cast keeps
/// only 15 digits); a float literal against the value as an `f64`, with
/// equality within `f64::EPSILON`. A NaN literal matches nothing.
fn numeric_predicate(c: &Candidate<'_>, op: NumOp, lit: NumericLiteral) -> String {
    let (i, f, o) = (c.i, c.f, op.sql());
    match lit {
        NumericLiteral::Integer(n) => format!(
            "(CASE WHEN {i} IS NOT NULL THEN {i} {o} {n} ELSE COALESCE((CASE WHEN {f} IS NULL THEN NULL \
             WHEN {f} >= 9223372036854775808::float8 THEN 1 WHEN {f} < -9223372036854775808::float8 THEN -1 \
             WHEN floor({f})::bigint > {n} THEN 1 WHEN floor({f})::bigint < {n} THEN -1 \
             WHEN {f} > floor({f}) THEN 1 ELSE 0 END) {o} 0, false) END)"
        ),
        NumericLiteral::Float(x) if x.is_nan() => "false".to_string(),
        NumericLiteral::Float(x) => {
            let g = format!("COALESCE(({i})::float8, {f})");
            let x = float8_literal(x);
            match op {
                NumOp::Eq => format!(
                    "(CASE WHEN abs({g}) < 2 THEN abs({g} - {x}) < 2.220446049250313e-16 \
                     WHEN abs({g}) = 'Infinity'::float8 THEN false ELSE {g} = {x} END)"
                ),
                _ => format!("{g} {o} {x}"),
            }
        }
    }
}

/// Where a field's values come from, as jsonb.
#[derive(Debug, Clone)]
pub(super) enum Source {
    /// A top-level key of the JSONB column, which the evaluator reads
    /// directly.
    Key { column: String, key: String },
    /// A jsonb expression holding the field's value: a column through
    /// `to_jsonb`, or an array element.
    Value(String),
    /// A path walked from `base`.
    Path {
        base: String,
        ops: Vec<FieldOp>,
        /// The value under a root key equal to the whole path, which the
        /// evaluator takes instead of walking when it is present.
        root: Option<String>,
        /// Keep only the first value in document order, as the evaluator
        /// resolves a field inside an array element.
        first_only: bool,
    },
}

/// `expr` followed by `ops` as `->` steps (`->>` on the last one with
/// `as_text`), unguarded.
fn chain(base: &str, ops: &[FieldOp], as_text: bool) -> String {
    let mut expr = base.to_string();
    for (j, op) in ops.iter().enumerate() {
        let arrow = if as_text && j + 1 == ops.len() {
            "->>"
        } else {
            "->"
        };
        match op {
            FieldOp::Key(k) => {
                expr.push_str(arrow);
                expr.push_str(&string_literal(k));
            }
            FieldOp::Index(n) => {
                expr.push_str(arrow);
                expr.push_str(&n.to_string());
            }
        }
    }
    expr
}

/// The conditions under which `chain(base, ops)` is the one value a walk
/// reaches: every index step applies to an array, since PostgreSQL returns
/// a scalar itself for `scalar -> 0`. Key steps need no guard, since `->`
/// with a key is NULL on an array.
pub(super) fn index_guards(base: &str, ops: &[FieldOp]) -> Vec<String> {
    ops.iter()
        .enumerate()
        .filter(|(_, op)| matches!(op, FieldOp::Index(_)))
        .map(|(j, _)| format!("jsonb_typeof({}) = 'array'", chain(base, &ops[..j], false)))
        .collect()
}

impl Source {
    /// The value as one jsonb expression and the condition under which it
    /// is the only value of the field. `None` is always true.
    fn direct(&self) -> (String, Option<String>) {
        match self {
            Self::Key { column, key } => (format!("{column}->{}", string_literal(key)), None),
            Self::Value(v) => (v.clone(), None),
            Self::Path {
                base, ops, root, ..
            } => {
                let mut guards = index_guards(base, ops);
                if let Some(root) = root {
                    guards.insert(0, format!("({root}) IS NULL"));
                }
                (
                    chain(base, ops, false),
                    (!guards.is_empty()).then(|| guards.join(" AND ")),
                )
            }
        }
    }

    /// The text of a string value under the [`direct`](Self::direct)
    /// condition.
    fn direct_text(&self) -> String {
        match self {
            Self::Key { column, key } => format!("{column}->>{}", string_literal(key)),
            Self::Value(v) => format!("({v}) #>> '{{}}'"),
            Self::Path { base, ops, .. } => chain(base, ops, true),
        }
    }

    /// CTEs, prefixed with `p`, ending in `{p}_c(v)`: every value of the
    /// field and every element of an array among them, at any depth.
    fn candidate_ctes(&self, p: &str) -> String {
        // The array test filters the work table rather than guarding the
        // function argument, and `unnest` of an array is estimated at 10 rows
        // where `jsonb_array_elements` is estimated at 100, which keeps the
        // planner's cost, and with it JIT compilation, proportionate.
        let descend = format!(
            "UNION ALL SELECT {p}_x.v FROM {p}_c AS {p}_d CROSS JOIN LATERAL \
             unnest(ARRAY(SELECT jsonb_array_elements({p}_d.v))) AS {p}_x(v) \
             WHERE jsonb_typeof({p}_d.v) = 'array')"
        );
        match self {
            Self::Key { .. } | Self::Value(_) => {
                let (v, _) = self.direct();
                format!("{p}_c(v) AS (SELECT {v} {descend}")
            }
            Self::Path { .. } => format!(
                "{}, {p}_c(v) AS (SELECT {p}_h.v FROM {p}_v AS {p}_h {descend}",
                self.walker_ctes(p)
            ),
        }
    }

    /// The path walk, as CTEs prefixed with `p` ending in `{p}_v(v)`, the
    /// values the evaluator collects for the path.
    fn walker_ctes(&self, p: &str) -> String {
        let Self::Path {
            base,
            ops,
            root,
            first_only,
        } = self
        else {
            let (v, _) = self.direct();
            return format!("{p}_v(v) AS (SELECT {v})");
        };
        let n = ops.len();
        let kinds = ops
            .iter()
            .map(|op| match op {
                FieldOp::Key(_) => "'k'",
                FieldOp::Index(_) => "'i'",
            })
            .collect::<Vec<_>>()
            .join(",");
        let args = ops
            .iter()
            .map(|op| match op {
                FieldOp::Key(k) => string_literal(k),
                FieldOp::Index(i) => format!("'{i}'"),
            })
            .collect::<Vec<_>>()
            .join(",");
        let (k, a) = (format!("(ARRAY[{kinds}])"), format!("(ARRAY[{args}])"));
        let (start, start_step) = match root {
            Some(root) => (
                format!("CASE WHEN ({root}) IS NOT NULL THEN {root} ELSE {base} END"),
                format!("CASE WHEN ({root}) IS NOT NULL THEN {} ELSE 1 END", n + 1),
            ),
            None => (base.clone(), "1".to_string()),
        };
        let w = format!("{p}_w");
        let (order_col, order_start, order_step, ordinality, order_out) = if *first_only {
            (
                ", o",
                ", '{}'::int[]",
                format!(", {w}.o || {p}_y.n::int"),
                " WITH ORDINALITY",
                format!(" ORDER BY {w}.o LIMIT 1"),
            )
        } else {
            ("", "", String::new(), "", String::new())
        };
        let y_cols = if *first_only { "v, n" } else { "v" };
        format!(
            "{w}(v, i{order_col}) AS (SELECT {start}, {start_step}{order_start} \
             UNION ALL SELECT {p}_y.v, CASE WHEN {k}[{w}.i] = 'k' AND jsonb_typeof({w}.v) = 'array' THEN {w}.i ELSE {w}.i + 1 END{order_step} \
             FROM {w} CROSS JOIN LATERAL unnest(ARRAY(SELECT jsonb_array_elements(CASE \
             WHEN {k}[{w}.i] = 'k' AND jsonb_typeof({w}.v) = 'array' THEN {w}.v \
             WHEN {k}[{w}.i] = 'k' AND jsonb_typeof({w}.v) = 'object' AND {w}.v ? {a}[{w}.i] THEN jsonb_build_array({w}.v -> {a}[{w}.i]) \
             WHEN {k}[{w}.i] = 'i' AND jsonb_typeof({w}.v) = 'array' AND ({w}.v -> {a}[{w}.i]::int) IS NOT NULL THEN jsonb_build_array({w}.v -> {a}[{w}.i]::int) \
             ELSE '[]'::jsonb END))){ordinality} AS {p}_y({y_cols}) WHERE {w}.i <= {n}), \
             {p}_v(v) AS (SELECT {w}.v FROM {w} WHERE {w}.i = {}{order_out})",
            n + 1
        )
    }

    /// `EXISTS` over the field's scalar candidates, with `preds` built on
    /// each one.
    fn candidates_exists(
        &self,
        p: &str,
        needs: Needs,
        preds: impl Fn(&Candidate<'_>) -> String,
    ) -> String {
        let r = format!("{p}_r");
        let v = format!("{r}.v");
        let mut cols = Vec::new();
        if needs.text {
            cols.push(format!("{} AS t", text_of(&v)));
        }
        if needs.numbers {
            cols.push(format!("{} AS i", int_of(&v)));
            cols.push(format!("{} AS f", float_of(&v)));
        }
        let s = format!("{p}_s");
        let (t, i, f) = (format!("{s}.t"), format!("{s}.i"), format!("{s}.f"));
        let c = Candidate {
            v: &v,
            t: &t,
            i: &i,
            f: &f,
        };
        // `COALESCE` hides the predicate's selectivity from the planner,
        // which otherwise expects no row to qualify and costs the `EXISTS` as
        // a scan of every candidate.
        format!(
            "EXISTS (WITH RECURSIVE {} SELECT 1 FROM {p}_c AS {r} CROSS JOIN LATERAL (SELECT {}) AS {s} \
             WHERE COALESCE(jsonb_typeof({v}) IN {SCALAR_TYPES} AND ({}), false))",
            self.candidate_ctes(p),
            cols.join(", "),
            preds(&c)
        )
    }

    /// Whether the field has a value, null included.
    pub(super) fn exists(&self) -> String {
        match self {
            Self::Key { .. } | Self::Value(_) => format!("{} IS NOT NULL", self.direct().0),
            Self::Path { .. } => {
                let (v, guard) = self.direct();
                format!(
                    "(CASE WHEN {v} IS NOT NULL{} THEN true ELSE EXISTS (WITH RECURSIVE {} SELECT 1 FROM __sigma_v) END)",
                    guard.map(|g| format!(" AND {g}")).unwrap_or_default(),
                    self.walker_ctes("__sigma")
                )
            }
        }
    }

    /// Whether the field is missing or null. Several values are an array,
    /// which is not null.
    pub(super) fn is_null(&self) -> String {
        match self {
            Self::Key { .. } => format!("{} IS NULL", self.direct_text()),
            Self::Value(v) => format!("({v} IS NULL OR jsonb_typeof({v}) = 'null')"),
            Self::Path { .. } => {
                let (v, guard) = self.direct();
                format!(
                    "(CASE WHEN {v} IS NOT NULL{} THEN jsonb_typeof({v}) = 'null' \
                     ELSE (WITH RECURSIVE {} SELECT count(*) = 0 OR (count(*) = 1 AND bool_and(jsonb_typeof(__sigma_n.v) = 'null')) \
                     FROM __sigma_v AS __sigma_n) END)",
                    guard.map(|g| format!(" AND {g}")).unwrap_or_default(),
                    self.walker_ctes("__sigma")
                )
            }
        }
    }

    /// The field's value as the members of an array block: an array's
    /// elements, one member for any other value, none for a missing or null
    /// value; several values of a path are the members themselves.
    pub(super) fn members(&self) -> String {
        let one = |x: &str| {
            format!(
                "CASE WHEN {x} IS NULL OR jsonb_typeof({x}) = 'null' THEN '[]'::jsonb \
                 WHEN jsonb_typeof({x}) = 'array' THEN {x} ELSE jsonb_build_array({x}) END"
            )
        };
        match self {
            Self::Key { .. } | Self::Value(_) => format!("({})", one(&self.direct().0)),
            Self::Path { .. } => format!(
                "(WITH RECURSIVE {} SELECT CASE WHEN count(*) = 1 THEN {} \
                 ELSE COALESCE(jsonb_agg(__sigma_m.v), '[]'::jsonb) END FROM __sigma_v AS __sigma_m)",
                self.walker_ctes("__sigma"),
                one("(jsonb_agg(__sigma_m.v) -> 0)")
            ),
        }
    }
}

/// Whether a value matcher list on `src` needs a subquery, which a
/// continuous aggregate cannot hold.
pub(super) fn match_values_parts(src: &Source, matchers: &[ValueMatcher<'_>]) -> MatchParts {
    if let Some(parts) = path_parts(src, matchers) {
        return parts;
    }
    let needs = matchers.iter().fold(Needs::default(), |acc, m| {
        let n = m.needs();
        Needs {
            text: acc.text || n.text,
            numbers: acc.numbers || n.numbers,
        }
    });
    let any = |c: &Candidate<'_>| {
        let preds: Vec<String> = matchers.iter().map(|m| m.on_candidate(c)).collect();
        preds.join(" OR ")
    };
    let exists = src.candidates_exists("__sigma", needs, any);
    let textual = matchers.iter().all(ValueMatcher::is_textual);
    let on_text = |t: &str| {
        let preds: Vec<String> = matchers.iter().map(|m| m.on_text(t)).collect();
        if preds.len() == 1 {
            preds.into_iter().next().unwrap_or_default()
        } else {
            format!("({})", preds.join(" OR "))
        }
    };
    let integers: Option<Vec<(NumOp, i64)>> = matchers
        .iter()
        .map(|m| match m {
            ValueMatcher::Num(op, NumericLiteral::Integer(n)) => Some((*op, *n)),
            _ => None,
        })
        .collect();
    let (x, guard) = src.direct();
    let n = format!("({x})::numeric");
    // An integer JSON number in the `i64` range is matched without the
    // subquery: textual matchers through its digits, which are its text,
    // and integer literals by `numeric` comparison.
    let on_integer = if textual {
        Some(on_text(&format!("{n}::text")))
    } else {
        integers.as_deref().map(|ints| integer_predicate(&n, ints))
    };
    let string_arm = textual.then(|| on_text(&src.direct_text()));
    match src {
        Source::Key { .. } if string_arm.is_some() || on_integer.is_some() => {
            let mut inline = Vec::new();
            let mut deferred = vec!["'boolean'", "'array'"];
            match &string_arm {
                Some(s) => inline.push(format!("(jsonb_typeof({x}) = 'string' AND {s})")),
                None => deferred.insert(0, "'string'"),
            }
            let rest_guard = match &on_integer {
                Some(i) => {
                    inline.push(format!(
                        "(jsonb_typeof({x}) = 'number' AND (CASE WHEN jsonb_typeof({x}) = 'number' \
                         THEN {} AND {i} END))",
                        is_i64(&n)
                    ));
                    format!(
                        "(jsonb_typeof({x}) IN ({}) AND (CASE WHEN jsonb_typeof({x}) = 'number' \
                         THEN NOT ({}) ELSE true END))",
                        ["'number'"]
                            .iter()
                            .chain(&deferred)
                            .copied()
                            .collect::<Vec<_>>()
                            .join(","),
                        is_i64(&n)
                    )
                }
                None => format!("jsonb_typeof({x}) IN ('number',{})", deferred.join(",")),
            };
            MatchParts::Split {
                inline: if inline.len() == 1 {
                    inline.remove(0)
                } else {
                    format!("({})", inline.join(" OR "))
                },
                rest_guard,
                subquery: exists,
            }
        }
        _ if string_arm.is_some() || on_integer.is_some() => {
            let guard = guard.map(|g| format!(" AND {g}")).unwrap_or_default();
            let mut arms = String::new();
            if let Some(s) = &string_arm {
                arms.push_str(&format!(
                    "WHEN jsonb_typeof({x}) = 'string'{guard} THEN {s} "
                ));
            }
            if let Some(i) = &on_integer {
                arms.push_str(&format!(
                    "WHEN (CASE WHEN jsonb_typeof({x}) = 'number'{guard} THEN {} ELSE false END) THEN {i} ",
                    is_i64(&n)
                ));
            }
            MatchParts::Whole(format!("(CASE {arms}ELSE {exists} END)"))
        }
        _ => MatchParts::Whole(exists),
    }
}

/// The value matchers on `src` without a subquery: a string value tested on
/// its text, any other value through [`jsonpath::any_element`]. `None` for
/// a walked path, which a path predicate cannot follow (lax mode unwraps
/// only one array level at a key step, and strict `.**` enters objects),
/// and for matchers without a path predicate.
fn path_parts(src: &Source, matchers: &[ValueMatcher<'_>]) -> Option<MatchParts> {
    if matches!(src, Source::Path { .. }) {
        return None;
    }
    let (x, _) = src.direct();
    let any = jsonpath::any_element(&x, matchers)?;
    if !matchers.iter().all(ValueMatcher::is_textual) {
        return Some(MatchParts::Inline(any));
    }
    let text = src.direct_text();
    let mut preds: Vec<String> = matchers.iter().map(|m| m.on_text(&text)).collect();
    let on_text = if preds.len() == 1 {
        preds.remove(0)
    } else {
        format!("({})", preds.join(" OR "))
    };
    // A textual matcher with a path predicate cannot match a number.
    Some(MatchParts::Inline(match src {
        Source::Key { .. } => format!(
            "((jsonb_typeof({x}) = 'string' AND {on_text}) OR \
             (jsonb_typeof({x}) IN ('boolean','array') AND {any}))"
        ),
        _ => format!("(CASE WHEN jsonb_typeof({x}) = 'string' THEN {on_text} ELSE {any} END)"),
    }))
}

/// Integer literal comparisons on the exact `numeric` `n`, any of them.
fn integer_predicate(n: &str, ints: &[(NumOp, i64)]) -> String {
    let eq: Vec<String> = ints
        .iter()
        .filter(|(op, _)| *op == NumOp::Eq)
        .map(|(_, v)| v.to_string())
        .collect();
    let mut preds = Vec::new();
    match eq.as_slice() {
        [] => {}
        [one] => preds.push(format!("{n} = {one}")),
        many => preds.push(format!("{n} IN ({})", many.join(", "))),
    }
    for (op, v) in ints.iter().filter(|(op, _)| *op != NumOp::Eq) {
        preds.push(format!("{n} {} {v}", op.sql()));
    }
    if preds.len() == 1 {
        preds.remove(0)
    } else {
        format!("({})", preds.join(" OR "))
    }
}

/// A value-matcher predicate, split where it needs a subquery.
pub(super) enum MatchParts {
    /// `(inline OR (rest_guard AND subquery))`, where only `subquery` needs a
    /// subquery.
    Split {
        inline: String,
        rest_guard: String,
        subquery: String,
    },
    /// One expression that needs a subquery.
    Whole(String),
    /// One expression without a subquery.
    Inline(String),
}

/// How many scalar candidates of each field a substring field reference
/// compares, which bounds its pairs at about a million per row.
pub(super) const FIELD_REF_SUBSTRING_CANDIDATES: usize = 1024;

/// A field-to-field comparison of the scalar candidates of `a` with those
/// of `b`, as text, with a direct comparison when both are single strings.
/// Equality intersects the two sets of texts, which PostgreSQL does by
/// hashing or sorting, so its work grows with the number of candidates
/// rather than of pairs. A substring operator has to test pairs, so it
/// compares only the first [`FIELD_REF_SUBSTRING_CANDIDATES`] candidates of
/// each field, and also returns the test for a row where either field has
/// more, which the query ORs onto its whole condition so no negation can
/// turn it off.
pub(super) fn field_ref(
    a: &Source,
    b: &Source,
    op: IrStrOp,
    case_insensitive: bool,
) -> (String, Option<String>) {
    let lower = |x: String| {
        if case_insensitive {
            format!("lower({x})")
        } else {
            x
        }
    };
    let cmp = |x: &str, y: &str| match op {
        IrStrOp::Exact => format!("{x} = {y}"),
        IrStrOp::Contains => format!("strpos({x}, {y}) > 0"),
        IrStrOp::StartsWith => format!("strpos({x}, {y}) = 1"),
        IrStrOp::EndsWith => format!("right({x}, char_length({y})) = {y}"),
    };
    let side = |p: &str, src: &Source| {
        let r = format!("{p}_r");
        (
            src.candidate_ctes(p),
            format!(
                "{p}_c AS {r} CROSS JOIN LATERAL (SELECT {} AS t) AS {p}_s",
                lower(text_of(&format!("{r}.v")))
            ),
            format!("jsonb_typeof({r}.v) IN {SCALAR_TYPES}"),
            format!("{p}_s.t"),
        )
    };
    let (ctes_a, from_a, typed_a, t_a) = side("__sigma_a", a);
    let (ctes_b, from_b, typed_b, t_b) = side("__sigma_b", b);
    let fast = |src: &Source| {
        let (x, guard) = src.direct();
        format!(
            "jsonb_typeof({x}) = 'string'{}",
            guard.map(|g| format!(" AND {g}")).unwrap_or_default()
        )
    };
    let both_fast = format!("{} AND {}", fast(a), fast(b));
    let (exists, over_cap) = match op {
        IrStrOp::Exact => (
            format!(
                "EXISTS (WITH RECURSIVE {ctes_a}, {ctes_b} SELECT {t_a} FROM {from_a} WHERE {typed_a} \
                 INTERSECT SELECT {t_b} FROM {from_b} WHERE {typed_b})"
            ),
            None,
        ),
        _ => {
            let n = FIELD_REF_SUBSTRING_CANDIDATES;
            let over = |p: &str, from: &str, typed: &str| {
                format!(
                    "(SELECT count(*) FROM (SELECT 1 FROM {from} WHERE {typed} LIMIT {}) AS {p}_n) > {n}",
                    n + 1
                )
            };
            (
                format!(
                    "EXISTS (WITH RECURSIVE {ctes_a}, {ctes_b} SELECT 1 FROM \
                     (SELECT {t_a} AS t FROM {from_a} WHERE {typed_a} LIMIT {n}) AS __sigma_a_l, \
                     (SELECT {t_b} AS t FROM {from_b} WHERE {typed_b} LIMIT {n}) AS __sigma_b_l \
                     WHERE COALESCE({}, false))",
                    cmp("__sigma_a_l.t", "__sigma_b_l.t")
                ),
                Some(format!(
                    "(CASE WHEN {both_fast} THEN false ELSE \
                     EXISTS (WITH RECURSIVE {ctes_a}, {ctes_b} SELECT 1 WHERE {} OR {}) END)",
                    over("__sigma_a", &from_a, &typed_a),
                    over("__sigma_b", &from_b, &typed_b),
                )),
            )
        }
    };
    let sql = format!(
        "(CASE WHEN {both_fast} THEN {} ELSE {exists} END)",
        cmp(
            &lower(format!("({})", a.direct_text())),
            &lower(format!("({})", b.direct_text()))
        )
    );
    (sql, over_cap)
}

#[cfg(test)]
mod tests;
