//! Rewrite counted repetitions past an engine's limit into equivalent forms.
//!
//! PostgreSQL's regex engine refuses a bound above 255 (`x{256}`), and Go's
//! RE2 refuses a bound above 1000 or nested counts whose product passes
//! 1000 (`(?:x{100}){20}`). Both forms match the same strings as repetitions
//! the engine accepts: PostgreSQL takes nesting, so `x{1000}` becomes
//! `(?:(?:x){250}){4}`, and Go takes sequences, so `x{2000}` becomes two
//! `(?:x){1000}` in a row. Only the repetitions past the limit change; the
//! rest of the pattern keeps its source text. A pattern the Rust regex
//! parser does not accept is returned unchanged.

use regex_syntax::ast::{Ast, RepetitionKind, RepetitionRange, parse::ParserBuilder};

/// The largest bound PostgreSQL accepts in `{m,n}`.
pub(crate) const POSTGRES_MAX_BOUND: u32 = 255;

/// The largest count, and nested count product, Go's RE2 accepts.
pub(crate) const RE2_MAX_REPEAT: u32 = 1000;

/// How an engine bounds counted repetitions.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Limit {
    /// Each bound at most `max`; nesting multiplies freely.
    Bound(u32),
    /// Each bound, and the product of nested bounds, at most `max`.
    Product(u32),
}

/// `pattern` with every counted repetition past `limit` rewritten.
pub(crate) fn rewrite(pattern: &str, limit: Limit) -> String {
    let Ok(ast) = ParserBuilder::new().build().parse(pattern) else {
        return pattern.to_string();
    };
    let mut edits = Vec::new();
    collect(pattern, &ast, limit, &mut edits);
    if edits.is_empty() {
        return pattern.to_string();
    }
    apply(pattern, 0, pattern.len(), &edits)
}

/// One replacement of the source span `start..end`.
struct Edit {
    start: usize,
    end: usize,
    text: String,
}

/// The source of `start..end` with `edits` (sorted, disjoint, inside it)
/// applied.
fn apply(src: &str, start: usize, end: usize, edits: &[Edit]) -> String {
    let mut out = String::new();
    let mut at = start;
    for edit in edits {
        out.push_str(&src[at..edit.start]);
        out.push_str(&edit.text);
        at = edit.end;
    }
    out.push_str(&src[at..end]);
    out
}

/// The source text of `ast` with its own rewrites applied, and the largest
/// product of counts nested in it.
fn rendered(src: &str, ast: &Ast, limit: Limit) -> (String, u64) {
    let mut edits = Vec::new();
    let weight = collect(src, ast, limit, &mut edits);
    let span = ast.span();
    (
        apply(src, span.start.offset, span.end.offset, &edits),
        weight,
    )
}

/// Push the rewrites of the outermost repetitions past `limit` in `ast` to
/// `edits`, in source order, and return the largest product of counts
/// nested in `ast` after them.
fn collect(src: &str, ast: &Ast, limit: Limit, edits: &mut Vec<Edit>) -> u64 {
    match ast {
        Ast::Repetition(rep) => {
            let bounds = match &rep.op.kind {
                RepetitionKind::Range(range) => Some(match *range {
                    RepetitionRange::Exactly(m) => (m, Some(m)),
                    RepetitionRange::AtLeast(m) => (m, None),
                    RepetitionRange::Bounded(m, n) => (m, Some(n)),
                }),
                _ => None,
            };
            let Some((min, max)) = bounds else {
                return collect(src, &rep.ast, limit, edits);
            };
            let (inner, weight) = rendered(src, &rep.ast, limit);
            let count = u64::from(max.unwrap_or(min));
            let fits = match limit {
                Limit::Bound(n) => min <= n && max.is_none_or(|m| m <= n),
                Limit::Product(n) => count.max(1) * weight.max(1) <= u64::from(n),
            };
            let lazy = if rep.greedy { "" } else { "?" };
            let span = rep.span;
            if fits {
                if inner != src[rep.ast.span().start.offset..rep.ast.span().end.offset] {
                    let op = &src[rep.op.span.start.offset..rep.op.span.end.offset];
                    edits.push(Edit {
                        start: span.start.offset,
                        end: span.end.offset,
                        text: format!("{inner}{op}"),
                    });
                }
                return count.max(1) * weight.max(1);
            }
            let text = match limit {
                Limit::Bound(n) => nested(&inner, min, max, n, lazy),
                Limit::Product(n) => sequence(&inner, min, max, n, weight.max(1), lazy),
            };
            edits.push(Edit {
                start: span.start.offset,
                end: span.end.offset,
                text,
            });
            match limit {
                Limit::Bound(_) => count.max(1) * weight.max(1),
                // Each piece of the sequence nests at most `n` counts.
                Limit::Product(n) => u64::from(n),
            }
        }
        Ast::Group(group) => collect(src, &group.ast, limit, edits),
        Ast::Alternation(alt) => alt
            .asts
            .iter()
            .map(|a| collect(src, a, limit, edits))
            .max()
            .unwrap_or(1),
        Ast::Concat(concat) => concat
            .asts
            .iter()
            .map(|a| collect(src, a, limit, edits))
            .max()
            .unwrap_or(1),
        _ => 1,
    }
}

/// `x{min,max}` for an engine that takes bounds up to `bound` and nests
/// freely.
fn nested(x: &str, min: u32, max: Option<u32>, bound: u32, lazy: &str) -> String {
    let mut out = exactly_nested(x, min, bound, lazy);
    match max {
        None => out.push_str(&format!("(?:{x})*{lazy}")),
        Some(max) if max > min => out.push_str(&up_to_nested(x, max - min, bound, lazy)),
        Some(_) => {}
    }
    out
}

/// Exactly `m` copies of `x`.
fn exactly_nested(x: &str, m: u32, bound: u32, lazy: &str) -> String {
    if m == 0 {
        return String::new();
    }
    if m <= bound {
        return format!("(?:{x}){{{m}}}{lazy}");
    }
    let unit = format!("(?:{x}){{{bound}}}{lazy}");
    let mut out = exactly_nested(&unit, m / bound, bound, lazy);
    if !m.is_multiple_of(bound) {
        out.push_str(&format!("(?:{x}){{{}}}{lazy}", m % bound));
    }
    out
}

/// Between zero and `k` copies of `x`.
fn up_to_nested(x: &str, k: u32, bound: u32, lazy: &str) -> String {
    if k <= bound {
        return format!("(?:{x}){{0,{k}}}{lazy}");
    }
    let unit = format!("(?:{x}){{0,{bound}}}{lazy}");
    let mut out = up_to_nested(&unit, k / bound, bound, lazy);
    if !k.is_multiple_of(bound) {
        out.push_str(&format!("(?:{x}){{0,{}}}{lazy}", k % bound));
    }
    out
}

/// `x{min,max}` for an engine whose nested count products may not pass
/// `limit`, as a sequence of repetitions that each fit, where `weight` is
/// the product already nested in `x`.
fn sequence(x: &str, min: u32, max: Option<u32>, limit: u32, weight: u64, lazy: &str) -> String {
    let step = (u64::from(limit) / weight).max(1) as u32;
    let mut out = String::new();
    let mut left = min;
    while left > 0 {
        let n = left.min(step);
        out.push_str(&if n == 1 {
            format!("(?:{x})")
        } else {
            format!("(?:{x}){{{n}}}{lazy}")
        });
        left -= n;
    }
    match max {
        None => out.push_str(&format!("(?:{x})*{lazy}")),
        Some(max) => {
            let mut left = max - min;
            while left > 0 {
                let n = left.min(step);
                out.push_str(&format!("(?:{x}){{0,{n}}}{lazy}"));
                left -= n;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
