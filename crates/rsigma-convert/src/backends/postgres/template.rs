//! Pipeline query templates (`query_expression_template`).
//!
//! A template is the pipeline author's SQL, while `{rule.title}` and
//! `{rule.id}` are rule content. Each metadata placeholder renders for the
//! place the template puts it, found by reading the template the way the
//! PostgreSQL lexer does: inside a string constant, a quoted identifier, or a
//! comment. Anywhere else the rule content would read as SQL, so conversion
//! fails.

#[cfg(test)]
mod tests;

use rsigma_parser::{SigmaRule, sanitize_single_line};

use crate::error::{ConvertError, Result};

/// Where a position in the template sits.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Context {
    Code,
    /// A string constant: `'...'`, or `U&'...'` when `unicode`.
    Constant {
        unicode: bool,
    },
    /// An escape string constant, `E'...'`.
    EscapeConstant,
    /// A quoted identifier: `"..."`, or `U&"..."` when `unicode`.
    Identifier {
        unicode: bool,
    },
    LineComment,
    /// A block comment, with its nesting depth.
    BlockComment(usize),
    /// A dollar-quoted constant, with its delimiter such as `$tag$`.
    DollarQuoted(String),
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$' || !c.is_ascii()
}

/// The `$tag$` delimiter at the start of `s`, if one starts there.
fn dollar_delimiter(s: &str) -> Option<&str> {
    let tag = s.strip_prefix('$')?;
    let end = tag.find('$')?;
    let name = &tag[..end];
    let valid = name.chars().enumerate().all(|(i, c)| {
        (c.is_alphabetic() || c == '_' || !c.is_ascii()) || (i > 0 && c.is_ascii_digit())
    });
    valid.then(|| &s[..end + 2])
}

/// Consume one token of `rest` in `ctx`, returning its byte length and the
/// context after it. `prev` is the character before `rest`.
fn step(ctx: &Context, rest: &str, prev: Option<char>) -> (usize, Context) {
    let starts_token = !prev.is_some_and(is_ident_char);
    let one = rest.chars().next().map_or(1, char::len_utf8);
    match ctx {
        Context::Code => {
            let lower = rest.get(..3).map(str::to_ascii_lowercase);
            if rest.starts_with("--") {
                (2, Context::LineComment)
            } else if rest.starts_with("/*") {
                (2, Context::BlockComment(1))
            } else if rest.starts_with('\'') {
                (1, Context::Constant { unicode: false })
            } else if rest.starts_with('"') {
                (1, Context::Identifier { unicode: false })
            } else if starts_token && (rest.starts_with("E'") || rest.starts_with("e'")) {
                (2, Context::EscapeConstant)
            } else if starts_token && lower.as_deref() == Some("u&'") {
                (3, Context::Constant { unicode: true })
            } else if starts_token && lower.as_deref() == Some("u&\"") {
                (3, Context::Identifier { unicode: true })
            } else if starts_token && let Some(delimiter) = dollar_delimiter(rest) {
                (
                    delimiter.len(),
                    Context::DollarQuoted(delimiter.to_string()),
                )
            } else {
                (one, Context::Code)
            }
        }
        Context::Constant { .. } | Context::EscapeConstant if rest.starts_with("''") => {
            (2, ctx.clone())
        }
        Context::Constant { .. } | Context::EscapeConstant if rest.starts_with('\'') => {
            (1, Context::Code)
        }
        Context::EscapeConstant if rest.starts_with('\\') => {
            let escaped = rest[1..].chars().next().map_or(0, char::len_utf8);
            (1 + escaped, Context::EscapeConstant)
        }
        Context::Identifier { .. } if rest.starts_with("\"\"") => (2, ctx.clone()),
        Context::Identifier { .. } if rest.starts_with('"') => (1, Context::Code),
        Context::LineComment if rest.starts_with(['\n', '\r']) => (1, Context::Code),
        Context::BlockComment(depth) if rest.starts_with("/*") => {
            (2, Context::BlockComment(depth + 1))
        }
        Context::BlockComment(depth) if rest.starts_with("*/") => (
            2,
            if *depth == 1 {
                Context::Code
            } else {
                Context::BlockComment(depth - 1)
            },
        ),
        Context::DollarQuoted(delimiter) if rest.starts_with(delimiter.as_str()) => {
            (delimiter.len(), Context::Code)
        }
        _ => (one, ctx.clone()),
    }
}

/// Render rule metadata for `ctx`, on one line.
fn metadata(placeholder: &str, value: &str, ctx: &Context) -> Result<String> {
    let value = sanitize_single_line(value);
    let fail = |reason: &str| {
        Err(ConvertError::InvalidQueryTemplate {
            placeholder: placeholder.to_string(),
            reason: reason.to_string(),
        })
    };
    match ctx {
        Context::Code => fail(
            "rule content would read as SQL; place it in a string constant such as \
             E'{rule.title}', a quoted identifier, or a comment",
        ),
        Context::Constant { unicode: false } if value.contains('\\') => fail(
            "the value has a backslash, which a '...' constant reads differently when \
             standard_conforming_strings is off; use an escape string constant such as \
             E'{rule.title}'",
        ),
        Context::Constant { unicode: true } | Context::Identifier { unicode: true }
            if value.contains('\\') =>
        {
            fail("the value has a backslash, which starts an escape in a U& constant")
        }
        Context::Constant { .. } => Ok(value.replace('\'', "''")),
        Context::EscapeConstant => Ok(value.replace('\\', "\\\\").replace('\'', "''")),
        Context::Identifier { .. } => Ok(value.replace('"', "\"\"")),
        Context::LineComment => Ok(value.into_owned()),
        Context::BlockComment(_) if value.contains("/*") || value.contains("*/") => {
            fail("the value has /* or */, which would change where the block comment ends")
        }
        Context::BlockComment(_) => Ok(value.into_owned()),
        Context::DollarQuoted(_) if value.contains('$') => {
            fail("the value has a $, which could end the dollar-quoted constant")
        }
        Context::DollarQuoted(_) => Ok(value.into_owned()),
    }
}

/// Render generated SQL, which only SQL code can hold: anywhere else its
/// own string constants would end the template's and its rule values would
/// read as SQL.
fn sql(placeholder: &str, value: &str, ctx: &Context) -> Result<String> {
    if *ctx != Context::Code {
        return Err(ConvertError::InvalidQueryTemplate {
            placeholder: placeholder.to_string(),
            reason: format!(
                "{{{placeholder}}} must be in SQL code, outside any string constant, quoted \
                 identifier, or comment"
            ),
        });
    }
    Ok(value.to_string())
}

/// Consume `text` from `ctx`, returning the context and the last character
/// after it.
fn lex(text: &str, mut ctx: Context, mut prev: Option<char>) -> (Context, Option<char>) {
    let mut rest = text;
    while !rest.is_empty() {
        let (len, next) = step(&ctx, rest, prev);
        let token = &rest[..len.min(rest.len())];
        prev = token.chars().last().or(prev);
        ctx = next;
        rest = &rest[token.len()..];
    }
    (ctx, prev)
}

/// A substituted value: its bytes in the output, its placeholder, and the
/// context it was rendered for.
struct Insertion<'a> {
    start: usize,
    end: usize,
    placeholder: &'a str,
    ctx: Context,
    /// Generated SQL, whose own tokens may change the context inside it.
    sql: bool,
}

/// Check that each value in `out` reads the way it was rendered: lexing the
/// whole output puts its first and last bytes at token edges in the context
/// it was rendered for, and keeps a metadata value in that context
/// throughout. A value fails when its edge characters join the template text
/// next to it into one token, such as `/` and `*` into a comment delimiter,
/// or `$`, a tag, and `$` into the end of a dollar-quoted constant.
fn verify(out: &str, insertions: &[Insertion<'_>]) -> Result<()> {
    let mut edges = vec![(0, Context::Code)];
    let (mut ctx, mut prev, mut pos) = (Context::Code, None, 0);
    while pos < out.len() {
        let rest = &out[pos..];
        let (len, next) = step(&ctx, rest, prev);
        let token = &rest[..len.min(rest.len())];
        prev = token.chars().last();
        pos += token.len();
        ctx = next;
        edges.push((pos, ctx.clone()));
    }
    let at = |offset: usize| edges.binary_search_by_key(&offset, |(o, _)| *o).ok();
    for ins in insertions {
        let holds = match (at(ins.start), at(ins.end)) {
            (Some(first), Some(last)) => {
                edges[first].1 == ins.ctx
                    && edges[last].1 == ins.ctx
                    && (ins.sql || edges[first..=last].iter().all(|(_, c)| *c == ins.ctx))
            }
            _ => false,
        };
        if !holds {
            let reason = match ins.ctx {
                Context::BlockComment(_) => {
                    "the value's first or last character forms /* or */ with the template text \
                     next to it, which would change where the block comment ends"
                }
                _ => {
                    "the value joins the template text next to it into one token, which would \
                     change how the template reads"
                }
            };
            return Err(ConvertError::InvalidQueryTemplate {
                placeholder: ins.placeholder.to_string(),
                reason: reason.to_string(),
            });
        }
    }
    Ok(())
}

/// Substitute `{query}`, `{table}`, `{rule.title}`, and `{rule.id}` in
/// `template` in one pass, as [`crate::backend::render_query_template`] does,
/// with the rule metadata rendered for its place in the template, then check
/// that every value reads in the output the way it was rendered.
pub(super) fn render(template: &str, query: &str, table: &str, rule: &SigmaRule) -> Result<String> {
    let mut out = String::with_capacity(template.len() + query.len());
    let mut insertions = Vec::new();
    let mut ctx = Context::Code;
    let mut prev = None;
    let mut rest = template;
    while !rest.is_empty() {
        if rest.starts_with('{')
            && let Some(end) = rest[1..].find(['{', '}']).map(|i| i + 1)
            && rest.as_bytes()[end] == b'}'
        {
            let name = &rest[1..end];
            let value = match name {
                "query" => Some(sql(name, query, &ctx)?),
                "table" => Some(sql(name, table, &ctx)?),
                "rule.title" => Some(metadata(name, &rule.title, &ctx)?),
                "rule.id" => rule
                    .id
                    .as_deref()
                    .map(|id| metadata(name, id, &ctx))
                    .transpose()?,
                _ => None,
            };
            if let Some(value) = value {
                let start = out.len();
                out.push_str(&value);
                insertions.push(Insertion {
                    start,
                    end: out.len(),
                    placeholder: name,
                    ctx: ctx.clone(),
                    sql: matches!(name, "query" | "table"),
                });
                (ctx, prev) = lex(&value, ctx, prev);
                rest = &rest[end + 1..];
                continue;
            }
        }
        let (len, next) = step(&ctx, rest, prev);
        let token = &rest[..len.min(rest.len())];
        out.push_str(token);
        prev = token.chars().last();
        ctx = next;
        rest = &rest[token.len()..];
    }
    verify(&out, &insertions)?;
    Ok(out)
}
