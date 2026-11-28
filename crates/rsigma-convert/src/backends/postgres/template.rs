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

/// Substitute `{query}`, `{table}`, `{rule.title}`, and `{rule.id}` in
/// `template` in one pass, as [`crate::backend::render_query_template`] does,
/// with the rule metadata rendered for its place in the template.
pub(super) fn render(template: &str, query: &str, table: &str, rule: &SigmaRule) -> Result<String> {
    let mut out = String::with_capacity(template.len() + query.len());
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
                "query" => Some(query.to_string()),
                "table" => Some(table.to_string()),
                "rule.title" => Some(metadata(name, &rule.title, &ctx)?),
                "rule.id" => rule
                    .id
                    .as_deref()
                    .map(|id| metadata(name, id, &ctx))
                    .transpose()?,
                _ => None,
            };
            if let Some(value) = value {
                if let Some(last) = value.chars().last() {
                    prev = Some(last);
                }
                out.push_str(&value);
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
    Ok(out)
}
