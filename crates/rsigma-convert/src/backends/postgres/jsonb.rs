//! JSONB field paths and array object-scope matching.
//!
//! A dotted field such as `process.args[0]` becomes a `->`/`->>` navigation
//! chain from the backend's JSONB column, and an array match such as
//! `connections[any]` becomes an `EXISTS` over `jsonb_array_elements` with the
//! body converted relative to the per-element alias.

#[cfg(test)]
mod tests;

use rsigma_ir::IrDetection;
use rsigma_parser::ArrayQuantifier;

use super::values::index_guards;
use super::{PostgresBackend, is_field_key, string_literal};
use crate::error::{ConvertError, Result};
use crate::state::ConversionState;

/// Processing-state key holding the alias of the array element whose body is
/// being converted. Fields in the body resolve relative to it.
pub(super) const ELEMENT_KEY: &str = "_postgres_array_element";

/// The field name of a body item without a field, which matches the array
/// element itself. No dotted path can be `.`.
pub(super) const ELEMENT_SELF: &str = ".";

/// A JSONB field-path navigation op: an object key or a positional index
/// (possibly negative, counting from the end of the array).
#[derive(Debug, Clone, PartialEq)]
pub(super) enum FieldOp {
    Key(String),
    Index(i64),
}

/// Return a fresh, query-unique sequence number for naming array-element
/// aliases (`__sigma_e0`, `__sigma_e1`, ...). Stored in the conversion state so
/// nested object-scope blocks never collide.
fn next_array_alias_seq(state: &mut ConversionState) -> u64 {
    let cur = state
        .processing_state
        .get("_array_alias_seq")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    state.processing_state.insert(
        "_array_alias_seq".to_string(),
        serde_json::Value::from(cur + 1),
    );
    cur
}

/// Build a JSONB navigation expression `base->'a'->0->'b'...`, supporting
/// dotted object keys and positional `[N]` indices. When `as_text` the
/// final hop uses `->>` (text); otherwise every hop uses `->` (jsonb).
///
/// PostgreSQL returns a scalar itself for `scalar -> 0`, where a positional
/// index finds nothing in the evaluator, so a path with an index step is
/// NULL unless every indexed value is an array.
pub(super) fn jsonb_path(base: &str, field: &str, as_text: bool) -> Result<String> {
    let ops = parse_field_ops(field)?;
    let last = ops.len() - 1;
    let mut expr = base.to_string();
    for (i, op) in ops.iter().enumerate() {
        let text = as_text && i == last;
        let arrow = if text { "->>" } else { "->" };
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
    let guards = index_guards(base, &ops);
    if guards.is_empty() {
        Ok(expr)
    } else {
        Ok(format!(
            "(CASE WHEN {} THEN {expr} END)",
            guards.join(" AND ")
        ))
    }
}

/// Parse a JSONB field path into object-key and positional-index ops,
/// validating each key with [`is_field_key`]. An index beyond the `int`
/// range is clamped to it, since no `jsonb` array is that long.
pub(super) fn parse_field_ops(field: &str) -> Result<Vec<FieldOp>> {
    let mut ops = Vec::new();
    for part in field.split('.') {
        if part.is_empty() {
            return Err(ConvertError::InvalidIdentifier(field.to_string()));
        }
        let bpos = part.find('[');
        let name = match bpos {
            Some(p) => &part[..p],
            None => part,
        };
        if !name.is_empty() {
            if !is_field_key(name) {
                return Err(ConvertError::InvalidIdentifier(name.to_string()));
            }
            ops.push(FieldOp::Key(name.to_string()));
        }
        if let Some(p) = bpos {
            let mut rem = &part[p..];
            while !rem.is_empty() {
                let rest = rem
                    .strip_prefix('[')
                    .ok_or_else(|| ConvertError::InvalidIdentifier(part.to_string()))?;
                let close = rest
                    .find(']')
                    .ok_or_else(|| ConvertError::InvalidIdentifier(part.to_string()))?;
                let n: i64 = rest[..close]
                    .parse()
                    .map_err(|_| ConvertError::InvalidIdentifier(part.to_string()))?;
                ops.push(FieldOp::Index(n.clamp(i32::MIN.into(), i32::MAX.into())));
                rem = &rest[close + 1..];
            }
        }
    }
    if ops.is_empty() {
        return Err(ConvertError::InvalidIdentifier(field.to_string()));
    }
    Ok(ops)
}

impl PostgresBackend {
    /// The alias of the array element being converted, if any.
    pub(super) fn element_alias(state: &ConversionState) -> Option<String> {
        state
            .processing_state
            .get(ELEMENT_KEY)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    }

    /// Match the values of `field` as array members against `body` under
    /// `quantifier`, as the evaluator does: a missing or null value has no
    /// members, an array's elements are its members, and any other value is
    /// one member. The body is converted with each member as its scope.
    pub(super) fn array_match(
        &self,
        field: &str,
        quantifier: ArrayQuantifier,
        body: &IrDetection,
        state: &mut ConversionState,
    ) -> Result<String> {
        let src = self
            .source(field, state)?
            .ok_or(ConvertError::UnsupportedArrayMatching)?;
        let mut over_caps = None;
        let sql = self.subquery_predicate(state, &[&src], |backend, state| {
            let members = src.members();
            let alias = format!("__sigma_e{}", next_array_alias_seq(state));
            let outer = state
                .processing_state
                .insert(ELEMENT_KEY.to_string(), alias.clone().into());
            let outer_caps = Self::take_element_over_caps(state);
            let body = crate::ir_convert::default_convert_ir_detection(backend, body, state);
            let caps = Self::take_element_over_caps(state);
            Self::restore_element_over_caps(state, outer_caps);
            match outer {
                Some(v) => state.processing_state.insert(ELEMENT_KEY.to_string(), v),
                None => state.processing_state.remove(ELEMENT_KEY),
            };
            let body = body?;
            let from = format!("jsonb_array_elements({members}) AS {alias}");
            over_caps = caps.map(|caps| (caps, from.clone()));
            Ok(match quantifier {
                ArrayQuantifier::Any => format!("EXISTS (SELECT 1 FROM {from} WHERE {body})"),
                ArrayQuantifier::All => format!(
                    "(jsonb_array_length({members}) > 0 AND NOT EXISTS \
                     (SELECT 1 FROM {from} WHERE ({body}) IS NOT TRUE))"
                ),
                ArrayQuantifier::AllOrEmpty => {
                    format!("NOT EXISTS (SELECT 1 FROM {from} WHERE ({body}) IS NOT TRUE)")
                }
                ArrayQuantifier::None => format!("NOT EXISTS (SELECT 1 FROM {from} WHERE {body})"),
            })
        })?;
        if let Some((caps, from)) = over_caps {
            self.lift_over_caps(caps, &from, &src, state)?;
        }
        Ok(sql)
    }
}
