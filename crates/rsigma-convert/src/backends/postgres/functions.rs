//! Helper functions for `continuous_aggregate` output.
//!
//! TimescaleDB refuses CTEs and subqueries in a continuous aggregate, while
//! array-aware value matching, path walks, field references, and array
//! blocks need them. In that format each such predicate becomes an
//! `IMMUTABLE` SQL function emitted before the view, called from its
//! `WHERE` clause with the JSONB column (or the `to_jsonb` of each column it
//! reads) as arguments. The function body is the predicate the other formats
//! embed, with the arguments bound to parameters of the same names.
//!
//! A helper's name ends in a hash of its rule, condition, parameters, and
//! body, so two helpers share a name only when they have the same
//! definition, and `CREATE OR REPLACE FUNCTION` never changes the helper of
//! another view.

use sha2::{Digest, Sha256};

use super::PostgresBackend;
use super::values::Source;
use crate::condition_ir::CONDITION_INDEX_STATE;
use crate::error::{ConvertError, Result};
use crate::state::ConversionState;

/// Conversion state key holding the rule's view name, which prefixes its
/// helper functions' names.
pub(super) const VIEW_NAME_STATE: &str = "_postgres_view_name";

/// Conversion state key holding the rule's ID, or its title when it has
/// none, which its helper functions' names hash.
pub(super) const RULE_KEY_STATE: &str = "_postgres_rule_key";

/// The bytes of the view name a helper's name keeps.
const HELPER_PREFIX_BYTES: usize = 40;

/// The hex digits of the hash a helper's name ends in.
const HELPER_HASH_DIGITS: usize = 16;

/// Conversion state key holding the helper functions of the query being
/// converted, as `[name, parameters, body]` arrays.
const HELPERS_STATE: &str = "_postgres_helpers";

/// Conversion state key holding the columns a helper body reads, while it is
/// being built.
const REFS_STATE: &str = "_postgres_helper_refs";

/// The longest identifier PostgreSQL keeps; longer names are truncated.
pub(super) const MAX_IDENTIFIER_BYTES: usize = 63;

/// The column of a `to_jsonb("col")` expression.
fn column_of(expr: &str) -> Option<&str> {
    expr.strip_prefix("to_jsonb(")?.strip_suffix(')')
}

impl PostgresBackend {
    /// The columns `src` reads, which a helper over it takes as parameters.
    pub(super) fn source_columns(&self, src: &Source) -> Vec<String> {
        if self.json_field.is_some() {
            return Vec::new();
        }
        let exprs = match src {
            Source::Value(v) => vec![v],
            Source::Path { base, root, .. } => std::iter::once(base).chain(root).collect(),
            Source::Key { .. } => return Vec::new(),
        };
        exprs
            .into_iter()
            .filter_map(|e| column_of(e))
            .map(str::to_string)
            .collect()
    }

    /// Record, while a helper body is being built, the columns `src` reads.
    pub(super) fn note_refs(&self, src: &Source, state: &mut ConversionState) {
        let columns = self.source_columns(src);
        let Some(serde_json::Value::Array(refs)) = state.processing_state.get_mut(REFS_STATE)
        else {
            return;
        };
        for column in columns {
            if !refs.iter().any(|r| r.as_str() == Some(column.as_str())) {
                refs.push(column.into());
            }
        }
    }

    /// Build a predicate over `sources` that needs a subquery. In
    /// `continuous_aggregate` output it becomes a call to a helper function
    /// holding it; anywhere else, and inside a helper body, it is returned
    /// as built.
    pub(super) fn subquery_predicate(
        &self,
        state: &mut ConversionState,
        sources: &[&Source],
        build: impl FnOnce(&Self, &mut ConversionState) -> Result<String>,
    ) -> Result<String> {
        let wrap = state.get_state_str("_output_format") == Some("continuous_aggregate")
            && !state.processing_state.contains_key(REFS_STATE);
        if wrap {
            state
                .processing_state
                .insert(REFS_STATE.to_string(), serde_json::Value::Array(Vec::new()));
        }
        for src in sources {
            self.note_refs(src, state);
        }
        if !wrap {
            return build(self, state);
        }
        let body = build(self, state);
        let refs = state.processing_state.remove(REFS_STATE);
        let body = body?;
        let (params, args) = match &self.json_field {
            Some(json_col) => {
                let column = self.json_column(json_col)?;
                (format!("{column} jsonb"), column)
            }
            None => {
                let columns: Vec<String> = match refs {
                    Some(serde_json::Value::Array(refs)) => refs
                        .iter()
                        .filter_map(|r| r.as_str().map(str::to_string))
                        .collect(),
                    _ => Vec::new(),
                };
                (
                    columns
                        .iter()
                        .map(|c| format!("{c} jsonb"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    columns
                        .iter()
                        .map(|c| format!("to_jsonb({c})"))
                        .collect::<Vec<_>>()
                        .join(", "),
                )
            }
        };
        let text = |key: &str| {
            state
                .processing_state
                .get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let condition = state
            .processing_state
            .get(CONDITION_INDEX_STATE)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_default();
        let name = helper_name(
            &text(VIEW_NAME_STATE),
            &text(RULE_KEY_STATE),
            condition,
            &params,
            &body,
        );
        let call = format!("{name}({args})");
        let helpers = state
            .processing_state
            .entry(HELPERS_STATE.to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let serde_json::Value::Array(helpers) = helpers {
            match helpers
                .iter()
                .find(|h| h.get(0).and_then(|n| n.as_str()) == Some(name.as_str()))
            {
                Some(existing) if *existing == serde_json::json!([name, params, body]) => {}
                Some(_) => {
                    return Err(ConvertError::RuleConversion(format!(
                        "helper name collision: two different helper functions are named {name}"
                    )));
                }
                None => helpers.push(serde_json::json!([name, params, body])),
            }
        }
        Ok(call)
    }

    /// [`subquery_predicate`](Self::subquery_predicate) for an expression
    /// over `src`, which needs a subquery only for a path.
    pub(super) fn wrap_subquery(
        &self,
        src: &Source,
        sql: String,
        state: &mut ConversionState,
    ) -> Result<String> {
        if matches!(src, Source::Path { .. }) {
            self.subquery_predicate(state, &[src], |_, _| Ok(sql))
        } else {
            self.note_refs(src, state);
            Ok(sql)
        }
    }
}

/// The name of a helper with `params` and `body` in condition `condition`
/// of the rule `rule_key`, whose view is `view`: the view name's first
/// [`HELPER_PREFIX_BYTES`] bytes and the hash of the rest, short enough that
/// PostgreSQL keeps all of it.
fn helper_name(view: &str, rule_key: &str, condition: u64, params: &str, body: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [rule_key, &condition.to_string(), "predicate", params, body] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    let hash: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let view = if view.is_empty() { "sigma_rule" } else { view };
    let keep = view
        .char_indices()
        .map(|(i, c)| i + c.len_utf8())
        .take_while(|&end| end <= HELPER_PREFIX_BYTES)
        .last()
        .unwrap_or(0);
    let name = format!("{}_{}", &view[..keep], &hash[..HELPER_HASH_DIGITS]);
    debug_assert!(name.len() <= MAX_IDENTIFIER_BYTES);
    name
}

/// The helper functions a condition's query uses, each as its name and a
/// fingerprint of its definition: the SHA-256 of its parameters and body.
pub(super) fn helper_fingerprints(state: &ConversionState) -> Vec<(String, String)> {
    let Some(serde_json::Value::Array(helpers)) = state.processing_state.get(HELPERS_STATE) else {
        return Vec::new();
    };
    helpers
        .iter()
        .filter_map(|helper| {
            let [name, params, body] = helper.as_array()?.as_slice() else {
                return None;
            };
            let mut hasher = Sha256::new();
            hasher.update(params.as_str()?.as_bytes());
            hasher.update([0]);
            hasher.update(body.as_str()?.as_bytes());
            let fingerprint = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            Some((name.as_str()?.to_string(), fingerprint))
        })
        .collect()
}

/// A dollar-quote tag that does not occur in `body`.
fn dollar_tag(index: usize, body: &str) -> String {
    let mut tag = format!("$sigma_p{index}$");
    while body.contains(&tag) {
        tag.insert(tag.len() - 1, '_');
    }
    tag
}

/// The `CREATE OR REPLACE FUNCTION` statements of the helpers a query uses.
pub(super) fn helper_definitions(state: &ConversionState) -> Vec<String> {
    let Some(serde_json::Value::Array(helpers)) = state.processing_state.get(HELPERS_STATE) else {
        return Vec::new();
    };
    helpers
        .iter()
        .enumerate()
        .filter_map(|(index, helper)| {
            let [name, params, body] = helper.as_array()?.as_slice() else {
                return None;
            };
            let (name, params, body) = (name.as_str()?, params.as_str()?, body.as_str()?);
            let tag = dollar_tag(index, body);
            Some(format!(
                "CREATE OR REPLACE FUNCTION {name}({params}) RETURNS boolean \
                 LANGUAGE sql IMMUTABLE PARALLEL SAFE AS {tag} SELECT {body} {tag}"
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn dollar_tag_avoids_the_body() {
        assert_eq!(dollar_tag(0, "SELECT 1"), "$sigma_p0$");
        assert_eq!(dollar_tag(2, "x $sigma_p2$ y"), "$sigma_p2_$");
        assert_eq!(dollar_tag(2, "$sigma_p2$ $sigma_p2_$"), "$sigma_p2__$");
    }

    #[test]
    fn helper_names_keep_their_hash() {
        let name = helper_name("sigma_abc", "abc", 0, "data jsonb", "true");
        assert_eq!(name.len(), "sigma_abc_".len() + HELPER_HASH_DIGITS);
        assert!(name.starts_with("sigma_abc_"));
        let long = format!("sigma_{}", "x".repeat(80));
        let name = helper_name(&long, "x", 0, "data jsonb", "true");
        assert_eq!(name.len(), HELPER_PREFIX_BYTES + 1 + HELPER_HASH_DIGITS);
        assert!(name.len() <= MAX_IDENTIFIER_BYTES);
    }

    #[test]
    fn helper_names_hash_every_part_of_the_definition() {
        let base = helper_name("v", "r", 0, "data jsonb", "true");
        for other in [
            helper_name("v", "s", 0, "data jsonb", "true"),
            helper_name("v", "r", 1, "data jsonb", "true"),
            helper_name("v", "r", 0, "\"A\" jsonb", "true"),
            helper_name("v", "r", 0, "data jsonb", "false"),
            // The separators keep shifted boundaries apart.
            helper_name("v", "r0", 0, "data jsonb", "true"),
        ] {
            assert_ne!(base, other);
        }
        assert_eq!(base, helper_name("v", "r", 0, "data jsonb", "true"));
    }

    #[test]
    fn a_name_shared_by_two_bodies_fails_conversion() {
        let backend = PostgresBackend::new();
        let mut state = ConversionState::new(HashMap::from([(
            "_output_format".to_string(),
            serde_json::json!("continuous_aggregate"),
        )]));
        let src = Source::Value("to_jsonb(\"A\")".into());
        let first = backend
            .subquery_predicate(&mut state, &[&src], |_, _| Ok("x".into()))
            .unwrap();
        // The same definition again reuses the helper.
        let again = backend
            .subquery_predicate(&mut state, &[&src], |_, _| Ok("x".into()))
            .unwrap();
        assert_eq!(first, again);
        assert_eq!(helper_definitions(&state).len(), 1);
        // A different body under the recorded name is a collision.
        let name = first.split_once('(').unwrap().0;
        if let Some(serde_json::Value::Array(helpers)) =
            state.processing_state.get_mut(HELPERS_STATE)
        {
            helpers[0][2] = serde_json::json!("y");
        }
        let err = backend
            .subquery_predicate(&mut state, &[&src], |_, _| Ok("x".into()))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "rule conversion failed: helper name collision: two different helper functions are named {name}"
            )
        );
    }

    #[test]
    fn column_of_reads_to_jsonb() {
        assert_eq!(column_of("to_jsonb(\"A\")"), Some("\"A\""));
        assert_eq!(column_of("__sigma_e0"), None);
    }
}
