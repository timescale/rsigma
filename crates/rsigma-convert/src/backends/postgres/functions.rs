//! Helper functions for `continuous_aggregate` output.
//!
//! TimescaleDB refuses CTEs and subqueries in a continuous aggregate, while
//! array-aware value matching, path walks, field references, and array
//! blocks need them. In that format each such predicate becomes an
//! `IMMUTABLE` SQL function emitted before the view, called from its
//! `WHERE` clause with the JSONB column (or the `to_jsonb` of each column it
//! reads) as arguments. The function body is the predicate the other formats
//! embed, with the arguments bound to parameters of the same names.

use super::PostgresBackend;
use super::values::Source;
use crate::error::Result;
use crate::state::ConversionState;

/// Conversion state key holding the rule's view name, which names its
/// helper functions.
pub(super) const VIEW_NAME_STATE: &str = "_postgres_view_name";

/// Conversion state key holding the helper functions of the query being
/// converted, as `[name, parameters, body]` arrays.
const HELPERS_STATE: &str = "_postgres_helpers";

/// Conversion state key holding the columns a helper body reads, while it is
/// being built.
const REFS_STATE: &str = "_postgres_helper_refs";

/// The longest identifier PostgreSQL keeps; longer names are truncated.
const MAX_IDENTIFIER_BYTES: usize = 63;

/// The column of a `to_jsonb("col")` expression.
fn column_of(expr: &str) -> Option<&str> {
    expr.strip_prefix("to_jsonb(")?.strip_suffix(')')
}

impl PostgresBackend {
    /// Record, while a helper body is being built, the columns `src` reads.
    pub(super) fn note_refs(&self, src: &Source, state: &mut ConversionState) {
        if self.json_field.is_some() {
            return;
        }
        let exprs = match src {
            Source::Value(v) => vec![v],
            Source::Path { base, root, .. } => std::iter::once(base).chain(root).collect(),
            Source::Key { .. } => return,
        };
        let Some(serde_json::Value::Array(refs)) = state.processing_state.get_mut(REFS_STATE)
        else {
            return;
        };
        for column in exprs.into_iter().filter_map(|e| column_of(e)) {
            if !refs.iter().any(|r| r.as_str() == Some(column)) {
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
        let index = match state.processing_state.get(HELPERS_STATE) {
            Some(serde_json::Value::Array(helpers)) => helpers.len(),
            _ => 0,
        };
        let view = state
            .processing_state
            .get(VIEW_NAME_STATE)
            .and_then(|v| v.as_str())
            .unwrap_or("sigma_rule");
        let name = helper_name(view, index);
        let call = format!("{name}({args})");
        let helpers = state
            .processing_state
            .entry(HELPERS_STATE.to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let serde_json::Value::Array(helpers) = helpers {
            helpers.push(serde_json::json!([name, params, body]));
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

/// The name of helper `index` of a view, short enough that PostgreSQL keeps
/// its `_p<index>` suffix.
fn helper_name(view: &str, index: usize) -> String {
    let suffix = format!("_p{index}");
    let keep = view.len().min(MAX_IDENTIFIER_BYTES - suffix.len());
    format!("{}{suffix}", &view[..keep])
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
    use super::*;

    #[test]
    fn dollar_tag_avoids_the_body() {
        assert_eq!(dollar_tag(0, "SELECT 1"), "$sigma_p0$");
        assert_eq!(dollar_tag(2, "x $sigma_p2$ y"), "$sigma_p2_$");
        assert_eq!(dollar_tag(2, "$sigma_p2$ $sigma_p2_$"), "$sigma_p2__$");
    }

    #[test]
    fn helper_names_keep_their_suffix() {
        assert_eq!(helper_name("sigma_abc", 3), "sigma_abc_p3");
        let long = format!("sigma_{}", "x".repeat(80));
        let name = helper_name(&long, 12);
        assert_eq!(name.len(), MAX_IDENTIFIER_BYTES);
        assert!(name.ends_with("_p12"));
    }

    #[test]
    fn column_of_reads_to_jsonb() {
        assert_eq!(column_of("to_jsonb(\"A\")"), Some("\"A\""));
        assert_eq!(column_of("__sigma_e0"), None);
    }
}
