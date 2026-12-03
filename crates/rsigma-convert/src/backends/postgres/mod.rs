//! PostgreSQL/TimescaleDB backend for Sigma rule conversion.
//!
//! Converts Sigma detection rules into PostgreSQL SQL queries, leveraging
//! PostgreSQL-native features: `ILIKE` for case-insensitive matching,
//! `~*`/`~` for regex, `inet`/`cidr` for network address matching,
//! `tsvector`/`tsquery` for full-text keyword search, and JSONB for
//! semi-structured event data.

mod correlation;
mod functions;
mod jsonb;
mod jsonpath;
mod select;
mod template;
#[cfg(test)]
mod tests;
mod values;

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use rsigma_eval::pipeline::state::PipelineState;
use rsigma_ir::{
    IrDetection, IrDetectionItem, IrMatcher, IrNumber, IrPattern, IrPatternPart, IrStrOp,
    NumericLiteral,
};
use rsigma_parser::*;
use sha2::{Digest, Sha256};

use functions::MAX_IDENTIFIER_BYTES;
use jsonb::{ELEMENT_SELF, FieldOp};
use values::{MatchParts, NumOp, Source, ValueMatcher};

use crate::backend::*;
use crate::condition_ir::{convert_lowered_rule_inspecting, lower_rule_for_conversion};
use crate::error::{ConvertError, Result};
use crate::state::{ConversionScope, ConversionState, ConvertResult, ScopedObject};

/// Conversion state key holding the unqualified table name of the rule, which
/// a keyword search over flat columns uses to reference the whole row.
const ROW_RELATION_STATE: &str = "_postgres_row_relation";

/// Conversion state key holding the over-cap tests of the query's substring
/// field references, which `finish_query` ORs onto the whole condition.
const OVER_CAP_STATE: &str = "_postgres_over_cap";

/// Conversion state key holding the over-cap tests of the array block whose
/// body is being converted, as `[test, columns]` arrays, which the block
/// lifts out of its element scope.
const ELEMENT_OVER_CAP_STATE: &str = "_postgres_element_over_cap";

fn validate_sql_identifier(s: &str) -> Result<()> {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_$]*$").unwrap());
    if RE.is_match(s) {
        Ok(())
    } else {
        Err(ConvertError::InvalidIdentifier(s.to_string()))
    }
}

/// One segment of a dotted field name: an identifier, optionally with a
/// leading `@` and hyphenated parts, as in `@timestamp` and `cs-method`.
fn is_field_key(s: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^@?[A-Za-z_][A-Za-z0-9_$]*(?:-[A-Za-z0-9_$]+)*$").unwrap());
    RE.is_match(s)
}

/// PostgreSQL keywords that cannot name a column, table, or schema without
/// quotes: the reserved and the type or function name categories of
/// `pg_get_keywords()` in PostgreSQL 18. Unquoted, `user` and `current_user`
/// read as the session user and `group` or `order` fail to parse. Sorted for
/// binary search.
const RESERVED_KEYWORDS: &[&str] = &[
    "all",
    "analyse",
    "analyze",
    "and",
    "any",
    "array",
    "as",
    "asc",
    "asymmetric",
    "authorization",
    "binary",
    "both",
    "case",
    "cast",
    "check",
    "collate",
    "collation",
    "column",
    "concurrently",
    "constraint",
    "create",
    "cross",
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "default",
    "deferrable",
    "desc",
    "distinct",
    "do",
    "else",
    "end",
    "except",
    "false",
    "fetch",
    "for",
    "foreign",
    "freeze",
    "from",
    "full",
    "grant",
    "group",
    "having",
    "ilike",
    "in",
    "initially",
    "inner",
    "intersect",
    "into",
    "is",
    "isnull",
    "join",
    "lateral",
    "leading",
    "left",
    "like",
    "limit",
    "localtime",
    "localtimestamp",
    "natural",
    "not",
    "notnull",
    "null",
    "offset",
    "on",
    "only",
    "or",
    "order",
    "outer",
    "overlaps",
    "placing",
    "primary",
    "references",
    "returning",
    "right",
    "select",
    "session_user",
    "similar",
    "some",
    "symmetric",
    "system_user",
    "table",
    "tablesample",
    "then",
    "to",
    "trailing",
    "true",
    "union",
    "unique",
    "user",
    "using",
    "variadic",
    "verbose",
    "when",
    "where",
    "window",
    "with",
];

fn is_reserved_keyword(name: &str) -> bool {
    RESERVED_KEYWORDS
        .binary_search(&name.to_ascii_lowercase().as_str())
        .is_ok()
}

/// A validated table or schema name. PostgreSQL folds an unquoted name to
/// lowercase, so a reserved word is quoted in its folded form to name the
/// same relation.
fn relation_ident(name: &str) -> Result<String> {
    validate_sql_identifier(name)?;
    Ok(if is_reserved_keyword(name) {
        format!("\"{}\"", name.to_ascii_lowercase())
    } else {
        name.to_string()
    })
}

/// A PostgreSQL string constant holding `s` that reads the same whatever
/// `standard_conforming_strings` is set to.
///
/// With the setting off, a backslash in a plain `'...'` constant starts an
/// escape, so a value holding one becomes an escape string constant
/// (`E'...'`) with each backslash doubled. Every other value stays a plain
/// constant. Single quotes are doubled in both forms.
///
/// ```
/// use rsigma_convert::backends::postgres::string_literal;
///
/// assert_eq!(string_literal("it's"), "'it''s'");
/// assert_eq!(string_literal(r"C:\Temp\"), r"E'C:\\Temp\\'");
/// ```
pub fn string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 3);
    if s.contains('\\') {
        out.push('E');
    }
    out.push('\'');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// The `LIKE` pattern matching `pattern`, with `%` added before it for an
/// `endswith` or `contains` match and after it for a `startswith` or
/// `contains` match. `%`, `_`, and `\` in the value are escaped with `LIKE`'s
/// default `\` escape character.
fn like_pattern(pattern: &IrPattern, leading: bool, trailing: bool) -> String {
    let mut out = String::with_capacity(pattern.parts.len() + 2);
    if leading {
        out.push('%');
    }
    for part in &pattern.parts {
        match part {
            IrPatternPart::Literal(s) => {
                for ch in s.chars() {
                    if matches!(ch, '%' | '_' | '\\') {
                        out.push('\\');
                    }
                    out.push(ch);
                }
            }
            IrPatternPart::WildcardMulti => out.push('%'),
            IrPatternPart::WildcardSingle => out.push('_'),
        }
    }
    if trailing {
        out.push('%');
    }
    out
}

/// Flatten a keyword [`IrPattern`] to its text form for full-text search,
/// rendering wildcards back to their literal `*`/`?` so `plainto_tsquery`
/// treats them as ordinary characters.
fn keyword_pattern_text(pattern: &IrPattern) -> String {
    let mut s = String::new();
    for part in &pattern.parts {
        match part {
            IrPatternPart::Literal(t) => s.push_str(t),
            IrPatternPart::WildcardMulti => s.push('*'),
            IrPatternPart::WildcardSingle => s.push('?'),
        }
    }
    s
}

/// Add PostgreSQL's `w` embedded option, which makes `^` and `$` match at
/// line breaks. PostgreSQL reads only one leading `(?...)` options group, so
/// the option joins an existing one.
fn with_newline_sensitive_option(pattern: &str) -> String {
    if let Some(rest) = pattern.strip_prefix("(?")
        && let Some(end) = rest.find(')')
        && end > 0
        && rest[..end].bytes().all(|b| b.is_ascii_alphabetic())
    {
        return format!("(?w{}", rest);
    }
    format!("(?w){pattern}")
}

// =============================================================================
// PostgreSQL TextQueryConfig
// =============================================================================

pub static POSTGRES_CONFIG: TextQueryConfig = TextQueryConfig {
    precedence: (TokenType::NOT, TokenType::AND, TokenType::OR),
    group_expression: "({expr})",
    token_separator: " ",

    and_token: "AND",
    or_token: "OR",
    not_token: "NOT",
    eq_token: " = ",

    not_eq_token: Some(" <> "),
    eq_expression: None,
    not_eq_expression: None,
    convert_not_as_not_eq: false,

    wildcard_multi: "%",
    wildcard_single: "_",

    str_quote: "'",
    str_quote_pattern: None,
    str_quote_pattern_negation: false,
    escape_char: "'",
    add_escaped: &[],
    filter_chars: &[],

    field_quote: Some("\""),
    field_quote_pattern: Some(r"^[a-z_][a-z0-9_]*$"),
    field_quote_pattern_negation: true,
    field_escape: Some("\"\""),
    field_escape_pattern: Some("\""),

    startswith_expression: Some("{field} ILIKE {value}"),
    not_startswith_expression: Some("{field} NOT ILIKE {value}"),
    startswith_expression_allow_special: false,
    endswith_expression: Some("{field} ILIKE {value}"),
    not_endswith_expression: Some("{field} NOT ILIKE {value}"),
    endswith_expression_allow_special: false,
    contains_expression: Some("{field} ILIKE {value}"),
    not_contains_expression: Some("{field} NOT ILIKE {value}"),
    contains_expression_allow_special: false,
    wildcard_match_expression: Some("{field} ILIKE {value}"),

    case_sensitive_match_expression: Some("{field} LIKE {value}"),
    case_sensitive_startswith_expression: Some("{field} LIKE {value}"),
    case_sensitive_endswith_expression: Some("{field} LIKE {value}"),
    case_sensitive_contains_expression: Some("{field} LIKE {value}"),

    re_expression: Some("{field} ~ {regex}"),
    not_re_expression: Some("{field} !~ {regex}"),
    re_escape_char: None,
    re_escape: &[],
    re_escape_escape_char: None,

    cidr_expression: Some("({field})::inet <<= {value}::cidr"),
    not_cidr_expression: Some("NOT (({field})::inet <<= {value}::cidr)"),

    field_null_expression: "{field} IS NULL",
    field_exists_expression: Some("{field} IS NOT NULL"),
    field_not_exists_expression: Some("{field} IS NULL"),

    compare_op_expression: Some("{field} {op} {value}"),
    compare_ops: &[("gt", ">"), ("gte", ">="), ("lt", "<"), ("lte", "<=")],

    convert_or_as_in: true,
    convert_and_as_in: false,
    in_expressions_allow_wildcards: false,
    field_in_list_expression: Some("{field} {op} ({list})"),
    or_in_operator: Some("IN"),
    and_in_operator: None,
    list_separator: ", ",

    unbound_value_str_expression: None,
    unbound_value_num_expression: None,
    unbound_value_re_expression: None,

    field_eq_field_expression: Some("{field1} = {field2}"),
    field_eq_field_startswith_expression: None,
    field_eq_field_endswith_expression: None,
    field_eq_field_contains_expression: None,
    field_eq_field_escaping_quoting: true,

    deferred_start: None,
    deferred_separator: None,
    deferred_only_query: "",

    bool_true: "true",
    bool_false: "false",
    query_expression: "SELECT * FROM {table} WHERE {query}",
    state_defaults: &[("table", "security_events")],
};

// =============================================================================
// PostgresBackend
// =============================================================================

/// PostgreSQL/TimescaleDB backend for Sigma rule conversion.
pub struct PostgresBackend {
    pub config: &'static TextQueryConfig,
    /// Default table name (overridden by pipeline state `table` key).
    pub table: String,
    /// Timestamp column name for time-windowed queries.
    pub timestamp_field: String,
    /// If set, fields are accessed via JSONB extraction (`metadata->>'fieldName'`).
    pub json_field: Option<String>,
    /// PostgreSQL schema name (e.g. `public`).
    pub schema: Option<String>,
    /// PostgreSQL database name (connection-level metadata, not used in queries).
    pub database: Option<String>,
    /// Enable TimescaleDB-specific features.
    pub timescaledb: bool,
    /// Correlation method selected via the `correlation_method` option
    /// (`sliding`/`tumbling`/`session`), mirroring pySigma's
    /// `correlation_methods`. `None` falls back to each rule's own `window`.
    pub correlation_method: Option<String>,
    /// Default session gap in seconds, from the `gap` option (e.g. `gap=5m`).
    /// Used when a session window is requested (via the rule or
    /// `correlation_method=session`) and the rule does not declare its own
    /// `gap`. A rule's own `gap` always wins.
    pub session_gap_secs: Option<u64>,
    /// Columns that hold JSON values, such as arrays, from the
    /// `array_fields` option. In column mode their values are matched
    /// through `to_jsonb` the way the evaluator matches event values;
    /// other columns are compared directly.
    pub array_fields: Vec<String>,
}

impl PostgresBackend {
    /// Convert the lowered rule `ir` with `view_base` as the base of its
    /// view names, handing each condition's final state to `inspect`.
    fn convert_named(
        &self,
        rule: &SigmaRule,
        ir: &rsigma_ir::IrRule,
        output_format: &str,
        pipeline_state: &PipelineState,
        view_base: String,
        inspect: impl FnMut(&ConversionState) -> Result<()>,
    ) -> Result<Vec<String>> {
        let table = self.resolve_table_name(&rule.custom_attributes, &pipeline_state.state)?;
        let mut state = pipeline_state.clone();
        state.set_state(ROW_RELATION_STATE.to_string(), table.into());
        state.set_state(functions::VIEW_NAME_STATE.to_string(), view_base.into());
        state.set_state(
            functions::RULE_KEY_STATE.to_string(),
            rule_label(rule).into(),
        );
        convert_lowered_rule_inspecting(self, rule, ir, output_format, &state, inspect)
    }

    pub fn new() -> Self {
        Self {
            config: &POSTGRES_CONFIG,
            table: "security_events".to_string(),
            timestamp_field: "time".to_string(),
            json_field: None,
            schema: None,
            database: None,
            timescaledb: false,
            correlation_method: None,
            session_gap_secs: None,
            array_fields: Vec::new(),
        }
    }

    /// Create a backend from CLI-style key=value option pairs.
    ///
    /// Recognized keys: `table`, `schema`, `database`, `timestamp_field`,
    /// `json_field`, `correlation_method` (sliding/tumbling/session), `gap`
    /// (default session gap, e.g. `5m`), `array_fields` (comma-separated
    /// column names).
    /// Unknown keys are silently ignored so forward-compatible options can be
    /// added without breaking existing invocations.
    pub fn from_options(options: &HashMap<String, String>) -> Self {
        let mut backend = Self::new();
        if let Some(v) = options.get("table") {
            backend.table = v.clone();
        }
        if let Some(v) = options.get("schema") {
            backend.schema = Some(v.clone());
        }
        if let Some(v) = options.get("database") {
            backend.database = Some(v.clone());
        }
        if let Some(v) = options.get("timestamp_field") {
            backend.timestamp_field = v.clone();
        }
        if let Some(v) = options.get("json_field") {
            backend.json_field = Some(v.clone());
        }
        if let Some(v) = options.get("correlation_method") {
            backend.correlation_method = Some(v.clone());
        }
        if let Some(v) = options.get("gap") {
            // Invalid durations are ignored here (consistent with the lenient
            // option handling above); the CLI validates the format up front.
            backend.session_gap_secs = Timespan::parse(v).ok().map(|t| t.seconds);
        }
        if let Some(v) = options.get("array_fields") {
            backend.array_fields = split_field_list(v);
        }
        backend
    }

    /// Resolve the fully qualified table name `[schema.]table` using this
    /// precedence for each component:
    ///
    /// **table**: `custom_attributes["postgres.table"]` > `state["table"]` > `self.table`
    /// **schema**: `custom_attributes["postgres.schema"]` > `state["schema"]` > `self.schema`
    fn resolve_table(
        &self,
        custom_attrs: &HashMap<String, yaml_serde::Value>,
        state: &HashMap<String, serde_json::Value>,
    ) -> Result<String> {
        let table = self.resolve_table_name(custom_attrs, state)?;

        let schema = custom_attrs
            .get("postgres.schema")
            .and_then(|v| v.as_str())
            .or(state.get("schema").and_then(|v| v.as_str()))
            .or(self.schema.as_deref())
            .filter(|s| !s.is_empty());

        if let Some(s) = schema {
            Ok(format!("{}.{table}", relation_ident(s)?))
        } else {
            Ok(table)
        }
    }

    /// The unqualified table name, with the same precedence as
    /// [`resolve_table`](Self::resolve_table), rendered for SQL.
    fn resolve_table_name(
        &self,
        custom_attrs: &HashMap<String, yaml_serde::Value>,
        state: &HashMap<String, serde_json::Value>,
    ) -> Result<String> {
        let table = custom_attrs
            .get("postgres.table")
            .and_then(|v| v.as_str())
            .or(state.get("table").and_then(|v| v.as_str()))
            .unwrap_or(&self.table);
        relation_ident(table)
    }

    /// Text of the whole event for a keyword search: the JSONB column, or the
    /// table row referenced by its unqualified name.
    fn keyword_search_target(&self, state: &ConversionState) -> Result<String> {
        match &self.json_field {
            Some(json_col) => Ok(format!("{}::text", self.json_column(json_col)?)),
            None => {
                let row = match state.get_state_str(ROW_RELATION_STATE) {
                    Some(row) => row.to_string(),
                    None => relation_ident(&self.table)?,
                };
                Ok(format!("{row}::text"))
            }
        }
    }

    /// A column name as SQL: a plain lowercase name that is not a reserved
    /// word stays bare, and any other name is double-quoted with its case
    /// kept and `"` doubled.
    fn quote_column(&self, name: &str) -> Result<String> {
        if name.is_empty() || name.contains('\0') {
            return Err(ConvertError::InvalidIdentifier(name.to_string()));
        }
        let quoted = text_escape_and_quote_field(self.config, name);
        Ok(if quoted == name && is_reserved_keyword(name) {
            format!("\"{name}\"")
        } else {
            quoted
        })
    }

    /// The `json_field` column (or an array element alias) as SQL.
    fn json_column(&self, json_col: &str) -> Result<String> {
        validate_sql_identifier(json_col)?;
        self.quote_column(json_col)
    }

    /// The `timestamp_field` column as SQL, quoted the way field columns are.
    /// Fails with [`ConvertError::InvalidIdentifier`] when the option is not a
    /// plain SQL identifier.
    pub fn timestamp_column(&self) -> Result<String> {
        validate_sql_identifier(&self.timestamp_field)?;
        self.quote_column(&self.timestamp_field)
    }

    /// Qualify a raw table name with schema. Precedence:
    /// `per_rule_schema` > `state["schema"]` > `self.schema` > none.
    fn qualify_table_name(
        &self,
        table: &str,
        state: &HashMap<String, serde_json::Value>,
        per_rule_schema: Option<&str>,
    ) -> Result<String> {
        let table = relation_ident(table)?;

        let schema = per_rule_schema
            .or(state.get("schema").and_then(|v| v.as_str()))
            .or(self.schema.as_deref())
            .filter(|s| !s.is_empty());

        if let Some(s) = schema {
            Ok(format!("{}.{table}", relation_ident(s)?))
        } else {
            Ok(table)
        }
    }

    fn field_expr(&self, field: &str) -> Result<String> {
        match &self.json_field {
            // JSONB navigation, with text extraction (`->>`) on the final hop.
            // Supports dotted paths and positional `[N]` indices.
            Some(json_col) => jsonb::jsonb_path(&self.json_column(json_col)?, field, true),
            None => self.quote_column(field),
        }
    }

    /// A field as a number, for aggregates. Text is cast only when it reads
    /// as a number of bounded size, so a string such as `abc` or `9e999999`
    /// aggregates as NULL instead of failing the query.
    fn numeric_expr(&self, field: &str, _state: &ConversionState) -> Result<String> {
        self.numeric_field(field, self.json_field.is_some())
    }

    /// The columns declared in `array_fields`, from the option and the
    /// pipeline state key of the same name.
    fn declared_array_fields(&self, state: &ConversionState) -> Result<Vec<String>> {
        let mut fields = self.array_fields.clone();
        match state.processing_state.get("array_fields") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(s)) => fields.extend(split_field_list(s)),
            Some(serde_json::Value::Array(items)) => {
                for item in items {
                    match item.as_str() {
                        Some(s) => fields.extend(split_field_list(s)),
                        None => return Err(invalid_array_fields()),
                    }
                }
            }
            Some(_) => return Err(invalid_array_fields()),
        }
        Ok(fields)
    }

    /// Where a field's values come from when the evaluator's value rules
    /// apply to it: a field of the JSONB column, a field relative to the
    /// array element being converted, or a column declared in
    /// `array_fields` (or a path into one). `None` for any other column,
    /// which is compared directly.
    fn source(&self, field: &str, state: &ConversionState) -> Result<Option<Source>> {
        self.source_in(field, state, Self::element_alias(state))
    }

    /// [`source`](Self::source) inside the array element `element`, or at
    /// the top level of the event.
    fn source_in(
        &self,
        field: &str,
        state: &ConversionState,
        element: Option<String>,
    ) -> Result<Option<Source>> {
        if let Some(alias) = element {
            if field == ELEMENT_SELF {
                return Ok(Some(Source::Value(alias)));
            }
            return Ok(Some(path_source(alias, field, true)?));
        }
        if let Some(json_col) = &self.json_field {
            return self.json_source(json_col, field).map(Some);
        }
        let declared = self.declared_array_fields(state)?;
        let is_declared = |name: &str| declared.iter().any(|d| d == name);
        let whole = || -> Result<String> { Ok(format!("to_jsonb({})", self.quote_column(field)?)) };
        if !declared.is_empty()
            && let Ok(ops) = jsonb::parse_field_ops(field)
            && let Some(FieldOp::Key(first)) = ops.first()
            && ops.len() > 1
            && is_declared(first)
        {
            return Ok(Some(Source::Path {
                base: format!("to_jsonb({})", self.quote_column(first)?),
                ops: ops[1..].to_vec(),
                root: is_declared(field).then(whole).transpose()?,
                first_only: false,
            }));
        }
        if is_declared(field) {
            return Ok(Some(Source::Value(whole()?)));
        }
        if crate::convert::field_has_positional_index(field) {
            return Err(ConvertError::UnsupportedArrayMatching);
        }
        Ok(None)
    }

    /// A field of the JSONB column, ignoring any array element scope, as a
    /// field reference resolves its referenced field.
    fn json_source(&self, json_col: &str, field: &str) -> Result<Source> {
        let column = self.json_column(json_col)?;
        let ops = jsonb::parse_field_ops(field)?;
        Ok(match ops.as_slice() {
            [FieldOp::Key(k)] if k == field => Source::Key {
                column,
                key: field.to_string(),
            },
            _ => path_source(column, field, false)?,
        })
    }

    /// The source of the field a `fieldref` names, which resolves against
    /// the whole event even inside an array element.
    fn referenced_source(&self, field: &str, state: &ConversionState) -> Result<Source> {
        match &self.json_field {
            Some(json_col) => self.json_source(json_col, field),
            None => match self.source_in(field, state, None)? {
                Some(src) => Ok(src),
                None => Ok(Source::Value(format!(
                    "to_jsonb({})",
                    self.quote_column(field)?
                ))),
            },
        }
    }

    /// Match `matchers` (any of them) against the values of `src`.
    fn match_values(
        &self,
        src: &Source,
        matchers: &[ValueMatcher<'_>],
        state: &mut ConversionState,
    ) -> Result<String> {
        match values::match_values_parts(src, matchers) {
            MatchParts::Split {
                inline,
                rest_guard,
                subquery,
            } => {
                self.note_refs(src, state);
                let subquery = self.subquery_predicate(state, &[src], |_, _| Ok(subquery))?;
                Ok(format!("({inline} OR ({rest_guard} AND {subquery}))"))
            }
            MatchParts::Whole(sql) => self.subquery_predicate(state, &[src], |_, _| Ok(sql)),
            MatchParts::Inline(sql) => {
                self.note_refs(src, state);
                Ok(sql)
            }
        }
    }

    /// Record `test`, the over-cap test of a field reference over `sources`.
    /// Inside an array block it waits for the block to lift it out of the
    /// element scope; otherwise it becomes a subquery predicate that the
    /// query ORs onto its condition.
    fn add_over_cap(
        &self,
        test: String,
        sources: &[&Source],
        state: &mut ConversionState,
    ) -> Result<()> {
        let (key, entry) = if Self::element_alias(state).is_some() {
            let columns: Vec<String> = sources
                .iter()
                .flat_map(|src| self.source_columns(src))
                .collect();
            (ELEMENT_OVER_CAP_STATE, serde_json::json!([test, columns]))
        } else {
            let test = self.subquery_predicate(state, sources, |_, _| Ok(test))?;
            (OVER_CAP_STATE, serde_json::Value::from(test))
        };
        if let serde_json::Value::Array(tests) = state
            .processing_state
            .entry(key.to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            && !tests.contains(&entry)
        {
            tests.push(entry);
        }
        Ok(())
    }

    /// Take the over-cap tests recorded for the array block whose body is
    /// being converted, leaving those of any enclosing block.
    fn take_element_over_caps(state: &mut ConversionState) -> Option<serde_json::Value> {
        state.processing_state.remove(ELEMENT_OVER_CAP_STATE)
    }

    /// Put back the over-cap tests of an enclosing array block that
    /// [`take_element_over_caps`](Self::take_element_over_caps) took.
    fn restore_element_over_caps(state: &mut ConversionState, tests: Option<serde_json::Value>) {
        match tests {
            Some(v) => state
                .processing_state
                .insert(ELEMENT_OVER_CAP_STATE.to_string(), v),
            None => state.processing_state.remove(ELEMENT_OVER_CAP_STATE),
        };
    }

    /// Lift `tests`, the over-cap tests recorded in the body of the array
    /// block over `src` whose members and alias are `from`, out of its
    /// element scope: the row is over the cap when any member is.
    fn lift_over_caps(
        &self,
        tests: serde_json::Value,
        from: &str,
        src: &Source,
        state: &mut ConversionState,
    ) -> Result<()> {
        let mut preds = Vec::new();
        let mut columns: Vec<&str> = Vec::new();
        for entry in tests.as_array().into_iter().flatten() {
            let Some([test, cols]) = entry.as_array().map(Vec::as_slice) else {
                continue;
            };
            preds.extend(test.as_str());
            for column in cols
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c.as_str())
            {
                if !columns.contains(&column) {
                    columns.push(column);
                }
            }
        }
        if preds.is_empty() {
            return Ok(());
        }
        let test = format!("EXISTS (SELECT 1 FROM {from} WHERE {})", preds.join(" OR "));
        let read: Vec<Source> = columns
            .iter()
            .map(|c| Source::Value(format!("to_jsonb({c})")))
            .collect();
        let sources: Vec<&Source> = std::iter::once(src).chain(&read).collect();
        self.add_over_cap(test, &sources, state)
    }

    /// The value matcher an IR matcher denotes, if it is one.
    fn value_matcher<'a>(matcher: &'a IrMatcher) -> Result<Option<ValueMatcher<'a>>> {
        let num = |n: &IrNumber| match n {
            IrNumber::Literal(v) => Ok(*v),
            IrNumber::DynamicSourceRef { source_id, .. } => Err(ConvertError::UnsupportedValue(
                format!("unresolved dynamic source reference '{source_id}'"),
            )),
        };
        Ok(Some(match matcher {
            IrMatcher::Str {
                op,
                pattern,
                case_insensitive,
            } => {
                reject_nul_pattern("PostgreSQL", pattern)?;
                ValueMatcher::Str {
                    op: *op,
                    pattern,
                    case_insensitive: *case_insensitive,
                }
            }
            IrMatcher::Regex {
                pattern,
                case_insensitive,
                multiline,
                ..
            } => {
                reject_nul("PostgreSQL", pattern)?;
                ValueMatcher::Regex {
                    pattern: regex_pattern(pattern, *multiline)?,
                    case_insensitive: *case_insensitive,
                }
            }
            IrMatcher::Cidr { network } => ValueMatcher::Cidr(network),
            IrMatcher::NumericEq(n) => ValueMatcher::Num(NumOp::Eq, num(n)?),
            IrMatcher::NumericGt(n) => ValueMatcher::Num(NumOp::Gt, num(n)?),
            IrMatcher::NumericGte(n) => ValueMatcher::Num(NumOp::Gte, num(n)?),
            IrMatcher::NumericLt(n) => ValueMatcher::Num(NumOp::Lt, num(n)?),
            IrMatcher::NumericLte(n) => ValueMatcher::Num(NumOp::Lte, num(n)?),
            IrMatcher::BoolEq(b) => ValueMatcher::Bool(*b),
            _ => return Ok(None),
        }))
    }

    /// The value matchers of a value list, if every entry is one.
    fn value_matchers<'a>(ms: &'a [IrMatcher]) -> Result<Option<Vec<ValueMatcher<'a>>>> {
        let mut out = Vec::with_capacity(ms.len());
        for m in ms {
            match Self::value_matcher(m)? {
                Some(v) => out.push(v),
                None => return Ok(None),
            }
        }
        Ok((!out.is_empty()).then_some(out))
    }

    /// One value matcher on a field: over the field's values when the
    /// evaluator's value rules apply to it, or directly on the column.
    fn value_leaf(
        &self,
        field: &str,
        matcher: ValueMatcher<'_>,
        state: &mut ConversionState,
    ) -> Result<String> {
        let Some(src) = self.source(field, state)? else {
            let f = self.field_expr(field)?;
            return Ok(match matcher {
                ValueMatcher::Str { .. } | ValueMatcher::Regex { .. } => matcher.on_text(&f),
                ValueMatcher::Cidr(cidr) => cidr_predicate(&f, cidr, false),
                ValueMatcher::Num(op, value) => format!("{f} {} {value}", op.sql()),
                ValueMatcher::Bool(b) => format!(
                    "{f} = {}",
                    if b {
                        self.config.bool_true
                    } else {
                        self.config.bool_false
                    }
                ),
            });
        };
        self.match_values(&src, &[matcher], state)
    }

    /// [`numeric_expr`](Self::numeric_expr) for a field known to hold text
    /// or not.
    fn numeric_field(&self, field: &str, is_text: bool) -> Result<String> {
        let f = self.field_expr(field)?;
        Ok(if is_text {
            format!(
                "(CASE WHEN {f} ~ '^[-+]?([0-9]{{1,100}}[.]?[0-9]{{0,100}}|[.][0-9]{{1,100}})([eE][-+]?[0-9]{{1,3}})?$' \
                 THEN ({f})::numeric END)"
            )
        } else {
            f
        })
    }
}

impl Default for PostgresBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Column names from a comma-separated list, trimmed, without empty entries.
fn split_field_list(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn invalid_array_fields() -> ConvertError {
    ConvertError::RuleConversion(
        "pipeline state `array_fields` must be a string of comma-separated column names or a list of names"
            .into(),
    )
}

/// A dotted or indexed path from `base`, which the evaluator resolves with
/// the whole path as a key first.
fn path_source(base: String, field: &str, first_only: bool) -> Result<Source> {
    let ops = jsonb::parse_field_ops(field)?;
    let single_key = matches!(ops.as_slice(), [FieldOp::Key(k)] if k == field);
    Ok(Source::Path {
        root: (!single_key).then(|| format!("{base}->{}", string_literal(field))),
        base,
        ops,
        first_only,
    })
}

/// The regex pattern PostgreSQL runs for a Sigma regex. PostgreSQL's default
/// regex mode lets `.` match a newline even without `|s`, so a regex can
/// over-match a multi-line value but never misses one. The `w` embedded
/// option makes `^` and `$` match at line breaks for `|m` without changing
/// what `.` matches.
fn regex_pattern(pattern: &str, multiline: bool) -> Result<String> {
    let pattern = super::regex_bounds::rewrite(
        pattern,
        super::regex_bounds::Limit::Bound(super::regex_bounds::POSTGRES_MAX_BOUND),
    )?;
    Ok(if multiline {
        with_newline_sensitive_option(&pattern)
    } else {
        pattern
    })
}

/// A string match on the text expression `f`.
fn str_predicate(f: &str, op: IrStrOp, pattern: &IrPattern, case_insensitive: bool) -> String {
    let is_cased = !case_insensitive;
    let is_contains = matches!(op, IrStrOp::Contains);
    let is_startswith = matches!(op, IrStrOp::StartsWith);
    let is_endswith = matches!(op, IrStrOp::EndsWith);
    let has_wildcards = pattern.has_wildcards();

    let like_op = if is_cased { "LIKE" } else { "ILIKE" };

    // Without wildcards or cased characters ILIKE matches exactly what `=`
    // matches, and `=` also accepts a quoted literal on a non-text column.
    let caseless = !pattern.parts.iter().any(|p| match p {
        IrPatternPart::Literal(s) => s.chars().any(|c| c.to_lowercase().ne(c.to_uppercase())),
        _ => false,
    });
    if is_contains || is_startswith || is_endswith || has_wildcards || !(is_cased || caseless) {
        let val = string_literal(&like_pattern(
            pattern,
            is_contains || is_endswith,
            is_contains || is_startswith,
        ));
        return format!("{f} {like_op} {val}");
    }

    let val = string_literal(&pattern.as_plain().unwrap_or_default());
    format!("{f} = {val}")
}

/// A CIDR match on the expression `f`. The value is cast only when its text
/// is an address of the network's family, so a value such as `-` compares
/// as NULL instead of failing the query. A column may be of type `inet`,
/// whose text carries a mask, so a mask is allowed unless `is_text`.
fn cidr_predicate(f: &str, cidr: &str, is_text: bool) -> String {
    let v6 = cidr.contains(':');
    let address = if v6 {
        ipv6_address_pattern()
    } else {
        IPV4_ADDRESS_PATTERN.to_string()
    };
    let pattern = match (is_text, v6) {
        (true, _) => address,
        (false, true) => format!("{address}(/(12[0-8]|1[01][0-9]|[1-9]?[0-9]))?"),
        (false, false) => format!("{address}(/(3[0-2]|[12]?[0-9]))?"),
    };
    format!(
        "(CASE WHEN ({f})::text ~ {} THEN ({f})::inet END) <<= {}::cidr",
        string_literal(&format!("^{pattern}$")),
        string_literal(cidr)
    )
}

impl Backend for PostgresBackend {
    fn name(&self) -> &str {
        "postgres"
    }

    fn formats(&self) -> &[(&str, &str)] {
        &[
            ("default", "Plain PostgreSQL SQL"),
            ("view", "CREATE OR REPLACE VIEW for each rule"),
            (
                "timescaledb",
                "TimescaleDB-optimized queries with time_bucket()",
            ),
            (
                "continuous_aggregate",
                "CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous)",
            ),
            (
                "sliding_window",
                "Correlation queries using window functions for per-row sliding detection",
            ),
        ]
    }

    fn requires_pipeline(&self) -> bool {
        false
    }

    fn output_file_extension(&self, _output_format: &str) -> &str {
        "sql"
    }

    // --- Detection rule conversion ---

    fn convert_rule(
        &self,
        rule: &SigmaRule,
        output_format: &str,
        pipeline_state: &PipelineState,
    ) -> Result<Vec<String>> {
        let ir = lower_rule_for_conversion(rule)?;
        self.convert_named(
            rule,
            &ir,
            output_format,
            pipeline_state,
            base_view_name(rule),
            |_| Ok(()),
        )
    }

    /// In `view` and `continuous_aggregate` output, a rule whose views would
    /// take a name an earlier rule of the collection gave its own views takes
    /// the next free `_2`, `_3`, ... suffix instead, and a helper function
    /// that shares its name with a different helper of an earlier rule fails
    /// conversion, naming both rules.
    fn convert_rule_in_scope(
        &self,
        rule: &SigmaRule,
        output_format: &str,
        pipeline_state: &PipelineState,
        scope: &mut ConversionScope,
    ) -> Result<Vec<String>> {
        if !matches!(output_format, "view" | "continuous_aggregate") {
            return self.convert_rule(rule, output_format, pipeline_state);
        }
        let ir = lower_rule_for_conversion(rule)?;
        let owner = rule_label(rule);
        let conditions = ir.conditions.len();
        let free = |base: &str| {
            (0..conditions).all(|i| scope.get(VIEW_KIND, &view_identifier(base, i)).is_none())
        };
        let mut base = base_view_name(rule);
        let mut n = 1;
        while !free(&base) {
            n += 1;
            base = format!("{}_{n}", base_view_name(rule));
        }
        let mut helpers = Vec::new();
        let queries = self.convert_named(
            rule,
            &ir,
            output_format,
            pipeline_state,
            base.clone(),
            |state| {
                helpers.extend(functions::helper_fingerprints(state));
                Ok(())
            },
        )?;
        for (name, definition) in &helpers {
            if let Some(other) = scope.get(FUNCTION_KIND, name)
                && other.definition != *definition
            {
                return Err(ConvertError::RuleConversion(format!(
                    "helper function {name} of rule '{owner}' has the same name as a different \
                     helper function of rule '{}'",
                    other.owner
                )));
            }
        }
        for i in 0..conditions {
            scope.claim(
                VIEW_KIND,
                &view_identifier(&base, i),
                ScopedObject {
                    owner: owner.clone(),
                    definition: String::new(),
                },
            );
        }
        for (name, definition) in helpers {
            if scope.get(FUNCTION_KIND, &name).is_none() {
                scope.claim(
                    FUNCTION_KIND,
                    &name,
                    ScopedObject {
                        owner: owner.clone(),
                        definition,
                    },
                );
            }
        }
        Ok(queries)
    }

    // --- Condition combinators ---

    fn convert_condition_and(&self, exprs: &[String]) -> Result<String> {
        Ok(text_convert_condition_and(self.config, exprs))
    }

    fn convert_condition_or(&self, exprs: &[String]) -> Result<String> {
        Ok(text_convert_condition_or(self.config, exprs))
    }

    /// `NOT` over a missing field is NULL, which drops the row, while Sigma
    /// treats the negated detection as true. `IS NOT TRUE` maps NULL to true.
    fn convert_condition_not(&self, expr: &str) -> Result<String> {
        Ok(format!("({expr}) IS NOT TRUE"))
    }

    fn convert_condition_group(
        &self,
        expr: &str,
        outer: TokenType,
        inner: TokenType,
    ) -> Result<String> {
        if outer == TokenType::NOT {
            return Ok(expr.to_string());
        }
        Ok(text_convert_condition_group(
            self.config,
            expr,
            outer,
            inner,
        ))
    }

    fn convert_negated_field_ref(&self, _field: &str, expr: &str) -> Result<String> {
        Ok(format!("({expr}) IS NOT TRUE"))
    }

    /// Inside an array element, keywords match the element itself.
    fn convert_ir_detection(
        &self,
        det: &IrDetection,
        state: &mut ConversionState,
    ) -> Result<String> {
        if let IrDetection::Keywords(matcher) = det
            && Self::element_alias(state).is_some()
        {
            let item = IrDetectionItem {
                field: Some(ELEMENT_SELF.to_string()),
                matcher: matcher.clone(),
                exists: None,
            };
            return self.convert_ir_detection_item(&item, state);
        }
        crate::ir_convert::default_convert_ir_detection(self, det, state)
    }

    /// A value list on a field whose values follow the evaluator's rules is
    /// matched in one pass over the field's values. Inside an array element,
    /// an item without a field matches the element itself.
    fn convert_ir_detection_item(
        &self,
        item: &IrDetectionItem,
        state: &mut ConversionState,
    ) -> Result<String> {
        let item = match &item.field {
            None if Self::element_alias(state).is_some() => &IrDetectionItem {
                field: Some(ELEMENT_SELF.to_string()),
                matcher: item.matcher.clone(),
                exists: item.exists,
            },
            _ => item,
        };
        if let Some(field) = item.field.as_deref() {
            let (list, negated) = match &item.matcher {
                IrMatcher::AnyOf(ms) => (Some(ms), false),
                IrMatcher::Not(inner) => match inner.as_ref() {
                    IrMatcher::AnyOf(ms) => (Some(ms), true),
                    _ => (None, false),
                },
                _ => (None, false),
            };
            if let Some(ms) = list
                && let Some(matchers) = Self::value_matchers(ms)?
                && let Some(src) = self.source(field, state)?
            {
                let sql = self.match_values(&src, &matchers, state)?;
                return if negated {
                    self.convert_condition_not(&sql)
                } else {
                    Ok(sql)
                };
            }
        }
        crate::ir_convert::default_convert_ir_detection_item(self, item, state)
    }

    fn convert_ir_array_match(
        &self,
        field: &str,
        quantifier: ArrayQuantifier,
        body: &IrDetection,
        state: &mut ConversionState,
    ) -> Result<String> {
        self.array_match(field, quantifier, body, state)
    }

    /// Positional `field[N]` works on the JSONB column and on columns
    /// declared in `array_fields`; conversion rejects it on any other column.
    fn supports_field_index(&self) -> bool {
        true
    }

    // --- Field/value escaping ---

    fn escape_and_quote_field(&self, field: &str) -> String {
        self.field_expr(field)
            .unwrap_or_else(|_| text_escape_and_quote_field(self.config, field))
    }

    // --- Value-type-specific leaves (IR-native) ---

    fn convert_field_str(
        &self,
        field: &str,
        op: IrStrOp,
        pattern: &IrPattern,
        case_insensitive: bool,
        state: &mut ConversionState,
    ) -> Result<ConvertResult> {
        reject_nul_pattern("PostgreSQL", pattern)?;
        let matcher = ValueMatcher::Str {
            op,
            pattern,
            case_insensitive,
        };
        self.value_leaf(field, matcher, state)
            .map(ConvertResult::Query)
    }

    fn convert_field_eq_num(
        &self,
        field: &str,
        value: NumericLiteral,
        state: &mut ConversionState,
    ) -> Result<String> {
        self.value_leaf(field, ValueMatcher::Num(NumOp::Eq, value), state)
    }

    fn convert_field_eq_bool(
        &self,
        field: &str,
        value: bool,
        state: &mut ConversionState,
    ) -> Result<String> {
        self.value_leaf(field, ValueMatcher::Bool(value), state)
    }

    fn convert_field_eq_null(&self, field: &str, state: &mut ConversionState) -> Result<String> {
        match self.source(field, state)? {
            Some(src) => {
                let sql = src.is_null();
                self.wrap_subquery(&src, sql, state)
            }
            None => Ok(format!("{} IS NULL", self.field_expr(field)?)),
        }
    }

    fn convert_field_regex(
        &self,
        field: &str,
        pattern: &str,
        flags: RegexFlags,
        state: &mut ConversionState,
    ) -> Result<ConvertResult> {
        reject_nul("PostgreSQL", pattern)?;
        let matcher = ValueMatcher::Regex {
            pattern: regex_pattern(pattern, flags.multiline)?,
            case_insensitive: flags.case_insensitive,
        };
        self.value_leaf(field, matcher, state)
            .map(ConvertResult::Query)
    }

    fn convert_field_eq_cidr(
        &self,
        field: &str,
        cidr: &str,
        state: &mut ConversionState,
    ) -> Result<ConvertResult> {
        self.value_leaf(field, ValueMatcher::Cidr(cidr), state)
            .map(ConvertResult::Query)
    }

    fn convert_field_compare_op(
        &self,
        field: &str,
        op: CompareOp,
        value: NumericLiteral,
        state: &mut ConversionState,
    ) -> Result<String> {
        let op = match op {
            CompareOp::Lt => NumOp::Lt,
            CompareOp::Lte => NumOp::Lte,
            CompareOp::Gt => NumOp::Gt,
            CompareOp::Gte => NumOp::Gte,
        };
        self.value_leaf(field, ValueMatcher::Num(op, value), state)
    }

    fn convert_field_exists(
        &self,
        field: &str,
        exists: bool,
        state: &mut ConversionState,
    ) -> Result<String> {
        let present = match self.source(field, state)? {
            Some(src) => {
                let sql = src.exists();
                self.wrap_subquery(&src, sql, state)?
            }
            None => format!("{} IS NOT NULL", self.field_expr(field)?),
        };
        Ok(if exists {
            present
        } else if let Some(rest) = present.strip_suffix(" IS NOT NULL") {
            format!("{rest} IS NULL")
        } else {
            format!("NOT {present}")
        })
    }

    fn convert_field_eq_query_expr(
        &self,
        field: &str,
        expr: &str,
        _id: &str,
        _state: &mut ConversionState,
    ) -> Result<String> {
        let f = self.field_expr(field)?;
        let resolved = expr.replace("{field}", &f);
        Ok(resolved)
    }

    /// Every value of the field against every value of the referenced
    /// field, as the evaluator compares them: the scalars at any array
    /// depth, numbers and booleans as text. Columns are read through
    /// `to_jsonb`, so columns of different types compare as text.
    fn convert_field_ref(
        &self,
        field1: &str,
        field2: &str,
        op: IrStrOp,
        case_insensitive: bool,
        state: &mut ConversionState,
    ) -> Result<ConvertResult> {
        let a = match self.source(field1, state)? {
            Some(src) => src,
            None => Source::Value(format!("to_jsonb({})", self.quote_column(field1)?)),
        };
        let b = self.referenced_source(field2, state)?;
        let (sql, over_cap) = values::field_ref(&a, &b, op, case_insensitive);
        let sql = self.subquery_predicate(state, &[&a, &b], |_, _| Ok(sql))?;
        if let Some(over_cap) = over_cap {
            self.add_over_cap(over_cap, &[&a, &b], state)?;
        }
        Ok(ConvertResult::Query(sql))
    }

    fn convert_keyword_str(
        &self,
        pattern: &IrPattern,
        state: &mut ConversionState,
    ) -> Result<String> {
        reject_nul_pattern("PostgreSQL", pattern)?;
        let search_target = self.keyword_search_target(state)?;
        let plain = keyword_pattern_text(pattern);
        if plain.is_empty() {
            return Err(ConvertError::UnsupportedKeyword);
        }
        Ok(format!(
            "to_tsvector('simple', {search_target}) @@ plainto_tsquery('simple', {})",
            string_literal(&plain)
        ))
    }

    /// Full-text search matches whole words, so a term inside a word is a
    /// `LIKE` substring match over the event text.
    fn convert_keyword_substr(
        &self,
        pattern: &IrPattern,
        case_insensitive: bool,
        state: &mut ConversionState,
    ) -> Result<String> {
        reject_nul_pattern("PostgreSQL", pattern)?;
        let search_target = self.keyword_search_target(state)?;
        let like_op = if case_insensitive { "ILIKE" } else { "LIKE" };
        let val = string_literal(&like_pattern(pattern, true, true));
        Ok(format!("{search_target} {like_op} {val}"))
    }

    fn convert_keyword_num(
        &self,
        value: NumericLiteral,
        state: &mut ConversionState,
    ) -> Result<String> {
        let search_target = self.keyword_search_target(state)?;
        Ok(format!(
            "to_tsvector('simple', {search_target}) @@ plainto_tsquery('simple', {})",
            string_literal(&value.to_string())
        ))
    }

    // --- Query finalization ---

    fn finish_query(
        &self,
        rule: &SigmaRule,
        query: String,
        state: &ConversionState,
    ) -> Result<String> {
        let qualified = self.resolve_table(&rule.custom_attributes, &state.processing_state)?;
        let query = match state.processing_state.get(OVER_CAP_STATE) {
            Some(serde_json::Value::Array(caps)) if !caps.is_empty() => {
                let caps: Vec<&str> = caps.iter().filter_map(serde_json::Value::as_str).collect();
                format!("({query}) OR ({})", caps.join(" OR "))
            }
            _ => query,
        };

        if let Some(tmpl) = state.get_state_str("query_expression_template") {
            return template::render(tmpl, &query, &qualified, rule);
        }
        let (select, group_by) =
            self.select_list(&rule.fields, state.get_state_str("_output_format"), state)?;
        Ok(format!(
            "SELECT {select} FROM {qualified} WHERE {query}{group_by}"
        ))
    }

    fn finalize_query(
        &self,
        rule: &SigmaRule,
        query: String,
        index: usize,
        state: &ConversionState,
        output_format: &str,
    ) -> Result<String> {
        match output_format {
            "default" | "timescaledb" => Ok(query),
            "view" => Ok(format!(
                "CREATE OR REPLACE VIEW {} AS {query}",
                view_name(rule, index, state)
            )),
            "continuous_aggregate" => {
                let mut statements = functions::helper_definitions(state);
                statements.push(format!(
                    "CREATE MATERIALIZED VIEW {} \
                     WITH (timescaledb.continuous) AS {query} \
                     WITH NO DATA",
                    view_name(rule, index, state)
                ));
                Ok(statements.join(";\n\n"))
            }
            other => Err(ConvertError::RuleConversion(format!(
                "unknown output format: {other}"
            ))),
        }
    }

    fn finalize_output(&self, queries: Vec<String>, output_format: &str) -> Result<String> {
        let sep = match output_format {
            "view" | "continuous_aggregate" => ";\n\n",
            _ => "\n",
        };
        Ok(queries.join(sep))
    }

    // --- Correlation ---

    fn supports_correlation(&self) -> bool {
        true
    }

    fn correlation_methods(&self) -> &[(&str, &str)] {
        &[
            (
                "sliding",
                "Trailing per-event window (default; preserves existing SQL)",
            ),
            (
                "tumbling",
                "Fixed boundary-aligned buckets (time_bucket/date_bin)",
            ),
            (
                "session",
                "Gaps-and-islands sessionization (requires a gap)",
            ),
        ]
    }

    fn default_correlation_method(&self) -> &str {
        "sliding"
    }

    /// The rule's `default` query with every column, whatever the output
    /// format and the rule's `fields`.
    fn correlation_source_query(
        &self,
        rule: &SigmaRule,
        _output_format: &str,
        pipeline_state: &PipelineState,
    ) -> Result<Option<String>> {
        let mut rule = rule.clone();
        rule.fields.clear();
        Ok(self
            .convert_rule(&rule, "default", pipeline_state)?
            .into_iter()
            .next())
    }

    fn convert_correlation_rule_with_warnings(
        &self,
        rule: &CorrelationRule,
        output_format: &str,
        pipeline_state: &PipelineState,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<String>> {
        self.convert_correlation(rule, output_format, pipeline_state, warnings)
    }
}

/// [`ScopedObject`] kind of a view.
const VIEW_KIND: &str = "view";

/// [`ScopedObject`] kind of a helper function.
const FUNCTION_KIND: &str = "function";

/// A rule as error messages and [`ScopedObject::owner`] name it: its ID, or
/// its title when it has none.
fn rule_label(rule: &SigmaRule) -> String {
    rule.id.clone().unwrap_or_else(|| rule.title.clone())
}

/// The base of a rule's view names: `sigma_` and the rule ID (or title)
/// with every character other than an ASCII letter, digit, or `_` dropped.
fn base_view_name(rule: &SigmaRule) -> String {
    let raw = match &rule.id {
        Some(id) => id.replace('-', "_"),
        None => rule.title.to_lowercase().replace([' ', '-'], "_"),
    };
    let sanitized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if sanitized.is_empty() {
        "sigma_rule".to_string()
    } else {
        format!("sigma_{sanitized}")
    }
}

/// The name of the view for condition `index` of a rule, from the base the
/// rule's conversion chose (see [`base_view_name`]).
fn view_name(rule: &SigmaRule, index: usize, state: &ConversionState) -> String {
    match state.get_state_str(functions::VIEW_NAME_STATE) {
        Some(base) => view_identifier(base, index),
        None => view_identifier(&base_view_name(rule), index),
    }
}

/// The view name for condition `index` from `base`: `_<index>` after the
/// first condition. A name longer than PostgreSQL keeps, which it would
/// truncate into another rule's, keeps its first bytes and ends in a hash of
/// the whole name.
fn view_identifier(base: &str, index: usize) -> String {
    let mut name = base.to_string();
    if index > 0 {
        name.push_str(&format!("_{index}"));
    }
    if name.len() > MAX_IDENTIFIER_BYTES {
        let hash: String = Sha256::digest(name.as_bytes())[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        name.truncate(MAX_IDENTIFIER_BYTES - hash.len() - 1);
        name.push('_');
        name.push_str(&hash);
    }
    name
}

/// A dotted-quad IPv4 address with octets from 0 to 255 and no leading zeros.
const IPV4_ADDRESS_PATTERN: &str = "((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])[.]){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";

/// An IPv6 address in any RFC 4291 text form, following the RFC 3986
/// `IPv6address` grammar.
fn ipv6_address_pattern() -> String {
    let h16 = "[0-9A-Fa-f]{1,4}";
    let ls32 = format!("({h16}:{h16}|{IPV4_ADDRESS_PATTERN})");
    let head = |n: usize| format!("(({h16}:){{0,{n}}}{h16})?");
    let forms = [
        format!("({h16}:){{6}}{ls32}"),
        format!("::({h16}:){{5}}{ls32}"),
        format!("({h16})?::({h16}:){{4}}{ls32}"),
        format!("{}::({h16}:){{3}}{ls32}", head(1)),
        format!("{}::({h16}:){{2}}{ls32}", head(2)),
        format!("{}::{h16}:{ls32}", head(3)),
        format!("{}::{ls32}", head(4)),
        format!("{}::{h16}", head(5)),
        format!("{}::", head(6)),
    ];
    format!("({})", forms.join("|"))
}
