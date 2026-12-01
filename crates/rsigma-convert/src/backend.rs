use std::collections::HashMap;
use std::sync::Mutex;

use rsigma_eval::pipeline::state::PipelineState;
use rsigma_ir::{IrDetection, IrDetectionItem, IrPattern, IrPatternPart, IrStrOp, NumericLiteral};
use rsigma_parser::*;

use crate::error::{ConvertError, Result};
use crate::state::{ConversionScope, ConversionState, ConvertResult};

/// Process-wide cache for compiled regexes keyed by pattern string.
static REGEX_CACHE: Mutex<Option<HashMap<&'static str, regex::Regex>>> = Mutex::new(None);

fn get_cached_regex(pattern: &'static str) -> Option<regex::Regex> {
    let mut guard = REGEX_CACHE.lock().unwrap();
    let cache = guard.get_or_insert_with(HashMap::new);
    if let Some(re) = cache.get(pattern) {
        return Some(re.clone());
    }
    match regex::Regex::new(pattern) {
        Ok(re) => {
            cache.insert(pattern, re.clone());
            Some(re)
        }
        Err(_) => None,
    }
}

// =============================================================================
// Token precedence
// =============================================================================

/// Boolean operator token type, used for precedence-aware grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TokenType {
    /// Highest precedence (binds tightest).
    NOT = 0,
    AND = 1,
    OR = 2,
}

/// Numeric comparison operator for IR-native field comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Gt,
    Gte,
    Lt,
    Lte,
}

/// Regex match flags for [`Backend::convert_field_regex`].
///
/// A Sigma regex is case-sensitive unless it has the `|i` flag
/// (`case_insensitive`). `cased` records a redundant `|cased` modifier, which
/// pySigma rejects on a regex.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegexFlags {
    pub case_insensitive: bool,
    pub multiline: bool,
    pub dotall: bool,
    pub cased: bool,
}

impl RegexFlags {
    /// The `i`, `m`, and `s` flags as an inline group such as `(?im)`, or an
    /// empty string when none is set. RE2, Rust `regex`, PCRE, and Python
    /// read this prefix the same way.
    pub fn inline_prefix(&self) -> String {
        let flags: String = [
            (self.case_insensitive, 'i'),
            (self.multiline, 'm'),
            (self.dotall, 's'),
        ]
        .into_iter()
        .filter_map(|(set, flag)| set.then_some(flag))
        .collect();
        if flags.is_empty() {
            flags
        } else {
            format!("(?{flags})")
        }
    }
}

/// Reconstruct a parser `SigmaString` from a faithful [`IrPattern`].
///
/// The canonical implementation lives in `rsigma-ir` (shared with the reverse
/// raise path); it is re-exported here so backends keep referring to
/// `crate::backend::ir_pattern_to_sigma`.
pub(crate) use rsigma_ir::ir_pattern_to_sigma;

/// Reject a value containing a NUL character (for example from `|wide`
/// without `|base64`), which `backend` cannot carry in its query text.
pub(crate) fn reject_nul(backend: &str, value: &str) -> Result<()> {
    if value.contains('\0') {
        return Err(ConvertError::UnsupportedValue(format!(
            "{backend} cannot represent a NUL character in a query value; \
             combine |wide/|utf16 with |base64 or |base64offset"
        )));
    }
    Ok(())
}

/// [`reject_nul`] over the literal parts of an [`IrPattern`].
pub(crate) fn reject_nul_pattern(backend: &str, pattern: &IrPattern) -> Result<()> {
    pattern.parts.iter().try_for_each(|part| match part {
        IrPatternPart::Literal(s) => reject_nul(backend, s),
        _ => Ok(()),
    })
}

// =============================================================================
// Backend trait
// =============================================================================

/// Core conversion trait.
///
/// Backends implement this to convert a rule's intermediate representation
/// (`rsigma-ir`) into backend-native query strings. The value leaves consume
/// the faithful HIR (`IrPattern`, `IrStrOp`, `IrNumber`, `RegexFlags`,
/// `CompareOp`) rather than parser types or compiled matchers, so a backend
/// never touches `rsigma-parser` to emit a value match.
pub trait Backend: Send + Sync {
    fn name(&self) -> &str;
    fn formats(&self) -> &[(&str, &str)];

    fn default_format(&self) -> &str {
        "default"
    }

    fn requires_pipeline(&self) -> bool {
        false
    }

    // --- Detection rule conversion ---

    fn convert_rule(
        &self,
        rule: &SigmaRule,
        output_format: &str,
        pipeline_state: &PipelineState,
    ) -> Result<Vec<String>>;

    /// [`convert_rule`](Self::convert_rule) for a rule converted as part of
    /// a collection, where `scope` holds the named objects that the queries
    /// of the collection's earlier rules create. A backend whose queries
    /// create named objects, such as views, records them in `scope` and
    /// keeps its names apart from earlier ones. The default ignores `scope`.
    fn convert_rule_in_scope(
        &self,
        rule: &SigmaRule,
        output_format: &str,
        pipeline_state: &PipelineState,
        scope: &mut ConversionScope,
    ) -> Result<Vec<String>> {
        let _ = scope;
        self.convert_rule(rule, output_format, pipeline_state)
    }

    // --- Condition combinators ---

    fn convert_condition_and(&self, exprs: &[String]) -> Result<String>;
    fn convert_condition_or(&self, exprs: &[String]) -> Result<String>;
    fn convert_condition_not(&self, expr: &str) -> Result<String>;

    /// Group `expr`, an operand whose top-level operator is `inner`, for use
    /// under `outer`.
    ///
    /// The condition and detection walkers call this for every compound
    /// operand before passing it to a combinator. The default parenthesizes
    /// when `inner` binds looser than `outer` under the standard precedence
    /// (`NOT` > `AND` > `OR`), and always under `NOT`, as pySigma does.
    fn convert_condition_group(
        &self,
        expr: &str,
        outer: TokenType,
        inner: TokenType,
    ) -> Result<String> {
        if outer == TokenType::NOT || inner > outer {
            Ok(format!("({expr})"))
        } else {
            Ok(expr.to_string())
        }
    }

    /// Negate a field-to-field comparison.
    ///
    /// `|neq` negates the whole item, so the negation matches when either
    /// field is missing. The default is [`Backend::convert_condition_not`].
    /// PostgreSQL overrides this because `NOT (NULL)` is not true.
    fn convert_negated_field_ref(&self, _field: &str, expr: &str) -> Result<String> {
        self.convert_condition_not(expr)
    }

    /// Whether this backend can lower a positional array index (`field[N]`) in
    /// a field path. Backends that cannot must not silently emit a literal
    /// field reference (which would diverge from the evaluator's element-`N`
    /// semantics); the default item conversion rejects indexed fields with
    /// `UnsupportedArrayMatching`. PostgreSQL overrides this for JSONB mode.
    fn supports_field_index(&self) -> bool {
        false
    }

    // --- IR-native detection dispatch ---

    /// Convert a lowered [`IrDetection`] into a query fragment.
    fn convert_ir_detection(
        &self,
        det: &IrDetection,
        state: &mut ConversionState,
    ) -> Result<String> {
        crate::ir_convert::default_convert_ir_detection(self, det, state)
    }

    /// Convert a single lowered [`IrDetectionItem`] into a query fragment.
    fn convert_ir_detection_item(
        &self,
        item: &IrDetectionItem,
        state: &mut ConversionState,
    ) -> Result<String> {
        crate::ir_convert::default_convert_ir_detection_item(self, item, state)
    }

    /// Convert an array object-scope match (`field[any]:` / `field[all]:`) over
    /// a lowered body. Default reports the construct unsupported; JSONB-capable
    /// backends override it.
    fn convert_ir_array_match(
        &self,
        field: &str,
        quantifier: ArrayQuantifier,
        body: &IrDetection,
        state: &mut ConversionState,
    ) -> Result<String> {
        let _ = (field, quantifier, body, state);
        Err(ConvertError::UnsupportedArrayMatching)
    }

    // --- Field/value escaping ---

    fn escape_and_quote_field(&self, field: &str) -> String;

    // --- Value-type-specific leaves (IR-native) ---
    //
    // These consume the faithful HIR (`IrPattern` / `IrStrOp` / flags) with no
    // parser types, so a backend (or a pack renderer) never touches
    // `rsigma-parser` to emit a value match.

    /// String match over a wildcard-aware, original-case pattern.
    fn convert_field_str(
        &self,
        field: &str,
        op: IrStrOp,
        pattern: &IrPattern,
        case_insensitive: bool,
        state: &mut ConversionState,
    ) -> Result<ConvertResult>;

    /// Numeric equality.
    fn convert_field_eq_num(
        &self,
        field: &str,
        value: NumericLiteral,
        state: &mut ConversionState,
    ) -> Result<String>;

    /// Boolean equality.
    fn convert_field_eq_bool(
        &self,
        field: &str,
        value: bool,
        state: &mut ConversionState,
    ) -> Result<String>;

    /// Null match.
    fn convert_field_eq_null(&self, field: &str, state: &mut ConversionState) -> Result<String>;

    /// Regex match with raw pattern and explicit [`RegexFlags`].
    fn convert_field_regex(
        &self,
        field: &str,
        pattern: &str,
        flags: RegexFlags,
        state: &mut ConversionState,
    ) -> Result<ConvertResult>;

    /// CIDR containment match.
    fn convert_field_eq_cidr(
        &self,
        field: &str,
        cidr: &str,
        state: &mut ConversionState,
    ) -> Result<ConvertResult>;

    /// Field existence / non-existence.
    fn convert_field_exists(
        &self,
        field: &str,
        exists: bool,
        state: &mut ConversionState,
    ) -> Result<String>;

    /// Backend-specific query-expression placeholder substitution.
    fn convert_field_eq_query_expr(
        &self,
        field: &str,
        expr: &str,
        id: &str,
        state: &mut ConversionState,
    ) -> Result<String>;

    /// Field-to-field comparison (`|fieldref`, optionally with
    /// `contains`, `startswith`, or `endswith`).
    fn convert_field_ref(
        &self,
        field1: &str,
        field2: &str,
        op: IrStrOp,
        case_insensitive: bool,
        state: &mut ConversionState,
    ) -> Result<ConvertResult>;

    /// Numeric comparison (`gt`/`gte`/`lt`/`lte`).
    fn convert_field_compare_op(
        &self,
        field: &str,
        op: CompareOp,
        value: NumericLiteral,
        state: &mut ConversionState,
    ) -> Result<String>;

    /// Keyword (unbound) string term over a wildcard-aware pattern.
    fn convert_keyword_str(
        &self,
        pattern: &IrPattern,
        state: &mut ConversionState,
    ) -> Result<String>;

    /// Case-sensitive keyword (unbound) string term, for `|cased`. The
    /// default rejects it, since a full-text search usually ignores case.
    fn convert_keyword_str_cased(
        &self,
        _pattern: &IrPattern,
        _state: &mut ConversionState,
    ) -> Result<String> {
        Err(ConvertError::UnsupportedModifier(
            "cased on a keyword, which this backend can't match case-sensitively".into(),
        ))
    }

    /// Field-less string with `contains`, such as `'|contains': oami`. pySigma
    /// adds `*` around it as it does for a field; the default renders it as
    /// any other keyword term, since a keyword already matches a substring.
    fn convert_keyword_contains(
        &self,
        pattern: &IrPattern,
        case_insensitive: bool,
        state: &mut ConversionState,
    ) -> Result<String> {
        if case_insensitive {
            self.convert_keyword_str(pattern, state)
        } else {
            self.convert_keyword_str_cased(pattern, state)
        }
    }

    /// Keyword (unbound) string term that can sit inside a word, such as a
    /// `base64offset` fragment of an encoded value. A full-text search over
    /// whole words misses it, so such backends override this; the default
    /// renders it as any other keyword term.
    fn convert_keyword_substr(
        &self,
        pattern: &IrPattern,
        case_insensitive: bool,
        state: &mut ConversionState,
    ) -> Result<String> {
        if case_insensitive {
            self.convert_keyword_str(pattern, state)
        } else {
            self.convert_keyword_str_cased(pattern, state)
        }
    }

    /// Keyword (unbound) numeric term.
    fn convert_keyword_num(
        &self,
        value: NumericLiteral,
        state: &mut ConversionState,
    ) -> Result<String>;

    // --- Query finalization ---

    fn finish_query(
        &self,
        rule: &SigmaRule,
        query: String,
        state: &ConversionState,
    ) -> Result<String>;

    fn finalize_query(
        &self,
        rule: &SigmaRule,
        query: String,
        index: usize,
        state: &ConversionState,
        output_format: &str,
    ) -> Result<String>;

    fn finalize_output(&self, queries: Vec<String>, output_format: &str) -> Result<String>;

    /// File extension (no leading dot) for per-rule output files when
    /// `rsigma backend convert` writes one file per rule into a directory.
    ///
    /// The default is `txt`; backends override it so the split files land
    /// with the extension their target loader expects (`sql` for
    /// PostgreSQL, `yml` for Fibratus rule YAML). The `output_format`
    /// argument lets a backend pick a different extension per format (e.g.
    /// Fibratus emits `.txt` for the bare-expression `expr` format and
    /// `.yml` for the YAML rule envelope).
    fn output_file_extension(&self, _output_format: &str) -> &str {
        "txt"
    }

    // --- Correlation rule conversion (optional) ---

    fn supports_correlation(&self) -> bool {
        false
    }

    /// Correlation generation methods this backend offers, as
    /// `(name, description)` pairs, mirroring pySigma's `correlation_methods`.
    ///
    /// The converting user selects one with the `correlation_method` backend
    /// option, which overrides a rule's own `window` hint for that conversion.
    /// An empty slice (the default) means the backend exposes no per-conversion
    /// choice.
    fn correlation_methods(&self) -> &[(&str, &str)] {
        &[]
    }

    /// The correlation method used when the converting user selects none.
    fn default_correlation_method(&self) -> &str {
        "default"
    }

    /// The query a correlation embeds for a detection rule it references,
    /// which [`crate::convert_collection`] passes to the correlation in the
    /// `_rule_queries` state.
    ///
    /// `None` (the default) reuses the first query [`Backend::convert_rule`]
    /// returned for `output_format`. PostgreSQL overrides this because its
    /// correlations read every column of the matched events, which a rule's
    /// `fields` projection or a `view` wrapper would hide.
    fn correlation_source_query(
        &self,
        _rule: &SigmaRule,
        _output_format: &str,
        _pipeline_state: &PipelineState,
    ) -> Result<Option<String>> {
        Ok(None)
    }

    /// Convert a correlation rule, discarding any non-fatal warnings.
    ///
    /// Convenience wrapper over [`convert_correlation_rule_with_warnings`]; the
    /// `convert_collection` entry point uses the warnings-aware form so it can
    /// surface diagnostics. Backends should override the warnings-aware method,
    /// not this one.
    ///
    /// [`convert_correlation_rule_with_warnings`]: Backend::convert_correlation_rule_with_warnings
    fn convert_correlation_rule(
        &self,
        rule: &CorrelationRule,
        output_format: &str,
        pipeline_state: &PipelineState,
    ) -> Result<Vec<String>> {
        let mut warnings = Vec::new();
        self.convert_correlation_rule_with_warnings(
            rule,
            output_format,
            pipeline_state,
            &mut warnings,
        )
    }

    /// Convert a correlation rule, appending any non-fatal diagnostics to
    /// `warnings`.
    ///
    /// A backend pushes a warning when it can only approximate a requested
    /// feature but still emits a usable query (the Sigma "should warn" case),
    /// and returns [`ConvertError`] when a feature cannot be represented at all
    /// (the "must error" case).
    fn convert_correlation_rule_with_warnings(
        &self,
        _rule: &CorrelationRule,
        _output_format: &str,
        _pipeline_state: &PipelineState,
        _warnings: &mut Vec<String>,
    ) -> Result<Vec<String>> {
        Err(ConvertError::UnsupportedCorrelation(
            "correlation rules not supported by this backend".into(),
        ))
    }
}

// =============================================================================
// TextQueryConfig
// =============================================================================

/// Configuration tokens for text-based query backends.
///
/// Mirrors pySigma's `TextQueryBackend` class variables. Backends create a
/// `const` or `static` instance of this struct and delegate to the
/// `text_convert_*` free functions for the default conversion logic.
pub struct TextQueryConfig {
    // --- Precedence and grouping ---
    pub precedence: (TokenType, TokenType, TokenType),
    pub group_expression: &'static str,
    pub token_separator: &'static str,

    // --- Boolean operators ---
    pub and_token: &'static str,
    pub or_token: &'static str,
    pub not_token: &'static str,
    pub eq_token: &'static str,

    // --- Negation expressions ---
    pub not_eq_token: Option<&'static str>,
    pub eq_expression: Option<&'static str>,
    pub not_eq_expression: Option<&'static str>,
    pub convert_not_as_not_eq: bool,

    // --- Wildcards ---
    pub wildcard_multi: &'static str,
    pub wildcard_single: &'static str,

    // --- String quoting and escaping ---
    pub str_quote: &'static str,
    pub str_quote_pattern: Option<&'static str>,
    pub str_quote_pattern_negation: bool,
    pub escape_char: &'static str,
    pub add_escaped: &'static [&'static str],
    pub filter_chars: &'static [&'static str],

    // --- Field name quoting and escaping ---
    pub field_quote: Option<&'static str>,
    pub field_quote_pattern: Option<&'static str>,
    pub field_quote_pattern_negation: bool,
    pub field_escape: Option<&'static str>,
    pub field_escape_pattern: Option<&'static str>,

    // --- String match expressions ---
    pub startswith_expression: Option<&'static str>,
    pub not_startswith_expression: Option<&'static str>,
    pub startswith_expression_allow_special: bool,
    pub endswith_expression: Option<&'static str>,
    pub not_endswith_expression: Option<&'static str>,
    pub endswith_expression_allow_special: bool,
    pub contains_expression: Option<&'static str>,
    pub not_contains_expression: Option<&'static str>,
    pub contains_expression_allow_special: bool,
    pub wildcard_match_expression: Option<&'static str>,

    // --- Case-sensitive match expressions ---
    pub case_sensitive_match_expression: Option<&'static str>,
    pub case_sensitive_startswith_expression: Option<&'static str>,
    pub case_sensitive_endswith_expression: Option<&'static str>,
    pub case_sensitive_contains_expression: Option<&'static str>,

    // --- Regex ---
    pub re_expression: Option<&'static str>,
    pub not_re_expression: Option<&'static str>,
    pub re_escape_char: Option<&'static str>,
    pub re_escape: &'static [&'static str],
    pub re_escape_escape_char: Option<&'static str>,

    // --- CIDR ---
    pub cidr_expression: Option<&'static str>,
    pub not_cidr_expression: Option<&'static str>,

    // --- Null / field existence ---
    pub field_null_expression: &'static str,
    pub field_exists_expression: Option<&'static str>,
    pub field_not_exists_expression: Option<&'static str>,

    // --- Compare operators ---
    pub compare_op_expression: Option<&'static str>,
    pub compare_ops: &'static [(&'static str, &'static str)],

    // --- IN-list optimization ---
    pub convert_or_as_in: bool,
    pub convert_and_as_in: bool,
    pub in_expressions_allow_wildcards: bool,
    pub field_in_list_expression: Option<&'static str>,
    pub or_in_operator: Option<&'static str>,
    pub and_in_operator: Option<&'static str>,
    pub list_separator: &'static str,

    // --- Unbound/keyword ---
    pub unbound_value_str_expression: Option<&'static str>,
    pub unbound_value_num_expression: Option<&'static str>,
    pub unbound_value_re_expression: Option<&'static str>,

    // --- Field-to-field comparison ---
    pub field_eq_field_expression: Option<&'static str>,
    pub field_eq_field_startswith_expression: Option<&'static str>,
    pub field_eq_field_endswith_expression: Option<&'static str>,
    pub field_eq_field_contains_expression: Option<&'static str>,
    pub field_eq_field_escaping_quoting: bool,

    // --- Deferred query parts ---
    pub deferred_start: Option<&'static str>,
    pub deferred_separator: Option<&'static str>,
    pub deferred_only_query: &'static str,

    // --- Bool values ---
    pub bool_true: &'static str,
    pub bool_false: &'static str,

    // --- Query envelope ---
    pub query_expression: &'static str,
    pub state_defaults: &'static [(&'static str, &'static str)],
}

impl TextQueryConfig {
    /// Check if `inner` needs parenthesisation when nested inside `outer`:
    /// when it binds looser than `outer` under `precedence`, or when `outer`
    /// is `NOT`.
    pub fn needs_grouping(&self, outer: TokenType, inner: TokenType) -> bool {
        if outer == TokenType::NOT {
            return true;
        }
        let rank = |t: TokenType| -> u8 {
            if t == self.precedence.0 {
                0
            } else if t == self.precedence.1 {
                1
            } else {
                2
            }
        };
        rank(inner) > rank(outer)
    }
}

// =============================================================================
// Text-backend free functions
// =============================================================================

/// Escape and optionally quote a field name according to the config.
pub fn text_escape_and_quote_field(cfg: &TextQueryConfig, field: &str) -> String {
    let mut escaped = field.to_string();

    if let Some(esc) = cfg.field_escape
        && let Some(pat) = cfg.field_escape_pattern
        && let Some(re) = get_cached_regex(pat)
    {
        escaped = re
            .replace_all(&escaped, |_: &regex::Captures| esc)
            .to_string();
    }

    if let Some(quote) = cfg.field_quote {
        let should_quote = match cfg.field_quote_pattern {
            Some(pat) => {
                let matches = get_cached_regex(pat)
                    .map(|re| re.is_match(&escaped))
                    .unwrap_or(false);
                if cfg.field_quote_pattern_negation {
                    !matches
                } else {
                    matches
                }
            }
            None => true,
        };
        if should_quote {
            return format!("{quote}{escaped}{quote}");
        }
    }

    escaped
}

/// Escape a regex pattern according to the config.
pub fn text_convert_value_re(cfg: &TextQueryConfig, regex_str: &str) -> String {
    let mut result = regex_str.to_string();

    if let Some(esc_esc) = cfg.re_escape_escape_char
        && let Some(esc) = cfg.re_escape_char
    {
        result = result.replace(esc, &format!("{esc_esc}{esc}"));
    }

    if let Some(esc) = cfg.re_escape_char {
        for pattern in cfg.re_escape {
            result = result.replace(pattern, &format!("{esc}{pattern}"));
        }
    }

    result
}

/// Precedence-aware grouping.
pub fn text_convert_condition_group(
    cfg: &TextQueryConfig,
    expr: &str,
    outer: TokenType,
    inner: TokenType,
) -> String {
    if cfg.needs_grouping(outer, inner) {
        cfg.group_expression.replace("{expr}", expr)
    } else {
        expr.to_string()
    }
}

/// Join expressions with the AND token.
pub fn text_convert_condition_and(cfg: &TextQueryConfig, exprs: &[String]) -> String {
    let sep = if cfg.and_token.is_empty() {
        cfg.token_separator.to_string()
    } else {
        format!(
            "{}{}{}",
            cfg.token_separator, cfg.and_token, cfg.token_separator
        )
    };
    exprs.join(&sep)
}

/// Join expressions with the OR token.
pub fn text_convert_condition_or(cfg: &TextQueryConfig, exprs: &[String]) -> String {
    let sep = format!(
        "{}{}{}",
        cfg.token_separator, cfg.or_token, cfg.token_separator
    );
    exprs.join(&sep)
}

/// Negate an expression with the NOT token.
pub fn text_convert_condition_not(cfg: &TextQueryConfig, expr: &str) -> String {
    format!("{}{}{expr}", cfg.not_token, cfg.token_separator)
}

/// Substitute `{name}` placeholders in a query template in a single pass.
///
/// `lookup` returns the text for a placeholder name, or `None` to keep the
/// placeholder as written. Substituted text is never scanned again, so rule
/// content that contains a placeholder, such as a value of `{rule.title}`,
/// stays literal.
pub fn render_query_template(template: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        match tail[1..].find(['{', '}']).map(|i| i + 1) {
            Some(end) if tail.as_bytes()[end] == b'}' => {
                match lookup(&tail[1..end]) {
                    Some(value) => out.push_str(&value),
                    None => out.push_str(&tail[..=end]),
                }
                rest = &tail[end + 1..];
            }
            _ => {
                out.push('{');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// [`render_query_template`] with a fixed set of `(placeholder, text)` pairs.
pub(crate) fn fill_placeholders(template: &str, values: &[(&str, &str)]) -> String {
    render_query_template(template, |key| {
        values
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, text)| (*text).to_string())
    })
}

/// Assemble the final query from the main condition string and any deferred parts.
pub fn text_finish_query(
    cfg: &TextQueryConfig,
    query: &str,
    state: &ConversionState,
    rule: &SigmaRule,
) -> String {
    let main_query = if state.has_deferred() && query.is_empty() {
        cfg.deferred_only_query
    } else {
        query
    };

    // State defaults take precedence over state values.
    let mut result = render_query_template(cfg.query_expression, |key| match key {
        "query" => Some(main_query.to_string()),
        "rule.title" => Some(sanitize_single_line(&rule.title).into_owned()),
        "rule.id" => rule
            .id
            .as_deref()
            .map(|id| sanitize_single_line(id).into_owned()),
        _ => cfg
            .state_defaults
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
            .or_else(|| {
                state
                    .processing_state
                    .get(key)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            }),
    });

    // Append deferred parts
    if state.has_deferred() {
        let deferred_start = cfg.deferred_start.unwrap_or("");
        let deferred_sep = cfg.deferred_separator.unwrap_or("");
        let parts: Vec<String> = state.deferred.iter().map(|d| d.finalize()).collect();
        result = format!("{result}{deferred_start}{}", parts.join(deferred_sep));
    }

    result
}

// =============================================================================
// IR-native text rendering
// =============================================================================
//
// These read the faithful `IrPattern` (wildcard-aware, original case) and an
// explicit `IrStrOp`, never a parser `SigmaString` + `&[Modifier]`. They are
// the rendering primitives the IR-native `Backend` leaves build on, so a
// backend never needs a parser type to emit a string match.

/// Convert an [`IrPattern`] to its text representation, applying escaping and
/// quoting.
pub fn text_convert_ir_pattern(cfg: &TextQueryConfig, pattern: &IrPattern) -> String {
    let mut result = String::new();
    let mut has_wildcards = false;

    for part in &pattern.parts {
        match part {
            IrPatternPart::Literal(s) => {
                let mut escaped = String::with_capacity(s.len());
                for ch in s.chars() {
                    let ch_str = ch.to_string();
                    if cfg.filter_chars.contains(&ch_str.as_str()) {
                        continue;
                    }
                    if ch_str == cfg.escape_char
                        || ch_str == cfg.str_quote
                        || cfg.add_escaped.contains(&ch_str.as_str())
                    {
                        escaped.push_str(cfg.escape_char);
                    }
                    escaped.push(ch);
                }
                result.push_str(&escaped);
            }
            IrPatternPart::WildcardMulti => {
                result.push_str(cfg.wildcard_multi);
                has_wildcards = true;
            }
            IrPatternPart::WildcardSingle => {
                result.push_str(cfg.wildcard_single);
                has_wildcards = true;
            }
        }
    }

    if !has_wildcards {
        let should_quote = match cfg.str_quote_pattern {
            Some(pat) => {
                let matches = get_cached_regex(pat)
                    .map(|re| re.is_match(&result))
                    .unwrap_or(false);
                if cfg.str_quote_pattern_negation {
                    !matches
                } else {
                    matches
                }
            }
            None => true,
        };
        if should_quote {
            return format!("{}{result}{}", cfg.str_quote, cfg.str_quote);
        }
    }

    result
}

/// Dispatch an IR string match (`op` + wildcard-aware `pattern`) to a query
/// fragment, with `op` and `case_insensitive` driving operator selection.
pub fn text_convert_field_str_ir(
    cfg: &TextQueryConfig,
    field: &str,
    op: IrStrOp,
    pattern: &IrPattern,
    case_insensitive: bool,
) -> Result<ConvertResult> {
    let escaped_field = text_escape_and_quote_field(cfg, field);
    let is_cased = !case_insensitive;
    let is_contains = op == IrStrOp::Contains;
    let is_startswith = op == IrStrOp::StartsWith;
    let is_endswith = op == IrStrOp::EndsWith;

    let value_str = text_convert_ir_pattern(cfg, pattern);

    if is_cased {
        if is_contains && let Some(expr) = cfg.case_sensitive_contains_expression {
            return Ok(ConvertResult::Query(fill_placeholders(
                expr,
                &[("field", &escaped_field), ("value", &value_str)],
            )));
        }
        if is_startswith && let Some(expr) = cfg.case_sensitive_startswith_expression {
            return Ok(ConvertResult::Query(fill_placeholders(
                expr,
                &[("field", &escaped_field), ("value", &value_str)],
            )));
        }
        if is_endswith && let Some(expr) = cfg.case_sensitive_endswith_expression {
            return Ok(ConvertResult::Query(fill_placeholders(
                expr,
                &[("field", &escaped_field), ("value", &value_str)],
            )));
        }
        if let Some(expr) = cfg.case_sensitive_match_expression {
            return Ok(ConvertResult::Query(fill_placeholders(
                expr,
                &[("field", &escaped_field), ("value", &value_str)],
            )));
        }
    }

    if is_contains && let Some(expr) = cfg.contains_expression {
        return Ok(ConvertResult::Query(fill_placeholders(
            expr,
            &[("field", &escaped_field), ("value", &value_str)],
        )));
    }
    if is_startswith && let Some(expr) = cfg.startswith_expression {
        return Ok(ConvertResult::Query(fill_placeholders(
            expr,
            &[("field", &escaped_field), ("value", &value_str)],
        )));
    }
    if is_endswith && let Some(expr) = cfg.endswith_expression {
        return Ok(ConvertResult::Query(fill_placeholders(
            expr,
            &[("field", &escaped_field), ("value", &value_str)],
        )));
    }

    if pattern.has_wildcards()
        && let Some(expr) = cfg.wildcard_match_expression
    {
        return Ok(ConvertResult::Query(fill_placeholders(
            expr,
            &[("field", &escaped_field), ("value", &value_str)],
        )));
    }

    let result = if let Some(expr) = cfg.eq_expression {
        fill_placeholders(expr, &[("field", &escaped_field), ("value", &value_str)])
    } else {
        format!("{escaped_field}{}{value_str}", cfg.eq_token)
    };
    Ok(ConvertResult::Query(result))
}

#[cfg(test)]
mod tests {
    use super::render_query_template;

    fn lookup(key: &str) -> Option<String> {
        match key {
            "query" => Some("a = '{rule.title}'".to_string()),
            "rule.title" => Some("{query}".to_string()),
            _ => None,
        }
    }

    #[test]
    fn render_query_template_substitutes_known_placeholders() {
        assert_eq!(
            render_query_template("SELECT {rule.title} WHERE {query}", lookup),
            "SELECT {query} WHERE a = '{rule.title}'"
        );
    }

    #[test]
    fn render_query_template_keeps_unknown_and_unbalanced_braces() {
        assert_eq!(
            render_query_template("{other} { {query} {{query}} }{", lookup),
            "{other} { a = '{rule.title}' {a = '{rule.title}'} }{"
        );
        assert_eq!(render_query_template("", lookup), "");
        assert_eq!(render_query_template("{query", lookup), "{query");
    }

    #[test]
    fn text_finish_query_keeps_rule_metadata_on_one_line() {
        static CONFIG: super::TextQueryConfig = super::TextQueryConfig {
            query_expression: "# {rule.title} {rule.id}\n{query}",
            ..crate::backends::test::TEXT_QUERY_TEST_CONFIG
        };
        let mut rule = rsigma_parser::parse_sigma_yaml(
            "title: T\nlogsource:\n    category: test\ndetection:\n    selection:\n        a: b\n    condition: selection\n",
        )
        .unwrap()
        .rules
        .remove(0);
        rule.title = "a\nb\r\u{85}c\u{2028}d".to_string();
        rule.id = Some("x\u{2029}y".to_string());
        let state = crate::state::ConversionState::new(Default::default());
        assert_eq!(
            super::text_finish_query(&CONFIG, "q", &state, &rule),
            "# a b  c d x y\nq"
        );
    }
}
