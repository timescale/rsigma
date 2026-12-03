use super::*;
use rsigma_parser::parse_sigma_yaml;

pub(super) fn convert(yaml: &str) -> Vec<String> {
    let collection = parse_sigma_yaml(yaml).unwrap();
    let backend = PostgresBackend::new();
    let mut results = Vec::new();
    for rule in &collection.rules {
        let queries = backend
            .convert_rule(rule, "default", &PipelineState::default())
            .unwrap();
        results.extend(queries);
    }
    results
}

pub(super) fn convert_with(yaml: &str, backend: &PostgresBackend) -> Vec<String> {
    let collection = parse_sigma_yaml(yaml).unwrap();
    let mut results = Vec::new();
    for rule in &collection.rules {
        let queries = backend
            .convert_rule(rule, "default", &PipelineState::default())
            .unwrap();
        results.extend(queries);
    }
    results
}

/// `expr <<= 'cidr'::cidr`, with `expr` cast to `inet` only when its text is
/// an IPv4 address, followed by a mask when `mask` is set.
pub(super) fn ipv4_in(expr: &str, cidr: &str, mask: bool) -> String {
    let octet = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
    let mask = if mask { "(/(3[0-2]|[12]?[0-9]))?" } else { "" };
    format!(
        "(CASE WHEN ({expr})::text ~ '^({octet}[.]){{3}}{octet}{mask}$' THEN ({expr})::inet END) <<= '{cidr}'::cidr"
    )
}

/// The descent of the candidate CTE prefixed with `p`, from `{p}_c`.
pub(super) fn descend(p: &str) -> String {
    format!(
        "UNION ALL SELECT {p}_x.v FROM {p}_c AS {p}_d CROSS JOIN LATERAL \
         unnest(ARRAY(SELECT jsonb_array_elements({p}_d.v))) AS {p}_x(v) WHERE jsonb_typeof({p}_d.v) = 'array')"
    )
}

/// The `i64` test on the `numeric` `n`.
pub(super) fn is_i64(n: &str) -> String {
    format!("scale({n}) = 0 AND {n} BETWEEN -9223372036854775808 AND 9223372036854775807")
}

/// The JSONB form of a textual match on the top-level key `key` of `col`:
/// `text` tests a string value's text, `int` tests the digits of an `i64`
/// JSON number, and `cand` tests `__sigma_s.t`, the text of each scalar of
/// any other number, a boolean, or an array.
pub(super) fn jsonb_key_match(col: &str, key: &str, text: &str, int: &str, cand: &str) -> String {
    let x = format!("{col}->'{key}'");
    let n = format!("({x})::numeric");
    let i64 = is_i64(&n);
    format!(
        "(((jsonb_typeof({x}) = 'string' AND {text}) OR (jsonb_typeof({x}) = 'number' AND \
         (CASE WHEN jsonb_typeof({x}) = 'number' THEN {i64} AND {int} END))) OR \
         ((jsonb_typeof({x}) IN ('number','boolean','array') AND (CASE WHEN jsonb_typeof({x}) = 'number' \
         THEN NOT ({i64}) ELSE true END)) AND \
         EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT {x} {} \
         SELECT 1 FROM __sigma_c AS __sigma_r CROSS JOIN LATERAL (SELECT {} AS t) AS __sigma_s \
         WHERE COALESCE(jsonb_typeof(__sigma_r.v) IN ('string','number','boolean') AND ({cand}), false))))",
        descend("__sigma"),
        values::text_of("__sigma_r.v")
    )
}

/// [`jsonb_key_match`] for a predicate `op` with the same right-hand side
/// on every arm, such as `ILIKE 'x'`.
pub(super) fn jsonb_key(col: &str, key: &str, op: &str) -> String {
    jsonb_key_match(
        col,
        key,
        &format!("{col}->>'{key}' {op}"),
        &format!("({col}->'{key}')::numeric::text {op}"),
        &format!("__sigma_s.t {op}"),
    )
}

/// The path predicate that holds when an element of the jsonb value `x`
/// passes `filter`.
pub(super) fn any_path(x: &str, filter: &str) -> String {
    format!(
        "(CASE WHEN jsonb_path_exists({x}, 'strict $.** ? (@.type() == \"object\")') \
         THEN jsonb_path_exists({x}, {}) ELSE jsonb_path_exists({x}, {}) END)",
        string_literal(&format!("lax ${} ? ({filter})", "[*]".repeat(126))),
        string_literal(&format!("strict $.** ? ({filter})"))
    )
}

/// The element filter matching a string by any of the regexes `alternatives`.
pub(super) fn like_regex(alternatives: &[&str]) -> String {
    let re: Vec<String> = alternatives
        .iter()
        .map(|a| format!("(?:{})", a.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    format!(
        "(@.type() == \"string\" && @ like_regex \"{}\" flag \"s\")",
        re.join("|")
    )
}

/// A case-insensitive regex for the ASCII text `s`: letters as their case
/// classes, `.` escaped.
pub(super) fn ci(s: &str) -> String {
    s.chars()
        .map(|c| match c.to_ascii_lowercase() {
            'i' => "[Ii\u{130}]".to_string(),
            'k' => "[Kk\u{212a}]".to_string(),
            l if l.is_ascii_alphabetic() => format!("[{}{l}]", l.to_ascii_uppercase()),
            '.' => "\\.".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

/// The JSONB form of a textual match on the top-level key `key` of `col`
/// with a path predicate: `text` tests a string value's text, and `filter`
/// the elements of a boolean or an array.
pub(super) fn jsonb_key_path(col: &str, key: &str, text: &str, filter: &str) -> String {
    let x = format!("{col}->'{key}'");
    format!(
        "((jsonb_typeof({x}) = 'string' AND {text}) OR (jsonb_typeof({x}) IN ('boolean','array') AND {}))",
        any_path(&x, filter)
    )
}

/// [`jsonb_key_path`] for the string predicate `op` and the regex `re`.
pub(super) fn jsonb_key_re(col: &str, key: &str, op: &str, re: &str) -> String {
    jsonb_key_path(
        col,
        key,
        &format!("{col}->>'{key}' {op}"),
        &like_regex(&[re]),
    )
}

// --- Basic detection ---
// Note: PostgreSQL quoted identifiers use double quotes for mixed-case field names.
// Fields matching ^[a-z_][a-z0-9_]*$ are unquoted; others get "quoted".

#[test]
fn test_simple_eq() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine: whoami
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE 'whoami'"#]
    );
}

#[test]
fn test_lowercase_field_unquoted() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec!["SELECT * FROM security_events WHERE action ILIKE 'login'"]
    );
}

#[test]
fn test_and_condition() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    sel1:
        FieldA: val1
    sel2:
        FieldB: val2
    condition: sel1 and sel2
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "FieldA" ILIKE 'val1' AND "FieldB" ILIKE 'val2'"#
        ]
    );
}

#[test]
fn test_or_condition() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    sel1:
        FieldA: val1
    sel2:
        FieldB: val2
    condition: sel1 or sel2
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "FieldA" ILIKE 'val1' OR "FieldB" ILIKE 'val2'"#
        ]
    );
}

#[test]
fn test_not_condition() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    filter:
        FieldB: val2
    condition: selection and not filter
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "FieldA" ILIKE 'val1' AND ("FieldB" ILIKE 'val2') IS NOT TRUE"#
        ]
    );
}

// --- ILIKE modifiers ---

#[test]
fn test_contains() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|contains: whoami
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'"#]
    );
}

#[test]
fn test_startswith() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|startswith: cmd
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE 'cmd%'"#]
    );
}

#[test]
fn test_endswith() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|endswith: '.exe'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE '%.exe'"#]
    );
}

#[test]
fn test_cased_contains() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|contains|cased: Whoami
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" LIKE '%Whoami%'"#]
    );
}

#[test]
fn test_equality_is_case_insensitive_unless_cased() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    plain:
        User: 'NT AUTHORITY\100%_x'
    exact:
        Group|cased: 'Admins_1'
    condition: plain and exact
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "User" ILIKE E'NT AUTHORITY\\\\100\\%\\_x' AND "Group" = 'Admins_1'"#
        ]
    );
}

#[test]
fn test_wildcard_value() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine: '*whoami*'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'"#]
    );
}

// --- Regex ---

#[test]
fn test_regex() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|re: '.*whoami.*'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ~ '.*whoami.*'"#]
    );
}

#[test]
fn test_regex_flags() {
    for (modifiers, expected) in [
        ("re|i", r#""F" ~* 'ab.c'"#),
        ("re|s", r#""F" ~ 'ab.c'"#),
        ("re|m", r#""F" ~ '(?w)ab.c'"#),
        ("re|i|m|s", r#""F" ~* '(?w)ab.c'"#),
    ] {
        let queries = convert(&format!(
            "title: Test\nlogsource:\n    category: test\ndetection:\n    selection:\n        F|{modifiers}: 'ab.c'\n    condition: selection\n"
        ));
        assert_eq!(
            queries,
            vec![format!("SELECT * FROM security_events WHERE {expected}")],
            "{modifiers}"
        );
    }
}

#[test]
fn test_regex_is_case_sensitive_by_default() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|re: '^Whoami$'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ~ '^Whoami$'"#]
    );
}

// --- CIDR ---

#[test]
fn test_cidr() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        SourceIP|cidr: '10.0.0.0/8'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![format!(
            "SELECT * FROM security_events WHERE {}",
            ipv4_in(r#""SourceIP""#, "10.0.0.0/8", true)
        )]
    );
}

#[test]
fn test_cidr_ipv6() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        SourceIP|cidr: 'fe80::/10'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(r#"SELECT * FROM security_events WHERE (CASE WHEN ("SourceIP")::text ~ '^(([0-9A-Fa-f]{1,4}:){6}"#),
        "{q}"
    );
    assert!(
        q.ends_with(r#"(/(12[0-8]|1[01][0-9]|[1-9]?[0-9]))?$' THEN ("SourceIP")::inet END) <<= 'fe80::/10'::cidr"#),
        "{q}"
    );
}

#[test]
fn address_patterns_accept_what_the_engine_parses() {
    let v4 = regex::Regex::new(&format!("^{IPV4_ADDRESS_PATTERN}$")).unwrap();
    let v6 = regex::Regex::new(&format!("^{}$", ipv6_address_pattern())).unwrap();
    for text in [
        "10.1.2.3",
        "0.0.0.0",
        "255.255.255.255",
        "010.0.0.1",
        "256.1.1.1",
        "1.2.3",
        "1.2.3.4.5",
        "::",
        "::1",
        "1::",
        "fe80::1",
        "FE80::A:b:C",
        "2001:db8::8a2e:370:7334",
        "2001:0db8:0000:0000:0000:ff00:0042:8329",
        "::ffff:10.0.0.1",
        "64:ff9b::192.0.2.33",
        "1:2:3:4:5:6:7::",
        "::2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7:8:9",
        "1::2::3",
        ":::::",
        "12345::",
        "fe80::1%eth0",
        "fe80::1/64",
        "-",
        "",
    ] {
        assert_eq!(
            v4.is_match(text),
            text.parse::<std::net::Ipv4Addr>().is_ok(),
            "IPv4 {text:?}"
        );
        assert_eq!(
            v6.is_match(text),
            text.parse::<std::net::Ipv6Addr>().is_ok(),
            "IPv6 {text:?}"
        );
    }
}

// --- Numeric, Boolean, Null ---

#[test]
fn test_numeric() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        EventID: 4688
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "EventID" = 4688"#]
    );
}

#[test]
fn test_boolean() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        Enabled: true
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "Enabled" = true"#]
    );
}

#[test]
fn test_null() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA: null
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "FieldA" IS NULL"#]
    );
}

// --- Exists ---

#[test]
fn test_exists() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA|exists: true
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "FieldA" IS NOT NULL"#]
    );
}

#[test]
fn test_not_exists() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA|exists: false
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "FieldA" IS NULL"#]
    );
}

// --- Compare operators ---

#[test]
fn test_gte() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        EventCount|gte: 10
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "EventCount" >= 10"#]
    );
}

#[test]
fn test_lt() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        Score|lt: 5
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "Score" < 5"#]
    );
}

// --- Multiple values ---

#[test]
fn test_multiple_values_or() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine:
            - whoami
            - ipconfig
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE 'whoami' OR "CommandLine" ILIKE 'ipconfig'"#
        ]
    );
}

#[test]
fn test_multiple_values_all() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|all:
            - whoami
            - ipconfig
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE 'whoami' AND "CommandLine" ILIKE 'ipconfig'"#
        ]
    );
}

// --- Keywords (full-text search) ---

#[test]
fn test_keywords() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    keywords:
        - whoami
        - ipconfig
    condition: keywords
"#,
    );
    assert_eq!(
        queries,
        vec![
            "SELECT * FROM security_events WHERE \
             to_tsvector('simple', security_events::text) @@ plainto_tsquery('simple', 'whoami') OR \
             to_tsvector('simple', security_events::text) @@ plainto_tsquery('simple', 'ipconfig')"
        ]
    );
}

#[test]
fn test_cased_keyword_is_rejected() {
    let collection = parse_sigma_yaml(
        r#"
title: Test
logsource:
    category: test
detection:
    keywords:
        '|cased': WhoAmI
    condition: keywords
"#,
    )
    .unwrap();
    let err = PostgresBackend::new()
        .convert_rule(&collection.rules[0], "default", &PipelineState::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("cased on a keyword"), "{err}");
}

#[test]
fn test_keywords_reference_the_row_of_the_rule_table() {
    let collection = parse_sigma_yaml(
        r#"
title: Test
logsource:
    category: test
detection:
    keywords:
        - whoami
    condition: keywords
custom_attributes:
    postgres.table: auth_events
    postgres.schema: siem
"#,
    )
    .unwrap();
    let queries = PostgresBackend::new()
        .convert_rule(&collection.rules[0], "default", &PipelineState::default())
        .unwrap();
    assert_eq!(
        queries,
        vec![
            "SELECT * FROM siem.auth_events WHERE \
             to_tsvector('simple', auth_events::text) @@ plainto_tsquery('simple', 'whoami')"
        ]
    );
}

// --- SQL injection prevention (single-quote escaping) ---

#[test]
fn test_single_quote_escaping() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine: "it's a test"
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE 'it''s a test'"#]
    );
}

// --- Output formats ---

#[test]
fn test_view_format() {
    let collection = parse_sigma_yaml(
        r#"
title: Test
id: 12345678-1234-1234-1234-123456789abc
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    condition: selection
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let queries = backend
        .convert_rule(&collection.rules[0], "view", &PipelineState::default())
        .unwrap();
    assert_eq!(
        queries,
        vec![
            r#"CREATE OR REPLACE VIEW sigma_12345678_1234_1234_1234_123456789abc AS SELECT * FROM security_events WHERE "FieldA" ILIKE 'val1'"#
        ]
    );
}

#[test]
fn test_view_format_title_sanitization() {
    let collection = parse_sigma_yaml(
        r#"
title: "Suspicious Process: cmd.exe /c (T1059.003)"
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    condition: selection
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let queries = backend
        .convert_rule(&collection.rules[0], "view", &PipelineState::default())
        .unwrap();
    assert!(
        queries[0]
            .starts_with("CREATE OR REPLACE VIEW sigma_suspicious_process_cmdexe_c_t1059003 AS")
    );
}

// --- Schema prefix ---

#[test]
fn test_schema_prefix() {
    let mut backend = PostgresBackend::new();
    backend.schema = Some("audit".to_string());
    let queries = convert_with(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    condition: selection
"#,
        &backend,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM audit.security_events WHERE "FieldA" ILIKE 'val1'"#]
    );
}

// --- Multiple detection items (AND) ---

#[test]
fn test_multiple_detection_items_and() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA: val1
        FieldB: val2
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "FieldA" ILIKE 'val1' AND "FieldB" ILIKE 'val2'"#
        ]
    );
}

// --- LIKE wildcard escaping ---

#[test]
fn test_like_wildcard_escaping() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        Path|contains: '100%'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "Path" ILIKE E'%100\\%%'"#]
    );
}

// --- TimescaleDB output formats ---

#[test]
fn test_timescaledb_format() {
    let collection = parse_sigma_yaml(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    condition: selection
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let queries = backend
        .convert_rule(
            &collection.rules[0],
            "timescaledb",
            &PipelineState::default(),
        )
        .unwrap();
    assert_eq!(
        queries,
        vec![
            r#"SELECT time_bucket('1 hour', time) AS bucket, * FROM security_events WHERE "FieldA" ILIKE 'val1'"#
        ]
    );
}

#[test]
fn test_continuous_aggregate_format() {
    let collection = parse_sigma_yaml(
        r#"
title: Test Rule
id: abcdef01-2345-6789-abcd-ef0123456789
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    condition: selection
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let queries = backend
        .convert_rule(
            &collection.rules[0],
            "continuous_aggregate",
            &PipelineState::default(),
        )
        .unwrap();
    assert_eq!(
        queries,
        vec![
            "CREATE MATERIALIZED VIEW sigma_abcdef01_2345_6789_abcd_ef0123456789 \
             WITH (timescaledb.continuous) AS \
             SELECT time_bucket('1 hour', time) AS bucket, count(*) AS event_count \
             FROM security_events WHERE \"FieldA\" ILIKE 'val1' \
             GROUP BY time_bucket('1 hour', time) WITH NO DATA"
        ]
    );
}

// --- resolve_table precedence ---

#[test]
fn test_resolve_table_defaults() {
    let backend = PostgresBackend::new();
    let attrs = HashMap::new();
    let state = HashMap::new();
    assert_eq!(
        backend.resolve_table(&attrs, &state).unwrap(),
        "security_events"
    );
}

#[test]
fn test_resolve_table_backend_schema() {
    let mut backend = PostgresBackend::new();
    backend.schema = Some("audit".to_string());
    let attrs = HashMap::new();
    let state = HashMap::new();
    assert_eq!(
        backend.resolve_table(&attrs, &state).unwrap(),
        "audit.security_events"
    );
}

#[test]
fn test_resolve_table_state_overrides_default() {
    let backend = PostgresBackend::new();
    let attrs = HashMap::new();
    let mut state = HashMap::new();
    state.insert("table".to_string(), serde_json::json!("process_events"));
    assert_eq!(
        backend.resolve_table(&attrs, &state).unwrap(),
        "process_events"
    );
}

#[test]
fn test_resolve_table_state_with_backend_schema() {
    let mut backend = PostgresBackend::new();
    backend.schema = Some("audit".to_string());
    let attrs = HashMap::new();
    let mut state = HashMap::new();
    state.insert("table".to_string(), serde_json::json!("process_events"));
    assert_eq!(
        backend.resolve_table(&attrs, &state).unwrap(),
        "audit.process_events"
    );
}

#[test]
fn test_resolve_table_state_schema_overrides_backend() {
    let mut backend = PostgresBackend::new();
    backend.schema = Some("audit".to_string());
    let attrs = HashMap::new();
    let mut state = HashMap::new();
    state.insert("table".to_string(), serde_json::json!("process_events"));
    state.insert("schema".to_string(), serde_json::json!("siem"));
    assert_eq!(
        backend.resolve_table(&attrs, &state).unwrap(),
        "siem.process_events"
    );
}

#[test]
fn test_resolve_table_custom_attrs_override_all() {
    let mut backend = PostgresBackend::new();
    backend.schema = Some("audit".to_string());
    let mut attrs = HashMap::new();
    attrs.insert(
        "postgres.table".to_string(),
        yaml_serde::Value::String("my_events".to_string()),
    );
    attrs.insert(
        "postgres.schema".to_string(),
        yaml_serde::Value::String("custom".to_string()),
    );
    let mut state = HashMap::new();
    state.insert("table".to_string(), serde_json::json!("pipeline_events"));
    state.insert("schema".to_string(), serde_json::json!("siem"));
    assert_eq!(
        backend.resolve_table(&attrs, &state).unwrap(),
        "custom.my_events"
    );
}

#[test]
fn test_resolve_table_custom_table_only() {
    let backend = PostgresBackend::new();
    let mut attrs = HashMap::new();
    attrs.insert(
        "postgres.table".to_string(),
        yaml_serde::Value::String("my_events".to_string()),
    );
    let state = HashMap::new();
    assert_eq!(backend.resolve_table(&attrs, &state).unwrap(), "my_events");
}

#[test]
fn test_resolve_table_empty_schema_treated_as_none() {
    let mut backend = PostgresBackend::new();
    backend.schema = Some("audit".to_string());
    let mut attrs = HashMap::new();
    attrs.insert(
        "postgres.schema".to_string(),
        yaml_serde::Value::String(String::new()),
    );
    let state = HashMap::new();
    // Empty schema in custom_attrs removes the schema prefix
    assert_eq!(
        backend.resolve_table(&attrs, &state).unwrap(),
        "security_events"
    );
}

// --- Backend options (from_options) ---

#[test]
fn test_from_options_table() {
    let mut opts = HashMap::new();
    opts.insert("table".to_string(), "events".to_string());
    let backend = PostgresBackend::from_options(&opts);
    assert_eq!(backend.table, "events");
}

#[test]
fn test_from_options_schema() {
    let mut opts = HashMap::new();
    opts.insert("schema".to_string(), "siem".to_string());
    let backend = PostgresBackend::from_options(&opts);
    assert_eq!(backend.schema, Some("siem".to_string()));
}

#[test]
fn test_from_options_timestamp_field() {
    let mut opts = HashMap::new();
    opts.insert("timestamp_field".to_string(), "time_dt".to_string());
    let backend = PostgresBackend::from_options(&opts);
    assert_eq!(backend.timestamp_field, "time_dt");
}

#[test]
fn test_from_options_json_field() {
    let mut opts = HashMap::new();
    opts.insert("json_field".to_string(), "metadata".to_string());
    let backend = PostgresBackend::from_options(&opts);
    assert_eq!(backend.json_field, Some("metadata".to_string()));
}

#[test]
fn test_from_options_empty_uses_defaults() {
    let opts = HashMap::new();
    let backend = PostgresBackend::from_options(&opts);
    assert_eq!(backend.table, "security_events");
    assert_eq!(backend.timestamp_field, "time");
    assert_eq!(backend.json_field, None);
    assert_eq!(backend.schema, None);
}

#[test]
fn test_from_options_affects_query_output() {
    let mut opts = HashMap::new();
    opts.insert("table".to_string(), "my_events".to_string());
    let backend = PostgresBackend::from_options(&opts);
    let queries = convert_with(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
"#,
        &backend,
    );
    assert_eq!(
        queries,
        vec!["SELECT * FROM my_events WHERE action ILIKE 'login'"]
    );
}

// --- Custom attributes in detection rules ---

#[test]
fn test_custom_table_via_custom_attributes() {
    let collection = parse_sigma_yaml(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    condition: selection
custom_attributes:
    postgres.table: custom_events
    postgres.schema: siem
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let queries = backend
        .convert_rule(&collection.rules[0], "default", &PipelineState::default())
        .unwrap();
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM siem.custom_events WHERE "FieldA" ILIKE 'val1'"#]
    );
}

// --- Pipeline state table override ---

#[test]
fn test_pipeline_state_table_override() {
    let collection = parse_sigma_yaml(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        FieldA: val1
    condition: selection
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();
    pipeline_state.set_state("table".to_string(), serde_json::json!("process_events"));
    let queries = backend
        .convert_rule(&collection.rules[0], "default", &pipeline_state)
        .unwrap();
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM process_events WHERE "FieldA" ILIKE 'val1'"#]
    );
}

// --- Correlation with pipeline state ---

#[test]
fn test_correlation_uses_pipeline_state_table() {
    let collection = parse_sigma_yaml(
        r#"
title: Brute Force
correlation:
    type: event_count
    rules:
        - failed_login
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 10
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();
    pipeline_state.set_state("table".to_string(), serde_json::json!("auth_events"));
    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    assert_eq!(queries.len(), 1);
    assert!(queries[0].contains("FROM auth_events"));
}

#[test]
fn test_correlation_custom_attributes_table() {
    let collection = parse_sigma_yaml(
        r#"
title: Brute Force
correlation:
    type: event_count
    rules:
        - failed_login
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 10
custom_attributes:
    postgres.table: login_events
    postgres.schema: auth
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let queries = backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap();
    assert_eq!(queries.len(), 1);
    assert!(
        queries[0].contains("FROM auth.login_events"),
        "expected table auth.login_events in: {}",
        queries[0]
    );
}

// --- Multi-table UNION ALL for temporal correlations ---

#[test]
fn test_temporal_single_table_unchanged() {
    let collection = parse_sigma_yaml(
        r#"
title: Multi-Stage Attack
correlation:
    type: temporal
    rules:
        - rule_a
        - rule_b
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let queries = backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap();
    assert_eq!(queries.len(), 1);
    // No UNION ALL, uses single table approach
    assert!(
        queries[0].contains("rule_name IN ('rule_a', 'rule_b')"),
        "expected single-table approach in: {}",
        queries[0]
    );
    assert!(
        !queries[0].contains("UNION ALL"),
        "should not contain UNION ALL in single-table mode"
    );
}

#[test]
fn test_temporal_multi_table_union_all() {
    let collection = parse_sigma_yaml(
        r#"
title: Multi-Stage Attack
correlation:
    type: temporal
    rules:
        - rule_a
        - rule_b
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    // Inject _rule_tables mapping different rules to different tables
    let rule_tables = serde_json::json!({
        "rule_a": "process_events",
        "rule_b": "network_events"
    });
    pipeline_state.set_state("_rule_tables".to_string(), rule_tables);

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    assert_eq!(queries.len(), 1);
    let q = &queries[0];
    assert!(q.contains("UNION ALL"), "expected UNION ALL in: {q}");
    assert!(
        q.contains("FROM network_events"),
        "expected network_events in: {q}"
    );
    assert!(
        q.contains("FROM process_events"),
        "expected process_events in: {q}"
    );
    assert!(
        q.contains("'rule_a' AS rule_name"),
        "expected rule_a label in: {q}"
    );
    assert!(
        q.contains("'rule_b' AS rule_name"),
        "expected rule_b label in: {q}"
    );
}

#[test]
fn test_multiline_regex_joins_leading_options_group() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        F|re|m: '(?i)^ab$'
        G|re|m: '(?:a)b'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "F" ~ '(?wi)^ab$' AND "G" ~ '(?w)(?:a)b'"#]
    );
}

#[test]
fn test_temporal_multi_table_escapes_rule_names() {
    let collection = parse_sigma_yaml(
        r#"
title: Multi-Stage Attack
correlation:
    type: temporal_ordered
    rules:
        - "a'); DROP TABLE t; --"
        - rule_b
    timespan: 5m
"#,
    )
    .unwrap();
    let mut pipeline_state = PipelineState::default();
    pipeline_state.set_state(
        "_rule_tables".to_string(),
        serde_json::json!({"a'); DROP TABLE t; --": "proc", "rule_b": "net"}),
    );
    let q = PostgresBackend::new()
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap()
        .remove(0);
    assert!(
        q.contains("SELECT *, 'a''); DROP TABLE t; --' AS rule_name FROM proc"),
        "{q}"
    );
    assert!(!q.contains("'a');"), "{q}");
}

#[test]
fn test_temporal_ordered_timescaledb_orders_within_each_bucket() {
    let collection = parse_sigma_yaml(
        r#"
title: Ordered
correlation:
    type: temporal_ordered
    rules:
        - rule_a
        - rule_b
    group-by:
        - User
    timespan: 5m
"#,
    )
    .unwrap();
    let q = PostgresBackend::new()
        .convert_correlation_rule(
            &collection.correlations[0],
            "timescaledb",
            &PipelineState::default(),
        )
        .unwrap()
        .remove(0);
    assert!(
        q.contains("OVER (PARTITION BY time_bucket('1 hour', time), \"User\")"),
        "{q}"
    );
}

#[test]
fn test_temporal_multi_table_with_backend_schema() {
    let collection = parse_sigma_yaml(
        r#"
title: Multi-Stage Attack
correlation:
    type: temporal
    rules:
        - rule_a
        - rule_b
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
"#,
    )
    .unwrap();
    let mut backend = PostgresBackend::new();
    backend.schema = Some("siem".to_string());
    let mut pipeline_state = PipelineState::default();

    let rule_tables = serde_json::json!({
        "rule_a": "process_events",
        "rule_b": "network_events"
    });
    pipeline_state.set_state("_rule_tables".to_string(), rule_tables);

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        q.contains("FROM siem.network_events"),
        "expected siem.network_events in: {q}"
    );
    assert!(
        q.contains("FROM siem.process_events"),
        "expected siem.process_events in: {q}"
    );
}

#[test]
fn test_temporal_multi_table_per_rule_schemas() {
    let collection = parse_sigma_yaml(
        r#"
title: Cross-Schema Correlation
correlation:
    type: temporal
    rules:
        - rule_a
        - rule_b
        - rule_c
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    pipeline_state.set_state(
        "_rule_tables".to_string(),
        serde_json::json!({
            "rule_a": "process_events",
            "rule_b": "network_events",
            "rule_c": "auth_events"
        }),
    );
    pipeline_state.set_state(
        "_rule_schemas".to_string(),
        serde_json::json!({
            "rule_a": "siem",
            "rule_b": "network",
            "rule_c": "iam"
        }),
    );

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(q.contains("UNION ALL"), "expected UNION ALL in: {q}");
    assert!(
        q.contains("FROM iam.auth_events"),
        "expected iam.auth_events in: {q}"
    );
    assert!(
        q.contains("FROM network.network_events"),
        "expected network.network_events in: {q}"
    );
    assert!(
        q.contains("FROM siem.process_events"),
        "expected siem.process_events in: {q}"
    );
}

#[test]
fn test_temporal_mixed_per_rule_and_default_schema() {
    let collection = parse_sigma_yaml(
        r#"
title: Mixed Schema Correlation
correlation:
    type: temporal
    rules:
        - rule_a
        - rule_b
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
"#,
    )
    .unwrap();
    let mut backend = PostgresBackend::new();
    backend.schema = Some("default_schema".to_string());
    let mut pipeline_state = PipelineState::default();

    pipeline_state.set_state(
        "_rule_tables".to_string(),
        serde_json::json!({
            "rule_a": "process_events",
            "rule_b": "network_events"
        }),
    );
    // Only rule_a has an explicit schema; rule_b falls back to backend default
    pipeline_state.set_state(
        "_rule_schemas".to_string(),
        serde_json::json!({
            "rule_a": "custom"
        }),
    );

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        q.contains("FROM custom.process_events"),
        "rule_a should use per-rule schema 'custom' in: {q}"
    );
    assert!(
        q.contains("FROM default_schema.network_events"),
        "rule_b should fall back to backend schema 'default_schema' in: {q}"
    );
}

#[test]
fn test_temporal_same_table_in_rule_tables() {
    let collection = parse_sigma_yaml(
        r#"
title: Multi-Stage Attack
correlation:
    type: temporal
    rules:
        - rule_a
        - rule_b
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 2
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    // Both rules point to the same table so the single-table path is used
    let rule_tables = serde_json::json!({
        "rule_a": "security_events",
        "rule_b": "security_events"
    });
    pipeline_state.set_state("_rule_tables".to_string(), rule_tables);

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        !q.contains("UNION ALL"),
        "same table should use single-table path, got: {q}"
    );
    assert!(
        q.contains("rule_name IN ('rule_a', 'rule_b')"),
        "expected single-table approach in: {q}"
    );
}

// --- SELECT column selection from Sigma `fields` attribute ---

#[test]
fn test_select_fields_basic() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
fields:
    - user_id
    - action
"#,
    );
    assert_eq!(
        queries,
        vec!["SELECT user_id, action FROM security_events WHERE action ILIKE 'login'"]
    );
}

#[test]
fn test_select_fields_with_alias() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
fields:
    - CommandLine as cmd
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT "CommandLine" AS cmd FROM security_events WHERE action ILIKE 'login'"#]
    );
}

#[test]
fn test_select_fields_with_aggregate_group_by_the_other_fields() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
fields:
    - count(*)
    - user_id
"#,
    );
    assert_eq!(
        queries,
        vec![
            "SELECT count(*), user_id FROM security_events WHERE action ILIKE 'login' GROUP BY user_id"
        ]
    );
}

#[test]
fn test_select_fields_quoted_mixed_case() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
fields:
    - EventID
    - SourceIp
    - action
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT "EventID", "SourceIp", action FROM security_events WHERE action ILIKE 'login'"#
        ]
    );
}

#[test]
fn test_select_fields_empty_defaults_to_star() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        action: login
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec!["SELECT * FROM security_events WHERE action ILIKE 'login'"]
    );
}

// --- CTE-based pre-filtering for non-temporal correlations ---

#[test]
fn test_cte_prefilter_event_count() {
    let collection = parse_sigma_yaml(
        r#"
title: High Event Count
correlation:
    type: event_count
    rules:
        - rule_a
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 100
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    let rule_queries = serde_json::json!({
        "rule_a": "SELECT * FROM security_events WHERE action = 'login'"
    });
    pipeline_state.set_state("_rule_queries".to_string(), rule_queries);

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        q.starts_with("WITH combined_events AS ("),
        "should use CTE: {q}"
    );
    assert!(
        q.contains("FROM combined_events"),
        "should read from CTE: {q}"
    );
    assert!(
        q.contains("action = 'login'"),
        "should include rule's WHERE clause: {q}"
    );
    assert!(
        !q.contains("NOW()"),
        "CTE path should not add time filter: {q}"
    );
}

#[test]
fn test_cte_prefilter_rejects_a_reference_without_a_query() {
    let collection = parse_sigma_yaml(
        r#"
title: Multi Rule Count
correlation:
    type: event_count
    rules:
        - rule_a
        - other_correlation
    group-by:
        - User
    timespan: 10m
    condition:
        gte: 5
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();
    pipeline_state.set_state(
        "_rule_queries".to_string(),
        serde_json::json!({ "rule_a": "SELECT * FROM security_events WHERE action = 'login'" }),
    );

    match backend.convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
    {
        Err(ConvertError::UnsupportedCorrelation(msg)) => {
            assert!(msg.contains("rule reference 'other_correlation'"), "{msg}");
        }
        other => panic!("expected UnsupportedCorrelation, got {other:?}"),
    }
}

#[test]
fn test_cte_prefilter_multi_rule_union() {
    let collection = parse_sigma_yaml(
        r#"
title: Multi Rule Count
correlation:
    type: event_count
    rules:
        - rule_a
        - rule_b
    group-by:
        - User
    timespan: 10m
    condition:
        gte: 5
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    let rule_queries = serde_json::json!({
        "rule_a": "SELECT * FROM events WHERE EventID = 4625",
        "rule_b": "SELECT * FROM events WHERE EventID = 4624"
    });
    pipeline_state.set_state("_rule_queries".to_string(), rule_queries);

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        q.contains("UNION ALL"),
        "multi-rule should use UNION ALL: {q}"
    );
    assert!(
        q.contains("EventID = 4625"),
        "should include rule_a's condition: {q}"
    );
    assert!(
        q.contains("EventID = 4624"),
        "should include rule_b's condition: {q}"
    );
}

#[test]
fn test_cte_prefilter_fallback_without_queries() {
    let collection = parse_sigma_yaml(
        r#"
title: Fallback Count
correlation:
    type: event_count
    rules:
        - rule_a
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 10
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let pipeline_state = PipelineState::default();

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        !q.contains("WITH combined_events"),
        "no CTE without _rule_queries: {q}"
    );
    assert!(
        q.contains("FROM security_events"),
        "should use default table: {q}"
    );
    assert!(
        q.contains("NOW() - INTERVAL"),
        "should have time filter: {q}"
    );
}

#[test]
fn test_cte_prefilter_value_count() {
    let collection = parse_sigma_yaml(
        r#"
title: Value Count CTE
correlation:
    type: value_count
    rules:
        - rule_a
    group-by:
        - SourceIp
    timespan: 15m
    condition:
        field: User
        gte: 3
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    let rule_queries = serde_json::json!({
        "rule_a": "SELECT * FROM events WHERE action = 'auth'"
    });
    pipeline_state.set_state("_rule_queries".to_string(), rule_queries);

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        q.starts_with("WITH combined_events AS ("),
        "value_count should use CTE: {q}"
    );
    assert!(
        q.contains("COUNT(DISTINCT"),
        "should have value_count aggregate: {q}"
    );
}

// --- Sliding window format ---

#[test]
fn test_sliding_window_event_count_with_cte() {
    let collection = parse_sigma_yaml(
        r#"
title: Brute Force
correlation:
    type: event_count
    rules:
        - rule_a
    group-by:
        - SourceIp
    timespan: 10m
    condition:
        gte: 5
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    let rule_queries = serde_json::json!({
        "rule_a": "SELECT * FROM events WHERE EventID = 4625"
    });
    pipeline_state.set_state("_rule_queries".to_string(), rule_queries);

    let queries = backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "sliding_window",
            &pipeline_state,
        )
        .unwrap();
    let q = &queries[0];
    assert!(
        q.contains("WITH combined_events AS ("),
        "should have combined_events CTE: {q}"
    );
    assert!(
        q.contains("event_counts AS ("),
        "should have event_counts CTE: {q}"
    );
    assert!(
        q.contains("COUNT(*) OVER ("),
        "should use window function: {q}"
    );
    assert!(
        q.contains("PARTITION BY"),
        "should partition by group_by: {q}"
    );
    assert!(
        q.contains("RANGE BETWEEN INTERVAL '600 seconds' PRECEDING AND CURRENT ROW"),
        "should have sliding window frame: {q}"
    );
    assert!(
        q.contains("correlation_event_count >= 5"),
        "should filter on threshold: {q}"
    );
}

#[test]
fn test_sliding_window_event_count_without_cte() {
    let collection = parse_sigma_yaml(
        r#"
title: Brute Force No CTE
correlation:
    type: event_count
    rules:
        - rule_a
    group-by:
        - SourceIp
    timespan: 5m
    condition:
        gte: 10
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let pipeline_state = PipelineState::default();

    let queries = backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "sliding_window",
            &pipeline_state,
        )
        .unwrap();
    let q = &queries[0];
    assert!(
        q.contains("WITH source AS ("),
        "should have source CTE from table: {q}"
    );
    assert!(
        q.contains("FROM security_events"),
        "source should read from default table: {q}"
    );
    assert!(
        q.contains("COUNT(*) OVER ("),
        "should use window function: {q}"
    );
    assert!(
        q.contains("correlation_event_count >= 10"),
        "should filter on threshold: {q}"
    );
}

#[test]
fn test_sliding_window_no_group_by() {
    let collection = parse_sigma_yaml(
        r#"
title: Global Count
correlation:
    type: event_count
    rules:
        - rule_a
    timespan: 5m
    condition:
        gte: 50
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let pipeline_state = PipelineState::default();

    let queries = backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "sliding_window",
            &pipeline_state,
        )
        .unwrap();
    let q = &queries[0];
    assert!(
        !q.contains("PARTITION BY"),
        "no group-by means no PARTITION BY: {q}"
    );
    assert!(
        q.contains("COUNT(*) OVER ("),
        "should still use window function: {q}"
    );
}

#[test]
fn test_sliding_window_default_format_unchanged() {
    let collection = parse_sigma_yaml(
        r#"
title: Default Format
correlation:
    type: event_count
    rules:
        - rule_a
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 100
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let pipeline_state = PipelineState::default();

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        !q.contains("OVER ("),
        "default format should NOT use window function: {q}"
    );
    assert!(q.contains("GROUP BY"), "default format uses GROUP BY: {q}");
}

#[test]
fn test_non_temporal_ignores_multi_table() {
    let collection = parse_sigma_yaml(
        r#"
title: High Event Count
correlation:
    type: event_count
    rules:
        - rule_a
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 100
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut pipeline_state = PipelineState::default();

    // Even though _rule_tables has multiple tables, event_count uses the default table
    let rule_tables = serde_json::json!({
        "rule_a": "process_events",
        "rule_b": "network_events"
    });
    pipeline_state.set_state("_rule_tables".to_string(), rule_tables);

    let queries = backend
        .convert_correlation_rule(&collection.correlations[0], "default", &pipeline_state)
        .unwrap();
    let q = &queries[0];
    assert!(
        !q.contains("UNION ALL"),
        "event_count should not use UNION ALL: {q}"
    );
    assert!(
        q.contains("FROM security_events"),
        "event_count uses default table: {q}"
    );
}

// --- SQL injection prevention ---

#[test]
fn field_expr_rejects_quote_in_field_name() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("metadata".to_string());
    let result = backend.field_expr("field'; DROP TABLE users --");
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("invalid SQL identifier"));
}

#[test]
fn field_expr_rejects_quote_in_dotted_path() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("metadata".to_string());
    let result = backend.field_expr("process.name'; DROP TABLE x --");
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("invalid SQL identifier"));
}

#[test]
fn field_expr_doubles_quote_in_column_name() {
    let backend = PostgresBackend::new();
    assert_eq!(backend.field_expr(r#"a"b"#).unwrap(), r#""a""b""#);
    assert_eq!(backend.field_expr(r#"""#).unwrap(), r#""""""#);
}

#[test]
fn quote_in_field_name_stays_inside_identifier() {
    let queries = convert(
        r#"
title: Identifier breakout
logsource:
    category: process_creation
detection:
    selection:
        'CommandLine" OR 1=1; --': whoami
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "CommandLine"" OR 1=1; --" ILIKE 'whoami'"#]
    );
}

#[test]
fn quote_in_field_name_stays_inside_identifier_in_view() {
    let collection = parse_sigma_yaml(
        r#"
title: Stacked
id: 6f1e2c3d-0000-4000-8000-000000000001
logsource:
    category: process_creation
detection:
    selection:
        'x" IS NULL; DROP TABLE users; --': a
    condition: selection
"#,
    )
    .unwrap();
    let queries = PostgresBackend::new()
        .convert_rule(&collection.rules[0], "view", &PipelineState::default())
        .unwrap();
    assert_eq!(
        queries,
        vec![
            r#"CREATE OR REPLACE VIEW sigma_6f1e2c3d_0000_4000_8000_000000000001 AS SELECT * FROM security_events WHERE "x"" IS NULL; DROP TABLE users; --" ILIKE 'a'"#
        ]
    );
}

const PLACEHOLDER_IN_VALUE: &str = r#"
title: "a' OR 1=1; --"
id: "b' OR 1=1; --"
logsource:
    category: process_creation
detection:
    selection:
        title_field: '{rule.title}'
        id_field: '{rule.id}'
        table_field: '{table}'
    condition: selection
"#;

#[test]
fn placeholder_in_value_stays_literal() {
    assert_eq!(
        convert(PLACEHOLDER_IN_VALUE),
        vec![
            "SELECT * FROM security_events WHERE title_field ILIKE '{rule.title}' \
             AND id_field ILIKE '{rule.id}' AND table_field ILIKE '{table}'"
        ]
    );
}

#[test]
fn placeholder_in_value_stays_literal_in_jsonb_mode() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("data".to_string());
    assert_eq!(
        convert_with(PLACEHOLDER_IN_VALUE, &backend),
        vec![format!(
            "SELECT * FROM security_events WHERE {} AND {} AND {}",
            jsonb_key_re(
                "data",
                "title_field",
                "ILIKE '{rule.title}'",
                &format!("^\\{{{}\\}}$", ci("rule.title"))
            ),
            jsonb_key_re(
                "data",
                "id_field",
                "ILIKE '{rule.id}'",
                &format!("^\\{{{}\\}}$", ci("rule.id"))
            ),
            jsonb_key_re(
                "data",
                "table_field",
                "ILIKE '{table}'",
                &format!("^\\{{{}\\}}$", ci("table"))
            )
        )]
    );
}

#[test]
fn template_rule_metadata_renders_as_string_content() {
    let collection = parse_sigma_yaml(
        r#"
title: "a' OR 1=1; --"
id: "b' OR 1=1; --"
logsource:
    category: process_creation
detection:
    selection:
        field: x
    condition: selection
"#,
    )
    .unwrap();
    let mut pipeline_state = PipelineState::default();
    pipeline_state.set_state(
        "query_expression_template".to_string(),
        serde_json::json!(
            "SELECT '{rule.title}' AS title, '{rule.id}' AS id, * FROM {table} WHERE {query}"
        ),
    );
    let queries = PostgresBackend::new()
        .convert_rule(&collection.rules[0], "default", &pipeline_state)
        .unwrap();
    assert_eq!(
        queries,
        vec![
            "SELECT 'a'' OR 1=1; --' AS title, 'b'' OR 1=1; --' AS id, * \
             FROM security_events WHERE field ILIKE 'x'"
        ]
    );
}

#[test]
fn template_query_in_a_comment_or_constant_fails_conversion() {
    let collection = parse_sigma_yaml(
        "title: T\nlogsource:\n    category: process_creation\ndetection:\n    selection:\n        \
         field|contains: \"*/\\nDROP TABLE t; --\"\n    condition: selection\n",
    )
    .unwrap();
    for template in [
        "SELECT * FROM {table} /* {query} */",
        "SELECT * FROM {table} WHERE true -- {query}",
        "SELECT * FROM {table} WHERE '{query}' <> ''",
        "SELECT * FROM {table} WHERE $${query}$$ <> ''",
    ] {
        let mut pipeline_state = PipelineState::default();
        pipeline_state.set_state(
            "query_expression_template".to_string(),
            serde_json::json!(template),
        );
        let err = PostgresBackend::new()
            .convert_rule(&collection.rules[0], "default", &pipeline_state)
            .unwrap_err();
        assert!(
            err.to_string().contains("{query} must be in SQL code"),
            "{template}: {err}"
        );
    }
}

#[test]
fn template_rule_metadata_stays_on_its_comment_line() {
    for line_break in [
        "\n", "\r", "\r\n", "\u{85}", "\u{2028}", "\u{2029}", "\u{0}",
    ] {
        let mut rule = parse_sigma_yaml(
            "title: T\nlogsource:\n    category: process_creation\ndetection:\n    selection:\n        field: x\n    condition: selection\n",
        )
        .unwrap()
        .rules
        .remove(0);
        rule.title = format!("title{line_break}DROP TABLE t; --");
        rule.id = Some(format!("id{line_break}DELETE FROM t"));
        let mut pipeline_state = PipelineState::default();
        pipeline_state.set_state(
            "query_expression_template".to_string(),
            serde_json::json!("-- {rule.title} ({rule.id})\nSELECT * FROM {table} WHERE {query}"),
        );
        let queries = PostgresBackend::new()
            .convert_rule(&rule, "default", &pipeline_state)
            .unwrap();
        assert_eq!(
            queries,
            vec![
                "-- title DROP TABLE t; -- (id DELETE FROM t)\n\
                 SELECT * FROM security_events WHERE field ILIKE 'x'"
                    .replace(
                        "title DROP",
                        &format!("title{}DROP", " ".repeat(line_break.chars().count()))
                    )
                    .replace(
                        "id DELETE",
                        &format!("id{}DELETE", " ".repeat(line_break.chars().count()))
                    )
            ],
            "{line_break:?}"
        );
    }
}

#[test]
fn resolve_table_rejects_quote_in_table_name() {
    let backend = PostgresBackend::new();
    let custom_attrs = HashMap::new();
    let mut state = HashMap::new();
    state.insert(
        "table".to_string(),
        serde_json::Value::String("events'; DROP TABLE x --".into()),
    );
    let result = backend.resolve_table(&custom_attrs, &state);
    assert!(result.is_err());
}

#[test]
fn resolve_table_rejects_quote_in_schema_name() {
    let backend = PostgresBackend::new();
    let custom_attrs = HashMap::new();
    let mut state = HashMap::new();
    state.insert(
        "schema".to_string(),
        serde_json::Value::String("public'; DROP TABLE x --".into()),
    );
    let result = backend.resolve_table(&custom_attrs, &state);
    assert!(result.is_err());
}

#[test]
fn legitimate_dotted_json_path_still_works() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("metadata".to_string());
    let result = backend.field_expr("process.name").unwrap();
    assert_eq!(result, "metadata->'process'->>'name'");
}

#[test]
fn legitimate_dotted_json_path_three_levels() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("data".to_string());
    let result = backend.field_expr("a.b.c").unwrap();
    assert_eq!(result, "data->'a'->'b'->>'c'");
}

// --- Correlation window modes (tumbling / session) ---

fn convert_corr(yaml: &str, format: &str) -> Vec<String> {
    let collection = parse_sigma_yaml(yaml).unwrap();
    let backend = PostgresBackend::new();
    backend
        .convert_correlation_rule(
            &collection.correlations[0],
            format,
            &PipelineState::default(),
        )
        .unwrap()
}

#[test]
fn test_tumbling_event_count_default_uses_date_bin() {
    let q = &convert_corr(
        r#"
title: Hourly clicks
correlation:
    type: event_count
    rules:
        - base
    group-by:
        - User
    timespan: 10m
    window: tumbling
    condition:
        gte: 100
"#,
        "default",
    )[0];
    assert!(
        q.contains("date_bin('600 seconds'"),
        "tumbling default should bucket via date_bin: {q}"
    );
    assert!(q.contains("AS correlation_bucket"), "{q}");
    assert!(q.contains("COUNT(*) AS event_count"), "{q}");
    assert!(q.contains("HAVING COUNT(*) >= 100"), "{q}");
}

#[test]
fn test_tumbling_event_count_timescaledb_uses_time_bucket_with_timespan() {
    let q = &convert_corr(
        r#"
title: Hourly clicks
correlation:
    type: event_count
    rules:
        - base
    group-by:
        - User
    timespan: 10m
    window: tumbling
    condition:
        gte: 100
"#,
        "timescaledb",
    )[0];
    // Buckets by the rule's timespan, not the legacy hardcoded '1 hour'.
    assert!(
        q.contains("time_bucket('600 seconds'"),
        "tumbling timescaledb should bucket by the rule timespan: {q}"
    );
    assert!(!q.contains("time_bucket('1 hour'"), "{q}");
}

#[test]
fn test_session_event_count_gaps_and_islands() {
    let q = &convert_corr(
        r#"
title: Login session
correlation:
    type: event_count
    rules:
        - base
    group-by:
        - User
    window: session
    gap: 30s
    timespan: 1h
    condition:
        gte: 3
"#,
        "default",
    )[0];
    assert!(q.contains("LAG("), "session should use LAG: {q}");
    assert!(
        q.contains("INTERVAL '30 seconds'"),
        "session gap should be 30s: {q}"
    );
    assert!(q.contains("AS session_id"), "{q}");
    assert!(q.contains("AS is_new_session"), "{q}");
    assert!(q.contains("HAVING COUNT(*) >= 3"), "{q}");
    // The timespan cap is approximated as a post-aggregation filter.
    assert!(
        q.contains("<= INTERVAL '3600 seconds'"),
        "session should cap total span at the timespan: {q}"
    );
}

#[test]
fn test_session_emits_cap_warning() {
    let collection = parse_sigma_yaml(
        r#"
title: Login session
correlation:
    type: event_count
    rules:
        - base
    group-by:
        - User
    window: session
    gap: 30s
    timespan: 1h
    condition:
        gte: 3
"#,
    )
    .unwrap();
    let backend = PostgresBackend::new();
    let mut warnings = Vec::new();
    let queries = backend
        .convert_correlation_rule_with_warnings(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
            &mut warnings,
        )
        .unwrap();
    assert_eq!(queries.len(), 1);
    assert!(
        warnings.iter().any(|w| w.contains("session")),
        "expected a session degrade warning, got: {warnings:?}"
    );
}

#[test]
fn test_tumbling_temporal_buckets_distinct_rules() {
    let q = &convert_corr(
        r#"
title: Temporal tumbling
correlation:
    type: temporal
    rules:
        - a
        - b
    group-by:
        - User
    timespan: 10m
    window: tumbling
    condition:
        gte: 2
"#,
        "default",
    )[0];
    assert!(q.contains("WITH matched AS ("), "{q}");
    assert!(q.contains("date_bin('600 seconds'"), "{q}");
    assert!(q.contains("AS correlation_bucket"), "{q}");
    assert!(
        q.contains("COUNT(DISTINCT rule_name) AS distinct_rules"),
        "{q}"
    );
    assert!(q.contains("HAVING COUNT(DISTINCT rule_name) >= 2"), "{q}");
}

#[test]
fn test_session_temporal_gaps_and_islands() {
    // temporal_ordered renders like temporal (order is not enforced by the
    // PostgreSQL backend), sessionized with an exact gap and a capped span.
    let q = &convert_corr(
        r#"
title: Temporal session
correlation:
    type: temporal_ordered
    rules:
        - a
        - b
    group-by:
        - User
    window: session
    gap: 10m
    timespan: 6h
    condition:
        gte: 2
"#,
        "default",
    )[0];
    assert!(q.contains("WITH matched AS ("), "{q}");
    assert!(q.contains("LAG("), "{q}");
    assert!(q.contains("INTERVAL '600 seconds'"), "session gap 10m: {q}");
    assert!(q.contains("AS session_id"), "{q}");
    assert!(
        q.contains("COUNT(DISTINCT rule_name) AS distinct_rules"),
        "{q}"
    );
    assert!(
        q.contains("<= INTERVAL '21600 seconds'"),
        "session cap 6h: {q}"
    );
}

#[test]
fn test_correlation_methods_listed() {
    let backend = PostgresBackend::new();
    let names: Vec<&str> = backend
        .correlation_methods()
        .iter()
        .map(|(n, _)| *n)
        .collect();
    assert_eq!(names, ["sliding", "tumbling", "session"]);
    assert_eq!(backend.default_correlation_method(), "sliding");
}

#[test]
fn test_correlation_method_option_overrides_rule_window() {
    // A sliding rule converted with `-O correlation_method=tumbling` renders as
    // a tumbling bucket, regardless of the rule's own window.
    let yaml = r#"
title: Method override
correlation:
    type: event_count
    rules:
        - a
    group-by:
        - User
    timespan: 10m
    window: sliding
    condition:
        gte: 5
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();
    let opts = std::collections::HashMap::from([(
        "correlation_method".to_string(),
        "tumbling".to_string(),
    )]);
    let backend = PostgresBackend::from_options(&opts);
    let q = &backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap()[0];
    assert!(q.contains("date_bin('600 seconds'"), "{q}");
}

#[test]
fn test_gap_option_provides_default_session_gap() {
    // `-O correlation_method=session -O gap=5m` converts a rule that declares
    // no gap of its own.
    let yaml = r#"
title: Session via options
correlation:
    type: event_count
    rules:
        - a
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 3
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();
    let opts = std::collections::HashMap::from([
        ("correlation_method".to_string(), "session".to_string()),
        ("gap".to_string(), "5m".to_string()),
    ]);
    let backend = PostgresBackend::from_options(&opts);
    let q = &backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap()[0];
    assert!(q.contains("INTERVAL '300 seconds'"), "gap 5m: {q}");
    assert!(q.contains("AS session_id"), "{q}");
}

#[test]
fn test_rule_gap_wins_over_gap_option() {
    let yaml = r#"
title: Rule gap precedence
correlation:
    type: event_count
    rules:
        - a
    group-by:
        - User
    window: session
    gap: 10m
    timespan: 1h
    condition:
        gte: 3
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();
    let opts = std::collections::HashMap::from([("gap".to_string(), "5m".to_string())]);
    let backend = PostgresBackend::from_options(&opts);
    let q = &backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap()[0];
    assert!(q.contains("INTERVAL '600 seconds'"), "rule gap 10m: {q}");
    assert!(
        !q.contains("INTERVAL '300 seconds'"),
        "option gap must not override the rule's own gap: {q}"
    );
}

#[test]
fn test_session_without_any_gap_errors_with_hint() {
    let yaml = r#"
title: No gap anywhere
correlation:
    type: event_count
    rules:
        - a
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 3
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();
    let opts = std::collections::HashMap::from([(
        "correlation_method".to_string(),
        "session".to_string(),
    )]);
    let backend = PostgresBackend::from_options(&opts);
    let err = backend.convert_correlation_rule(
        &collection.correlations[0],
        "default",
        &PipelineState::default(),
    );
    match err {
        Err(ConvertError::UnsupportedCorrelation(msg)) => {
            assert!(msg.contains("-O gap="), "{msg}");
        }
        other => panic!("expected UnsupportedCorrelation, got {other:?}"),
    }
}

#[test]
fn test_unknown_correlation_method_errors() {
    let yaml = r#"
title: Bad method
correlation:
    type: event_count
    rules:
        - a
    group-by:
        - User
    timespan: 10m
    condition:
        gte: 5
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();
    let opts = std::collections::HashMap::from([(
        "correlation_method".to_string(),
        "rolling".to_string(),
    )]);
    let backend = PostgresBackend::from_options(&opts);
    let err = backend.convert_correlation_rule(
        &collection.correlations[0],
        "default",
        &PipelineState::default(),
    );
    assert!(matches!(err, Err(ConvertError::UnsupportedCorrelation(_))));
}

#[test]
fn test_absent_window_keeps_legacy_aggregate() {
    // No `window` attribute: output must be unchanged from before the feature
    // (relative-filter aggregate, no date_bin/session machinery).
    let q = &convert_corr(
        r#"
title: Brute force
correlation:
    type: event_count
    rules:
        - base
    group-by:
        - User
    timespan: 5m
    condition:
        gte: 10
"#,
        "default",
    )[0];
    assert!(q.contains("NOW() - INTERVAL '300 seconds'"), "{q}");
    assert!(!q.contains("date_bin("), "{q}");
    assert!(!q.contains("session_id"), "{q}");
}

#[test]
fn test_nul_from_wide_is_rejected() {
    let collection = parse_sigma_yaml(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine|wide|contains: 'ab'
    condition: selection
"#,
    )
    .unwrap();
    let err = PostgresBackend::new()
        .convert_rule(&collection.rules[0], "default", &PipelineState::default())
        .unwrap_err();
    assert!(
        matches!(&err, ConvertError::UnsupportedValue(m) if m.contains("NUL")),
        "got: {err}"
    );
}

// --- Reserved words and identifier rendering ---

fn backend_with(opts: &[(&str, &str)]) -> PostgresBackend {
    PostgresBackend::from_options(
        &opts
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

fn convert_corr_with(yaml: &str, format: &str, backend: &PostgresBackend) -> Result<String> {
    let collection = parse_sigma_yaml(yaml).unwrap();
    let errors: Vec<_> = collection.errors().collect();
    assert!(errors.is_empty(), "{errors:?}");
    backend
        .convert_correlation_rule(
            &collection.correlations[0],
            format,
            &PipelineState::default(),
        )
        .map(|mut q| q.remove(0))
}

const USER_COUNT: &str = r#"
title: Per user
correlation:
    type: event_count
    rules:
        - base
    group-by:
        - user
    timespan: 5m
    condition:
        gte: 5
"#;

#[test]
fn reserved_word_fields_are_quoted_in_predicates() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        user: alice
        group: admins
        order|contains: x
        current_user: bob
        time: noon
        name: n
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![
            "SELECT * FROM security_events WHERE \"user\" ILIKE 'alice' AND \"group\" ILIKE 'admins' \
             AND \"order\" ILIKE '%x%' AND \"current_user\" ILIKE 'bob' AND time ILIKE 'noon' \
             AND name ILIKE 'n'"
        ]
    );
}

#[test]
fn every_reserved_keyword_is_quoted_and_others_stay_bare() {
    let backend = PostgresBackend::new();
    assert!(RESERVED_KEYWORDS.is_sorted());
    for kw in RESERVED_KEYWORDS {
        assert_eq!(backend.field_expr(kw).unwrap(), format!("\"{kw}\""));
        let upper = kw.to_ascii_uppercase();
        assert_eq!(backend.field_expr(&upper).unwrap(), format!("\"{upper}\""));
    }
    for name in [
        "time", "name", "action", "values", "between", "type", "user_id",
    ] {
        assert_eq!(backend.field_expr(name).unwrap(), name);
    }
}

#[test]
fn empty_and_nul_column_names_are_rejected() {
    let backend = PostgresBackend::new();
    for name in ["", "a\0b"] {
        assert!(matches!(
            backend.quote_column(name),
            Err(ConvertError::InvalidIdentifier(_))
        ));
    }
}

#[test]
fn reserved_word_group_by_is_quoted_in_every_correlation_shape() {
    let backend = PostgresBackend::new();
    assert_eq!(
        convert_corr_with(USER_COUNT, "default", &backend).unwrap(),
        "SELECT \"user\", COUNT(*) AS event_count FROM security_events \
         WHERE time >= NOW() - INTERVAL '300 seconds' GROUP BY \"user\" HAVING COUNT(*) >= 5"
    );
    assert_eq!(
        convert_corr_with(USER_COUNT, "timescaledb", &backend).unwrap(),
        "SELECT time_bucket('1 hour', time), \"user\", COUNT(*) AS event_count FROM security_events \
         WHERE time >= NOW() - INTERVAL '300 seconds' GROUP BY time_bucket('1 hour', time), \"user\" \
         HAVING COUNT(*) >= 5"
    );
    assert!(
        convert_corr_with(USER_COUNT, "sliding_window", &backend)
            .unwrap()
            .contains("PARTITION BY \"user\" ORDER BY time")
    );
    for (window, extra) in [("tumbling", ""), ("session", "    gap: 1m\n")] {
        let yaml = USER_COUNT.replace(
            "    timespan:",
            &format!("    window: {window}\n{extra}    timespan:"),
        );
        let q = convert_corr_with(&yaml, "default", &backend).unwrap();
        assert!(q.contains("\"user\", "), "{window}: {q}");
        assert!(
            !q.contains(" user,") && !q.contains("(user"),
            "{window}: {q}"
        );
    }
    let temporal = USER_COUNT
        .replace("event_count", "temporal_ordered")
        .replace("        - base\n", "        - a\n        - b\n");
    for window in ["sliding", "tumbling", "session\n    gap: 1m"] {
        let yaml = temporal.replace(
            "    timespan:",
            &format!("    window: {window}\n    timespan:"),
        );
        let q = convert_corr_with(&yaml, "default", &backend).unwrap();
        assert!(
            q.contains("PARTITION BY") && q.contains("\"user\""),
            "{window}: {q}"
        );
        assert!(
            !q.contains(" user,") && !q.contains("(user"),
            "{window}: {q}"
        );
    }
}

#[test]
fn reserved_word_value_field_is_quoted() {
    let yaml = USER_COUNT
        .replace("event_count", "value_count")
        .replace("gte: 5", "gte: 5\n        field: order");
    assert_eq!(
        convert_corr_with(&yaml, "default", &PostgresBackend::new()).unwrap(),
        "SELECT \"user\", COUNT(DISTINCT \"order\") AS value_count FROM security_events \
         WHERE time >= NOW() - INTERVAL '300 seconds' GROUP BY \"user\" \
         HAVING COUNT(DISTINCT \"order\") >= 5"
    );
}

#[test]
fn reserved_word_tables_and_schemas_are_quoted_in_folded_form() {
    let rule = "title: T\nlogsource: {category: test}\ndetection:\n  sel: {action: x}\n  keywords: [evil]\n  condition: sel and keywords\n";
    let queries = convert_with(
        rule,
        &backend_with(&[("table", "User"), ("schema", "select")]),
    );
    assert_eq!(
        queries,
        vec![
            "SELECT * FROM \"select\".\"user\" WHERE action ILIKE 'x' AND \
             to_tsvector('simple', \"user\"::text) @@ plainto_tsquery('simple', 'evil')"
        ]
    );
    let queries = convert_with(rule, &backend_with(&[("table", "Events")]));
    assert_eq!(
        queries,
        vec![
            "SELECT * FROM Events WHERE action ILIKE 'x' AND \
             to_tsvector('simple', Events::text) @@ plainto_tsquery('simple', 'evil')"
        ]
    );
    assert_eq!(
        convert_corr_with(USER_COUNT, "default", &backend_with(&[("table", "order")])).unwrap(),
        "SELECT \"user\", COUNT(*) AS event_count FROM \"order\" \
         WHERE time >= NOW() - INTERVAL '300 seconds' GROUP BY \"user\" HAVING COUNT(*) >= 5"
    );
}

#[test]
fn timestamp_field_is_rendered_as_a_column() {
    for (ts, rendered) in [
        ("user", "\"user\""),
        ("EventTime", "\"EventTime\""),
        ("event_time", "event_time"),
    ] {
        let backend = backend_with(&[("timestamp_field", ts)]);
        assert_eq!(backend.timestamp_column().unwrap(), rendered);
        let q = convert_corr_with(USER_COUNT, "timescaledb", &backend).unwrap();
        assert!(
            q.contains(&format!("time_bucket('1 hour', {rendered})")),
            "{q}"
        );
        assert!(q.contains(&format!("WHERE {rendered} >= NOW()")), "{q}");
    }
    let rule = parse_sigma_yaml(
        "title: T\nlogsource: {category: test}\ndetection:\n  sel: {action: x}\n  condition: sel\n",
    )
    .unwrap();
    for ts in ["time; DROP TABLE x", "now()", "", "a b"] {
        let backend = backend_with(&[("timestamp_field", ts)]);
        assert!(matches!(
            convert_corr_with(USER_COUNT, "default", &backend),
            Err(ConvertError::InvalidIdentifier(_))
        ));
        assert!(matches!(
            backend.convert_rule(&rule.rules[0], "timescaledb", &PipelineState::default()),
            Err(ConvertError::InvalidIdentifier(_))
        ));
    }
}

#[test]
fn json_field_is_rendered_as_a_column() {
    let rule = "title: T\nlogsource: {category: test}\ndetection:\n  sel: {action: x}\n  keywords: [evil]\n  condition: sel and keywords\n";
    for (col, rendered) in [("user", "\"user\""), ("Data", "\"Data\""), ("data", "data")] {
        assert_eq!(
            convert_with(rule, &backend_with(&[("json_field", col)])),
            vec![format!(
                "SELECT * FROM security_events WHERE {} AND \
                 to_tsvector('simple', {rendered}::text) @@ plainto_tsquery('simple', 'evil')",
                jsonb_key_re(rendered, "action", "ILIKE 'x'", "^[Xx]$")
            )]
        );
    }
    let collection = parse_sigma_yaml(rule).unwrap();
    for col in ["data; DROP TABLE x", "data->'a'", ""] {
        let err = backend_with(&[("json_field", col)])
            .convert_rule(&collection.rules[0], "default", &PipelineState::default())
            .unwrap_err();
        assert!(
            matches!(err, ConvertError::InvalidIdentifier(_)),
            "{col:?}: {err}"
        );
    }
}

#[test]
fn jsonb_correlation_names_group_columns_and_casts_numeric_aggregates() {
    let backend = backend_with(&[("json_field", "data")]);
    let num = "(CASE WHEN data->>'bytes' ~ '^[-+]?([0-9]{1,100}[.]?[0-9]{0,100}|[.][0-9]{1,100})([eE][-+]?[0-9]{1,3})?$' \
               THEN (data->>'bytes')::numeric END)";
    let yaml = |ty: &str| {
        USER_COUNT
            .replace("event_count", ty)
            .replace("gte: 5", "gte: 5\n        field: bytes")
    };
    assert_eq!(
        convert_corr_with(&yaml("value_sum"), "default", &backend).unwrap(),
        format!(
            "SELECT data->>'user' AS \"user\", SUM({num}) AS value_sum FROM security_events \
             WHERE time >= NOW() - INTERVAL '300 seconds' GROUP BY data->>'user' HAVING SUM({num}) >= 5"
        )
    );
    let q = convert_corr_with(&yaml("value_avg"), "default", &backend).unwrap();
    assert!(q.contains(&format!("AVG({num}) AS value_avg")), "{q}");
    let q = convert_corr_with(&yaml("value_median"), "default", &backend).unwrap();
    assert!(
        q.contains(&format!(
            "PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY {num})"
        )),
        "{q}"
    );
    let q = convert_corr_with(&yaml("value_count"), "default", &backend).unwrap();
    assert!(q.contains("COUNT(DISTINCT data->>'bytes')"), "{q}");
    let q = convert_corr_with(
        &yaml("value_sum").replace("    timespan:", "    window: tumbling\n    timespan:"),
        "default",
        &backend,
    )
    .unwrap();
    assert!(q.contains("data->>'user' AS \"user\", SUM("), "{q}");
    assert!(
        q.contains("GROUP BY date_bin('300 seconds', time, TIMESTAMPTZ 'epoch'), data->>'user'"),
        "{q}"
    );
}

#[test]
fn flat_correlation_keeps_numeric_aggregates_on_the_column() {
    let yaml = USER_COUNT
        .replace("event_count", "value_sum")
        .replace("gte: 5", "gte: 5\n        field: bytes");
    let q = convert_corr_with(&yaml, "default", &PostgresBackend::new()).unwrap();
    assert!(q.contains("SUM(bytes) AS value_sum"), "{q}");
}

#[test]
fn value_correlation_without_a_field_is_rejected() {
    let yaml = USER_COUNT
        .replace("event_count", "value_sum")
        .replace("gte: 5", "gte: 5\n        field: bytes");
    let mut rule = parse_sigma_yaml(&yaml).unwrap().correlations.remove(0);
    if let CorrelationCondition::Threshold { field, .. } = &mut rule.condition {
        *field = None;
    }
    for window in [None, Some("tumbling")] {
        let backend = match window {
            Some(m) => backend_with(&[("correlation_method", m)]),
            None => PostgresBackend::new(),
        };
        let err = backend
            .convert_correlation_rule(&rule, "default", &PipelineState::default())
            .unwrap_err();
        assert!(
            matches!(&err, ConvertError::UnsupportedCorrelation(m) if m.contains("requires a field")),
            "{err}"
        );
    }
}

#[test]
fn jsonb_paths_with_empty_segments_are_rejected() {
    let collection = parse_sigma_yaml(
        "title: T\nlogsource: {category: test}\ndetection:\n  sel: {'a..b': x}\n  condition: sel\n",
    )
    .unwrap();
    let err = backend_with(&[("json_field", "data")])
        .convert_rule(&collection.rules[0], "default", &PipelineState::default())
        .unwrap_err();
    assert!(matches!(err, ConvertError::InvalidIdentifier(_)), "{err}");
}

#[test]
fn absence_condition_message_explains_the_deadline() {
    let yaml = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: mfa-rule
logsource:
    category: auth
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and not mfa-rule
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();
    let backend = PostgresBackend::new();
    let error = backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap_err();
    let message = error.to_string();
    assert!(message.contains("negated rules"), "{message}");
    assert!(message.contains("deadline"), "{message}");
    assert!(message.contains("cannot express as a query"), "{message}");
}

#[test]
fn a_positive_extended_condition_keeps_the_generic_message() {
    let yaml = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: mfa-rule
logsource:
    category: auth
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Both
correlation:
    type: temporal
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and mfa-rule
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();
    let backend = PostgresBackend::new();
    let error = backend
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("extended boolean conditions not yet supported"),
        "{message}"
    );
    assert!(!message.contains("negated rules"), "{message}");
}

// --- String constants under every standard_conforming_strings setting ---

#[test]
fn string_literal_uses_an_escape_constant_only_for_backslashes() {
    assert_eq!(string_literal(""), "''");
    assert_eq!(string_literal("abc"), "'abc'");
    assert_eq!(string_literal("a'b"), "'a''b'");
    assert_eq!(string_literal(r"a\b"), r"E'a\\b'");
    assert_eq!(string_literal(r"a\'b"), r"E'a\\''b'");
    assert_eq!(string_literal(r"a\"), r"E'a\\'");
    assert_eq!(string_literal(r"\\"), r"E'\\\\'");
}

const BACKSLASH_QUOTE_RULE: &str = r#"
title: Backslash quote
logsource:
    category: test
detection:
    exact:
        A: 'x\'' OR 1=1 --'
    trailing:
        B: 'C:\Temp\'
    contains:
        C|contains: '\'''
    starts:
        D|startswith: 'a\'
    ends:
        E|endswith|cased: '\'''
    wildcard:
        F: 'C:\\*\'
    regex:
        G|re: '\x27|\\'
    plain:
        H|cased: '1\'
    keyword:
        - '\'' OR 1=1 --'
    condition: exact and trailing and contains and starts and ends and wildcard and regex and plain and keyword
"#;

#[test]
fn backslash_quote_sequences_render_as_escape_constants() {
    assert_eq!(
        convert(BACKSLASH_QUOTE_RULE),
        vec![
            r#"SELECT * FROM security_events WHERE "A" ILIKE E'x\\\\'' OR 1=1 --' AND "B" ILIKE E'C:\\\\Temp\\\\' AND "C" ILIKE E'%\\\\''%' AND "D" ILIKE E'a\\\\%' AND "E" LIKE E'%\\\\''' AND "F" ILIKE E'C:\\\\%\\\\' AND "G" ~ E'\\x27|\\\\' AND "H" = E'1\\' AND to_tsvector('simple', security_events::text) @@ plainto_tsquery('simple', E'\\'' OR 1=1 --')"#
        ]
    );
}

#[test]
fn backslash_quote_sequences_render_as_escape_constants_in_jsonb_mode() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("data".to_string());
    assert_eq!(
        convert_with(BACKSLASH_QUOTE_RULE, &backend),
        vec![format!(
            r#"SELECT * FROM security_events WHERE {} AND to_tsvector('simple', data::text) @@ plainto_tsquery('simple', E'\\'' OR 1=1 --')"#,
            [
                (
                    "A",
                    r#"ILIKE E'x\\\\'' OR 1=1 --'"#,
                    Some(r"^[Xx]\\' [Oo][Rr] 1=1 --$")
                ),
                (
                    "B",
                    r#"ILIKE E'C:\\\\Temp\\\\'"#,
                    Some(r"^[Cc]:\\[Tt][Ee][Mm][Pp]\\$")
                ),
                ("C", r#"ILIKE E'%\\\\''%'"#, Some(r"\\'")),
                ("D", r#"ILIKE E'a\\\\%'"#, Some(r"^[Aa]\\")),
                ("E", r#"LIKE E'%\\\\'''"#, Some(r"\\'$")),
                ("F", r#"ILIKE E'C:\\\\%\\\\'"#, Some(r"^[Cc]:\\.*\\$")),
                ("G", r#"~ E'\\x27|\\\\'"#, None),
                ("H", r#"= E'1\\'"#, Some(r"^1\\$")),
            ]
            .map(|(key, op, re)| match re {
                Some(re) => jsonb_key_re("data", key, op, re),
                None => jsonb_key("data", key, op),
            })
            .join(" AND ")
        )]
    );
}

const BACKSLASH_RULE_NAMES: &str = r#"
title: first
name: 'a\'' OR 1=1 --'
logsource: {category: test}
detection: {sel: {E: a}, condition: sel}
---
title: second
name: 'b\'
logsource: {category: test}
detection: {sel: {E: b}, condition: sel}
---
title: ordered
correlation:
  type: temporal_ordered
  rules: ['a\'' OR 1=1 --', 'b\']
  group-by: [User]
  timespan: 1h
"#;

#[test]
fn correlation_rule_names_with_backslashes_render_as_escape_constants() {
    let collection = parse_sigma_yaml(BACKSLASH_RULE_NAMES).unwrap();
    let q = PostgresBackend::new()
        .convert_correlation_rule(
            &collection.correlations[0],
            "default",
            &PipelineState::default(),
        )
        .unwrap()
        .remove(0);
    assert!(
        q.contains(r"WHERE rule_name IN (E'a\\'' OR 1=1 --', E'b\\')"),
        "{q}"
    );
    assert!(
        q.contains(r"MIN(CASE WHEN rule_name = E'a\\'' OR 1=1 --' THEN"),
        "{q}"
    );
    assert!(
        q.contains(r"MIN(CASE WHEN rule_name = E'b\\' AND time >= __step_1 THEN"),
        "{q}"
    );

    // Rules in different tables are a UNION ALL with a rule_name per leg.
    let mut state = PipelineState::default();
    state.set_state(
        "_rule_tables".to_string(),
        serde_json::json!({r"a\' OR 1=1 --": "t1", r"b\": "t2"}),
    );
    let q = PostgresBackend::new()
        .convert_correlation_rule(&collection.correlations[0], "default", &state)
        .unwrap()
        .remove(0);
    assert!(
        q.contains(r"SELECT *, E'a\\'' OR 1=1 --' AS rule_name FROM t1"),
        "{q}"
    );
    assert!(q.contains(r"SELECT *, E'b\\' AS rule_name FROM t2"), "{q}");
}

#[test]
fn template_rule_metadata_with_a_backslash_needs_an_escape_constant() {
    let mut rule = parse_sigma_yaml(
        "title: T\nlogsource:\n    category: process_creation\ndetection:\n    selection:\n        field: x\n    condition: selection\n",
    )
    .unwrap()
    .rules
    .remove(0);
    rule.title = r"C:\Temp\' OR 1=1 --".to_string();
    let with_template = |template: &str| {
        let mut state = PipelineState::default();
        state.set_state(
            "query_expression_template".to_string(),
            serde_json::json!(template),
        );
        PostgresBackend::new().convert_rule(&rule, "default", &state)
    };
    assert_eq!(
        with_template("SELECT E'{rule.title}' AS title, * FROM {table} WHERE {query}").unwrap(),
        vec![
            r"SELECT E'C:\\Temp\\'' OR 1=1 --' AS title, * FROM security_events WHERE field ILIKE 'x'"
        ]
    );
    assert_eq!(
        with_template("-- {rule.title}\nSELECT * FROM {table} WHERE {query}").unwrap(),
        vec!["-- C:\\Temp\\' OR 1=1 --\nSELECT * FROM security_events WHERE field ILIKE 'x'"]
    );
    let error = with_template("SELECT '{rule.title}' AS title, * FROM {table} WHERE {query}")
        .unwrap_err()
        .to_string();
    assert!(error.contains("{rule.title}"), "{error}");
    assert!(error.contains("standard_conforming_strings"), "{error}");
}

// --- Field references ---

fn convert_format(yaml: &str, backend: &PostgresBackend, format: &str) -> Vec<String> {
    let collection = parse_sigma_yaml(yaml).unwrap();
    backend
        .convert_rule(&collection.rules[0], format, &PipelineState::default())
        .unwrap()
}

fn fieldref_rule(modifiers: &str) -> String {
    format!(
        "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000aa\nlogsource: {{category: test}}\ndetection:\n  sel:\n    A|fieldref{modifiers}: B\n  condition: sel\n"
    )
}

#[test]
fn fieldref_compares_every_candidate_in_both_modes() {
    let ops = [
        ("", "{a} = {b}"),
        ("|contains", "strpos({a}, {b}) > 0"),
        ("|startswith", "strpos({a}, {b}) = 1"),
        ("|endswith", "right({a}, char_length({b})) = {b}"),
    ];
    let modes = [
        (
            backend_with(&[]),
            "to_jsonb(\"A\")",
            "to_jsonb(\"B\")",
            "(to_jsonb(\"A\")) #>> '{}'",
            "(to_jsonb(\"B\")) #>> '{}'",
        ),
        (
            backend_with(&[("json_field", "data")]),
            "data->'A'",
            "data->'B'",
            "data->>'A'",
            "data->>'B'",
        ),
    ];
    for (backend, a, b, text_a, text_b) in &modes {
        for (modifier, cmp) in ops {
            for cased in [false, true] {
                for neq in [false, true] {
                    let modifiers = format!(
                        "{modifier}{}{}",
                        if cased { "|cased" } else { "" },
                        if neq { "|neq" } else { "" }
                    );
                    let q = convert_with(&fieldref_rule(&modifiers), backend).remove(0);
                    let wrap = |x: &str| {
                        if cased {
                            format!("({x})")
                        } else {
                            format!("lower(({x}))")
                        }
                    };
                    let fast = cmp
                        .replace("{a}", &wrap(text_a))
                        .replace("{b}", &wrap(text_b));
                    let slow = cmp
                        .replace("{a}", "__sigma_a_l.t")
                        .replace("{b}", "__sigma_b_l.t");
                    let expr = format!(
                        "(CASE WHEN jsonb_typeof({a}) = 'string' AND jsonb_typeof({b}) = 'string' THEN {fast} ELSE EXISTS (WITH RECURSIVE __sigma_a_c(v) AS (SELECT {a} UNION ALL"
                    );
                    let substring = !modifier.is_empty();
                    let open = "(".repeat(usize::from(neq) + usize::from(substring));
                    let prefix = format!("SELECT * FROM security_events WHERE {open}{expr}");
                    assert!(q.starts_with(&prefix), "{modifiers}: {q}");
                    assert!(
                        q.contains(&format!("__sigma_b_c(v) AS (SELECT {b} UNION ALL")),
                        "{modifiers}: {q}"
                    );
                    // Equality intersects the two sides' texts; a substring
                    // operator compares the pairs of the first 1024 of them,
                    // and the query also returns a row where either side has
                    // more.
                    let tail = if modifier.is_empty() {
                        assert!(
                            q.contains(
                                "INTERSECT SELECT __sigma_b_s.t FROM __sigma_b_c AS __sigma_b_r"
                            ),
                            "{modifiers}: {q}"
                        );
                        "WHERE jsonb_typeof(__sigma_b_r.v) IN ('string','number','boolean')) END)"
                            .to_string()
                    } else {
                        for side in ["a", "b"] {
                            assert!(
                                q.contains(&format!(
                                    "(SELECT count(*) FROM (SELECT 1 FROM __sigma_{side}_c AS __sigma_{side}_r CROSS JOIN LATERAL"
                                )),
                                "{modifiers}: {q}"
                            );
                            assert!(
                                q.contains(&format!(
                                    "WHERE jsonb_typeof(__sigma_{side}_r.v) IN ('string','number','boolean') LIMIT 1025) AS __sigma_{side}_n) > 1024"
                                )),
                                "{modifiers}: {q}"
                            );
                        }
                        assert_eq!(
                            q.matches(" LIMIT 1024) AS __sigma_").count(),
                            2,
                            "{modifiers}: {q}"
                        );
                        format!(
                            "WHERE jsonb_typeof(__sigma_b_r.v) IN ('string','number','boolean') LIMIT 1024) AS __sigma_b_l WHERE COALESCE({slow}, false)) END)"
                        )
                    };
                    let tail = if neq {
                        format!("{tail}) IS NOT TRUE")
                    } else {
                        tail
                    };
                    if substring {
                        let over_cap = format!(
                            "{tail}) OR ((CASE WHEN jsonb_typeof({a}) = 'string' AND jsonb_typeof({b}) = 'string' THEN false ELSE EXISTS (WITH RECURSIVE __sigma_a_c(v) AS (SELECT {a} UNION ALL"
                        );
                        assert!(q.contains(&over_cap), "{modifiers}: {q}");
                        assert!(
                            q.ends_with(
                                "WHERE jsonb_typeof(__sigma_b_r.v) IN ('string','number','boolean') LIMIT 1025) AS __sigma_b_n) > 1024) END))"
                            ),
                            "{modifiers}: {q}"
                        );
                    } else {
                        assert!(q.ends_with(&tail), "{modifiers}: {q}");
                    }
                    assert_eq!(
                        q.contains("SELECT lower((CASE jsonb_typeof(__sigma_a_r.v)"),
                        !cased,
                        "{modifiers}: {q}"
                    );
                }
            }
        }
    }
}

#[test]
fn fieldref_is_embedded_in_view_and_timescaledb_output() {
    let backend = backend_with(&[("json_field", "data")]);
    let rule = fieldref_rule("");
    let default = convert_format(&rule, &backend, "default").remove(0);
    let predicate = default
        .strip_prefix("SELECT * FROM security_events WHERE ")
        .unwrap();
    assert_eq!(
        convert_format(&rule, &backend, "view"),
        vec![format!(
            "CREATE OR REPLACE VIEW sigma_6f1e2c3d_0000_4000_8000_0000000000aa AS {default}"
        )]
    );
    assert_eq!(
        convert_format(&rule, &backend, "timescaledb"),
        vec![format!(
            "SELECT time_bucket('1 hour', time) AS bucket, * FROM security_events WHERE {predicate}"
        )]
    );
}

#[test]
fn continuous_aggregate_moves_fieldref_into_a_helper_function() {
    for (backend, params, args) in [
        (
            backend_with(&[("json_field", "data")]),
            "data jsonb",
            "data",
        ),
        (
            backend_with(&[]),
            "\"A\" jsonb, \"B\" jsonb",
            "to_jsonb(\"A\"), to_jsonb(\"B\")",
        ),
    ] {
        let rule = fieldref_rule("");
        let default = convert_format(&rule, &backend, "default").remove(0);
        let predicate = default
            .strip_prefix("SELECT * FROM security_events WHERE ")
            .unwrap();
        let name = "sigma_6f1e2c3d_0000_4000_8000_0000000000aa";
        let queries = convert_format(&rule, &backend, "continuous_aggregate");
        let helper = &helper_functions(&queries)[0].0;
        assert!(
            helper.starts_with("sigma_6f1e2c3d_0000_4000_8000_0000000000_"),
            "{helper}"
        );
        assert_eq!(
            queries,
            vec![format!(
                "CREATE OR REPLACE FUNCTION {helper}({params}) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE \
                 AS $sigma_p0$ SELECT {predicate} $sigma_p0$;\n\n\
                 CREATE MATERIALIZED VIEW {name} WITH (timescaledb.continuous) AS \
                 SELECT time_bucket('1 hour', time) AS bucket, count(*) AS event_count FROM security_events \
                 WHERE {helper}({args}) GROUP BY time_bucket('1 hour', time) WITH NO DATA"
            )]
        );
    }
}

#[test]
fn continuous_aggregate_keeps_the_string_arm_inline() {
    let backend = backend_with(&[("json_field", "data")]);
    let q = convert_format(
        "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000ab\nlogsource: {category: test}\ndetection:\n  sel:\n    F|contains: '1'\n  condition: sel\n",
        &backend,
        "continuous_aggregate",
    )
    .remove(0);
    let (functions, view) = q.rsplit_once(";\n\n").unwrap();
    let helper = &helper_functions(std::slice::from_ref(&q))[0].0;
    assert!(
        functions.starts_with(&format!(
            "CREATE OR REPLACE FUNCTION {helper}(data jsonb) RETURNS boolean \
             LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $sigma_p0$ SELECT EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT data->'F'"
        )),
        "{q}"
    );
    assert!(
        view.contains(&format!(
            "WHERE (((jsonb_typeof(data->'F') = 'string' AND data->>'F' ILIKE '%1%') OR \
             (jsonb_typeof(data->'F') = 'number' AND (CASE WHEN jsonb_typeof(data->'F') = 'number' \
             THEN {i64} AND (data->'F')::numeric::text ILIKE '%1%' END))) OR \
             ((jsonb_typeof(data->'F') IN ('number','boolean','array') AND (CASE WHEN jsonb_typeof(data->'F') = 'number' \
             THEN NOT ({i64}) ELSE true END)) AND {helper}(data)))",
            i64 = is_i64("(data->'F')::numeric")
        )),
        "{q}"
    );
    assert!(!view.contains("EXISTS"), "{q}");
}

#[test]
fn continuous_aggregate_needs_no_helper_for_a_path_predicate() {
    let backend = backend_with(&[("json_field", "data")]);
    let q = convert_format(
        "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000ae\nlogsource: {category: test}\ndetection:\n  sel:\n    F|contains: x\n  condition: sel\n",
        &backend,
        "continuous_aggregate",
    )
    .remove(0);
    assert!(!q.contains("CREATE OR REPLACE FUNCTION"), "{q}");
    assert!(
        q.contains(&format!(
            "WHERE {} GROUP BY",
            jsonb_key_re("data", "F", "ILIKE '%x%'", "[Xx]")
        )),
        "{q}"
    );
}

#[test]
fn continuous_aggregate_dollar_tag_avoids_rule_values() {
    let backend = backend_with(&[("json_field", "data")]);
    let q = convert_format(
        "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000ac\nlogsource: {category: test}\ndetection:\n  sel:\n    a.b|re: 'x $sigma_p0$ y'\n  condition: sel\n",
        &backend,
        "continuous_aggregate",
    )
    .remove(0);
    assert!(q.contains("AS $sigma_p0_$ SELECT "), "{q}");
    assert!(q.contains("'x $sigma_p0$ y'"), "{q}");
    assert!(
        q.contains(" $sigma_p0_$;\n\nCREATE MATERIALIZED VIEW"),
        "{q}"
    );
}

#[test]
fn continuous_aggregate_numbers_helpers_per_predicate() {
    let backend = backend_with(&[("json_field", "data")]);
    let q = convert_format(
        "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000ad\nsigma-version: 3\nlogsource: {category: test}\ndetection:\n  sel:\n    a.b: x\n    n|gt: 3\n    conns[any]:\n      proto: tcp\n      c.d: y\n  condition: sel\n",
        &backend,
        "continuous_aggregate",
    )
    .remove(0);
    let view = q.rsplit_once(";\n\n").unwrap().1;
    assert_distinct_helpers(std::slice::from_ref(&q), 3);
    for (n, (name, definition)) in helper_functions(std::slice::from_ref(&q))
        .iter()
        .enumerate()
    {
        assert!(
            name.starts_with("sigma_6f1e2c3d_0000_4000_8000_0000000000_"),
            "{q}"
        );
        assert!(definition.contains("(data jsonb) RETURNS boolean"), "{q}");
        assert!(
            definition.contains(&format!("AS $sigma_p{n}$ SELECT ")),
            "{q}"
        );
        assert!(view.contains(&format!("{name}(data)")), "{q}");
    }
    assert!(!view.contains("EXISTS"), "{q}");
    assert!(!view.contains("WITH RECURSIVE"), "{q}");
}

// --- Array fields ---

/// The helper functions `queries` create, as `(name, definition)`.
fn helper_functions(queries: &[String]) -> Vec<(String, String)> {
    queries
        .iter()
        .flat_map(|q| q.split(";\n\n"))
        .filter_map(|s| {
            let rest = s.strip_prefix("CREATE OR REPLACE FUNCTION ")?;
            Some((rest.split_once('(')?.0.to_string(), s.to_string()))
        })
        .collect()
}

/// Every helper of `queries` has its own name, at most 63 bytes long, so no
/// statement replaces another query's helper.
fn assert_distinct_helpers(queries: &[String], expected: usize) {
    let helpers = helper_functions(queries);
    assert_eq!(helpers.len(), expected, "{queries:#?}");
    let names: std::collections::BTreeSet<&str> = helpers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names.len(), helpers.len(), "{queries:#?}");
    for name in names {
        assert!(name.len() <= 63, "{name}");
    }
}

/// Convert each rule of `yaml` to `continuous_aggregate`, every condition.
fn continuous_aggregates(yaml: &str) -> Vec<String> {
    let backend = backend_with(&[("json_field", "data")]);
    let collection = parse_sigma_yaml(yaml).unwrap();
    let output =
        crate::convert_collection(&backend, &collection, &[], "continuous_aggregate").unwrap();
    assert!(output.errors.is_empty(), "{:?}", output.errors);
    output.queries.into_iter().flat_map(|r| r.queries).collect()
}

#[test]
fn two_rules_same_sanitized_name() {
    // Both titles sanitize to the view name `sigma_same_name`.
    let queries = continuous_aggregates(
        "title: Same Name\nlogsource: {category: test}\ndetection:\n  sel:\n    A|fieldref: B\n  condition: sel\n\
         ---\n\
         title: same-name\nlogsource: {category: test}\ndetection:\n  sel:\n    A|fieldref: C\n  condition: sel\n",
    );
    assert_eq!(
        view_names(&queries),
        ["sigma_same_name", "sigma_same_name_2"]
    );
    assert_distinct_helpers(&queries, 2);
}

#[test]
fn two_conditions_one_rule() {
    let queries = continuous_aggregates(
        "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000af\nlogsource: {category: test}\n\
         detection:\n  one:\n    A|fieldref: B\n  two:\n    A|fieldref: C\n  condition:\n    - one\n    - two\n",
    );
    assert_eq!(queries.len(), 2);
    assert_distinct_helpers(&queries, 2);
}

#[test]
fn long_titles_shared_prefix() {
    let long = "x".repeat(70);
    let queries = continuous_aggregates(&format!(
        "title: {long}1\nlogsource: {{category: test}}\ndetection:\n  sel:\n    A|fieldref: B\n  condition: sel\n\
         ---\n\
         title: {long}2\nlogsource: {{category: test}}\ndetection:\n  sel:\n    A|fieldref: B\n  condition: sel\n"
    ));
    assert_distinct_helpers(&queries, 2);
}

/// The names of the views `queries` create.
fn view_names(queries: &[String]) -> Vec<String> {
    queries
        .iter()
        .flat_map(|q| q.split(";\n\n"))
        .filter_map(|s| {
            let rest = s
                .strip_prefix("CREATE OR REPLACE VIEW ")
                .or_else(|| s.strip_prefix("CREATE MATERIALIZED VIEW "))?;
            Some(rest.split_once(' ')?.0.to_string())
        })
        .collect()
}

#[test]
fn each_condition_of_a_rule_gets_its_own_view() {
    let rule = "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000b1\nlogsource: {category: test}\n\
                detection:\n  one:\n    A: x\n  two:\n    B: y\n  condition:\n    - one\n    - two\n";
    for format in ["view", "continuous_aggregate"] {
        let queries = convert_format(rule, &backend_with(&[]), format);
        assert_eq!(
            view_names(&queries),
            [
                "sigma_6f1e2c3d_0000_4000_8000_0000000000b1",
                "sigma_6f1e2c3d_0000_4000_8000_0000000000b1_1"
            ],
            "{format}"
        );
    }
}

#[test]
fn long_view_names_stay_distinct_within_the_identifier_limit() {
    let long = "x".repeat(70);
    let names: Vec<String> = ["1", "2"]
        .iter()
        .flat_map(|end| {
            view_names(&convert_format(
                &format!(
                    "title: {long}{end}\nlogsource: {{category: test}}\ndetection:\n  sel:\n    A: x\n  condition: sel\n"
                ),
                &backend_with(&[]),
                "view",
            ))
        })
        .collect();
    assert_ne!(names[0], names[1]);
    for name in &names {
        assert_eq!(name.len(), 63, "{name}");
        assert!(
            name.starts_with(&format!("sigma_{}", &long[..40])),
            "{name}"
        );
    }
    // A name within the limit is kept as it was.
    assert_eq!(
        view_names(&convert_format(
            &format!(
                "title: {}\nlogsource: {{category: test}}\ndetection:\n  sel:\n    A: x\n  condition: sel\n",
                "y".repeat(57)
            ),
            &backend_with(&[]),
            "view",
        )),
        [format!("sigma_{}", "y".repeat(57))]
    );
}

/// Convert `yaml` as one collection to `format`, every condition of every
/// emitted rule.
fn collection_queries(yaml: &str, format: &str) -> Vec<String> {
    let collection = parse_sigma_yaml(yaml).unwrap();
    let output = crate::convert_collection(&backend_with(&[]), &collection, &[], format).unwrap();
    assert!(output.errors.is_empty(), "{:?}", output.errors);
    output.queries.into_iter().flat_map(|r| r.queries).collect()
}

fn titled(title: &str) -> String {
    format!(
        "title: {title}\nlogsource: {{category: test}}\ndetection:\n  sel:\n    A: x\n  condition: sel\n"
    )
}

#[test]
fn rules_whose_titles_sanitize_alike_get_their_own_views() {
    let yaml = ["Same Name", "same-name", "Other", "Same_Name"]
        .map(titled)
        .join("---\n");
    for format in ["view", "continuous_aggregate"] {
        assert_eq!(
            view_names(&collection_queries(&yaml, format)),
            [
                "sigma_same_name",
                "sigma_same_name_2",
                "sigma_other",
                "sigma_same_name_3"
            ],
            "{format}"
        );
    }
    // Converted on its own, each rule keeps the plain name.
    assert_eq!(
        view_names(&convert_format(
            &titled("same-name"),
            &backend_with(&[]),
            "view"
        )),
        ["sigma_same_name"]
    );
}

#[test]
fn a_suffixed_view_name_skips_names_of_other_conditions() {
    // `x` names its second condition's view `sigma_x_1`, which is also the
    // base name of `x 1`.
    let two_conditions = "title: x\nlogsource: {category: test}\ndetection:\n  one:\n    A: x\n  two:\n    B: y\n  condition:\n    - one\n    - two\n";
    let yaml = format!("{two_conditions}---\n{}", titled("x 1"));
    assert_eq!(
        view_names(&collection_queries(&yaml, "view")),
        ["sigma_x", "sigma_x_1", "sigma_x_1_2"]
    );
    // The other way round, `x` takes the next free base for both views.
    let yaml = format!("{}---\n{two_conditions}", titled("x 1"));
    assert_eq!(
        view_names(&collection_queries(&yaml, "view")),
        ["sigma_x_1", "sigma_x_2", "sigma_x_2_1"]
    );
}

#[test]
fn a_rule_without_a_query_of_its_own_claims_no_view_name() {
    let yaml = format!(
        "name: base\n{}---\n{}---\ntitle: corr\ncorrelation:\n  type: event_count\n  rules: [base]\n  group-by: [A]\n  timespan: 1h\n  condition: {{gte: 2}}\n",
        titled("Same Name"),
        titled("same-name")
    );
    let collection = parse_sigma_yaml(&yaml).unwrap();
    let output = crate::convert_collection(&backend_with(&[]), &collection, &[], "view").unwrap();
    let detections: Vec<String> = output
        .queries
        .into_iter()
        .filter(|r| r.rule_title == "same-name")
        .flat_map(|r| r.queries)
        .collect();
    assert_eq!(view_names(&detections), ["sigma_same_name"]);
}

#[test]
fn other_formats_claim_no_names() {
    let collection = parse_sigma_yaml(&titled("same-name")).unwrap();
    let mut scope = crate::ConversionScope::new();
    for format in ["default", "timescaledb"] {
        backend_with(&[])
            .convert_rule_in_scope(
                &collection.rules[0],
                format,
                &PipelineState::default(),
                &mut scope,
            )
            .unwrap();
    }
    assert!(scope.get("view", "sigma_same_name").is_none());
}

#[test]
fn a_helper_named_like_another_rules_different_helper_fails_conversion() {
    let backend = backend_with(&[("json_field", "data")]);
    let rule = parse_sigma_yaml(
        "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000b2\nlogsource: {category: test}\n\
         detection:\n  sel:\n    A|fieldref: B\n  condition: sel\n",
    )
    .unwrap()
    .rules
    .remove(0);
    let state = PipelineState::default();
    let mut scope = crate::ConversionScope::new();
    let first = backend
        .convert_rule_in_scope(&rule, "continuous_aggregate", &state, &mut scope)
        .unwrap();
    let (name, _) = helper_functions(&first).remove(0);
    let recorded = scope.get("function", &name).unwrap().clone();
    assert_eq!(recorded.owner, "6f1e2c3d-0000-4000-8000-0000000000b2");
    // The same helper again is the same function.
    let mut again = crate::ConversionScope::new();
    again.claim("function", &name, recorded.clone());
    assert!(
        backend
            .convert_rule_in_scope(&rule, "continuous_aggregate", &state, &mut again)
            .is_ok()
    );
    // A different definition under the name, from another rule, is refused.
    let mut clash = crate::ConversionScope::new();
    clash.claim(
        "function",
        &name,
        crate::ScopedObject {
            owner: "other-rule".to_string(),
            definition: "different".to_string(),
        },
    );
    let err = backend
        .convert_rule_in_scope(&rule, "continuous_aggregate", &state, &mut clash)
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "rule conversion failed: helper function {name} of rule \
             '6f1e2c3d-0000-4000-8000-0000000000b2' has the same name as a different helper \
             function of rule 'other-rule'"
        )
    );
    // The refused rule records nothing.
    assert!(
        clash
            .get("view", "sigma_6f1e2c3d_0000_4000_8000_0000000000b2")
            .is_none()
    );
}

#[test]
fn helper_names_embed_their_definition() {
    let rule = "title: T\nid: 6f1e2c3d-0000-4000-8000-0000000000b0\nlogsource: {category: test}\n\
                detection:\n  sel:\n    A|fieldref: B\n  condition: sel\n";
    let first = helper_functions(&continuous_aggregates(rule));
    let again = helper_functions(&continuous_aggregates(rule));
    assert_eq!(first, again);
    let (name, _) = &first[0];
    let (prefix, hash) = name.rsplit_once('_').unwrap();
    assert_eq!(prefix, "sigma_6f1e2c3d_0000_4000_8000_0000000000");
    assert_eq!(hash.len(), 16);
    assert!(
        hash.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    let changed = helper_functions(&continuous_aggregates(&rule.replace(": B", ": C")));
    assert_ne!(changed[0].0, *name);
}

#[test]
fn array_fields_option_lists_columns() {
    assert_eq!(
        backend_with(&[("array_fields", " Tags, ,hosts,")]).array_fields,
        ["Tags", "hosts"]
    );
    assert!(backend_with(&[]).array_fields.is_empty());
}

const ARRAY_FIELDS_RULE: &str = "title: T\nsigma-version: 3\nlogsource: {category: test}\ndetection:\n  sel:\n    Tags: x\n    Name: y\n  condition: sel\n";

#[test]
fn array_fields_read_declared_columns_through_to_jsonb() {
    let q = convert_with(
        ARRAY_FIELDS_RULE,
        &backend_with(&[("array_fields", "Tags")]),
    )
    .remove(0);
    assert_eq!(
        q,
        format!(
            "SELECT * FROM security_events WHERE (CASE WHEN jsonb_typeof(to_jsonb(\"Tags\")) = 'string' \
             THEN (to_jsonb(\"Tags\")) #>> '{{}}' ILIKE 'x' ELSE {} END) AND \"Name\" ILIKE 'y'",
            any_path("to_jsonb(\"Tags\")", &like_regex(&["^[Xx]$"]))
        )
    );
    assert_eq!(
        convert(ARRAY_FIELDS_RULE),
        vec![r#"SELECT * FROM security_events WHERE "Tags" ILIKE 'x' AND "Name" ILIKE 'y'"#]
    );
}

#[test]
fn array_fields_come_from_pipeline_state_too() {
    let collection = parse_sigma_yaml(ARRAY_FIELDS_RULE).unwrap();
    for value in [
        serde_json::json!("Name, Other"),
        serde_json::json!(["Name"]),
    ] {
        let mut state = PipelineState::default();
        state.set_state("array_fields".to_string(), value.clone());
        let q = backend_with(&[("array_fields", "Tags")])
            .convert_rule(&collection.rules[0], "default", &state)
            .unwrap()
            .remove(0);
        assert!(q.contains("to_jsonb(\"Tags\")"), "{value}: {q}");
        assert!(q.contains("to_jsonb(\"Name\")"), "{value}: {q}");
    }
    let mut state = PipelineState::default();
    state.set_state("array_fields".to_string(), serde_json::json!(5));
    let err = PostgresBackend::new()
        .convert_rule(&collection.rules[0], "default", &state)
        .unwrap_err();
    assert!(err.to_string().contains("array_fields"), "{err}");
}

#[test]
fn array_fields_allow_paths_indexes_and_blocks_into_declared_columns() {
    let backend = backend_with(&[("array_fields", "Hosts")]);
    let q = convert_with(
        "title: T\nsigma-version: 3\nlogsource: {category: test}\ndetection:\n  sel:\n    Hosts.addr: a\n    Hosts[0]: b\n    Hosts[any]:\n      addr: c\n  condition: sel\n",
        &backend,
    )
    .remove(0);
    assert!(
        q.starts_with(
            "SELECT * FROM security_events WHERE (CASE WHEN jsonb_typeof(to_jsonb(\"Hosts\")->'addr') = 'string' \
             THEN to_jsonb(\"Hosts\")->>'addr' ILIKE 'a' WHEN (CASE WHEN jsonb_typeof(to_jsonb(\"Hosts\")->'addr') = 'number' THEN"
        ),
        "{q}"
    );
    assert!(
        q.contains("ELSE EXISTS (WITH RECURSIVE __sigma_w(v, i) AS (SELECT to_jsonb(\"Hosts\"), 1"),
        "{q}"
    );
    assert!(
        q.contains(
            "(CASE WHEN jsonb_typeof(to_jsonb(\"Hosts\")->0) = 'string' AND jsonb_typeof(to_jsonb(\"Hosts\")) = 'array' \
             THEN to_jsonb(\"Hosts\")->>0 ILIKE 'b'"
        ),
        "{q}"
    );
    assert!(
        q.contains(
            "EXISTS (SELECT 1 FROM jsonb_array_elements((CASE WHEN to_jsonb(\"Hosts\") IS NULL"
        ),
        "{q}"
    );
    for field in ["Other[0]", "Other[any]"] {
        let rule = if field.ends_with("[any]") {
            format!(
                "title: T\nsigma-version: 3\nlogsource: {{category: test}}\ndetection:\n  sel:\n    {field}:\n      addr: c\n  condition: sel\n"
            )
        } else {
            format!(
                "title: T\nsigma-version: 3\nlogsource: {{category: test}}\ndetection:\n  sel:\n    {field}: c\n  condition: sel\n"
            )
        };
        let collection = parse_sigma_yaml(&rule).unwrap();
        assert!(
            matches!(
                backend.convert_rule(&collection.rules[0], "default", &PipelineState::default()),
                Err(ConvertError::UnsupportedArrayMatching)
            ),
            "{field}"
        );
    }
}

#[test]
fn array_fields_root_column_wins_over_the_walk() {
    let q = convert_with(
        "title: T\nlogsource: {category: test}\ndetection:\n  sel:\n    a.b: x\n  condition: sel\n",
        &backend_with(&[("array_fields", "a,a.b")]),
    )
    .remove(0);
    assert!(
        q.contains("AND (to_jsonb(\"a.b\")) IS NULL THEN to_jsonb(a)->>'b' ILIKE 'x'"),
        "{q}"
    );
    assert!(
        q.contains(
            "CASE WHEN (to_jsonb(\"a.b\")) IS NOT NULL THEN to_jsonb(\"a.b\") ELSE to_jsonb(a) END"
        ),
        "{q}"
    );
}

#[test]
fn array_fields_null_and_exists() {
    let q = convert_with(
        "title: T\nlogsource: {category: test}\ndetection:\n  sel:\n    Tags: null\n    Hosts|exists: true\n  condition: sel\n",
        &backend_with(&[("array_fields", "Tags,Hosts")]),
    );
    assert_eq!(
        q,
        vec![
            "SELECT * FROM security_events WHERE (to_jsonb(\"Tags\") IS NULL OR jsonb_typeof(to_jsonb(\"Tags\")) = 'null') \
             AND to_jsonb(\"Hosts\") IS NOT NULL"
        ]
    );
}

#[test]
fn float_literals_match_within_epsilon_in_jsonb_mode() {
    let q = convert_with(
        "title: T\nlogsource: {category: test}\ndetection:\n  sel:\n    R: 0.5\n  condition: sel\n",
        &backend_with(&[("json_field", "data")]),
    )
    .remove(0);
    assert!(
        q.contains(
            "(CASE WHEN abs(COALESCE((__sigma_s.i)::float8, __sigma_s.f)) < 2 THEN abs(COALESCE((__sigma_s.i)::float8, __sigma_s.f) - '0.5'::float8) < 2.220446049250313e-16"
        ),
        "{q}"
    );
}
