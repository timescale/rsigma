use rsigma_eval::pipeline::state::PipelineState;
use rsigma_parser::parse_sigma_yaml;

use super::super::tests::{
    any_path, ci, convert, convert_with, ipv4_in, is_i64, jsonb_key_path, jsonb_key_re, like_regex,
};
use super::*;
use crate::backend::Backend;

// --- JSONB field access ---

/// An IPv4 octet in a path predicate's regex.
const OCTET: &str = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";

/// The element filter of a `true` boolean matcher.
fn true_filter() -> String {
    format!(
        "{} || @ == true || (@.type() == \"number\" && \
         @ >= 0.999999999999999944488848768742172978818416595458984375 && \
         @ <= 1.00000000000000011102230246251565404236316680908203125)",
        like_regex(&["^(?:[Tt][Rr][Uu][Ee]|1|[Yy][Ee][Ss])$"])
    )
}

/// The members of an array block over the top-level key `key`.
fn members(key: &str) -> String {
    let x = format!("data->'{key}'");
    format!(
        "(CASE WHEN {x} IS NULL OR jsonb_typeof({x}) = 'null' THEN '[]'::jsonb \
         WHEN jsonb_typeof({x}) = 'array' THEN {x} ELSE jsonb_build_array({x}) END)"
    )
}

/// The fast branch of a textual match on `key` inside the array element
/// `alias`.
fn element_text(alias: &str, key: &str, op: &str) -> String {
    format!(
        "(CASE WHEN jsonb_typeof({alias}->'{key}') = 'string' THEN {alias}->>'{key}' {op} WHEN (CASE WHEN jsonb_typeof("
    )
}

#[test]
fn test_jsonb_field_access() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("metadata".to_string());
    let queries = convert_with(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        CommandLine: whoami
    condition: selection
"#,
        &backend,
    );
    assert_eq!(
        queries,
        vec![format!(
            "SELECT * FROM security_events WHERE {}",
            jsonb_key_re(
                "metadata",
                "CommandLine",
                "ILIKE 'whoami'",
                &format!("^{}$", ci("whoami"))
            )
        )]
    );
}

#[test]
fn test_jsonb_cidr() {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("metadata".to_string());
    let queries = convert_with(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        SourceIP|cidr: '10.0.0.0/8'
    condition: selection
"#,
        &backend,
    );
    assert_eq!(
        queries,
        vec![format!(
            "SELECT * FROM security_events WHERE {}",
            jsonb_key_path(
                "metadata",
                "SourceIP",
                &ipv4_in("metadata->>'SourceIP'", "10.0.0.0/8", false),
                &like_regex(&[&format!("^10\\.{OCTET}\\.{OCTET}\\.{OCTET}$")])
            )
        )]
    );
}

#[test]
fn test_jsonb_nested_field_access() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        securityContext.isProxy: 'true'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE (CASE WHEN jsonb_typeof(data->'securityContext'->'isProxy') = 'string' \
             AND (data->'securityContext.isProxy') IS NULL THEN data->'securityContext'->>'isProxy' ILIKE 'true' \
             WHEN (CASE WHEN jsonb_typeof(data->'securityContext'->'isProxy') = 'number' \
             AND (data->'securityContext.isProxy') IS NULL THEN {} ELSE false END) \
             THEN (data->'securityContext'->'isProxy')::numeric::text ILIKE 'true' \
             ELSE EXISTS (WITH RECURSIVE __sigma_w(v, i) AS",
            is_i64("(data->'securityContext'->'isProxy')::numeric")
        )),
        "{q}"
    );
    assert!(
        q.ends_with("AND (__sigma_s.t ILIKE 'true'), false)) END)"),
        "{q}"
    );
}

#[test]
fn test_jsonb_deeply_nested_field() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        a.b.c.d: val
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains("THEN data->'a'->'b'->'c'->>'d' ILIKE 'val' WHEN (CASE WHEN jsonb_typeof("),
        "{q}"
    );
    assert!(q.contains("(ARRAY['k','k','k','k'])"), "{q}");
    assert!(q.contains("(ARRAY['a','b','c','d'])"), "{q}");
}

#[test]
fn test_jsonb_nested_field_exists() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        securityContext.isProxy|exists: true
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(
            "SELECT * FROM security_events WHERE (CASE WHEN data->'securityContext'->'isProxy' IS NOT NULL \
             AND (data->'securityContext.isProxy') IS NULL THEN true ELSE EXISTS (WITH RECURSIVE __sigma_w(v, i) AS"
        ),
        "{q}"
    );
    assert!(q.ends_with("SELECT 1 FROM __sigma_v) END)"), "{q}");
}

#[test]
fn test_jsonb_top_level_exists_and_null_keep_the_key_test() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        User|exists: true
        Group|exists: false
        Shell: null
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![
            "SELECT * FROM security_events WHERE data->'User' IS NOT NULL AND data->'Group' IS NULL \
             AND data->>'Shell' IS NULL"
        ]
    );
}

#[test]
fn test_jsonb_dotted_null_counts_the_values() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        a.b: null
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(
            "(CASE WHEN data->'a'->'b' IS NOT NULL AND (data->'a.b') IS NULL THEN jsonb_typeof(data->'a'->'b') = 'null' ELSE"
        ),
        "{q}"
    );
    assert!(
        q.contains(
            "SELECT count(*) = 0 OR (count(*) = 1 AND bool_and(jsonb_typeof(__sigma_n.v) = 'null')) FROM __sigma_v AS __sigma_n"
        ),
        "{q}"
    );
}

#[test]
fn test_jsonb_numeric_values_compare_every_candidate() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    pid:
        ProcessId: 4
    port:
        Port|gt: 1000
    condition: pid and port
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE ((jsonb_typeof(data->'ProcessId') = 'number' AND \
             (CASE WHEN jsonb_typeof(data->'ProcessId') = 'number' THEN {} AND (data->'ProcessId')::numeric = 4 END)) \
             OR ((jsonb_typeof(data->'ProcessId') IN ('number','string','boolean','array') AND \
             (CASE WHEN jsonb_typeof(data->'ProcessId') = 'number' THEN NOT ({}) ELSE true END)) \
             AND EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT data->'ProcessId'",
            is_i64("(data->'ProcessId')::numeric"),
            is_i64("(data->'ProcessId')::numeric")
        )),
        "{q}"
    );
    assert!(
        q.contains("THEN __sigma_s.i = 4 ELSE COALESCE((CASE WHEN __sigma_s.f IS NULL THEN NULL"),
        "{q}"
    );
    assert!(
        q.contains("AND EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT data->'Port'"),
        "{q}"
    );
    assert!(q.contains("THEN __sigma_s.i > 1000 ELSE"), "{q}");
    assert!(q.contains("AND (data->'Port')::numeric > 1000 END)"), "{q}");
}

#[test]
fn test_jsonb_scalar_array_elements_match_as_values() {
    let queries = convert_json(
        r#"
sigma-version: 3
title: Test
logsource:
    category: test
detection:
    selection:
        ports[any]: 4444
        flags[any]: true
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE EXISTS (SELECT 1 FROM jsonb_array_elements({}) AS __sigma_e0 \
             WHERE (CASE WHEN (CASE WHEN jsonb_typeof(__sigma_e0) = 'number' THEN {} ELSE false END) \
             THEN (__sigma_e0)::numeric = 4444 ELSE EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT __sigma_e0 UNION ALL",
            members("ports"),
            is_i64("(__sigma_e0)::numeric")
        )),
        "{q}"
    );
    assert!(q.contains("THEN __sigma_s.i = 4444 ELSE"), "{q}");
    assert!(
        q.ends_with(&format!(
            "AND EXISTS (SELECT 1 FROM jsonb_array_elements({}) AS __sigma_e1 WHERE {})",
            members("flags"),
            any_path("__sigma_e1", &true_filter())
        )),
        "{q}"
    );
}

#[test]
fn test_caseless_equality_uses_eq() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        EventID: '4624'
        SourceIp: '10.0.0.1'
        User: 'admin'
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![
            r#"SELECT * FROM security_events WHERE "EventID" = '4624' AND "SourceIp" = '10.0.0.1' AND "User" ILIKE 'admin'"#
        ]
    );
}

#[test]
fn test_jsonb_bool_accepts_booleans_words_and_numbers() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        Elevated: true
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![format!(
            "SELECT * FROM security_events WHERE {}",
            any_path("data->'Elevated'", &true_filter())
        )]
    );
}

#[test]
fn test_columns_keep_typed_comparisons() {
    let queries = convert(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        ProcessId|gte: 4
        Elevated: false
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![r#"SELECT * FROM security_events WHERE "ProcessId" >= 4 AND "Elevated" = false"#]
    );
}

#[test]
fn test_jsonb_nested_field_cidr() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        client.ipAddress|cidr: '10.0.0.0/8'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(&format!(
            "AND (data->'client.ipAddress') IS NULL THEN {} WHEN (CASE WHEN jsonb_typeof(",
            ipv4_in("data->'client'->>'ipAddress'", "10.0.0.0/8", false)
        )),
        "{q}"
    );
    assert!(
        q.ends_with(&format!(
            "AND ((jsonb_typeof(__sigma_r.v) = 'string' AND {})), false)) END)",
            ipv4_in("__sigma_s.t", "10.0.0.0/8", false)
        )),
        "{q}"
    );
}

#[test]
fn test_jsonb_nested_field_regex() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        actor.displayName|re: '.*admin.*'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(
            "THEN data->'actor'->>'displayName' ~ '.*admin.*' WHEN (CASE WHEN jsonb_typeof("
        ),
        "{q}"
    );
    assert!(
        q.ends_with("AND (__sigma_s.t ~ '.*admin.*'), false)) END)"),
        "{q}"
    );
}

#[test]
fn test_jsonb_value_list_matches_in_one_pass() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        eventType:
            - user.session.start
            - user.session.end
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![format!(
            "SELECT * FROM security_events WHERE {}",
            jsonb_key_path(
                "data",
                "eventType",
                "(data->>'eventType' ILIKE 'user.session.start' OR data->>'eventType' ILIKE 'user.session.end')",
                &like_regex(&[
                    &format!("^{}$", ci("user.session.start")),
                    &format!("^{}$", ci("user.session.end"))
                ])
            )
        )]
    );
}

#[test]
fn test_jsonb_negated_value_list_is_not_true() {
    let queries = convert_json(
        r#"
title: Test
logsource:
    category: test
detection:
    selection:
        User|neq:
            - root
            - admin
    condition: selection
"#,
    );
    assert_eq!(
        queries,
        vec![format!(
            "SELECT * FROM security_events WHERE ({}) IS NOT TRUE",
            jsonb_key_path(
                "data",
                "User",
                "(data->>'User' ILIKE 'root' OR data->>'User' ILIKE 'admin')",
                &like_regex(&[&format!("^{}$", ci("root")), &format!("^{}$", ci("admin"))])
            )
        )]
    );
}

// --- Array object-scope matching ---

fn convert_json(yaml: &str) -> Vec<String> {
    let mut backend = PostgresBackend::new();
    backend.json_field = Some("data".to_string());
    convert_with(yaml, &backend)
}

#[test]
fn array_any_object_scope_emits_exists() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        connections[any]:
            protocol: 'TCP'
            ip|cidr: '123.1.0.0/16'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE EXISTS (SELECT 1 FROM jsonb_array_elements({}) AS __sigma_e0 WHERE {}",
            members("connections"),
            element_text("__sigma_e0", "protocol", "ILIKE 'TCP'")
        )),
        "{q}"
    );
    assert!(
        q.contains(&format!(
            "(CASE WHEN jsonb_typeof(__sigma_e0->'ip') = 'string' THEN {} WHEN (CASE WHEN jsonb_typeof(",
            ipv4_in("__sigma_e0->>'ip'", "123.1.0.0/16", false)
        )),
        "{q}"
    );
    assert!(q.contains("ORDER BY __sigma_w.o LIMIT 1"), "{q}");
}

#[test]
fn array_all_object_scope_emits_not_exists_with_nonempty_guard() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        connections[all]:
            protocol: 'TCP'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE (jsonb_array_length({m}) > 0 AND NOT EXISTS \
             (SELECT 1 FROM jsonb_array_elements({m}) AS __sigma_e0 WHERE ({}",
            element_text("__sigma_e0", "protocol", "ILIKE 'TCP'"),
            m = members("connections"),
        )),
        "{q}"
    );
    assert!(q.ends_with(", false)) END)) IS NOT TRUE))"), "{q}");
}

#[test]
fn array_all_or_empty_object_scope_drops_nonempty_guard() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        connections[all_or_empty]:
            protocol: 'TCP'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE NOT EXISTS (SELECT 1 FROM jsonb_array_elements({}) AS __sigma_e0 WHERE ({}",
            members("connections"),
            element_text("__sigma_e0", "protocol", "ILIKE 'TCP'")
        )),
        "{q}"
    );
    assert!(!q.contains("jsonb_array_length"), "{q}");
    assert!(q.ends_with(", false)) END)) IS NOT TRUE)"), "{q}");
}

#[test]
fn array_extended_block_lowers_boolean_inner_predicate() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        connections[any]:
            condition: in_cidr and not is_tcp
            in_cidr:
                ip|cidr: '123.1.0.0/16'
            is_tcp:
                protocol: 'TCP'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE EXISTS (SELECT 1 FROM jsonb_array_elements({}) AS __sigma_e0 WHERE \
             (CASE WHEN jsonb_typeof(__sigma_e0->'ip') = 'string' THEN {}",
            members("connections"),
            ipv4_in("__sigma_e0->>'ip'", "123.1.0.0/16", false)
        )),
        "{q}"
    );
    assert!(
        q.contains(&format!(
            "AND ({}",
            element_text("__sigma_e0", "protocol", "ILIKE 'TCP'")
        )),
        "{q}"
    );
    assert!(q.ends_with(", false)) END)) IS NOT TRUE)"), "{q}");
}

#[test]
fn array_none_object_scope_emits_not_exists() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        containers[none]:
            privileged: 'true'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE NOT EXISTS (SELECT 1 FROM jsonb_array_elements({}) AS __sigma_e0 WHERE {}",
            members("containers"),
            element_text("__sigma_e0", "privileged", "ILIKE 'true'")
        )),
        "{q}"
    );
    assert!(q.ends_with(", false)) END))"), "{q}");
}

#[test]
fn array_scalar_member_matches_the_element_value() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        tags[all]|startswith: '123.'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(&format!(
            "NOT EXISTS (SELECT 1 FROM jsonb_array_elements({}) AS __sigma_e0 WHERE \
             ((CASE WHEN jsonb_typeof(__sigma_e0) = 'string' THEN (__sigma_e0) #>> '{{}}' ILIKE '123.%' \
             WHEN (CASE WHEN jsonb_typeof(__sigma_e0) = 'number' THEN {} ELSE false END) \
             THEN (__sigma_e0)::numeric::text ILIKE '123.%' \
             ELSE EXISTS (WITH RECURSIVE __sigma_c(v) AS (SELECT __sigma_e0 UNION ALL",
            members("tags"),
            is_i64("(__sigma_e0)::numeric")
        )),
        "{q}"
    );
}

#[test]
fn array_nested_quantifiers_use_distinct_aliases() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        rules[any]:
            type: 'allow'
            ip[all]|startswith: '123.1.1'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(&format!(
            "jsonb_array_elements({}) AS __sigma_e0",
            members("rules")
        )),
        "{q}"
    );
    assert!(
        q.contains(&element_text("__sigma_e0", "type", "ILIKE 'allow'")),
        "{q}"
    );
    assert!(q.contains(") AS __sigma_e1 WHERE "), "{q}");
    assert!(
        q.contains("THEN (__sigma_e1) #>> '{}' ILIKE '123.1.1%'"),
        "{q}"
    );
    assert!(
        q.contains("CASE WHEN __sigma_w.i = 2 THEN 1 ELSE 1 END")
            || q.contains("SELECT __sigma_e0, 1"),
        "{q}"
    );
}

#[test]
fn array_mixed_map_emits_and() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        eventName: 'AuthorizeSecurityGroupIngress'
        ipPermissions[any]:
            ipRanges: '0.0.0.0/0'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE {} AND EXISTS (SELECT 1 FROM jsonb_array_elements({})",
            jsonb_key_re(
                "data",
                "eventName",
                "ILIKE 'AuthorizeSecurityGroupIngress'",
                &format!("^{}$", ci("AuthorizeSecurityGroupIngress"))
            ),
            members("ipPermissions")
        )),
        "{q}"
    );
}

#[test]
fn array_positional_index_scalar_sql() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        args[0]|endswith: '.exe'
        args[1]: '-enc'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(
            "(CASE WHEN jsonb_typeof(data->'args'->0) = 'string' AND (data->'args[0]') IS NULL \
             AND jsonb_typeof(data->'args') = 'array' THEN data->'args'->>0 ILIKE '%.exe' WHEN (CASE WHEN jsonb_typeof("
        ),
        "{q}"
    );
    assert!(
        q.contains(
            "AND jsonb_typeof(data->'args') = 'array' THEN data->'args'->>1 ILIKE '-enc' WHEN (CASE WHEN jsonb_typeof("
        ),
        "{q}"
    );
    assert!(q.contains("(ARRAY['k','i'])"), "{q}");
}

#[test]
fn array_negative_index_sql() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        args[-1]: '-enc'
    condition: selection
"#,
    );
    // PostgreSQL JSONB supports negative subscripts (-1 is the last element).
    let q = &queries[0];
    assert!(
        q.contains("AND jsonb_typeof(data->'args') = 'array' THEN data->'args'->>-1 ILIKE '-enc'"),
        "{q}"
    );
    assert!(q.contains("(ARRAY['args','-1'])"), "{q}");
}

#[test]
fn array_positional_index_dotted_sql() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        connections[0].ip|cidr: '10.0.0.0/8'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.starts_with(&format!(
            "SELECT * FROM security_events WHERE (CASE WHEN jsonb_typeof(data->'connections'->0->'ip') = 'string' \
             AND (data->'connections[0].ip') IS NULL AND jsonb_typeof(data->'connections') = 'array' THEN {} WHEN (CASE WHEN jsonb_typeof(",
            ipv4_in("data->'connections'->0->>'ip'", "10.0.0.0/8", false)
        )),
        "{q}"
    );
}

#[test]
fn array_positional_index_unsupported_in_flat_column_mode() {
    // Flat-column mode has no JSONB array; a positional index must fail loudly
    // rather than emit a literal field reference.
    let backend = PostgresBackend::new();
    let collection = parse_sigma_yaml(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        args[0]: 'cmd.exe'
    condition: selection
"#,
    )
    .unwrap();
    let err = backend.convert_rule(&collection.rules[0], "default", &PipelineState::default());
    assert!(matches!(err, Err(ConvertError::UnsupportedArrayMatching)));
}

#[test]
fn array_unsupported_without_jsonb_mode() {
    // Flat-column mode has no JSONB array to unnest.
    let backend = PostgresBackend::new();
    let collection = parse_sigma_yaml(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        connections[any]:
            protocol: 'TCP'
    condition: selection
"#,
    )
    .unwrap();
    let err = backend.convert_rule(&collection.rules[0], "default", &PipelineState::default());
    assert!(matches!(err, Err(ConvertError::UnsupportedArrayMatching)));
}

#[test]
fn array_object_body_with_a_field_less_item_matches_the_element() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        items[any]:
            name: 'x'
            '|contains': 'y'
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(&element_text("__sigma_e0", "name", "ILIKE 'x'")),
        "{q}"
    );
    assert!(
        q.contains(&format!(
            "(CASE WHEN jsonb_typeof(__sigma_e0) = 'string' THEN (__sigma_e0) #>> '{{}}' ILIKE '%y%' ELSE {} END)",
            any_path("__sigma_e0", &like_regex(&["[Yy]"]))
        )),
        "{q}"
    );
}

#[test]
fn array_keywords_inside_an_element_match_the_element() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        items[any]:
            condition: words
            words:
                - alpha
                - beta
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(!q.contains("to_tsvector"), "{q}");
    assert!(
        q.contains(
            &format!(
                "THEN ((__sigma_e0) #>> '{{}}' ILIKE '%alpha%' OR (__sigma_e0) #>> '{{}}' ILIKE '%beta%') ELSE {} END)",
                any_path("__sigma_e0", &like_regex(&[&ci("alpha"), &ci("beta")]))
            )
        ),
        "{q}"
    );
}

#[test]
fn array_fieldref_in_an_element_reads_the_outer_event() {
    let queries = convert_json(
        r#"
title: T
sigma-version: 3
logsource: { category: test }
detection:
    selection:
        conns[any]:
            proto|fieldref: expected
    condition: selection
"#,
    );
    let q = &queries[0];
    assert!(
        q.contains(
            "(CASE WHEN jsonb_typeof(__sigma_e0->'proto') = 'string' AND jsonb_typeof(data->'expected') = 'string' \
             THEN lower((__sigma_e0->>'proto')) = lower((data->>'expected')) ELSE EXISTS"
        ),
        "{q}"
    );
    assert!(
        q.contains("__sigma_b_c(v) AS (SELECT data->'expected'"),
        "{q}"
    );
}

// --- Field path parsing ---

#[test]
fn field_ops_mix_keys_and_indexes() {
    assert_eq!(
        parse_field_ops("process.args[0][-1].name").unwrap(),
        vec![
            FieldOp::Key("process".into()),
            FieldOp::Key("args".into()),
            FieldOp::Index(0),
            FieldOp::Index(-1),
            FieldOp::Key("name".into()),
        ]
    );
}

#[test]
fn field_ops_accept_a_leading_index() {
    assert_eq!(parse_field_ops("[2]").unwrap(), vec![FieldOp::Index(2)]);
}

#[test]
fn jsonb_path_extracts_text_only_on_the_last_hop() {
    assert_eq!(jsonb_path("data", "a.b", true).unwrap(), "data->'a'->>'b'");
    assert_eq!(jsonb_path("data", "a.b", false).unwrap(), "data->'a'->'b'");
}

#[test]
fn jsonb_path_guards_every_index_step() {
    assert_eq!(
        jsonb_path("data", "args[-1]", true).unwrap(),
        "(CASE WHEN jsonb_typeof(data->'args') = 'array' THEN data->'args'->>-1 END)"
    );
    assert_eq!(
        jsonb_path("data", "a[0].b[1]", false).unwrap(),
        "(CASE WHEN jsonb_typeof(data->'a') = 'array' AND jsonb_typeof(data->'a'->0->'b') = 'array' \
         THEN data->'a'->0->'b'->1 END)"
    );
}

#[test]
fn field_ops_clamp_indexes_to_the_int_range() {
    assert_eq!(
        parse_field_ops("a[99999999999]").unwrap(),
        vec![FieldOp::Key("a".into()), FieldOp::Index(i32::MAX.into())]
    );
    assert_eq!(
        parse_field_ops("a[-99999999999]").unwrap(),
        vec![FieldOp::Key("a".into()), FieldOp::Index(i32::MIN.into())]
    );
}

#[test]
fn field_ops_reject_malformed_brackets() {
    for field in [
        "args[",
        "args[0",
        "args[]",
        "args[x]",
        "args[0]x",
        "args[0]]",
        "args[1.5]",
    ] {
        assert!(
            matches!(
                parse_field_ops(field),
                Err(ConvertError::InvalidIdentifier(_))
            ),
            "{field} should be rejected"
        );
    }
}

#[test]
fn field_ops_reject_keys_that_are_not_identifiers() {
    for field in [
        "a]", "a b", "a'b", "1a", "a.b-", "a--b", "-a", "@", "a@b", "@@a",
    ] {
        assert!(
            matches!(
                parse_field_ops(field),
                Err(ConvertError::InvalidIdentifier(_))
            ),
            "{field} should be rejected"
        );
    }
}

#[test]
fn field_ops_accept_hyphenated_and_at_prefixed_keys() {
    assert_eq!(
        jsonb_path("data", "cs-method", true).unwrap(),
        "data->>'cs-method'"
    );
    assert_eq!(
        jsonb_path("data", "@timestamp", true).unwrap(),
        "data->>'@timestamp'"
    );
    assert_eq!(
        jsonb_path("data", "http.c-uri", true).unwrap(),
        "data->'http'->>'c-uri'"
    );
}

#[test]
fn field_ops_reject_an_empty_path() {
    for field in ["", ".", "..", "a..b", ".a", "a."] {
        assert!(
            matches!(
                parse_field_ops(field),
                Err(ConvertError::InvalidIdentifier(_))
            ),
            "{field:?} should be rejected"
        );
    }
}
