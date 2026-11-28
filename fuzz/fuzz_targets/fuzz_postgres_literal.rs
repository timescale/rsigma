#![no_main]
use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use rsigma_convert::backend::Backend;
use rsigma_convert::backends::postgres::{PostgresBackend, string_literal};
use rsigma_eval::pipeline::state::PipelineState;

// The input is one string value. `string_literal` must render it as a
// constant that the PostgreSQL lexer reads back as the same value with
// `standard_conforming_strings` on and off. The value is also converted as a
// detection value, a regex, a keyword, a rule name in a correlation, and a
// rule title in an escape-constant template. Under both settings every
// query's constants and quoted identifiers close where they open, outside them
// there is no `;`, `--`, or `/*`, and the template's title constant reads back
// as the title.

/// Read the string constant at the start of `sql` the way PostgreSQL does,
/// returning its value and the text after it. Backslash escapes apply in an
/// `E'...'` constant, and in a `'...'` constant when `standard` is false.
fn read_constant(sql: &str, standard: bool) -> Option<(String, &str)> {
    let (escapes, rest) = match sql.strip_prefix(['E', 'e']) {
        Some(rest) => (true, rest),
        None => (!standard, sql),
    };
    let mut chars = rest.strip_prefix('\'')?.char_indices().peekable();
    let body = &rest[1..];
    let mut out = Vec::new();
    let push = |out: &mut Vec<u8>, c: char| {
        let mut buf = [0; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    };
    while let Some((i, c)) = chars.next() {
        match c {
            '\'' if chars.peek().map(|&(_, n)| n) == Some('\'') => {
                chars.next();
                out.push(b'\'');
            }
            '\'' => return Some((String::from_utf8(out).ok()?, &body[i + 1..])),
            '\\' if escapes => {
                let (_, e) = chars.next()?;
                let digits = |chars: &mut std::iter::Peekable<std::str::CharIndices>,
                              radix: u32,
                              max: usize| {
                    let mut value = 0u32;
                    let mut n = 0;
                    while n < max
                        && let Some(d) = chars.peek().and_then(|&(_, d)| d.to_digit(radix))
                    {
                        value = value * radix + d;
                        chars.next();
                        n += 1;
                    }
                    (value, n)
                };
                match e {
                    'b' => out.push(8),
                    'f' => out.push(12),
                    'n' => out.push(b'\n'),
                    'r' => out.push(b'\r'),
                    't' => out.push(b'\t'),
                    '0'..='7' => {
                        let (rest, n) = digits(&mut chars, 8, 2);
                        let value = e.to_digit(8)? * 8u32.pow(n as u32) + rest;
                        out.push(value as u8);
                    }
                    'x' => match digits(&mut chars, 16, 2) {
                        (_, 0) => out.push(b'x'),
                        (value, _) => out.push(value as u8),
                    },
                    'u' | 'U' => {
                        let (value, n) = digits(&mut chars, 16, if e == 'u' { 4 } else { 8 });
                        if n != if e == 'u' { 4 } else { 8 } {
                            return None;
                        }
                        push(&mut out, char::from_u32(value)?);
                    }
                    other => push(&mut out, other),
                }
            }
            other => push(&mut out, other),
        }
    }
    None
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Walk `sql` as PostgreSQL would, panicking on an unterminated constant or
/// identifier or on `;`, `--`, or `/*` outside them, and return the
/// constants it holds.
fn constants(sql: &str, standard: bool) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = sql;
    let mut prev: Option<char> = None;
    while let Some(c) = rest.chars().next() {
        let starts_token = !prev.is_some_and(is_ident_char);
        if c == '\'' || (starts_token && (rest.starts_with("E'") || rest.starts_with("e'"))) {
            let (value, after) = read_constant(rest, standard)
                .unwrap_or_else(|| panic!("unterminated constant in {sql:?}"));
            found.push(value);
            rest = after;
            prev = Some('\'');
            continue;
        }
        if c == '"' {
            let mut chars = rest[1..].char_indices().peekable();
            let end = loop {
                match chars.next() {
                    Some((i, '"')) if chars.peek().map(|&(_, n)| n) != Some('"') => break i,
                    Some((_, '"')) => {
                        chars.next();
                    }
                    Some(_) => {}
                    None => panic!("unterminated identifier in {sql:?}"),
                }
            };
            rest = &rest[end + 2..];
            prev = Some('"');
            continue;
        }
        assert!(c != ';', "; outside constants in {sql:?}");
        assert!(!rest.starts_with("--"), "-- outside constants in {sql:?}");
        assert!(!rest.starts_with("/*"), "/* outside constants in {sql:?}");
        prev = Some(c);
        rest = &rest[c.len_utf8()..];
    }
    found
}

fn check(sql: &str) {
    for standard in [true, false] {
        constants(sql, standard);
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(value) = std::str::from_utf8(data) else {
        return;
    };
    if value.contains('\0') {
        return;
    }

    let literal = string_literal(value);
    for standard in [true, false] {
        assert_eq!(
            read_constant(&literal, standard),
            Some((value.to_string(), "")),
            "{literal:?} with standard_conforming_strings {}",
            if standard { "on" } else { "off" }
        );
    }

    let Ok(json) = serde_json::to_string(value) else {
        return;
    };
    let yaml = format!(
        "title: values\nname: {json}\nlogsource: {{category: test}}\ndetection:\n  exact: {{A: {json}}}\n  contains: {{B|contains: {json}}}\n  cased: {{C|cased|startswith: {json}}}\n  keyword: [{json}]\n  condition: exact or contains or cased or keyword\n---\ntitle: regex\nname: regex\nlogsource: {{category: test}}\ndetection:\n  sel: {{D|re: {json}}}\n  condition: sel\n---\ntitle: ordered\ngenerate: true\ncorrelation:\n  type: temporal_ordered\n  rules: [{json}, regex]\n  group-by: [User]\n  timespan: 1h\n"
    );
    let Ok(collection) = rsigma_parser::parse_sigma_yaml(&yaml) else {
        return;
    };
    let backends = [
        PostgresBackend::new(),
        PostgresBackend::from_options(&HashMap::from([(
            "json_field".to_string(),
            "data".to_string(),
        )])),
    ];
    for backend in &backends {
        if let Ok(output) = rsigma_convert::convert_collection(backend, &collection, &[], "default")
        {
            for sql in output.queries.iter().flat_map(|r| &r.queries) {
                check(sql);
            }
        }
    }

    if let Some(rule) = collection.rules.first() {
        let mut rule = rule.clone();
        rule.title = value.to_string();
        let mut state = PipelineState::default();
        state.set_state(
            "query_expression_template".to_string(),
            serde_json::json!("SELECT E'{rule.title}' AS title FROM {table} WHERE {query}"),
        );
        if let Ok(queries) = backends[0].convert_rule(&rule, "default", &state) {
            let title = rsigma_parser::sanitize_single_line(value).into_owned();
            for standard in [true, false] {
                assert_eq!(
                    constants(&queries[0], standard).first(),
                    Some(&title),
                    "{:?}",
                    queries[0]
                );
            }
        }
    }
});
