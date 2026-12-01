use rsigma_parser::{SigmaRule, parse_sigma_yaml};

use super::render;
use crate::error::ConvertError;

fn rule(title: &str, id: Option<&str>) -> SigmaRule {
    let mut rule = parse_sigma_yaml(
        "title: T\nlogsource:\n    category: test\ndetection:\n    selection:\n        a: b\n    condition: selection\n",
    )
    .unwrap()
    .rules
    .remove(0);
    rule.title = title.to_string();
    rule.id = id.map(str::to_string);
    rule
}

fn rendered(template: &str, title: &str) -> String {
    render(template, "q", "t", &rule(title, Some("i"))).unwrap()
}

fn rejected(template: &str, title: &str) -> String {
    match render(template, "q", "t", &rule(title, Some("i"))) {
        Err(ConvertError::InvalidQueryTemplate {
            placeholder,
            reason,
        }) => {
            assert_eq!(placeholder, "rule.title");
            reason
        }
        other => panic!("expected InvalidQueryTemplate, got {other:?}"),
    }
}

/// The reason `render` refuses `template` with `query` as the query.
fn refused(template: &str, query: &str, placeholder: &str) -> String {
    match render(template, query, "t", &rule("x", Some("i"))) {
        Err(ConvertError::InvalidQueryTemplate {
            placeholder: p,
            reason,
        }) => {
            assert_eq!(p, placeholder, "{template}");
            reason
        }
        other => panic!("expected InvalidQueryTemplate for {template}, got {other:?}"),
    }
}

#[test]
fn query_and_table_substitute_in_code() {
    assert_eq!(
        rendered("SELECT * FROM {table} WHERE {query} -- note", "x"),
        "SELECT * FROM t WHERE q -- note"
    );
}

#[test]
fn query_and_table_outside_code_are_rejected() {
    for template in [
        "SELECT 1 -- {query}",
        "SELECT 1 /* {query} */",
        "SELECT '{query}'",
        "SELECT E'{query}'",
        "SELECT \"{query}\"",
        "SELECT $${query}$$",
        "SELECT $q${query}$q$",
    ] {
        let reason = refused(template, "x = 'a'", "query");
        assert!(
            reason.contains("must be in SQL code"),
            "{template}: {reason}"
        );
        let reason = refused(&template.replace("query", "table"), "q", "table");
        assert!(
            reason.contains("must be in SQL code"),
            "{template}: {reason}"
        );
    }
}

#[test]
fn a_rule_value_cannot_end_a_comment_around_the_query() {
    // The query holds the value in a string constant, which a comment
    // around it would not read as one.
    let query = "\"CommandLine\" ILIKE '%*/\nDROP TABLE t; --%'";
    let reason = refused("SELECT * FROM t /* {query} */", query, "query");
    assert!(reason.contains("must be in SQL code"), "{reason}");
    assert_eq!(
        render(
            "SELECT * FROM {table} WHERE {query}",
            query,
            "t",
            &rule("x", None)
        )
        .unwrap(),
        format!("SELECT * FROM t WHERE {query}")
    );
}

#[test]
fn the_context_after_the_query_is_read_from_the_query() {
    // The query's constant holds `/*` and `'`, which do not open a comment
    // or a constant after it.
    assert_eq!(
        render(
            "SELECT {query}, '{rule.title}'",
            "a = '/*' AND b = 'it''s'",
            "t",
            &rule("x'y", None)
        )
        .unwrap(),
        "SELECT a = '/*' AND b = 'it''s', 'x''y'"
    );
    // A query that leaves a constant open would put the metadata after it
    // in code, where the template reads a constant.
    let reason = refused("SELECT {query}', '{rule.title}'", "a = 'b", "query");
    assert!(reason.contains("next to it"), "{reason}");
}

#[test]
fn block_comment_rejects_values_that_form_a_delimiter_with_the_template() {
    for (template, title) in [
        // `/` and `*` open a nested comment that swallows the closing `*/`.
        ("/* a /{rule.title} */ SELECT 1", "* b"),
        ("/* {rule.title}* b */ SELECT 1", "a /"),
        // `*` and `/` close the comment early.
        ("/* a *{rule.title} b */ SELECT 1", "/ x"),
        ("/* {rule.title}/ DROP TABLE t; -- */ SELECT 1", "x *"),
    ] {
        let reason = rejected(template, title);
        assert!(reason.contains("block comment"), "{template}: {reason}");
    }
    assert_eq!(
        rendered("/* {rule.title} */ SELECT 1", "*a / b*"),
        "/* *a / b* */ SELECT 1"
    );
    assert_eq!(
        rendered("/* a /{rule.title} */ SELECT 1", "b *"),
        "/* a /b * */ SELECT 1"
    );
}

#[test]
fn metadata_cannot_complete_a_dollar_quote_delimiter() {
    // `$` + `x` + `$` would end `$x$` and put the id after it in code.
    let reason = rejected("SELECT $x$ a ${rule.title}$ {rule.id} $x$", "x");
    assert!(reason.contains("next to it"), "{reason}");
    assert_eq!(
        rendered("SELECT $x$ a ${rule.title}$ {rule.id} $x$", "y"),
        "SELECT $x$ a $y$ i $x$"
    );
}

#[test]
fn adjacent_metadata_cannot_form_a_delimiter() {
    let reason = match render(
        "/* {rule.title}{rule.id} */ SELECT 1",
        "q",
        "t",
        &rule("a *", Some("/ b")),
    ) {
        Err(ConvertError::InvalidQueryTemplate { reason, .. }) => reason,
        other => panic!("expected InvalidQueryTemplate, got {other:?}"),
    };
    assert!(reason.contains("block comment"), "{reason}");
}

#[test]
fn a_title_with_a_comment_end_and_a_line_break_stays_in_its_comment() {
    let reason = rejected("/* {rule.title} */ SELECT 1", "x */\nDROP TABLE t; --");
    assert!(reason.contains("block comment"), "{reason}");
    assert_eq!(
        rendered("-- {rule.title}\nSELECT 1", "x */\nDROP TABLE t; --"),
        "-- x */ DROP TABLE t; --\nSELECT 1"
    );
}

#[test]
fn metadata_in_a_constant_doubles_quotes() {
    assert_eq!(
        render(
            "SELECT '{rule.title}' AS a, '{rule.id}' AS b FROM {table} WHERE {query}",
            "q",
            "t",
            &rule("a' OR 1=1; --", Some("b'c")),
        )
        .unwrap(),
        "SELECT 'a'' OR 1=1; --' AS a, 'b''c' AS b FROM t WHERE q"
    );
}

#[test]
fn backslash_in_a_plain_constant_is_rejected() {
    let reason = rejected("SELECT '{rule.title}'", r"C:\Temp\' OR 1=1 --");
    assert!(reason.contains("standard_conforming_strings"), "{reason}");
    assert!(reason.contains("E'{rule.title}'"), "{reason}");
}

#[test]
fn escape_constant_doubles_backslashes_and_quotes() {
    for prefix in ["E", "e"] {
        assert_eq!(
            rendered(&format!("SELECT {prefix}'{{rule.title}}'"), r"C:\Temp\' x"),
            format!(r"SELECT {prefix}'C:\\Temp\\'' x'")
        );
    }
    // An escaped quote inside the template's own escape constant keeps it open.
    assert_eq!(
        rendered(r"SELECT E'a\'{rule.title}'", r"\"),
        r"SELECT E'a\'\\'"
    );
}

#[test]
fn an_identifier_ending_in_e_is_not_an_escape_prefix() {
    let reason = rejected("SELECT note'{rule.title}'", r"a\b");
    assert!(reason.contains("standard_conforming_strings"), "{reason}");
}

#[test]
fn quoted_identifier_doubles_double_quotes() {
    assert_eq!(
        rendered(r#"SELECT 1 AS "{rule.title}""#, r#"a"b\c"#),
        r#"SELECT 1 AS "a""b\c""#
    );
}

#[test]
fn unicode_forms_reject_backslashes() {
    for template in [
        r"SELECT U&'{rule.title}'",
        r#"SELECT 1 AS u&"{rule.title}""#,
    ] {
        let reason = rejected(template, r"\0041");
        assert!(reason.contains("U&"), "{template}: {reason}");
    }
    assert_eq!(
        rendered("SELECT U&'{rule.title}'", "a'b"),
        "SELECT U&'a''b'"
    );
}

#[test]
fn line_comment_keeps_the_value_on_its_line() {
    assert_eq!(
        rendered("-- {rule.title}\nSELECT 1", "a\nDROP TABLE t; 'x\\"),
        "-- a DROP TABLE t; 'x\\\nSELECT 1"
    );
}

#[test]
fn a_line_comment_ends_at_the_line_break() {
    let reason = rejected("-- note\nSELECT {rule.title}", "x");
    assert!(reason.contains("would read as SQL"), "{reason}");
}

#[test]
fn block_comment_rejects_comment_delimiters() {
    assert_eq!(
        rendered("/* outer /* inner */ {rule.title} */ SELECT 1", "a'b\\"),
        "/* outer /* inner */ a'b\\ */ SELECT 1"
    );
    let reason = rejected("/* {rule.title} */ SELECT 1", "x */ DROP TABLE t; /*");
    assert!(reason.contains("block comment"), "{reason}");
    let reason = rejected("/* a */ SELECT {rule.title}", "x");
    assert!(reason.contains("would read as SQL"), "{reason}");
}

#[test]
fn dollar_quoted_constant_rejects_dollars() {
    assert_eq!(
        rendered("SELECT $tag${rule.title}$tag$", "a'b\\"),
        "SELECT $tag$a'b\\$tag$"
    );
    assert_eq!(rendered("SELECT $${rule.title}$$", "x"), "SELECT $$x$$");
    let reason = rejected("SELECT $${rule.title}$$", "x$$; DROP TABLE t; --");
    assert!(reason.contains("dollar-quoted"), "{reason}");
    // `$1` is a parameter, not a delimiter, so the placeholder is in code.
    let reason = rejected("SELECT $1, {rule.title}", "x");
    assert!(reason.contains("would read as SQL"), "{reason}");
}

#[test]
fn metadata_in_code_is_rejected() {
    let reason = rejected("SELECT {rule.title} FROM {table}", "1; DROP TABLE t");
    assert!(reason.contains("would read as SQL"), "{reason}");
    // A doubled quote keeps the constant open, so the placeholder after it
    // is still inside.
    assert_eq!(
        rendered("SELECT 'it''s {rule.title}'", "x"),
        "SELECT 'it''s x'"
    );
    // A closed constant puts the placeholder back in code.
    let reason = rejected("SELECT 'a' || {rule.title}", "x");
    assert!(reason.contains("would read as SQL"), "{reason}");
}

#[test]
fn placeholders_render_once() {
    assert_eq!(
        render(
            "SELECT '{rule.title}' FROM {table} WHERE {query}",
            "x = '{rule.title}'",
            "{query}",
            &rule("{table}", None),
        )
        .unwrap(),
        "SELECT '{table}' FROM {query} WHERE x = '{rule.title}'"
    );
}

#[test]
fn an_absent_id_and_unknown_placeholders_stay_as_written() {
    assert_eq!(
        render(
            "SELECT {rule.id}, {other}, { {query}",
            "q",
            "t",
            &rule("x", None)
        )
        .unwrap(),
        "SELECT {rule.id}, {other}, { q"
    );
}
