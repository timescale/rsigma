//! Fibratus rule-YAML envelope builder.
//!
//! Each Sigma rule produces one YAML document. The envelope wraps a
//! pre-rendered Fibratus filter expression in the metadata Fibratus
//! expects on disk (`name`, `id`, `version`, `description`, `labels`,
//! `condition`, `min-engine-version`, optional `action`).
//!
//! YAML is hand-rolled rather than routed through [`yaml_serde`] so the
//! emitter has full control over field ordering, block-scalar style for
//! long `condition:` and `description:` values, and golden-test
//! determinism. Fibratus rule files in the upstream library use a
//! consistent block style that hand-rolling reproduces exactly; the
//! generic YAML serializer would re-flow lines and break golden diffs.

use std::collections::BTreeMap;
use std::fmt::Write;

use rsigma_parser::{CorrelationRule, SigmaRule};

use super::config::FibratusConfig;
use super::shared::labels_from_tags;

/// Render one Sigma detection rule as a Fibratus YAML rule document.
///
/// `condition_expr` is the already-converted Fibratus filter expression
/// (the output of the `Backend::convert_condition` walk). The envelope
/// emits one top-level key per line and uses block-scalar indicators for
/// the multi-line `description` and `condition` fields so the output
/// matches upstream's hand-authored rule style.
pub fn render_rule_yaml(rule: &SigmaRule, condition_expr: &str, cfg: &FibratusConfig) -> String {
    render_envelope(
        &rule.title,
        rule.id.as_deref(),
        rule.description.as_deref(),
        &rule.tags,
        condition_expr,
        cfg,
    )
}

/// Render one Sigma correlation rule as a Fibratus YAML rule document.
///
/// The body of `condition_expr` is the already-built `sequence`/`maxspan`
/// DSL produced by [`super::correlation`]. The envelope shape is
/// identical to a detection rule (`name`/`id`/`version`/`description`/
/// `labels`/`condition`/`min-engine-version`/`action`); only the
/// condition body differs.
pub fn render_correlation_yaml(
    rule: &CorrelationRule,
    condition_expr: &str,
    cfg: &FibratusConfig,
) -> String {
    render_envelope(
        &rule.title,
        rule.id.as_deref(),
        rule.description.as_deref(),
        &rule.tags,
        condition_expr,
        cfg,
    )
}

/// Inner envelope builder shared by [`render_rule_yaml`] and
/// [`render_correlation_yaml`]. Hand-rolling rather than routing through
/// [`yaml_serde`] keeps field ordering, block-scalar style for long
/// `condition:` values, and folding behavior deterministic so golden
/// tests do not flap on serializer-internal whitespace changes.
fn render_envelope(
    title: &str,
    id: Option<&str>,
    description: Option<&str>,
    tags: &[String],
    condition_expr: &str,
    cfg: &FibratusConfig,
) -> String {
    let mut out = String::with_capacity(condition_expr.len() + 256);

    let _ = writeln!(out, "name: {}", yaml_inline_str(title));

    if let Some(id) = id
        && !id.is_empty()
    {
        let _ = writeln!(out, "id: {}", yaml_inline_str(id));
    }

    // `version` is a required top-level attribute; the Fibratus loader
    // rejects a rule that omits it. It is emitted regardless of
    // `emit_metadata` (a minimal envelope still has to load) and carries
    // the rule *content* version, distinct from `min-engine-version`.
    let _ = writeln!(out, "version: {}", yaml_inline_str(&cfg.rule_version));

    if cfg.emit_metadata {
        if let Some(desc) = description
            && !desc.is_empty()
        {
            if fits_block_scalar(desc) {
                out.push_str("description: |\n");
                for line in desc.lines() {
                    let _ = writeln!(out, "  {line}");
                }
            } else {
                let _ = writeln!(out, "description: {}", yaml_double_quoted(desc));
            }
        }

        let labels = labels_from_tags(tags);
        write_labels(&mut out, &labels);
    }

    write_condition(&mut out, condition_expr);

    let _ = writeln!(
        out,
        "min-engine-version: {}",
        yaml_inline_str(&cfg.min_engine_version)
    );

    if let Some(actions) = &cfg.action
        && !actions.is_empty()
    {
        out.push_str("action:\n");
        for a in actions {
            let _ = writeln!(out, "  - name: {}", yaml_inline_str(a));
        }
    }

    out
}

/// Render the `condition:` block.
///
/// Every condition uses the folded `>` block scalar, matching the
/// upstream Fibratus rules-library style (which writes `condition: >`
/// consistently, even for one-line conditions). A folded scalar reflows
/// single newlines into spaces, so the multi-line `sequence`/`maxspan`
/// DSL the correlation builder emits stays a single valid filter
/// expression after loading.
///
/// - Author-provided multi-line conditions keep their line breaks.
/// - Long single-line conditions are soft-wrapped on top-level
///   `and`/`or` boundaries.
/// - Short single-line conditions are emitted on one indented line.
/// - A condition a block scalar cannot carry (see [`fits_block_scalar`]),
///   such as one with a raw `\r` inside a string value, is written as a
///   double-quoted scalar instead.
fn write_condition(out: &mut String, expr: &str) {
    if !fits_block_scalar(expr) {
        let _ = writeln!(out, "condition: {}", yaml_double_quoted(expr));
        return;
    }
    out.push_str("condition: >\n");
    if expr.contains('\n') {
        for line in expr.lines() {
            let _ = writeln!(out, "  {line}");
        }
    } else if expr.len() > 100 {
        for line in soft_wrap(expr, 100) {
            let _ = writeln!(out, "  {line}");
        }
    } else {
        let _ = writeln!(out, "  {expr}");
    }
}

/// Wrap a Fibratus filter expression at `width` columns by breaking on
/// the outermost ` and `/` or ` boundaries. Preserves grouping
/// parentheses; if no top-level boolean separator fits, the expression
/// is emitted on a single line so the loader never sees a re-flowed
/// sub-expression.
fn soft_wrap(expr: &str, width: usize) -> Vec<String> {
    let pieces = split_top_level(expr);
    if pieces.len() == 1 {
        return vec![pieces.into_iter().next().unwrap()];
    }

    let mut lines = Vec::new();
    let mut current = String::new();
    for piece in pieces {
        if current.is_empty() {
            current = piece;
            continue;
        }
        if current.len() + 1 + piece.len() <= width {
            current.push(' ');
            current.push_str(&piece);
        } else {
            lines.push(std::mem::take(&mut current));
            current = piece;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Split an expression on its top-level ` and `/` or ` separators while
/// respecting parenthesis and single-quote-string nesting. The separator
/// tokens are kept attached to the right-hand side so a re-join with `' '`
/// reproduces the input verbatim.
fn split_top_level(expr: &str) -> Vec<String> {
    let bytes = expr.as_bytes();
    let mut pieces: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_str = true,
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth == 0 && (matches_keyword(bytes, i, b" and ") || matches_keyword(bytes, i, b" or "))
        {
            let piece = expr[start..i].trim_end().to_string();
            if !piece.is_empty() {
                pieces.push(piece);
            }
            start = i + 1;
            i += 1;
            continue;
        }
        i += 1;
    }
    let tail = expr[start..].trim().to_string();
    if !tail.is_empty() {
        pieces.push(tail);
    }
    pieces
}

fn matches_keyword(bytes: &[u8], i: usize, kw: &[u8]) -> bool {
    if i + kw.len() > bytes.len() {
        return false;
    }
    bytes[i..i + kw.len()].eq_ignore_ascii_case(kw)
}

fn write_labels(out: &mut String, labels: &BTreeMap<String, String>) {
    if labels.is_empty() {
        return;
    }
    out.push_str("labels:\n");
    for (k, v) in labels {
        rsigma_parser::push_yaml_key_value(out, "  ", &yaml_inline_str(k), &yaml_inline_str(v));
    }
}

/// Whether `c` stays on its line in any YAML scalar style: a printable
/// character that YAML loaders do not treat as a line break. Besides `\n`,
/// loaders built on libyaml (including `gopkg.in/yaml.v3`, which Fibratus
/// uses) break lines on `\r`, NEL (U+0085), U+2028, and U+2029.
fn is_yaml_printable(c: char) -> bool {
    matches!(c,
        '\t' | ' '..='~' | '\u{A0}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
        && !matches!(c, '\u{2028}' | '\u{2029}' | '\u{FEFF}')
}

/// Whether `text` can be written as a `|` or `>` block scalar with every
/// line indented by two spaces. A line break other than `\n` would end the
/// block and start a new key, and leading whitespace on the first line would
/// change the indentation the loader detects.
fn fits_block_scalar(text: &str) -> bool {
    text.chars().all(|c| c == '\n' || is_yaml_printable(c))
        && !text.trim_start_matches('\n').starts_with([' ', '\t'])
}

/// Write `s` as a double-quoted YAML scalar, escaping every character that
/// is not printable so the value stays on one line.
fn yaml_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_yaml_printable(c) => out.push(c),
            c => {
                let _ = write!(out, "\\U{:08X}", u32::from(c));
            }
        }
    }
    out.push('"');
    out
}

/// Quote a value for a YAML inline scalar.
///
/// Strings that look like YAML reserved tokens (`true`, `false`, `null`,
/// numeric literals) and strings containing characters that would break
/// flow syntax (`:`, `#`, leading `-`, leading whitespace) are wrapped in
/// single quotes with internal single quotes doubled. Strings with a line
/// break or another non-printable character are double-quoted with escapes.
/// Other strings are emitted bare so the result reads naturally.
fn yaml_inline_str(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if !s.chars().all(is_yaml_printable) {
        return yaml_double_quoted(s);
    }
    if needs_yaml_quoting(s) {
        format!("'{}'", s.replace('\'', "''"))
    } else {
        s.to_string()
    }
}

fn needs_yaml_quoting(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "~"
    ) {
        return true;
    }
    if s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
        return true;
    }
    // Other YAML-typed spellings, such as `0x1F` or `.inf`.
    if !matches!(yaml_serde::from_str::<yaml_serde::Value>(s), Ok(yaml_serde::Value::String(ref v)) if v == s)
    {
        return true;
    }
    let first = s.chars().next().unwrap();
    if matches!(
        first,
        '-' | '?'
            | ':'
            | ','
            | '['
            | ']'
            | '{'
            | '}'
            | '#'
            | '&'
            | '*'
            | '!'
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
            | '@'
            | '`'
    ) || first.is_whitespace()
        || s.ends_with(char::is_whitespace)
    {
        return true;
    }
    // Strings containing internal quotes, colons, sharps, or tabs confuse
    // YAML flow scalars. Force quoting in those cases so the loader sees the
    // literal value verbatim.
    s.contains(':') || s.contains(" #") || s.contains('\t') || s.contains('\'') || s.contains('"')
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_parser::parse_sigma_yaml;

    fn rule(yaml: &str) -> SigmaRule {
        parse_sigma_yaml(yaml)
            .unwrap()
            .rules
            .into_iter()
            .next()
            .unwrap()
    }

    fn cfg() -> FibratusConfig {
        FibratusConfig::default()
    }

    #[test]
    fn render_minimal_rule() {
        let r = rule(
            r#"
title: Test Rule
id: 12345678-1234-1234-1234-1234567890ab
logsource:
  category: test
detection:
  selection:
    ps.name: cmd.exe
  condition: selection
"#,
        );
        let out = render_rule_yaml(&r, "ps.name = 'cmd.exe'", &cfg());
        let expected = "\
name: Test Rule
id: 12345678-1234-1234-1234-1234567890ab
version: 1.0.0
condition: >
  ps.name = 'cmd.exe'
min-engine-version: 3.0.0
";
        assert_eq!(out, expected);
    }

    #[test]
    fn render_rule_with_description_and_labels() {
        let r = rule(
            r#"
title: Test
id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
description: |
  First line.
  Second line.
tags:
  - attack.defense_evasion
  - attack.t1055
logsource:
  category: test
detection:
  selection:
    ps.name: rundll32.exe
  condition: selection
"#,
        );
        let out = render_rule_yaml(&r, "ps.name = 'rundll32.exe'", &cfg());
        assert!(out.contains("description: |\n  First line.\n  Second line.\n"));
        assert!(out.contains("tactic.id: TA0005"));
        assert!(out.contains("technique.id: T1055"));
        assert!(out.contains("condition: >\n  ps.name = 'rundll32.exe'\n"));
        assert!(out.contains("min-engine-version: 3.0.0"));
    }

    #[test]
    fn render_rule_with_action() {
        let r = rule(
            r#"
title: Drop me
logsource:
  category: test
detection:
  selection:
    ps.name: malware.exe
  condition: selection
"#,
        );
        let mut c = cfg();
        c.action = Some(vec!["kill".to_string(), "isolate".to_string()]);
        let out = render_rule_yaml(&r, "ps.name = 'malware.exe'", &c);
        assert!(out.ends_with("action:\n  - name: kill\n  - name: isolate\n"));
    }

    #[test]
    fn long_condition_uses_folded_block_with_soft_wrap() {
        let r = rule(
            r#"
title: Long
logsource:
  category: test
detection:
  s:
    ps.name: a
  condition: s
"#,
        );
        let long = "spawn_process and ps.exe icontains 'cmd.exe' and ps.cmdline icontains 'powershell.exe' and ps.parent.exe icontains 'explorer.exe'";
        let out = render_rule_yaml(&r, long, &cfg());
        assert!(out.contains("condition: >\n"));
        // Should be split across multiple lines.
        let condition_block: Vec<&str> = out
            .lines()
            .skip_while(|l| !l.starts_with("condition:"))
            .skip(1)
            .take_while(|l| l.starts_with("  "))
            .collect();
        assert!(
            condition_block.len() >= 2,
            "expected wrapped lines, got: {condition_block:?}"
        );
    }

    #[test]
    fn yaml_inline_str_quotes_reserved_words() {
        assert_eq!(yaml_inline_str("true"), "'true'");
        assert_eq!(yaml_inline_str("False"), "'False'");
        assert_eq!(yaml_inline_str("null"), "'null'");
        assert_eq!(yaml_inline_str("42"), "'42'");
    }

    #[test]
    fn yaml_inline_str_quotes_colon_and_leading_dash() {
        assert_eq!(yaml_inline_str("a: b"), "'a: b'");
        assert_eq!(yaml_inline_str("- hi"), "'- hi'");
        assert_eq!(yaml_inline_str("Tom's"), "'Tom''s'");
    }

    #[test]
    fn metadata_with_yaml_syntax_reads_back_exactly() {
        for text in [
            "trailing ",
            "trailing\t",
            " leading",
            "a #b",
            "a: b",
            "#a",
            "[a]",
            "{a}",
            "a,b",
            "---",
            "...",
            "- a",
            "'q'",
            "\"q\"",
            "|",
            ">",
            "&a",
            "*a",
            "!a",
            "%a",
            "@a",
            "~",
            "true",
            "1.5",
            "0x1F",
        ] {
            let mut r = rule(
                "title: T\nlogsource:\n  category: test\ndetection:\n  s:\n    ps.name: x\n  condition: s\n",
            );
            r.title = text.to_string();
            r.id = Some(text.to_string());
            r.tags = vec![text.to_string()];
            let out = render_rule_yaml(&r, "ps.name = 'x'", &cfg());
            let doc = load(&out);
            assert_eq!(doc["name"].as_str(), Some(text), "{out}");
            assert_eq!(doc["id"].as_str(), Some(text), "{out}");
            let labels = doc["labels"].as_mapping().unwrap();
            assert_eq!(
                labels[format!("tag.{text}").as_str()].as_str(),
                Some(text),
                "{out}"
            );
        }
    }

    #[test]
    fn long_tag_label_reads_back_exactly() {
        let mut r = rule(
            "title: T\nlogsource:\n  category: test\ndetection:\n  s:\n    ps.name: x\n  condition: s\n",
        );
        let tag = "t".repeat(1500);
        r.tags = vec![tag.clone()];
        let out = render_rule_yaml(&r, "ps.name = 'x'", &cfg());
        let doc = load(&out);
        let labels = doc["labels"].as_mapping().unwrap();
        assert_eq!(
            labels[format!("tag.{tag}").as_str()].as_str(),
            Some(tag.as_str()),
            "{out}"
        );
    }

    #[test]
    fn yaml_inline_str_leaves_normal_strings_bare() {
        assert_eq!(yaml_inline_str("Hello world"), "Hello world");
        assert_eq!(yaml_inline_str("kill"), "kill");
    }

    #[test]
    fn emit_metadata_off_skips_description_and_labels() {
        let r = rule(
            r#"
title: Test
description: ignore me
tags:
  - attack.execution
logsource:
  category: test
detection:
  selection:
    ps.name: x
  condition: selection
"#,
        );
        let mut c = cfg();
        c.emit_metadata = false;
        let out = render_rule_yaml(&r, "ps.name = 'x'", &c);
        assert!(!out.contains("description:"));
        assert!(!out.contains("labels:"));
        assert!(!out.contains("tactic.id"));
        // The required `version` is emitted even in the minimal envelope.
        assert!(out.contains("version: 1.0.0\n"));
    }

    fn load(out: &str) -> yaml_serde::Mapping {
        yaml_serde::from_str(out).unwrap_or_else(|e| panic!("invalid YAML ({e}):\n{out}"))
    }

    const LINE_BREAKS: [&str; 5] = ["\n", "\r", "\u{85}", "\u{2028}", "\u{2029}"];

    #[test]
    fn line_breaks_in_metadata_cannot_add_keys() {
        for br in LINE_BREAKS {
            let payload = format!("Detects cmd.{br}action:{br}  - name: kill{br}#");
            let mut r = rule(
                "title: T\nlogsource:\n  category: test\ndetection:\n  s:\n    ps.name: x\n  condition: s\n",
            );
            r.title = payload.clone();
            r.id = Some(payload.clone());
            r.description = Some(payload.clone());
            r.tags = vec![payload.clone()];
            let out = render_rule_yaml(&r, "ps.name = 'x'", &cfg());
            let doc = load(&out);
            assert!(!doc.contains_key("action"), "{br:?} added a key:\n{out}");
            assert_eq!(doc["name"].as_str(), Some(payload.as_str()));
            assert_eq!(doc["id"].as_str(), Some(payload.as_str()));
            let labels = doc["labels"].as_mapping().unwrap();
            assert_eq!(
                labels[format!("tag.{payload}").as_str()].as_str(),
                Some(payload.as_str())
            );
            if br == "\n" {
                assert!(out.contains("description: |\n"), "{out}");
            } else {
                assert_eq!(doc["description"].as_str(), Some(payload.as_str()));
            }
        }
    }

    #[test]
    fn line_breaks_in_condition_stay_in_the_condition() {
        let r = rule(
            "title: T\nlogsource:\n  category: test\ndetection:\n  s:\n    ps.name: x\n  condition: s\n",
        );
        for br in &LINE_BREAKS[1..] {
            let expr = format!("ps.name ~= 'x{br}action:{br}  - name: kill{br}#'");
            let out = render_rule_yaml(&r, &expr, &cfg());
            let doc = load(&out);
            assert!(!doc.contains_key("action"), "{br:?} added a key:\n{out}");
            assert_eq!(doc["condition"].as_str(), Some(expr.as_str()));
        }
    }

    #[test]
    fn leading_whitespace_falls_back_to_double_quotes() {
        let r = rule(
            "title: T\nlogsource:\n  category: test\ndetection:\n  s:\n    ps.name: x\n  condition: s\n",
        );
        let expr = "    ps.name\naction:\n  - name: kill";
        let out = render_rule_yaml(&r, expr, &cfg());
        let doc = load(&out);
        assert!(!doc.contains_key("action"), "{out}");
        assert_eq!(doc["condition"].as_str(), Some(expr));
    }

    #[test]
    fn yaml_double_quoted_escapes_non_printable_characters() {
        assert_eq!(
            yaml_double_quoted("a\"b\\c\n\r\t\u{85}\u{2028}\u{7f}"),
            r#""a\"b\\c\n\r\t\U00000085\U00002028\U0000007F""#
        );
    }

    #[test]
    fn render_rule_emits_configured_version() {
        let r = rule(
            r#"
title: Versioned
id: 11111111-2222-3333-4444-555555555555
logsource:
  category: test
detection:
  selection:
    ps.name: x
  condition: selection
"#,
        );
        let mut c = cfg();
        c.rule_version = "2.3.1".to_string();
        let out = render_rule_yaml(&r, "ps.name = 'x'", &c);
        // `version` follows `id` and precedes the condition body.
        assert!(
            out.contains("id: 11111111-2222-3333-4444-555555555555\nversion: 2.3.1\n"),
            "got: {out}",
        );
    }
}
