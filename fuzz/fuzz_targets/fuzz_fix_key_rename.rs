#![no_main]

//! Fuzz `rule lint --fix` key renames across YAML scalar styles: a field key
//! written plain, single-quoted, double-quoted with escapes, or as an
//! explicit `? ` key with the redundant `|all` modifier must be fixed exactly
//! once, and the fixed rule must read back with the same field name.
//!
//! The first byte selects the style; the rest is the field name.

use libfuzzer_sys::fuzz_target;
use rsigma_parser::ast::Detection;
use rsigma_parser::{LintWarning, apply_fixes_to_source, lint_yaml_str, parse_sigma_yaml};

fn double_quoted(key: &str) -> String {
    let mut out = String::from("\"");
    for c in key.chars() {
        if c.is_ascii_alphanumeric() || c == ' ' {
            out.push(c);
        } else if (c as u32) <= 0xFFFF {
            out.push_str(&format!("\\u{:04X}", c as u32));
        } else {
            out.push_str(&format!("\\U{:08X}", c as u32));
        }
    }
    out.push('"');
    out
}

fn single_quoted(key: &str) -> Option<String> {
    if key.chars().any(|c| c.is_control() || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{FEFF}')) {
        return None;
    }
    Some(format!("'{}'", key.replace('\'', "''")))
}

/// The field names of the rule's only selection, or `None` when the source
/// is not one parse-clean rule with one field item.
fn field_names(source: &str) -> Option<Vec<(String, usize)>> {
    let collection = parse_sigma_yaml(source).ok()?;
    if collection.has_errors() || collection.rules.len() != 1 {
        return None;
    }
    let Some(Detection::AllOf(items)) = collection.rules[0].detection.named.get("sel") else {
        return None;
    };
    Some(
        items
            .iter()
            .map(|item| {
                (
                    item.field.name.clone().unwrap_or_default(),
                    item.field.modifiers.len(),
                )
            })
            .collect(),
    )
}

fuzz_target!(|data: &[u8]| {
    let Some((&style, rest)) = data.split_first() else {
        return;
    };
    let Ok(name) = std::str::from_utf8(rest) else {
        return;
    };
    if name.is_empty() || name.contains('|') || name.len() > 256 {
        return;
    }
    let key = format!("{name}|all");
    let written = match style % 4 {
        0 => rsigma_parser::quote_yaml_string(&key),
        1 => match single_quoted(&key) {
            Some(written) => written,
            None => return,
        },
        2 => double_quoted(&key),
        _ => format!("? {}\n        ", double_quoted(&key)),
    };
    let source = format!(
        "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        {written}: v\n    condition: sel\n"
    );
    let Some(before) = field_names(&source) else {
        return;
    };
    if before != [(name.to_string(), 1)] {
        return;
    }
    let warnings = lint_yaml_str(&source);
    let fixable: Vec<&LintWarning> = warnings.iter().filter(|w| w.fix.is_some()).collect();
    if fixable.is_empty() {
        return;
    }
    let outcome = apply_fixes_to_source(&source, &fixable);
    assert!(outcome.applied >= 1, "{source}\n{:?}", outcome);
    assert_eq!(
        field_names(&outcome.fixed_source),
        Some(vec![(name.to_string(), 0)]),
        "{source}\n=>\n{}",
        outcome.fixed_source
    );
});
