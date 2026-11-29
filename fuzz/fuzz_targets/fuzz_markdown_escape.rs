#![no_main]

//! Fuzz the Markdown escaper behind the incident bundle, `rule doc`, and the
//! scorecard report: a value written as inline text parses back, with every
//! GitHub Flavored Markdown extension enabled, to one list item holding one
//! text run with the original text (line breaks read as spaces); as a code
//! span to one code span with that text; as a table cell to one cell with
//! that text; and as paragraphs to plain text lines with the original lines.
//!
//! The escaper is std-only and lives in the CLI binary crate, so it is
//! included here by source path (the `rsigma` crate has no library target).

use comrak::nodes::{AstNode, NodeValue};
use comrak::{Arena, Options, parse_document};
use libfuzzer_sys::fuzz_target;

#[path = "../../crates/rsigma-cli/src/output/markdown.rs"]
mod markdown;

fn options() -> Options<'static> {
    let mut options = Options::default();
    let ext = &mut options.extension;
    ext.strikethrough = true;
    ext.table = true;
    ext.autolink = true;
    ext.tasklist = true;
    ext.superscript = true;
    ext.footnotes = true;
    ext.inline_footnotes = true;
    ext.description_lists = true;
    ext.multiline_block_quotes = true;
    ext.math_dollars = true;
    ext.math_dollars_block = true;
    ext.math_latex = true;
    ext.math_code = true;
    ext.wikilinks_title_after_pipe = true;
    ext.wikilinks_title_before_pipe = true;
    ext.underline = true;
    ext.subscript = true;
    ext.spoiler = true;
    ext.greentext = true;
    ext.alerts = true;
    ext.ofm_callouts = true;
    ext.ofm_comments = true;
    ext.ofm_block_ids = true;
    ext.subtext = true;
    ext.highlight = true;
    ext.insert = true;
    ext.block_directive = true;
    ext.header_attributes = true;
    ext.inline_code_attributes = true;
    ext.link_attributes = true;
    ext.cjk_friendly_emphasis = true;
    options.parse.relaxed_autolinks = true;
    options
}

fn line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{0B}' | '\u{0C}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

fn shown(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            c if line_break(c) => ' ',
            '\0' => '\u{FFFD}',
            c => c,
        })
        .collect()
}

/// The only inline child of the only paragraph of the only item of the only
/// list in `root`.
fn item_inlines<'a>(root: &'a AstNode<'a>, markdown: &str) -> Vec<&'a AstNode<'a>> {
    assert_eq!(root.children().count(), 1, "{markdown:?}");
    let list = root.first_child().unwrap();
    assert!(matches!(list.data.borrow().value, NodeValue::List(_)), "{markdown:?}");
    assert_eq!(list.children().count(), 1, "{markdown:?}");
    let item = list.first_child().unwrap();
    assert_eq!(item.children().count(), 1, "{markdown:?}");
    let paragraph = item.first_child().unwrap();
    assert!(
        matches!(paragraph.data.borrow().value, NodeValue::Paragraph),
        "{markdown:?}"
    );
    paragraph.children().collect()
}

fn text_of<'a>(nodes: &[&'a AstNode<'a>], markdown: &str) -> String {
    let mut out = String::new();
    for node in nodes {
        match &node.data.borrow().value {
            NodeValue::Text(text) => out.push_str(text),
            // A lone pair of delimiters the reader leaves as written.
            NodeValue::EscapedTag(tag) => {
                let inner: Vec<_> = node.children().collect();
                out.push_str(tag);
                out.push_str(&text_of(&inner, markdown));
                out.push_str(tag);
            }
            other => panic!("unexpected {other:?} in {markdown:?}"),
        }
    }
    out
}

/// Append the plain text of `node`'s inline children to `line`, starting a
/// new entry in `lines` at each soft break.
fn collect_lines<'a>(
    node: &'a AstNode<'a>,
    line: &mut String,
    lines: &mut Vec<String>,
    markdown: &str,
) {
    for child in node.children() {
        match &child.data.borrow().value {
            NodeValue::Text(text) => line.push_str(text),
            NodeValue::SoftBreak => lines.push(std::mem::take(line)),
            // A lone pair of delimiters the reader leaves as written.
            NodeValue::EscapedTag(tag) => {
                line.push_str(tag);
                collect_lines(child, line, lines, markdown);
                line.push_str(tag);
            }
            other => panic!("unexpected {other:?} in {markdown:?}"),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let value = String::from_utf8_lossy(data);
    if value.is_empty() {
        assert!(markdown::inline(&value).is_empty());
        return;
    }
    let options = options();
    let expected = shown(&value);

    let markdown = format!("- {}\n", markdown::inline(&value));
    let arena = Arena::new();
    let root = parse_document(&arena, &markdown, &options);
    assert_eq!(text_of(&item_inlines(root, &markdown), &markdown), expected);

    let markdown = format!("- {}\n", markdown::code(&value));
    let arena = Arena::new();
    let root = parse_document(&arena, &markdown, &options);
    let inlines = item_inlines(root, &markdown);
    let code_span = match inlines.as_slice() {
        [only] => match &only.data.borrow().value {
            NodeValue::Code(code) => Some(code.literal.clone()),
            _ => None,
        },
        _ => None,
    };
    // A value a code span cannot hold is written as inline text instead.
    let shown_code = code_span.unwrap_or_else(|| text_of(&inlines, &markdown));
    assert_eq!(shown_code, expected, "{markdown:?}");

    let table = format!("| h |\n|---|\n| {} |\n", markdown::cell(&value));
    let arena = Arena::new();
    let root = parse_document(&arena, &table, &options);
    let body = root
        .first_child()
        .filter(|t| matches!(t.data.borrow().value, NodeValue::Table(_)))
        .and_then(|t| t.children().nth(1))
        .unwrap_or_else(|| panic!("expected a table with a body row: {table:?}"));
    assert_eq!(body.children().count(), 1, "{table:?}");
    let cell: Vec<_> = body.first_child().unwrap().children().collect();
    assert_eq!(text_of(&cell, &table), expected, "{table:?}");

    let paragraphs = markdown::text(&value);
    let arena = Arena::new();
    let root = parse_document(&arena, &paragraphs, &options);
    let mut lines = Vec::new();
    for block in root.children() {
        assert!(
            matches!(block.data.borrow().value, NodeValue::Paragraph),
            "{paragraphs:?}"
        );
        let mut line = String::new();
        collect_lines(block, &mut line, &mut lines, &paragraphs);
        lines.push(line);
    }
    let want: Vec<String> = value
        .replace("\r\n", "\n")
        .split(line_break)
        .filter(|line| !line.trim_matches([' ', '\t']).is_empty())
        .map(shown)
        .collect();
    assert_eq!(lines, want, "{paragraphs:?}");
});
