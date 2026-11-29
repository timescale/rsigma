//! Escaping for values written into a Markdown report.
//!
//! Every value is rendered so a CommonMark or GitHub Flavored Markdown reader
//! shows it as literal text: no emphasis, links, images, autolinks, HTML,
//! headings, lists, tables, or code it did not ask for. The module uses only
//! `std`, so the fuzz targets include it by path.

use std::fmt::Write as _;

/// True for the characters written as a line break in a report: a value is
/// kept on one line, so these become spaces.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{0B}' | '\u{0C}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// True for the characters written as a numeric character reference so the
/// report never carries them raw: the other controls and the bidirectional
/// formatting controls.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Whether the ASCII punctuation character at byte `i` of `bytes` can form
/// markup.
///
/// `,`, `;`, `/`, `?`, and `(` never do (brackets are always written as
/// references, so a parenthesis cannot close a link). `.` does in a run
/// (`...`), after `www` (an autolink), and after leading digits (an ordered
/// list marker), as `)` does after leading digits. `-` does in a run (`--`)
/// and at the start (a list marker or rule). `:` does at the start (a
/// definition) and anywhere a word follows it (a URL scheme or an emoji
/// shortcode). Everything else always may. Every character tested is ASCII,
/// so neighbouring bytes stand for neighbouring characters.
fn is_markup(bytes: &[u8], i: usize, leading_digits: usize) -> bool {
    let prev = i.checked_sub(1).map(|p| bytes[p]);
    let next = bytes.get(i + 1).copied();
    let after_leading_digits = i > 0 && i == leading_digits;
    match bytes[i] {
        b',' | b';' | b'/' | b'?' | b'(' => false,
        b')' => after_leading_digits,
        b'.' => {
            prev == Some(b'.')
                || next == Some(b'.')
                || after_leading_digits
                || (i >= 3 && bytes[i - 3..i].eq_ignore_ascii_case(b"www"))
        }
        b'-' => i == 0 || prev == Some(b'-') || next == Some(b'-'),
        b':' => i == 0 || next.is_some_and(|b| b != b' '),
        _ => true,
    }
}

/// Escape `value` as inline Markdown text.
///
/// Line breaks become spaces. ASCII punctuation that can form markup (see
/// [`is_markup`]) is backslash-escaped, except `<`, `>`, `&`, brackets, and a
/// list-marker `)`, which become character references (a backslash before a
/// bracket opens math in some readers). Other control and
/// bidirectional characters become numeric character references, and spaces at
/// either end are written as references so a reader does not trim them. NUL,
/// which Markdown reads as U+FFFD, is written as U+FFFD.
pub(crate) fn inline(value: &str) -> String {
    let blank = |c: char| c == ' ' || is_line_break(c);
    let bytes = value.as_bytes();
    let start = value.find(|c| !blank(c)).unwrap_or(value.len());
    let end = value
        .char_indices()
        .rev()
        .find(|(_, c)| !blank(*c))
        .map_or(start, |(i, c)| i + c.len_utf8());
    let leading_digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    let mut out = String::with_capacity(value.len() + value.len() / 4);
    // Characters written as they are are copied a run at a time.
    let mut copied = 0;
    let mut next = 0;
    while next < bytes.len() {
        let i = next;
        if bytes[i].is_ascii_alphanumeric() {
            next += 1;
            continue;
        }
        let Some(c) = value[i..].chars().next() else {
            break;
        };
        next += c.len_utf8();
        let mut escape = |out: &mut String, replacement: &dyn Fn(&mut String)| {
            out.push_str(&value[copied..i]);
            replacement(out);
            copied = i + c.len_utf8();
        };
        match c {
            ' ' if i >= start && i < end => {}
            c if blank(c) => {
                let edge = i < start || i >= end;
                escape(&mut out, &|out| {
                    out.push_str(if edge { "&#x20;" } else { " " });
                });
            }
            '<' => escape(&mut out, &|out| out.push_str("&lt;")),
            '>' => escape(&mut out, &|out| out.push_str("&gt;")),
            '&' => escape(&mut out, &|out| out.push_str("&amp;")),
            // `\[` opens LaTeX math in some readers.
            '[' => escape(&mut out, &|out| out.push_str("&#91;")),
            ']' => escape(&mut out, &|out| out.push_str("&#93;")),
            ')' if is_markup(bytes, i, leading_digits) => {
                escape(&mut out, &|out| out.push_str("&#41;"));
            }
            '\0' => escape(&mut out, &|out| out.push('\u{FFFD}')),
            c if c.is_ascii_punctuation() && is_markup(bytes, i, leading_digits) => {
                escape(&mut out, &|out| {
                    out.push('\\');
                    out.push(c);
                });
            }
            c if is_hidden(c) => escape(&mut out, &|out| {
                let _ = write!(out, "&#x{:X};", c as u32);
            }),
            _ => {}
        }
    }
    out.push_str(&value[copied..]);
    out
}

/// The longest code-span fence written. CommonMark readers cap the backtick
/// runs they match (cmark at 80), so a longer fence would not open a span.
const MAX_FENCE: usize = 32;

/// Render `value` as an inline code span.
///
/// The fence is one backtick longer than the longest run of backticks in the
/// value, and the value is padded with a space on each side when a reader
/// would otherwise merge it with the fence or trim its own spaces. Line breaks
/// become spaces, as a reader shows them in a code span. A value that is empty,
/// carries other control characters, or would need a fence longer than
/// [`MAX_FENCE`] (readers stop matching long fences) cannot be shown literally
/// in a code span, so it is written as [`inline`] text instead.
pub(crate) fn code(value: &str) -> String {
    let printable_ascii = value.bytes().all(|b| (0x20..0x7f).contains(&b));
    let value: std::borrow::Cow<'_, str> = if !printable_ascii && value.contains(is_line_break) {
        value
            .chars()
            .map(|c| if is_line_break(c) { ' ' } else { c })
            .collect::<String>()
            .into()
    } else {
        value.into()
    };
    if value.is_empty() || (!printable_ascii && value.contains(is_hidden)) {
        return inline(&value);
    }
    let mut longest = 0;
    let mut run = 0;
    for &b in value.as_bytes() {
        if b == b'`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    if longest >= MAX_FENCE {
        return inline(&value);
    }
    let all_spaces = value.bytes().all(|b| b == b' ');
    let pad = value.starts_with('`')
        || value.ends_with('`')
        || (!all_spaces && value.starts_with(' ') && value.ends_with(' '));
    let mut out = String::with_capacity(value.len() + 2 * (longest + 2));
    for _ in 0..=longest {
        out.push('`');
    }
    if pad {
        out.push(' ');
    }
    out.push_str(&value);
    if pad {
        out.push(' ');
    }
    for _ in 0..=longest {
        out.push('`');
    }
    out
}

/// Escape a multi-line `value` as Markdown paragraphs.
///
/// Each line is escaped with [`inline`], so no line can start a block of its
/// own; consecutive lines stay in one paragraph and a blank line separates
/// paragraphs.
pub(crate) fn text(value: &str) -> String {
    let mut paragraphs: Vec<Vec<String>> = vec![Vec::new()];
    let normalized = value.replace("\r\n", "\n");
    for line in normalized.split(is_line_break) {
        if line.trim_matches([' ', '\t']).is_empty() {
            if paragraphs.last().is_some_and(|p| !p.is_empty()) {
                paragraphs.push(Vec::new());
            }
        } else if let Some(paragraph) = paragraphs.last_mut() {
            paragraph.push(inline(line));
        }
    }
    paragraphs
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| p.join("\n"))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use comrak::nodes::{AstNode, NodeValue};
    use comrak::{Arena, Options, parse_document};

    /// A reader with every extension that adds inline or block syntax.
    pub(super) fn options() -> Options<'static> {
        let mut options = Options::default();
        let ext = &mut options.extension;
        ext.strikethrough = true;
        ext.table = true;
        ext.autolink = true;
        ext.tasklist = true;
        ext.superscript = true;
        ext.footnotes = true;
        ext.description_lists = true;
        ext.multiline_block_quotes = true;
        ext.math_dollars = true;
        ext.math_code = true;
        ext.wikilinks_title_after_pipe = true;
        ext.underline = true;
        ext.subscript = true;
        ext.spoiler = true;
        ext.greentext = true;
        ext.alerts = true;
        ext.highlight = true;
        ext.inline_footnotes = true;
        ext.math_dollars_block = true;
        ext.math_latex = true;
        ext.wikilinks_title_before_pipe = true;
        ext.ofm_callouts = true;
        ext.ofm_comments = true;
        ext.ofm_block_ids = true;
        ext.subtext = true;
        ext.insert = true;
        ext.block_directive = true;
        ext.header_attributes = true;
        ext.inline_code_attributes = true;
        ext.link_attributes = true;
        ext.cjk_friendly_emphasis = true;
        options.parse.smart = true;
        options.parse.relaxed_autolinks = true;
        options
    }

    /// The text a reader sees: the inline children of `node`, which must all
    /// be plain text.
    fn plain_text<'a>(node: &'a AstNode<'a>) -> Result<String, String> {
        let mut out = String::new();
        for child in node.children() {
            match &child.data.borrow().value {
                NodeValue::Text(text) => out.push_str(text),
                other => return Err(format!("unexpected {other:?}")),
            }
        }
        Ok(out)
    }

    /// The value as a reader should show it after escaping.
    fn shown(value: &str) -> String {
        value
            .chars()
            .map(|c| match c {
                c if is_line_break(c) => ' ',
                '\0' => '\u{FFFD}',
                c => c,
            })
            .collect()
    }

    /// Parse `markdown` and return the one paragraph of the one list item it
    /// must contain.
    fn list_item_text(markdown: &str) -> Result<String, String> {
        let arena = Arena::new();
        let root = parse_document(&arena, markdown, &options());
        let list = root.first_child().ok_or("no block")?;
        if root.children().count() != 1 || !matches!(list.data.borrow().value, NodeValue::List(_)) {
            return Err(format!("expected one list: {markdown:?}"));
        }
        let item = list.first_child().ok_or("no item")?;
        if list.children().count() != 1 || item.children().count() != 1 {
            return Err(format!("expected one item with one block: {markdown:?}"));
        }
        let paragraph = item.first_child().ok_or("no paragraph")?;
        if !matches!(paragraph.data.borrow().value, NodeValue::Paragraph) {
            return Err(format!("expected a paragraph: {markdown:?}"));
        }
        plain_text(paragraph)
    }

    /// Parse `markdown` and return the text of the one code span in its one
    /// list item.
    fn list_item_code(markdown: &str) -> Result<String, String> {
        let arena = Arena::new();
        let root = parse_document(&arena, markdown, &options());
        let paragraph = root
            .first_child()
            .and_then(|list| list.first_child())
            .and_then(|item| item.first_child())
            .ok_or("no paragraph")?;
        if root.children().count() != 1 || paragraph.children().count() != 1 {
            return Err(format!("expected one inline: {markdown:?}"));
        }
        let span = paragraph.first_child().ok_or("no inline")?;
        match &span.data.borrow().value {
            NodeValue::Code(code) => Ok(code.literal.clone()),
            NodeValue::Text(text) => Ok(text.to_string()),
            other => Err(format!("unexpected {other:?}")),
        }
    }

    /// Check that `value` shows as itself as inline text, a code span, a
    /// heading, bold text, and paragraphs.
    pub(crate) fn check(value: &str) -> Result<(), String> {
        if value.is_empty() {
            return if inline(value).is_empty() && code(value).is_empty() && text(value).is_empty() {
                Ok(())
            } else {
                Err("an empty value must render as nothing".into())
            };
        }
        let expected = shown(value);
        let got = list_item_text(&format!("- {}\n", inline(value)))?;
        if got != expected {
            return Err(format!("inline: {got:?} != {expected:?}"));
        }
        let got = list_item_text(&format!("- Label: {}\n", inline(value)))?;
        if got != format!("Label: {expected}") {
            return Err(format!("labelled: {got:?}"));
        }
        let got = list_item_code(&format!("- {}\n", code(value)))?;
        if got != expected {
            return Err(format!("code: {got:?} != {expected:?}"));
        }

        let arena = Arena::new();
        let heading = format!("### {}\n", inline(value));
        let root = parse_document(&arena, &heading, &options());
        let node = root.first_child().ok_or("no heading")?;
        if !matches!(node.data.borrow().value, NodeValue::Heading(_)) {
            return Err(format!("expected a heading: {heading:?}"));
        }
        let got = plain_text(node)?;
        if got != expected.trim_matches(' ') && got != expected {
            return Err(format!("heading: {got:?} != {expected:?}"));
        }

        if !expected.is_empty() {
            let bold = format!("- **{}**\n", inline(value));
            let arena = Arena::new();
            let root = parse_document(&arena, &bold, &options());
            let strong = root
                .first_child()
                .and_then(|l| l.first_child())
                .and_then(|i| i.first_child())
                .and_then(|p| p.first_child())
                .ok_or("no strong")?;
            if !matches!(strong.data.borrow().value, NodeValue::Strong(_)) {
                return Err(format!("expected bold: {bold:?}"));
            }
            let got = plain_text(strong)?;
            if got != expected {
                return Err(format!("bold: {got:?} != {expected:?}"));
            }
        }

        let arena = Arena::new();
        let paragraphs = text(value);
        let root = parse_document(&arena, &paragraphs, &options());
        let mut lines = Vec::new();
        for block in root.children() {
            if !matches!(block.data.borrow().value, NodeValue::Paragraph) {
                return Err(format!("expected paragraphs: {paragraphs:?}"));
            }
            let mut line = String::new();
            for child in block.children() {
                match &child.data.borrow().value {
                    NodeValue::Text(t) => line.push_str(t),
                    NodeValue::SoftBreak => {
                        lines.push(std::mem::take(&mut line));
                    }
                    other => return Err(format!("unexpected {other:?} in {paragraphs:?}")),
                }
            }
            lines.push(line);
        }
        let want: Vec<String> = value
            .replace("\r\n", "\n")
            .split(is_line_break)
            .filter(|l| !l.trim_matches([' ', '\t']).is_empty())
            .map(shown)
            .collect();
        if lines != want {
            return Err(format!("text: {lines:?} != {want:?}"));
        }
        Ok(())
    }

    #[test]
    fn hostile_values_show_as_literal_text() {
        for value in [
            "plain",
            "",
            " ",
            "  lead and trail  ",
            "line\nbreak\r\nand\u{2028}more\u{85}",
            "# heading",
            "[x](https://evil.example)",
            "![i](https://evil.example/i.png)",
            "<b>bold</b> <script>alert(1)</script> &amp; &lt;",
            "`tick` ``two`` `",
            "``",
            "` lead",
            "trail `",
            " ` ",
            "*em* _em_ **strong** __u__ ~~del~~ ~sub~ ^sup^ ==mark== ||spoiler||",
            "https://evil.example www.evil.example alice@evil.example",
            "$x$ $$y$$",
            "[[wiki|link]]",
            "[^1] [ref]: https://evil.example",
            "- item\n+ item\n1. item\n> quote\n---\n===\n    indented",
            "| a | b |\n|---|---|",
            "\"smart\" 'quotes' -- --- ...",
            "\u{1b}[31mred\u{1b}[0m\t\u{0}\u{7f}\u{9b}\u{202e}rtl",
            "C:\\Windows\\System32\\cmd.exe \\",
            ":smile: @user #123",
            "- [ ] task",
            "a\u{0B}b\u{0C}c",
            "1. x",
            "1) x",
            "123456789. x",
            "- x",
            "-- x",
            "x--y",
            "-",
            "--",
            "...",
            "a. b",
            "10.0.0.1",
            "www.evil.example WWW.EVIL.EXAMPLE wWw.x.y",
            "http://a.b mailto:x@y.z ftp://h",
            "a:b:c 12:00:00 Note: fine",
            ": def",
            ":::",
            "%%comment%%",
            "++ins++",
            "-# subtext",
            "{#id .class}",
            "^block",
            "  - x",
            ">! spoiler",
            "Detects whoami execution, a common discovery step. See /tmp/x?y=z;w",
            "(paren) [a](b) ](c) \\(x\\) \\[y\\] 1)",
            "12)",
            "1x)",
            "123",
            "`".repeat(88).as_str(),
            format!("x{}y", "`".repeat(31)).as_str(),
        ] {
            check(value).unwrap_or_else(|e| panic!("{value:?}: {e}"));
        }
    }

    #[test]
    fn escaping_stays_linear_in_the_value_length() {
        let value = format!("{}{}", "1".repeat(50_000), ").".repeat(50_000));
        let started = std::time::Instant::now();
        let escaped = inline(&value);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        assert_eq!(escaped.matches("&#41;").count(), 1);
    }

    #[test]
    fn code_spans_use_a_fence_longer_than_any_run() {
        assert_eq!(code("a"), "`a`");
        assert_eq!(code("a`b"), "``a`b``");
        assert_eq!(code("``x"), "``` ``x ```");
        assert_eq!(code(" a "), "`  a  `");
        assert_eq!(code("  "), "`  `");
        assert_eq!(code(""), "");
    }
}
