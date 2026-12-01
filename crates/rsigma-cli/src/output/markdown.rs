//! Escaping for values written into a Markdown report.
//!
//! Every value is rendered so a CommonMark or GitHub Flavored Markdown reader
//! shows it as literal text: no emphasis, links, images, autolinks, HTML,
//! headings, lists, tables, math, or code it did not ask for. A character is
//! escaped only where it could start or close such syntax, so identifiers,
//! paths, hashes, and dotted field names are written as they are. The module
//! uses only `std`, so the fuzz targets and benchmarks include it by path.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::ops::Range;

/// True for the characters written as a line break in a report: a value is
/// kept on one line, so these become spaces.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{0B}' | '\u{0C}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// True for the characters written as a numeric character reference so the
/// report never carries them raw: the other controls, the bidirectional
/// formatting controls, and the byte order mark (which a reader drops at the
/// start of a document).
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Bytes that may need escaping somewhere: ASCII controls and DEL, the lead
/// bytes of every non-ASCII line break and hidden character (`0xC2`, `0xD8`,
/// `0xE2`, `0xEF`), and the ASCII punctuation that takes part in Markdown or HTML
/// syntax. Text without any of them, and without a space at either end, is
/// returned as it is after one pass over its bytes.
const CANDIDATE: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0;
    while b < 0x20 {
        table[b] = true;
        b += 1;
    }
    table[0x7f] = true;
    table[0xc2] = true;
    table[0xd8] = true;
    table[0xe2] = true;
    table[0xef] = true;
    let syntax = b"\\`*_~=+^|$%<>&[]!@{#-.):";
    let mut i = 0;
    while i < syntax.len() {
        table[syntax[i] as usize] = true;
        i += 1;
    }
    table
};

/// The position of the first [`CANDIDATE`] byte in `bytes`, folding eight
/// bytes at a time so the common clean case runs without a branch per byte.
fn first_candidate(bytes: &[u8]) -> Option<usize> {
    let mut chunks = bytes.chunks_exact(8);
    let mut offset = 0;
    for chunk in &mut chunks {
        let mut hit = false;
        for &b in chunk {
            hit |= CANDIDATE[b as usize];
        }
        if hit {
            return chunk
                .iter()
                .position(|&b| CANDIDATE[b as usize])
                .map(|i| offset + i);
        }
        offset += 8;
    }
    chunks
        .remainder()
        .iter()
        .position(|&b| CANDIDATE[b as usize])
        .map(|i| offset + i)
}

/// Whether `b` may be (the first byte of) a space or line break.
fn maybe_blank(b: u8) -> bool {
    b <= b' ' || b == 0xc2 || b == 0xe2
}

#[cfg(test)]
thread_local! {
    static LOOKAHEAD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Record `bytes` bytes read past the character being decided, so tests can
/// check that escaping reads each byte of a value a bounded number of times.
#[inline(always)]
fn looked_ahead(bytes: usize) {
    #[cfg(test)]
    LOOKAHEAD.with(|n| n.set(n.get() + bytes));
    #[cfg(not(test))]
    let _ = bytes;
}

/// The character starting at byte `at`, decoding only when it is not ASCII.
fn char_at(value: &str, at: usize) -> Option<char> {
    match value.as_bytes().get(at) {
        Some(&b) if b < 0x80 => Some(b as char),
        Some(_) => value[at..].chars().next(),
        None => None,
    }
}

/// The character ending at byte `at`, decoding only when it is not ASCII.
fn char_before(value: &str, at: usize) -> Option<char> {
    match at.checked_sub(1).map(|p| value.as_bytes()[p]) {
        Some(b) if b < 0x80 => Some(b as char),
        Some(_) => value[..at].chars().next_back(),
        None => None,
    }
}

/// How one character (or a run of one delimiter character) is written.
enum Write {
    /// Prefix every character of the run with a backslash.
    Backslash,
    /// Write this text instead of the character.
    Text(&'static str),
    /// Write the character as a numeric character reference.
    Reference,
}

fn is_space(c: Option<char>) -> bool {
    c.is_none_or(|c| c.is_whitespace() || is_line_break(c))
}

/// Whitespace after a delimiter: only ASCII spaces, tabs, and line breaks
/// count, since readers differ on the rest and a delimiter before other
/// whitespace may open.
fn is_space_after(c: Option<char>) -> bool {
    c.is_none_or(|c| matches!(c, ' ' | '\t') || is_line_break(c))
}

/// Punctuation before a delimiter as the flanking rules read it. Readers
/// differ on which non-ASCII characters are punctuation, so every non-ASCII
/// character that is not alphanumeric counts, which makes a delimiter after
/// it more likely to open and so to be escaped.
fn is_punct_before(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_punctuation() || (!c.is_ascii() && !c.is_alphanumeric()))
}

/// Punctuation after a delimiter: only ASCII punctuation counts, for the same
/// reason (a delimiter before a non-ASCII symbol is read as able to open).
fn is_punct_after(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_punctuation())
}

/// Whether a delimiter run between `prev` and `next` can open emphasis-like
/// syntax (it is left-flanking). The end of the value counts as punctuation,
/// because the text that follows it in a report may be.
fn can_open(prev: Option<char>, next: Option<char>) -> bool {
    if next.is_none() {
        return is_space(prev) || is_punct_before(prev);
    }
    !is_space_after(next) && (!is_punct_after(next) || is_space(prev) || is_punct_before(prev))
}

/// Whether a run of `_` can open emphasis: left-flanking, and either not
/// right-flanking or after punctuation, so `snake_case` cannot.
fn underscore_opens(prev: Option<char>, next: Option<char>) -> bool {
    let right =
        !is_space(prev) && (!is_punct_before(prev) || is_space(next) || is_punct_after(next));
    can_open(prev, next) && (!right || is_punct_before(prev))
}

/// Whether `rest` (the text after an `&`) makes an entity or numeric
/// character reference.
fn entity_follows(rest: &[u8]) -> bool {
    let rest = rest.strip_prefix(b"#").unwrap_or(rest);
    let name = rest
        .iter()
        .take(32)
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    name > 0 && rest.get(name) == Some(&b';')
}

/// Whether a `:` followed by `rest` opens an emoji shortcode such as
/// `:smile:` or `:100:`. A name of digits only is a time, not a shortcode,
/// except the two numeric emoji names.
fn shortcode_follows(rest: &[u8]) -> bool {
    let name = rest
        .iter()
        .take(64)
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        .count();
    if name == 0 || rest.get(name) != Some(&b':') {
        return false;
    }
    let name = &rest[..name];
    !name.iter().all(u8::is_ascii_digit) || name == b"100" || name == b"1234"
}

/// Whether the text after an `@` makes it a mention or part of an email
/// address that a reader would link.
fn mention_or_email(prev: Option<char>, rest: &[u8]) -> bool {
    if !rest
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    let domain = rest
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        .count();
    looked_ahead(domain + 1);
    !prev.is_some_and(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        || rest[..domain.saturating_sub(1)].contains(&b'.')
}

/// What [`decide`] reads about the whole value, worked out once per value so
/// each decision takes constant time.
struct Context {
    /// Where the value starts and ends without the spaces and line breaks at
    /// either end.
    start: usize,
    end: usize,
    /// How many ASCII digits the value starts with.
    leading_digits: usize,
    /// The bytes where a `{` opens heading attributes (see
    /// [`attribute_openers`]).
    attributes: Range<usize>,
}

/// The bytes where a `{` opens heading attributes, a `{...}` group that ends
/// the line: a `{` whose next `}` is followed only by spaces. That `}` is the
/// last byte that is not a space, so the openers are the bytes before it and
/// after the `}` that precedes it.
fn attribute_openers(bytes: &[u8]) -> Range<usize> {
    let Some(close) = bytes
        .iter()
        .rposition(|&b| b != b' ')
        .filter(|&last| bytes[last] == b'}')
    else {
        return 0..0;
    };
    let from = bytes[..close]
        .iter()
        .rposition(|&b| b == b'}')
        .map_or(0, |earlier| earlier + 1);
    looked_ahead(bytes.len() - from);
    from..close
}

/// Decide how the character `c` at byte `i` of `value` is written, and how
/// many bytes the decision covers (a delimiter run is decided as a whole), or
/// `None` to write it as it is.
fn decide(value: &str, i: usize, c: char, context: &Context) -> (Option<Write>, usize) {
    let Context {
        start,
        end,
        leading_digits,
        ..
    } = *context;
    let bytes = value.as_bytes();
    let width = c.len_utf8();
    // The flanking rules read the written text: a character written as a
    // reference ends in `;` before a delimiter and starts with `&` after one,
    // and a line break inside the value is a space.
    let written = |c: Option<char>, at: usize, before: bool| match c {
        Some(c) if (c == ' ' || is_line_break(c)) && (at < start || at >= end) => {
            Some(if before { ';' } else { '&' })
        }
        Some(c) if is_line_break(c) => Some(' '),
        Some(c) if is_hidden(c) => Some(if before { ';' } else { '&' }),
        other => other,
    };
    let raw_prev = char_before(value, i);
    let prev = written(
        raw_prev,
        i.saturating_sub(raw_prev.map_or(0, char::len_utf8)),
        true,
    );
    let next = written(char_at(value, i + width), i + width, false);
    let rest = &bytes[i + width..];
    let at_start = i == 0;
    let one = |write| (Some(write), width);
    match c {
        ' ' if i < start || i >= end => one(Write::Text("&#x20;")),
        c if is_line_break(c) => one(Write::Text(if i < start || i >= end {
            "&#x20;"
        } else {
            " "
        })),
        '\0' => one(Write::Text("\u{FFFD}")),
        c if is_hidden(c) => one(Write::Reference),
        '`' => one(Write::Backslash),
        '<' => one(Write::Text("&lt;")),
        '&' if entity_follows(rest) => one(Write::Text("&amp;")),
        // Before punctuation, or before a character written as a reference
        // (which starts with `&`), a bare backslash would escape it.
        '\\' if next.is_none_or(|n| {
            n.is_ascii_punctuation()
                || is_hidden(n)
                || is_line_break(n)
                || (n == ' ' && i + 1 >= end)
        }) =>
        {
            one(Write::Backslash)
        }
        '>' if at_start => one(Write::Backslash),
        '!' if next == Some('[') => one(Write::Backslash),
        // `\[` opens LaTeX math in some readers, so brackets are references.
        '[' if at_start || matches!(next, Some('[' | '^')) => one(Write::Text("&#91;")),
        ']' if matches!(next, Some('(' | '[' | ':')) => one(Write::Text("&#93;")),
        // Heading attributes: a `{...}` group that ends the line.
        '{' if context.attributes.contains(&i) => one(Write::Backslash),
        '@' if mention_or_email(prev, rest) => one(Write::Backslash),
        ':' if (at_start && (is_space(next) || next == Some(':')))
            || rest.starts_with(b"//")
            || shortcode_follows(rest) =>
        {
            one(Write::Backslash)
        }
        '.' | ')' => {
            let list_marker = (1..=9).contains(&i) && i == leading_digits && is_space(next);
            let www = c == '.'
                && i >= 3
                && bytes[i - 3..i].eq_ignore_ascii_case(b"www")
                && !value[..i - 3]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric);
            if list_marker || www {
                one(if c == ')' {
                    Write::Text("&#41;")
                } else {
                    Write::Backslash
                })
            } else {
                (None, width)
            }
        }
        '#' => {
            let run = bytes[i..].iter().take_while(|&&b| b == b'#').count();
            let heading = at_start && run <= 6 && is_space(value[i + run..].chars().next());
            let closing = i + run == bytes.len() && (at_start || is_space(prev));
            if heading || closing {
                (Some(Write::Backslash), run)
            } else {
                (None, run)
            }
        }
        '-' if at_start
            && (is_space(next)
                || next == Some('#')
                || value
                    .chars()
                    .all(|c| matches!(c, '-' | ' ' | '\t') || is_line_break(c))) =>
        {
            one(Write::Backslash)
        }
        '*' | '_' | '~' | '=' | '+' | '^' | '$' | '|' | '%' => {
            let run = bytes[i..].iter().take_while(|&&b| b == c as u8).count();
            let after = written(char_at(value, i + run), i + run, false);
            // Extension delimiters (`~`, `^`, `$`, `=`, `+`, `|`) open
            // wherever text follows them in some readers, whatever precedes
            // them; the end of the value may be followed by text in a report.
            let ext_opens = after.is_none_or(|a| !is_space_after(Some(a)));
            let escape = match c {
                '*' => at_start || !(prev == Some(' ') && after == Some(' ')),
                '_' => at_start || underscore_opens(prev, after),
                // At the start, `~ ` begins a definition and `~~~` a fence.
                '~' => at_start || ext_opens,
                // `$$` opens display math even before a space.
                '$' => run >= 2 || ext_opens,
                '^' => ext_opens || after == Some('['),
                '=' => at_start || (run >= 2 && ext_opens),
                '+' => (at_start && is_space(after)) || (run >= 2 && ext_opens),
                '|' => run >= 2 && ext_opens,
                // `%%` comments pair whatever surrounds them.
                _ => run >= 2,
            };
            (escape.then_some(Write::Backslash), run)
        }
        _ => (None, width),
    }
}

/// Whether the candidate byte at `i` is plainly literal where it stands, so
/// the full rules in [`decide`] can be skipped: punctuation common in
/// identifiers, paths, and times, between ordinary characters and away from
/// the start of the value.
#[inline]
fn plainly_literal(bytes: &[u8], i: usize) -> bool {
    let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric());
    let prev = i.checked_sub(1).and_then(|p| bytes.get(p));
    let next = bytes.get(i + 1);
    match bytes[i] {
        b'\\' => word(next),
        b'_' => word(prev) && word(next),
        b'-' => i > 0,
        b'.' | b')' => {
            i > 9 && word(prev) && word(next) && !bytes[i - 3..i].eq_ignore_ascii_case(b"www")
        }
        b':' => {
            i > 0
                && !next.is_some_and(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'-')
                })
        }
        _ => false,
    }
}

/// The position of the first candidate byte that is not [`plainly_literal`].
/// Past a first candidate that is, as in a path or an identifier, the
/// candidates of each 64-byte block are gathered into a mask so only their
/// positions are looked at.
#[inline]
fn first_needing_rules(bytes: &[u8]) -> Option<usize> {
    let first = first_candidate(bytes)?;
    if !plainly_literal(bytes, first) {
        return Some(first);
    }
    first_needing_rules_from(bytes, first + 1)
}

#[inline(never)]
fn first_needing_rules_from(bytes: &[u8], mut from: usize) -> Option<usize> {
    while from < bytes.len() {
        let block = &bytes[from..bytes.len().min(from + 64)];
        let mut mask = 0u64;
        for (j, &b) in block.iter().enumerate() {
            mask |= u64::from(CANDIDATE[b as usize]) << j;
        }
        while mask != 0 {
            let i = from + mask.trailing_zeros() as usize;
            if !plainly_literal(bytes, i) {
                return Some(i);
            }
            mask &= mask - 1;
        }
        from += block.len();
    }
    None
}

/// Escape `value` as inline Markdown text.
///
/// Line breaks become spaces, spaces at either end become references so a
/// reader does not trim them, and other control and bidirectional characters
/// become numeric character references; NUL, which Markdown reads as U+FFFD,
/// is written as U+FFFD. A Markdown or HTML character is escaped only where
/// it could open or close syntax: `<` always, `` ` `` always, `&` before an
/// entity name, `\` before punctuation or at the end, emphasis-like
/// delimiters (`*`, `_`, `~`, `=`, `+`, `^`, `$`, `|`, `%`) where they could
/// open, `[` and `]` where a link, image, footnote, wikilink, or task item
/// could form (as references, since `\[` opens math in some readers),
/// `#`, `-`, `+`, `>`, `:`, and an ordered-list `.` or `)` at the start,
/// a heading's closing `#`s, and autolink, mention, and emoji-shortcode
/// openers. Text that needs nothing is returned borrowed.
pub(crate) fn inline(value: &str) -> Cow<'_, str> {
    let bytes = value.as_bytes();
    let edge_space = bytes.first() == Some(&b' ') || bytes.last() == Some(&b' ');
    let first = first_needing_rules(bytes);
    if !edge_space && first.is_none() {
        return Cow::Borrowed(value);
    }
    let blank = |c: char| c == ' ' || is_line_break(c);
    let start = if bytes.first().is_some_and(|&b| maybe_blank(b)) {
        value.find(|c| !blank(c)).unwrap_or(value.len())
    } else {
        0
    };
    let end = if bytes.last().is_some_and(|&b| maybe_blank(b) || b >= 0x80) {
        value
            .char_indices()
            .rev()
            .find(|(_, c)| !blank(*c))
            .map_or(start, |(i, c)| i + c.len_utf8())
    } else {
        bytes.len()
    };
    let context = Context {
        start,
        end,
        leading_digits: bytes.iter().take_while(|b| b.is_ascii_digit()).count(),
        attributes: attribute_openers(bytes),
    };
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut i = if edge_space { 0 } else { first.unwrap_or(0) };
    let mut flagged = first.filter(|_| !edge_space);
    while i < bytes.len() {
        let b = bytes[i];
        if flagged.take() != Some(i)
            && (!CANDIDATE[b as usize] || plainly_literal(bytes, i))
            && !(b == b' ' && (i < start || i >= end))
        {
            i = if (start..end).contains(&i) {
                first_candidate(&bytes[i + 1..end]).map_or(end, |n| i + 1 + n)
            } else {
                i + 1
            };
            continue;
        }
        let Some(c) = char_at(value, i) else {
            break;
        };
        let (write, covered) = decide(value, i, c, &context);
        if let Some(write) = write {
            let out = out.get_or_insert_with(|| String::with_capacity(value.len() + 16));
            out.push_str(&value[copied..i]);
            match write {
                Write::Backslash => {
                    for c in value[i..i + covered].chars() {
                        out.push('\\');
                        out.push(c);
                    }
                }
                Write::Text(text) => out.push_str(text),
                Write::Reference => {
                    let _ = write!(out, "&#x{:X};", c as u32);
                }
            }
            copied = i + covered;
        }
        i += covered.max(1);
    }
    match out {
        Some(mut out) => {
            out.push_str(&value[copied..]);
            Cow::Owned(out)
        }
        None => Cow::Borrowed(value),
    }
}

/// Escape `value` for a GitHub Flavored Markdown table cell: as [`inline`],
/// with every bare `|` written as `\|` so it does not end the cell. A table
/// removes that backslash before reading the cell's text, so a `|` that
/// [`inline`] escaped (one that could open a spoiler) is written as `&#124;`.
pub(crate) fn cell(value: &str) -> Cow<'_, str> {
    let escaped = inline(value);
    if !escaped.contains('|') {
        return escaped;
    }
    let mut out = String::with_capacity(escaped.len() + 8);
    let mut chars = escaped.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'|') => {
                chars.next();
                out.push_str("&#124;");
            }
            '\\' => {
                out.push(c);
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '|' => out.push_str("\\|"),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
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
    let bytes = value.as_bytes();
    let mut longest = 0;
    let mut run = 0;
    let mut printable_ascii = true;
    for &b in bytes {
        printable_ascii &= (0x20..0x7f).contains(&b);
        if b == b'`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let value: Cow<'_, str> = if !printable_ascii && value.contains(is_line_break) {
        value
            .chars()
            .map(|c| if is_line_break(c) { ' ' } else { c })
            .collect::<String>()
            .into()
    } else {
        value.into()
    };
    if value.is_empty() || longest >= MAX_FENCE || (!printable_ascii && value.contains(is_hidden)) {
        return inline(&value).into_owned();
    }
    let pad = value.starts_with('`')
        || value.ends_with('`')
        || (value.starts_with(' ') && value.ends_with(' ') && !value.bytes().all(|b| b == b' '));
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

/// Whether `line` could be a table delimiter row (`|---|:--:|`), which would
/// turn the line before it into a table header.
fn delimiter_row(line: &str) -> bool {
    line.contains('-')
        && line
            .bytes()
            .all(|b| matches!(b, b'|' | b'-' | b':' | b' ' | b'\t'))
}

/// Escape a multi-line `value` as Markdown paragraphs.
///
/// Each line is escaped with [`inline`], so no line can start a block of its
/// own, and a line that could be a table delimiter row has its `-`, `|`, and
/// `:` escaped; consecutive lines stay in one paragraph and a blank line
/// separates paragraphs.
pub(crate) fn text(value: &str) -> String {
    let mut paragraphs: Vec<Vec<String>> = vec![Vec::new()];
    let normalized = value.replace("\r\n", "\n");
    for line in normalized.split(is_line_break) {
        if line.trim_matches([' ', '\t']).is_empty() {
            if paragraphs.last().is_some_and(|p| !p.is_empty()) {
                paragraphs.push(Vec::new());
            }
        } else if let Some(paragraph) = paragraphs.last_mut() {
            let escaped = if delimiter_row(line) {
                let first = line.find(|c| c != ' ').unwrap_or(0);
                let last = line.rfind(|c| c != ' ').unwrap_or(0);
                let mut out = String::with_capacity(line.len() * 2);
                for (i, c) in line.char_indices() {
                    match c {
                        '-' | '|' | ':' => {
                            out.push('\\');
                            out.push(c);
                        }
                        ' ' if i < first || i > last => out.push_str("&#x20;"),
                        '\t' => out.push_str("&#x9;"),
                        c => out.push(c),
                    }
                }
                out
            } else {
                inline(line).into_owned()
            };
            paragraph.push(escaped);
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
    pub(crate) fn options() -> Options<'static> {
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
                // A lone pair of delimiters the reader leaves as written.
                NodeValue::EscapedTag(tag) => {
                    out.push_str(tag);
                    out.push_str(&plain_text(child)?);
                    out.push_str(tag);
                }
                other => return Err(format!("unexpected {other:?}")),
            }
        }
        Ok(out)
    }

    /// Append the plain text of `node`'s inline children to `line`, starting
    /// a new entry in `lines` at each soft break.
    fn collect_lines<'a>(
        node: &'a AstNode<'a>,
        line: &mut String,
        lines: &mut Vec<String>,
    ) -> Result<(), String> {
        for child in node.children() {
            match &child.data.borrow().value {
                NodeValue::Text(text) => line.push_str(text),
                NodeValue::SoftBreak => lines.push(std::mem::take(line)),
                NodeValue::EscapedTag(tag) => {
                    line.push_str(tag);
                    collect_lines(child, line, lines)?;
                    line.push_str(tag);
                }
                other => return Err(format!("unexpected {other:?}")),
            }
        }
        Ok(())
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

    /// Parse `markdown` and return the text of the code span in its one list
    /// item, or of the plain text written instead of one.
    fn list_item_code(markdown: &str) -> Result<String, String> {
        let arena = Arena::new();
        let root = parse_document(&arena, markdown, &options());
        let paragraph = root
            .first_child()
            .and_then(|list| list.first_child())
            .and_then(|item| item.first_child())
            .ok_or("no paragraph")?;
        if root.children().count() != 1 {
            return Err(format!("expected one block: {markdown:?}"));
        }
        if paragraph.children().count() == 1
            && let Some(span) = paragraph.first_child()
            && let NodeValue::Code(code) = &span.data.borrow().value
        {
            return Ok(code.literal.clone());
        }
        plain_text(paragraph)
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

        let table = format!("| h |\n|---|\n| {} |\n", cell(value));
        let arena = Arena::new();
        let root = parse_document(&arena, &table, &options());
        let body = root
            .first_child()
            .filter(|t| matches!(t.data.borrow().value, NodeValue::Table(_)))
            .and_then(|t| t.children().nth(1))
            .ok_or_else(|| format!("expected a table with a body row: {table:?}"))?;
        if body.children().count() != 1 {
            return Err(format!("expected one cell: {table:?}"));
        }
        let got = plain_text(body.first_child().ok_or("no cell")?)?;
        if got != expected {
            return Err(format!("cell: {got:?} != {expected:?}"));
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
            collect_lines(block, &mut line, &mut lines)?;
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
            "__init__ _x_ *y* a_b_ _a_b",
            "/__pycache__/x",
            "~a~ ~~b~~ =c= ==d== +e+ ++f++ ^g^ $h$ |i| ||j|| %%k%%",
            "a~b~c a==b==c a++b++c a^b^c a$b$c a||b||c",
            "x ^[note] y [^1]",
            "path\\ end\\",
            "path\\\u{1}x\\\u{202e}y\\\nz\\ ",
            "\\*not em\\* \\_x\\_",
            "&copy; &#65; &#x41; &amp &AT",
            "# x",
            "## ",
            "title ##",
            "###",
            "- x",
            "-",
            "- - -",
            "+ x",
            "++",
            "* x",
            "> x",
            ": x",
            "::: note",
            "1. x",
            "1.",
            "1) x",
            "[x] y",
            "[ ] task",
            "a [b] c",
            "[a]: https://x.example",
            "![alt](x)",
            "[[wiki]] [a][b] [c][]",
            "{#id} {.c} {k=v}",
            "http://x.example HTTPS://Y.example ftp://z abc://d",
            "www.x.example (www.y.example) xwww.z",
            "see the docs at WWW.EXAMPLE.ORG today",
            "a@b.example @mention @@x mail@host u@.x.y u@-x.y",
            ":smile: :+1: :100: :1234: :12: 12:34:56",
            "| a | b |\n|---|---|\n| c | d |",
            "|---|",
            "a | b\n:--|--:",
            "=== \n---",
            "line\nnext",
            "a  \nb",
            "\u{feff}\"x",
            "1.\n- y\n1)\nx",
            "a\n~ b\n~~~ c\n~~ d",
            "a | b\n-|||----|||----|",
            "---\n \n--",
            "$\u{2002}x$ ~\u{2002}y~",
            "a~b~1c |~b~=bc c a==b=1c |~b~ %$y$\u{19}%",
            "base64== next==",
            "HKLM\\SOFTWARE\\Classes\\CLSID\\{8C1A}\\InprocServer32",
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
        assert!(!escaped.contains("&#41;"));
        let markers = format!("{}{}", "1".repeat(50_000), ") ".repeat(50_000));
        assert_eq!(inline(&markers).matches("&#41;").count(), 0);
        assert_eq!(inline("12) x").matches("&#41;").count(), 1);
    }

    /// Escape `value` and count the bytes read ahead while deciding.
    fn escape_counting(value: &str) -> (Cow<'_, str>, usize) {
        LOOKAHEAD.with(|n| n.set(0));
        let escaped = inline(value);
        (escaped, LOOKAHEAD.with(std::cell::Cell::get))
    }

    #[test]
    fn open_braces_are_read_a_bounded_number_of_times() {
        let value = "{".repeat(500_000);
        let (escaped, read) = escape_counting(&value);
        assert!(read <= 2 * value.len(), "read {read} bytes ahead");
        assert_eq!(escaped, value);
    }

    #[test]
    fn braces_before_a_trailing_close_are_read_a_bounded_number_of_times() {
        let value = format!("{}}}  ", "{".repeat(500_000));
        let (escaped, read) = escape_counting(&value);
        assert!(read <= 2 * value.len(), "read {read} bytes ahead");
        assert_eq!(escaped, format!("{}}}&#x20;&#x20;", "\\{".repeat(500_000)));
        let value = format!("{}}}x}}", "{a".repeat(250_000));
        let (escaped, read) = escape_counting(&value);
        assert!(read <= 2 * value.len(), "read {read} bytes ahead");
        assert_eq!(escaped, value);
    }

    #[test]
    fn mentions_are_read_a_bounded_number_of_times() {
        let value = "@x.".repeat(200_000);
        let (_, read) = escape_counting(&value);
        assert!(read <= 2 * value.len(), "read {read} bytes ahead");
    }

    #[test]
    fn only_the_group_that_ends_the_line_is_escaped() {
        assert_eq!(inline("{a} {b}"), "{a} \\{b}");
        assert_eq!(inline("{{x}"), "\\{\\{x}");
        assert_eq!(inline("{a}}{b}"), "{a}}\\{b}");
        assert_eq!(inline("{a} x"), "{a} x");
        assert_eq!(inline("x}"), "x}");
        for value in [
            "{{{x}",
            "{a}}{b}",
            "x {y} {z}  ",
            "{a} {b}",
            "}{",
            "{} ",
            "{",
        ] {
            check(value).unwrap_or_else(|e| panic!("{value:?}: {e}"));
        }
    }

    #[test]
    fn ordinary_values_are_written_as_they_are() {
        for value in [
            "process_creation",
            "snake_case_field_name",
            "event.User",
            "match.CommandLine",
            "attack.t1059.001",
            "rule-whoami",
            "C:\\Windows\\System32\\cmd.exe",
            "CORP\\alice",
            "/usr/bin/whoami",
            "/var/log/auth.log",
            "f8bcd62a829b1126",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "00000000-0000-0000-0000-0000000000aa",
            "10.0.0.1",
            "fe80::1",
            "2026-07-26T12:00:00Z",
            "12:30:45",
            "cmd.exe /c whoami --all -v",
            "Detects whoami execution, a common discovery step.",
            "alice's laptop (lab)",
            "user@host",
            "100% done; 3 of 4?",
            "a * b",
            "x = y",
            "a | b",
            "C#",
            "#123",
            "a > b",
            "AT&T",
            "1.5",
            "v1.2.3",
            "-v",
            "price $ 5",
        ] {
            assert!(
                matches!(inline(value), Cow::Borrowed(v) if v == value),
                "{value:?} -> {:?}",
                inline(value)
            );
            check(value).unwrap_or_else(|e| panic!("{value:?}: {e}"));
        }
        for value in ["process_creation", "event.User", "C:\\Windows"] {
            assert_eq!(code(value), format!("`{value}`"));
            assert!(matches!(cell(value), Cow::Borrowed(_)));
        }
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
