//! Escaping for text written to a terminal.
//!
//! Uses only `std`, so the fuzz targets include it by path.

use std::borrow::Cow;
use std::fmt::Write as _;

/// True for characters a terminal acts on instead of showing: the C0 and C1
/// controls (ESC, CR, LF, tab, and the rest), DEL, the Unicode line and
/// paragraph separators, and the bidirectional formatting controls that
/// reorder how a line reads.
pub(crate) fn is_terminal_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Whether `s` holds an [`is_terminal_control`] character.
///
/// Eight bytes at a time, plain ASCII text other than C0 controls and DEL is
/// skipped without decoding; only a word holding such a byte or a non-ASCII
/// byte is looked at char by char.
pub(crate) fn has_terminal_control(s: &str) -> bool {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(word) = bytes.get(i..i + 8) {
            let x = u64::from_le_bytes([
                word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
            ]);
            let below_space = x.wrapping_sub(ONES * 0x20) & !x & HIGH;
            let del = (x ^ (ONES * 0x7f)).wrapping_sub(ONES) & !(x ^ (ONES * 0x7f)) & HIGH;
            if below_space | del | (x & HIGH) == 0 {
                i += 8;
                continue;
            }
        }
        // `i` is at a char boundary: only whole ASCII words were skipped and
        // every step below moves past one whole char.
        let Some(c) = s[i..].chars().next() else {
            break;
        };
        if is_terminal_control(c) {
            return true;
        }
        i += c.len_utf8();
    }
    false
}

/// Replace every [`is_terminal_control`] character in `s` with a visible
/// escape (`\n`, `\r`, `\t`, `\x1b`, `\u{2028}`, ...), so a value prints as
/// one line of inert text.
pub(crate) fn escape_controls(s: &str) -> Cow<'_, str> {
    if !has_terminal_control(s) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x80 && is_terminal_control(c) => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if is_terminal_control(c) => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Rewrite the characters JSON leaves raw that a terminal still acts on (the
/// C1 controls, the line and paragraph separators, and the bidirectional
/// controls) as `\uXXXX` escapes. They can only occur inside JSON strings, so
/// the result parses to the same value.
pub(crate) fn escape_json_for_terminal(json: &str) -> Cow<'_, str> {
    if !has_terminal_control(json) {
        return Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len() + 8);
    for c in json.chars() {
        if is_terminal_control(c) && (c as u32) >= 0x7f {
            let _ = write!(out, "\\u{:04x}", c as u32);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}
