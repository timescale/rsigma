//! RFC 2047 encoded-word decoding for email header values (STIX §6.6).

use base64::{Engine, engine::general_purpose::STANDARD};
use encoding_rs::Encoding;

/// Decode RFC 2047 encoded-words in `value` (STIX §6.6 MUST before inclusion).
///
/// Plain strings without `=?` are returned unchanged. Text that is not a
/// well-formed encoded-word, or names a charset this decoder does not know,
/// is kept as written. Whitespace between two adjacent encoded-words is
/// dropped (RFC 2047 §6.2).
pub fn decode_header_value(value: &str) -> String {
    if !value.contains("=?") {
        return value.to_owned();
    }

    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    let mut after_word = false;
    while let Some(start) = rest.find("=?") {
        let (before, candidate) = rest.split_at(start);
        match decode_encoded_word(candidate) {
            Some(word) => {
                let only_space = before
                    .bytes()
                    .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
                if !(after_word && only_space) {
                    out.push_str(before);
                }
                out.push_str(&word.decoded);
                rest = &candidate[word.consumed..];
                after_word = true;
            }
            None => {
                out.push_str(before);
                out.push_str("=?");
                rest = &candidate[2..];
                after_word = false;
            }
        }
    }
    out.push_str(rest);
    out
}

struct DecodedWord {
    decoded: String,
    consumed: usize,
}

/// `token` from RFC 2047 §2: printable ASCII without SPACE, CTLs, or especials.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'(' | b')'
                | b'<'
                | b'>'
                | b'@'
                | b','
                | b';'
                | b':'
                | b'"'
                | b'/'
                | b'['
                | b']'
                | b'?'
                | b'.'
                | b'='
        )
}

/// `encoded-text` from RFC 2047 §2: printable ASCII without `?`.
fn is_payload_byte(b: u8) -> bool {
    b.is_ascii_graphic() && b != b'?'
}

/// Length of the run of `allowed` bytes at the start of `bytes`.
fn run_len(bytes: &[u8], allowed: fn(u8) -> bool) -> usize {
    let len = bytes
        .iter()
        .position(|&b| !allowed(b))
        .unwrap_or(bytes.len());
    #[cfg(test)]
    tests::SCANNED.with(|scanned| scanned.set(scanned.get() + len + 1));
    len
}

/// End of the non-empty `token` that starts at `start` and is followed by `?`.
fn token_end(bytes: &[u8], start: usize) -> Option<usize> {
    let end = start + run_len(bytes.get(start..)?, is_token_byte);
    (end > start && bytes.get(end) == Some(&b'?')).then_some(end)
}

fn decode_encoded_word(input: &str) -> Option<DecodedWord> {
    if !input.starts_with("=?") {
        return None;
    }
    // Each part stops at the first byte it may not hold, and `=` and `?` end
    // a token while `?` ends the payload, so reading a candidate never runs
    // past the next `=?` and decoding a value stays linear in its length.
    let bytes = input.as_bytes();
    let charset_end = token_end(bytes, 2)?;
    let encoding_end = token_end(bytes, charset_end + 1)?;
    let payload_start = encoding_end + 1;
    let payload_end = payload_start + run_len(&bytes[payload_start..], is_payload_byte);
    if bytes.get(payload_end..payload_end + 2) != Some(b"?=".as_slice()) {
        return None;
    }
    let charset = &input[2..charset_end];
    let encoding = &input[charset_end + 1..encoding_end];
    let payload = &input[payload_start..payload_end];
    let consumed = payload_end + 2;

    // RFC 2231 §5 allows a language suffix: `charset*language`.
    let charset = charset.split_once('*').map_or(charset, |(name, _)| name);
    let encoding_rs = Encoding::for_label(charset.as_bytes())?;
    let bytes = if encoding.eq_ignore_ascii_case("Q") {
        decode_q_payload(payload)?
    } else if encoding.eq_ignore_ascii_case("B") {
        STANDARD.decode(payload).ok()?
    } else {
        return None;
    };
    // The word names its charset, so a leading byte-order mark is text, and
    // must not be stripped or switch the decoder to UTF-16.
    let (decoded, _) = encoding_rs.decode_without_bom_handling(&bytes);
    Some(DecodedWord {
        decoded: decoded.into_owned(),
        consumed,
    })
}

fn decode_q_payload(payload: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(payload.len());
    let mut input = payload.bytes();
    while let Some(byte) = input.next() {
        match byte {
            b'_' => bytes.push(b' '),
            b'=' => {
                let hi = hex_value(input.next()?)?;
                let lo = hex_value(input.next()?)?;
                bytes.push(hi << 4 | lo);
            }
            other => bytes.push(other),
        }
    }
    Some(bytes)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Bytes the decoder examined on this thread.
        pub(super) static SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn scanned_while(value: &str) -> usize {
        SCANNED.with(|scanned| scanned.set(0));
        decode_header_value(value);
        SCANNED.with(std::cell::Cell::get)
    }

    #[test]
    fn decodes_q_encoded_word() {
        let decoded = decode_header_value("=?UTF-8?Q?hello=20world?=");
        assert_eq!(decoded, "hello world");
    }

    #[test]
    fn leaves_plain_text_unchanged() {
        assert_eq!(
            decode_header_value("Conference Agenda"),
            "Conference Agenda"
        );
    }

    #[test]
    fn decodes_b_words_and_charsets() {
        assert_eq!(decode_header_value("=?utf-8?B?w6l0w6k=?="), "été");
        assert_eq!(decode_header_value("=?ISO-8859-1?Q?caf=E9?="), "café");
        assert_eq!(decode_header_value("=?UTF-8*en?Q?hi?="), "hi");
    }

    #[test]
    fn drops_space_between_adjacent_words_only() {
        assert_eq!(decode_header_value("=?UTF-8?Q?a?= =?UTF-8?Q?b?="), "ab");
        assert_eq!(
            decode_header_value("=?UTF-8?Q?a?= x =?UTF-8?Q?b?="),
            "a x b"
        );
        assert_eq!(decode_header_value("re: =?UTF-8?Q?a?="), "re: a");
    }

    #[test]
    fn malformed_words_stay_as_written_and_later_words_still_decode() {
        for (input, expected) in [
            ("=?UTF-8?Q?bad=ZZ?= =?UTF-8?Q?ok?=", "=?UTF-8?Q?bad=ZZ?= ok"),
            ("=?UTF-8?X?abc?=", "=?UTF-8?X?abc?="),
            ("=?no-such-charset?Q?abc?=", "=?no-such-charset?Q?abc?="),
            ("=?UTF-8?Q?a b?=", "=?UTF-8?Q?a b?="),
            ("=?UTF-8?B?!!!?=", "=?UTF-8?B?!!!?="),
            ("=?", "=?"),
            ("x =? y", "x =? y"),
            ("=?UTF-8?Q?=", "=?UTF-8?Q?="),
        ] {
            assert_eq!(decode_header_value(input), expected, "{input}");
        }
    }

    #[test]
    fn q_payload_never_truncates_non_ascii_characters() {
        // `Ł` is U+0141; a byte cast would turn it into `A` and form valid hex.
        assert_eq!(decode_header_value("=?UTF-8?Q?=ŁŁ?="), "=?UTF-8?Q?=ŁŁ?=");
        assert_eq!(decode_header_value("=?UTF-8?Q?é?="), "=?UTF-8?Q?é?=");
    }

    /// Repeated `=?a?b?x` opens a word at every repetition and never closes
    /// one, so each candidate used to scan to the end of the value.
    fn adversarial(len: usize) -> String {
        "=?a?b?x".repeat(len / 7)
    }

    #[test]
    fn maximum_length_adversarial_value_decodes_promptly() {
        let input = adversarial(1_048_576);
        let (done, finished) = std::sync::mpsc::channel();
        let expected = input.clone();
        std::thread::spawn(move || {
            let _ = done.send(decode_header_value(&input));
        });
        let decoded = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a 1 MiB value decodes well within 5 seconds");
        assert_eq!(decoded, expected);
    }

    #[test]
    fn work_grows_linearly_with_the_value() {
        let unclosed = |len: usize| {
            [
                adversarial(len),
                "=?a?b?".repeat(len / 6),
                "=?=?".repeat(len / 4),
                format!("=?{}", "a".repeat(len)),
                format!("=?a?{}", "b".repeat(len)),
                format!("=?a?b?{}", "c".repeat(len)),
                "=?UTF-8?Q?ok?= =?".repeat(len / 17),
            ]
        };
        for (small, large) in unclosed(4_096).iter().zip(unclosed(65_536)) {
            let small_work = scanned_while(small);
            let large_work = scanned_while(&large);
            assert!(
                small_work <= 4 * small.len() && large_work <= 4 * large.len(),
                "{small_work} for {} bytes, {large_work} for {} bytes",
                small.len(),
                large.len()
            );
        }
    }

    /// The decoder before linear scanning, kept to check the output is unchanged.
    fn reference_decode(value: &str) -> String {
        fn is_token(text: &str) -> bool {
            !text.is_empty() && text.bytes().all(is_token_byte)
        }
        fn word(input: &str) -> Option<(String, usize)> {
            let body = input.strip_prefix("=?")?;
            let (charset, body) = body.split_once('?')?;
            let (encoding, body) = body.split_once('?')?;
            let payload_end = body.find("?=")?;
            let payload = &body[..payload_end];
            if !is_token(charset) || !is_token(encoding) || !payload.bytes().all(is_payload_byte) {
                return None;
            }
            let consumed = 2 + charset.len() + 1 + encoding.len() + 1 + payload_end + 2;
            let charset = charset.split_once('*').map_or(charset, |(name, _)| name);
            let encoding_rs = Encoding::for_label(charset.as_bytes())?;
            let bytes = if encoding.eq_ignore_ascii_case("Q") {
                decode_q_payload(payload)?
            } else if encoding.eq_ignore_ascii_case("B") {
                STANDARD.decode(payload).ok()?
            } else {
                return None;
            };
            let decoded = encoding_rs.decode_without_bom_handling(&bytes).0;
            Some((decoded.into_owned(), consumed))
        }
        let mut out = String::new();
        let mut rest = value;
        let mut after_word = false;
        while let Some(start) = rest.find("=?") {
            let (before, candidate) = rest.split_at(start);
            match word(candidate) {
                Some((decoded, consumed)) => {
                    let only_space = before
                        .bytes()
                        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
                    if !(after_word && only_space) {
                        out.push_str(before);
                    }
                    out.push_str(&decoded);
                    rest = &candidate[consumed..];
                    after_word = true;
                }
                None => {
                    out.push_str(before);
                    out.push_str("=?");
                    rest = &candidate[2..];
                    after_word = false;
                }
            }
        }
        out.push_str(rest);
        out
    }

    #[test]
    fn output_matches_the_previous_decoder() {
        const PIECES: &[&str] = &[
            "=?",
            "?=",
            "?",
            "=",
            "UTF-8",
            "utf-8*en",
            "ISO-8859-1",
            "Q",
            "b",
            "B",
            "x",
            "_",
            "=3D",
            "=E9",
            "=C3=A9",
            "w6k=",
            "aGk=",
            " ",
            "\t",
            "\r\n",
            "é",
            "(",
            ".",
            "=Z",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..50_000 {
            let len = (next() % 24) as usize;
            let value: String = (0..len)
                .map(|_| PIECES[(next() % PIECES.len() as u64) as usize])
                .collect();
            assert_eq!(
                decode_header_value(&value),
                reference_decode(&value),
                "{value:?}"
            );
        }
    }

    #[test]
    fn a_byte_order_mark_in_a_word_is_text() {
        assert_eq!(decode_header_value("=?UTF-8?B?77u/aGk=?="), "\u{feff}hi");
        assert_eq!(
            decode_header_value("=?UTF-8?Q?a?= =?UTF-8?Q?=EF=BB=BFb?="),
            "a\u{feff}b"
        );
        assert_eq!(decode_header_value("=?ISO-8859-1?Q?=FF=FEa?="), "ÿþa");
    }

    #[test]
    fn nested_words_decode_one_level() {
        let once = decode_header_value("=?UTF-8?Q?=3D=3FUTF-8=3FQ=3Fx=3F=3D?=");
        assert_eq!(once, "=?UTF-8?Q?x?=");
        assert_eq!(decode_header_value("=?UTF-8?Q??="), "");
    }
}
