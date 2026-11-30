#![no_main]
//! `email-message` RFC 2047 decoding and the save and reload round trip.
//!
//! Whatever the wire parse accepts must serialize and deserialize to the same
//! object, still validate, and reload unchanged with decoding off, the way
//! `FsStore` reads it back. Text encoded as Q or B words must decode to
//! itself, and a header built by repeating the input to 256 KiB must decode
//! in time linear in its length, which the libFuzzer timeout enforces.

use libfuzzer_sys::fuzz_target;
use rstix::model::sco::ScoObject;
use rstix::model::{ParseOptions, StixObject};

const LONG_HEADER: usize = 256 * 1024;

fn wire(header: &str, with_enc: bool) -> String {
    let mut message = serde_json::json!({
        "type": "email-message",
        "spec_version": "2.1",
        "id": "email-message--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061",
        "is_multipart": false,
        "subject": header,
        "message_id": header,
        "received_lines": [header, header],
        "additional_header_fields": { "X-Fuzz": [header] },
        "body": header,
    });
    if with_enc {
        message["subject_enc"] = serde_json::json!("UTF-8");
    }
    message.to_string()
}

fn subject_only(header: &str) -> String {
    serde_json::json!({
        "type": "email-message",
        "spec_version": "2.1",
        "id": "email-message--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061",
        "is_multipart": false,
        "subject": header,
    })
    .to_string()
}

fn subject(object: &StixObject) -> Option<&str> {
    match object {
        StixObject::Sco(ScoObject::EmailMessage(message)) => message.subject.as_deref(),
        _ => None,
    }
}

fn check(json: &str) {
    let stored = ParseOptions::default().decode_email_encoded_words(false);
    let Ok((object, _)) = rstix::parse_object_with_extras_and_options(json, &ParseOptions::default())
    else {
        return;
    };
    if let StixObject::Sco(ScoObject::EmailMessage(message)) = &object {
        message.validate().expect("accepted message validates");
        let encoded = serde_json::to_string(message).expect("serialize");
        let decoded: rstix::model::sco::EmailMessage =
            serde_json::from_str(&encoded).expect("serde round trip");
        assert_eq!(&decoded, message);
        decoded.validate().expect("round-tripped message validates");
    }
    let saved = serde_json::to_string(&object).expect("serialize object");
    let (reloaded, _) =
        rstix::parse_object_with_extras_and_options(&saved, &stored).expect("reload");
    assert_eq!(reloaded, object);
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |acc, &b| acc << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `text` as encoded-words of a few characters each, separated by spaces,
/// which decoding drops between adjacent words.
fn encode_words(text: &str, b_encoding: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    let words: Vec<String> = chars
        .chunks(7)
        .map(|chunk| {
            let piece: String = chunk.iter().collect();
            if b_encoding {
                format!("=?UTF-8?B?{}?=", base64(piece.as_bytes()))
            } else {
                let hex: String = piece.bytes().map(|b| format!("={b:02X}")).collect();
                format!("=?utf-8?Q?{hex}?=")
            }
        })
        .collect();
    if words.is_empty() {
        "=?UTF-8?Q??=".to_owned()
    } else {
        words.join(" ")
    }
}

fn round_trip(text: &str, b_encoding: bool) {
    let header = encode_words(text, b_encoding);
    let object = rstix::parse_object(&subject_only(&header)).expect("encoded words parse");
    assert_eq!(subject(&object), Some(text), "{header}");
}

fn repeated(text: &str) {
    if text.is_empty() {
        return;
    }
    let header = text.repeat(LONG_HEADER / text.len() + 1);
    let Ok(object) = rstix::parse_object(&subject_only(&header)) else {
        return;
    };
    assert!(subject(&object).is_some_and(|decoded| decoded.len() <= 3 * header.len()));
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match mode % 6 {
        0 => check(&wire(text, false)),
        1 => check(&wire(text, true)),
        2 => check(text),
        3 => round_trip(text, false),
        4 => round_trip(text, true),
        _ => repeated(text),
    }
});
