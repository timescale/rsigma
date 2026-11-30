#![no_main]

//! Fuzz the terminal escapers behind table, CSV, TSV, and JSON output: the
//! escaped text never holds a character a terminal acts on, text without one
//! is returned unchanged, and a JSON document escaped for a terminal parses to
//! the same value.
//!
//! The escapers are std-only and live in the CLI binary crate, so they are
//! included here by source path (the `rsigma` crate has no library target).

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/rsigma-cli/src/output/escape.rs"]
mod escape;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    assert_eq!(
        escape::has_terminal_control(&text),
        text.contains(escape::is_terminal_control)
    );
    let escaped = escape::escape_controls(&text);
    assert!(!escaped.contains(escape::is_terminal_control), "{escaped:?}");
    if !text.contains(escape::is_terminal_control) {
        assert_eq!(escaped, text);
    }

    let value = serde_json::json!({ text.as_ref(): [text.as_ref(), { "k": text.as_ref() }] });
    for json in [
        serde_json::to_string(&value).unwrap(),
        serde_json::to_string_pretty(&value).unwrap(),
    ] {
        let shown = escape::escape_json_for_terminal(&json);
        assert!(
            !shown
                .chars()
                .any(|c| escape::is_terminal_control(c) && c != '\n'),
            "{shown:?}"
        );
        let back: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(back, value);
    }
});
