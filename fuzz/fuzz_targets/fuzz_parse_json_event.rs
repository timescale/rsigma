#![no_main]

//! `rsigma_eval::event::parse_json` must accept exactly the inputs serde_json
//! accepts, and return serde_json's value except for numbers written with an
//! exponent that denote an integer above 2^53 fitting an `i64`, which it
//! returns as that exact integer.

use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// Whether `ours` equals `theirs` up to the numbers `parse_json` reads
/// exactly: an `i64` above 2^53 where serde_json has an integral `f64` that
/// the integer rounds to.
fn same_up_to_exact_integers(ours: &Value, theirs: &Value) -> bool {
    match (ours, theirs) {
        (Value::Number(a), Value::Number(b)) if a != b => {
            let (Some(exact), Some(rounded)) = (a.as_i64(), b.as_f64()) else {
                return false;
            };
            b.is_f64() && exact.unsigned_abs() > 1 << 53 && exact as f64 == rounded
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(x, y)| same_up_to_exact_integers(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|(key, x)| {
                    b.get(key)
                        .is_some_and(|y| same_up_to_exact_integers(x, y))
                })
        }
        _ => ours == theirs,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let ours = rsigma_eval::event::parse_json(text);
    let theirs = serde_json::from_str::<Value>(text);
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => assert!(
            same_up_to_exact_integers(&ours, &theirs),
            "{text:?}: {ours} vs {theirs}"
        ),
        (Err(_), Err(_)) => {}
        (ours, theirs) => panic!("{text:?}: acceptance differs: {ours:?} vs {theirs:?}"),
    }
});
