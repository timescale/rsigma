//! Canonical JSON serialization helper for deterministic IDs.

use serde_json::{Number, Value};

/// Error type for canonicalization failures.
#[derive(Debug, thiserror::Error)]
#[error("JCS canonicalization failed: {0}")]
pub struct JcsError(String);

/// Serialize a JSON value to canonical bytes suitable for deterministic UUIDv5 derivation.
///
/// RFC 8785 serializes every number as an IEEE 754 double. An integer beyond
/// `serde_jcs::MAX_SAFE_INTEGER` is rounded to the nearest double first, as
/// python-stix2 does, because `serde_jcs` rejects one that a double cannot hold.
pub fn jcs_canonicalize(value: &Value) -> Result<Vec<u8>, JcsError> {
    let rounded;
    let value = if has_unsafe_integer(value) {
        rounded = round_unsafe_integers(value);
        &rounded
    } else {
        value
    };
    serde_jcs::to_vec(value).map_err(|err| JcsError(err.to_string()))
}

fn is_unsafe_integer(number: &Number) -> bool {
    match (number.as_u64(), number.as_i64()) {
        (Some(u), _) => u > serde_jcs::MAX_SAFE_INTEGER,
        (None, Some(i)) => i.unsigned_abs() > serde_jcs::MAX_SAFE_INTEGER,
        (None, None) => false,
    }
}

fn has_unsafe_integer(value: &Value) -> bool {
    match value {
        Value::Number(number) => is_unsafe_integer(number),
        Value::Array(items) => items.iter().any(has_unsafe_integer),
        Value::Object(map) => map.values().any(has_unsafe_integer),
        Value::Null | Value::Bool(_) | Value::String(_) => false,
    }
}

fn round_unsafe_integers(value: &Value) -> Value {
    match value {
        Value::Number(number) if is_unsafe_integer(number) => number
            .as_f64()
            .and_then(Number::from_f64)
            .map_or_else(|| value.clone(), Value::Number),
        Value::Array(items) => Value::Array(items.iter().map(round_unsafe_integers).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), round_unsafe_integers(item)))
                .collect(),
        ),
        _ => value.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_map_keys_canonically() {
        let value = serde_json::json!({
            "b": 2,
            "a": 1
        });
        let canonical = jcs_canonicalize(&value).expect("canonical");
        assert_eq!(canonical, br#"{"a":1,"b":2}"#);
    }

    #[test]
    fn rounds_integers_beyond_max_safe_integer_to_the_nearest_double() {
        let value = serde_json::json!({
            "safe": 9_007_199_254_740_991_u64,
            "above": 9_007_199_254_740_993_u64,
            "max": u64::MAX,
            "min": i64::MIN,
            "nested": [{"n": 18_014_398_509_481_985_i64}]
        });
        let canonical = jcs_canonicalize(&value).expect("canonical");
        assert_eq!(
            String::from_utf8(canonical).expect("utf-8"),
            r#"{"above":9007199254740992,"max":18446744073709552000,"min":-9223372036854776000,"nested":[{"n":18014398509481984}],"safe":9007199254740991}"#
        );
    }
}
