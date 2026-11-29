//! JSON number reading that agrees with PostgreSQL `jsonb`.

use serde_json::{Map, Value};

/// 2^53: every integer below it is exact as an `f64`.
const TWO_POW_53: f64 = 9_007_199_254_740_992.0;
/// 2^63: exact as an `f64` and above every `i64`.
const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;

/// Parse JSON event text, reading numbers the way PostgreSQL `jsonb` stores
/// them.
///
/// The result is what [`serde_json::from_str`] returns, except for a number
/// written with an exponent that denotes an integer with no fractional
/// digits left (`9.007199254740993e15`, `9007199254740993e0`), lies above
/// 2^53 in magnitude and fits an `i64`. serde_json rounds such a number to
/// the nearest `f64`, while `jsonb` keeps the exact integer; this function
/// returns the exact integer, so rules match the same events in
/// [`JsonEvent`](super::JsonEvent) and in a PostgreSQL `jsonb` column.
/// `90071992547409930e-1` keeps a fractional digit, so it stays an `f64` in
/// both.
///
/// The input is accepted or rejected exactly as serde_json would. A
/// [`Value`] parsed any other way keeps serde_json's reading.
///
/// ```
/// use rsigma_eval::event::parse_json;
///
/// let value = parse_json(r#"{"n": 9.007199254740993e15}"#).unwrap();
/// assert_eq!(value["n"].as_i64(), Some(9007199254740993));
/// ```
pub fn parse_json(text: &str) -> serde_json::Result<Value> {
    let value: Value = serde_json::from_str(text)?;
    if !has_lossy_integer(&value) {
        return Ok(value);
    }
    let mut parser = Rescan {
        text: text.as_bytes(),
        src: text,
        pos: 0,
    };
    parser.skip_ws();
    Ok(parser.value())
}

/// Whether `value` holds an integral `f64` that an `i64` above 2^53 may have
/// been rounded to.
fn has_lossy_integer(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_f64().is_some_and(|f| {
            n.is_f64() && f.fract() == 0.0 && f.abs() >= TWO_POW_53 && f.abs() <= TWO_POW_63
        }),
        Value::Array(items) => items.iter().any(has_lossy_integer),
        Value::Object(map) => map.values().any(has_lossy_integer),
        _ => false,
    }
}

/// The exact integer an exponent-form number token denotes, when it has no
/// fractional digits left and fits an `i64`.
fn exact_exponent_integer(token: &str) -> Option<i64> {
    let (mantissa, exponent) = token.split_once(['e', 'E'])?;
    let exponent: i64 = exponent.parse().ok()?;
    let (negative, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, mantissa),
    };
    let (int_digits, frac_digits) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let shift = exponent.checked_sub(i64::try_from(frac_digits.len()).ok()?)?;
    if shift < 0 {
        return None;
    }
    let mut magnitude: i128 = 0;
    for digit in int_digits.bytes().chain(frac_digits.bytes()) {
        magnitude = magnitude
            .checked_mul(10)?
            .checked_add(i128::from(digit - b'0'))?;
    }
    if magnitude != 0 {
        for _ in 0..shift {
            magnitude = magnitude.checked_mul(10)?;
        }
    }
    let signed = if negative { -magnitude } else { magnitude };
    let exact = i64::try_from(signed).ok()?;
    (exact.unsigned_abs() > 1 << 53).then_some(exact)
}

/// A second pass over text serde_json already accepted, rebuilding the value
/// with every leaf parsed by serde_json except the numbers
/// [`exact_exponent_integer`] reads.
struct Rescan<'a> {
    text: &'a [u8],
    src: &'a str,
    pos: usize,
}

impl Rescan<'_> {
    fn skip_ws(&mut self) {
        while self
            .text
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> u8 {
        self.text.get(self.pos).copied().unwrap_or(0)
    }

    fn value(&mut self) -> Value {
        let value = match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Value::String(self.string()),
            b't' => self.literal(4, Value::Bool(true)),
            b'f' => self.literal(5, Value::Bool(false)),
            b'n' => self.literal(4, Value::Null),
            _ => self.number(),
        };
        self.skip_ws();
        value
    }

    fn literal(&mut self, len: usize, value: Value) -> Value {
        self.pos += len;
        value
    }

    fn object(&mut self) -> Value {
        let mut map = Map::new();
        self.pos += 1;
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return Value::Object(map);
        }
        loop {
            let key = self.string();
            self.skip_ws();
            self.pos += 1; // ':'
            self.skip_ws();
            let value = self.value();
            map.insert(key, value);
            let separator = self.peek();
            self.pos += 1;
            if separator == b'}' {
                return Value::Object(map);
            }
            self.skip_ws();
        }
    }

    fn array(&mut self) -> Value {
        let mut items = Vec::new();
        self.pos += 1;
        self.skip_ws();
        if self.peek() == b']' {
            self.pos += 1;
            return Value::Array(items);
        }
        loop {
            items.push(self.value());
            let separator = self.peek();
            self.pos += 1;
            if separator == b']' {
                return Value::Array(items);
            }
            self.skip_ws();
        }
    }

    fn string(&mut self) -> String {
        let start = self.pos;
        self.pos += 1;
        loop {
            match self.peek() {
                b'\\' => self.pos += 2,
                b'"' => {
                    self.pos += 1;
                    break;
                }
                _ => self.pos += 1,
            }
        }
        serde_json::from_str(&self.src[start..self.pos]).unwrap_or_default()
    }

    fn number(&mut self) -> Value {
        let start = self.pos;
        while self
            .text
            .get(self.pos)
            .is_some_and(|b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
        {
            self.pos += 1;
        }
        let token = &self.src[start..self.pos];
        if let Some(exact) = exact_exponent_integer(token) {
            return Value::from(exact);
        }
        serde_json::from_str(token).unwrap_or(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exponent_integers_above_2_pow_53_are_exact() {
        let v = parse_json(r#"{"a": 9.007199254740993e15, "b": 9007199254740993e0}"#).unwrap();
        assert_eq!(v["a"], json!(9007199254740993_i64));
        assert_eq!(v["b"], json!(9007199254740993_i64));
        let v = parse_json("[-9.007199254740993E+15]").unwrap();
        assert_eq!(v[0], json!(-9007199254740993_i64));
        let v = parse_json("[9.223372036854775807e18]").unwrap();
        assert_eq!(v[0], json!(i64::MAX));
    }

    #[test]
    fn numbers_with_fraction_digits_left_stay_f64() {
        let v = parse_json(r#"{"a": 90071992547409930e-1}"#).unwrap();
        assert!(v["a"].is_f64());
        assert_eq!(v["a"].as_f64(), Some(9007199254740992.0));
        let v = parse_json(r#"{"a": 9007199254740993.0}"#).unwrap();
        assert!(v["a"].is_f64());
    }

    #[test]
    fn numbers_beyond_i64_stay_f64() {
        let v = parse_json(r#"{"a": 9.3e18, "b": 1e300}"#).unwrap();
        assert!(v["a"].is_f64());
        assert!(v["b"].is_f64());
    }

    #[test]
    fn small_exponent_integers_keep_serde_reading() {
        let v = parse_json(r#"{"a": 1e2, "b": 9.007199254740993e15}"#).unwrap();
        assert!(v["a"].is_f64());
        assert_eq!(v["b"], json!(9007199254740993_i64));
    }

    #[test]
    fn other_values_match_serde_json() {
        let text = r#" { "s": "a\"b\\c\u00e9\ud83d\ude00", "t": true, "f": false, "n": null,
            "arr": [1, -2.5, 3e-7, [], {}, [ { "k" : "v" } ]], "dup": 1, "dup": 9.007199254740993e15,
            "o": {"x": 9.2e18, "y": "9.007199254740993e15"} } "#;
        let ours = parse_json(text).unwrap();
        let mut theirs: Value = serde_json::from_str(text).unwrap();
        theirs["dup"] = json!(9007199254740993_i64);
        theirs["o"]["x"] = json!(9200000000000000000_i64);
        assert_eq!(ours, theirs);
    }

    #[test]
    fn inputs_without_lossy_numbers_are_unchanged() {
        for text in [r#"{"a": 1}"#, "[1.5, -0.0, 2e10]", r#""x""#, "null"] {
            assert_eq!(
                parse_json(text).unwrap(),
                serde_json::from_str::<Value>(text).unwrap()
            );
        }
    }

    #[test]
    fn invalid_json_is_rejected() {
        for text in [
            "",
            "{",
            "[1,]",
            "01",
            r#"{"a" 1}"#,
            "1e",
            "9.007199254740993e15 x",
        ] {
            assert!(parse_json(text).is_err(), "{text}");
        }
    }

    #[test]
    fn exact_exponent_integer_rules() {
        assert_eq!(
            exact_exponent_integer("9.007199254740993e15"),
            Some(9007199254740993)
        );
        assert_eq!(exact_exponent_integer("9007199254740993"), None);
        assert_eq!(exact_exponent_integer("1e2"), None);
        assert_eq!(exact_exponent_integer("9.3e18"), None);
        assert_eq!(exact_exponent_integer("0e99999"), None);
        assert_eq!(exact_exponent_integer("1e99999"), None);
        assert_eq!(exact_exponent_integer("1.5e-3"), None);
    }
}
