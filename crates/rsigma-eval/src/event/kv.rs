use std::borrow::Cow;

use serde_json::Value;

use super::{Event, EventValue, FieldKeyBudget, FieldKeyOverflow};

/// Flat key-value event (e.g., from logfmt, syslog structured data).
///
/// No nested access (no dot-notation traversal), no arrays.
/// All values are strings.
///
/// A key that appears more than once keeps its first value. The later
/// occurrences are dropped when the event is built, so field lookups, keyword
/// matching, and [`Event::to_json`] all see the same single value.
/// [`KvEvent::new_counted`] reports how many were dropped.
#[derive(Debug, Clone)]
pub struct KvEvent {
    fields: Vec<(String, String)>,
}

/// Key count above which duplicate detection switches from a pairwise scan to
/// a hash set.
const DEDUP_LINEAR_MAX: usize = 24;

/// Words in the duplicate filter, one bit per [`key_class`].
const FILTER_WORDS: usize = 16;

/// A bit of the duplicate filter, hashed from a key's length and first and
/// last bytes: equal keys get the same bit.
fn key_class(key: &str) -> usize {
    let bytes = key.as_bytes();
    let first = u32::from(bytes.first().copied().unwrap_or(0));
    let last = u32::from(bytes.last().copied().unwrap_or(0));
    let mixed = (bytes.len() as u32 | first << 8 | last << 16).wrapping_mul(0x9E37_79B1);
    (mixed >> (32 - (FILTER_WORDS * 64).trailing_zeros())) as usize
}

/// Whether two keys share a [`key_class`], the only way a key can repeat.
fn may_repeat(fields: &[(String, String)]) -> bool {
    let mut filter = [0u64; FILTER_WORDS];
    for (key, _) in fields {
        let class = key_class(key);
        let (word, bit) = (&mut filter[class >> 6], 1u64 << (class & 63));
        if *word & bit != 0 {
            return true;
        }
        *word |= bit;
    }
    false
}

impl KvEvent {
    /// Build an event from key-value pairs in input order. A repeated key
    /// keeps its first value.
    pub fn new(fields: Vec<(String, String)>) -> Self {
        Self::new_counted(fields).0
    }

    /// Like [`KvEvent::new`], also returning how many later occurrences of
    /// a repeated key were dropped.
    pub fn new_counted(mut fields: Vec<(String, String)>) -> (Self, usize) {
        let before = fields.len();
        if !may_repeat(&fields) {
            return (Self { fields }, 0);
        }
        if before <= DEDUP_LINEAR_MAX {
            // Keys rarely repeat: a key whose filter bit is new is unique, and
            // only the rest are compared with the keys kept before them.
            let mut filter = [0u64; FILTER_WORDS];
            let mut kept = 0;
            for i in 0..before {
                let class = key_class(&fields[i].0);
                let (word, bit) = (class >> 6, 1u64 << (class & 63));
                let repeat = filter[word] & bit != 0
                    && fields[..kept].iter().any(|(k, _)| *k == fields[i].0);
                filter[word] |= bit;
                if !repeat {
                    if kept != i {
                        fields.swap(kept, i);
                    }
                    kept += 1;
                }
            }
            fields.truncate(kept);
        } else {
            let keep: Vec<bool> = {
                let mut seen = std::collections::HashSet::with_capacity(before);
                fields
                    .iter()
                    .map(|(k, _)| seen.insert(k.as_str()))
                    .collect()
            };
            let mut keep = keep.into_iter();
            fields.retain(|_| keep.next().unwrap_or(false));
        }
        let dropped = before - fields.len();
        (Self { fields }, dropped)
    }

    /// The fields in input order, each key once.
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }
}

impl Event for KvEvent {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        self.fields
            .iter()
            .find(|(k, _)| k == path)
            .map(|(_, v)| EventValue::Str(Cow::Borrowed(v.as_str())))
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.fields.iter().any(|(_, v)| pred(v.as_str()))
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.fields
            .iter()
            .map(|(_, v)| Cow::Borrowed(v.as_str()))
            .collect()
    }

    fn to_json(&self) -> Value {
        let map: serde_json::Map<String, Value> = self
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        Value::Object(map)
    }

    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        let mut keys = Vec::new();
        super::visit_flat_field_keys(
            self.fields.iter().map(|(k, _)| k.as_str()),
            &FieldKeyBudget::default(),
            &mut |key| keys.push(Cow::Borrowed(key)),
        );
        keys
    }

    fn visit_field_keys(
        &self,
        budget: &FieldKeyBudget,
        visit: &mut dyn FnMut(&str),
    ) -> FieldKeyOverflow {
        super::visit_flat_field_keys(
            self.fields.iter().map(|(k, _)| k.as_str()),
            budget,
            &mut |key| visit(key),
        )
    }

    fn has_any_field(&self) -> bool {
        !self.fields.is_empty()
    }

    fn top_level_keys(&self) -> Option<Vec<Cow<'_, str>>> {
        Some(
            self.fields
                .iter()
                .map(|(k, _)| Cow::Borrowed(k.as_str()))
                .collect(),
        )
    }

    fn visit_top_level_keys(&self, visit: &mut dyn FnMut(&str)) -> bool {
        for (key, _) in &self.fields {
            visit(key);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kv_get_field() {
        let event = KvEvent::new(vec![
            ("host".into(), "web01".into()),
            ("status".into(), "200".into()),
        ]);
        assert_eq!(
            event.get_field("host"),
            Some(EventValue::Str(Cow::Borrowed("web01")))
        );
        assert_eq!(event.get_field("missing"), None);
    }

    #[test]
    fn kv_all_string_values() {
        let event = KvEvent::new(vec![("a".into(), "one".into()), ("b".into(), "two".into())]);
        let vals = event.all_string_values();
        assert_eq!(vals.len(), 2);
    }

    #[test]
    fn kv_to_json() {
        let event = KvEvent::new(vec![("key".into(), "val".into())]);
        let j = event.to_json();
        assert_eq!(j, json!({"key": "val"}));
    }

    fn repeated(n: usize) -> Vec<(String, String)> {
        let mut fields: Vec<(String, String)> =
            (0..n).map(|i| (format!("k{i}"), format!("v{i}"))).collect();
        fields.insert(1, ("user".into(), "alice".into()));
        fields.push(("user".into(), "mallory".into()));
        fields.push(("k0".into(), "late".into()));
        fields
    }

    #[test]
    fn a_repeated_key_keeps_its_first_value_in_every_view() {
        for n in [2, 40] {
            let (event, dropped) = KvEvent::new_counted(repeated(n));
            assert_eq!(dropped, 2);
            assert_eq!(
                event.get_field("user"),
                Some(EventValue::Str(Cow::Borrowed("alice")))
            );
            assert_eq!(event.to_json()["user"], json!("alice"));
            assert_eq!(event.to_json()["k0"], json!("v0"));
            assert!(!event.any_string_value(&|s| s == "mallory" || s == "late"));
            assert!(!event.all_string_values().iter().any(|s| s == "mallory"));
            let keys: Vec<String> = event.field_keys().iter().map(|k| k.to_string()).collect();
            assert_eq!(keys.iter().filter(|k| *k == "user").count(), 1);
            assert_eq!(keys[0], "k0");
            assert_eq!(keys[1], "user");
        }
    }

    #[test]
    fn kv_field_keys() {
        let event = KvEvent::new(vec![
            ("host".into(), "web01".into()),
            ("status".into(), "200".into()),
        ]);
        let keys: Vec<String> = event.field_keys().iter().map(|c| c.to_string()).collect();
        assert_eq!(keys, vec!["host", "status"]);
    }
}
