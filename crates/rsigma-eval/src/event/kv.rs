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
/// matching, and [`Event::to_json`] all see the same single value, and
/// [`KvEvent::duplicates`] reports how many were dropped.
#[derive(Debug, Clone)]
pub struct KvEvent {
    fields: Vec<(String, String)>,
    duplicates: usize,
}

/// Key count above which duplicate detection switches from a pairwise scan to
/// a hash set.
const DEDUP_LINEAR_MAX: usize = 16;

impl KvEvent {
    /// Build an event from key-value pairs in input order. A repeated key
    /// keeps its first value.
    pub fn new(mut fields: Vec<(String, String)>) -> Self {
        let before = fields.len();
        if before <= DEDUP_LINEAR_MAX {
            let mut kept = 0;
            for i in 0..before {
                if fields[..kept].iter().all(|(k, _)| *k != fields[i].0) {
                    fields.swap(kept, i);
                    kept += 1;
                }
            }
            fields.truncate(kept);
        } else {
            let mut seen = std::collections::HashSet::with_capacity(before);
            fields.retain(|(k, _)| seen.insert(k.clone()));
        }
        Self {
            duplicates: before - fields.len(),
            fields,
        }
    }

    /// The fields in input order, each key once.
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }

    /// How many later occurrences of a repeated key were dropped.
    pub fn duplicates(&self) -> usize {
        self.duplicates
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
            let event = KvEvent::new(repeated(n));
            assert_eq!(event.duplicates(), 2);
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
