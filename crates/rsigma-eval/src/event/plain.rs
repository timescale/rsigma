use std::borrow::Cow;

use serde_json::Value;

use super::{Event, EventValue, FieldKeyBudget, FieldKeyOverflow};

/// Raw log line event, for keyword matching.
///
/// The line is also the field `_raw`, the one field its JSON form holds, so
/// a rule, a selector, and a template all read the same value. Every other
/// field is absent.
const RAW_FIELD: &str = "_raw";

#[derive(Debug, Clone)]
pub struct PlainEvent {
    raw: String,
}

impl PlainEvent {
    pub fn new(raw: String) -> Self {
        Self { raw }
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }
}

impl Event for PlainEvent {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        (path == RAW_FIELD).then(|| EventValue::Str(Cow::Borrowed(&self.raw)))
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        pred(&self.raw)
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        vec![Cow::Borrowed(&self.raw)]
    }

    fn to_json(&self) -> Value {
        serde_json::json!({ RAW_FIELD: self.raw })
    }

    /// Plain log lines have no structured field surface; the synthetic
    /// `_raw` envelope from `to_json` is not a field operators care about
    /// for coverage analysis.
    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        Vec::new()
    }

    fn visit_field_keys(
        &self,
        _budget: &FieldKeyBudget,
        _visit: &mut dyn FnMut(&str),
    ) -> FieldKeyOverflow {
        FieldKeyOverflow::default()
    }

    fn has_any_field(&self) -> bool {
        false
    }

    fn top_level_keys(&self) -> Option<Vec<Cow<'_, str>>> {
        Some(vec![Cow::Borrowed(RAW_FIELD)])
    }

    fn visit_top_level_keys(&self, visit: &mut dyn FnMut(&str)) -> bool {
        visit(RAW_FIELD);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plain_get_field_reads_only_raw() {
        let event = PlainEvent::new("raw log line".into());
        assert_eq!(event.get_field("anything"), None);
        assert_eq!(
            event.get_field("_raw"),
            Some(EventValue::Str(Cow::Borrowed("raw log line")))
        );
        assert_eq!(event.top_level_keys(), Some(vec![Cow::Borrowed("_raw")]));
    }

    #[test]
    fn plain_keyword_search() {
        let event = PlainEvent::new("error: disk full".into());
        assert!(event.any_string_value(&|s| s.contains("disk")));
        assert!(!event.any_string_value(&|s| s.contains("memory")));
    }

    #[test]
    fn plain_field_keys_is_empty() {
        let event = PlainEvent::new("error: disk full".into());
        assert!(event.field_keys().is_empty());
    }

    #[test]
    fn plain_to_json() {
        let event = PlainEvent::new("hello".into());
        assert_eq!(event.to_json(), json!({"_raw": "hello"}));
    }
}
