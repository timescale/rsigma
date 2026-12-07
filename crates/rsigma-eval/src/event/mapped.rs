//! A field-name-remapping [`Event`] view.
//!
//! Schema routing runs detection in a per-schema engine (the schema's pipeline
//! is applied to the rules) but feeds every detection into one shared,
//! Sigma-native correlation store. The correlation layer extracts group-by and
//! value fields from the event by their Sigma-native names (for example
//! `User`), but a routed event carries the schema's field names (for example
//! ECS `user.name`). [`MappedEvent`] bridges that gap: it rewrites a configured
//! set of field names on read so the shared correlation layer reads the right
//! values regardless of the event's schema.
//!
//! Only [`Event::get_field`] is remapped. The keyword-search, serialization,
//! and [`Event::event_id`] methods delegate to the inner event unchanged: detection already ran in the
//! routed engine, so correlation only needs field lookups.

use std::borrow::Cow;
use std::collections::HashMap;

use serde_json::Value;

use super::{Event, EventValue, FieldKeyBudget, FieldKeyOverflow};

/// An [`Event`] that rewrites field names via a `Sigma -> [event field]` map
/// before reading from the inner event.
pub struct MappedEvent<'a, E: Event + ?Sized> {
    inner: &'a E,
    /// Logical (Sigma) field name -> one or more event field names to try in
    /// order. A one-to-many pipeline mapping yields several candidates; the
    /// first present value wins.
    mapping: &'a HashMap<String, Vec<String>>,
}

impl<'a, E: Event + ?Sized> MappedEvent<'a, E> {
    /// Wrap `inner`, remapping field names via `mapping`. An empty mapping
    /// makes this a transparent pass-through.
    pub fn new(inner: &'a E, mapping: &'a HashMap<String, Vec<String>>) -> Self {
        Self { inner, mapping }
    }
}

impl<E: Event + ?Sized> Event for MappedEvent<'_, E> {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        if let Some(targets) = self.mapping.get(path) {
            for target in targets {
                if let Some(value) = self.inner.get_field(target) {
                    return Some(value);
                }
            }
            // Mapped but no target present: fall back to the original name so
            // a field the pipeline did not rename still resolves.
            return self.inner.get_field(path);
        }
        self.inner.get_field(path)
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.inner.any_string_value(pred)
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.inner.all_string_values()
    }

    fn visit_string_values(&self, visit: &mut dyn FnMut(&str)) {
        self.inner.visit_string_values(visit)
    }

    fn to_json(&self) -> Value {
        self.inner.to_json()
    }

    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        self.inner.field_keys()
    }

    fn visit_field_keys(
        &self,
        budget: &FieldKeyBudget,
        visit: &mut dyn FnMut(&str),
    ) -> FieldKeyOverflow {
        self.inner.visit_field_keys(budget, visit)
    }

    fn has_any_field(&self) -> bool {
        self.inner.has_any_field()
    }

    fn top_level_keys(&self) -> Option<Vec<Cow<'_, str>>> {
        self.inner.top_level_keys()
    }

    fn visit_top_level_keys(&self, visit: &mut dyn FnMut(&str)) -> bool {
        self.inner.visit_top_level_keys(visit)
    }

    fn event_id(&self) -> Option<String> {
        self.inner.event_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::JsonEvent;
    use serde_json::json;

    fn map(pairs: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(k, vs)| {
                (
                    (*k).to_string(),
                    vs.iter().map(|s| (*s).to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn remaps_field_to_schema_name() {
        let v = json!({"user": {"name": "alice"}});
        let inner = JsonEvent::borrow(&v);
        let m = map(&[("User", &["user.name"])]);
        let mapped = MappedEvent::new(&inner, &m);
        assert_eq!(
            mapped
                .get_field("User")
                .and_then(|x| x.as_str().map(|s| s.to_string())),
            Some("alice".to_string())
        );
    }

    #[test]
    fn falls_back_to_original_name_when_unmapped() {
        let v = json!({"User": "bob"});
        let inner = JsonEvent::borrow(&v);
        // Sysmon-style event with no field rename: empty mapping passes through.
        let m = HashMap::new();
        let mapped = MappedEvent::new(&inner, &m);
        assert_eq!(
            mapped
                .get_field("User")
                .and_then(|x| x.as_str().map(|s| s.to_string())),
            Some("bob".to_string())
        );
    }

    #[test]
    fn one_to_many_picks_first_present() {
        let v = json!({"source": {"user": {"name": "carol"}}});
        let inner = JsonEvent::borrow(&v);
        let m = map(&[("User", &["user.name", "source.user.name"])]);
        let mapped = MappedEvent::new(&inner, &m);
        assert_eq!(
            mapped
                .get_field("User")
                .and_then(|x| x.as_str().map(|s| s.to_string())),
            Some("carol".to_string())
        );
    }

    /// An event whose id comes only from its `event_id` override.
    struct IdOnly;

    impl Event for IdOnly {
        fn get_field(&self, _path: &str) -> Option<EventValue<'_>> {
            None
        }
        fn any_string_value(&self, _pred: &dyn Fn(&str) -> bool) -> bool {
            false
        }
        fn all_string_values(&self) -> Vec<Cow<'_, str>> {
            Vec::new()
        }
        fn to_json(&self) -> Value {
            panic!("event_id must not serialize the event")
        }
        fn event_id(&self) -> Option<String> {
            Some("h1".to_string())
        }
    }

    fn id_of<E: Event>(event: E) -> Option<String> {
        event.event_id()
    }

    #[test]
    fn event_id_forwards_to_the_inner_event() {
        let m = HashMap::new();
        assert_eq!(id_of(MappedEvent::new(&IdOnly, &m)).as_deref(), Some("h1"));
        assert_eq!(id_of(&IdOnly).as_deref(), Some("h1"));
    }
}
