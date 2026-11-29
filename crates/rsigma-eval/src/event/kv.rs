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
    aliases: Option<&'static KvAliases>,
    /// Bit `i` is set when alias `i` resolves.
    resolved: u32,
    duplicates: u32,
}

/// Alternative names a [`KvEvent`] answers to: `(alias, name)` pairs, at
/// most 32. See [`KvEvent::with_aliases`].
#[derive(Debug)]
pub struct KvAliases(&'static [(&'static str, &'static str)]);

impl KvAliases {
    /// A table of `(alias, name)` pairs. Pairs past the 32nd are ignored.
    pub const fn new(pairs: &'static [(&'static str, &'static str)]) -> Self {
        let pairs = if pairs.len() > 32 {
            pairs.split_at(32).0
        } else {
            pairs
        };
        KvAliases(pairs)
    }
}

/// Key count above which duplicate detection switches from a pairwise scan to
/// a hash set.
const DEDUP_LINEAR_MAX: usize = 24;

/// Length, first byte, and last byte of a key: equal keys have equal
/// signatures.
fn key_signature(key: &str) -> u64 {
    let bytes = key.as_bytes();
    let first = u64::from(bytes.first().copied().unwrap_or(0));
    let last = u64::from(bytes.last().copied().unwrap_or(0));
    ((bytes.len() as u64) << 16) | (first << 8) | last
}

impl KvEvent {
    /// Build an event from key-value pairs in input order. A repeated key
    /// keeps its first value.
    pub fn new(mut fields: Vec<(String, String)>) -> Self {
        let before = fields.len();
        if before <= DEDUP_LINEAR_MAX {
            // Compare a cheap signature first; keys rarely repeat.
            let mut signatures = [0u64; DEDUP_LINEAR_MAX];
            let mut kept = 0;
            for i in 0..before {
                let signature = key_signature(&fields[i].0);
                let repeat =
                    (0..kept).any(|j| signatures[j] == signature && fields[j].0 == fields[i].0);
                if !repeat {
                    signatures[kept] = signature;
                    fields.swap(kept, i);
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
        Self {
            duplicates: u32::try_from(before - fields.len()).unwrap_or(u32::MAX),
            fields,
            aliases: None,
            resolved: 0,
        }
    }

    /// Also answer to each `(alias, name)` in `aliases`: when the event has
    /// field `name` and no field called `alias`, `alias` reads the same value,
    /// and the JSON form and field keys list it beside `name`. The value is
    /// not repeated for keyword matching.
    pub fn with_aliases(mut self, aliases: &'static KvAliases) -> Self {
        let (mut present, mut shadowed) = (0u32, 0u32);
        for (key, _) in &self.fields {
            for (i, (alias, name)) in aliases.0.iter().enumerate() {
                if key.len() == name.len() && key == name {
                    present |= 1 << i;
                } else if key.len() == alias.len() && key == alias {
                    shadowed |= 1 << i;
                }
            }
        }
        self.resolved = present & !shadowed;
        self.aliases = Some(aliases);
        self
    }

    /// The fields in input order, each key once. Aliases are not listed.
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// The aliases that resolve, with the fields they name.
    fn resolved_aliases(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let mut bits = self.resolved;
        std::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let i = bits.trailing_zeros();
            bits &= bits - 1;
            Some(self.alias(i))
        })
    }

    /// The field a resolving alias named `path` reads.
    fn alias_target(&self, path: &str) -> Option<&'static str> {
        let mut bits = self.resolved;
        while bits != 0 {
            let (alias, name) = self.alias(bits.trailing_zeros());
            if alias.len() == path.len() && alias == path {
                return Some(name);
            }
            bits &= bits - 1;
        }
        None
    }

    fn keys(&self) -> impl Iterator<Item = &str> {
        self.fields
            .iter()
            .map(|(k, _)| k.as_str())
            .chain(self.resolved_aliases().map(|(alias, _)| alias))
    }

    /// How many later occurrences of a repeated key were dropped.
    pub fn duplicates(&self) -> usize {
        self.duplicates as usize
    }

    fn alias(&self, i: u32) -> (&'static str, &'static str) {
        self.aliases.map_or(("", ""), |table| table.0[i as usize])
    }
}

impl Event for KvEvent {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        self.value(path)
            .or_else(|| self.value(self.alias_target(path)?))
            .map(|v| EventValue::Str(Cow::Borrowed(v)))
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
        let mut map: serde_json::Map<String, Value> = self
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        for (alias, name) in self.resolved_aliases() {
            if let Some(value) = self.value(name) {
                map.insert(alias.to_string(), Value::String(value.to_string()));
            }
        }
        Value::Object(map)
    }

    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        let mut keys = Vec::new();
        super::visit_flat_field_keys(self.keys(), &FieldKeyBudget::default(), &mut |key| {
            keys.push(Cow::Borrowed(key))
        });
        keys
    }

    fn visit_field_keys(
        &self,
        budget: &FieldKeyBudget,
        visit: &mut dyn FnMut(&str),
    ) -> FieldKeyOverflow {
        super::visit_flat_field_keys(self.keys(), budget, &mut |key| visit(key))
    }

    fn has_any_field(&self) -> bool {
        !self.fields.is_empty()
    }

    fn top_level_keys(&self) -> Option<Vec<Cow<'_, str>>> {
        Some(self.keys().map(Cow::Borrowed).collect())
    }

    fn visit_top_level_keys(&self, visit: &mut dyn FnMut(&str)) -> bool {
        for key in self.keys() {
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
    fn an_alias_reads_its_field_in_every_view() {
        static ALIASES: KvAliases =
            KvAliases::new(&[("host", "syslog.host"), ("app", "syslog.app")]);
        let event = KvEvent::new(vec![
            ("syslog.host".into(), "web01".into()),
            ("msg".into(), "hi".into()),
        ])
        .with_aliases(&ALIASES);
        assert_eq!(
            event.get_field("host"),
            Some(EventValue::Str(Cow::Borrowed("web01")))
        );
        assert_eq!(event.get_field("app"), None, "its field is missing");
        assert_eq!(
            event.to_json(),
            json!({"syslog.host": "web01", "msg": "hi", "host": "web01"})
        );
        let keys: Vec<String> = event.field_keys().iter().map(|k| k.to_string()).collect();
        assert_eq!(keys, ["syslog.host", "msg", "host"]);
        assert_eq!(event.top_level_keys().unwrap().len(), 3);
        assert_eq!(event.all_string_values().len(), 2);

        let shadowed = KvEvent::new(vec![
            ("syslog.host".into(), "web01".into()),
            ("host".into(), "own".into()),
        ])
        .with_aliases(&ALIASES);
        assert_eq!(
            shadowed.get_field("host"),
            Some(EventValue::Str(Cow::Borrowed("own")))
        );
        assert_eq!(shadowed.to_json()["host"], "own");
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
