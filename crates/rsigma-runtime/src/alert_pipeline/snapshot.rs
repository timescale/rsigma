//! Versioned persistence snapshot for the alert pipeline.
//!
//! Captures the four pieces of mutable state (dedup active alerts, open
//! incidents, dynamic silences, inhibition active sources) in a single
//! serializable struct. The entity index and cardinality counters are not
//! persisted; the index is rebuilt from the restored incidents on boot.

use std::fmt;

use serde::de::{self, DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use super::dedup::DedupSnap;
use super::grouping::Incident;
use super::inhibit::InhibitSourceSnap;
use super::silence::SilenceSnap;

/// Bumped when the snapshot layout changes. Restore reads every version up to
/// this one; a newer version logs a warning and the daemon starts with fresh
/// state.
pub const SNAPSHOT_VERSION: u32 = 3;

/// Deepest nesting the alert pipeline keeps in a retained value (a dedup
/// sample or field, an incident's `group_by` value or result), and the risk
/// layer in a retained contribution result. An array or
/// object nested deeper is kept as its JSON text. Events parsed at ingest
/// nest far less, so their values are never rewritten.
pub(crate) const MAX_RETAINED_DEPTH: usize = 160;

/// Deepest nesting one snapshot entry may have: a retained value plus the
/// entry's own structure around it.
pub(crate) const MAX_ENTRY_DEPTH: usize = MAX_RETAINED_DEPTH + 16;

/// A point-in-time snapshot of the alert pipeline's mutable state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertPipelineSnapshot {
    /// Snapshot layout version.
    pub version: u32,
    /// Active dedup alerts with their identity keys and display ids (bare
    /// `(fingerprint, alert)` pairs before version 3).
    #[serde(default)]
    pub(crate) dedup: Vec<DedupSnap>,
    /// Open incidents.
    #[serde(default)]
    pub(crate) incidents: Vec<Incident>,
    /// Dynamic (API) silences; static ones are re-seeded from config.
    #[serde(default)]
    pub(crate) silences: Vec<SilenceSnap>,
    /// Inhibition active sources.
    #[serde(default)]
    pub(crate) inhibit_sources: Vec<InhibitSourceSnap>,
}

/// Entries [`AlertPipelineSnapshot::from_json`] could not read, per list.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotSkips {
    /// Dedup active alerts.
    pub dedup: usize,
    /// Open incidents.
    pub incidents: usize,
    /// Dynamic silences.
    pub silences: usize,
    /// Inhibition active sources.
    pub inhibit_sources: usize,
}

impl SnapshotSkips {
    /// Unreadable entries across every list.
    pub fn total(&self) -> usize {
        self.dedup + self.incidents + self.silences + self.inhibit_sources
    }
}

#[derive(Deserialize)]
struct RawSnapshot {
    version: u32,
    #[serde(default)]
    dedup: Vec<Entry>,
    #[serde(default)]
    incidents: Vec<Entry>,
    #[serde(default)]
    silences: Vec<Entry>,
    #[serde(default)]
    inhibit_sources: Vec<Entry>,
}

/// One snapshot entry as a JSON value, or `None` when it nests deeper than
/// [`MAX_ENTRY_DEPTH`].
pub(crate) struct Entry(pub(crate) Option<Value>);

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut too_deep = false;
        let value = Bounded {
            remaining: MAX_ENTRY_DEPTH,
            too_deep: &mut too_deep,
        }
        .deserialize(deserializer)?;
        Ok(Entry((!too_deep).then_some(value)))
    }
}

/// Reads a JSON value holding at most `remaining` levels of arrays and
/// objects. A deeper collection is skipped without recursing and sets
/// `too_deep`.
struct Bounded<'a> {
    remaining: usize,
    too_deep: &'a mut bool,
}

impl Bounded<'_> {
    fn child(&mut self) -> Bounded<'_> {
        Bounded {
            remaining: self.remaining - 1,
            too_deep: self.too_deep,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Bounded<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> de::Visitor<'de> for Bounded<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Value, A::Error> {
        if self.remaining == 0 {
            *self.too_deep = true;
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(Value::Null);
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.child())? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        if self.remaining == 0 {
            *self.too_deep = true;
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(Value::Null);
        }
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(self.child())?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

impl AlertPipelineSnapshot {
    /// An empty snapshot at [`SNAPSHOT_VERSION`].
    pub fn empty() -> Self {
        AlertPipelineSnapshot {
            version: SNAPSHOT_VERSION,
            dedup: Vec::new(),
            incidents: Vec::new(),
            silences: Vec::new(),
            inhibit_sources: Vec::new(),
        }
    }

    /// Parse a persisted snapshot entry by entry.
    ///
    /// Only the outer layout and `version` must be readable. An entry that
    /// fails to parse, or nests deeper than any snapshot the daemon writes,
    /// is logged, counted in the returned [`SnapshotSkips`], and left out, so
    /// the rest of the state still restores. A version this build does not
    /// read yields an empty snapshot carrying that version, which
    /// [`AlertPipeline::restore`](super::AlertPipeline::restore) refuses.
    pub fn from_json(json: &str) -> Result<(Self, SnapshotSkips), String> {
        let parse = || -> serde_json::Result<RawSnapshot> {
            // Entries bound their own depth and skip deeper input without
            // recursing, and may nest past the default limit of 128 levels.
            let mut de = serde_json::Deserializer::from_str(json);
            de.disable_recursion_limit();
            let raw = RawSnapshot::deserialize(&mut de)?;
            de.end()?;
            Ok(raw)
        };
        let raw = parse().map_err(|e| format!("deserialize alert-pipeline snapshot: {e}"))?;
        let mut snapshot = AlertPipelineSnapshot {
            version: raw.version,
            ..AlertPipelineSnapshot::empty()
        };
        let mut skips = SnapshotSkips::default();
        if !matches!(raw.version, 1..=SNAPSHOT_VERSION) {
            return Ok((snapshot, skips));
        }
        snapshot.dedup = parse_entries(raw.dedup, "dedup", &mut skips.dedup);
        snapshot.incidents = parse_entries(raw.incidents, "incident", &mut skips.incidents);
        snapshot.silences = parse_entries(raw.silences, "silence", &mut skips.silences);
        snapshot.inhibit_sources = parse_entries(
            raw.inhibit_sources,
            "inhibit_source",
            &mut skips.inhibit_sources,
        );
        Ok((snapshot, skips))
    }
}

fn parse_entries<T: DeserializeOwned>(
    entries: Vec<Entry>,
    kind: &'static str,
    skipped: &mut usize,
) -> Vec<T> {
    let mut out = Vec::with_capacity(entries.len());
    for (index, Entry(value)) in entries.into_iter().enumerate() {
        let parsed = match value {
            Some(value) => serde_json::from_value(value).map_err(|e| e.to_string()),
            None => Err(format!("nested deeper than {MAX_ENTRY_DEPTH} levels")),
        };
        match parsed {
            Ok(entry) => out.push(entry),
            Err(error) => {
                tracing::warn!(
                    kind,
                    index,
                    error = %error,
                    "Skipping an unreadable alert-pipeline snapshot entry"
                );
                *skipped += 1;
            }
        }
    }
    out
}

/// Keep at most [`MAX_RETAINED_DEPTH`] levels of nesting in `value`, storing
/// each array or object below that as its JSON text.
pub(crate) fn bound_depth(value: &mut Value) {
    fn walk(value: &mut Value, remaining: usize) {
        match value {
            Value::Array(_) | Value::Object(_) if remaining == 0 => {
                *value = Value::String(value.to_string());
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, remaining - 1);
                }
            }
            Value::Object(map) => {
                for item in map.values_mut() {
                    walk(item, remaining - 1);
                }
            }
            _ => {}
        }
    }
    walk(value, MAX_RETAINED_DEPTH);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(depth: usize) -> Value {
        let mut value = Value::from("leaf");
        for _ in 0..depth {
            value = serde_json::json!({ "k": value });
        }
        value
    }

    fn entries(json: &str) -> Vec<Option<Value>> {
        let mut de = serde_json::Deserializer::from_str(json);
        de.disable_recursion_limit();
        Vec::<Entry>::deserialize(&mut de)
            .unwrap()
            .into_iter()
            .map(|Entry(value)| value)
            .collect()
    }

    #[test]
    fn an_entry_reads_up_to_the_entry_depth() {
        let at_limit = nested(MAX_ENTRY_DEPTH);
        let over = nested(MAX_ENTRY_DEPTH + 1);
        let mixed = format!(r#"[{at_limit},{over},{{"a":"[[{{{{","b":[1,[2]]}}]"#);
        assert_eq!(
            entries(&mixed),
            vec![
                Some(at_limit),
                None,
                Some(serde_json::json!({"a": "[[{{", "b": [1, [2]]})),
            ]
        );
        let far_over = format!("[{}{}]", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(entries(&far_over), vec![None]);
    }

    #[test]
    fn an_entry_keeps_serde_json_private_keys_as_written() {
        let json = r#"[{"$serde_json::private::RawValue":"{\"a\":1}"},{"$serde_json::private::Number":"1"}]"#;
        assert_eq!(
            entries(json),
            vec![
                Some(serde_json::json!({"$serde_json::private::RawValue": "{\"a\":1}"})),
                Some(serde_json::json!({"$serde_json::private::Number": "1"})),
            ]
        );
    }

    #[test]
    fn bound_depth_keeps_shallow_values_and_stringifies_deep_subtrees() {
        let mut shallow = nested(MAX_RETAINED_DEPTH);
        let before = shallow.clone();
        bound_depth(&mut shallow);
        assert_eq!(shallow, before);

        let mut deep = nested(MAX_RETAINED_DEPTH + 3);
        bound_depth(&mut deep);
        let mut cursor = &deep;
        for _ in 0..MAX_RETAINED_DEPTH {
            cursor = &cursor["k"];
        }
        let text = cursor
            .as_str()
            .expect("the subtree below the bound is text");
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), nested(3));
    }

    #[test]
    fn an_unreadable_entry_is_skipped_and_counted() {
        let json = r#"{"version":3,"silences":[{"id":"ok","matchers":[{"selector":"rule","op":"=","value":"r"}],"starts_at":null,"ends_at":null,"created_by":null,"comment":null},{"id":7}]}"#;
        let (snap, skips) = AlertPipelineSnapshot::from_json(json).unwrap();
        assert_eq!(snap.silences.len(), 1);
        assert_eq!(skips.silences, 1);
        assert_eq!(skips.total(), 1);
    }

    #[test]
    fn an_entry_deeper_than_any_written_snapshot_is_skipped() {
        let deep = nested(MAX_ENTRY_DEPTH + 1).to_string();
        let json = format!(r#"{{"version":3,"silences":[{deep}]}}"#);
        let (snap, skips) = AlertPipelineSnapshot::from_json(&json).unwrap();
        assert!(snap.silences.is_empty());
        assert_eq!(skips.silences, 1);
    }

    #[test]
    fn an_unknown_version_parses_no_entries() {
        let (snap, skips) =
            AlertPipelineSnapshot::from_json(r#"{"version":99,"dedup":[1,2]}"#).unwrap();
        assert_eq!(snap.version, 99);
        assert!(snap.dedup.is_empty());
        assert_eq!(skips.total(), 0);
    }

    #[test]
    fn a_broken_outer_layout_is_an_error() {
        assert!(AlertPipelineSnapshot::from_json(r#"{"dedup":[]}"#).is_err());
        assert!(AlertPipelineSnapshot::from_json("not json").is_err());
    }
}
