//! EVTX (Windows Event Log) file reader.
//!
//! Opens a `.evtx` file and yields each record as a [`serde_json::Value`],
//! bypassing the line-oriented [`parse_line`](super::parse_line) API since
//! EVTX is a binary format.

use std::fmt;
use std::fs::File;
use std::path::Path;
use std::str::FromStr;

use evtx::{EvtxParser, ParserSettings};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Field layout of records returned by [`EvtxFileReader`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvtxShape {
    /// Windows metadata and payload fields at the top level.
    #[default]
    Flat,
    /// The decoder's original `Event` tree.
    Nested,
    /// Flat fields alongside the original `Event` tree.
    Both,
}

impl fmt::Display for EvtxShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Flat => "flat",
            Self::Nested => "nested",
            Self::Both => "both",
        })
    }
}

impl FromStr for EvtxShape {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "flat" => Ok(Self::Flat),
            "nested" => Ok(Self::Nested),
            "both" => Ok(Self::Both),
            _ => Err(format!(
                "invalid EVTX shape '{s}': expected flat, nested, or both"
            )),
        }
    }
}

fn system_only(key: &str) -> bool {
    matches!(
        key,
        "EventID" | "Channel" | "Provider_Name" | "Computer" | "TimeCreated"
    )
}

impl EvtxShape {
    fn convert(self, mut record: Value) -> Value {
        if self == Self::Nested {
            return record;
        }
        let Value::Object(root) = &mut record else {
            return record;
        };
        let Some(event) = root.get_mut("Event").and_then(Value::as_object_mut) else {
            return record;
        };

        #[cfg(test)]
        tests::CONVERSIONS.set(tests::CONVERSIONS.get() + 1);

        // First payload wins. Reuse the entire map on the usual flat path.
        let mut fields = Map::new();
        if let Some(data) = event.get_mut("EventData").and_then(Value::as_object_mut) {
            fields = if self == Self::Flat {
                std::mem::take(data)
            } else {
                data.clone()
            };
            // Defender emits e.g. "New Value". Keep the literal field and
            // supply the compact Sigma spelling unless it already exists.
            let aliases: Vec<_> = fields
                .keys()
                .filter(|key| key.contains(' '))
                .map(|key| (key.clone(), key.replace(' ', "")))
                .collect();
            for (key, alias) in aliases {
                if !alias.is_empty() && !fields.contains_key(&alias) {
                    fields.insert(alias, fields[&key].clone());
                }
            }
        }
        if let Some(data) = event.get_mut("UserData").and_then(Value::as_object_mut) {
            let data = if self == Self::Flat {
                std::mem::take(data)
            } else {
                data.clone()
            };
            // WMI and other providers wrap fields in a named XML element.
            // Keep the wrapper itself. Direct children take priority.
            for (name, wrapper) in &data {
                if name != "#attributes"
                    && let Some(children) = wrapper.as_object()
                {
                    for (key, value) in children {
                        if !key.starts_with('#') && !data.contains_key(key) {
                            fields.entry(key.as_str()).or_insert_with(|| value.clone());
                        }
                    }
                }
            }
            for (key, value) in data {
                fields.entry(key).or_insert(value);
            }
        }
        // Reserved fields stay absent when their System source is missing.
        fields.retain(|key, _| !system_only(key) && (self == Self::Flat || key != "Event"));
        if let Some(system) = event.get_mut("System").and_then(Value::as_object_mut) {
            self.promote_system(system, &mut fields);
        }

        if self == Self::Both {
            root.extend(fields);
            record
        } else {
            Value::Object(fields)
        }
    }

    fn promote_system(self, system: &mut Map<String, Value>, fields: &mut Map<String, Value>) {
        let mut promote = |name: &str, value: &mut Value| {
            fields.entry(name).or_insert_with(|| {
                if self == Self::Both {
                    value.clone()
                } else {
                    value.take()
                }
            });
        };
        for (key, value) in system {
            let attributes: &[(&str, &str)] = match key.as_str() {
                "EventID" if value.is_object() => {
                    if let Some(id) = value.get_mut("#text") {
                        promote("EventID", id);
                    }
                    &[("Qualifiers", "Qualifiers")]
                }
                "EventID" | "Channel" | "Computer" | "EventRecordID" | "Level" | "Task"
                | "Opcode" | "Keywords" | "Version" => {
                    promote(key, value);
                    continue;
                }
                "Provider" => &[
                    ("Name", "Provider_Name"),
                    ("Guid", "Guid"),
                    ("EventSourceName", "EventSourceName"),
                ],
                "TimeCreated" => &[("SystemTime", "TimeCreated")],
                "Security" => &[("UserID", "UserID")],
                "Correlation" => &[("ActivityID", "ActivityID")],
                "Execution" => &[
                    ("ProcessID", "Execution_ProcessID"),
                    ("ThreadID", "Execution_ThreadID"),
                ],
                _ => continue,
            };
            if let Some(attrs) = value.get_mut("#attributes") {
                for &(attr, name) in attributes {
                    if let Some(v) = attrs.get_mut(attr) {
                        promote(name, v);
                    }
                }
            }
        }
    }
}

/// Error returned by [`EvtxFileReader`] operations.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct EvtxError(#[from] evtx::err::EvtxError);

/// Reader for `.evtx` (Windows Event Log) files.
///
/// Wraps [`evtx::EvtxParser`] and provides an iterator over records as
/// `serde_json::Value`. Records that fail to deserialize are yielded as
/// `Err` values so the caller can decide whether to skip or abort.
pub struct EvtxFileReader {
    parser: EvtxParser<File>,
    shape: EvtxShape,
}

impl EvtxFileReader {
    /// Open an EVTX file with the default [`EvtxShape::Flat`] layout.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EvtxError> {
        Self::open_with_shape(path, EvtxShape::default())
    }

    /// Open an EVTX file with the requested field layout.
    ///
    /// Validates the header on open. Chunks are decoded in the shared Rayon
    /// pool and yielded in file order.
    pub fn open_with_shape(path: impl AsRef<Path>, shape: EvtxShape) -> Result<Self, EvtxError> {
        // The setter resolves zero to the current pool size. Leaving the
        // default zero untouched instead selects the inline chunk path.
        let settings = ParserSettings::default().num_threads(0);
        let parser = EvtxParser::from_path(path)?.with_configuration(settings);
        Ok(Self { parser, shape })
    }

    /// Return an iterator of `Result<Value, EvtxError>` over all records.
    ///
    /// Decode and convert each record on the same chunk worker.
    pub fn records(&mut self) -> impl Iterator<Item = Result<Value, EvtxError>> + '_ {
        let shape = self.shape;
        self.parser
            .serialized_records(move |record| Ok(shape.convert(record?.into_json_value()?.data)))
            .map(|result| result.map_err(EvtxError::from))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde_json::json;

    use super::*;

    thread_local! {
        pub(super) static CONVERSIONS: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn open_nonexistent_returns_error() {
        let result = EvtxFileReader::open("/nonexistent/file.evtx");
        assert!(result.is_err());
    }

    #[test]
    fn shape_names_and_default() {
        assert_eq!(EvtxShape::default(), EvtxShape::Flat);
        for (shape, name) in [
            (EvtxShape::Flat, "flat"),
            (EvtxShape::Nested, "nested"),
            (EvtxShape::Both, "both"),
        ] {
            assert_eq!(name.parse::<EvtxShape>().unwrap(), shape);
            assert_eq!(shape.to_string(), name);
            assert_eq!(serde_json::to_value(shape).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<EvtxShape>(json!(name)).unwrap(),
                shape
            );
        }
        assert!("unknown".parse::<EvtxShape>().is_err());
        assert!(serde_json::from_value::<EvtxShape>(json!("Flat")).is_err());
    }

    #[test]
    fn shape_goldens() {
        let golden: Value =
            serde_json::from_str(include_str!("../../tests/golden/evtx/shapes.json")).unwrap();
        for shape in [EvtxShape::Flat, EvtxShape::Nested, EvtxShape::Both] {
            assert_eq!(
                shape.convert(golden["nested"].clone()),
                golden[shape.to_string()]
            );
        }
    }

    #[test]
    fn payload_precedence_and_reserved_metadata() {
        let record = json!({"Event": {
            "System": {
                "EventID": 4624, "Channel": "Security", "Computer": "host",
                "Provider": {"#attributes": {"Name": "Example"}},
                "TimeCreated": {"#attributes": {"SystemTime": "2026-04-15T16:30:00Z"}},
                "Level": 1, "Task": 2
            },
            "EventData": {
                "Event": "payload", "EventID": 0, "Channel": "other", "TimeCreated": "other",
                "@timestamp": "2026-04-16T10:00:00Z", "Level": 3, "Name": "event"
            },
            "UserData": {
                "Computer": "other", "Provider_Name": "other", "TimeCreated": "other",
                "Level": 4, "Task": 5, "Name": "user"
            }
        }});
        for shape in [EvtxShape::Flat, EvtxShape::Both] {
            let value = shape.convert(record.clone());
            assert_eq!(value["EventID"], 4624);
            assert_eq!(value["Channel"], "Security");
            assert_eq!(value["Computer"], "host");
            assert_eq!(value["Provider_Name"], "Example");
            assert_eq!(value["TimeCreated"], "2026-04-15T16:30:00Z");
            assert_eq!(value["@timestamp"], "2026-04-16T10:00:00Z");
            assert_eq!(value["Level"], 3);
            assert_eq!(value["Task"], 5);
            assert_eq!(value["Name"], "event");
            if shape == EvtxShape::Both {
                assert_eq!(value["Event"], record["Event"]);
            } else {
                assert_eq!(value["Event"], "payload");
            }
        }
    }

    #[test]
    fn compact_defender_names_and_wrapped_wmi_fields_preserve_originals() {
        let record = json!({"Event": {
            "EventData": {"New Value": "change", "Old Value": "other", "OldValue": "direct"},
            "UserData": {"Operation_ClientFailure": {"Operation": "read", "OldValue": "wrapped",
                "#attributes": {"xmlns": "example"}, "Channel": "spoof", "Name": "wrapped"}, "Name": "direct"}
        }});
        for shape in [EvtxShape::Flat, EvtxShape::Both] {
            let v = shape.convert(record.clone());
            assert_eq!(v["New Value"], "change");
            assert_eq!(v["NewValue"], "change");
            assert_eq!(v["OldValue"], "direct");
            assert_eq!(v["Operation"], "read");
            assert_eq!(v["Operation_ClientFailure"]["Operation"], "read");
            assert_eq!(v["Name"], "direct");
            assert!(v.get("#attributes").is_none());
            assert!(v.get("Channel").is_none());
        }
    }

    #[test]
    fn missing_system_fields_cannot_be_supplied_by_payloads() {
        let record = json!({"Event": {
            "System": {"TimeCreated": null},
            "EventData": {"EventID": 42, "Channel": "other", "Computer": "other"},
            "UserData": {"Provider_Name": "other", "TimeCreated": "other", "@timestamp": "fallback"}
        }});
        for shape in [EvtxShape::Flat, EvtxShape::Both] {
            let value = shape.convert(record.clone());
            for key in [
                "EventID",
                "Channel",
                "Computer",
                "Provider_Name",
                "TimeCreated",
            ] {
                assert!(value.get(key).is_none(), "{shape} leaked {key}");
            }
            assert_eq!(value["@timestamp"], "fallback");
        }
    }

    #[test]
    fn conversion_runs_on_multiple_workers_and_preserves_file_order() {
        const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/security.evtx");
        let expected: Vec<_> = EvtxParser::from_path(FIXTURE)
            .unwrap()
            .records_json_value()
            .map(|r| {
                r.map(|rec| rec.data["Event"]["System"]["EventRecordID"].clone())
                    .map_err(|e| e.to_string())
            })
            .collect();
        assert!(
            expected
                .iter()
                .any(|r| r.as_ref().is_ok_and(|id| !id.is_null()))
        );

        // The consumer occupies one thread in install(). Leave two for
        // decoding, and do not require the consumer to decode any chunks.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(3)
            .build()
            .unwrap();
        let actual: Vec<_> = pool.install(|| {
            EvtxFileReader::open(FIXTURE)
                .unwrap()
                .records()
                .map(|r| {
                    r.map(|v| v["EventRecordID"].clone())
                        .map_err(|e| e.to_string())
                })
                .collect()
        });
        assert_eq!(actual, expected);
        let counts = pool.broadcast(|_| CONVERSIONS.get());
        assert!(
            counts.iter().filter(|&&n| n > 0).count() >= 2,
            "conversions per worker: {counts:?}"
        );
        assert_eq!(
            counts.iter().sum::<usize>(),
            actual.iter().filter(|r| r.is_ok()).count()
        );
    }
}
