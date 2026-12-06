//! The committed JSON Schema for [`IrDocument`].
//!
//! The generated schema is post-processed so `format` and `ir_schema_version`
//! are constants and every object with declared properties rejects unknown
//! keys, except objects that already declare `additionalProperties`: the
//! logsource (whose `custom` map is flattened) and map-valued fields.

use schemars::Schema;
use serde_json::Value;

use crate::{HIR_SCHEMA_VERSION, IR_DOCUMENT_FORMAT, IrDocument};

/// The JSON Schema for an [`IrDocument`].
pub fn document_schema() -> Schema {
    let schema = schemars::schema_for!(IrDocument);
    let mut value = schema.to_value();
    apply_constants(&mut value);
    close_objects(&mut value);
    value
        .try_into()
        .expect("the post-processed schema is a JSON object")
}

fn apply_constants(value: &mut Value) {
    let Some(root) = value.as_object_mut() else {
        return;
    };
    let Some(properties) = root.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };
    if let Some(format) = properties.get_mut("format").and_then(Value::as_object_mut) {
        format.insert(
            "const".to_string(),
            Value::String(IR_DOCUMENT_FORMAT.to_string()),
        );
    }
    if let Some(version) = properties
        .get_mut("ir_schema_version")
        .and_then(Value::as_object_mut)
    {
        version.insert("const".to_string(), Value::from(HIR_SCHEMA_VERSION));
    }
}

fn close_objects(value: &mut Value) {
    match value {
        Value::Array(items) => {
            for item in items {
                close_objects(item);
            }
        }
        Value::Object(map) => {
            if map.contains_key("properties") && !map.contains_key("additionalProperties") {
                map.insert("additionalProperties".to_string(), Value::Bool(false));
            }
            for child in map.values_mut() {
                close_objects(child);
            }
        }
        _ => {}
    }
}
