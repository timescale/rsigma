#![cfg(feature = "schema")]
//! The committed IR document schema must match what the crate generates.

use std::path::Path;

use rsigma_ir::document::document_schema;
use serde_json::Value;

fn sort(value: &mut Value) {
    match value {
        Value::Array(items) => {
            for item in items {
                sort(item);
            }
        }
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            map.clear();
            for (key, mut value) in entries {
                sort(&mut value);
                map.insert(key, value);
            }
        }
        _ => {}
    }
}

fn rendered_schema() -> String {
    let schema = document_schema();
    let mut value = serde_json::to_value(&schema).unwrap();
    sort(&mut value);
    let mut text = serde_json::to_string_pretty(&value).unwrap();
    text.push('\n');
    text
}

fn schema_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/ir-document.schema.json")
}

#[test]
fn generated_schema_matches_committed_file() {
    let text = rendered_schema();
    let path = schema_path();
    if std::env::var("RSIGMA_UPDATE_GOLDEN").is_ok() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let committed = std::fs::read_to_string(&path).expect("committed schema exists");
    assert_eq!(committed, text);
}

fn definition<'a>(schema: &'a Value, name: &str) -> &'a Value {
    schema["$defs"]
        .get(name)
        .unwrap_or_else(|| panic!("missing $defs/{name}"))
}

#[test]
fn object_schemas_are_closed() {
    let schema: Value = serde_json::from_str(&rendered_schema()).unwrap();
    let root = schema.as_object().unwrap();
    assert_eq!(
        root.get("additionalProperties"),
        Some(&Value::Bool(false)),
        "the envelope must reject unknown keys"
    );
    for name in ["IrRule", "IrDetectionItem"] {
        let definition = definition(&schema, name);
        assert_eq!(
            definition.get("additionalProperties"),
            Some(&Value::Bool(false)),
            "{name} must reject unknown keys"
        );
    }
    let logsource = definition(&schema, "LogSource");
    assert_ne!(
        logsource.get("additionalProperties"),
        Some(&Value::Bool(false)),
        "LogSource keeps its flattened custom map open"
    );
    let format = &schema["properties"]["format"];
    assert_eq!(format["const"], "rsigma-ir");
    let version = &schema["properties"]["ir_schema_version"];
    assert_eq!(version["const"], 4);
}
