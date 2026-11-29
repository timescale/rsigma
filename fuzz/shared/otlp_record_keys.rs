//! Shared by the OTLP fuzz targets: a flattened log record's metadata keys
//! come only from the record, its resource, and its scope, never from the
//! body or the attributes.

use rsigma_runtime::{ExportLogsServiceRequest, LogRecordConverter};
use serde_json::Value;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Settle every record of `request` with `converter`, check each accepted
/// event's size and metadata keys against its record, and return the
/// accepted count and the bytes they hold.
pub fn settle_and_check(
    request: &ExportLogsServiceRequest,
    converter: &mut LogRecordConverter<'_>,
    max_record_bytes: usize,
) -> (u64, usize) {
    let mut accepted = 0u64;
    let mut produced = 0usize;
    for resource_logs in &request.resource_logs {
        let resource_keys: Vec<String> = resource_logs
            .resource
            .iter()
            .flat_map(|r| &r.attributes)
            .filter(|kv| kv.value.is_some())
            .map(|kv| format!("resource.{}", kv.key))
            .collect();
        for scope_logs in &resource_logs.scope_logs {
            let scope = scope_logs.scope.as_ref();
            for record in &scope_logs.log_records {
                let Some(settled) = converter.next_record() else {
                    return (accepted, produced);
                };
                let Some(event) = settled else {
                    continue;
                };
                assert!(event.payload.len() <= max_record_bytes);
                accepted += 1;
                produced += event.payload.len();
                let json: Value = serde_json::from_str(&event.payload)
                    .expect("a converted OTLP log record is valid JSON");
                let map = json.as_object().expect("a flattened record is an object");

                for key in map.keys() {
                    if key.starts_with("resource.") {
                        assert!(resource_keys.contains(key), "{key} not from the resource");
                    }
                }
                for key in ["@timestamp", "resource", "scope"] {
                    assert!(!map.contains_key(key), "{key} written from content");
                }
                let expect = |key: &str, value: Option<Value>| {
                    assert_eq!(map.get(key), value.as_ref(), "{key}");
                };
                assert_eq!(map.contains_key("timestamp"), record.time_unix_nano != 0);
                assert_eq!(
                    map.contains_key("observed_timestamp"),
                    record.observed_time_unix_nano != 0
                );
                expect(
                    "severity_number",
                    (record.severity_number != 0).then(|| record.severity_number.into()),
                );
                expect(
                    "severity_text",
                    (!record.severity_text.is_empty()).then(|| record.severity_text.clone().into()),
                );
                expect(
                    "trace_id",
                    (!record.trace_id.is_empty()).then(|| hex(&record.trace_id).into()),
                );
                expect(
                    "span_id",
                    (!record.span_id.is_empty()).then(|| hex(&record.span_id).into()),
                );
                if map.contains_key("body") {
                    assert!(record.body.is_some(), "body written from content");
                }
                let name = scope.map(|s| s.name.as_str()).unwrap_or_default();
                let version = scope.map(|s| s.version.as_str()).unwrap_or_default();
                expect("scope.name", (!name.is_empty()).then(|| name.into()));
                expect(
                    "scope.version",
                    (!version.is_empty()).then(|| version.into()),
                );
            }
        }
    }
    assert!(converter.next_record().is_none(), "every record is settled");
    (accepted, produced)
}
