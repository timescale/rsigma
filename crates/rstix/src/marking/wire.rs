//! Wire JSON helpers for marking resolution on custom objects.

use std::str::FromStr;

use crate::core::{IdentityId, MarkingDefinitionId, StixId};
use crate::model::common::GranularMarking;
use crate::model::stix_object::CustomStixObject;

/// Markings read from a custom object's wire JSON, with every entry that is
/// not a marking-definition id or a granular marking, as written.
pub(crate) struct CustomMarkings<T> {
    pub(crate) valid: Vec<T>,
    pub(crate) invalid: Vec<String>,
}

pub(crate) fn custom_object_marking_refs(
    custom: &CustomStixObject,
) -> CustomMarkings<MarkingDefinitionId> {
    read_list(custom.raw.get("object_marking_refs"), |item| {
        item.as_str()
            .and_then(|value| StixId::from_str(value).ok())
            .and_then(|id| MarkingDefinitionId::from_stix_id(id).ok())
    })
}

pub(crate) fn custom_granular_markings(
    custom: &CustomStixObject,
) -> CustomMarkings<GranularMarking> {
    read_list(custom.raw.get("granular_markings"), |item| {
        serde_json::from_value(item.clone()).ok()
    })
}

pub(crate) fn custom_created_by_ref(custom: &CustomStixObject) -> Option<IdentityId> {
    custom
        .raw
        .get("created_by_ref")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| {
            StixId::from_str(value)
                .ok()
                .and_then(|id| IdentityId::from_stix_id(id).ok())
        })
}

/// Read each item of a list property with `read`. A property that is not a
/// list, and each item `read` rejects, is kept as invalid.
fn read_list<T>(
    value: Option<&serde_json::Value>,
    read: impl Fn(&serde_json::Value) -> Option<T>,
) -> CustomMarkings<T> {
    let mut markings = CustomMarkings {
        valid: Vec::new(),
        invalid: Vec::new(),
    };
    match value {
        None => {}
        Some(serde_json::Value::Array(items)) => {
            for item in items {
                match read(item) {
                    Some(parsed) => markings.valid.push(parsed),
                    None => markings.invalid.push(item.to_string()),
                }
            }
        }
        Some(other) => markings.invalid.push(other.to_string()),
    }
    markings
}
