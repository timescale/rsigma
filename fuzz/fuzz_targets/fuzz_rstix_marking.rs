#![no_main]
//! `MarkingResolver` disclosure checks over arbitrary bundles.
//!
//! The input is parsed as an interop bundle, and its objects are also parsed
//! one by one into a `Bundle::from_objects` bundle, which skips reference
//! checks and so can hold refs nothing resolves. In both, no object or
//! property may be disclosed while a marking it carries is unresolved or
//! claims an unknown TLP level, and an object marked TLP:RED, or TLP:AMBER+STRICT
//! for a third party, is never disclosed. A third party is any identity other
//! than the object's `created_by_ref`, which may be the outsider identity too.

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use rstix::core::{IdentityId, StixId};
use rstix::marking::{DisclosureContext, MarkingResolver};
use rstix::model::meta::{TLP1_RED_ID, TLP2_AMBER_STRICT_ID, TLP2_RED_ID, is_predefined_tlp_marking_id};
use rstix::model::{Bundle, MetaObject, ParseOptions, StixObject};

const OUTSIDER: &str = "identity--00000000-0000-4000-8000-0000000f0f0f";

fn identity(id: &str) -> Option<IdentityId> {
    IdentityId::from_stix_id(id.parse().ok()?).ok()
}

fn strings(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(serde_json::Value::as_array)
        .map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

fn check(bundle: &Bundle) {
    let defined: HashSet<&str> = bundle
        .objects()
        .iter()
        .filter_map(|object| match object {
            StixObject::Meta(MetaObject::MarkingDefinition(marking)) => Some(marking.id.as_str()),
            _ => None,
        })
        .collect();
    let resolver = MarkingResolver::new(bundle);
    let Some(outsider) = identity(OUTSIDER) else {
        return;
    };
    for object in bundle.objects() {
        let Ok(wire) = serde_json::to_value(object) else {
            continue;
        };
        let object_refs = strings(wire.get("object_marking_refs"));
        let granular = wire
            .get("granular_markings")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut refs = object_refs.clone();
        let mut selectors = Vec::new();
        for entry in &granular {
            refs.extend(entry.get("marking_ref").and_then(|r| r.as_str()).map(str::to_owned));
            selectors.extend(strings(entry.get("selectors")));
        }
        // STIX forbids a marking definition from marking itself, and the
        // resolver skips such a ref, so it restricts nothing here either.
        let own_id = object.id().as_str();
        let is_red = |id: &String| id != own_id && (id == TLP2_RED_ID || id == TLP1_RED_ID);
        let unresolved = refs.iter().any(|id| {
            id != own_id && !defined.contains(id.as_str()) && !is_predefined_tlp_marking_id(id)
        });
        let red = refs.iter().any(is_red);
        let strict = refs.iter().any(|id| id != own_id && id == TLP2_AMBER_STRICT_ID);

        let creator = wire
            .get("created_by_ref")
            .and_then(|value| value.as_str())
            .and_then(identity);
        let mut audiences = vec![outsider.clone()];
        audiences.extend(creator.clone());
        for audience in &audiences {
            if resolver.permits_disclosure(object, audience) {
                assert!(!unresolved, "{own_id} disclosed with an unresolved marking");
                assert!(!red, "{own_id} disclosed under TLP:RED");
                assert!(
                    !(strict && creator.as_ref() != Some(audience)),
                    "{own_id} disclosed to a third party under TLP:AMBER+STRICT"
                );
            }
            for selector in &selectors {
                if resolver.permits_property_disclosure(object, selector, audience) {
                    let effective = resolver.effective_for_selector(object, selector);
                    assert!(effective.is_resolved(), "{own_id} {selector}");
                    assert!(
                        !object_refs.iter().any(is_red),
                        "{own_id} {selector} disclosed under an object-level TLP:RED"
                    );
                }
            }
        }

        let effective = resolver.effective_for_object(object);
        if !effective.is_resolved() {
            assert!(!effective.permits_disclosure(DisclosureContext::SameOrganization));
            assert!(!effective.permits_disclosure(DisclosureContext::ThirdParty));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let options = ParseOptions::default().allow_custom(true).interop_bundle();
    if let Ok(bundle) = Bundle::parse_with_options(text, &options) {
        check(&bundle);
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let Some(items) = value.get("objects").and_then(serde_json::Value::as_array) else {
        return;
    };
    let objects: Vec<StixObject> = items
        .iter()
        .filter_map(|item| {
            rstix::parse_object_with_extras_and_options(&item.to_string(), &options)
                .ok()
                .map(|(object, _)| object)
        })
        .collect();
    let Ok(id) = "bundle--00000000-0000-4000-8000-000000000001".parse::<StixId>() else {
        return;
    };
    check(&Bundle::from_objects(id, objects));
});
