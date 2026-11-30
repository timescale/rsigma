//! Integration tests for the `marking` feature.

use rstix::core::{IdentityId, QueryableStixObject};
use rstix::marking::{MarkingResolver, TlpV2Level};
use rstix::model::meta::{
    TLP1_RED_ID, TLP2_AMBER_STRICT_ID, TLP2_CLEAR_ID, TLP2_GREEN_ID, TLP2_RED_ID,
};
use rstix::model::{Bundle, ParseOptions, SdoObject, StixObject};
use rstix::parse_bundle;
use serde_json::{Value, json};

#[test]
fn marking_resolver_object_and_property() {
    let bundle =
        parse_bundle(include_str!("fixtures/marking/object-red-green.json")).expect("parse");
    let resolver = MarkingResolver::new(&bundle);
    let indicator = bundle
        .objects()
        .iter()
        .find_map(|object| match object {
            StixObject::Sdo(SdoObject::Indicator(ind)) => Some(ind),
            _ => None,
        })
        .expect("indicator");
    let object = StixObject::Sdo(SdoObject::Indicator(indicator.clone()));

    assert_eq!(
        resolver.effective_for_object(&object).tlp_level,
        Some(TlpV2Level::Red)
    );
    assert_eq!(
        resolver.effective_for_property(&object, "name").tlp_level,
        Some(TlpV2Level::Red),
        "object markings apply to every property, so a granular GREEN cannot lower them"
    );
}

const CREATOR: &str = "identity--11111111-1111-4111-8111-111111111111";
const OUTSIDER: &str = "identity--22222222-2222-4222-8222-222222222222";
const INDICATOR: &str = "indicator--33333333-3333-4333-8333-333333333333";

fn identity_id(id: &str) -> IdentityId {
    IdentityId::from_stix_id(id.parse().expect("id")).expect("identity id")
}

/// An indicator by [`CREATOR`] with `markings` merged into it.
fn indicator(markings: Value) -> Value {
    let mut object = json!({
        "type": "indicator",
        "spec_version": "2.1",
        "id": INDICATOR,
        "created": "2016-05-12T08:17:27.000Z",
        "modified": "2016-05-12T08:17:27.000Z",
        "created_by_ref": CREATOR,
        "name": "Test indicator",
        "description": "Sensitive context",
        "pattern": "[file:hashes.MD5 = '644bf17e482f443f763b0b7355b14372']",
        "pattern_type": "stix",
        "valid_from": "2016-05-12T08:17:27.000Z"
    });
    for (key, value) in markings.as_object().expect("markings object") {
        object[key] = value.clone();
    }
    object
}

fn creator_identity() -> Value {
    json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": CREATOR,
        "created": "2016-05-12T08:17:27.000Z",
        "modified": "2016-05-12T08:17:27.000Z",
        "name": "Creator Org"
    })
}

fn tlp2_definition(id: &str, name: &str, level: &str) -> Value {
    json!({
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": id,
        "created": "2022-03-11T19:45:00.000Z",
        "name": name,
        "extensions": {
            "extension-definition--60477d8d-78ac-1058-8160-d776f9386f83": {
                "extension_type": "property-extension",
                "tlp_2_0": level
            }
        }
    })
}

fn statement_definition(id: &str, marked_by: &[&str]) -> Value {
    let mut definition = json!({
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": id,
        "created": "2022-03-11T19:45:00.000Z",
        "definition_type": "statement",
        "definition": { "statement": "Copyright Example Corp" }
    });
    if !marked_by.is_empty() {
        definition["object_marking_refs"] = json!(marked_by);
    }
    definition
}

fn interop_bundle(objects: Vec<Value>) -> Bundle {
    let json = json!({
        "type": "bundle",
        "id": "bundle--44444444-4444-4444-8444-444444444444",
        "objects": objects
    });
    Bundle::parse_with_options(&json.to_string(), &ParseOptions::default().interop_bundle())
        .expect("interop bundle parses")
}

fn bundle_from_objects(objects: Vec<Value>) -> Bundle {
    let objects = objects
        .into_iter()
        .map(|object| rstix::parse_object(&object.to_string()).expect("object parses"))
        .collect();
    Bundle::from_objects(
        "bundle--55555555-5555-4555-8555-555555555555"
            .parse()
            .expect("bundle id"),
        objects,
    )
}

fn indicator_in(bundle: &Bundle) -> &StixObject {
    bundle
        .objects()
        .iter()
        .find(|object| object.id().as_str() == INDICATOR)
        .expect("indicator")
}

#[test]
fn predefined_tlp_ids_resolve_without_their_definitions() {
    for (id, level) in [
        (TLP2_RED_ID, TlpV2Level::Red),
        (TLP2_AMBER_STRICT_ID, TlpV2Level::AmberStrict),
        (TLP1_RED_ID, TlpV2Level::Red),
    ] {
        let objects = || {
            vec![
                creator_identity(),
                indicator(json!({ "object_marking_refs": [id] })),
            ]
        };
        for bundle in [interop_bundle(objects()), bundle_from_objects(objects())] {
            let resolver = MarkingResolver::new(&bundle);
            let object = indicator_in(&bundle);
            let effective = resolver.effective_for_object(object);
            assert_eq!(effective.tlp_level, Some(level), "{id}");
            assert!(
                effective.unresolved_marking_refs.is_empty(),
                "{effective:?}"
            );
            assert!(
                !resolver.permits_disclosure(object, &identity_id(OUTSIDER)),
                "{id} must not reach a third party"
            );
            assert_eq!(
                resolver.permits_disclosure(object, &identity_id(CREATOR)),
                level != TlpV2Level::Red,
                "{id} within the creator's organization"
            );
        }
    }
}

#[test]
fn an_unresolved_marking_reference_never_permits_disclosure() {
    let unknown = "marking-definition--66666666-6666-4666-8666-666666666666";
    let bundle = bundle_from_objects(vec![
        creator_identity(),
        indicator(json!({ "object_marking_refs": [unknown] })),
    ]);
    let resolver = MarkingResolver::new(&bundle);
    let object = indicator_in(&bundle);
    let effective = resolver.effective_for_object(object);
    assert_eq!(effective.unresolved_marking_refs.len(), 1);
    assert!(!effective.is_resolved());
    assert!(!resolver.permits_disclosure(object, &identity_id(OUTSIDER)));
    assert!(!resolver.permits_disclosure(object, &identity_id(CREATOR)));
}

#[test]
fn markings_on_a_marking_definition_apply_and_must_resolve() {
    let first = "marking-definition--77777777-7777-4777-8777-777777777777";
    let second = "marking-definition--88888888-8888-4888-8888-888888888888";
    let missing = "marking-definition--99999999-9999-4999-8999-999999999999";

    let chained = bundle_from_objects(vec![
        creator_identity(),
        statement_definition(first, &[second]),
        statement_definition(second, &[TLP2_RED_ID]),
        indicator(json!({ "object_marking_refs": [first] })),
    ]);
    let resolver = MarkingResolver::new(&chained);
    let object = indicator_in(&chained);
    assert_eq!(
        resolver.effective_for_object(object).tlp_level,
        Some(TlpV2Level::Red)
    );
    assert!(!resolver.permits_disclosure(object, &identity_id(CREATOR)));

    let dangling = bundle_from_objects(vec![
        creator_identity(),
        statement_definition(first, &[missing]),
        indicator(json!({ "object_marking_refs": [first] })),
    ]);
    let resolver = MarkingResolver::new(&dangling);
    let object = indicator_in(&dangling);
    let effective = resolver.effective_for_object(object);
    assert_eq!(
        effective
            .unresolved_marking_refs
            .iter()
            .map(|id| id.as_stix_id().as_str())
            .collect::<Vec<_>>(),
        vec![missing]
    );
    assert!(!resolver.permits_disclosure(object, &identity_id(OUTSIDER)));

    let cycle = bundle_from_objects(vec![
        creator_identity(),
        statement_definition(first, &[second]),
        statement_definition(second, &[first]),
        indicator(json!({ "object_marking_refs": [first] })),
    ]);
    let resolver = MarkingResolver::new(&cycle);
    let object = indicator_in(&cycle);
    assert_eq!(resolver.effective_for_object(object).tlp_level, None);
    assert!(resolver.permits_disclosure(object, &identity_id(OUTSIDER)));
}

#[test]
fn a_predefined_tlp_id_keeps_its_level_whatever_its_definition_says() {
    let spoofed = json!({
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP1_RED_ID,
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "definition": { "tlp": "white" }
    });
    let bundle = bundle_from_objects(vec![
        creator_identity(),
        spoofed,
        indicator(json!({ "object_marking_refs": [TLP1_RED_ID] })),
    ]);
    let resolver = MarkingResolver::new(&bundle);
    let object = indicator_in(&bundle);
    assert_eq!(
        resolver.effective_for_object(object).tlp_level,
        Some(TlpV2Level::Red)
    );
    assert!(!resolver.permits_disclosure(object, &identity_id(OUTSIDER)));
}

#[test]
fn a_marking_that_claims_tlp_without_a_known_level_never_permits_disclosure() {
    let custom = "marking-definition--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    for definition in [
        tlp2_definition(custom, "TLP:PURPLE", "purple"),
        tlp2_definition(custom, "TLP:AMBER+STRICT", "amber+stict"),
        json!({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": custom,
            "created": "2022-03-11T19:45:00.000Z",
            "definition_type": "tlp",
            "definition": { "tlp": "ultraviolet" }
        }),
    ] {
        let bundle = bundle_from_objects(vec![
            creator_identity(),
            definition.clone(),
            indicator(json!({ "object_marking_refs": [custom] })),
        ]);
        let resolver = MarkingResolver::new(&bundle);
        let object = indicator_in(&bundle);
        let effective = resolver.effective_for_object(object);
        assert_eq!(effective.unrecognized_tlp_refs.len(), 1, "{definition}");
        assert!(!effective.is_resolved());
        assert!(
            !resolver.permits_disclosure(object, &identity_id(CREATOR)),
            "{definition}"
        );
    }

    let named = bundle_from_objects(vec![
        creator_identity(),
        json!({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": custom,
            "created": "2022-03-11T19:45:00.000Z",
            "name": "TLP:RED",
            "definition_type": "statement",
            "definition": { "statement": "Do not share" }
        }),
        indicator(json!({ "object_marking_refs": [custom] })),
    ]);
    let resolver = MarkingResolver::new(&named);
    let object = indicator_in(&named);
    let effective = resolver.effective_for_object(object);
    assert_eq!(effective.tlp_level, Some(TlpV2Level::Red));
    assert_eq!(
        effective.statement_markings,
        vec!["Do not share".to_owned()]
    );

    for (name, level) in [
        ("TLP:AMBER (partners only)", Some(TlpV2Level::Amber)),
        (
            "TLP: amber+strict - incident 7",
            Some(TlpV2Level::AmberStrict),
        ),
        ("tlp:green", Some(TlpV2Level::Green)),
        ("TLP:REDACTED", None),
        ("TLP:", None),
    ] {
        let bundle = bundle_from_objects(vec![
            creator_identity(),
            json!({
                "type": "marking-definition",
                "spec_version": "2.1",
                "id": custom,
                "created": "2022-03-11T19:45:00.000Z",
                "name": name,
                "definition_type": "statement",
                "definition": { "statement": "Handle with care" }
            }),
            indicator(json!({ "object_marking_refs": [custom] })),
        ]);
        let resolver = MarkingResolver::new(&bundle);
        let effective = resolver.effective_for_object(indicator_in(&bundle));
        assert_eq!(effective.tlp_level, level, "{name}");
        assert_eq!(effective.is_resolved(), level.is_some(), "{name}");
    }
}

#[test]
fn granular_markings_count_toward_disclosure_of_the_whole_object() {
    let bundle = interop_bundle(vec![
        creator_identity(),
        indicator(json!({
            "object_marking_refs": [TLP2_CLEAR_ID],
            "granular_markings": [
                { "selectors": ["description"], "marking_ref": TLP2_RED_ID }
            ]
        })),
    ]);
    let resolver = MarkingResolver::new(&bundle);
    let object = indicator_in(&bundle);
    assert_eq!(
        resolver.effective_for_object(object).tlp_level,
        Some(TlpV2Level::Clear)
    );
    assert_eq!(
        resolver
            .effective_for_property(object, "description")
            .tlp_level,
        Some(TlpV2Level::Red)
    );
    assert_eq!(
        resolver.effective_for_property(object, "name").tlp_level,
        Some(TlpV2Level::Clear)
    );
    assert!(!resolver.permits_disclosure(object, &identity_id(CREATOR)));
    assert!(!resolver.permits_disclosure(object, &identity_id(OUTSIDER)));
    assert!(resolver.permits_property_disclosure(object, "name", &identity_id(OUTSIDER)));
    assert!(!resolver.permits_property_disclosure(object, "description", &identity_id(CREATOR)));
}

#[test]
fn granular_markings_on_custom_and_extension_properties_apply() {
    let extension = "extension-definition--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let bundle = interop_bundle(vec![
        creator_identity(),
        json!({
            "type": "extension-definition",
            "spec_version": "2.1",
            "id": extension,
            "created": "2016-05-12T08:17:27.000Z",
            "modified": "2016-05-12T08:17:27.000Z",
            "created_by_ref": CREATOR,
            "name": "Case handling",
            "schema": "https://example.org/schema/case.json",
            "version": "1.0.0",
            "extension_types": ["property-extension"]
        }),
        indicator(json!({
            "object_marking_refs": [TLP2_GREEN_ID],
            "x_acme_source": "informant",
            "extensions": {
                extension: { "extension_type": "property-extension", "handler": "case 7" }
            },
            "granular_markings": [
                { "selectors": ["x_acme_source"], "marking_ref": TLP2_RED_ID },
                {
                    "selectors": [format!("extensions.{extension}.handler")],
                    "marking_ref": TLP2_AMBER_STRICT_ID
                }
            ]
        })),
    ]);
    let resolver = MarkingResolver::new(&bundle);
    let object = indicator_in(&bundle);
    assert_eq!(
        resolver
            .effective_for_property(object, "x_acme_source")
            .tlp_level,
        Some(TlpV2Level::Red)
    );
    assert_eq!(
        resolver
            .effective_for_property(object, &format!("extensions.{extension}.handler"))
            .tlp_level,
        Some(TlpV2Level::AmberStrict)
    );
    assert_eq!(
        resolver.effective_for_property(object, "name").tlp_level,
        Some(TlpV2Level::Green)
    );
}

#[test]
fn marking_resolver_language_granular() {
    let bundle =
        parse_bundle(include_str!("fixtures/marking/language-granular.json")).expect("parse");
    let resolver = MarkingResolver::new(&bundle);
    let indicator = bundle
        .objects()
        .iter()
        .find_map(|object| match object {
            StixObject::Sdo(SdoObject::Indicator(ind)) => Some(ind),
            _ => None,
        })
        .expect("indicator");
    let object = StixObject::Sdo(SdoObject::Indicator(indicator.clone()));
    let effective = resolver.effective_for_property(&object, "name");
    assert_eq!(effective.language_tags, vec!["de".to_owned()]);
}

#[test]
fn marking_resolver_custom_object_markings() {
    let json = include_str!("fixtures/marking/custom-object-red.json");
    let bundle = rstix::model::Bundle::parse_with_options(
        json,
        &rstix::model::ParseOptions::default().allow_custom(true),
    )
    .expect("parse");
    let resolver = MarkingResolver::new(&bundle);
    let custom = bundle
        .objects()
        .iter()
        .find(|object| object.type_name() == "x-custom-indicator")
        .expect("custom");
    let effective = resolver.effective_for_object(custom);
    assert_eq!(effective.tlp_level, Some(TlpV2Level::Red));
}

#[test]
fn malformed_marking_entries_on_a_custom_object_never_permit_disclosure() {
    let custom = |markings: Value| {
        let mut object = json!({
            "type": "x-acme-sighting",
            "spec_version": "2.1",
            "id": "x-acme-sighting--cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "created": "2016-05-12T08:17:27.000Z",
            "modified": "2016-05-12T08:17:27.000Z",
            "created_by_ref": CREATOR,
            "name": "custom"
        });
        for (key, value) in markings.as_object().expect("markings") {
            object[key] = value.clone();
        }
        object
    };
    for (markings, granular_only) in [
        (
            json!({ "object_marking_refs": ["marking-definition--e<<<828b379"] }),
            false,
        ),
        (json!({ "object_marking_refs": [7] }), false),
        (json!({ "object_marking_refs": TLP2_CLEAR_ID }), false),
        (
            json!({ "granular_markings": [{ "selectors": ["name"], "marking_ref": "not-an-id" }] }),
            true,
        ),
        (json!({ "granular_markings": [{ "selectors": [] }] }), true),
        (
            json!({ "granular_markings": [
                { "selectors": ["name"], "marking_ref": "not-an-id" },
                { "selectors": ["no_such_property"], "marking_ref": TLP2_GREEN_ID }
            ] }),
            true,
        ),
    ] {
        let objects = vec![creator_identity(), custom(markings.clone())];
        let json = json!({
            "type": "bundle",
            "id": "bundle--44444444-4444-4444-8444-444444444446",
            "objects": objects
        });
        let bundle = Bundle::parse_with_options(
            &json.to_string(),
            &ParseOptions::default().allow_custom(true).interop_bundle(),
        )
        .expect("custom bundle parses");
        let resolver = MarkingResolver::new(&bundle);
        let object = bundle
            .objects()
            .iter()
            .find(|object| object.type_name() == "x-acme-sighting")
            .expect("custom");
        assert!(
            !resolver.permits_disclosure(object, &identity_id(CREATOR)),
            "{markings}"
        );
        assert!(
            !resolver.permits_property_disclosure(object, "name", &identity_id(CREATOR)),
            "{markings}"
        );
        let property = resolver.effective_for_selector(object, "name");
        assert_eq!(property.invalid_marking_refs.len(), 1, "{markings}");
        assert_eq!(
            resolver.effective_for_object(object).is_resolved(),
            granular_only,
            "{markings}"
        );
    }
}

#[test]
fn repeated_refs_are_listed_once() {
    let unknown: Vec<String> = (0..20_000)
        .map(|n| format!("marking-definition--00000000-0000-4000-8000-{n:012x}"))
        .collect();
    let mut refs: Vec<&str> = unknown.iter().map(String::as_str).collect();
    refs.extend(unknown.iter().map(String::as_str));
    refs.extend([TLP2_RED_ID, TLP2_RED_ID]);
    let bundle = bundle_from_objects(vec![
        creator_identity(),
        indicator(json!({ "object_marking_refs": refs })),
    ]);
    let resolver = MarkingResolver::new(&bundle);
    let object = indicator_in(&bundle);
    let effective = resolver.effective_for_object(object);
    assert_eq!(effective.all_marking_ids.len(), unknown.len() + 1);
    assert_eq!(effective.unresolved_marking_refs.len(), unknown.len());
    assert_eq!(effective.tlp_level, Some(TlpV2Level::Red));
    assert!(!resolver.permits_disclosure(object, &identity_id(CREATOR)));
}

/// STIX forbids a marking definition from marking itself, so that ref is
/// skipped: it neither restricts the definition nor counts as unresolved,
/// while the definition's other markings and the objects it marks keep
/// their levels.
#[test]
fn a_marking_definitions_ref_to_itself_restricts_nothing() {
    let custom = "marking-definition--dddddddd-dddd-4ddd-8ddd-dddddddddddd";
    let mut red = tlp2_definition(TLP2_RED_ID, "TLP:RED", "red");
    red["object_marking_refs"] = json!([TLP2_RED_ID]);
    let mut self_and_red = statement_definition(custom, &[custom, TLP2_RED_ID]);
    self_and_red["created_by_ref"] = json!(CREATOR);
    let bundle = bundle_from_objects(vec![
        creator_identity(),
        red,
        self_and_red,
        indicator(json!({ "object_marking_refs": [TLP2_RED_ID] })),
    ]);
    let resolver = MarkingResolver::new(&bundle);
    let get = |id: &str| {
        bundle
            .objects()
            .iter()
            .find(|object| object.id().as_str() == id)
            .expect("object")
    };

    let definition = resolver.effective_for_object(get(TLP2_RED_ID));
    assert_eq!(definition.tlp_level, None);
    assert!(definition.is_resolved(), "{definition:?}");
    assert!(definition.all_marking_ids.is_empty());
    assert!(resolver.permits_disclosure(get(TLP2_RED_ID), &identity_id(OUTSIDER)));

    let marked = resolver.effective_for_object(get(custom));
    assert_eq!(marked.tlp_level, Some(TlpV2Level::Red));
    assert!(!resolver.permits_disclosure(get(custom), &identity_id(CREATOR)));

    assert_eq!(
        resolver
            .effective_for_object(indicator_in(&bundle))
            .tlp_level,
        Some(TlpV2Level::Red)
    );
    assert!(!resolver.permits_disclosure(indicator_in(&bundle), &identity_id(CREATOR)));
}
