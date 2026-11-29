//! Stores keep every property a parse captured beside an object's typed
//! fields: custom `x_*` properties, top-level extension properties, other
//! unknown top-level properties, and the extension entries that declare them.

use std::collections::BTreeMap;
use std::fs;

use rstix::core::IdentityId;
use rstix::marking::MarkingResolver;
use rstix::model::{Bundle, ParseOptions, StixObject};
use rstix::store::{FsStore, MemoryStore, StixStore};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/store/custom-properties.json");
const INDICATOR: &str = "indicator--33333333-3333-4333-8333-333333333333";
const SELECTORS: &[&str] = &[
    "name",
    "value",
    "x_acme_source",
    "x_acme_contract",
    "x_acme_contract.regions.[1]",
    "vendor_tier",
    "toplevel_score",
    "extensions.extension-definition--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb.handler",
    "x_first_seen",
    "x_note",
];

fn options() -> ParseOptions {
    ParseOptions::default().allow_custom(true).interop_bundle()
}

fn parse(json: &str) -> Bundle {
    Bundle::parse_with_options(json, &options()).expect("bundle parses")
}

fn by_id(objects: &Value) -> BTreeMap<String, Value> {
    objects
        .as_array()
        .expect("objects")
        .iter()
        .map(|object| {
            (
                object["id"].as_str().expect("id").to_owned(),
                object.clone(),
            )
        })
        .collect()
}

fn fixture_wire() -> BTreeMap<String, Value> {
    by_id(&serde_json::from_str::<Value>(FIXTURE).expect("fixture")["objects"])
}

fn bundle_wire(bundle: &Bundle) -> BTreeMap<String, Value> {
    by_id(&serde_json::to_value(bundle).expect("serialize")["objects"])
}

fn identity(id: &str) -> IdentityId {
    IdentityId::from_stix_id(id.parse().expect("id")).expect("identity")
}

/// `stored` gives every object of `original` the same markings and the same
/// disclosure decisions.
fn assert_same_markings(original: &Bundle, stored: &Bundle) {
    let before = MarkingResolver::new(original);
    let after = MarkingResolver::new(stored);
    let audiences = [
        identity("identity--11111111-1111-4111-8111-111111111111"),
        identity("identity--22222222-2222-4222-8222-222222222222"),
    ];
    for object in original.objects() {
        let copy = stored
            .get(object.id())
            .unwrap_or_else(|| panic!("{} is stored", object.id()));
        assert_eq!(
            before.effective_for_object(object),
            after.effective_for_object(copy),
            "{}",
            object.id()
        );
        for selector in SELECTORS {
            assert_eq!(
                before.effective_for_selector(object, selector),
                after.effective_for_selector(copy, selector),
                "{} {selector}",
                object.id()
            );
        }
        for audience in &audiences {
            assert_eq!(
                before.permits_disclosure(object, audience),
                after.permits_disclosure(copy, audience),
                "{}",
                object.id()
            );
        }
    }
}

fn export(store: &impl StixStore) -> Bundle {
    store
        .export_bundle(
            "bundle--55555555-5555-4555-8555-555555555555"
                .parse()
                .expect("bundle id"),
        )
        .expect("export")
}

fn temp_root() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rstix-store-properties-{}", uuid::Uuid::new_v4()))
}

#[test]
fn a_bundle_writes_back_every_property_it_read() {
    let bundle = parse(FIXTURE);
    assert_eq!(bundle_wire(&bundle), fixture_wire());
    let again = parse(&serde_json::to_string(&bundle).expect("serialize"));
    assert_eq!(bundle_wire(&again), fixture_wire());
    assert_same_markings(&bundle, &again);
}

#[test]
fn the_memory_store_keeps_every_property() {
    let bundle = parse(FIXTURE);
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");
    let stored = export(&store);
    assert_eq!(bundle_wire(&stored), fixture_wire());
    assert_same_markings(&bundle, &stored);
    for (id, wire) in fixture_wire() {
        let object = store
            .get(&id.parse().expect("id"))
            .expect("get")
            .expect("stored");
        assert_eq!(
            serde_json::to_value(&object).expect("serialize"),
            wire,
            "{id}"
        );
    }

    let objects = bundle.objects_with_extra_properties();
    let copy = MemoryStore::new();
    copy.import_objects(&objects).expect("import objects");
    assert_eq!(bundle_wire(&export(&copy)), fixture_wire());
}

#[test]
fn the_fs_store_keeps_every_property_across_reopen_and_reload() {
    let root = temp_root();
    let bundle = parse(FIXTURE);
    let options = options();
    {
        let store = FsStore::open_with_parse_options(&root, options.clone()).expect("open");
        store.import_bundle(&bundle).expect("import");
    }
    let indicator_file = root
        .join("objects")
        .join(format!("{}.json", INDICATOR.replace("--", "__")));
    let saved: Value =
        serde_json::from_str(&fs::read_to_string(indicator_file).expect("file")).expect("json");
    assert_eq!(saved["versions"][0], fixture_wire()[INDICATOR]);

    let store = FsStore::open_with_parse_options(&root, options).expect("reopen");
    assert!(
        store.load_report().skipped.is_empty(),
        "{:?}",
        store.load_report()
    );
    let reopened = export(&store);
    assert_eq!(bundle_wire(&reopened), fixture_wire());
    assert_same_markings(&bundle, &reopened);

    store.reload_from_disk().expect("reload");
    let reloaded = export(&store);
    assert_eq!(bundle_wire(&reloaded), fixture_wire());
    assert_same_markings(&bundle, &reloaded);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn a_replacing_version_brings_its_own_properties() {
    let mut replacement: Value = serde_json::from_str(FIXTURE).expect("fixture");
    for object in replacement["objects"].as_array_mut().expect("objects") {
        if object["id"] == INDICATOR {
            object["x_acme_source"] = Value::from("analyst");
            object["toplevel_score"] = Value::from(9);
            object["x_acme_added"] = Value::from(true);
        }
    }
    let first = parse(FIXTURE);
    let second = parse(&replacement.to_string());
    let expected = by_id(&replacement["objects"])[INDICATOR].clone();

    let root = temp_root();
    {
        let store = FsStore::open_with_parse_options(&root, options()).expect("open");
        store.import_bundle(&first).expect("first");
        let report = store.import_bundle(&second).expect("second");
        assert_eq!(report.objects_updated, 1);
        let id = INDICATOR.parse().expect("id");
        assert_eq!(store.get_all_versions(&id).expect("versions").len(), 1);
        let latest = store.get(&id).expect("get").expect("stored");
        assert_eq!(serde_json::to_value(&latest).expect("serialize"), expected);
    }
    let store = FsStore::open_with_parse_options(&root, options()).expect("reopen");
    let reopened = export(&store);
    assert_eq!(bundle_wire(&reopened)[INDICATOR], expected);
    assert_same_markings(&second, &reopened);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn bundle_from_objects_hands_captured_properties_back_to_the_bundle() {
    let bundle = parse(FIXTURE);
    let rebuilt = Bundle::from_objects(bundle.id().clone(), bundle.objects_with_extra_properties());
    assert_eq!(bundle_wire(&rebuilt), fixture_wire());
    for object in bundle.objects() {
        if !matches!(object, StixObject::Custom(_)) {
            assert_eq!(
                rebuilt.extra_properties(object.id()),
                bundle.extra_properties(object.id()),
                "{}",
                object.id()
            );
        }
    }
    assert_same_markings(&bundle, &rebuilt);
}
