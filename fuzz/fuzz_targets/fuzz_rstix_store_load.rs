#![no_main]
//! `FsStore` loading with one arbitrary file in its `objects/` directory, and
//! bundles kept whole through the stores.
//!
//! Opening and reloading the store must succeed, the object written by the
//! store must still load unchanged, at most the arbitrary file is skipped,
//! and every object that loads can be written back. The first byte picks a
//! file name sorted before or after the stored object's file, or the name of
//! an object the file might hold, and whether custom objects are allowed.
//!
//! With bit `0x40` of the first byte set, the rest is a bundle instead. A
//! bundle that parses must write back to the same objects, and importing it
//! into a `MemoryStore`, or into an `FsStore` that is then reopened, must
//! export every object with the same properties, including custom and
//! extension properties, and the same markings and disclosure decisions.

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use rstix::core::IdentityId;
use rstix::marking::MarkingResolver;
use rstix::model::{Bundle, ParseOptions};
use rstix::store::{FsStore, MemoryStore, StixStore};
use serde_json::Value;

const STORED: &str = r#"{"type":"ipv4-addr","spec_version":"2.1","id":"ipv4-addr--ff26c055-6336-5bc5-b98d-13d6226742dd","value":"198.51.100.3"}"#;

const NAMES: [&str; 3] = [
    "aaaa.json",
    "indicator__8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f.json",
    "zzzz.json",
];

const AUDIENCES: [&str; 2] = [
    "identity--11111111-1111-4111-8111-111111111111",
    "identity--00000000-0000-4000-8000-0000000f0f0f",
];

fn load_with_one_arbitrary_file(mode: u8, contents: &[u8], options: ParseOptions) {
    let stored = rstix::parse_object(STORED).expect("stored object");
    let dir = tempfile::tempdir().expect("temp dir");
    FsStore::open_with_parse_options(dir.path(), options.clone())
        .expect("open empty store")
        .upsert(&stored)
        .expect("store object");
    let name = NAMES[usize::from(mode & 0x3f) % NAMES.len()];
    let fuzzed = dir.path().join("objects").join(name);
    std::fs::write(&fuzzed, contents).expect("write fuzzed file");

    let store = FsStore::open_with_parse_options(dir.path(), options.clone())
        .expect("a bad file never stops the store from opening");
    let report = store.load_report();
    assert_eq!(
        store.get(stored.id()).expect("get").as_ref(),
        Some(&stored),
        "{report:?}"
    );
    assert!(report.skipped.len() <= 1, "{report:?}");
    assert!(report.skipped.iter().all(|skipped| skipped.path == fuzzed));
    assert_eq!(store.reload_from_disk().expect("reload"), report);

    if report.skipped.is_empty() {
        let loaded = export(&store);
        for object in loaded.objects() {
            for version in store.get_all_versions(object.id()).expect("versions") {
                store.upsert(&version).expect("a loaded object writes back");
            }
        }
        let reopened =
            FsStore::open_with_parse_options(dir.path(), options).expect("reopen after writes");
        assert!(reopened.load_report().skipped.is_empty());
        assert_eq!(
            reopened.load_report().versions_loaded,
            report.versions_loaded
        );
        assert_eq!(wire_by_id(&export(&reopened)), wire_by_id(&loaded));
    }
}

fn export(store: &impl StixStore) -> Bundle {
    store
        .export_bundle(
            "bundle--00000000-0000-4000-8000-000000000002"
                .parse()
                .expect("bundle id"),
        )
        .expect("export")
}

fn wire_by_id(bundle: &Bundle) -> BTreeMap<String, Value> {
    let written = serde_json::to_value(bundle).expect("serialize bundle");
    written["objects"]
        .as_array()
        .map(|objects| {
            objects
                .iter()
                .map(|object| (object["id"].as_str().unwrap_or_default().to_owned(), object.clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn selectors(wire: &Value) -> Vec<String> {
    wire.get("granular_markings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("selectors").and_then(Value::as_array))
        .flatten()
        .filter_map(|selector| selector.as_str().map(str::to_owned))
        .collect()
}

/// `stored` holds every object of `original` with the same properties, the
/// same markings, and the same disclosure decisions.
fn assert_kept(original: &Bundle, stored: &Bundle, wire: &BTreeMap<String, Value>) {
    assert_eq!(&wire_by_id(stored), wire);
    let before = MarkingResolver::new(original);
    let after = MarkingResolver::new(stored);
    let audiences: Vec<IdentityId> = AUDIENCES
        .iter()
        .filter_map(|id| IdentityId::from_stix_id(id.parse().ok()?).ok())
        .collect();
    for object in original.objects() {
        let copy = stored.get(object.id()).expect("stored object");
        assert_eq!(before.effective_for_object(object), after.effective_for_object(copy));
        for selector in selectors(&wire[object.id().as_str()]) {
            assert_eq!(
                before.effective_for_selector(object, &selector),
                after.effective_for_selector(copy, &selector),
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

fn keep_a_bundle_whole(json: &str, allow_custom: bool) {
    let options = ParseOptions::default()
        .allow_custom(allow_custom)
        .interop_bundle();
    let Ok(bundle) = Bundle::parse_with_options(json, &options) else {
        return;
    };
    let wire = wire_by_id(&bundle);
    let reread = options.clone().decode_email_encoded_words(false);
    let written = serde_json::to_string(&bundle).expect("serialize bundle");
    let again = Bundle::parse_with_options(&written, &reread).expect("a written bundle parses");
    assert_eq!(wire_by_id(&again), wire);

    let memory = MemoryStore::new();
    if memory.import_bundle(&bundle).is_ok() {
        assert_kept(&bundle, &export(&memory), &wire);
    }

    let dir = tempfile::tempdir().expect("temp dir");
    let store = FsStore::open_with_parse_options(dir.path(), options.clone()).expect("open");
    if store.import_bundle(&bundle).is_err() {
        return;
    }
    assert_kept(&bundle, &export(&store), &wire);
    let reopened = FsStore::open_with_parse_options(dir.path(), options).expect("reopen");
    assert!(reopened.load_report().skipped.is_empty(), "{:?}", reopened.load_report());
    assert_kept(&bundle, &export(&reopened), &wire);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, contents)) = data.split_first() else {
        return;
    };
    let allow_custom = mode & 0x80 != 0;
    if mode & 0x40 != 0 {
        if let Ok(json) = std::str::from_utf8(contents) {
            keep_a_bundle_whole(json, allow_custom);
        }
        return;
    }
    load_with_one_arbitrary_file(mode, contents, ParseOptions::default().allow_custom(allow_custom));
});
