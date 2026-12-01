//! Integration tests for `rsigma taxii store` (`taxii-sync` feature).

#![cfg(feature = "taxii-sync")]

use crate::common;

use std::fs;
use std::path::Path;

use common::rsigma;
use predicates::prelude::*;
use rstix::core::StixId;
use rstix::store::{FsStore, StixStore};
use tempfile::tempdir;

fn fixture_bundle(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../rstix/tests/fixtures/store/{name}"))
        .to_string_lossy()
        .into_owned()
}

fn write_invalid_identity_bundle(dir: &Path) -> String {
    let path = dir.join("invalid-identity.json");
    fs::write(
        &path,
        serde_json::json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [{
                "type": "identity",
                "spec_version": "2.1",
                "id": "identity--11111111-1111-4111-8111-111111111111",
                "created": "2020-01-01T00:00:00Z",
                "modified": "2020-01-01T00:00:00.000Z",
                "name": "x",
                "identity_class": "organization"
            }]
        })
        .to_string(),
    )
    .expect("write");
    path.to_string_lossy().into_owned()
}

#[test]
fn store_imports_bundle_into_fs_store() {
    let store_dir = tempdir().expect("tempdir");
    let bundle = fixture_bundle("multi-indicators.json");

    rsigma()
        .args([
            "taxii",
            "store",
            "--bundle",
            &bundle,
            "--store",
            store_dir.path().to_str().unwrap(),
            "--output-format",
            "json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"objects_added\":3"));

    let store = FsStore::open(store_dir.path()).expect("reopen store");
    assert!(
        store
            .get(&StixId::parse("indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap())
            .expect("get")
            .is_some()
    );
    assert!(store_dir.path().join("objects").read_dir().unwrap().count() >= 3);
}

#[test]
fn restore_is_idempotent() {
    let store_dir = tempdir().expect("tempdir");
    let bundle = fixture_bundle("multi-indicators.json");
    let base_args = [
        "taxii",
        "store",
        "--bundle",
        bundle.as_str(),
        "--store",
        store_dir.path().to_str().unwrap(),
        "--output-format",
        "json",
    ];

    rsigma()
        .args(base_args)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"objects_added\":3"));

    rsigma()
        .args(base_args)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"objects_deduplicated\":3"));
}

#[test]
fn strict_rejects_invalid_object() {
    let bundle_dir = tempdir().expect("tempdir");
    let store_dir = tempdir().expect("tempdir");
    let bundle = write_invalid_identity_bundle(bundle_dir.path());

    rsigma()
        .args([
            "taxii",
            "store",
            "--bundle",
            &bundle,
            "--store",
            store_dir.path().to_str().unwrap(),
            "--output-format",
            "json",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"objects_rejected\":1"));

    let entries = fs::read_dir(store_dir.path().join("objects"))
        .expect("objects dir")
        .count();
    assert_eq!(entries, 0, "invalid object must not be persisted");
}

#[test]
fn rejects_custom_object_id_that_escapes_store() {
    let bundle_dir = tempdir().expect("tempdir");
    let base = tempdir().expect("tempdir");
    let store = base.path().join("store");
    let bundle = bundle_dir.path().join("traversal.json");
    fs::write(
        &bundle,
        serde_json::json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [{
                "type": "../../escape",
                "spec_version": "2.1",
                "id": "../../escape--11111111-1111-4111-8111-111111111111",
                "created": "2024-01-01T00:00:00.000Z",
                "modified": "2024-01-01T00:00:00.000Z"
            }]
        })
        .to_string(),
    )
    .expect("write bundle");

    rsigma()
        .args([
            "taxii",
            "store",
            "--bundle",
            bundle.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
            "--allow-custom",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid type name"));

    let escaped: Vec<_> = fs::read_dir(base.path())
        .expect("read base")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name != "store")
        .collect();
    assert!(
        escaped.is_empty(),
        "files written outside the store: {escaped:?}"
    );
}

#[test]
fn store_reads_bundle_from_stdin() {
    let store_dir = tempdir().expect("tempdir");
    let bundle = fs::read_to_string(fixture_bundle("multi-indicators.json")).expect("read");

    rsigma()
        .args([
            "taxii",
            "store",
            "--bundle",
            "-",
            "--store",
            store_dir.path().to_str().unwrap(),
            "--output-format",
            "json",
        ])
        .write_stdin(bundle)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"objects_added\":3"));
}

#[test]
fn store_loads_the_rest_of_a_store_with_a_corrupt_file() {
    let store_dir = tempdir().expect("tempdir");
    let objects = store_dir.path().join("objects");
    fs::create_dir_all(&objects).unwrap();
    fs::write(objects.join("broken.json"), "{not json").unwrap();

    rsigma()
        .args([
            "taxii",
            "store",
            "--bundle",
            &fixture_bundle("multi-indicators.json"),
            "--store",
            store_dir.path().to_str().unwrap(),
            "--output-format",
            "json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"objects_added\":3"))
        .stderr(predicate::str::contains("warning: skipped store file"))
        .stderr(predicate::str::contains("broken.json"));

    let store = FsStore::open(store_dir.path()).expect("reopen store");
    assert_eq!(store.load_report().skipped.len(), 1);
    assert_eq!(store.load_report().versions_loaded, 3);
}

#[test]
fn store_with_allow_custom_reopens_its_custom_objects() {
    let store_dir = tempdir().expect("tempdir");
    let bundle = store_dir.path().join("custom.json");
    fs::write(
        &bundle,
        serde_json::json!({
            "type": "bundle",
            "id": "bundle--22222222-2222-4222-8222-222222222222",
            "objects": [{
                "type": "x-acme-widget",
                "spec_version": "2.1",
                "id": "x-acme-widget--1f9e8c11-73b7-4c39-8f55-4ab2e2a7f5a0",
                "created": "2024-01-01T00:00:00.000Z",
                "modified": "2024-01-01T00:00:00.000Z"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let args = |extra: &[&str]| {
        let mut args = vec![
            "taxii".to_owned(),
            "store".to_owned(),
            "--bundle".to_owned(),
            bundle.to_string_lossy().into_owned(),
            "--store".to_owned(),
            store_dir.path().to_string_lossy().into_owned(),
            "--allow-invalid".to_owned(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        args
    };

    rsigma().args(args(&["--allow-custom"])).assert().success();
    rsigma()
        .args(args(&["--allow-custom"]))
        .assert()
        .success()
        .stderr(predicate::str::contains("skipped store file").not());

    let plain = store_dir.path().join("plain.json");
    fs::write(
        &plain,
        fs::read_to_string(fixture_bundle("multi-indicators.json")).unwrap(),
    )
    .unwrap();
    rsigma()
        .args([
            "taxii",
            "store",
            "--bundle",
            plain.to_str().unwrap(),
            "--store",
            store_dir.path().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("skipped store file"))
        .stderr(predicate::str::contains("x-acme-widget"));
}

/// The objects of the rstix custom-properties fixture without their
/// predefined TLP refs, which a default parse requires to be in the bundle.
fn custom_properties_objects() -> Vec<serde_json::Value> {
    let fixture: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(fixture_bundle("custom-properties.json")).expect("fixture"),
    )
    .expect("json");
    fixture["objects"]
        .as_array()
        .expect("objects")
        .iter()
        .map(|object| {
            let mut object = object.clone();
            let map = object.as_object_mut().expect("object");
            map.remove("object_marking_refs");
            map.remove("granular_markings");
            object
        })
        .collect()
}

#[test]
fn store_keeps_custom_and_extension_properties() {
    let store_dir = tempdir().expect("tempdir");
    let objects = custom_properties_objects();
    let bundle = store_dir.path().join("custom-properties.json");
    fs::write(
        &bundle,
        serde_json::json!({
            "type": "bundle",
            "id": "bundle--44444444-4444-4444-8444-444444444444",
            "objects": objects
        })
        .to_string(),
    )
    .unwrap();
    rsigma()
        .args([
            "taxii",
            "store",
            "--bundle",
            bundle.to_str().unwrap(),
            "--store",
            store_dir.path().join("store").to_str().unwrap(),
            "--allow-custom",
        ])
        .assert()
        .success();

    let store = FsStore::open_with_parse_options(
        store_dir.path().join("store"),
        rstix::model::ParseOptions::default().allow_custom(true),
    )
    .expect("reopen");
    for wire in objects {
        let id = StixId::parse(wire["id"].as_str().unwrap()).unwrap();
        let stored = store.get(&id).expect("get").expect("stored");
        assert_eq!(serde_json::to_value(&stored).unwrap(), wire, "{id}");
    }
}

fn write_marking_bundle(dir: &Path, name: &str, statement: &str) -> String {
    let path = dir.join(name);
    fs::write(
        &path,
        serde_json::json!({
            "type": "bundle",
            "id": "bundle--22222222-2222-4222-8222-222222222222",
            "objects": [{
                "type": "marking-definition",
                "spec_version": "2.1",
                "id": "marking-definition--3c3a0a9e-4a0d-4d8e-9a5e-7b1f6a2c9d10",
                "created": "2024-01-01T00:00:00.000Z",
                "definition_type": "statement",
                "definition": { "statement": statement }
            }]
        })
        .to_string(),
    )
    .expect("write");
    path.to_string_lossy().into_owned()
}

#[test]
fn a_differing_marking_definition_is_reported_and_not_stored() {
    let dir = tempdir().expect("tempdir");
    let store = dir.path().join("store");
    let restrictive = write_marking_bundle(dir.path(), "restrictive.json", "internal only");
    let permissive = write_marking_bundle(dir.path(), "permissive.json", "share freely");
    let import = |bundle: &str| {
        rsigma()
            .args([
                "taxii",
                "store",
                "--bundle",
                bundle,
                "--store",
                store.to_str().unwrap(),
                "--output-format",
                "json",
            ])
            .assert()
            .success()
    };
    import(&restrictive).stdout(predicate::str::contains("\"marking_conflicts\":0"));
    import(&permissive)
        .stdout(predicate::str::contains("\"marking_conflicts\":1"))
        .stderr(predicate::str::contains(
            "warning: kept the stored marking definition marking-definition--3c3a0a9e-4a0d-4d8e-9a5e-7b1f6a2c9d10",
        ));

    let reopened = FsStore::open(&store).expect("reopen store");
    let stored = reopened
        .get(&StixId::parse("marking-definition--3c3a0a9e-4a0d-4d8e-9a5e-7b1f6a2c9d10").unwrap())
        .expect("get")
        .expect("marking definition");
    assert!(
        serde_json::to_string(&stored)
            .unwrap()
            .contains("internal only"),
        "{stored:?}"
    );
}
