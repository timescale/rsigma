#![no_main]
//! `FsStore` loading with one arbitrary file in its `objects/` directory.
//!
//! Opening and reloading the store must succeed, the object written by the
//! store must still load unchanged, at most the arbitrary file is skipped,
//! and every object that loads can be written back. The first byte picks a
//! file name sorted before or after the stored object's file, or the name of
//! an object the file might hold.

use libfuzzer_sys::fuzz_target;
use rstix::model::ParseOptions;
use rstix::store::{FsStore, StixStore};

const STORED: &str = r#"{"type":"ipv4-addr","spec_version":"2.1","id":"ipv4-addr--ff26c055-6336-5bc5-b98d-13d6226742dd","value":"198.51.100.3"}"#;

const NAMES: [&str; 3] = [
    "aaaa.json",
    "indicator__8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f.json",
    "zzzz.json",
];

fuzz_target!(|data: &[u8]| {
    let Some((&mode, contents)) = data.split_first() else {
        return;
    };
    let options = ParseOptions::default().allow_custom(mode & 0x80 != 0);
    let stored = rstix::parse_object(STORED).expect("stored object");
    let dir = tempfile::tempdir().expect("temp dir");
    FsStore::open_with_parse_options(dir.path(), options.clone())
        .expect("open empty store")
        .upsert(&stored)
        .expect("store object");
    let name = NAMES[usize::from(mode & 0x7f) % NAMES.len()];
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
        let loaded = store
            .export_bundle(
                "bundle--00000000-0000-4000-8000-000000000002"
                    .parse()
                    .expect("bundle id"),
            )
            .expect("export");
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
    }
});
