//! Integration tests for the `store` feature.

use rstix::core::{QueryableStixObject, SdoKind, StixId, StixObjectKind};
use rstix::model::Bundle;
use rstix::parse_bundle;
use rstix::store::{MemoryStore, QueryCursor, StixQuery, StixStore, StoreError};

#[test]
fn store_import_bundle_idempotent() {
    let bundle = parse_bundle(include_str!("fixtures/store/sco-ipv4-minimal.json")).expect("parse");
    let store = MemoryStore::new();
    let first = store.import_bundle(&bundle).expect("import");
    assert_eq!(first.objects_added, 1);
    let second = store.import_bundle(&bundle).expect("reimport");
    assert_eq!(second.objects_deduplicated, 1);
}

#[test]
fn store_get_sco_preserves_asserted_id() {
    let bundle = parse_bundle(include_str!("fixtures/store/sco-ipv4-minimal.json")).expect("parse");
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");
    let sco_id = bundle.objects()[0].id().clone();
    let stored = store.get_sco(&sco_id).expect("lookup").expect("sco");
    assert_eq!(stored.asserted_id, sco_id);
}

#[test]
fn store_query_pagination_integration() {
    let bundle = parse_bundle(include_str!("fixtures/store/multi-indicators.json")).expect("parse");
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");

    let page = store
        .query(
            &StixQuery::new()
                .type_filter(vec![StixObjectKind::Sdo(SdoKind::Indicator)])
                .max_results(1),
        )
        .expect("query");
    assert_eq!(page.objects.len(), 1);
    assert!(page.next_cursor.is_some());

    let tail = store
        .query(
            &StixQuery::new()
                .type_filter(vec![StixObjectKind::Sdo(SdoKind::Indicator)])
                .cursor(page.next_cursor.unwrap()),
        )
        .expect("tail");
    assert_eq!(tail.objects.len(), 2);
}

#[test]
fn store_invalid_cursor_integration() {
    let bundle = parse_bundle(include_str!("fixtures/store/multi-indicators.json")).expect("parse");
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");

    let err = store
        .query(
            &StixQuery::new()
                .type_filter(vec![StixObjectKind::Sdo(SdoKind::Indicator)])
                .cursor(QueryCursor { offset: 100 }),
        )
        .expect_err("invalid");
    assert!(matches!(err, StoreError::InvalidQuery(_)));
}

#[test]
fn store_import_resolves_refs_against_existing_store() {
    let combined = parse_bundle(
        r#"{
  "type": "bundle",
  "id": "bundle--00000000-0000-0000-0000-000000000099",
  "objects": [
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
      "created": "2016-04-06T20:03:48.000Z",
      "modified": "2016-04-06T20:03:48.000Z",
      "indicator_types": ["malicious-activity"],
      "pattern": "[ipv4-addr:value = '192.0.2.1']",
      "pattern_type": "stix",
      "valid_from": "2016-01-01T00:00:00Z"
    },
    {
      "type": "report",
      "spec_version": "2.1",
      "id": "report--84e4d88f-44ea-4bcd-bbf3-b2c1c320bcb3",
      "created": "2015-12-21T19:59:11.000Z",
      "modified": "2015-12-21T19:59:11.000Z",
      "name": "Follow-on report",
      "published": "2016-01-20T17:00:00.000Z",
      "report_types": ["threat-report"],
      "object_refs": ["indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f"]
    }
  ]
}"#,
    )
    .expect("combined bundle");

    let indicator_id = StixId::parse("indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f").unwrap();
    let report_id = StixId::parse("report--84e4d88f-44ea-4bcd-bbf3-b2c1c320bcb3").unwrap();
    let indicator = combined.get(&indicator_id).unwrap().clone();
    let report = combined.get(&report_id).unwrap().clone();

    let store = MemoryStore::new();
    store
        .import_bundle(&Bundle::from_objects(
            StixId::parse("bundle--00000000-0000-0000-0000-000000000001").unwrap(),
            vec![indicator],
        ))
        .expect("first import");
    let report = store
        .import_bundle(&Bundle::from_objects(
            StixId::parse("bundle--00000000-0000-0000-0000-000000000002").unwrap(),
            vec![report],
        ))
        .expect("second import");
    assert!(
        report.unresolved_references.is_empty(),
        "ref to indicator already in store should resolve: {:?}",
        report.unresolved_references
    );
}

#[test]
fn store_import_reports_refs_missing_from_bundle_and_store() {
    let combined = parse_bundle(
        r#"{
  "type": "bundle",
  "id": "bundle--00000000-0000-0000-0000-000000000099",
  "objects": [
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--22222222-2222-2222-2222-222222222222",
      "created": "2016-04-06T20:03:48.000Z",
      "modified": "2016-04-06T20:03:48.000Z",
      "indicator_types": ["malicious-activity"],
      "pattern": "[ipv4-addr:value = '192.0.2.3']",
      "pattern_type": "stix",
      "valid_from": "2016-01-01T00:00:00Z"
    },
    {
      "type": "report",
      "spec_version": "2.1",
      "id": "report--11111111-1111-1111-1111-111111111111",
      "created": "2015-12-21T19:59:11.000Z",
      "modified": "2015-12-21T19:59:11.000Z",
      "name": "Dangling ref report",
      "published": "2016-01-20T17:00:00.000Z",
      "report_types": ["threat-report"],
      "object_refs": ["indicator--22222222-2222-2222-2222-222222222222"]
    }
  ]
}"#,
    )
    .expect("combined bundle");

    let report_id = StixId::parse("report--11111111-1111-1111-1111-111111111111").unwrap();
    let report = combined.get(&report_id).unwrap().clone();

    let store = MemoryStore::new();
    let report = store
        .import_bundle(&Bundle::from_objects(
            StixId::parse("bundle--00000000-0000-0000-0000-000000000003").unwrap(),
            vec![report],
        ))
        .expect("import");
    assert_eq!(report.unresolved_references.len(), 1);
    assert_eq!(
        report.unresolved_references[0].2.as_str(),
        "indicator--22222222-2222-2222-2222-222222222222"
    );
}

#[test]
fn store_export_and_delete() {
    let bundle = parse_bundle(include_str!("fixtures/store/multi-indicators.json")).expect("parse");
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");
    let exported = store
        .export_bundle(
            "bundle--00000000-0000-0000-0000-000000000099"
                .parse()
                .expect("id"),
        )
        .expect("export");
    assert_eq!(exported.objects().len(), 3);
    let first_id = bundle.objects()[0].id().clone();
    assert!(store.delete(&first_id).expect("delete"));
    assert!(store.get(&first_id).expect("get").is_none());
}

#[test]
fn store_text_search_finds_indicator_label() {
    let bundle = parse_bundle(include_str!("fixtures/store/multi-indicators.json")).expect("parse");
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");
    let results = store
        .query(&StixQuery::new().text_search("alpha"))
        .expect("query");
    assert_eq!(results.objects.len(), 1);
    assert_eq!(results.objects[0].type_name(), "indicator");
}

#[test]
fn store_text_search_finds_attack_pattern_external_id() {
    let bundle = parse_bundle(include_str!(
        "fixtures/store/attack-pattern-powershell-t1059.json"
    ))
    .expect("parse");
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");
    let results = store
        .query(&StixQuery::new().text_search("1059.001"))
        .expect("query");
    assert_eq!(results.objects.len(), 1);
    assert_eq!(results.objects[0].type_name(), "attack-pattern");
    assert_eq!(
        results.objects[0].id().as_str(),
        "attack-pattern--22222222-2222-4222-8222-222222222222"
    );
}

#[test]
fn store_text_match_modes() {
    use rstix::store::TextMatch;

    let bundle = parse_bundle(include_str!("fixtures/store/multi-indicators.json")).expect("parse");
    let store = MemoryStore::new();
    store.import_bundle(&bundle).expect("import");
    let count = |text: &str, mode: TextMatch| {
        store
            .query(&StixQuery::new().text_search(text).text_match(mode))
            .expect("query")
            .objects
            .len()
    };
    let indicators = bundle.objects().len();
    assert_eq!(count("indicator", TextMatch::Substring), indicators);
    assert_eq!(count("indicator", TextMatch::Token), indicators);
    assert_eq!(count("indicator", TextMatch::Exact), indicators);
    assert_eq!(count("indic", TextMatch::Substring), indicators);
    assert_eq!(count("indic", TextMatch::Token), 0);
    assert_eq!(count("indic", TextMatch::Exact), 0);
}

fn indicator_version(modified: &str, extra: &str) -> rstix::model::StixObject {
    rstix::parse_object(&format!(
        r#"{{"type":"indicator","spec_version":"2.1","id":"indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f","created":"2016-05-12T08:17:27.000Z","modified":"{modified}","pattern":"[ipv4-addr:value = '198.51.100.7']","pattern_type":"stix","valid_from":"2016-05-12T08:17:27.000Z"{extra}}}"#
    ))
    .expect("indicator")
}

#[test]
fn an_older_version_stored_again_does_not_become_the_latest() {
    let older = indicator_version("2016-05-12T08:17:27.000Z", "");
    let revoked = indicator_version("2017-05-12T08:17:27.000Z", r#","revoked":true"#);
    let store = MemoryStore::new();
    store.upsert(&older).expect("older");
    store.upsert(&revoked).expect("revoked");

    let again = store
        .import_objects(&[older.clone(), revoked.clone()])
        .expect("import the history again");
    assert_eq!(again.objects_deduplicated, 2);
    assert_eq!(store.get(older.id()).unwrap(), Some(revoked.clone()));
    assert_eq!(
        store.get_all_versions(older.id()).unwrap(),
        vec![older.clone(), revoked.clone()]
    );

    let out_of_order = MemoryStore::new();
    out_of_order.upsert(&revoked).expect("revoked first");
    let report = out_of_order
        .import_objects(std::slice::from_ref(&older))
        .expect("older second");
    assert_eq!(report.objects_updated, 1);
    assert_eq!(out_of_order.get(older.id()).unwrap(), Some(revoked.clone()));
    assert_eq!(
        out_of_order.get_all_versions(older.id()).unwrap(),
        vec![older.clone(), revoked.clone()]
    );

    let corrected = indicator_version(
        "2017-05-12T08:17:27.000Z",
        r#","revoked":true,"name":"corrected""#,
    );
    out_of_order.upsert(&corrected).expect("same modified");
    assert_eq!(
        out_of_order.get_all_versions(older.id()).unwrap(),
        vec![older, corrected]
    );
}

#[test]
fn custom_object_versions_are_ordered_by_their_modified_time() {
    let options = rstix::model::ParseOptions::default().allow_custom(true);
    let version = |modified: &str, name: &str| {
        rstix::parse_object_with_extras_and_options(
            &format!(
                r#"{{"type":"x-mitre-tactic","spec_version":"2.1","id":"x-mitre-tactic--4ca45d45-df4d-4613-8980-bac22d278fa5","created":"2018-10-17T00:14:20.652Z","modified":"{modified}","name":"{name}"}}"#
            ),
            &options,
        )
        .expect("custom object")
        .0
    };
    let older = version("2019-01-01T00:00:00.000Z", "Execution");
    let newer = version("2024-01-01T00:00:00.000Z", "Execution (renamed)");
    let store = MemoryStore::new();
    store.upsert(&newer).expect("newer");
    store.upsert(&older).expect("older");
    store.upsert(&older).expect("older again");
    assert_eq!(store.get(newer.id()).unwrap(), Some(newer.clone()));
    assert_eq!(
        store.get_all_versions(newer.id()).unwrap(),
        vec![older, newer]
    );
}
