//! Integration tests for the `store-fs` feature.

use rstix::parse_bundle;
use rstix::store::{FsStore, StixStore};
use std::fs;

#[test]
fn fs_store_roundtrip_on_disk() {
    let root = std::env::temp_dir().join(format!("rstix-fs-it-{}", uuid::Uuid::new_v4()));
    let _ = fs::remove_dir_all(&root);
    let bundle = parse_bundle(include_str!("fixtures/store/sco-ipv4-minimal.json")).expect("parse");
    {
        let store = FsStore::open(&root).expect("open");
        store.import_bundle(&bundle).expect("import");
    }
    let store = FsStore::open(&root).expect("reopen");
    let sco_id = bundle.objects()[0].id().clone();
    assert!(store.get(&sco_id).expect("get").is_some());
    let _ = fs::remove_dir_all(&root);
}

/// Real-world RFC 2047 headers: Latin-1 and UTF-8, Q and B, adjacent words,
/// ISO-2022-JP, and an encoded-word inside a `Received` comment.
const WIRE_HEADERS: &[&str] = &[
    "=?ISO-8859-1?Q?Andr=E9?= Pirard <PIRARD@vm1.ulg.ac.be>",
    "=?UTF-8?B?8J+UpSBVcmdlbnQ6IGludm9pY2Ugb3ZlcmR1ZQ==?=",
    "=?UTF-8?Q?Re=3A_Quarterly_r=C3=A9sum=C3=A9?= =?UTF-8?Q?_draft?=",
    "=?iso-2022-jp?B?GyRCJUYlOSVIGyhC?=",
    "from mx.example.net (=?UTF-8?Q?m=C3=BCnchen?= relay) by mail.example.org",
    "Plain subject, no encoded words",
];

/// Values that decode to text that itself looks like an encoded-word, or to nothing.
const NESTED_HEADERS: &[&str] = &[
    "=?UTF-8?Q?=3D=3FUTF-8=3FQ=3Fhello=3F=3D?=",
    "=?UTF-8?B?PT9VVEYtOD9CP2FHVnNiRzg9Pz0=?=",
    "=?UTF-8?Q?=3D=3FUTF-8=3FQ=3F=3F=3D?=",
];

fn email_wire(header: &str, with_enc: bool) -> String {
    let mut message = serde_json::json!({
        "type": "email-message",
        "spec_version": "2.1",
        "id": format!("email-message--{}", uuid::Uuid::new_v4()),
        "is_multipart": false,
        "subject": header,
        "message_id": header,
        "received_lines": [header],
        "additional_header_fields": { "X-Original-Subject": [header] },
        "body": header,
    });
    if with_enc {
        message["subject_enc"] = serde_json::json!("UTF-8");
    }
    message.to_string()
}

#[test]
fn email_message_round_trips_through_serde_and_the_fs_store() {
    use rstix::model::StixObject;
    use rstix::model::sco::ScoObject;

    let root = std::env::temp_dir().join(format!("rstix-fs-email-{}", uuid::Uuid::new_v4()));
    let mut accepted = Vec::new();
    for header in WIRE_HEADERS.iter().chain(NESTED_HEADERS) {
        for with_enc in [false, true] {
            let wire = email_wire(header, with_enc);
            let Ok(object) = rstix::parse_object(&wire) else {
                continue;
            };
            let StixObject::Sco(ScoObject::EmailMessage(message)) = &object else {
                panic!("not an email-message: {object:?}");
            };
            assert_eq!(
                message.body.as_deref(),
                Some(*header),
                "body is content, not a header"
            );
            message.validate().expect("accepted message validates");

            let json = serde_json::to_string(message).expect("serialize");
            let again: rstix::model::sco::EmailMessage =
                serde_json::from_str(&json).expect("deserialize");
            assert_eq!(&again, message, "serde round trip of {header}");
            again.validate().expect("round-tripped message validates");
            accepted.push(object);
        }
    }
    assert_eq!(
        accepted.len(),
        2 * (WIRE_HEADERS.len() + NESTED_HEADERS.len()),
        "every sample is accepted on the wire"
    );

    {
        let store = FsStore::open(&root).expect("open");
        store.import_objects(&accepted).expect("store");
    }
    let store = FsStore::open(&root).expect("reopen");
    assert!(
        store.load_report().skipped.is_empty(),
        "{:?}",
        store.load_report()
    );
    store.reload_from_disk().expect("reload");
    for object in &accepted {
        assert_eq!(
            store.get(object.id()).unwrap().as_ref(),
            Some(object),
            "store round trip of {}",
            object.id()
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wire_decoding_is_one_level_and_can_be_turned_off() {
    use rstix::model::sco::ScoObject;
    use rstix::model::{ParseOptions, StixObject};

    let subject = |object: StixObject| match object {
        StixObject::Sco(ScoObject::EmailMessage(message)) => message.subject.unwrap(),
        other => panic!("{other:?}"),
    };
    let wire = email_wire(NESTED_HEADERS[0], true);
    let decoded = rstix::parse_object(&wire).expect("wire");
    assert_eq!(subject(decoded.clone()), "=?UTF-8?Q?hello?=");

    let raw = rstix::parse_object_with_extras_and_options(
        &wire,
        &ParseOptions::default().decode_email_encoded_words(false),
    )
    .expect("raw")
    .0;
    assert_eq!(subject(raw), NESTED_HEADERS[0]);

    let stored = serde_json::to_string(&decoded).unwrap();
    let reloaded = rstix::parse_object_with_extras_and_options(
        &stored,
        &ParseOptions::default().decode_email_encoded_words(false),
    )
    .expect("reload")
    .0;
    assert_eq!(reloaded, decoded);
}

#[test]
fn encoded_words_that_decode_to_nothing_beside_an_enc_sibling_are_rejected_on_the_wire() {
    let err = rstix::parse_object(&email_wire("=?UTF-8?Q??=", true)).expect_err("empty subject");
    assert!(err.to_string().contains("subject_enc"), "{err}");
}

#[test]
fn a_parse_deadline_does_not_outlive_opening_the_store() {
    use rstix::model::ParseOptions;
    use std::time::Instant;

    let root = std::env::temp_dir().join(format!("rstix-fs-deadline-{}", uuid::Uuid::new_v4()));
    let bundle = parse_bundle(include_str!("fixtures/store/sco-ipv4-minimal.json")).expect("parse");
    FsStore::open(&root)
        .expect("open")
        .import_bundle(&bundle)
        .expect("import");
    let store =
        FsStore::open_with_parse_options(&root, ParseOptions::default().deadline(Instant::now()))
            .expect("reopen");
    assert_eq!(store.load_report().versions_loaded, 1);
    store.import_bundle(&bundle).expect("write check");
    assert_eq!(store.reload_from_disk().expect("reload").versions_loaded, 1);
    let _ = fs::remove_dir_all(&root);
}

fn json_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("fixture dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            json_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "json") {
            out.push(path);
        }
    }
}

/// Every object a wire parse accepts must load back unchanged under the
/// options a store reads with, so no parse step changes a value twice.
#[test]
fn every_fixture_object_reloads_unchanged_under_the_store_options() {
    use rstix::model::{ParseOptions, deserialize_stix_object_from_value};

    let mut files = Vec::new();
    json_files(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"),
        &mut files,
    );
    let wire = ParseOptions::default().allow_custom(true).interop_bundle();
    let stored = wire.clone().decode_email_encoded_words(false);
    let mut checked = 0;
    for file in files {
        let text = fs::read_to_string(&file).expect("read fixture");
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let objects = match value.get("objects").and_then(serde_json::Value::as_array) {
            Some(objects) => objects.clone(),
            None => vec![value],
        };
        for object in objects {
            let Ok((object, _)) = deserialize_stix_object_from_value(object, &wire) else {
                continue;
            };
            let saved = serde_json::to_value(&object).expect("serialize");
            let (reloaded, _) =
                deserialize_stix_object_from_value(saved, &stored).unwrap_or_else(|err| {
                    panic!("{}: {} does not reload: {err}", file.display(), object.id())
                });
            assert_eq!(reloaded, object, "{}: {}", file.display(), object.id());
            checked += 1;
        }
    }
    assert!(checked > 500, "only {checked} fixture objects parsed");
}

const MARKING_ID: &str = "marking-definition--3c3a0a9e-4a0d-4d8e-9a5e-7b1f6a2c9d10";

fn statement_marking(statement: &str) -> rstix::model::StixObject {
    rstix::parse_object(&format!(
        r#"{{"type":"marking-definition","spec_version":"2.1","id":"{MARKING_ID}","created":"2024-01-01T00:00:00.000Z","definition_type":"statement","name":"{statement}","definition":{{"statement":"{statement}"}}}}"#
    ))
    .expect("marking definition")
}

/// The restrictive marking definition stays on disk and after reopening,
/// whichever write path carries the permissive one.
#[test]
fn restrictive_then_permissive_marking_keeps_restrictive_after_reopen() {
    let restrictive = statement_marking("Do not share outside the incident team");
    let permissive = statement_marking("Shareable with anyone");
    let id = restrictive.id().clone();
    for path in 0..3 {
        let root = std::env::temp_dir().join(format!("rstix-fs-it-{}", uuid::Uuid::new_v4()));
        {
            let store = FsStore::open(&root).expect("open");
            store.upsert(&restrictive).expect("restrictive");
            let conflicts = match path {
                0 => {
                    store.upsert(&permissive).expect("upsert");
                    None
                }
                1 => Some(
                    store
                        .import_objects(std::slice::from_ref(&permissive))
                        .expect("import objects")
                        .marking_conflicts,
                ),
                _ => Some(
                    store
                        .import_bundle(&rstix::model::Bundle::from_objects(
                            rstix::core::StixId::parse(
                                "bundle--5d0092c5-5f74-4287-9642-33f4c354e56d",
                            )
                            .unwrap(),
                            vec![permissive.clone()],
                        ))
                        .expect("import bundle")
                        .marking_conflicts,
                ),
            };
            if let Some(conflicts) = conflicts {
                assert_eq!(conflicts, vec![id.clone()], "path {path}");
            }
            assert_eq!(store.get(&id).unwrap(), Some(restrictive.clone()));
        }
        let reopened = FsStore::open(&root).expect("reopen");
        assert_eq!(reopened.get(&id).unwrap(), Some(restrictive.clone()));
        assert!(reopened.load_report().marking_conflicts.is_empty());
        let _ = fs::remove_dir_all(&root);
    }
}

/// A store file holding two different definitions under one id loads the
/// first and reports the id.
#[test]
fn marking_file_with_differing_entries_loads_the_first_and_reports_it() {
    let restrictive = statement_marking("Do not share outside the incident team");
    let permissive = statement_marking("Shareable with anyone");
    let root = std::env::temp_dir().join(format!("rstix-fs-it-{}", uuid::Uuid::new_v4()));
    let objects = root.join("objects");
    fs::create_dir_all(&objects).unwrap();
    let versions = serde_json::json!({
        "versions": [
            serde_json::to_value(&restrictive).unwrap(),
            serde_json::to_value(&permissive).unwrap(),
        ]
    });
    fs::write(
        objects.join(format!("{}.json", MARKING_ID.replace("--", "__"))),
        serde_json::to_vec(&versions).unwrap(),
    )
    .unwrap();

    let store = FsStore::open(&root).expect("open");
    assert_eq!(
        store.get(restrictive.id()).unwrap(),
        Some(restrictive.clone())
    );
    let report = store.load_report();
    assert_eq!(report.marking_conflicts, vec![restrictive.id().clone()]);
    assert_eq!(report.versions_loaded, 1);
    assert_eq!(store.reload_from_disk().expect("reload"), report);
    let _ = fs::remove_dir_all(&root);
}
