#![cfg(feature = "evtx")]

use rsigma_eval::{Engine, JsonEvent};
use rsigma_parser::parse_sigma_yaml;
use rsigma_runtime::{EvtxFileReader, EvtxShape};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/security.evtx");

#[test]
fn default_is_flat_and_nested_preserves_decoder_output() {
    let first = |mut reader: EvtxFileReader| reader.records().next().unwrap().unwrap();
    let nested = first(EvtxFileReader::open_with_shape(FIXTURE, EvtxShape::Nested).unwrap());
    let original = evtx::EvtxParser::from_path(FIXTURE)
        .unwrap()
        .records_json_value()
        .next()
        .unwrap()
        .unwrap()
        .data;
    assert_eq!(nested, original);

    let flat = first(EvtxFileReader::open(FIXTURE).unwrap());
    assert_eq!(
        flat,
        first(EvtxFileReader::open_with_shape(FIXTURE, EvtxShape::Flat).unwrap())
    );
    assert!(flat.get("Event").is_none());
    assert_eq!(flat["Channel"], "Security");
    let system = &nested["Event"]["System"];
    assert_eq!(flat["EventID"], system["EventID"]);
    assert_eq!(
        flat["Provider_Name"],
        system["Provider"]["#attributes"]["Name"]
    );
    assert!(flat["TimeCreated"].is_string());
    assert_eq!(
        flat["TimeCreated"],
        system["TimeCreated"]["#attributes"]["SystemTime"]
    );

    let mut both = first(EvtxFileReader::open_with_shape(FIXTURE, EvtxShape::Both).unwrap());
    assert_eq!(
        both.as_object_mut().unwrap().remove("Event").unwrap(),
        nested["Event"]
    );
    assert_eq!(both, flat);
}

fn logon_engine(field: &str) -> Engine {
    let rule_yaml = format!(
        r#"
title: Test Logon Event
id: test-evtx-logon-001
logsource:
    product: windows
    service: security
detection:
    selection:
        {field}: 4624
    condition: selection
level: medium
"#
    );

    let collection = parse_sigma_yaml(&rule_yaml).unwrap();
    let mut engine = Engine::new();
    engine.add_collection(&collection).unwrap();
    engine
}

#[test]
fn eval_sigma_rule_against_evtx() {
    let flat = logon_engine("EventID");
    let nested = logon_engine("Event.System.EventID");
    let matches = |shape| {
        let mut reader = EvtxFileReader::open_with_shape(FIXTURE, shape).unwrap();
        let mut counts = [0usize; 2];
        for value in reader.records().flatten() {
            let event = JsonEvent::borrow(&value);
            counts[0] += flat.evaluate(&event).len();
            counts[1] += nested.evaluate(&event).len();
        }
        counts
    };
    let [n, dotted] = matches(EvtxShape::Flat);
    assert!(n > 0, "expected EventID 4624 matches in security.evtx");
    assert_eq!(dotted, 0);
    assert_eq!(matches(EvtxShape::Nested), [0, n]);
    assert_eq!(matches(EvtxShape::Both), [n, n]);
}
