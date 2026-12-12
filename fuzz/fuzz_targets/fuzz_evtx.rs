#![no_main]

use std::io::Write;

use libfuzzer_sys::fuzz_target;
use rsigma_runtime::{EvtxFileReader, EvtxShape};

const FIXTURE: &[u8] = include_bytes!("../../crates/rsigma-runtime/tests/fixtures/security.evtx");
const HEADER: usize = 4096;
const CHUNK: usize = 65536;

// Exercise layout equivalence on sequences of real binary chunks. Mutate the
// selection and order, keeping the XML templates and record data together.
fuzz_target!(|data: &[u8]| {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    if data.len() < HEADER + CHUNK {
        let prefix = if data.starts_with(b"ElfFile") {
            &FIXTURE[..data.len()]
        } else {
            b"not an event log"
        };
        file.write_all(prefix).unwrap();
    } else {
        file.write_all(&FIXTURE[..HEADER]).unwrap();
        let chunks = &FIXTURE[HEADER..];
        for chunk in data[HEADER..].chunks_exact(CHUNK).take(2) {
            let index = chunk.iter().fold(0usize, |sum, &b| sum + b as usize);
            let start = (index % (chunks.len() / CHUNK)) * CHUNK;
            let selected = if chunk == &chunks[..CHUNK] { 0 } else { start };
            file.write_all(&chunks[selected..selected + CHUNK]).unwrap();
        }
    }
    let open = |shape| EvtxFileReader::open_with_shape(file.path(), shape);
    let (nested, flat, both) = (
        open(EvtxShape::Nested),
        open(EvtxShape::Flat),
        open(EvtxShape::Both),
    );
    assert_eq!(nested.is_ok(), flat.is_ok());
    assert_eq!(nested.is_ok(), both.is_ok());
    let (Ok(mut nested), Ok(mut flat), Ok(mut both)) = (nested, flat, both) else {
        return;
    };
    let mut flat = flat.records();
    let mut both = both.records();
    for record in nested.records() {
        match (record, flat.next().unwrap(), both.next().unwrap()) {
            (Ok(n), Ok(f), Ok(mut b)) => {
                assert_eq!(
                    b.as_object_mut().unwrap().remove("Event").as_ref(),
                    n.get("Event")
                );
                assert_eq!(b, f);
            }
            (Err(_), Err(_), Err(_)) => {}
            _ => panic!("EVTX layouts disagree on record order or decoding"),
        }
    }
    assert!(flat.next().is_none() && both.next().is_none());
});
