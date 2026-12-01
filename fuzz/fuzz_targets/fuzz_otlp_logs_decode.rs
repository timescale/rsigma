#![no_main]
use libfuzzer_sys::fuzz_target;
use prost::Message;
use rsigma_runtime::{
    ExportLogsServiceRequest, LogRecordConverter, OtlpLimits, count_log_records, count_request,
    element_count, log_record_count,
};

#[path = "../shared/otlp_record_keys.rs"]
mod otlp_record_keys;

// `POST /v1/logs` and the gRPC `LogsService` count the records of untrusted
// protobuf and its repeated elements before decoding it, then flatten every
// log record to a JSON event within the OTLP limits. Counting and decoding
// must fail cleanly, the record count must match what decoding produces, the
// element count must be at least the decoded request's, conversion must stay
// within its limits and account for every record, and no body or attribute
// key may stand in for a record, resource, or scope field.
fuzz_target!(|data: &[u8]| {
    let counted = count_log_records(data);
    let counts = count_request(data);
    assert_eq!(counts.map(|c| c.records), counted);
    let Ok(request) = ExportLogsServiceRequest::decode(data) else {
        return;
    };
    let records = log_record_count(&request);
    assert_eq!(
        counted,
        Some(records),
        "the pre-decode count matches the decoded request"
    );
    let elements = element_count(&request);
    let counted_elements = counts.unwrap().elements;
    assert!(
        counted_elements >= elements,
        "counted {counted_elements} elements, decoded {elements}"
    );
    if counted_elements > elements {
        // Only a repeated oneof value that decoding replaces counts more.
        let reencoded = request.encode_to_vec();
        assert_eq!(
            count_request(&reencoded).map(|c| c.elements),
            Some(elements)
        );
    }

    // Small limits so the fuzzer reaches both rejection paths.
    let limits = OtlpLimits {
        max_records: usize::MAX,
        max_record_bytes: 4096,
        max_request_bytes: 64 * 1024,
    };
    let mut converter = LogRecordConverter::new(&request, None, limits);
    let (accepted, produced) =
        otlp_record_keys::settle_and_check(&request, &mut converter, limits.max_record_bytes);
    assert!(produced <= limits.max_request_bytes);
    assert_eq!(accepted + converter.rejected().total(), records as u64);
});
