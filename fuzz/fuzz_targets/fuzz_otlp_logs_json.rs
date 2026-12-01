#![no_main]
use libfuzzer_sys::fuzz_target;
use rsigma_runtime::{
    ExportLogsServiceRequest, LogRecordConverter, OtlpLimits, count_log_records_json,
    count_request_json, element_count, log_record_count,
};

#[path = "../shared/otlp_record_keys.rs"]
mod otlp_record_keys;

// `POST /v1/logs` with `application/json` counts the records of an untrusted
// OTLP/JSON body before decoding it. The count must equal what decoding
// produces, however the body spells the request (objects or arrays of
// fields), so a request over the record limit cannot slip past it, and the
// element count must be at least the decoded request's, so one over the
// element limit cannot either.
// Conversion of whatever decodes must stay within its limits, account for
// every record, and build no more than the request budget plus what escaping
// adds to the last resource and record it builds. No body or attribute key
// may stand in for a record, resource, or scope field.
fuzz_target!(|data: &[u8]| {
    let counted = count_log_records_json(data);
    let counts = count_request_json(data);
    assert_eq!(counts.map(|c| c.records), counted);
    let Ok(request) = serde_json::from_slice::<ExportLogsServiceRequest>(data) else {
        return;
    };
    let records = log_record_count(&request);
    let counted = counted.expect("a body that decodes is counted");
    assert_eq!(
        counted, records,
        "counted {counted} records, decoded {records}"
    );
    let elements = element_count(&request);
    let counted_elements = counts.unwrap().elements;
    assert!(
        counted_elements >= elements,
        "counted {counted_elements} elements, decoded {elements}"
    );

    let limits = OtlpLimits {
        max_records: usize::MAX,
        max_record_bytes: 4096,
        max_request_bytes: 64 * 1024,
    };
    let mut converter = LogRecordConverter::new(&request, None, limits);
    let (accepted, _) =
        otlp_record_keys::settle_and_check(&request, &mut converter, limits.max_record_bytes);
    assert_eq!(accepted + converter.rejected().total(), records as u64);
    assert!(
        converter.spent_bytes() <= limits.max_request_bytes + 16 * limits.max_record_bytes,
        "built {} bytes",
        converter.spent_bytes()
    );
});
