#![no_main]
use libfuzzer_sys::fuzz_target;
use rsigma_runtime::input::{InputFormat, SyslogConfig, parse_line};
use rsigma_runtime::parse::{cef, logfmt};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let syslog_config = SyslogConfig::default();

    let _ = parse_line(s, &InputFormat::Auto(syslog_config.clone()));
    let _ = parse_line(s, &InputFormat::Json);
    let _ = parse_line(s, &InputFormat::Syslog(syslog_config));
    let _ = parse_line(s, &InputFormat::Plain);
    let _ = parse_line(s, &InputFormat::Logfmt);
    let _ = parse_line(s, &InputFormat::Cef);

    cef_round_trip(s);
    logfmt_round_trip(s);
});

/// Any UTF-8 text escaped as a CEF header field and as the final extension
/// value parses back unchanged.
fn cef_round_trip(value: &str) {
    let header = value.replace('\\', r"\\").replace('|', r"\|");
    let ext_value = value.trim();
    let extension = ext_value
        .replace('\\', r"\\")
        .replace('=', r"\=")
        .replace('\n', r"\n")
        .replace('\r', r"\r");
    let line = format!("CEF:0|{header}|P|1|1|N|1|k={extension}");
    let record = cef::parse(&line).expect("an escaped CEF line parses");
    assert_eq!(record.device_vendor, value, "header field round trip");
    if ext_value.is_empty() {
        return;
    }
    assert_eq!(
        record.extensions,
        vec![("k".to_string(), ext_value.to_string())],
        "extension value round trip"
    );
}

/// Any UTF-8 text escaped as a quoted logfmt value parses back unchanged, and
/// a value that needs no quoting parses the same quoted and unquoted.
fn logfmt_round_trip(value: &str) {
    let escaped = value.replace('\\', r"\\").replace('"', "\\\"");
    let quoted = logfmt::parse(&format!("k=\"{escaped}\""));
    assert_eq!(
        quoted,
        vec![("k".to_string(), value.to_string())],
        "quoted value round trip"
    );
    if !value.is_empty() && !value.starts_with('"') && !value.contains([' ', '\t']) {
        assert_eq!(logfmt::parse(&format!("k={value}")), quoted, "quoted equals unquoted");
    }
}
