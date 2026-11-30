#![no_main]
use libfuzzer_sys::fuzz_target;
use rsigma_eval::{Event, json_field};
use rsigma_runtime::input::{EventInputDecoded, InputFormat, SyslogConfig, parse_line};
use rsigma_runtime::parse::{cef, logfmt};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let syslog_config = SyslogConfig::default();

    for format in [
        InputFormat::Auto(syslog_config.clone()),
        InputFormat::Json,
        InputFormat::Syslog(syslog_config.clone()),
        InputFormat::Plain,
        InputFormat::Logfmt,
        InputFormat::Cef,
    ] {
        if let Some(decoded) = parse_line(s, &format) {
            lookups_agree(&decoded);
        }
    }

    cef_round_trip(s);
    logfmt_round_trip(s);
    logfmt_keeps_first_values(s);
    cef_headers_survive_extensions(s);
    syslog_headers_survive_the_body(s, &syslog_config);
});

/// The matcher's view of every top-level field equals the lookup on the
/// event's JSON form, which selectors, templates, and retained events read.
fn lookups_agree(decoded: &EventInputDecoded) {
    let json = decoded.to_json();
    let Some(map) = json.as_object() else { return };
    let fields = match decoded {
        EventInputDecoded::Kv(kv) => kv.fields(),
        EventInputDecoded::Syslog(event) => event.fields(),
        _ => &[],
    };
    for (key, value) in fields {
        assert_eq!(map[key], *value, "{key} keeps its one value");
    }
    for key in map.keys() {
        assert_eq!(
            decoded.get_field(key).map(|v| v.to_json()),
            json_field(&json, key).map(|v| v.to_json()),
            "{key}"
        );
    }
}

/// A logfmt event keeps the first value of every repeated key.
fn logfmt_keeps_first_values(s: &str) {
    let pairs = logfmt::parse(s);
    let Some(decoded) = parse_line(s, &InputFormat::Logfmt) else {
        return;
    };
    for (key, value) in &pairs {
        let first = pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v);
        if first == Some(value) {
            assert_eq!(
                decoded
                    .get_field(key)
                    .and_then(|v| v.as_str().map(|s| s.into_owned())),
                Some(value.clone()),
                "{key}"
            );
        }
    }
}

/// Whatever extensions follow, the header fields keep the header's values.
fn cef_headers_survive_extensions(extensions: &str) {
    if extensions.contains(['\n', '\r']) {
        return;
    }
    let line = format!("CEF:0|Vendor|Product|1.0|100|Name|5|{extensions}");
    let Some(decoded) = parse_line(&line, &InputFormat::Cef) else {
        return;
    };
    for (field, value) in [
        ("cef_version", "0"),
        ("deviceVendor", "Vendor"),
        ("deviceProduct", "Product"),
        ("deviceVersion", "1.0"),
        ("signatureId", "100"),
        ("name", "Name"),
        ("severity", "5"),
    ] {
        assert_eq!(decoded.to_json()[field], value, "{field}");
    }
}

/// Whatever the message body holds, the `syslog.*` header fields hold the
/// header's values and nothing else, for plain and JSON bodies alike.
fn syslog_headers_survive_the_body(body: &str, config: &SyslogConfig) {
    if body.contains(['\n', '\r']) {
        return;
    }
    let line = format!("<165>1 2024-01-15T10:30:00Z web01 sshd 42 AUTH - {body}");
    let Some(decoded) = parse_line(&line, &InputFormat::Syslog(config.clone())) else {
        return;
    };
    let expected = [
        ("syslog.timestamp", "2024-01-15T10:30:00+00:00"),
        ("syslog.hostname", "web01"),
        ("syslog.appname", "sshd"),
        ("syslog.procid", "42"),
        ("syslog.msgid", "AUTH"),
        ("syslog.facility", "LOG_LOCAL4"),
        ("syslog.severity", "SEV_NOTICE"),
    ];
    let json = decoded.to_json();
    for (field, value) in expected {
        assert_eq!(json[field], value, "{field}");
        assert_eq!(
            decoded
                .get_field(field)
                .and_then(|v| v.as_str().map(|s| s.into_owned()))
                .as_deref(),
            Some(value),
            "{field}"
        );
    }
    let header_member = |name: &str| {
        expected.iter().any(|(f, _)| f.strip_prefix("syslog.") == Some(name))
            || name == "sd"
            || name.starts_with("sd.")
    };
    for key in json.as_object().into_iter().flat_map(|m| m.keys()) {
        if key.strip_prefix("syslog.").is_some_and(header_member) {
            assert!(
                expected.iter().any(|(f, _)| f == key),
                "{key} came from the body"
            );
        }
    }
    if let Some(members) = json.get("syslog").and_then(|v| v.as_object()) {
        for name in members.keys() {
            assert!(!header_member(name), "syslog.{name} came from the body");
        }
    }
}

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
        assert_eq!(
            logfmt::parse(&format!("k={value}")),
            quoted,
            "quoted equals unquoted"
        );
    }
}
