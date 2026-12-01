#![no_main]
use arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use rsigma_eval::{Event, json_field};
use rsigma_runtime::input::{EventInputDecoded, SyslogConfig, parse_syslog};
use serde_json::{Map, Value};

// A syslog line built from fuzzed header fields (RFC 5424 with any field
// NILVALUE, or RFC 3164 with or without its timestamp, hostname, and tag)
// and a fuzzed JSON object body whose every string value is marked as body
// content. Every name a fixed header field is read under (`syslog.<field>`,
// `<field>`, and on a JSON body `syslog_<field>`) must give the header's value
// or nothing: never body content, never a non-string, and the same answer
// under each name. With RFC 5424, where the header is known exactly, the value
// must be the one written.

const MARK: &str = "FORGED";

const FIELDS: [&str; 7] = [
    "timestamp",
    "hostname",
    "appname",
    "procid",
    "msgid",
    "facility",
    "severity",
];

/// Body keys that name or lead to a header field.
const KEYS: &[&str] = &[
    "syslog",
    "syslog.timestamp",
    "syslog.hostname",
    "syslog.appname",
    "syslog.procid",
    "syslog.msgid",
    "syslog.facility",
    "syslog.severity",
    "syslog.sd",
    "syslog.sd.origin",
    "syslog.sd.origin.ip",
    "syslog.note",
    "timestamp",
    "hostname",
    "appname",
    "procid",
    "msgid",
    "facility",
    "severity",
    "syslog_timestamp",
    "syslog_hostname",
    "syslog_appname",
    "syslog_procid",
    "syslog_msgid",
    "syslog_facility",
    "syslog_severity",
    "sd",
    "sd.origin.ip",
    "body",
    "body.syslog",
    "body.hostname",
    "@timestamp",
];

const TOKENS: [&str; 4] = ["web01", "sshd", "4242", "AUTH"];

const TIMESTAMP: &str = "2024-01-15T10:30:00Z";
const TIMESTAMP_READ: &str = "2024-01-15T10:30:00+00:00";

fn key(u: &mut Unstructured) -> Result<String> {
    if u.arbitrary()? {
        Ok(u.choose(KEYS)?.to_string())
    } else {
        Ok(u.arbitrary::<String>()?)
    }
}

fn body_value(u: &mut Unstructured, depth: usize) -> Result<Value> {
    let kinds = if depth == 0 { 3 } else { 5 };
    Ok(match u.int_in_range(0..=kinds)? {
        0 => Value::Null,
        1 => Value::Bool(u.arbitrary()?),
        2 => Value::from(u.arbitrary::<i8>()?),
        3 => Value::String(format!("{MARK}-{}", u.arbitrary::<u8>()?)),
        4 => {
            let len = u.int_in_range(0..=4)?;
            Value::Array(
                (0..len)
                    .map(|_| body_value(u, depth - 1))
                    .collect::<Result<_>>()?,
            )
        }
        _ => Value::Object(body_object(u, depth - 1)?),
    })
}

fn body_object(u: &mut Unstructured, depth: usize) -> Result<Map<String, Value>> {
    let len = u.int_in_range(0..=6)?;
    let mut map = Map::new();
    for _ in 0..len {
        let key = key(u)?;
        map.insert(key, body_value(u, depth)?);
    }
    Ok(map)
}

fn token(u: &mut Unstructured) -> Result<Option<&'static str>> {
    Ok(if u.arbitrary()? {
        Some(*u.choose(&TOKENS)?)
    } else {
        None
    })
}

/// A header and, for RFC 5424, the values it writes for each fixed field
/// whose value is known.
struct Header {
    line: String,
    known: Vec<(&'static str, &'static str)>,
    origin: bool,
}

fn header(u: &mut Unstructured) -> Result<Header> {
    let pri = u.int_in_range(0..=191u8)?;
    let timestamp = u.arbitrary::<bool>()?;
    let hostname = token(u)?;
    let appname = token(u)?;
    let procid = token(u)?;
    if u.arbitrary()? {
        let msgid = token(u)?;
        let origin = u.arbitrary::<bool>()?;
        let mut sd = String::new();
        if origin {
            sd.push_str(r#"[origin ip="192.0.2.1"]"#);
        }
        if u.arbitrary()? {
            sd.push_str(r#"[syslog hostname="relay" appname="relay"]"#);
        }
        if u.arbitrary()? {
            sd.push_str(r#"[syslog.sd.x y="relay"]"#);
        }
        if sd.is_empty() {
            sd.push('-');
        }
        let field = |value: Option<&str>| value.unwrap_or("-").to_string();
        let line = format!(
            "<{pri}>1 {} {} {} {} {} {sd} ",
            if timestamp { TIMESTAMP } else { "-" },
            field(hostname),
            field(appname),
            field(procid),
            field(msgid),
        );
        let mut known = Vec::new();
        if timestamp {
            known.push(("timestamp", TIMESTAMP_READ));
        }
        for (name, value) in [
            ("hostname", hostname),
            ("appname", appname),
            ("procid", procid),
            ("msgid", msgid),
        ] {
            if let Some(value) = value {
                known.push((name, value));
            }
        }
        Ok(Header {
            line,
            known,
            origin,
        })
    } else {
        let mut line = format!("<{pri}>");
        if timestamp {
            line.push_str("Oct 11 22:14:15 ");
        }
        if let Some(hostname) = hostname {
            line.push_str(hostname);
            line.push(' ');
        }
        match (appname, procid) {
            (Some(app), Some(pid)) => line.push_str(&format!("{app}[{pid}]: ")),
            (Some(app), None) => line.push_str(&format!("{app}: ")),
            (None, _) => line.push_str(": "),
        }
        Ok(Header {
            line,
            known: Vec::new(),
            origin: false,
        })
    }
}

fn read(decoded: &EventInputDecoded, name: &str) -> Option<Value> {
    let value = decoded.get_field(name).map(|v| v.to_json());
    assert_eq!(
        value,
        json_field(&decoded.to_json(), name).map(|v| v.to_json()),
        "{name}: the event and its JSON form disagree"
    );
    value
}

fn check(u: &mut Unstructured) -> Result<()> {
    let header = header(u)?;
    let body = Value::Object(body_object(u, 3)?);
    let line = format!("{}{body}", header.line);
    if line.contains(['\n', '\r']) {
        return Ok(());
    }
    let decoded = parse_syslog(&line, &SyslogConfig::default());
    let json_body = matches!(decoded, EventInputDecoded::Json(_));
    for field in FIELDS {
        let canonical = format!("syslog.{field}");
        let value = read(&decoded, &canonical);
        if let Some(value) = &value {
            let Value::String(text) = value else {
                panic!("{canonical} is not a string: {value} in {line}");
            };
            assert!(
                !text.contains(MARK),
                "{canonical} came from the body: {line}"
            );
        }
        let mut names = vec![field.to_string()];
        if json_body {
            names.push(format!("syslog_{field}"));
        }
        for name in names {
            assert_eq!(
                read(&decoded, &name),
                value,
                "{name} differs from {canonical}: {line}"
            );
        }
        if let Some((_, expected)) = header.known.iter().find(|(name, _)| *name == field) {
            assert_eq!(
                value,
                Some(Value::String(expected.to_string())),
                "{canonical} lost the header's value: {line}"
            );
        }
    }
    let origin = read(&decoded, "syslog.sd.origin.ip");
    if let Some(Value::String(text)) = &origin {
        assert!(
            !text.contains(MARK),
            "syslog.sd.origin.ip came from the body: {line}"
        );
    }
    if header.origin {
        let expected = Some(Value::String("192.0.2.1".into()));
        assert_eq!(origin, expected, "{line}");
        if json_body {
            assert_eq!(read(&decoded, "sd.origin.ip"), expected, "{line}");
        }
    } else {
        assert_eq!(origin, None, "{line}");
    }
    assert_eq!(
        read(&decoded, "syslog.sd.x.y").filter(|v| v.to_string().contains(MARK)),
        None
    );
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = check(&mut Unstructured::new(data));
});
