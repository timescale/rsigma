//! Syslog RFC 3164 / 5424 input adapter.
//!
//! Wraps [`syslog_loose::parse_message`] and extracts structured data, header
//! fields, and the message body into a [`KvEvent`].
//!
//! ## Header fields
//!
//! Header values are written under one namespace the message body cannot
//! set, with the same names whatever the body holds: `syslog.timestamp`,
//! `syslog.hostname`, `syslog.appname`, `syslog.procid`, `syslog.msgid`,
//! `syslog.facility`, `syslog.severity`, and `syslog.sd.<id>.<param>` for
//! RFC 5424 structured data. Each shape also keeps its older names as aliases
//! written only from the header: `timestamp`, `hostname`, ..., and
//! `<id>.<param>` for a plain body; `syslog_timestamp`, `syslog_hostname`,
//! ..., and `sd.<id>.<param>` for a JSON body.
//!
//! ## Edge cases handled
//!
//! - **Embedded JSON in msg**: if the `msg` field parses as a JSON object,
//!   the adapter returns a `JsonEvent` with the syslog header fields merged
//!   in. A top-level body key in a header namespace (`syslog`,
//!   `syslog.<x>`, `syslog_<field>`, `sd`, `sd.<x>`) is moved to
//!   `body.<key>`, so the body can neither replace a header value nor supply
//!   one the header lacks.
//! - **Year resolution (RFC 3164)**: timestamps lack a year; defaults to
//!   current year with December→January rollover logic.
//! - **Timezone**: RFC 3164 may lack timezone info; configurable default (UTC).

use std::borrow::Cow;

use rsigma_eval::{JsonEvent, KvAliases, KvEvent};
use syslog_loose::Message;

use super::EventInputDecoded;

/// Configuration for the syslog adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogConfig {
    /// Default timezone offset in seconds east of UTC for RFC 3164 messages
    /// that lack timezone information.
    pub default_tz_offset_secs: i32,
    /// Strip a leading UTF-8 BOM (`U+FEFF`) from the syslog message body.
    ///
    /// RFC 5424 section 6.4 mandates that a UTF-8 `MSG` begin with a BOM as an
    /// encoding marker, not as content. `syslog_loose` preserves it verbatim,
    /// so without this the BOM leaks into `_raw` (breaking anchored matchers)
    /// and blocks embedded-JSON detection (`serde_json` errors on a leading
    /// BOM). Defaults to `true`; disable to keep the message byte-for-byte.
    pub strip_bom: bool,
}

impl Default for SyslogConfig {
    fn default() -> Self {
        Self {
            default_tz_offset_secs: 0,
            strip_bom: true,
        }
    }
}

/// Parse a syslog line into an event.
///
/// If the syslog `msg` body contains a valid JSON object, returns a
/// `JsonEvent` with syslog headers merged in. Otherwise returns a `KvEvent`
/// with syslog fields as key-value pairs.
pub fn parse_syslog(line: &str, config: &SyslogConfig) -> EventInputDecoded {
    let tz = chrono::FixedOffset::east_opt(config.default_tz_offset_secs)
        .unwrap_or(chrono::FixedOffset::east_opt(0).unwrap());

    let parsed = syslog_loose::parse_message_with_year_tz(
        line,
        resolve_year,
        Some(tz),
        syslog_loose::Variant::Either,
    );

    build_event_from_message(&parsed, config.strip_bom)
}

/// Build an EventInputDecoded from a parsed syslog message.
///
/// When `strip_bom` is set, a single leading UTF-8 BOM (`U+FEFF`) is removed
/// from the message body before JSON detection and `_raw` extraction. See
/// [`SyslogConfig::strip_bom`].
fn build_event_from_message(parsed: &Message<&str>, strip_bom: bool) -> EventInputDecoded {
    let msg = if strip_bom {
        parsed.msg.strip_prefix('\u{FEFF}').unwrap_or(parsed.msg)
    } else {
        parsed.msg
    };
    let msg_str = msg.trim();

    // Try to parse the message body as JSON.
    if let Ok(serde_json::Value::Object(body)) = rsigma_eval::event::parse_json(msg_str) {
        let header: Vec<HeaderField<'_>> = header_fields(parsed).collect();
        return EventInputDecoded::Json(JsonEvent::owned(serde_json::Value::Object(
            merge_json_body(body, &header),
        )));
    }

    // Not JSON: the header fields, their plain-shape aliases, and the body
    // as `_raw`.
    let sd_params: usize = parsed
        .structured_data
        .iter()
        .map(|elem| elem.params.len())
        .sum();
    let mut fields: Vec<(String, String)> = Vec::with_capacity(FIXED_FIELDS + sd_params + 1);
    let mut sd_aliases = Vec::new();
    for field in header_fields(parsed) {
        if let HeaderKind::StructuredData { .. } = field.kind {
            let alias = field.plain_alias();
            if !in_header_namespace(&alias) {
                sd_aliases.push((alias.into_owned(), field.value.clone()));
            }
        }
        fields.push((field.canonical().into_owned(), field.value));
    }
    fields.extend(sd_aliases);
    if !msg_str.is_empty() {
        fields.push(("_raw".to_string(), msg_str.to_string()));
    }

    EventInputDecoded::Kv(KvEvent::new(fields).with_aliases(&PLAIN_ALIASES))
}

/// Prefix of every header field name.
const HEADER_NAMESPACE: &str = "syslog";

/// Older JSON-shape header names, written only from the header.
const JSON_ALIASES: [&str; 7] = [
    "syslog_timestamp",
    "syslog_hostname",
    "syslog_appname",
    "syslog_procid",
    "syslog_msgid",
    "syslog_facility",
    "syslog_severity",
];

/// Prefix a JSON body key in a header namespace is moved under.
const BODY_PREFIX: &str = "body.";

/// One header-derived field.
struct HeaderField<'a> {
    kind: HeaderKind<'a>,
    value: String,
}

enum HeaderKind<'a> {
    /// A fixed header field.
    Field(&'static FixedField),
    /// An RFC 5424 structured-data parameter.
    StructuredData { id: &'a str, param: &'a str },
}

/// Number of fixed header fields.
const FIXED_FIELDS: usize = 7;

/// The names of one fixed header field.
struct FixedField {
    canonical: &'static str,
    plain: &'static str,
    json: &'static str,
}

const fn fixed(canonical: &'static str, plain: &'static str, json: &'static str) -> FixedField {
    FixedField {
        canonical,
        plain,
        json,
    }
}

const TIMESTAMP: FixedField = fixed("syslog.timestamp", "timestamp", "syslog_timestamp");
const HOSTNAME: FixedField = fixed("syslog.hostname", "hostname", "syslog_hostname");
const APPNAME: FixedField = fixed("syslog.appname", "appname", "syslog_appname");
const PROCID: FixedField = fixed("syslog.procid", "procid", "syslog_procid");
const MSGID: FixedField = fixed("syslog.msgid", "msgid", "syslog_msgid");
const FACILITY: FixedField = fixed("syslog.facility", "facility", "syslog_facility");
const SEVERITY: FixedField = fixed("syslog.severity", "severity", "syslog_severity");

/// The plain-shape names of the fixed header fields, read from the
/// `syslog.*` fields without storing the values twice.
static PLAIN_ALIASES: KvAliases = KvAliases::new(&[
    (TIMESTAMP.plain, TIMESTAMP.canonical),
    (HOSTNAME.plain, HOSTNAME.canonical),
    (APPNAME.plain, APPNAME.canonical),
    (PROCID.plain, PROCID.canonical),
    (MSGID.plain, MSGID.canonical),
    (FACILITY.plain, FACILITY.canonical),
    (SEVERITY.plain, SEVERITY.canonical),
]);

impl HeaderField<'_> {
    /// The name in the header namespace, the same for every body shape.
    fn canonical(&self) -> Cow<'static, str> {
        match &self.kind {
            HeaderKind::Field(field) => Cow::Borrowed(field.canonical),
            HeaderKind::StructuredData { id, param } => {
                Cow::Owned(format!("{HEADER_NAMESPACE}.sd.{id}.{param}"))
            }
        }
    }

    /// The older name a plain-body event used.
    fn plain_alias(&self) -> Cow<'static, str> {
        match &self.kind {
            HeaderKind::Field(field) => Cow::Borrowed(field.plain),
            HeaderKind::StructuredData { id, param } => Cow::Owned(format!("{id}.{param}")),
        }
    }

    /// The older name a JSON-body event used.
    fn json_alias(&self) -> Cow<'static, str> {
        match &self.kind {
            HeaderKind::Field(field) => Cow::Borrowed(field.json),
            HeaderKind::StructuredData { id, param } => Cow::Owned(format!("sd.{id}.{param}")),
        }
    }
}

/// The header fields of a parsed message, in a fixed order.
fn header_fields<'a>(parsed: &'a Message<&'a str>) -> impl Iterator<Item = HeaderField<'a>> {
    let field = |names: &'static FixedField, value: Option<String>| {
        value.map(|value| HeaderField {
            kind: HeaderKind::Field(names),
            value,
        })
    };
    let fixed: [Option<HeaderField<'a>>; FIXED_FIELDS] = [
        field(&TIMESTAMP, parsed.timestamp.map(|ts| ts.to_rfc3339())),
        field(&HOSTNAME, parsed.hostname.map(str::to_string)),
        field(&APPNAME, parsed.appname.map(str::to_string)),
        field(&PROCID, parsed.procid.as_ref().map(ToString::to_string)),
        field(&MSGID, parsed.msgid.map(str::to_string)),
        field(&FACILITY, parsed.facility.map(|f| format!("{f:?}"))),
        field(&SEVERITY, parsed.severity.map(|s| format!("{s:?}"))),
    ];
    let structured = parsed.structured_data.iter().flat_map(|elem| {
        elem.params().map(move |(param, value)| HeaderField {
            kind: HeaderKind::StructuredData { id: elem.id, param },
            value,
        })
    });
    fixed.into_iter().flatten().chain(structured)
}

/// Whether `key` is `syslog` or starts with `syslog.`.
fn in_header_namespace(key: &str) -> bool {
    key.strip_prefix(HEADER_NAMESPACE)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Whether a top-level JSON body key could stand for a header field: the
/// header namespace, an older JSON alias, or the `sd` structured-data
/// namespace.
fn reserved_body_key(key: &str) -> bool {
    in_header_namespace(key)
        || JSON_ALIASES.contains(&key)
        || key
            .strip_prefix("sd")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Merge the header fields into a JSON body. Body keys that could stand for
/// a header field move to `body.<key>`, then the header fields and their
/// JSON-shape aliases are written, so header values always win.
fn merge_json_body(
    body: serde_json::Map<String, serde_json::Value>,
    header: &[HeaderField<'_>],
) -> serde_json::Map<String, serde_json::Value> {
    let mut obj = serde_json::Map::with_capacity(body.len() + header.len() * 2);
    let mut moved = Vec::new();
    for (key, value) in body {
        if reserved_body_key(&key) {
            moved.push((format!("{BODY_PREFIX}{key}"), value));
        } else {
            obj.insert(key, value);
        }
    }
    for (key, value) in moved {
        obj.insert(key, value);
    }
    // No body key is left in a header namespace, so `or_insert` only settles
    // a repeated structured-data parameter, first value first as in the
    // plain shape.
    for field in header {
        let value = serde_json::Value::String(field.value.clone());
        obj.entry(field.canonical().into_owned())
            .or_insert_with(|| value.clone());
        obj.entry(field.json_alias().into_owned()).or_insert(value);
    }
    obj
}

/// Year resolver for RFC 3164 timestamps.
///
/// `IncompleteDate` is `(month, day, hour, minute, second)`. Uses the current
/// year, with December→January rollover: if the parsed month is January and
/// we're in December, assume next year (and vice versa).
fn resolve_year(date: syslog_loose::IncompleteDate) -> i32 {
    let now = chrono::Utc::now();
    let current_year = chrono::Datelike::year(&now);
    let current_month = chrono::Datelike::month(&now);
    let parsed_month = date.0;

    if current_month == 12 && parsed_month == 1 {
        current_year + 1
    } else if current_month == 1 && parsed_month == 12 {
        current_year - 1
    } else {
        current_year
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::Event;

    #[test]
    fn rfc5424_basic() {
        let line = "<165>1 2024-01-15T10:30:00.000Z web01 myapp 1234 ID47 - Connection established";
        let decoded = parse_syslog(line, &SyslogConfig::default());
        assert!(decoded.get_field("hostname").is_some());
        assert!(decoded.get_field("appname").is_some());
        assert!(decoded.get_field("_raw").is_some());
    }

    #[test]
    fn rfc3164_basic() {
        let line = "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8";
        let decoded = parse_syslog(line, &SyslogConfig::default());
        assert!(decoded.any_string_value(&|s| s.contains("su root")));
    }

    #[test]
    fn syslog_wrapped_json() {
        let line = r#"<134>1 2024-01-15T10:30:00Z docker01 myapp 9876 MSGID1 - {"EventID": 1, "user": "admin"}"#;
        let decoded = parse_syslog(line, &SyslogConfig::default());
        assert!(decoded.get_field("EventID").is_some());
        assert!(decoded.get_field("user").is_some());
        // Syslog headers should be merged into the JSON object.
        assert!(decoded.get_field("syslog_hostname").is_some());
        assert!(decoded.get_field("syslog_appname").is_some());
    }

    fn text(decoded: &EventInputDecoded, field: &str) -> Option<String> {
        decoded
            .get_field(field)
            .and_then(|v| v.as_str().map(|s| s.into_owned()))
    }

    const HEADER: [(&str, &str); 8] = [
        ("syslog.timestamp", "2024-01-15T10:30:00+00:00"),
        ("syslog.hostname", "web01"),
        ("syslog.appname", "sshd"),
        ("syslog.procid", "4242"),
        ("syslog.msgid", "AUTH"),
        ("syslog.facility", "LOG_LOCAL4"),
        ("syslog.severity", "SEV_NOTICE"),
        ("syslog.sd.origin.ip", "192.0.2.1"),
    ];

    fn line(body: &str) -> String {
        format!(
            r#"<165>1 2024-01-15T10:30:00Z web01 sshd 4242 AUTH [origin ip="192.0.2.1"] {body}"#
        )
    }

    #[test]
    fn plain_and_json_bodies_carry_the_same_header_fields() {
        let plain = parse_syslog(&line("Accepted password"), &SyslogConfig::default());
        let json = parse_syslog(
            &line(r#"{"event": "Accepted password"}"#),
            &SyslogConfig::default(),
        );
        assert!(matches!(plain, EventInputDecoded::Kv(_)));
        assert!(matches!(json, EventInputDecoded::Json(_)));
        for (field, value) in HEADER {
            assert_eq!(text(&plain, field).as_deref(), Some(value), "plain {field}");
            assert_eq!(text(&json, field).as_deref(), Some(value), "json {field}");
        }
    }

    #[test]
    fn a_json_body_cannot_replace_or_supply_header_fields() {
        let mut body = serde_json::Map::new();
        for name in [
            "syslog.timestamp",
            "syslog.hostname",
            "syslog.appname",
            "syslog.procid",
            "syslog.msgid",
            "syslog.facility",
            "syslog.severity",
            "syslog.sd.origin.ip",
            "syslog.sd.forged.key",
            "syslog_timestamp",
            "syslog_hostname",
            "syslog_appname",
            "syslog_procid",
            "syslog_msgid",
            "syslog_facility",
            "syslog_severity",
            "sd.origin.ip",
            "sd.forged.key",
        ] {
            body.insert(name.to_string(), serde_json::json!("forged"));
        }
        body.insert(
            "syslog".to_string(),
            serde_json::json!({"hostname": "forged", "sd": {"forged": {"key": "forged"}}}),
        );
        body.insert(
            "sd".to_string(),
            serde_json::json!({"forged": {"key": "forged"}}),
        );
        body.insert("hostname".to_string(), serde_json::json!("app-field"));
        let decoded = parse_syslog(
            &line(&serde_json::Value::Object(body).to_string()),
            &SyslogConfig::default(),
        );
        for (field, value) in HEADER {
            assert_eq!(text(&decoded, field).as_deref(), Some(value), "{field}");
        }
        for (alias, value) in [
            ("syslog_hostname", "web01"),
            ("syslog_appname", "sshd"),
            ("sd.origin.ip", "192.0.2.1"),
        ] {
            assert_eq!(text(&decoded, alias).as_deref(), Some(value), "{alias}");
        }
        for absent in ["syslog.sd.forged.key", "sd.forged.key", "syslog"] {
            assert_eq!(decoded.get_field(absent), None, "{absent}");
        }
        assert_eq!(
            text(&decoded, "hostname").as_deref(),
            Some("app-field"),
            "a JSON body keeps its own fields outside the header namespaces"
        );
        assert_eq!(
            text(&decoded, "body.syslog.hostname").as_deref(),
            Some("forged"),
            "a moved body key is kept"
        );
    }

    #[test]
    fn structured_data_cannot_supply_a_missing_header_field() {
        let decoded = parse_syslog(
            r#"<165>1 2024-01-15T10:30:00Z - app - - [syslog hostname="forged"][syslog.sd.x y="forged"] msg"#,
            &SyslogConfig::default(),
        );
        assert_eq!(decoded.get_field("syslog.hostname"), None);
        assert_eq!(decoded.get_field("syslog.sd.x.y"), None);
        assert_eq!(
            text(&decoded, "syslog.sd.syslog.hostname").as_deref(),
            Some("forged")
        );
    }

    #[test]
    fn plain_bodies_keep_the_older_header_names() {
        let decoded = parse_syslog(&line("Accepted password"), &SyslogConfig::default());
        for (alias, value) in [
            ("timestamp", "2024-01-15T10:30:00+00:00"),
            ("hostname", "web01"),
            ("appname", "sshd"),
            ("procid", "4242"),
            ("msgid", "AUTH"),
            ("origin.ip", "192.0.2.1"),
            ("_raw", "Accepted password"),
        ] {
            assert_eq!(text(&decoded, alias).as_deref(), Some(value), "{alias}");
        }
    }

    #[test]
    fn rfc5424_structured_data() {
        let line = r#"<165>1 2024-01-15T10:30:00Z host app - ID1 [exampleSDID@32473 iut="3" eventSource="App" eventID="1011"] message"#;
        let decoded = parse_syslog(line, &SyslogConfig::default());
        let json = decoded.to_json();
        let json_str = serde_json::to_string(&json).unwrap();
        assert!(json_str.contains("eventSource") || json_str.contains("_raw"));
    }

    #[test]
    fn empty_msg() {
        let line = "<13>1 2024-01-15T10:30:00Z host app - - -";
        let decoded = parse_syslog(line, &SyslogConfig::default());
        assert!(decoded.get_field("hostname").is_some());
    }

    #[test]
    fn custom_timezone() {
        let config = SyslogConfig {
            default_tz_offset_secs: 5 * 3600, // UTC+5
            ..SyslogConfig::default()
        };
        let line = "<34>Oct 11 22:14:15 mymachine su: test message";
        let decoded = parse_syslog(line, &config);
        assert!(decoded.any_string_value(&|s| s.contains("test message")));
    }

    #[test]
    fn rfc5424_strips_bom() {
        // RFC 5424 UTF-8 MSG begins with a BOM (U+FEFF) as an encoding marker.
        let line =
            "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \u{FEFF}an event";
        let decoded = parse_syslog(line, &SyslogConfig::default());
        let raw = decoded
            .get_field("_raw")
            .and_then(|v| v.as_str().map(|s| s.into_owned()))
            .expect("_raw present");
        assert!(!raw.starts_with('\u{FEFF}'), "BOM should be stripped");
        assert_eq!(raw, "an event");
    }

    #[test]
    fn rfc5424_bom_json_detected() {
        // A BOM-prefixed JSON payload must still be detected as embedded JSON;
        // serde_json errors on a leading BOM, so this would degrade to a
        // KvEvent without the strip.
        let line = "<134>1 2024-01-15T10:30:00Z docker01 myapp 9876 MSGID1 - \u{FEFF}{\"EventID\": 1, \"user\": \"admin\"}";
        let decoded = parse_syslog(line, &SyslogConfig::default());
        assert!(
            matches!(decoded, EventInputDecoded::Json(_)),
            "BOM-prefixed JSON should be parsed as JSON"
        );
        assert!(decoded.get_field("EventID").is_some());
        assert!(decoded.get_field("user").is_some());
        assert!(decoded.get_field("syslog_hostname").is_some());
    }

    #[test]
    fn rfc5424_keep_bom_when_disabled() {
        let config = SyslogConfig {
            strip_bom: false,
            ..SyslogConfig::default()
        };
        let line =
            "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \u{FEFF}an event";
        let decoded = parse_syslog(line, &config);
        let raw = decoded
            .get_field("_raw")
            .and_then(|v| v.as_str().map(|s| s.into_owned()))
            .expect("_raw present");
        assert!(
            raw.starts_with('\u{FEFF}'),
            "BOM should be preserved when stripping is disabled"
        );
    }

    #[test]
    fn bom_only_message() {
        // A message consisting solely of a BOM collapses to empty after the
        // strip, so no _raw field is emitted.
        let line = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \u{FEFF}";
        let decoded = parse_syslog(line, &SyslogConfig::default());
        assert!(decoded.get_field("_raw").is_none());
        assert!(decoded.get_field("hostname").is_some());
    }
}
