//! Syslog RFC 3164 / 5424 input adapter.
//!
//! Wraps [`syslog_loose::parse_message`] and extracts structured data, header
//! fields, and the message body into a [`SyslogEvent`].
//!
//! ## Header fields
//!
//! Header values are readable under one namespace the message body cannot
//! set, with the same names whatever the body holds: `syslog.timestamp`,
//! `syslog.hostname`, `syslog.appname`, `syslog.procid`, `syslog.msgid`,
//! `syslog.facility`, `syslog.severity`, and `syslog.sd.<id>.<param>` for
//! RFC 5424 structured data. Each shape also keeps its older names:
//! `timestamp`, `hostname`, ..., and `<id>.<param>` for a plain body;
//! `timestamp`, `hostname`, ..., `syslog_timestamp`, `syslog_hostname`, ...,
//! and `sd.<id>.<param>` for a JSON body.
//!
//! ## Edge cases handled
//!
//! - **Embedded JSON in msg**: if the `msg` field parses as a JSON object,
//!   the adapter returns a `JsonEvent` with the syslog header fields merged
//!   in. Body content that could answer a header name moves under `body.`:
//!   a top-level `syslog` value of any shape, a top-level `syslog.<field>` or
//!   `syslog.sd.<...>` key, and every older name of a fixed header field
//!   (`hostname`, `syslog_hostname`, ...), whether or not the header has
//!   that field. A top-level `sd.<id>.<param>` key moves only when the header
//!   writes that name. Every other body key stays where it is.
//! - **Year resolution (RFC 3164)**: timestamps lack a year; defaults to
//!   current year with December→January rollover logic.
//! - **Timezone**: RFC 3164 may lack timezone info; configurable default (UTC).

use std::borrow::Cow;

use rsigma_eval::event::{FieldKeyBudget, FieldKeyOverflow};
use rsigma_eval::{Event, EventValue, JsonEvent, KvEvent};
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
    parse_syslog_counted(line, config).0
}

/// Like [`parse_syslog`], also returning how many repeated structured-data
/// parameters were dropped.
pub(crate) fn parse_syslog_counted(
    line: &str,
    config: &SyslogConfig,
) -> (EventInputDecoded, usize) {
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
fn build_event_from_message(parsed: &Message<&str>, strip_bom: bool) -> (EventInputDecoded, usize) {
    let msg = if strip_bom {
        parsed.msg.strip_prefix('\u{FEFF}').unwrap_or(parsed.msg)
    } else {
        parsed.msg
    };
    let msg_str = msg.trim();

    // Try to parse the message body as JSON.
    if let Ok(serde_json::Value::Object(body)) = rsigma_eval::event::parse_json(msg_str) {
        let header: Vec<HeaderField<'_>> = header_fields(parsed).collect();
        let decoded = EventInputDecoded::Json(JsonEvent::owned(serde_json::Value::Object(
            merge_json_body(body, &header),
        )));
        return (decoded, 0);
    }

    // Not JSON: the fixed header fields under their plain-body names, which
    // `syslog.<field>` reads, each structured-data parameter under both its
    // names, and the body as `_raw`.
    let sd_params: usize = parsed
        .structured_data
        .iter()
        .map(|elem| elem.params.len())
        .sum();
    let mut fields: Vec<(String, String)> = Vec::with_capacity(FIXED_FIELDS + 2 * sd_params + 1);
    if let Some(ts) = &parsed.timestamp {
        fields.push((TIMESTAMP.plain.to_string(), ts.to_rfc3339()));
    }
    if let Some(host) = parsed.hostname {
        fields.push((HOSTNAME.plain.to_string(), host.to_string()));
    }
    if let Some(app) = parsed.appname {
        fields.push((APPNAME.plain.to_string(), app.to_string()));
    }
    if let Some(pid) = &parsed.procid {
        fields.push((PROCID.plain.to_string(), pid.to_string()));
    }
    if let Some(mid) = parsed.msgid {
        fields.push((MSGID.plain.to_string(), mid.to_string()));
    }
    if let Some(facility) = &parsed.facility {
        fields.push((FACILITY.plain.to_string(), format!("{facility:?}")));
    }
    if let Some(severity) = &parsed.severity {
        fields.push((SEVERITY.plain.to_string(), format!("{severity:?}")));
    }
    for elem in &parsed.structured_data {
        for (param, value) in elem.params() {
            let plain = format!("{}.{param}", elem.id);
            if !reserved_header_name(&plain) {
                fields.push((plain, value.clone()));
            }
            fields.push((format!("{HEADER_NAMESPACE}.sd.{}.{param}", elem.id), value));
        }
    }
    if !msg_str.is_empty() {
        fields.push(("_raw".to_string(), msg_str.to_string()));
    }

    let (event, dropped) = KvEvent::new_counted(fields);
    (EventInputDecoded::Syslog(SyslogEvent(event)), dropped)
}

/// A syslog message with a plain-text body.
///
/// It holds the fixed header fields under their plain-body names
/// (`timestamp`, `hostname`, `appname`, `procid`, `msgid`, `facility`,
/// `severity`), each structured-data parameter as `syslog.sd.<id>.<param>` and
/// `<id>.<param>`, and the body as `_raw`. `syslog.<field>` reads the fixed
/// header field of that name: it is never stored, and no structured-data
/// parameter can supply it.
#[derive(Debug, Clone)]
pub struct SyslogEvent(KvEvent);

impl SyslogEvent {
    /// The stored fields in order, each key once.
    pub fn fields(&self) -> &[(String, String)] {
        self.0.fields()
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.fields()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// The `syslog.<field>` names this event answers, with their values.
    fn header_names(&self) -> impl Iterator<Item = (&'static str, &str)> {
        FIXED
            .iter()
            .filter_map(|field| Some((field.canonical, self.value(field.plain)?)))
    }
}

impl Event for SyslogEvent {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        let key = fixed_field(path).map_or(path, |field| field.plain);
        self.value(key).map(|v| EventValue::Str(Cow::Borrowed(v)))
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.0.any_string_value(pred)
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.0.all_string_values()
    }

    fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::with_capacity(self.fields().len() + FIXED_FIELDS);
        for (k, v) in self.fields() {
            map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        for (name, v) in self.header_names() {
            map.insert(name.to_string(), serde_json::Value::String(v.to_string()));
        }
        serde_json::Value::Object(map)
    }

    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        let mut keys = Vec::new();
        self.visit_field_keys(&FieldKeyBudget::default(), &mut |key| {
            keys.push(Cow::Owned(key.to_string()))
        });
        keys
    }

    fn visit_field_keys(
        &self,
        budget: &FieldKeyBudget,
        visit: &mut dyn FnMut(&str),
    ) -> FieldKeyOverflow {
        rsigma_eval::event::visit_flat_field_keys(
            self.fields()
                .iter()
                .map(|(k, _)| k.as_str())
                .chain(self.header_names().map(|(name, _)| name)),
            budget,
            &mut |key| visit(key),
        )
    }

    fn has_any_field(&self) -> bool {
        self.0.has_any_field()
    }

    fn top_level_keys(&self) -> Option<Vec<Cow<'_, str>>> {
        let mut keys = Vec::new();
        self.visit_top_level_keys(&mut |key| keys.push(Cow::Owned(key.to_string())));
        Some(keys)
    }

    fn visit_top_level_keys(&self, visit: &mut dyn FnMut(&str)) -> bool {
        self.0.visit_top_level_keys(visit);
        visit(HEADER_NAMESPACE);
        true
    }
}

/// Prefix of every header field name.
const HEADER_NAMESPACE: &str = "syslog";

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

const FIXED: [&FixedField; FIXED_FIELDS] = [
    &TIMESTAMP, &HOSTNAME, &APPNAME, &PROCID, &MSGID, &FACILITY, &SEVERITY,
];

/// The fixed header field `syslog.<name>` names.
fn fixed_field(path: &str) -> Option<&'static FixedField> {
    let name = path.strip_prefix(HEADER_NAMESPACE)?.strip_prefix('.')?;
    FIXED.into_iter().find(|field| field.plain == name)
}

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

/// Whether `name`, below the `syslog` namespace, is a header field name:
/// `<field>` for a fixed header field, or `sd` and anything below it.
fn reserved_member(name: &str) -> bool {
    FIXED.iter().any(|field| field.plain == name)
        || name
            .strip_prefix("sd")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Whether a top-level key is a `syslog.*` header field name or a path
/// under one.
fn reserved_header_name(key: &str) -> bool {
    key.strip_prefix(HEADER_NAMESPACE)
        .and_then(|rest| rest.strip_prefix('.'))
        .is_some_and(reserved_member)
}

/// Merge the header fields into a JSON body so header values always win.
///
/// A field path matches a literal key equal to the whole path first, then
/// walks nested objects, and every element of an array, from the root key.
/// So the body could answer a `syslog.*` name through a literal
/// `syslog.<field>` or `syslog.sd...` key or through anything under a
/// top-level `syslog` key: the whole `syslog` value moves to `body.syslog`,
/// and those literal keys move to `body.<key>`. Every older name of a fixed
/// header field (`hostname`, `syslog_hostname`, ...) moves to `body.<name>`
/// whether or not the header has that field, so it holds the header's value
/// or nothing. An older structured-data name the header writes displaces
/// only a body key of exactly that name, which moves the same way.
fn merge_json_body(
    mut body: serde_json::Map<String, serde_json::Value>,
    header: &[HeaderField<'_>],
) -> serde_json::Map<String, serde_json::Value> {
    let mut moved = Vec::new();
    if let Some(value) = body.remove(HEADER_NAMESPACE) {
        moved.push((format!("{BODY_PREFIX}{HEADER_NAMESPACE}"), value));
    }
    let reserved: Vec<String> = body
        .keys()
        .filter(|key| reserved_header_name(key) || fixed_alias(key))
        .cloned()
        .collect();
    for key in reserved {
        if let Some(value) = body.remove(&key) {
            moved.push((format!("{BODY_PREFIX}{key}"), value));
        }
    }
    for field in header {
        let alias = field.json_alias();
        if let Some(value) = body.remove(alias.as_ref()) {
            moved.push((format!("{BODY_PREFIX}{alias}"), value));
        }
    }
    for (key, value) in moved {
        body.insert(key, value);
    }
    // No body key is left under a name the header writes, so `or_insert`
    // only settles a repeated structured-data parameter, first value first
    // as in the plain shape.
    for field in header {
        let value = serde_json::Value::String(field.value.clone());
        if let HeaderKind::Field(names) = field.kind {
            body.entry(names.plain).or_insert_with(|| value.clone());
        }
        body.entry(field.canonical().into_owned())
            .or_insert_with(|| value.clone());
        body.entry(field.json_alias().into_owned()).or_insert(value);
    }
    body
}

/// Whether a top-level key is an older name of a fixed header field.
fn fixed_alias(key: &str) -> bool {
    FIXED
        .iter()
        .any(|field| field.plain == key || field.json == key)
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
        assert!(matches!(plain, EventInputDecoded::Syslog(_)));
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
            "syslog_hostname",
            "syslog_appname",
            "sd.origin.ip",
        ] {
            body.insert(name.to_string(), serde_json::json!("forged"));
        }
        body.insert(
            "syslog".to_string(),
            serde_json::json!({"hostname": "forged", "sd": {"forged": {"key": "forged"}}, "note": "kept"}),
        );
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
        assert_eq!(decoded.get_field("syslog.sd.forged.key"), None);
        for moved in [
            "body.syslog.hostname",
            "body.syslog.sd.forged.key",
            "body.syslog_hostname",
            "body.sd.origin.ip",
        ] {
            assert_eq!(text(&decoded, moved).as_deref(), Some("forged"), "{moved}");
        }
        assert_eq!(
            decoded.get_field("body.syslog").map(|v| v.to_json()),
            Some(
                serde_json::json!({"hostname": "forged", "sd": {"forged": {"key": "forged"}}, "note": "kept"})
            ),
            "the moved object keeps its value"
        );
    }

    #[test]
    fn a_json_body_keeps_keys_the_header_does_not_write() {
        let body = serde_json::json!({
            "host": "app-field",
            "syslog.note": "kept",
            "sd": {"app": {"key": "body-sd"}},
            "sd.app.flat": "body-sd",
        });
        let decoded = parse_syslog(
            &format!("<165>1 2024-01-15T10:30:00Z web01 sshd - - - {body}"),
            &SyslogConfig::default(),
        );
        for (field, value) in [
            ("host", "app-field"),
            ("syslog.note", "kept"),
            ("sd.app.key", "body-sd"),
            ("sd.app.flat", "body-sd"),
            ("syslog.hostname", "web01"),
            ("syslog_hostname", "web01"),
            ("hostname", "web01"),
        ] {
            assert_eq!(text(&decoded, field).as_deref(), Some(value), "{field}");
        }
        for name in ["syslog.msgid", "syslog_msgid", "msgid", "body.sd.app.flat"] {
            assert_eq!(decoded.get_field(name), None, "{name}");
        }
    }

    /// Every name a fixed header field is read under on a JSON body.
    fn fixed_names() -> impl Iterator<Item = &'static str> {
        FIXED
            .iter()
            .flat_map(|field| [field.canonical, field.plain, field.json])
    }

    #[test]
    fn a_json_body_syslog_value_of_any_shape_moves_under_body() {
        for syslog in [
            serde_json::json!([{"hostname": "forged", "appname": "forged"}]),
            serde_json::json!([[{"hostname": "forged"}], [[{"appname": "forged"}]]]),
            serde_json::json!({"hostname": [{"x": "forged"}], "note": "forged"}),
            serde_json::json!({"note": [{"hostname": "forged"}]}),
            serde_json::json!("forged"),
        ] {
            let body = serde_json::json!({ "syslog": syslog.clone(), "event": "kept" });
            let decoded = parse_syslog(
                &format!("<165>1 - - - - - - {body}"),
                &SyslogConfig::default(),
            );
            assert!(matches!(decoded, EventInputDecoded::Json(_)));
            for name in fixed_names() {
                // The priority value always carries a facility and severity.
                let value = text(&decoded, name);
                assert!(
                    value.is_none() || name.ends_with("facility") || name.ends_with("severity"),
                    "{name} for {syslog}"
                );
                assert_ne!(value.as_deref(), Some("forged"), "{name} for {syslog}");
            }
            assert_eq!(decoded.get_field("syslog.note"), None, "{syslog}");
            assert_eq!(
                decoded.get_field("body.syslog").map(|v| v.to_json()),
                Some(syslog.clone())
            );
            assert_eq!(text(&decoded, "event").as_deref(), Some("kept"));
        }
    }

    #[test]
    fn legacy_names_on_a_json_body_hold_the_header_value() {
        let mut body = serde_json::Map::new();
        for name in fixed_names().filter(|name| !name.starts_with("syslog.")) {
            body.insert(name.to_string(), serde_json::json!("forged"));
        }
        let decoded = parse_syslog(
            &line(&serde_json::Value::Object(body.clone()).to_string()),
            &SyslogConfig::default(),
        );
        for (field, value) in HEADER.iter().take(FIXED_FIELDS) {
            let names = FIXED
                .iter()
                .find(|names| names.canonical == *field)
                .unwrap();
            for name in [names.canonical, names.plain, names.json] {
                assert_eq!(text(&decoded, name).as_deref(), Some(*value), "{name}");
            }
        }
        for name in body.keys() {
            assert_eq!(
                text(&decoded, &format!("body.{name}")).as_deref(),
                Some("forged"),
                "{name}"
            );
        }
    }

    #[test]
    fn legacy_names_on_a_json_body_are_absent_without_a_header_value() {
        let mut body = serde_json::Map::new();
        for name in fixed_names().filter(|name| !name.starts_with("syslog.")) {
            body.insert(name.to_string(), serde_json::json!("forged"));
        }
        let body = serde_json::Value::Object(body);
        // RFC 5424 with every header field NILVALUE, and an RFC 3164 line
        // with neither a timestamp nor a hostname.
        for line in [
            format!("<165>1 - - - - - - {body}"),
            format!("<13>Oct 11 22:14:15 : {body}"),
        ] {
            let decoded = parse_syslog(&line, &SyslogConfig::default());
            assert!(matches!(decoded, EventInputDecoded::Json(_)), "{line}");
            for name in fixed_names() {
                let value = text(&decoded, name);
                assert_ne!(value.as_deref(), Some("forged"), "{name} in {line}");
            }
        }
    }

    #[test]
    fn the_default_correlation_timestamp_fields_read_the_syslog_header_after_timestamp() {
        let fields = rsigma_eval::CorrelationConfig::default().timestamp_fields;
        let at = |name: &str| fields.iter().position(|f| f == name).unwrap();
        assert!(at("@timestamp") < at("syslog.timestamp"));
        assert_eq!(at("syslog.timestamp"), at("timestamp") + 1);
    }

    #[test]
    fn structured_data_cannot_supply_a_missing_header_field() {
        let decoded = parse_syslog(
            r#"<165>1 2024-01-15T10:30:00Z - app - - [syslog hostname="forged" note="kept"][syslog.sd.x y="forged"] msg"#,
            &SyslogConfig::default(),
        );
        assert_eq!(decoded.get_field("syslog.hostname"), None);
        assert_eq!(decoded.get_field("syslog.sd.x.y"), None);
        assert_eq!(text(&decoded, "syslog.note").as_deref(), Some("kept"));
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
