//! Input format adapters for the rsigma runtime.
//!
//! Each adapter parses a raw log line into a typed [`EventInputDecoded`] that
//! implements [`rsigma_eval::Event`]. The [`InputFormat`] enum selects which
//! adapter to use, and [`parse_line`] is the main dispatch function.
//!
//! Always-on formats: JSON/GELF, syslog (RFC 3164/5424), plain text, auto-detect.
//! Feature-gated formats: logfmt (`logfmt`), CEF (`cef`).

use std::borrow::Cow;

use rsigma_eval::{Event, EventValue, JsonEvent, KvEvent, PlainEvent};
use serde_json::Value;

mod auto;
#[cfg(feature = "cef")]
mod cef;
#[cfg(feature = "evtx")]
pub mod evtx;
mod json;
#[cfg(feature = "logfmt")]
mod logfmt;
mod plain;
mod syslog;

#[cfg(feature = "cef")]
pub use self::cef::parse_cef;
pub use self::json::parse_json;
#[cfg(feature = "logfmt")]
pub use self::logfmt::parse_logfmt;
pub use self::syslog::{SyslogConfig, SyslogEvent, parse_syslog};
pub use auto::auto_detect;
pub use plain::parse_plain;

/// Selects which input format adapter to use for raw log lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputFormat {
    /// Try JSON → syslog → plain (default). Carries a [`SyslogConfig`] that
    /// applies when auto-detection selects the syslog path.
    Auto(SyslogConfig),
    /// NDJSON / GELF.
    Json,
    /// Syslog RFC 3164 / 5424.
    Syslog(SyslogConfig),
    /// Raw text (keyword matching only).
    Plain,
    /// logfmt `key=value` pairs (requires `logfmt` feature).
    #[cfg(feature = "logfmt")]
    Logfmt,
    /// ArcSight Common Event Format (requires `cef` feature).
    #[cfg(feature = "cef")]
    Cef,
}

impl Default for InputFormat {
    fn default() -> Self {
        InputFormat::Auto(SyslogConfig::default())
    }
}

/// A decoded event ready for Sigma rule evaluation.
///
/// Static dispatch enum — avoids `Box<dyn Event>` on the hot path while
/// supporting all input formats through a single type.
#[derive(Debug)]
pub enum EventInputDecoded {
    Json(JsonEvent<'static>),
    Kv(KvEvent),
    /// A syslog line with a plain-text body.
    Syslog(SyslogEvent),
    Plain(PlainEvent),
}

impl Event for EventInputDecoded {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        match self {
            EventInputDecoded::Json(e) => e.get_field(path),
            EventInputDecoded::Kv(e) => e.get_field(path),
            EventInputDecoded::Syslog(e) => e.get_field(path),
            EventInputDecoded::Plain(e) => e.get_field(path),
        }
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        match self {
            EventInputDecoded::Json(e) => e.any_string_value(pred),
            EventInputDecoded::Kv(e) => e.any_string_value(pred),
            EventInputDecoded::Syslog(e) => e.any_string_value(pred),
            EventInputDecoded::Plain(e) => e.any_string_value(pred),
        }
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        match self {
            EventInputDecoded::Json(e) => e.all_string_values(),
            EventInputDecoded::Kv(e) => e.all_string_values(),
            EventInputDecoded::Syslog(e) => e.all_string_values(),
            EventInputDecoded::Plain(e) => e.all_string_values(),
        }
    }

    fn to_json(&self) -> Value {
        match self {
            EventInputDecoded::Json(e) => e.to_json(),
            EventInputDecoded::Kv(e) => e.to_json(),
            EventInputDecoded::Syslog(e) => e.to_json(),
            EventInputDecoded::Plain(e) => e.to_json(),
        }
    }

    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        match self {
            EventInputDecoded::Json(e) => e.field_keys(),
            EventInputDecoded::Kv(e) => e.field_keys(),
            EventInputDecoded::Syslog(e) => e.field_keys(),
            EventInputDecoded::Plain(e) => e.field_keys(),
        }
    }

    fn visit_field_keys(
        &self,
        budget: &rsigma_eval::FieldKeyBudget,
        visit: &mut dyn FnMut(&str),
    ) -> rsigma_eval::FieldKeyOverflow {
        match self {
            EventInputDecoded::Json(e) => e.visit_field_keys(budget, visit),
            EventInputDecoded::Kv(e) => e.visit_field_keys(budget, visit),
            EventInputDecoded::Syslog(e) => e.visit_field_keys(budget, visit),
            EventInputDecoded::Plain(e) => e.visit_field_keys(budget, visit),
        }
    }

    fn has_any_field(&self) -> bool {
        match self {
            EventInputDecoded::Json(e) => e.has_any_field(),
            EventInputDecoded::Kv(e) => e.has_any_field(),
            EventInputDecoded::Syslog(e) => e.has_any_field(),
            EventInputDecoded::Plain(e) => e.has_any_field(),
        }
    }

    fn top_level_keys(&self) -> Option<Vec<std::borrow::Cow<'_, str>>> {
        match self {
            EventInputDecoded::Json(_) | EventInputDecoded::Kv(_) => None,
            EventInputDecoded::Syslog(e) => e.top_level_keys(),
            EventInputDecoded::Plain(e) => e.top_level_keys(),
        }
    }

    /// A plain or syslog event has few keys, so the candidate index looks up
    /// only those instead of probing every indexed field. JSON and key-value
    /// events, which often hold more keys than there are indexed fields, keep
    /// the probing path.
    fn visit_top_level_keys(&self, visit: &mut dyn FnMut(&str)) -> bool {
        match self {
            EventInputDecoded::Json(_) | EventInputDecoded::Kv(_) => false,
            EventInputDecoded::Syslog(e) => e.visit_top_level_keys(visit),
            EventInputDecoded::Plain(e) => e.visit_top_level_keys(visit),
        }
    }

    fn event_id(&self) -> Option<String> {
        match self {
            EventInputDecoded::Json(e) => e.event_id(),
            EventInputDecoded::Kv(e) => e.event_id(),
            EventInputDecoded::Syslog(e) => e.event_id(),
            EventInputDecoded::Plain(e) => e.event_id(),
        }
    }
}

/// A decoded event with the id its producer assigned, which
/// [`Event::event_id`] returns instead of an id read from the event. Without
/// an assigned id it reads the event's own.
#[derive(Debug)]
pub struct IdentifiedEvent<E> {
    pub event: E,
    pub event_id: Option<String>,
}

impl<E: Event> Event for IdentifiedEvent<E> {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        self.event.get_field(path)
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.event.any_string_value(pred)
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.event.all_string_values()
    }

    fn visit_string_values(&self, visit: &mut dyn FnMut(&str)) {
        self.event.visit_string_values(visit)
    }

    fn to_json(&self) -> Value {
        self.event.to_json()
    }

    fn field_keys(&self) -> Vec<Cow<'_, str>> {
        self.event.field_keys()
    }

    fn visit_field_keys(
        &self,
        budget: &rsigma_eval::FieldKeyBudget,
        visit: &mut dyn FnMut(&str),
    ) -> rsigma_eval::FieldKeyOverflow {
        self.event.visit_field_keys(budget, visit)
    }

    fn has_any_field(&self) -> bool {
        self.event.has_any_field()
    }

    fn top_level_keys(&self) -> Option<Vec<Cow<'_, str>>> {
        self.event.top_level_keys()
    }

    fn visit_top_level_keys(&self, visit: &mut dyn FnMut(&str)) -> bool {
        self.event.visit_top_level_keys(visit)
    }

    fn event_id(&self) -> Option<String> {
        self.event_id.clone().or_else(|| self.event.event_id())
    }
}

/// Parse a raw log line using the specified format.
///
/// Returns `None` if:
/// - the line is empty or whitespace-only,
/// - `InputFormat::Json` and the line is not valid JSON, or
/// - `InputFormat::Cef` and the line is not valid CEF.
///
/// For `InputFormat::Auto`, invalid JSON falls through to syslog or plain
/// text (never returns `None` for non-empty lines).
pub fn parse_line(line: &str, format: &InputFormat) -> Option<EventInputDecoded> {
    parse_line_counted(line, format).map(|(decoded, _)| decoded)
}

/// Like [`parse_line`], also returning how many later occurrences of a
/// repeated key the decoded event dropped (logfmt keys, CEF extensions, and
/// syslog structured-data parameters keep their first value).
pub fn parse_line_counted(line: &str, format: &InputFormat) -> Option<(EventInputDecoded, usize)> {
    if line.trim().is_empty() {
        return None;
    }
    Some(match format {
        InputFormat::Auto(syslog_config) => auto::auto_detect_counted(line, syslog_config),
        InputFormat::Json => (parse_json(line)?, 0),
        InputFormat::Syslog(config) => syslog::parse_syslog_counted(line, config),
        InputFormat::Plain => (parse_plain(line), 0),
        #[cfg(feature = "logfmt")]
        InputFormat::Logfmt => logfmt::parse_logfmt_counted(line),
        #[cfg(feature = "cef")]
        InputFormat::Cef => cef::parse_cef_counted(line)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_json_reads_its_id_without_serializing() {
        let decoded = parse_line(r#"{"id":"e-1","a":1}"#, &InputFormat::Json).unwrap();
        assert_eq!(decoded.event_id().as_deref(), Some("e-1"));
    }

    #[test]
    fn an_assigned_id_wins_over_the_event_id() {
        let event = parse_line(r#"{"id":"e-1"}"#, &InputFormat::Json).unwrap();
        let identified = IdentifiedEvent {
            event,
            event_id: Some("h1".to_string()),
        };
        assert_eq!(identified.event_id().as_deref(), Some("h1"));
        let event = parse_line(r#"{"id":"e-1"}"#, &InputFormat::Json).unwrap();
        let unassigned = IdentifiedEvent {
            event,
            event_id: None,
        };
        assert_eq!(unassigned.event_id().as_deref(), Some("e-1"));
    }

    #[test]
    fn plain_text_carries_its_assigned_id() {
        let identified = IdentifiedEvent {
            event: parse_line("plain text", &InputFormat::Plain).unwrap(),
            event_id: Some("h2".to_string()),
        };
        assert_eq!(identified.event_id().as_deref(), Some("h2"));
    }
}
