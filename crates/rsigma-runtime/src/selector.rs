//! Field-selector namespace shared by the post-engine sink layers.
//!
//! A [`Selector`] resolves a single value out of an [`EvaluationResult`] across
//! six namespaces. It is consumed by the alert pipeline (fingerprints, group-by,
//! matchers) and the risk layer (risk-object extraction), so both reason about
//! the result the same way:
//!
//! - `rule` — the rule id, falling back to the rule title.
//! - `level` — the severity, lowercased (`high`, `critical`, ...).
//! - `event.<path>`: a field of the retained event JSON, looked up the way
//!   the matcher looks it up ([`rsigma_eval::json_field`]): a literal dotted
//!   key first, then the nested path. Resolves to nothing unless the event
//!   was retained (`--include-event` or per-rule `rsigma.include_event`).
//! - `match.<field>` — the value of a matched field (detection results only).
//! - `enrichment.<path>` — a dotted path into `header.enrichments`.
//! - `correlation.group_key.<field>` — a group-by value (correlation results
//!   only).
//!
//! A selector that resolves to nothing yields `None`. Dedup and grouping
//! identities keep it apart from every resolved value, including JSON `null`;
//! entity extraction skips it, and skips a `null` too.

use std::borrow::Cow;
use std::collections::HashMap;

use rsigma_eval::{EvaluationResult, ResultBody};
use serde_json::Value;

/// A parsed field selector over the [`EvaluationResult`] namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Selector {
    /// `rule`: the rule id, falling back to the rule title.
    Rule,
    /// `level`: the severity, lowercased.
    Level,
    /// `event.<path>`: a field of the retained event JSON, by the matcher's
    /// field path.
    Event(String),
    /// `match.<field>`: a matched field value (detection only).
    Match(String),
    /// `enrichment.<path>`: a dotted path into `header.enrichments`.
    Enrichment(Vec<String>),
    /// `correlation.group_key.<field>`: a group-by value (correlation only).
    CorrelationGroupKey(String),
    /// `correlation.absence.status`: the status of an absence status result,
    /// `fired` for every other correlation, and absent for detections.
    CorrelationAbsenceStatus,
}

/// What a selector resolves to, with a value that was not computed kept
/// apart from an absent one.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Resolution {
    /// The selector resolved to this value.
    Value(Value),
    /// The selector resolved to nothing.
    Absent,
    /// The selector reads the field of an enricher that was skipped or shed
    /// for the result, so whatever is there was not computed.
    Unenriched,
}

/// A selector string that failed to parse, naming the offending selector so
/// config validation can point the operator at the exact line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorParseError {
    /// The raw selector string as written in the config.
    pub selector: String,
    /// Why it failed.
    pub message: String,
}

impl std::fmt::Display for SelectorParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid selector '{}': {}", self.selector, self.message)
    }
}

impl std::error::Error for SelectorParseError {}

impl Selector {
    /// Parse a selector string. Returns a [`SelectorParseError`] naming the
    /// offending selector on an unknown namespace or an empty path.
    pub fn parse(raw: &str) -> Result<Self, SelectorParseError> {
        let s = raw.trim();
        let err = |message: &str| SelectorParseError {
            selector: raw.to_string(),
            message: message.to_string(),
        };

        if s == "rule" {
            return Ok(Selector::Rule);
        }
        if s == "level" {
            return Ok(Selector::Level);
        }
        if s == "correlation.absence.status" {
            return Ok(Selector::CorrelationAbsenceStatus);
        }
        if let Some(rest) = s.strip_prefix("correlation.group_key.") {
            if rest.is_empty() {
                return Err(err("empty correlation.group_key field"));
            }
            return Ok(Selector::CorrelationGroupKey(rest.to_string()));
        }
        if let Some(rest) = s.strip_prefix("event.") {
            if rest.is_empty() {
                return Err(err("empty event path"));
            }
            return Ok(Selector::Event(rest.to_string()));
        }
        if let Some(rest) = s.strip_prefix("match.") {
            if rest.is_empty() {
                return Err(err("empty match field"));
            }
            return Ok(Selector::Match(rest.to_string()));
        }
        if let Some(rest) = s.strip_prefix("enrichment.") {
            let path = split_path(rest);
            if path.is_empty() {
                return Err(err("empty enrichment key"));
            }
            return Ok(Selector::Enrichment(path));
        }

        Err(err(
            "unknown namespace (expected rule, level, event.<path>, match.<field>, \
             enrichment.<key>, or correlation.group_key.<field>)",
        ))
    }

    /// The canonical string form of this selector. Round-trips [`Selector::parse`].
    pub fn as_str(&self) -> String {
        match self {
            Selector::Rule => "rule".to_string(),
            Selector::Level => "level".to_string(),
            Selector::Event(path) => format!("event.{path}"),
            Selector::Match(field) => format!("match.{field}"),
            Selector::Enrichment(path) => format!("enrichment.{}", path.join(".")),
            Selector::CorrelationGroupKey(field) => format!("correlation.group_key.{field}"),
            Selector::CorrelationAbsenceStatus => "correlation.absence.status".to_string(),
        }
    }

    /// Resolve this selector against a result. Returns `None` when the value
    /// is absent (missing field, wrong result kind, or no retained event).
    pub fn resolve(&self, result: &EvaluationResult) -> Option<Value> {
        match self {
            Selector::Rule => Some(Value::String(
                result
                    .header
                    .rule_id
                    .clone()
                    .unwrap_or_else(|| result.header.rule_title.clone()),
            )),
            Selector::Level => result
                .header
                .level
                .and_then(|l| serde_json::to_value(l).ok())
                .filter(|v| !v.is_null()),
            Selector::Event(path) => {
                let event = match &result.body {
                    ResultBody::Detection(d) => d.event.as_ref()?,
                    ResultBody::Correlation(_) => return None,
                };
                rsigma_eval::json_field(event, path).map(|v| v.to_json())
            }
            Selector::Match(field) => match &result.body {
                ResultBody::Detection(d) => d
                    .matched_fields
                    .iter()
                    .find(|m| m.field == *field)
                    .map(|m| m.value.clone()),
                ResultBody::Correlation(_) => None,
            },
            Selector::Enrichment(path) => {
                let map = result.header.enrichments.as_ref()?;
                let (first, rest) = path.split_first()?;
                let mut cur = map.get(first)?;
                for seg in rest {
                    cur = cur.get(seg)?;
                }
                Some(cur.clone())
            }
            Selector::CorrelationGroupKey(field) => match &result.body {
                ResultBody::Correlation(c) => c
                    .group_key
                    .iter()
                    .find(|(k, _)| k == field)
                    .map(|(_, v)| Value::String(v.clone())),
                ResultBody::Detection(_) => None,
            },
            Selector::CorrelationAbsenceStatus => match &result.body {
                ResultBody::Correlation(c) => Some(Value::String(
                    c.absence
                        .as_ref()
                        .and_then(|absence| absence.status)
                        .map_or_else(|| "fired".to_string(), absence_status_text),
                )),
                ResultBody::Detection(_) => None,
            },
        }
    }

    /// Resolve this selector against a result, telling a value that was not
    /// computed apart from one that is absent.
    ///
    /// `fields` maps each `inject_field` path to the ids of the enrichers
    /// that write it. An `enrichment.<path>` selector is
    /// [`Unenriched`](Resolution::Unenriched) when any enricher listed for
    /// the longest prefix of `path` found there is in `result`'s
    /// `enrichment_status`, whatever another enricher wrote at that path.
    pub(crate) fn resolve_checked(
        &self,
        result: &EvaluationResult,
        fields: &HashMap<Vec<String>, Vec<String>>,
    ) -> Resolution {
        if self.is_unenriched(result, fields) {
            return Resolution::Unenriched;
        }
        match self.resolve(result) {
            Some(value) => Resolution::Value(value),
            None => Resolution::Absent,
        }
    }

    /// Whether [`resolve_checked`](Self::resolve_checked) finds this
    /// selector [`Unenriched`](Resolution::Unenriched), without resolving
    /// its value.
    pub(crate) fn is_unenriched(
        &self,
        result: &EvaluationResult,
        fields: &HashMap<Vec<String>, Vec<String>>,
    ) -> bool {
        let Selector::Enrichment(path) = self else {
            return false;
        };
        !result.enrichment_status.is_empty()
            && (1..=path.len())
                .rev()
                .find_map(|len| fields.get(&path[..len]))
                .is_some_and(|ids| {
                    ids.iter()
                        .any(|id| result.enrichment_status.contains_key(id))
                })
    }

    /// Resolve this selector to the text matchers compare: a string value
    /// as itself, borrowed from the result, and any other value as its JSON
    /// text. `None` when [`resolve`](Self::resolve) finds nothing.
    pub fn resolve_text<'r>(&self, result: &'r EvaluationResult) -> Option<Cow<'r, str>> {
        match self {
            Selector::Rule => Some(Cow::Borrowed(
                result
                    .header
                    .rule_id
                    .as_deref()
                    .unwrap_or(&result.header.rule_title),
            )),
            Selector::Level => result.header.level.map(|l| Cow::Borrowed(l.as_str())),
            Selector::Event(path) => {
                let event = match &result.body {
                    ResultBody::Detection(d) => d.event.as_ref()?,
                    ResultBody::Correlation(_) => return None,
                };
                match rsigma_eval::json_field(event, path)? {
                    rsigma_eval::EventValue::Str(s) => Some(s),
                    other => Some(Cow::Owned(other.to_json().to_string())),
                }
            }
            Selector::Match(field) => match &result.body {
                ResultBody::Detection(d) => d
                    .matched_fields
                    .iter()
                    .find(|m| m.field == *field)
                    .map(|m| value_text(&m.value)),
                ResultBody::Correlation(_) => None,
            },
            Selector::Enrichment(path) => {
                let map = result.header.enrichments.as_ref()?;
                let (first, rest) = path.split_first()?;
                let mut cur = map.get(first)?;
                for seg in rest {
                    cur = cur.get(seg)?;
                }
                Some(value_text(cur))
            }
            Selector::CorrelationGroupKey(field) => match &result.body {
                ResultBody::Correlation(c) => c
                    .group_key
                    .iter()
                    .find(|(k, _)| k == field)
                    .map(|(_, v)| Cow::Borrowed(v.as_str())),
                ResultBody::Detection(_) => None,
            },
            Selector::CorrelationAbsenceStatus => match &result.body {
                ResultBody::Correlation(c) => Some(Cow::Owned(
                    c.absence
                        .as_ref()
                        .and_then(|absence| absence.status)
                        .map_or_else(|| "fired".to_string(), absence_status_text),
                )),
                ResultBody::Detection(_) => None,
            },
        }
    }
}

fn absence_status_text(status: rsigma_eval::AbsenceStatus) -> String {
    match status {
        rsigma_eval::AbsenceStatus::Retracted => "retracted".to_string(),
        rsigma_eval::AbsenceStatus::Stalled => "stalled".to_string(),
        rsigma_eval::AbsenceStatus::Resumed => "resumed".to_string(),
    }
}

/// A string value as itself, any other value as its JSON text.
fn value_text(value: &Value) -> Cow<'_, str> {
    match value {
        Value::String(s) => Cow::Borrowed(s),
        other => Cow::Owned(other.to_string()),
    }
}

/// Split a dotted path, dropping empty segments.
pub(crate) fn split_path(s: &str) -> Vec<String> {
    s.split('.')
        .filter(|seg| !seg.is_empty())
        .map(|seg| seg.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::{
        CorrelationBody, DetectionBody, EvaluationResult, FieldMatch, ResultBody, RuleHeader,
    };
    use rsigma_parser::{CorrelationType, Level};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn detection() -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "Suspicious PowerShell".to_string(),
                rule_id: Some("rule-1".to_string()),
                tenant_id: None,
                level: Some(Level::High),
                tags: vec!["attack.t1059".to_string()],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: Some(
                    serde_json::json!({"geo": {"country": "US"}, "host": "dc01"})
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec!["sel".to_string()],
                matched_fields: vec![FieldMatch::new("SourceIp", serde_json::json!("10.0.0.5"))],
                event: Some(serde_json::json!({"host": {"name": "dc01"}, "pid": 42})),
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    fn correlation() -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "SSH brute force".to_string(),
                rule_id: None,
                tenant_id: None,
                level: Some(Level::Critical),
                tags: vec![],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Correlation(CorrelationBody {
                correlation_type: CorrelationType::EventCount,
                group_key: vec![("SourceIp".to_string(), "203.0.113.4".to_string())],
                aggregated_value: 73.0,
                timespan_secs: 300,
                events: None,
                event_refs: None,
                event_sources: None,
                absence: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    #[test]
    fn parse_round_trips_every_namespace() {
        for raw in [
            "rule",
            "level",
            "event.host.name",
            "match.SourceIp",
            "enrichment.geo.country",
            "correlation.group_key.SourceIp",
        ] {
            let sel = Selector::parse(raw).unwrap();
            assert_eq!(sel.as_str(), raw);
        }
    }

    #[test]
    fn parse_rejects_unknown_namespace() {
        let err = Selector::parse("bogus.field").unwrap_err();
        assert_eq!(err.selector, "bogus.field");
        assert!(err.message.contains("unknown namespace"));
    }

    #[test]
    fn parse_rejects_empty_paths() {
        assert!(Selector::parse("event.").is_err());
        assert!(Selector::parse("match.").is_err());
        assert!(Selector::parse("enrichment.").is_err());
        assert!(Selector::parse("correlation.group_key.").is_err());
    }

    #[test]
    fn resolve_rule_prefers_id_then_title() {
        assert_eq!(
            Selector::Rule.resolve(&detection()),
            Some(Value::String("rule-1".to_string()))
        );
        assert_eq!(
            Selector::Rule.resolve(&correlation()),
            Some(Value::String("SSH brute force".to_string()))
        );
    }

    #[test]
    fn resolve_level_lowercases() {
        assert_eq!(
            Selector::Level.resolve(&detection()),
            Some(Value::String("high".to_string()))
        );
    }

    #[test]
    fn resolve_event_path() {
        let sel = Selector::parse("event.host.name").unwrap();
        assert_eq!(sel.resolve(&detection()), Some(serde_json::json!("dc01")));
        // Missing path resolves to None.
        assert_eq!(
            Selector::parse("event.nope").unwrap().resolve(&detection()),
            None
        );
        // Correlation has no detection event.
        assert_eq!(sel.resolve(&correlation()), None);
    }

    #[test]
    fn resolve_match_field() {
        let sel = Selector::parse("match.SourceIp").unwrap();
        assert_eq!(
            sel.resolve(&detection()),
            Some(serde_json::json!("10.0.0.5"))
        );
        assert_eq!(sel.resolve(&correlation()), None);
    }

    #[test]
    fn resolve_enrichment_path() {
        let sel = Selector::parse("enrichment.geo.country").unwrap();
        assert_eq!(sel.resolve(&detection()), Some(serde_json::json!("US")));
        assert_eq!(
            Selector::parse("enrichment.host")
                .unwrap()
                .resolve(&detection()),
            Some(serde_json::json!("dc01"))
        );
        assert_eq!(sel.resolve(&correlation()), None);
    }

    #[test]
    fn resolve_correlation_group_key() {
        let sel = Selector::parse("correlation.group_key.SourceIp").unwrap();
        assert_eq!(
            sel.resolve(&correlation()),
            Some(serde_json::json!("203.0.113.4"))
        );
        assert_eq!(sel.resolve(&detection()), None);
    }

    fn fields(entries: &[(&str, &[&str])]) -> HashMap<Vec<String>, Vec<String>> {
        entries
            .iter()
            .map(|(path, ids)| {
                (
                    split_path(path),
                    ids.iter().map(|id| id.to_string()).collect(),
                )
            })
            .collect()
    }

    fn with_status(mut result: EvaluationResult, ids: &[&str]) -> EvaluationResult {
        for id in ids {
            result.enrichment_status.insert(id.to_string(), "shed");
        }
        result
    }

    #[test]
    fn two_enrichers_same_field_either_shed_is_unenriched() {
        let fields = fields(&[("geo", &["geo_a", "geo_b"])]);
        let sel = Selector::parse("enrichment.geo.country").unwrap();
        for shed in ["geo_a", "geo_b"] {
            assert_eq!(
                sel.resolve_checked(&with_status(detection(), &[shed]), &fields),
                Resolution::Unenriched,
                "{shed} shed"
            );
        }
        assert_eq!(
            sel.resolve_checked(&detection(), &fields),
            Resolution::Value(serde_json::json!("US"))
        );
    }

    #[test]
    fn prefix_match_unenriched() {
        let sel = Selector::parse("enrichment.geo.country").unwrap();
        let shed = with_status(detection(), &["geo"]);
        assert_eq!(
            sel.resolve_checked(&shed, &fields(&[("geo", &["geo"])])),
            Resolution::Unenriched
        );
        // The longest prefix names the enricher: `geo.country` belongs to
        // `country`, which ran, not to `geo`.
        let longer = fields(&[("geo", &["geo"]), ("geo.country", &["country"])]);
        assert_eq!(
            sel.resolve_checked(&shed, &longer),
            Resolution::Value(serde_json::json!("US"))
        );
        assert_eq!(
            sel.resolve_checked(&with_status(detection(), &["country"]), &longer),
            Resolution::Unenriched
        );
    }

    #[test]
    fn absent_vs_unenriched() {
        let fields = fields(&[("geo", &["geo"]), ("user", &["user"])]);
        let shed = with_status(detection(), &["user"]);
        assert_eq!(
            Selector::parse("enrichment.user.name")
                .unwrap()
                .resolve_checked(&shed, &fields),
            Resolution::Unenriched
        );
        assert_eq!(
            Selector::parse("enrichment.user.name")
                .unwrap()
                .resolve_checked(&detection(), &fields),
            Resolution::Absent
        );
        assert_eq!(
            Selector::parse("enrichment.other")
                .unwrap()
                .resolve_checked(&shed, &fields),
            Resolution::Absent
        );
        assert_eq!(
            Selector::parse("match.Missing")
                .unwrap()
                .resolve_checked(&shed, &fields),
            Resolution::Absent
        );
        assert_eq!(
            Selector::parse("match.SourceIp")
                .unwrap()
                .resolve_checked(&shed, &fields),
            Resolution::Value(serde_json::json!("10.0.0.5"))
        );
    }

    #[test]
    fn resolve_text_is_the_text_of_resolve() {
        let mut rich = detection();
        rich.header.enrichments.as_mut().unwrap().insert(
            "nested".to_string(),
            serde_json::json!({"a": [1, {"b": null}], "n": 1.5}),
        );
        if let ResultBody::Detection(body) = &mut rich.body {
            body.matched_fields
                .push(FieldMatch::new("Obj", serde_json::json!({"k": [true]})));
            body.event =
                Some(serde_json::json!({"host": {"name": "dc01"}, "pid": 42, "tags": ["a", "b"]}));
        }
        let mut untitled = correlation();
        untitled.header.level = None;
        for result in [detection(), rich, correlation(), untitled] {
            for raw in [
                "rule",
                "level",
                "event.host.name",
                "event.host",
                "event.pid",
                "event.tags",
                "event.missing",
                "match.SourceIp",
                "match.Obj",
                "match.Missing",
                "enrichment.geo.country",
                "enrichment.nested",
                "enrichment.nested.n",
                "enrichment.missing",
                "correlation.group_key.SourceIp",
                "correlation.group_key.Missing",
            ] {
                let sel = Selector::parse(raw).unwrap();
                let expected = sel.resolve(&result).map(|v| match v {
                    Value::String(s) => s,
                    other => other.to_string(),
                });
                assert_eq!(
                    sel.resolve_text(&result).map(Cow::into_owned),
                    expected,
                    "{raw}"
                );
            }
        }
    }
}
