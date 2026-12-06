//! Post-engine risk-based alerting layer.
//!
//! An optional stage in the daemon sink path, between post-evaluation
//! enrichment and the alert pipeline, modeled on Splunk RBA and Entity Risk
//! Scoring. It runs in two stages:
//!
//! - **Stage one (risk annotation):** each firing detection is assigned a risk
//!   score and one or more risk objects (entities such as `user`, `host`,
//!   `src_ip`). The score and objects are injected into `header.enrichments`
//!   under the reserved `risk.score` / `risk.objects` keys, and, when
//!   `emit_risk_events` is set, a compact risk event is emitted per
//!   `(detection, risk object)` pair.
//!
//! The layer is strictly post-engine: it consumes [`EvaluationResult`]s and
//! emits annotated [`EvaluationResult`]s plus additive risk events, so the
//! evaluation hot path is untouched. The immutable, validated config
//! ([`RiskLayer`]) is built from a YAML file and swapped atomically on
//! hot-reload.

mod accumulator;
mod config;
mod incident;
mod object;
mod score;
mod snapshot;
mod tactics;

pub use accumulator::{CapTrim, IncidentConfig, RiskCaps, RiskState};
pub use config::{
    IncidentFile, IncludeLabel, ObjectFile, ReducerLabel, RiskCapsFile, RiskConfigError, RiskFile,
    ScopeConfig, ScoreFile, build_risk_layer, load_risk_file, parse_risk_config,
};
pub use incident::{IncludeMode, RiskEntityView, RiskIncidentResult, RiskRef};
pub use object::RiskObject;
pub(crate) use object::scalar_to_string;
pub use score::DEFAULT_SCORE_ATTRIBUTE;
pub use snapshot::{
    BucketSnapshot, EntitySnapshot, LedgerSnapshot, RiskSnapshotSkips, RiskStateSnapshot,
    SNAPSHOT_VERSION, SliceSnapshot,
};

use std::collections::HashMap;
use std::sync::Arc;

use rsigma_eval::{EvaluationResult, ProcessResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::selector::Resolution;
use crate::{MetricsHook, Scope};

use accumulator::Contribution;
use object::ObjectSelector;
use score::ScoreConfig;

/// Reserved enrichment key carrying the resolved risk score.
pub(crate) const RISK_SCORE_KEY: &str = "risk.score";
/// Reserved enrichment key carrying the extracted risk objects.
pub(crate) const RISK_OBJECTS_KEY: &str = "risk.objects";

/// Compact wire shape for one per-entity risk event (additive incident-channel line).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskEvent {
    pub risk_event: bool,
    pub timestamp: i64,
    pub rule: String,
    pub rule_title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    pub risk_score: i64,
    pub risk_object: RiskObject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<rsigma_eval::TenantId>,
    /// Whether this event subtracts risk because an alert was retracted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retracted: bool,
}

/// Output of [`RiskLayer::process`]: the annotated pass-through results and the
/// additive risk events (opt-in).
#[derive(Debug, Default)]
pub struct RiskOutput {
    /// Annotated detections, flowing on to the alert pipeline and the sinks.
    pub kept: ProcessResult,
    /// Compact risk events, one per `(detection, risk object)` pair, dispatched
    /// as additive NDJSON (optionally to a dedicated subject). Empty unless
    /// `emit_risk_events` is set. Values are the serialized [`RiskEvent`]
    /// shape, so this field stays a JSON array for callers that already
    /// forward it as NDJSON.
    pub risk_events: Vec<Value>,
    /// High-fidelity risk incidents emitted when an entity crossed a threshold,
    /// dispatched via the incident path (optionally to a dedicated subject).
    pub incidents: Vec<RiskIncidentResult>,
    /// Detection Finding uids index-aligned with [`Self::incidents`].
    pub finding_links: Vec<crate::FindingLinks>,
}

/// A validated, runnable risk layer.
///
/// Immutable after construction and cheap to hold behind an `Arc`, so it can be
/// swapped atomically on hot-reload while the sink task keeps a live snapshot
/// for the duration of a batch.
#[derive(Debug)]
pub struct RiskLayer {
    scope: Scope,
    strip_event: bool,
    score: ScoreConfig,
    objects: Vec<ObjectSelector>,
    emit_risk_events: bool,
    nats_subject: Option<String>,
    incident: Option<IncidentConfig>,
    /// The ids of the enrichers behind each `inject_field` path.
    enrichment_fields: Arc<HashMap<Vec<String>, Vec<String>>>,
}

impl RiskLayer {
    /// Construct from validated parts. Prefer [`build_risk_layer`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        scope: Scope,
        strip_event: bool,
        score: ScoreConfig,
        objects: Vec<ObjectSelector>,
        emit_risk_events: bool,
        nats_subject: Option<String>,
        incident: Option<IncidentConfig>,
        enrichment_fields: Arc<HashMap<Vec<String>, Vec<String>>>,
    ) -> Self {
        RiskLayer {
            scope,
            strip_event,
            score,
            objects,
            emit_risk_events,
            nats_subject,
            incident,
            enrichment_fields,
        }
    }

    /// The optional NATS subject override for emitted risk events.
    pub fn risk_event_nats_subject(&self) -> Option<&str> {
        self.nats_subject.as_deref()
    }

    /// Set the per-tenant entity cap. `None` leaves only the global cap.
    pub fn set_max_open_entities_per_tenant(&mut self, max: Option<usize>) {
        if let Some(incident) = self.incident.as_mut() {
            incident.caps.max_open_entities_per_tenant = max;
        }
    }

    /// The validated incident config, if the accumulator is enabled.
    pub fn incident_config(&self) -> Option<&IncidentConfig> {
        self.incident.as_ref()
    }

    /// The optional NATS subject override for emitted risk incidents.
    pub fn incident_nats_subject(&self) -> Option<&str> {
        self.incident
            .as_ref()
            .and_then(|c| c.nats_subject.as_deref())
    }

    /// Annotate each in-scope detection with its risk score and risk objects,
    /// accumulate per-entity risk (emitting incidents on threshold crossings),
    /// and (opt-in) emit a compact risk event per `(detection, risk object)`
    /// pair. Out-of-scope results pass through untouched.
    pub fn process(
        &self,
        results: ProcessResult,
        state: &mut RiskState,
        now: i64,
        metrics: &dyn MetricsHook,
    ) -> RiskOutput {
        self.process_with_finding_uids(results, &[], state, now, metrics)
    }

    /// [`Self::process`] carrying each result's OCSF finding uid.
    ///
    /// `finding_uids` is index-aligned with `results`; a missing or empty uid
    /// records nothing. Each contribution keeps the uid of the firing that
    /// produced it, so a risk incident can reference the Detection Findings it
    /// accumulated. `kept` preserves the input order, so the caller's uids stay
    /// aligned with it.
    pub fn process_with_finding_uids(
        &self,
        results: ProcessResult,
        finding_uids: &[String],
        state: &mut RiskState,
        now: i64,
        metrics: &dyn MetricsHook,
    ) -> RiskOutput {
        let start = std::time::Instant::now();
        let mut out = RiskOutput {
            kept: Vec::with_capacity(results.len()),
            risk_events: Vec::new(),
            incidents: Vec::new(),
            finding_links: Vec::new(),
        };

        for (index, mut result) in results.into_iter().enumerate() {
            let finding_uid = finding_uids
                .get(index)
                .map(String::as_str)
                .filter(|uid| !uid.is_empty());
            if !self.scope.matches(&result) {
                metrics.on_risk_annotation("skipped");
                out.kept.push(result);
                continue;
            }

            let absence_status = result
                .as_correlation()
                .and_then(|body| body.absence.as_ref())
                .and_then(|absence| absence.status);
            if let Some(status) = absence_status {
                let retraction_event = |score: i64, object: RiskObject| {
                    serde_json::to_value(RiskEvent {
                        risk_event: true,
                        timestamp: now,
                        rule: result
                            .header
                            .rule_id
                            .clone()
                            .unwrap_or_else(|| result.header.rule_title.clone()),
                        rule_title: result.header.rule_title.clone(),
                        level: result.header.level.map(|l| l.as_str().to_string()),
                        risk_score: score.saturating_neg(),
                        risk_object: object,
                        tenant_id: result.header.tenant_id.clone(),
                        retracted: true,
                    })
                    .unwrap_or(Value::Null)
                };
                if matches!(
                    status,
                    rsigma_eval::AbsenceStatus::Retracted | rsigma_eval::AbsenceStatus::Resumed
                ) && let Some(key) = crate::alert_pipeline::AbsenceKey::of(&result)
                    && let Some(cfg) = self.incident.as_ref()
                {
                    let (entries, incidents) = state.subtract_absence(cfg, &key);
                    for entry in &entries {
                        metrics.on_risk_retraction(1);
                        if self.emit_risk_events {
                            out.risk_events.push(retraction_event(
                                entry.contribution.score,
                                RiskObject {
                                    object_type: entry.entity_type.clone(),
                                    value: entry.entity_value.clone(),
                                },
                            ));
                        }
                    }
                    for (incident, links) in incidents {
                        metrics.on_risk_incident_emitted(incident.trigger);
                        out.incidents.push(incident);
                        out.finding_links.push(links);
                    }
                } else if status == rsigma_eval::AbsenceStatus::Retracted
                    && self.incident.is_none()
                    && self.emit_risk_events
                {
                    // Without the accumulator there is no ledger, so the
                    // retracted alert's score and objects are resolved again
                    // from the retraction, which carries its rule, level,
                    // tags, and group key.
                    let score = self.score.resolve(&result);
                    for object in object::extract(&result, &self.objects) {
                        metrics.on_risk_retraction(1);
                        out.risk_events.push(retraction_event(score, object));
                    }
                }
                if self.strip_event {
                    crate::record_identity_digest(&mut result);
                    strip_event_payloads(&mut result);
                }
                out.kept.push(result);
                continue;
            }

            let score = self.score.resolve(&result);
            let unenriched = |o: &ObjectSelector| {
                !result.enrichment_status.is_empty()
                    && o.selector.resolve_checked(&result, &self.enrichment_fields)
                        == Resolution::Unenriched
            };
            let objects = if self.objects.iter().any(unenriched) {
                metrics.on_alert_identity_incomplete("risk");
                let complete: Vec<ObjectSelector> = self
                    .objects
                    .iter()
                    .filter(|o| !unenriched(o))
                    .cloned()
                    .collect();
                object::extract(&result, &complete)
            } else {
                object::extract(&result, &self.objects)
            };
            metrics.observe_risk_annotation_score(score as f64);
            if objects.is_empty() {
                metrics.on_risk_annotation("no_entity");
            } else {
                metrics.on_risk_annotation("scored");
                metrics.on_risk_objects(objects.len() as u64);
            }

            annotate(&mut result, score, &objects);

            if self.emit_risk_events {
                for object in &objects {
                    out.risk_events.push(
                        serde_json::to_value(risk_event(&result, score, object, now))
                            .unwrap_or(Value::Null),
                    );
                }
            }

            if let Some(cfg) = self.incident.as_ref()
                && !objects.is_empty()
            {
                self.accumulate(
                    cfg,
                    &result,
                    finding_uid,
                    score,
                    &objects,
                    state,
                    now,
                    metrics,
                    &mut out,
                );
            }

            if self.strip_event {
                crate::record_identity_digest(&mut result);
                strip_event_payloads(&mut result);
            }
            out.kept.push(result);
        }

        if self.incident.is_some() {
            metrics.set_risk_entities_open(state.len() as i64);
            metrics.set_risk_state_entries(state.total_entries() as i64);
        }
        metrics.observe_risk_layer_duration(start.elapsed().as_secs_f64());
        out
    }

    /// Feed one annotated detection's risk objects into the accumulator.
    #[allow(clippy::too_many_arguments)]
    fn accumulate(
        &self,
        cfg: &IncidentConfig,
        result: &EvaluationResult,
        finding_uid: Option<&str>,
        score: i64,
        objects: &[RiskObject],
        state: &mut RiskState,
        now: i64,
        metrics: &dyn MetricsHook,
        out: &mut RiskOutput,
    ) {
        let tactics = tactics::extract(&result.header.tags);
        let rule = result
            .header
            .rule_id
            .clone()
            .unwrap_or_else(|| result.header.rule_title.clone());
        let level = result.header.level.map(|l| l.as_str().to_string());
        let stored_result = if matches!(cfg.include, IncludeMode::Results) {
            let mut stripped = result.clone();
            strip_event_payloads(&mut stripped);
            serde_json::to_value(&stripped).ok().map(|mut value| {
                crate::alert_pipeline::snapshot::bound_depth(&mut value);
                value
            })
        } else {
            None
        };

        let ledger_key = crate::alert_pipeline::AbsenceKey::of(result);
        for object in objects {
            let contribution = Contribution {
                ts: now,
                score,
                tactics: tactics.clone(),
                rule: rule.clone(),
                level: level.clone(),
                result: stored_result.clone(),
                finding_uid: finding_uid.map(str::to_string),
            };
            let outcome = state.record(
                cfg,
                result.header.tenant_id.as_ref(),
                &object.object_type,
                &object.value,
                contribution.clone(),
                now,
            );
            if let Some(key) = &ledger_key {
                state.record_absence(
                    key.clone(),
                    accumulator::LedgerEntry {
                        tenant: result.header.tenant_id.clone(),
                        entity_type: object.object_type.clone(),
                        entity_value: object.value.clone(),
                        contribution: contribution.clone(),
                    },
                );
            }
            if outcome.quota_evicted {
                metrics.on_tenant_quota_eviction("risk_entities");
            }
            for _ in 0..outcome.aged_evicted {
                metrics.on_risk_eviction("aged");
            }
            for _ in 0..outcome.cap_evicted {
                metrics.on_risk_eviction("cap");
            }
            if let Some(incident) = outcome.incident {
                metrics.on_risk_incident_emitted(incident.trigger);
                out.incidents.push(incident);
                out.finding_links.push(outcome.links);
            }
        }
    }

    /// Advance time: prune entities whose windows have aged out and refresh the
    /// open-entity and state-entry gauges. A no-op when the accumulator is off.
    pub fn tick(&self, state: &mut RiskState, now: i64, metrics: &dyn MetricsHook) {
        let Some(cfg) = self.incident.as_ref() else {
            return;
        };
        let evicted = state.tick(cfg, now);
        for _ in 0..evicted {
            metrics.on_risk_eviction("aged");
        }
        metrics.set_risk_entities_open(state.len() as i64);
        metrics.set_risk_state_entries(state.total_entries() as i64);
    }

    /// Reclaim the lowest-scoring entities until `state` is within the
    /// per-tenant and global entity caps, and trim each entity's samples to
    /// `max_results_per_incident`. Run after a reload so a lowered cap takes
    /// effect at once. A no-op when the accumulator is off.
    pub fn enforce_caps(&self, state: &mut RiskState, metrics: &dyn MetricsHook) -> CapTrim {
        let Some(cfg) = self.incident.as_ref() else {
            return CapTrim::default();
        };
        let trim = state.enforce_caps(cfg);
        for _ in 0..trim.tenant {
            metrics.on_tenant_quota_eviction("risk_entities");
        }
        for _ in 0..trim.global {
            metrics.on_risk_eviction("cap");
        }
        metrics.set_risk_entities_open(state.len() as i64);
        metrics.set_risk_state_entries(state.total_entries() as i64);
        trim
    }

    /// Capture the accumulator into a versioned persistence snapshot.
    pub fn snapshot(&self, state: &RiskState) -> RiskStateSnapshot {
        state.snapshot()
    }

    /// Restore a snapshot into `state`, pruning entries past the window at
    /// `now` and reclaiming the lowest-scoring entities beyond the caps.
    /// Returns `false` on a version mismatch, or when no accumulator is
    /// configured to restore into (the caller starts fresh).
    pub fn restore(
        &self,
        state: &mut RiskState,
        snap: RiskStateSnapshot,
        now: i64,
        tenancy: bool,
    ) -> bool {
        self.restore_detailed(state, snap, now, tenancy).is_some()
    }

    /// Like [`restore`](Self::restore), returning the restored and discarded
    /// counts.
    pub fn restore_detailed(
        &self,
        state: &mut RiskState,
        snap: RiskStateSnapshot,
        now: i64,
        tenancy: bool,
    ) -> Option<rsigma_eval::ImportStats> {
        let cfg = self.incident.as_ref()?;
        state.restore_detailed(cfg, snap, now, tenancy)
    }
}

/// Inject the reserved `risk.score` / `risk.objects` keys into a result's
/// enrichments. The layer wins on a collision with a user enricher.
fn annotate(result: &mut EvaluationResult, score: i64, objects: &[RiskObject]) {
    let map = result
        .header
        .enrichments
        .get_or_insert_with(serde_json::Map::new);
    if map.contains_key(RISK_SCORE_KEY) || map.contains_key(RISK_OBJECTS_KEY) {
        // Debug, not warn: an upstream enricher setting these on every result
        // would otherwise emit one log line per result.
        tracing::debug!("risk layer: overwriting a user-set `risk.*` enrichment key");
    }
    map.insert(RISK_SCORE_KEY.to_string(), Value::from(score));
    if !objects.is_empty() {
        let value = serde_json::to_value(objects).unwrap_or(Value::Null);
        map.insert(RISK_OBJECTS_KEY.to_string(), value);
    }
}

/// Remove raw event payloads from a result, so the layer can extract on
/// `event.*` without emitting full events when `strip_event` is set.
fn strip_event_payloads(result: &mut EvaluationResult) {
    if let Some(detection) = result.as_detection_mut() {
        detection.event = None;
    }
    if let Some(correlation) = result.as_correlation_mut() {
        correlation.events = None;
        correlation.event_refs = None;
        correlation.event_sources = None;
    }
}

/// Build one compact risk event for a `(detection, risk object)` pair. The
/// `risk_event` marker key disambiguates it on the wire.
fn risk_event(result: &EvaluationResult, score: i64, object: &RiskObject, now: i64) -> RiskEvent {
    RiskEvent {
        risk_event: true,
        timestamp: now,
        rule: result
            .header
            .rule_id
            .clone()
            .unwrap_or_else(|| result.header.rule_title.clone()),
        rule_title: result.header.rule_title.clone(),
        level: result.header.level.map(|l| l.as_str().to_string()),
        risk_score: score,
        risk_object: object.clone(),
        tenant_id: result.header.tenant_id.clone(),
        retracted: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoopMetrics;
    use rsigma_eval::{
        AbsenceDetail, AbsenceStatus, CorrelationBody, DetectionBody, FieldMatch, ResultBody,
        RuleHeader,
    };
    use rsigma_parser::{CorrelationType, Level};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn layer(yaml: &str) -> RiskLayer {
        parse_risk_config(yaml).unwrap()
    }

    fn detection(ip: &str, level: Level, tags: Vec<&str>) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "Suspicious activity".to_string(),
                rule_id: Some("rule-1".to_string()),
                tenant_id: None,
                level: Some(level),
                tags: tags.into_iter().map(str::to_string).collect(),
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec![],
                matched_fields: vec![FieldMatch::new("SourceIp", serde_json::json!(ip))],
                event: Some(serde_json::json!({"raw": "event"})),
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    #[test]
    fn annotates_score_and_objects() {
        let p = layer(
            "score:\n  level_scores:\n    high: 40\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\n",
        );
        let out = p.process(
            vec![detection("10.0.0.1", Level::High, vec![])],
            &mut RiskState::default(),
            0,
            &NoopMetrics,
        );
        assert_eq!(out.kept.len(), 1);
        let enr = out.kept[0].header.enrichments.as_ref().unwrap();
        assert_eq!(enr["risk.score"], serde_json::json!(40));
        assert_eq!(
            enr["risk.objects"],
            serde_json::json!([{"type": "src_ip", "value": "10.0.0.1"}])
        );
    }

    #[test]
    fn risk_incidents_carry_contributing_finding_uids() {
        let refs = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\nincident:\n  score_threshold: 100\n",
        );
        let mut st = RiskState::default();
        let out = refs.process_with_finding_uids(
            vec![
                detection("10.0.0.1", Level::High, vec![]),
                detection("10.0.0.1", Level::High, vec![]),
            ],
            &["uid-0".to_string(), String::new()],
            &mut st,
            0,
            &NoopMetrics,
        );
        assert_eq!(out.kept.len(), 2);
        assert_eq!(out.finding_links[0].refs, [Some("uid-0".to_string()), None]);

        let results = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\nincident:\n  score_threshold: 100\n  include: results\n",
        );
        let mut st = RiskState::default();
        let out = results.process_with_finding_uids(
            vec![
                detection("10.0.0.1", Level::High, vec![]),
                detection("10.0.0.1", Level::High, vec![]),
            ],
            &["uid-0".to_string(), "uid-1".to_string()],
            &mut st,
            0,
            &NoopMetrics,
        );
        let incident = &out.incidents[0];
        assert_eq!(incident.results.as_ref().unwrap().len(), 2);
        assert_eq!(
            out.finding_links[0].results,
            [Some("uid-0".to_string()), Some("uid-1".to_string())]
        );
    }

    #[test]
    fn nested_result_saves_and_restores() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\nincident:\n  score_threshold: 1000\n  include: results\n",
        );
        let mut deep = serde_json::json!("leaf");
        for _ in 0..512 {
            deep = serde_json::json!({ "k": deep });
        }
        let mut result = detection("10.0.0.1", Level::High, vec![]);
        if let ResultBody::Detection(body) = &mut result.body {
            body.matched_fields.push(FieldMatch::new("Deep", deep));
        }
        let mut st = RiskState::default();
        p.process(vec![result], &mut st, 100, &NoopMetrics);
        assert_eq!(st.len(), 1);

        let json = serde_json::to_string(&p.snapshot(&st)).unwrap();
        let (snap, skips) = RiskStateSnapshot::from_json(&json).unwrap();
        assert_eq!(skips, RiskSnapshotSkips::default());
        let mut fresh = RiskState::default();
        assert!(p.restore(&mut fresh, snap, 200, false));
        assert_eq!(fresh.len(), 1);
        assert_eq!(
            serde_json::to_string(&p.snapshot(&fresh)).unwrap(),
            json,
            "the restored state is the saved state"
        );
    }

    #[derive(Default)]
    struct EvictionMetrics {
        reasons: std::sync::Mutex<HashMap<String, u64>>,
        quota: std::sync::Mutex<u64>,
    }

    impl EvictionMetrics {
        fn count(&self, reason: &str) -> u64 {
            self.reasons
                .lock()
                .unwrap()
                .get(reason)
                .copied()
                .unwrap_or(0)
        }
    }

    impl MetricsHook for EvictionMetrics {
        fn on_parse_error(&self) {}
        fn on_events_processed(&self, _count: u64) {}
        fn on_detection_matches(&self, _count: u64) {}
        fn on_correlation_matches(&self, _count: u64) {}
        fn observe_processing_latency(&self, _seconds: f64) {}
        fn observe_batch_size(&self, _size: u64) {}
        fn on_input_queue_depth_change(&self, _delta: i64) {}
        fn on_back_pressure(&self) {}
        fn on_output_queue_depth_change(&self, _delta: i64) {}
        fn observe_pipeline_latency(&self, _seconds: f64) {}
        fn set_correlation_state_entries(&self, _count: u64) {}
        fn on_risk_eviction(&self, reason: &str) {
            *self
                .reasons
                .lock()
                .unwrap()
                .entry(reason.to_string())
                .or_default() += 1;
        }
        fn on_tenant_quota_eviction(&self, _store: &'static str) {
            *self.quota.lock().unwrap() += 1;
        }
    }

    /// A store full of single low-score entities: a fresh entity crossing
    /// either threshold still yields an incident, the cap reason moves, and
    /// the ageing reason does not.
    #[test]
    fn a_fresh_entity_at_the_entity_cap_still_raises_an_incident() {
        for threshold in ["score_threshold: 100", "tactic_count_threshold: 3"] {
            let p = layer(&format!(
                "score:\n  level_scores:\n    low: 1\n    critical: 100\n\
                 objects:\n  - type: src_ip\n    selector: match.SourceIp\n\
                 incident:\n  {threshold}\n  caps:\n    max_open_entities: 20\n"
            ));
            let metrics = EvictionMetrics::default();
            let mut st = RiskState::default();
            let fill: ProcessResult = (0..20)
                .map(|i| detection(&format!("10.0.0.{i}"), Level::Low, vec![]))
                .collect();
            let out = p.process(fill, &mut st, 0, &metrics);
            assert!(out.incidents.is_empty());
            assert_eq!(st.len(), 20);

            let fresh = detection(
                "192.0.2.1",
                Level::Critical,
                vec![
                    "attack.execution",
                    "attack.persistence",
                    "attack.privilege_escalation",
                ],
            );
            let out = p.process(vec![fresh], &mut st, 1, &metrics);
            assert_eq!(out.incidents.len(), 1, "{threshold}");
            assert_eq!(out.incidents[0].entity_value, "192.0.2.1");
            assert_eq!(metrics.count("cap"), 1, "{threshold}");
            assert_eq!(metrics.count("aged"), 0, "{threshold}");
            assert_eq!(st.len(), 20);
        }
    }

    #[test]
    fn ageing_and_cap_enforcement_report_their_own_reasons() {
        let p = layer(
            "score:\n  default_score: 1\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\n\
             incident:\n  score_threshold: 100\n  window: 1m\n",
        );
        let metrics = EvictionMetrics::default();
        let mut st = RiskState::default();
        let batch: ProcessResult = (0..4)
            .map(|i| detection(&format!("10.0.0.{i}"), Level::Low, vec![]))
            .collect();
        p.process(batch, &mut st, 0, &metrics);
        p.tick(&mut st, 61, &metrics);
        assert_eq!((metrics.count("aged"), metrics.count("cap")), (4, 0));

        let batch: ProcessResult = (0..4)
            .map(|i| detection(&format!("10.0.1.{i}"), Level::Low, vec![]))
            .collect();
        p.process(batch, &mut st, 100, &metrics);
        let mut lowered = layer(
            "score:\n  default_score: 1\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\n\
             incident:\n  score_threshold: 100\n  window: 1m\n  caps:\n    max_open_entities: 1\n",
        );
        lowered.set_max_open_entities_per_tenant(Some(2));
        let trim = lowered.enforce_caps(&mut st, &metrics);
        assert_eq!(
            trim,
            CapTrim {
                tenant: 2,
                global: 1
            }
        );
        assert_eq!(metrics.count("cap"), 1);
        assert_eq!(*metrics.quota.lock().unwrap(), 2);
        assert_eq!(st.len(), 1);
    }

    #[test]
    fn out_of_scope_passes_through_unannotated() {
        let p = layer(
            "scope:\n  levels: [critical]\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\n",
        );
        let out = p.process(
            vec![detection("10.0.0.1", Level::High, vec![])],
            &mut RiskState::default(),
            0,
            &NoopMetrics,
        );
        assert_eq!(out.kept.len(), 1);
        assert!(out.kept[0].header.enrichments.is_none());
    }

    #[test]
    fn risk_incomplete_entity_creates_no_entity() {
        let file: RiskFile = yaml_serde::from_str(
            "score:\n  default_score: 60\nobjects:\n  - type: country\n    selector: enrichment.geo.country\n  - type: src_ip\n    selector: match.SourceIp\nincident:\n  score_threshold: 100\n",
        )
        .unwrap();
        let fields = HashMap::from([(vec!["geo".to_string()], vec!["geoip".to_string()])]);
        let p = build_risk_layer(file, Arc::new(fields)).unwrap();
        let metrics = crate::metrics::IncompleteIdentities::default();
        let mut st = RiskState::default();

        let mut shed = detection("10.0.0.1", Level::High, vec![]);
        shed.enrichment_status.insert("geoip".to_string(), "shed");
        shed.header.enrichments = Some(serde_json::Map::from_iter([(
            "geo".to_string(),
            serde_json::json!({"country": "ZZ"}),
        )]));
        let out = p.process(vec![shed], &mut st, 0, &metrics);
        assert_eq!(
            out.kept[0].header.enrichments.as_ref().unwrap()["risk.objects"],
            serde_json::json!([{"type": "src_ip", "value": "10.0.0.1"}]),
            "the country of a shed enricher is not an entity"
        );
        assert_eq!(metrics.count("risk"), 1);
        let entities: Vec<String> = st
            .views(p.incident_config().unwrap(), 0)
            .into_iter()
            .map(|e| e.entity_type)
            .collect();
        assert_eq!(entities, ["src_ip"]);
    }

    #[test]
    fn no_entity_still_annotates_score_only() {
        let p = layer(
            "score:\n  default_score: 7\nobjects:\n  - type: user\n    selector: enrichment.user\n",
        );
        let out = p.process(
            vec![detection("10.0.0.1", Level::High, vec![])],
            &mut RiskState::default(),
            0,
            &NoopMetrics,
        );
        let enr = out.kept[0].header.enrichments.as_ref().unwrap();
        assert_eq!(enr["risk.score"], serde_json::json!(7));
        assert!(!enr.contains_key("risk.objects"));
    }

    #[test]
    fn emits_risk_event_per_object_when_opted_in() {
        let p = layer(
            "emit_risk_events: true\nscore:\n  default_score: 5\nobjects:\n  - type: src_ip\n    selector: match.SourceIp\n",
        );
        let out = p.process(
            vec![detection("10.0.0.1", Level::High, vec![])],
            &mut RiskState::default(),
            1234,
            &NoopMetrics,
        );
        assert_eq!(out.risk_events.len(), 1);
        let ev = &out.risk_events[0];
        assert_eq!(ev["risk_event"], serde_json::json!(true));
        assert_eq!(ev["risk_score"], 5);
        assert_eq!(ev["timestamp"], 1234);
        assert_eq!(ev["risk_object"]["value"], "10.0.0.1");
    }

    #[test]
    fn strip_event_drops_payload_after_extraction() {
        let p = layer("strip_event: true\nobjects:\n  - type: host\n    selector: event.raw\n");
        let out = p.process(
            vec![detection("10.0.0.1", Level::High, vec![])],
            &mut RiskState::default(),
            0,
            &NoopMetrics,
        );
        // Event was used for extraction then stripped from the delivered result.
        assert!(out.kept[0].as_detection().unwrap().event.is_none());
        assert_eq!(
            out.kept[0].header.enrichments.as_ref().unwrap()["risk.objects"],
            serde_json::json!([{"type": "host", "value": "event"}])
        );
    }

    #[test]
    fn strip_event_payloads_drops_correlation_events_and_sources() {
        let mut result = EvaluationResult {
            header: detection("10.0.0.1", Level::High, vec![]).header,
            body: ResultBody::Correlation(rsigma_eval::CorrelationBody {
                correlation_type: rsigma_parser::CorrelationType::EventCount,
                group_key: vec![],
                aggregated_value: 1.0,
                timespan_secs: 60,
                events: Some(vec![serde_json::json!({"raw": "event"})]),
                event_refs: None,
                event_sources: Some(vec![rsigma_eval::EventSource::default()]),
                absence: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        };
        strip_event_payloads(&mut result);
        let correlation = result.as_correlation().unwrap();
        assert!(correlation.events.is_none());
        assert!(correlation.event_sources.is_none());
    }

    fn absence(status: Option<AbsenceStatus>) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "Login without MFA".to_string(),
                rule_id: Some("login-without-mfa".to_string()),
                tenant_id: None,
                level: Some(Level::High),
                tags: vec!["attack.initial_access".to_string()],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Correlation(CorrelationBody {
                correlation_type: CorrelationType::TemporalOrdered,
                group_key: vec![("User".to_string(), "alice".to_string())],
                aggregated_value: 1.0,
                timespan_secs: 60,
                events: None,
                event_refs: None,
                event_sources: None,
                absence: Some(AbsenceDetail {
                    missing: vec!["mfa".to_string()],
                    window_start: 100,
                    deadline: 160,
                    status,
                }),
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    #[test]
    fn status_results_never_add_risk() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nincident:\n  score_threshold: 100\n",
        );
        let mut st = RiskState::default();
        let out = p.process(
            vec![absence(Some(AbsenceStatus::Retracted))],
            &mut st,
            0,
            &NoopMetrics,
        );
        assert_eq!(out.kept.len(), 1);
        assert!(out.risk_events.is_empty());
        assert!(st.is_empty());
        assert!(out.kept[0].header.enrichments.is_none());
    }

    #[test]
    fn a_retraction_subtracts_the_risk_a_fired_absence_alert_added() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nemit_risk_events: true\nincident:\n  score_threshold: 100\n",
        );
        let mut st = RiskState::default();
        let fired = p.process(vec![absence(None), absence(None)], &mut st, 0, &NoopMetrics);
        assert_eq!(fired.incidents.len(), 1, "two contributions cross 100");

        let out = p.process(
            vec![absence(Some(AbsenceStatus::Retracted))],
            &mut st,
            10,
            &NoopMetrics,
        );
        assert_eq!(out.kept.len(), 1);
        assert_eq!(out.risk_events.len(), 2);
        let event: RiskEvent = serde_json::from_value(out.risk_events[0].clone()).unwrap();
        assert!(event.retracted);
        assert_eq!(event.risk_score, -60);
        assert_eq!(event.risk_object.value, "alice");
        assert_eq!(out.incidents.len(), 1);
        assert_eq!(out.incidents[0].trigger, "retracted");
        assert_eq!(out.incidents[0].score, 0);
        for event in &out.risk_events {
            assert_eq!(
                *event,
                serde_json::json!({
                    "risk_event": true,
                    "timestamp": 10,
                    "rule": "login-without-mfa",
                    "rule_title": "Login without MFA",
                    "level": "high",
                    "risk_score": -60,
                    "risk_object": {"type": "user", "value": "alice"},
                    "retracted": true
                })
            );
        }
        let mut incident = serde_json::to_value(&out.incidents[0]).unwrap();
        let id = incident["risk_incident_id"].take();
        assert!(
            id.as_str()
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
        );
        assert_eq!(
            incident,
            serde_json::json!({
                "risk_incident_id": null,
                "entity_type": "user",
                "entity_value": "alice",
                "trigger": "retracted",
                "score": 0,
                "score_threshold": 100,
                "tactic_count": 0,
                "tactics": [],
                "sources": [],
                "source_count": 0,
                "window_start": 0,
                "window_end": 0,
                "result_count": 0,
                "refs": []
            })
        );
    }

    #[test]
    fn the_absence_ledger_survives_a_snapshot_round_trip() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nincident:\n  score_threshold: 100\n",
        );
        let mut st = RiskState::default();
        p.process(vec![absence(None), absence(None)], &mut st, 0, &NoopMetrics);
        let snap = p.snapshot(&st);
        assert_eq!(snap.absence.len(), 2);
        let json = serde_json::to_string(&snap).unwrap();
        let (parsed, skips) = RiskStateSnapshot::from_json(&json).unwrap();
        assert_eq!(skips, RiskSnapshotSkips::default());
        assert_eq!(parsed.absence.len(), 2);
        let mut restored = RiskState::default();
        assert!(p.restore(&mut restored, parsed, 1, false));

        let out = p.process(
            vec![absence(Some(AbsenceStatus::Retracted))],
            &mut restored,
            10,
            &NoopMetrics,
        );
        assert_eq!(out.incidents.len(), 1);
        assert_eq!(out.incidents[0].trigger, "retracted");
        assert_eq!(out.incidents[0].score, 0);
    }

    fn absence_for(
        rule: &str,
        tag: &str,
        window_start: i64,
        status: Option<AbsenceStatus>,
    ) -> EvaluationResult {
        let mut result = absence(status);
        result.header.rule_id = Some(rule.to_string());
        result.header.tags = vec![tag.to_string()];
        if let ResultBody::Correlation(body) = &mut result.body
            && let Some(detail) = body.absence.as_mut()
        {
            detail.window_start = window_start;
            detail.deadline = window_start + 60;
        }
        result
    }

    #[test]
    fn a_retraction_drops_only_the_tactics_and_sources_it_carried() {
        let p = layer(
            "score:\n  default_score: 10\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nincident:\n  tactic_count_threshold: 2\n",
        );
        let mut st = RiskState::default();
        let mut fired = p.process(
            vec![
                absence_for("r1", "attack.initial_access", 100, None),
                absence_for("r1", "attack.initial_access", 200, None),
            ],
            &mut st,
            0,
            &NoopMetrics,
        );
        fired.incidents.extend(
            p.process(
                vec![absence_for("r2", "attack.execution", 100, None)],
                &mut st,
                1,
                &NoopMetrics,
            )
            .incidents,
        );
        assert_eq!(fired.incidents.len(), 1);
        assert_eq!(fired.incidents[0].tactic_count, 2);

        let out = p.process(
            vec![absence_for(
                "r1",
                "attack.initial_access",
                100,
                Some(AbsenceStatus::Retracted),
            )],
            &mut st,
            2,
            &NoopMetrics,
        );
        assert!(out.incidents.is_empty(), "both tactics are still present");

        let out = p.process(
            vec![absence_for(
                "r2",
                "attack.execution",
                100,
                Some(AbsenceStatus::Retracted),
            )],
            &mut st,
            3,
            &NoopMetrics,
        );
        assert_eq!(out.incidents.len(), 1);
        let incident = &out.incidents[0];
        assert_eq!(incident.trigger, "retracted");
        assert_eq!(incident.score, 10);
        assert_eq!(incident.tactic_count, 1);
        assert_eq!(incident.sources, vec!["r1".to_string()]);
        assert_eq!(st.total_entries(), 1);
    }

    #[test]
    fn a_retraction_subtracts_a_contribution_whose_sample_was_trimmed() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nincident:\n  score_threshold: 100\n  caps:\n    max_results_per_incident: 1\n",
        );
        let mut st = RiskState::default();
        p.process(
            vec![absence_for("r1", "attack.initial_access", 100, None)],
            &mut st,
            0,
            &NoopMetrics,
        );
        let fired = p.process(
            vec![absence_for("r2", "attack.initial_access", 100, None)],
            &mut st,
            1,
            &NoopMetrics,
        );
        assert_eq!(fired.incidents.len(), 1);
        assert_eq!(st.total_entries(), 1, "the first sample was trimmed");

        let out = p.process(
            vec![absence_for(
                "r1",
                "attack.initial_access",
                100,
                Some(AbsenceStatus::Retracted),
            )],
            &mut st,
            2,
            &NoopMetrics,
        );
        assert_eq!(out.incidents.len(), 1);
        assert_eq!(out.incidents[0].trigger, "retracted");
        assert_eq!(out.incidents[0].score, 60);
    }

    #[test]
    fn an_entity_crosses_again_after_a_retracted_incident() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nincident:\n  score_threshold: 100\n",
        );
        let mut st = RiskState::default();
        p.process(vec![absence(None), absence(None)], &mut st, 0, &NoopMetrics);
        p.process(
            vec![absence(Some(AbsenceStatus::Retracted))],
            &mut st,
            1,
            &NoopMetrics,
        );
        let again = p.process(
            vec![
                absence_for("r1", "attack.initial_access", 300, None),
                absence_for("r1", "attack.initial_access", 400, None),
            ],
            &mut st,
            2,
            &NoopMetrics,
        );
        assert_eq!(again.incidents.len(), 1);
        assert_eq!(again.incidents[0].trigger, "score");
    }

    #[test]
    fn the_absence_ledger_prunes_with_the_window() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nincident:\n  window: 1m\n  score_threshold: 1000\n",
        );
        let mut st = RiskState::default();
        p.process(vec![absence(None)], &mut st, 0, &NoopMetrics);
        p.tick(&mut st, 30, &NoopMetrics);
        assert_eq!(p.snapshot(&st).absence.len(), 1);
        p.tick(&mut st, 61, &NoopMetrics);
        assert!(st.is_empty());
        assert!(p.snapshot(&st).absence.is_empty());
    }

    #[test]
    fn risk_events_alone_still_subtract_a_retraction() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nemit_risk_events: true\n",
        );
        let mut st = RiskState::default();
        let fired = p.process(vec![absence(None)], &mut st, 0, &NoopMetrics);
        assert_eq!(fired.risk_events.len(), 1);

        let out = p.process(
            vec![absence(Some(AbsenceStatus::Retracted))],
            &mut st,
            1,
            &NoopMetrics,
        );
        assert_eq!(out.risk_events.len(), 1);
        let event: RiskEvent = serde_json::from_value(out.risk_events[0].clone()).unwrap();
        assert!(event.retracted);
        assert_eq!(event.risk_score, -60);
        assert_eq!(event.risk_object.value, "alice");

        let resumed = p.process(
            vec![absence(Some(AbsenceStatus::Resumed))],
            &mut st,
            2,
            &NoopMetrics,
        );
        assert!(resumed.risk_events.is_empty(), "a stall never added risk");
    }

    #[test]
    fn an_unreadable_ledger_entry_is_skipped() {
        let p = layer(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: correlation.group_key.User\nincident:\n  score_threshold: 100\n",
        );
        let mut st = RiskState::default();
        p.process(vec![absence(None), absence(None)], &mut st, 0, &NoopMetrics);
        let mut json = serde_json::to_value(p.snapshot(&st)).unwrap();
        json["absence"][0]["contribution"] = Value::from("broken");
        let (parsed, skips) = RiskStateSnapshot::from_json(&json.to_string()).unwrap();
        assert_eq!(skips.ledger, 1);
        assert_eq!(parsed.absence.len(), 1);
        assert_eq!(parsed.entities.len(), 1);
    }
}
