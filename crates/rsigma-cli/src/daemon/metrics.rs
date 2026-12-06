use prometheus::{
    Gauge, GaugeVec, Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
    Opts, Registry, TextEncoder,
};
use rsigma_runtime::MetricsHook;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone)]
pub struct Metrics {
    pub registry: Registry,
    pub events_processed: IntCounter,
    pub detection_matches: IntCounter,
    pub correlation_matches: IntCounter,
    pub events_parse_errors: IntCounter,
    pub detection_rules_loaded: IntGauge,
    pub correlation_rules_loaded: IntGauge,
    pub rule_parse_errors: IntGauge,
    pub runtime_placeholder_rules: IntGauge,
    pub runtime_placeholder_budget_exceeded: IntCounter,
    /// The engine total last folded into `runtime_placeholder_budget_exceeded`.
    runtime_placeholder_budget_exceeded_seen: Arc<AtomicU64>,
    pub eval_undecided_total: IntCounterVec,
    pub correlation_state_entries: IntGauge,
    pub correlation_future_events_skipped: IntCounter,
    pub correlation_absence_pending: IntGauge,
    pub correlation_absence_fired_total: IntCounter,
    pub correlation_absence_cancelled_total: IntCounter,
    pub correlation_absence_refused_total: IntCounterVec,
    pub correlation_absence_evicted_total: IntCounterVec,
    pub correlation_absence_late_negatives_total: IntCounter,
    pub correlation_absence_held_total: IntCounter,
    pub correlation_absence_retracted_total: IntCounter,
    pub correlation_absence_restored_total: IntCounter,
    pub correlation_maintenance_total: IntCounterVec,
    pub correlation_maintenance_windows: IntGaugeVec,
    pub correlation_absence_source_lag_seconds: prometheus::GaugeVec,
    pub correlation_reorder_held: IntGauge,
    pub correlation_reorder_late_total: IntCounter,
    pub correlation_reorder_forced_total: IntCounter,
    pub input_stalls_total: IntCounter,
    pub input_stalled_tenants: IntGauge,
    pub alert_retraction_resolutions_total: IntCounterVec,
    pub risk_retractions_total: IntCounter,
    pub correlation_state_evictions_total: IntCounter,
    pub correlation_window_truncated_total: IntCounter,
    pub reloads_total: IntCounter,
    pub reloads_failed: IntCounter,
    pub api_auth_failures: IntCounterVec,
    pub processing_latency: Histogram,
    pub batch_phase_duration: prometheus::HistogramVec,
    pub uptime_seconds: Gauge,
    pub input_queue_depth: IntGauge,
    pub output_queue_depth: IntGauge,
    pub back_pressure_events: IntCounter,
    pub input_dropped_total: IntCounterVec,
    pub input_invalid_utf8_total: IntCounterVec,
    pub input_source_failed_total: IntCounterVec,
    pub input_duplicate_fields_total: IntCounterVec,
    pub pipeline_latency: Histogram,
    pub batch_size_histogram: Histogram,
    pub dlq_events: IntCounter,
    pub dlq_write_failures: IntCounter,
    pub sink_queue_depth: IntGaugeVec,
    pub sink_retries_total: IntCounterVec,
    pub sink_dropped_total: IntCounterVec,
    pub sink_delivery_failures_total: IntCounterVec,
    pub sink_otlp_rejected_records_total: IntCounterVec,
    pub webhook_requests_total: IntCounterVec,
    pub webhook_request_duration_seconds: prometheus::HistogramVec,
    pub detection_matches_by_rule: IntCounterVec,
    pub correlation_matches_by_rule: IntCounterVec,
    pub source_resolves_total: IntCounterVec,
    pub source_resolve_errors: IntCounterVec,
    pub source_resolve_latency: Histogram,
    pub source_cache_hits: IntCounter,
    pub source_last_resolved: GaugeVec,
    pub source_rebuilds_total: IntCounterVec,
    pub source_reloads_total: IntCounterVec,
    pub watchlist_indicators: IntGaugeVec,
    pub watchlist_changes_total: IntCounterVec,
    pub watchlist_refresh_pending: IntGaugeVec,
    pub watchlist_refresh_delay_seconds: prometheus::HistogramVec,
    #[cfg(feature = "stix-source")]
    pub stix_source_indicators: IntGaugeVec,
    #[cfg(feature = "stix-source")]
    pub stix_source_objects_total: IntCounterVec,
    #[cfg(feature = "stix-source")]
    pub stix_source_skipped_total: IntCounterVec,
    pub enrichment_total: IntCounterVec,
    pub enrichment_duration_seconds: prometheus::HistogramVec,
    pub enrichment_queue_depth: IntGauge,
    pub enrichment_short_circuits_total: IntCounterVec,
    pub enrichment_circuit_open: IntGaugeVec,
    pub enrichment_circuit_opens_total: IntCounterVec,
    pub enrichment_shed_total: IntCounterVec,
    pub enrichment_http_cache_hits_total: IntCounterVec,
    pub enrichment_http_cache_misses_total: IntCounterVec,
    pub enrichment_http_cache_expirations_total: IntCounterVec,
    pub enrichment_mmdb_hits_total: IntCounterVec,
    pub enrichment_mmdb_misses_total: IntCounterVec,
    pub enrichment_mmdb_reloads_total: IntCounterVec,
    pub enrichment_mmdb_build_epoch_seconds: IntGaugeVec,
    pub enrichment_dns_cache_hits_total: IntCounterVec,
    pub enrichment_dns_cache_misses_total: IntCounterVec,
    pub enrichment_dns_queries_total: IntCounterVec,
    pub ruleset_rules_loaded: IntGaugeVec,
    pub ruleset_matches_total: IntCounterVec,
    pub ruleset_events_skipped_total: IntCounterVec,
    #[cfg(feature = "daemon-otlp")]
    pub otlp_requests: IntCounterVec,
    #[cfg(feature = "daemon-otlp")]
    pub otlp_log_records: IntCounter,
    #[cfg(feature = "daemon-otlp")]
    pub otlp_errors: IntCounterVec,
    #[cfg(feature = "daemon-otlp")]
    pub otlp_rejected_log_records: IntCounterVec,
    #[cfg(feature = "daemon-tls")]
    pub tls_certificate_expiry_seconds: Gauge,
    #[cfg(feature = "daemon-tls")]
    pub tls_active_connections: std::sync::Arc<IntGauge>,
    #[cfg(feature = "daemon-tls")]
    pub tls_handshake_failures_total: IntCounterVec,
    #[cfg(feature = "daemon-tls")]
    pub tls_handshakes_total: IntCounterVec,
    pub fields_observed_total: IntCounter,
    pub fields_observer_unique_keys: IntGauge,
    pub fields_observer_overflow_dropped_total: IntCounter,
    pub fields_observer_oversized_keys_total: IntCounter,
    pub fields_observer_truncated_events_total: IntCounter,
    pub events_by_schema: IntCounterVec,
    pub events_unknown_schema: IntCounter,
    pub events_ambiguous_schema: IntCounter,
    pub rules_pruned_by_logsource: IntCounter,
    pub events_without_logsource: IntCounter,
    pub events_ambiguous_logsource: IntCounter,
    pub cross_rule_ac_unindexed_fields: IntGauge,
    pub schema_rules_eligible: IntGaugeVec,
    pub schema_rules_pruned: IntGaugeVec,
    pub unknown_schema_clusters: IntGauge,
    pub tap_sessions_total: IntCounter,
    pub tap_active_sessions: IntGauge,
    pub tap_events_streamed_total: IntCounter,
    pub tap_events_dropped_total: IntCounter,
    pub tail_active_sessions: IntGauge,
    pub tail_detections_dropped_total: IntCounter,
    pub dedup_results_total: IntCounterVec,
    pub dedup_store_entries: IntGauge,
    pub dedup_evictions_total: IntCounter,
    pub dedup_summaries_emitted_total: IntCounter,
    pub alert_pipeline_duration_seconds: Histogram,
    pub incidents_open: IntGauge,
    pub incidents_emitted_total: IntCounterVec,
    pub incident_results_total: IntCounter,
    pub incident_overmerge_total: IntCounterVec,
    pub alert_identity_incomplete_total: IntCounterVec,
    pub silenced_total: IntCounter,
    pub silences_active: IntGauge,
    pub inhibited_total: IntCounterVec,
    pub inhibit_sources_active: IntGauge,
    pub inhibit_sources_refused_total: IntCounterVec,
    pub alert_pipeline_cap_refused_total: IntCounterVec,
    pub rule_false_positive_ratio: GaugeVec,
    pub dispositions_total: IntCounterVec,
    pub disposition_ingest_total: IntCounterVec,
    pub disposition_ingest_errors_total: IntCounterVec,
    pub disposition_tracked_rules: IntGauge,
    pub capture_incidents_open: IntGauge,
    pub capture_events_held: IntGauge,
    pub capture_bytes_held: IntGauge,
    pub capture_evictions_total: IntCounterVec,
    pub capture_events_dropped_total: IntCounterVec,
    pub capture_spool_jobs_total: IntCounterVec,
    pub capture_spool_evictions_total: IntCounterVec,
    pub capture_spool_bytes: IntGauge,
    pub alert_pipeline_restore_skipped_total: IntCounterVec,
    pub state_restore_skipped_total: IntCounterVec,
    pub risk_annotations_total: IntCounterVec,
    pub risk_annotation_score: Histogram,
    pub risk_objects_total: IntCounter,
    pub risk_layer_duration_seconds: Histogram,
    pub risk_entities_open: IntGauge,
    pub risk_state_entries: IntGauge,
    pub risk_evictions_total: IntCounterVec,
    pub risk_incidents_emitted_total: IntCounterVec,
    pub risk_incident_results_total: IntCounter,
    pub audit_records_total: IntCounter,
    pub audit_write_errors_total: IntCounter,
    pub audit_evicted_total: IntCounterVec,
    pub audit_rate_limited_total: IntCounter,
    pub audit_sink_dropped_total: IntCounter,
    pub tenant_rejected_total: IntCounterVec,
    pub tenant_quota_evictions_total: IntCounterVec,
    pub detection_matches_by_tenant_total: IntCounterVec,
}

impl Metrics {
    /// Count the alert-pipeline snapshot entries that could not be read.
    pub fn record_alert_pipeline_restore_skips(&self, skips: &rsigma_runtime::SnapshotSkips) {
        for (kind, count) in [
            ("dedup", skips.dedup),
            ("incident", skips.incidents),
            ("silence", skips.silences),
            ("inhibit_source", skips.inhibit_sources),
        ] {
            self.alert_pipeline_restore_skipped_total
                .with_label_values(&[kind, "unreadable"])
                .inc_by(count as u64);
        }
    }

    /// Count the risk snapshot entities, samples, and ledger entries that
    /// could not be read.
    pub fn record_risk_restore_skips(&self, skips: &rsigma_runtime::RiskSnapshotSkips) {
        for (kind, count) in [
            ("risk_entity", skips.entities),
            ("risk_sample", skips.contributions),
            ("risk_ledger", skips.ledger),
        ] {
            self.state_restore_skipped_total
                .with_label_values(&[kind])
                .inc_by(count as u64);
        }
    }

    /// Pre-register a tenant's match-count label so it appears on `/metrics`
    /// from startup.
    pub fn register_tenant(&self, tenant: &str) {
        self.detection_matches_by_tenant_total
            .with_label_values(&[tenant])
            .inc_by(0);
    }

    pub fn new() -> Self {
        let registry = Registry::new();

        let events_processed = IntCounter::with_opts(Opts::new(
            "rsigma_events_processed_total",
            "Total events processed",
        ))
        .unwrap();
        let detection_matches = IntCounter::with_opts(Opts::new(
            "rsigma_detection_matches_total",
            "Total detection matches",
        ))
        .unwrap();
        let correlation_matches = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_matches_total",
            "Total correlation matches",
        ))
        .unwrap();
        let events_parse_errors = IntCounter::with_opts(Opts::new(
            "rsigma_events_parse_errors_total",
            "JSON parse errors on input",
        ))
        .unwrap();
        let detection_rules_loaded = IntGauge::with_opts(Opts::new(
            "rsigma_detection_rules_loaded",
            "Number of detection rules loaded",
        ))
        .unwrap();
        let correlation_rules_loaded = IntGauge::with_opts(Opts::new(
            "rsigma_correlation_rules_loaded",
            "Number of correlation rules loaded",
        ))
        .unwrap();
        let rule_parse_errors = IntGauge::with_opts(Opts::new(
            "rsigma_rule_parse_errors",
            "Rule documents that failed to parse and were skipped in the loaded rule set",
        ))
        .unwrap();
        let runtime_placeholder_rules = IntGauge::with_opts(Opts::new(
            "rsigma_runtime_placeholder_rules",
            "Loaded rules that fill expand placeholders from event fields at match time",
        ))
        .unwrap();
        let runtime_placeholder_budget_exceeded = IntCounter::with_opts(Opts::new(
            "rsigma_runtime_placeholder_budget_exceeded_total",
            "Rule evaluations in which a runtime placeholder or fieldref comparison ran out of its step budget",
        ))
        .unwrap();
        let eval_undecided_total = IntCounterVec::new(
            Opts::new(
                "rsigma_eval_undecided_total",
                "Detections fired with evaluation undecided_budget because the step budget left the rule or a filter undecided, by rule title",
            ),
            &["rule"],
        )
        .unwrap();
        let correlation_state_entries = IntGauge::with_opts(Opts::new(
            "rsigma_correlation_state_entries",
            "Active correlation state entries",
        ))
        .unwrap();
        let correlation_future_events_skipped = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_future_events_skipped_total",
            "Events skipped for correlation because their timestamp was further ahead of the wall clock than max_future_skew",
        ))
        .unwrap();
        let correlation_absence_pending = IntGauge::with_opts(Opts::new(
            "rsigma_correlation_absence_pending",
            "Absence groups with a pending obligation or an armed deadman",
        ))
        .unwrap();
        let correlation_absence_fired_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_absence_fired_total",
            "Absence obligations and deadmen that fired without cancellation, including suppressed alerts",
        ))
        .unwrap();
        let correlation_absence_cancelled_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_absence_cancelled_total",
            "Absence obligations cancelled by a negated hit",
        ))
        .unwrap();
        let correlation_absence_refused_total = IntCounterVec::new(
            Opts::new(
                "rsigma_correlation_absence_refused_total",
                "Absence hits refused by reason (global_cap, tenant_quota, group_cap)",
            ),
            &["reason"],
        )
        .unwrap();
        let correlation_absence_late_negatives_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_absence_late_negatives_total",
            "Negated hits that arrived after their obligation fired, and deadman heartbeats that were late or retracted an alert",
        ))
        .unwrap();
        let correlation_absence_held_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_absence_held_total",
            "Overdue absence obligations held for their sources to catch up",
        ))
        .unwrap();
        let correlation_absence_retracted_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_absence_retracted_total",
            "Absence alerts retracted by a late negated hit",
        ))
        .unwrap();
        let correlation_absence_restored_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_absence_restored_total",
            "Absence obligations restored after a parent's chained child retracted",
        ))
        .unwrap();
        let correlation_maintenance_total = IntCounterVec::new(
            Opts::new(
                "rsigma_correlation_maintenance_total",
                "Maintenance outcomes by kind (obligation_dropped, deadman_extended, correlation_suppressed)",
            ),
            &["kind"],
        )
        .unwrap();
        for kind in [
            "obligation_dropped",
            "deadman_extended",
            "correlation_suppressed",
        ] {
            correlation_maintenance_total
                .with_label_values(&[kind])
                .inc_by(0);
        }
        let correlation_maintenance_windows = IntGaugeVec::new(
            Opts::new(
                "rsigma_correlation_maintenance_windows",
                "Loaded maintenance windows by origin (static, api)",
            ),
            &["origin"],
        )
        .unwrap();
        for origin in ["static", "api"] {
            correlation_maintenance_windows
                .with_label_values(&[origin])
                .set(0);
        }
        let correlation_absence_source_lag_seconds = prometheus::GaugeVec::new(
            Opts::new(
                "rsigma_correlation_absence_source_lag_seconds",
                "Largest tenant clock minus source clock, labeled product/category/service",
            ),
            &["source"],
        )
        .unwrap();
        let correlation_reorder_held = IntGauge::with_opts(Opts::new(
            "rsigma_correlation_reorder_held",
            "Correlation events held for reordering",
        ))
        .unwrap();
        let correlation_reorder_late_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_reorder_late_total",
            "Events applied at once because they were behind the reorder watermark",
        ))
        .unwrap();
        let correlation_reorder_forced_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_reorder_forced_total",
            "Held events released early at the reorder cap",
        ))
        .unwrap();
        let input_stalls_total = IntCounter::with_opts(Opts::new(
            "rsigma_input_stalls_total",
            "Watched tenants that stalled",
        ))
        .unwrap();
        let input_stalled_tenants = IntGauge::with_opts(Opts::new(
            "rsigma_input_stalled_tenants",
            "Watched tenants currently stalled",
        ))
        .unwrap();
        let alert_retraction_resolutions_total = IntCounterVec::new(
            Opts::new(
                "rsigma_alert_retraction_resolutions_total",
                "Alerts resolved by a retraction or resume, by target (dedup, incident)",
            ),
            &["target"],
        )
        .unwrap();
        for target in ["dedup", "incident"] {
            alert_retraction_resolutions_total
                .with_label_values(&[target])
                .inc_by(0);
        }
        let risk_retractions_total = IntCounter::with_opts(Opts::new(
            "rsigma_risk_retractions_total",
            "Risk contributions subtracted by a retraction",
        ))
        .unwrap();
        for reason in ["global_cap", "tenant_quota", "group_cap"] {
            correlation_absence_refused_total
                .with_label_values(&[reason])
                .inc_by(0);
        }
        let correlation_absence_evicted_total = IntCounterVec::new(
            Opts::new(
                "rsigma_correlation_absence_evicted_total",
                "Pending absence groups dropped to make room for a group that fires sooner, by reason (global_cap)",
            ),
            &["reason"],
        )
        .unwrap();
        correlation_absence_evicted_total
            .with_label_values(&["global_cap"])
            .inc_by(0);
        correlation_absence_pending.set(0);
        let correlation_state_evictions_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_state_evictions_total",
            "Correlation windows dropped because the state store hit max_state_entries",
        ))
        .unwrap();
        let correlation_window_truncated_total = IntCounter::with_opts(Opts::new(
            "rsigma_correlation_window_truncated_total",
            "In-window correlation entries dropped because a group reached its per-group \
             entry cap (max_group_entries)",
        ))
        .unwrap();
        let reloads_total = IntCounter::with_opts(Opts::new(
            "rsigma_reloads_total",
            "Total rule reload attempts",
        ))
        .unwrap();
        let reloads_failed = IntCounter::with_opts(Opts::new(
            "rsigma_reloads_failed_total",
            "Failed rule reload attempts",
        ))
        .unwrap();
        let api_auth_failures = IntCounterVec::new(
            Opts::new(
                "rsigma_api_auth_failures_total",
                "API requests rejected by authentication, by reason \
                 (unauthorized, forbidden)",
            ),
            &["reason"],
        )
        .unwrap();
        let processing_latency = Histogram::with_opts(
            HistogramOpts::new(
                "rsigma_event_processing_seconds",
                "Per-event processing latency",
            )
            .buckets(vec![
                0.00001, 0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1,
            ]),
        )
        .unwrap();
        let batch_phase_duration = prometheus::HistogramVec::new(
            HistogramOpts::new(
                "rsigma_batch_phase_duration_seconds",
                "Wall-clock duration of each batch processing phase",
            )
            .buckets(vec![
                0.00001, 0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5,
            ]),
            &["phase"],
        )
        .unwrap();
        for phase in [
            "parse",
            "decode_merge",
            "observe",
            "evaluate",
            "result_merge",
            "dispatch",
        ] {
            batch_phase_duration.with_label_values(&[phase]);
        }
        let uptime_seconds = Gauge::with_opts(Opts::new(
            "rsigma_uptime_seconds",
            "Daemon uptime in seconds",
        ))
        .unwrap();
        let input_queue_depth = IntGauge::with_opts(Opts::new(
            "rsigma_input_queue_depth",
            "Current events buffered in source→engine channel",
        ))
        .unwrap();
        let output_queue_depth = IntGauge::with_opts(Opts::new(
            "rsigma_output_queue_depth",
            "Current results buffered in engine→sink channel",
        ))
        .unwrap();
        let back_pressure_events = IntCounter::with_opts(Opts::new(
            "rsigma_back_pressure_events_total",
            "Times a source was blocked on a full event channel",
        ))
        .unwrap();
        let input_dropped_total = IntCounterVec::new(
            Opts::new(
                "rsigma_input_dropped_total",
                "Input records a source dropped, by source (stdin, unix, nats) and reason \
                 (too_long, blank)",
            ),
            &["source", "reason"],
        )
        .unwrap();
        for (source, reason) in [
            ("stdin", "too_long"),
            ("unix", "too_long"),
            ("nats", "too_long"),
            ("nats", "blank"),
        ] {
            input_dropped_total.with_label_values(&[source, reason]);
        }
        let input_invalid_utf8_total = IntCounterVec::new(
            Opts::new(
                "rsigma_input_invalid_utf8_total",
                "Input records that were not valid UTF-8 and were passed on with the \
                 invalid bytes replaced, by source",
            ),
            &["source"],
        )
        .unwrap();
        let input_source_failed_total = IntCounterVec::new(
            Opts::new(
                "rsigma_input_source_failed_total",
                "Times an input source stopped on an error instead of at the end of its input",
            ),
            &["source"],
        )
        .unwrap();
        for source in ["stdin", "unix", "nats", "http"] {
            input_invalid_utf8_total.with_label_values(&[source]);
        }
        input_source_failed_total.with_label_values(&["stdin"]);
        let input_duplicate_fields_total = IntCounterVec::new(
            Opts::new(
                "rsigma_input_duplicate_fields_total",
                "Repeated keys dropped from decoded key-value events (the first value \
                 is kept), by input format",
            ),
            &["format"],
        )
        .unwrap();
        for format in ["logfmt", "cef", "syslog"] {
            input_duplicate_fields_total.with_label_values(&[format]);
        }
        let pipeline_latency = Histogram::with_opts(
            HistogramOpts::new(
                "rsigma_pipeline_latency_seconds",
                "Latency from event dequeue to dispatch, before enrichment and sink delivery",
            )
            .buckets(vec![
                0.00001, 0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5,
            ]),
        )
        .unwrap();
        let batch_size_histogram = Histogram::with_opts(
            HistogramOpts::new("rsigma_batch_size", "Number of events processed per batch")
                .buckets(vec![
                    1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0,
                ]),
        )
        .unwrap();
        let dlq_events = IntCounter::with_opts(Opts::new(
            "rsigma_dlq_events_total",
            "Events routed to dead-letter queue",
        ))
        .unwrap();
        let dlq_write_failures = IntCounter::with_opts(Opts::new(
            "rsigma_dlq_write_failures_total",
            "Dead-letter queue entries the DLQ sink failed to write",
        ))
        .unwrap();
        let sink_queue_depth = IntGaugeVec::new(
            Opts::new(
                "rsigma_sink_queue_depth",
                "Results buffered in each sink's delivery queue",
            ),
            &["sink"],
        )
        .unwrap();
        let sink_retries_total = IntCounterVec::new(
            Opts::new(
                "rsigma_sink_retries_total",
                "Sink delivery retries after a retryable failure",
            ),
            &["sink"],
        )
        .unwrap();
        let sink_dropped_total = IntCounterVec::new(
            Opts::new(
                "rsigma_sink_dropped_total",
                "Results dropped because a lossy sink's queue was full",
            ),
            &["sink"],
        )
        .unwrap();
        let sink_delivery_failures_total = IntCounterVec::new(
            Opts::new(
                "rsigma_sink_delivery_failures_total",
                "Sink deliveries that failed for good (retries exhausted or a permanent error) and were routed to the DLQ",
            ),
            &["sink"],
        )
        .unwrap();
        let sink_otlp_rejected_records_total = IntCounterVec::new(
            Opts::new(
                "rsigma_sink_otlp_rejected_records_total",
                "Log records an OTLP collector rejected in a partial success; not retried",
            ),
            &["sink"],
        )
        .unwrap();
        let webhook_requests_total = IntCounterVec::new(
            Opts::new(
                "rsigma_webhook_requests_total",
                "Webhook requests by outcome (success, permanent_failure, rate_limited_wait)",
            ),
            &["webhook_id", "outcome"],
        )
        .unwrap();
        let webhook_request_duration_seconds = prometheus::HistogramVec::new(
            HistogramOpts::new(
                "rsigma_webhook_request_duration_seconds",
                "Per-webhook HTTP request latency",
            )
            .buckets(vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ]),
            &["webhook_id"],
        )
        .unwrap();
        let detection_matches_by_rule = IntCounterVec::new(
            Opts::new(
                "rsigma_detection_matches_by_rule_total",
                "Detection matches per rule",
            ),
            &["rule_title", "level"],
        )
        .unwrap();
        let correlation_matches_by_rule = IntCounterVec::new(
            Opts::new(
                "rsigma_correlation_matches_by_rule_total",
                "Correlation matches per rule",
            ),
            &["rule_title", "level", "correlation_type"],
        )
        .unwrap();

        registry
            .register(Box::new(events_processed.clone()))
            .unwrap();
        registry
            .register(Box::new(detection_matches.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_matches.clone()))
            .unwrap();
        registry
            .register(Box::new(events_parse_errors.clone()))
            .unwrap();
        registry
            .register(Box::new(detection_rules_loaded.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_rules_loaded.clone()))
            .unwrap();
        registry
            .register(Box::new(rule_parse_errors.clone()))
            .unwrap();
        registry
            .register(Box::new(runtime_placeholder_rules.clone()))
            .unwrap();
        registry
            .register(Box::new(runtime_placeholder_budget_exceeded.clone()))
            .unwrap();
        registry
            .register(Box::new(eval_undecided_total.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_state_entries.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_future_events_skipped.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_absence_pending.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_absence_fired_total.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_absence_cancelled_total.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_absence_refused_total.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_absence_evicted_total.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_absence_late_negatives_total.clone()))
            .unwrap();
        for collector in [
            Box::new(correlation_absence_held_total.clone())
                as Box<dyn prometheus::core::Collector>,
            Box::new(correlation_absence_retracted_total.clone()),
            Box::new(correlation_absence_restored_total.clone()),
            Box::new(correlation_maintenance_total.clone()),
            Box::new(correlation_maintenance_windows.clone()),
            Box::new(correlation_absence_source_lag_seconds.clone()),
            Box::new(correlation_reorder_held.clone()),
            Box::new(correlation_reorder_late_total.clone()),
            Box::new(correlation_reorder_forced_total.clone()),
            Box::new(input_stalls_total.clone()),
            Box::new(input_stalled_tenants.clone()),
            Box::new(alert_retraction_resolutions_total.clone()),
            Box::new(risk_retractions_total.clone()),
        ] {
            registry.register(collector).unwrap();
        }
        registry
            .register(Box::new(correlation_state_evictions_total.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_window_truncated_total.clone()))
            .unwrap();
        registry.register(Box::new(reloads_total.clone())).unwrap();
        registry.register(Box::new(reloads_failed.clone())).unwrap();
        registry
            .register(Box::new(api_auth_failures.clone()))
            .unwrap();
        registry
            .register(Box::new(processing_latency.clone()))
            .unwrap();
        registry
            .register(Box::new(batch_phase_duration.clone()))
            .unwrap();
        registry.register(Box::new(uptime_seconds.clone())).unwrap();
        registry
            .register(Box::new(input_queue_depth.clone()))
            .unwrap();
        registry
            .register(Box::new(output_queue_depth.clone()))
            .unwrap();
        registry
            .register(Box::new(back_pressure_events.clone()))
            .unwrap();
        registry
            .register(Box::new(input_dropped_total.clone()))
            .unwrap();
        registry
            .register(Box::new(input_invalid_utf8_total.clone()))
            .unwrap();
        registry
            .register(Box::new(input_source_failed_total.clone()))
            .unwrap();
        registry
            .register(Box::new(input_duplicate_fields_total.clone()))
            .unwrap();
        registry
            .register(Box::new(pipeline_latency.clone()))
            .unwrap();
        registry
            .register(Box::new(batch_size_histogram.clone()))
            .unwrap();
        registry.register(Box::new(dlq_events.clone())).unwrap();
        registry
            .register(Box::new(dlq_write_failures.clone()))
            .unwrap();
        registry
            .register(Box::new(sink_queue_depth.clone()))
            .unwrap();
        registry
            .register(Box::new(sink_retries_total.clone()))
            .unwrap();
        registry
            .register(Box::new(sink_dropped_total.clone()))
            .unwrap();
        registry
            .register(Box::new(sink_delivery_failures_total.clone()))
            .unwrap();
        registry
            .register(Box::new(sink_otlp_rejected_records_total.clone()))
            .unwrap();
        registry
            .register(Box::new(webhook_requests_total.clone()))
            .unwrap();
        registry
            .register(Box::new(webhook_request_duration_seconds.clone()))
            .unwrap();
        registry
            .register(Box::new(detection_matches_by_rule.clone()))
            .unwrap();
        registry
            .register(Box::new(correlation_matches_by_rule.clone()))
            .unwrap();

        let source_resolves_total = IntCounterVec::new(
            Opts::new(
                "rsigma_source_resolves_total",
                "Total dynamic source resolution attempts",
            ),
            &["source_id", "source_type"],
        )
        .unwrap();
        let source_resolve_errors = IntCounterVec::new(
            Opts::new(
                "rsigma_source_resolve_errors_total",
                "Failed dynamic source resolutions",
            ),
            &["source_id", "error_kind"],
        )
        .unwrap();
        let source_resolve_latency = Histogram::with_opts(
            HistogramOpts::new(
                "rsigma_source_resolve_seconds",
                "Dynamic source resolution latency",
            )
            .buckets(vec![0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]),
        )
        .unwrap();
        let source_cache_hits = IntCounter::with_opts(Opts::new(
            "rsigma_source_cache_hits_total",
            "Times cached source data was served on resolution failure",
        ))
        .unwrap();
        let source_last_resolved = GaugeVec::new(
            Opts::new(
                "rsigma_source_last_resolved_timestamp",
                "Unix timestamp of last successful resolution per source",
            ),
            &["source_id"],
        )
        .unwrap();

        registry
            .register(Box::new(source_resolves_total.clone()))
            .unwrap();
        registry
            .register(Box::new(source_resolve_errors.clone()))
            .unwrap();
        registry
            .register(Box::new(source_resolve_latency.clone()))
            .unwrap();
        registry
            .register(Box::new(source_cache_hits.clone()))
            .unwrap();
        registry
            .register(Box::new(source_last_resolved.clone()))
            .unwrap();
        let source_rebuilds_total = IntCounterVec::new(
            Opts::new(
                "rsigma_source_rebuilds_total",
                "Rule rebuilds triggered by a changed pipeline source value",
            ),
            &["result"],
        )
        .unwrap();
        let _ = source_rebuilds_total.with_label_values(&["success"]);
        let _ = source_rebuilds_total.with_label_values(&["error"]);
        registry
            .register(Box::new(source_rebuilds_total.clone()))
            .unwrap();
        let source_reloads_total = IntCounterVec::new(
            Opts::new(
                "rsigma_source_reloads_total",
                "Reloads that changed the declared dynamic sources",
            ),
            &["result"],
        )
        .unwrap();
        let _ = source_reloads_total.with_label_values(&["success"]);
        let _ = source_reloads_total.with_label_values(&["error"]);
        registry
            .register(Box::new(source_reloads_total.clone()))
            .unwrap();
        let watchlist_indicators = IntGaugeVec::new(
            Opts::new(
                "rsigma_watchlist_indicators",
                "Current unexpired indicators in a watchlist source",
            ),
            &["source_id"],
        )
        .unwrap();
        registry
            .register(Box::new(watchlist_indicators.clone()))
            .unwrap();
        let watchlist_changes_total = IntCounterVec::new(
            Opts::new(
                "rsigma_watchlist_changes_total",
                "Watchlist indicator changes",
            ),
            &["source_id", "op"],
        )
        .unwrap();
        registry
            .register(Box::new(watchlist_changes_total.clone()))
            .unwrap();
        let watchlist_refresh_pending = IntGaugeVec::new(
            Opts::new(
                "rsigma_watchlist_refresh_pending",
                "1 while a watchlist change has not reached the source cache",
            ),
            &["source_id"],
        )
        .unwrap();
        registry
            .register(Box::new(watchlist_refresh_pending.clone()))
            .unwrap();
        let watchlist_refresh_delay_seconds = prometheus::HistogramVec::new(
            HistogramOpts::new(
                "rsigma_watchlist_refresh_delay_seconds",
                "Time from a watchlist change to the source cache holding it",
            )
            .buckets(vec![
                0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 300.0,
            ]),
            &["source_id"],
        )
        .unwrap();
        registry
            .register(Box::new(watchlist_refresh_delay_seconds.clone()))
            .unwrap();
        #[cfg(feature = "stix-source")]
        let stix_source_indicators = IntGaugeVec::new(
            Opts::new(
                "rsigma_stix_source_indicators",
                "Active indicators in a STIX source",
            ),
            &["source_id"],
        )
        .unwrap();
        #[cfg(feature = "stix-source")]
        registry
            .register(Box::new(stix_source_indicators.clone()))
            .unwrap();
        #[cfg(feature = "stix-source")]
        let stix_source_objects_total = IntCounterVec::new(
            Opts::new(
                "rsigma_stix_source_objects_total",
                "STIX objects received while resolving a STIX source",
            ),
            &["source_id"],
        )
        .unwrap();
        #[cfg(feature = "stix-source")]
        registry
            .register(Box::new(stix_source_objects_total.clone()))
            .unwrap();
        #[cfg(feature = "stix-source")]
        let stix_source_skipped_total = IntCounterVec::new(
            Opts::new(
                "rsigma_stix_source_skipped_total",
                "STIX indicators or observables left out of a source value",
            ),
            &["source_id", "reason"],
        )
        .unwrap();
        #[cfg(feature = "stix-source")]
        registry
            .register(Box::new(stix_source_skipped_total.clone()))
            .unwrap();

        let enrichment_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_total",
                "Total per-result enrichment calls, labeled by enricher and outcome",
            ),
            &["enricher_id", "kind", "status"],
        )
        .unwrap();
        let enrichment_duration_seconds = prometheus::HistogramVec::new(
            HistogramOpts::new("rsigma_enrichment_duration_seconds", "Per-enricher latency")
                .buckets(vec![
                    0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
                ]),
            &["enricher_id", "kind"],
        )
        .unwrap();
        let enrichment_queue_depth = IntGauge::with_opts(Opts::new(
            "rsigma_enrichment_queue_depth",
            "Pending enrichment calls (sum across both kinds)",
        ))
        .unwrap();
        let enrichment_short_circuits_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_short_circuits_total",
                "Enricher calls not made because the same request was in flight, recently failed, or the circuit breaker was open",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_circuit_open = IntGaugeVec::new(
            Opts::new(
                "rsigma_enrichment_circuit_open",
                "Whether an enricher's circuit breaker is open (1) and skipping calls, or closed (0)",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_circuit_opens_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_circuit_opens_total",
                "Times an enricher's circuit breaker opened after repeated upstream failures or slow calls, including a failed probe",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_shed_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_shed_total",
                "Results delivered without an enricher because no call slot or sink enrichment slot came free within the queue timeout",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_http_cache_hits_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_http_cache_hits_total",
                "HTTP enricher response-cache hits",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_http_cache_misses_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_http_cache_misses_total",
                "HTTP enricher response-cache misses",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_http_cache_expirations_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_http_cache_expirations_total",
                "HTTP enricher response-cache entries evicted on expiry",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_mmdb_hits_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_mmdb_hits_total",
                "MMDB enricher lookups that found a record and a non-empty projection",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_mmdb_misses_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_mmdb_misses_total",
                "MMDB enricher lookups with no record or an empty projection",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_mmdb_reloads_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_mmdb_reloads_total",
                "MMDB database reload attempts that reopened a changed file",
            ),
            &["database", "result"],
        )
        .unwrap();
        let enrichment_mmdb_build_epoch_seconds = IntGaugeVec::new(
            Opts::new(
                "rsigma_enrichment_mmdb_build_epoch_seconds",
                "Build epoch of the loaded MMDB database",
            ),
            &["database"],
        )
        .unwrap();
        let enrichment_dns_cache_hits_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_dns_cache_hits_total",
                "DNS enricher queries answered from the response cache, including cached negative answers",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_dns_cache_misses_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_dns_cache_misses_total",
                "DNS enricher queries that went to a nameserver",
            ),
            &["enricher_id"],
        )
        .unwrap();
        let enrichment_dns_queries_total = IntCounterVec::new(
            Opts::new(
                "rsigma_enrichment_dns_queries_total",
                "DNS enricher queries by result: answer, no_records, or error",
            ),
            &["enricher_id", "result"],
        )
        .unwrap();
        let ruleset_rules_loaded = IntGaugeVec::new(
            Opts::new(
                "rsigma_ruleset_rules_loaded",
                "Rules loaded per ruleset by kind",
            ),
            &["ruleset", "kind"],
        )
        .unwrap();
        let ruleset_matches_total = IntCounterVec::new(
            Opts::new(
                "rsigma_ruleset_matches_total",
                "Matches produced per ruleset by kind",
            ),
            &["ruleset", "kind"],
        )
        .unwrap();
        let ruleset_events_skipped_total = IntCounterVec::new(
            Opts::new(
                "rsigma_ruleset_events_skipped_total",
                "Events kept away from a ruleset by a when binding",
            ),
            &["ruleset"],
        )
        .unwrap();

        registry
            .register(Box::new(enrichment_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_duration_seconds.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_queue_depth.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_short_circuits_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_circuit_open.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_circuit_opens_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_shed_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_http_cache_hits_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_http_cache_misses_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_http_cache_expirations_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_mmdb_hits_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_mmdb_misses_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_mmdb_reloads_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_mmdb_build_epoch_seconds.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_dns_cache_hits_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_dns_cache_misses_total.clone()))
            .unwrap();
        registry
            .register(Box::new(enrichment_dns_queries_total.clone()))
            .unwrap();
        registry
            .register(Box::new(ruleset_rules_loaded.clone()))
            .unwrap();
        registry
            .register(Box::new(ruleset_matches_total.clone()))
            .unwrap();
        registry
            .register(Box::new(ruleset_events_skipped_total.clone()))
            .unwrap();

        #[cfg(feature = "daemon-otlp")]
        let otlp_requests = IntCounterVec::new(
            Opts::new(
                "rsigma_otlp_requests_total",
                "OTLP export requests received",
            ),
            &["transport", "encoding"],
        )
        .unwrap();
        #[cfg(feature = "daemon-otlp")]
        let otlp_log_records = IntCounter::with_opts(Opts::new(
            "rsigma_otlp_log_records_total",
            "Log records ingested via OTLP and forwarded to the engine",
        ))
        .unwrap();
        #[cfg(feature = "daemon-otlp")]
        let otlp_errors = IntCounterVec::new(
            Opts::new("rsigma_otlp_errors_total", "OTLP request errors"),
            &["transport", "reason"],
        )
        .unwrap();
        #[cfg(feature = "daemon-otlp")]
        let otlp_rejected_log_records = IntCounterVec::new(
            Opts::new(
                "rsigma_otlp_rejected_log_records_total",
                "OTLP log records rejected and reported as a partial success, by transport \
                 and reason (too_large, over_budget)",
            ),
            &["transport", "reason"],
        )
        .unwrap();
        #[cfg(feature = "daemon-otlp")]
        for transport in ["http", "grpc"] {
            for reason in ["too_large", "over_budget"] {
                otlp_rejected_log_records.with_label_values(&[transport, reason]);
            }
        }

        #[cfg(feature = "daemon-otlp")]
        {
            registry.register(Box::new(otlp_requests.clone())).unwrap();
            registry
                .register(Box::new(otlp_log_records.clone()))
                .unwrap();
            registry.register(Box::new(otlp_errors.clone())).unwrap();
            registry
                .register(Box::new(otlp_rejected_log_records.clone()))
                .unwrap();
        }

        #[cfg(feature = "daemon-tls")]
        let tls_certificate_expiry_seconds = Gauge::with_opts(Opts::new(
            "rsigma_tls_certificate_expiry_seconds",
            "Seconds until the active TLS server certificate's not_after",
        ))
        .unwrap();
        #[cfg(feature = "daemon-tls")]
        let tls_active_connections = std::sync::Arc::new(
            IntGauge::with_opts(Opts::new(
                "rsigma_tls_active_connections",
                "Currently active TLS-terminated connections on the API listener",
            ))
            .unwrap(),
        );
        #[cfg(feature = "daemon-tls")]
        let tls_handshake_failures_total = IntCounterVec::new(
            Opts::new(
                "rsigma_tls_handshake_failures_total",
                "TLS handshakes on the API listener that failed or timed out",
            ),
            &["reason"],
        )
        .unwrap();
        #[cfg(feature = "daemon-tls")]
        let tls_handshakes_total = IntCounterVec::new(
            Opts::new(
                "rsigma_tls_handshakes_total",
                "Completed TLS handshakes on the API listener by negotiated key exchange group",
            ),
            &["kx_group"],
        )
        .unwrap();
        #[cfg(feature = "daemon-tls")]
        {
            registry
                .register(Box::new(tls_certificate_expiry_seconds.clone()))
                .unwrap();
            registry
                .register(Box::new(tls_active_connections.as_ref().clone()))
                .unwrap();
            for reason in ["timeout", "error"] {
                tls_handshake_failures_total
                    .with_label_values(&[reason])
                    .inc_by(0);
            }
            registry
                .register(Box::new(tls_handshake_failures_total.clone()))
                .unwrap();
            registry
                .register(Box::new(tls_handshakes_total.clone()))
                .unwrap();
        }

        let fields_observed_total = IntCounter::with_opts(Opts::new(
            "rsigma_fields_observed_total",
            "Total events scanned by the opt-in field observer (--observe-fields)",
        ))
        .unwrap();
        let fields_observer_unique_keys = IntGauge::with_opts(Opts::new(
            "rsigma_fields_observer_unique_keys",
            "Distinct field names currently tracked by the field observer",
        ))
        .unwrap();
        let fields_observer_overflow_dropped_total = IntCounter::with_opts(Opts::new(
            "rsigma_fields_observer_overflow_dropped_total",
            "New-key insert attempts dropped because the field observer was at capacity",
        ))
        .unwrap();
        let fields_observer_oversized_keys_total = IntCounter::with_opts(Opts::new(
            "rsigma_fields_observer_oversized_keys_total",
            "Field paths the field observer skipped for being longer than 512 bytes",
        ))
        .unwrap();
        let fields_observer_truncated_events_total = IntCounter::with_opts(Opts::new(
            "rsigma_fields_observer_truncated_events_total",
            "Events whose field walk stopped at the per-event key or byte cap",
        ))
        .unwrap();
        registry
            .register(Box::new(fields_observed_total.clone()))
            .unwrap();
        registry
            .register(Box::new(fields_observer_unique_keys.clone()))
            .unwrap();
        registry
            .register(Box::new(fields_observer_overflow_dropped_total.clone()))
            .unwrap();
        registry
            .register(Box::new(fields_observer_oversized_keys_total.clone()))
            .unwrap();
        registry
            .register(Box::new(fields_observer_truncated_events_total.clone()))
            .unwrap();

        let events_by_schema = IntCounterVec::new(
            Opts::new(
                "rsigma_events_by_schema_total",
                "Events classified per schema by the opt-in schema observer (--observe-schemas)",
            ),
            &["schema"],
        )
        .unwrap();
        let events_unknown_schema = IntCounter::with_opts(Opts::new(
            "rsigma_events_unknown_schema_total",
            "Events that matched no schema signature (--observe-schemas)",
        ))
        .unwrap();
        let events_ambiguous_schema = IntCounter::with_opts(Opts::new(
            "rsigma_events_ambiguous_schema_total",
            "Events where two different-name signatures tied at the winning specificity (--observe-schemas)",
        ))
        .unwrap();
        registry
            .register(Box::new(events_by_schema.clone()))
            .unwrap();
        registry
            .register(Box::new(events_unknown_schema.clone()))
            .unwrap();
        registry
            .register(Box::new(events_ambiguous_schema.clone()))
            .unwrap();

        let rules_pruned_by_logsource = IntCounter::with_opts(Opts::new(
            "rsigma_rules_pruned_by_logsource_total",
            "Rules skipped by conflict-based logsource pruning (--logsource-routing), counting both index-partition skips and residual candidate drops",
        ))
        .unwrap();
        let events_without_logsource = IntCounter::with_opts(Opts::new(
            "rsigma_events_without_logsource_total",
            "Events with no extractable logsource, evaluated against every rule (fail-open)",
        ))
        .unwrap();
        let cross_rule_ac_unindexed_fields = IntGauge::with_opts(Opts::new(
            "rsigma_cross_rule_ac_unindexed_fields",
            "Fields the cross-rule Aho-Corasick prefilter left without an automaton (over 100,000 patterns or a failed build); rules on them are always evaluated (--cross-rule-ac)",
        ))
        .unwrap();
        registry
            .register(Box::new(cross_rule_ac_unindexed_fields.clone()))
            .unwrap();
        let events_ambiguous_logsource = IntCounter::with_opts(Opts::new(
            "rsigma_events_ambiguous_logsource_total",
            "Events whose schema tied with a schema implying a different logsource, evaluated without the schema-derived logsource (fail-open)",
        ))
        .unwrap();
        let schema_rules_eligible = IntGaugeVec::new(
            Opts::new(
                "rsigma_schema_rules_eligible",
                "Rules a schema's events evaluate after logsource pruning (schema routing + --logsource-routing)",
            ),
            &["schema"],
        )
        .unwrap();
        let schema_rules_pruned = IntGaugeVec::new(
            Opts::new(
                "rsigma_schema_rules_pruned",
                "Rules pruned for a schema by its implied logsource (schema routing + --logsource-routing)",
            ),
            &["schema"],
        )
        .unwrap();
        registry
            .register(Box::new(rules_pruned_by_logsource.clone()))
            .unwrap();
        registry
            .register(Box::new(schema_rules_eligible.clone()))
            .unwrap();
        registry
            .register(Box::new(schema_rules_pruned.clone()))
            .unwrap();

        let unknown_schema_clusters = IntGauge::with_opts(Opts::new(
            "rsigma_unknown_schema_clusters",
            "Distinct clusters of unrecognized event shapes discovery would propose a signature for (--observe-schemas)",
        ))
        .unwrap();
        registry
            .register(Box::new(unknown_schema_clusters.clone()))
            .unwrap();
        registry
            .register(Box::new(events_without_logsource.clone()))
            .unwrap();
        registry
            .register(Box::new(events_ambiguous_logsource.clone()))
            .unwrap();

        let tap_sessions_total = IntCounter::with_opts(Opts::new(
            "rsigma_tap_sessions_total",
            "Total live event-tap sessions opened (GET /api/v1/tap)",
        ))
        .unwrap();
        let tap_active_sessions = IntGauge::with_opts(Opts::new(
            "rsigma_tap_active_sessions",
            "Currently active live event-tap sessions",
        ))
        .unwrap();
        let tap_events_streamed_total = IntCounter::with_opts(Opts::new(
            "rsigma_tap_events_streamed_total",
            "Events streamed to live event-tap clients",
        ))
        .unwrap();
        let tap_events_dropped_total = IntCounter::with_opts(Opts::new(
            "rsigma_tap_events_dropped_total",
            "Events dropped from a live event-tap (full session buffer or unparseable redacted raw line)",
        ))
        .unwrap();
        registry
            .register(Box::new(tap_sessions_total.clone()))
            .unwrap();
        registry
            .register(Box::new(tap_active_sessions.clone()))
            .unwrap();
        registry
            .register(Box::new(tap_events_streamed_total.clone()))
            .unwrap();
        registry
            .register(Box::new(tap_events_dropped_total.clone()))
            .unwrap();

        let tail_active_sessions = IntGauge::with_opts(Opts::new(
            "rsigma_tail_active_sessions",
            "Currently active live detection-tail sessions",
        ))
        .unwrap();
        let tail_detections_dropped_total = IntCounter::with_opts(Opts::new(
            "rsigma_tail_detections_dropped_total",
            "Detections dropped from a live tail because a session buffer was full",
        ))
        .unwrap();
        registry
            .register(Box::new(tail_active_sessions.clone()))
            .unwrap();
        registry
            .register(Box::new(tail_detections_dropped_total.clone()))
            .unwrap();

        let dedup_results_total = IntCounterVec::new(
            Opts::new(
                "rsigma_dedup_results_total",
                "Alert-pipeline dedup outcomes by action (emitted, folded, repeat, resolved)",
            ),
            &["action"],
        )
        .unwrap();
        let dedup_store_entries = IntGauge::with_opts(Opts::new(
            "rsigma_dedup_store_entries",
            "Active dedup alerts currently tracked by the alert pipeline",
        ))
        .unwrap();
        let dedup_evictions_total = IntCounter::with_opts(Opts::new(
            "rsigma_dedup_evictions_total",
            "Active dedup alerts evicted after resolving",
        ))
        .unwrap();
        let dedup_summaries_emitted_total = IntCounter::with_opts(Opts::new(
            "rsigma_dedup_summaries_emitted_total",
            "Dedup summary records emitted (repeat re-emits plus resolved records)",
        ))
        .unwrap();
        let alert_pipeline_duration_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "rsigma_alert_pipeline_duration_seconds",
                "Alert-pipeline stage duration in seconds",
            )
            .buckets(vec![
                0.00001, 0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1,
            ]),
        )
        .unwrap();
        // Pre-materialise the fixed `action` label set and zero the gauge so
        // the `# HELP` / `# TYPE` lines and zero series appear on the first
        // scrape, before any event flows.
        for action in ["emitted", "folded", "repeat", "resolved"] {
            dedup_results_total.with_label_values(&[action]).inc_by(0);
        }
        dedup_store_entries.set(0);
        registry
            .register(Box::new(dedup_results_total.clone()))
            .unwrap();
        registry
            .register(Box::new(dedup_store_entries.clone()))
            .unwrap();
        registry
            .register(Box::new(dedup_evictions_total.clone()))
            .unwrap();
        registry
            .register(Box::new(dedup_summaries_emitted_total.clone()))
            .unwrap();
        registry
            .register(Box::new(alert_pipeline_duration_seconds.clone()))
            .unwrap();

        let incidents_open = IntGauge::with_opts(Opts::new(
            "rsigma_incidents_open",
            "Open incidents currently tracked by the grouping stage",
        ))
        .unwrap();
        let incidents_emitted_total = IntCounterVec::new(
            Opts::new(
                "rsigma_incidents_emitted_total",
                "Incident emissions by trigger (group_wait, group_interval, repeat, resolved)",
            ),
            &["trigger"],
        )
        .unwrap();
        let incident_results_total = IntCounter::with_opts(Opts::new(
            "rsigma_incident_results_total",
            "Total incident records emitted",
        ))
        .unwrap();
        let incident_overmerge_total = IntCounterVec::new(
            Opts::new(
                "rsigma_incident_overmerge_total",
                "Entity-graph guard hits that suppressed a join, by guard",
            ),
            &["guard"],
        )
        .unwrap();
        let alert_identity_incomplete_total = IntCounterVec::new(
            Opts::new(
                "rsigma_alert_identity_incomplete_total",
                "Results whose dedup, group, entity graph, inhibition, silence, or risk selectors read the field of a skipped or shed enricher, by stage",
            ),
            &["stage"],
        )
        .unwrap();
        // Pre-materialise the fixed label sets and zero the gauge so the
        // `# HELP` / `# TYPE` lines render on the first scrape.
        for trigger in ["group_wait", "group_interval", "repeat", "resolved"] {
            incidents_emitted_total
                .with_label_values(&[trigger])
                .inc_by(0);
        }
        for guard in ["stop_value", "cardinality_ceiling"] {
            incident_overmerge_total
                .with_label_values(&[guard])
                .inc_by(0);
        }
        for stage in [
            "dedup",
            "group",
            "entity_graph",
            "inhibit",
            "silence",
            "risk",
        ] {
            alert_identity_incomplete_total
                .with_label_values(&[stage])
                .inc_by(0);
        }
        incidents_open.set(0);
        registry.register(Box::new(incidents_open.clone())).unwrap();
        registry
            .register(Box::new(incidents_emitted_total.clone()))
            .unwrap();
        registry
            .register(Box::new(incident_results_total.clone()))
            .unwrap();
        registry
            .register(Box::new(incident_overmerge_total.clone()))
            .unwrap();
        registry
            .register(Box::new(alert_identity_incomplete_total.clone()))
            .unwrap();

        let silenced_total = IntCounter::with_opts(Opts::new(
            "rsigma_silenced_total",
            "Results muted by an active silence",
        ))
        .unwrap();
        let silences_active = IntGauge::with_opts(Opts::new(
            "rsigma_silences_active",
            "Currently-active silences",
        ))
        .unwrap();
        silences_active.set(0);
        registry.register(Box::new(silenced_total.clone())).unwrap();
        registry
            .register(Box::new(silences_active.clone()))
            .unwrap();

        let inhibited_total = IntCounterVec::new(
            Opts::new(
                "rsigma_inhibited_total",
                "Results muted by an inhibition rule, by rule name",
            ),
            &["rule"],
        )
        .unwrap();
        let inhibit_sources_active = IntGauge::with_opts(Opts::new(
            "rsigma_inhibit_sources_active",
            "Currently-active inhibition sources",
        ))
        .unwrap();
        inhibit_sources_active.set(0);
        let inhibit_sources_refused_total = IntCounterVec::new(
            Opts::new(
                "rsigma_inhibit_sources_refused_total",
                "Inhibition sources not tracked because max_inhibit_sources was reached, by rule name",
            ),
            &["rule"],
        )
        .unwrap();
        registry
            .register(Box::new(inhibited_total.clone()))
            .unwrap();
        registry
            .register(Box::new(inhibit_sources_active.clone()))
            .unwrap();
        registry
            .register(Box::new(inhibit_sources_refused_total.clone()))
            .unwrap();
        let alert_pipeline_cap_refused_total = IntCounterVec::new(
            Opts::new(
                "rsigma_alert_pipeline_cap_refused_total",
                "Results that passed through without a new dedup alert or incident because the store's global cap was full, by store (active_alerts, incidents)",
            ),
            &["store"],
        )
        .unwrap();
        for store in ["active_alerts", "incidents"] {
            alert_pipeline_cap_refused_total
                .with_label_values(&[store])
                .inc_by(0);
        }
        registry
            .register(Box::new(alert_pipeline_cap_refused_total.clone()))
            .unwrap();

        // Triage feedback loop (#70). The gauge and the per-rule disposition
        // counter label on `rule_title` to line up with
        // `rsigma_detection_matches_by_rule_total`; the ratio gauge is absent
        // for a rule until it reaches the configured minimum sample.
        let rule_false_positive_ratio = GaugeVec::new(
            Opts::new(
                "rsigma_rule_false_positive_ratio",
                "Per-rule false-positive ratio from analyst dispositions over the rolling window",
            ),
            &["rule_title"],
        )
        .unwrap();
        let dispositions_total = IntCounterVec::new(
            Opts::new(
                "rsigma_dispositions_total",
                "Analyst dispositions counted, by rule and verdict",
            ),
            &["rule_title", "verdict"],
        )
        .unwrap();
        let disposition_ingest_total = IntCounterVec::new(
            Opts::new(
                "rsigma_disposition_ingest_total",
                "Disposition ingest outcomes by source and result",
            ),
            &["source", "result"],
        )
        .unwrap();
        let disposition_ingest_errors_total = IntCounterVec::new(
            Opts::new(
                "rsigma_disposition_ingest_errors_total",
                "Disposition ingest errors by reason",
            ),
            &["reason"],
        )
        .unwrap();
        // Pre-materialise the fixed ingest label sets so the `# HELP` / `# TYPE`
        // lines and zero series render on the first scrape, before any ingest.
        for source in ["api", "file", "http", "nats"] {
            for result in ["accepted", "rejected", "duplicate"] {
                disposition_ingest_total
                    .with_label_values(&[source, result])
                    .inc_by(0);
            }
        }
        for reason in [
            "parse",
            "validation",
            "unknown_rule",
            "rule_cap",
            "batch_size",
        ] {
            disposition_ingest_errors_total
                .with_label_values(&[reason])
                .inc_by(0);
        }
        registry
            .register(Box::new(rule_false_positive_ratio.clone()))
            .unwrap();
        registry
            .register(Box::new(dispositions_total.clone()))
            .unwrap();
        registry
            .register(Box::new(disposition_ingest_total.clone()))
            .unwrap();
        registry
            .register(Box::new(disposition_ingest_errors_total.clone()))
            .unwrap();
        let disposition_tracked_rules = IntGauge::with_opts(Opts::new(
            "rsigma_disposition_tracked_rules",
            "Rules the disposition store holds counts for, across all tenants",
        ))
        .unwrap();
        registry
            .register(Box::new(disposition_tracked_rules.clone()))
            .unwrap();

        let capture_incidents_open = IntGauge::with_opts(Opts::new(
            "rsigma_capture_incidents_open",
            "Incidents currently held in the verdict-evidence capture ring",
        ))
        .unwrap();
        let capture_events_held = IntGauge::with_opts(Opts::new(
            "rsigma_capture_events_held",
            "Events currently held in the verdict-evidence capture ring",
        ))
        .unwrap();
        let capture_bytes_held = IntGauge::with_opts(Opts::new(
            "rsigma_capture_bytes_held",
            "Encoded event bytes currently held in the verdict-evidence capture ring",
        ))
        .unwrap();
        let capture_evictions_total = IntCounterVec::new(
            Opts::new(
                "rsigma_capture_evictions_total",
                "Capture-ring incident evictions by reason",
            ),
            &["reason"],
        )
        .unwrap();
        let capture_events_dropped_total = IntCounterVec::new(
            Opts::new(
                "rsigma_capture_events_dropped_total",
                "Capture-ring event drops by reason",
            ),
            &["reason"],
        )
        .unwrap();
        for reason in ["ring_full", "ttl"] {
            capture_evictions_total
                .with_label_values(&[reason])
                .inc_by(0);
        }
        for reason in [
            "event_too_large",
            "incident_event_cap",
            "incident_byte_cap",
            "global_byte_cap",
            "unsupported_result_kind",
        ] {
            capture_events_dropped_total
                .with_label_values(&[reason])
                .inc_by(0);
        }
        registry
            .register(Box::new(capture_incidents_open.clone()))
            .unwrap();
        registry
            .register(Box::new(capture_events_held.clone()))
            .unwrap();
        registry
            .register(Box::new(capture_bytes_held.clone()))
            .unwrap();
        registry
            .register(Box::new(capture_evictions_total.clone()))
            .unwrap();
        registry
            .register(Box::new(capture_events_dropped_total.clone()))
            .unwrap();

        let capture_spool_jobs_total = IntCounterVec::new(
            Opts::new(
                "rsigma_capture_spool_jobs_total",
                "Disposition-bundle spool outcomes",
            ),
            &["result"],
        )
        .unwrap();
        let capture_spool_evictions_total = IntCounterVec::new(
            Opts::new(
                "rsigma_capture_spool_evictions_total",
                "Completed-bundle evictions from the spool disk budget",
            ),
            &["reason"],
        )
        .unwrap();
        for result in [
            "queued",
            "written",
            "exists",
            "miss",
            "queue_full",
            "io_error",
        ] {
            capture_spool_jobs_total
                .with_label_values(&[result])
                .inc_by(0);
        }
        capture_spool_evictions_total
            .with_label_values(&["budget"])
            .inc_by(0);
        registry
            .register(Box::new(capture_spool_jobs_total.clone()))
            .unwrap();
        registry
            .register(Box::new(capture_spool_evictions_total.clone()))
            .unwrap();
        let capture_spool_bytes = IntGauge::with_opts(Opts::new(
            "rsigma_capture_spool_bytes",
            "Bytes of completed bundles in the capture spool, across every tenant",
        ))
        .unwrap();
        registry
            .register(Box::new(capture_spool_bytes.clone()))
            .unwrap();
        let alert_pipeline_restore_skipped_total = IntCounterVec::new(
            Opts::new(
                "rsigma_alert_pipeline_restore_skipped_total",
                "Alert-pipeline snapshot entries left out on restore",
            ),
            &["kind", "reason"],
        )
        .unwrap();
        for kind in ["dedup", "incident", "silence", "inhibit_source"] {
            alert_pipeline_restore_skipped_total
                .with_label_values(&[kind, "unreadable"])
                .inc_by(0);
        }
        alert_pipeline_restore_skipped_total
            .with_label_values(&["silence", "over_limit"])
            .inc_by(0);
        registry
            .register(Box::new(alert_pipeline_restore_skipped_total.clone()))
            .unwrap();
        let state_restore_skipped_total = IntCounterVec::new(
            Opts::new(
                "rsigma_state_restore_skipped_total",
                "Unreadable state snapshot entries left out on restore",
            ),
            &["kind"],
        )
        .unwrap();
        for kind in ["risk_entity", "risk_sample", "risk_ledger"] {
            state_restore_skipped_total
                .with_label_values(&[kind])
                .inc_by(0);
        }
        registry
            .register(Box::new(state_restore_skipped_total.clone()))
            .unwrap();

        // Risk-based alerting (#65). Annotation outcomes, the per-detection
        // score distribution, the risk-object count, and the stage duration.
        let risk_annotations_total = IntCounterVec::new(
            Opts::new(
                "rsigma_risk_annotations_total",
                "Risk-annotation outcomes by action (scored, no_entity, skipped)",
            ),
            &["action"],
        )
        .unwrap();
        let risk_annotation_score = Histogram::with_opts(
            HistogramOpts::new(
                "rsigma_risk_annotation_score",
                "Per-detection resolved risk score",
            )
            .buckets(vec![
                0.0, 1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0,
            ]),
        )
        .unwrap();
        let risk_objects_total = IntCounter::with_opts(Opts::new(
            "rsigma_risk_objects_total",
            "Risk objects extracted from firing detections",
        ))
        .unwrap();
        let risk_layer_duration_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "rsigma_risk_layer_duration_seconds",
                "Risk-layer stage duration in seconds",
            )
            .buckets(vec![
                0.00001, 0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1,
            ]),
        )
        .unwrap();
        let risk_entities_open = IntGauge::with_opts(Opts::new(
            "rsigma_risk_entities_open",
            "Entities currently tracked by the risk accumulator",
        ))
        .unwrap();
        let risk_state_entries = IntGauge::with_opts(Opts::new(
            "rsigma_risk_state_entries",
            "Risk contributions currently retained across all entities",
        ))
        .unwrap();
        let risk_evictions_total = IntCounterVec::new(
            Opts::new(
                "rsigma_risk_evictions_total",
                "Entities dropped from the risk accumulator by reason (aged, cap)",
            ),
            &["reason"],
        )
        .unwrap();
        let risk_incidents_emitted_total = IntCounterVec::new(
            Opts::new(
                "rsigma_risk_incidents_emitted_total",
                "Risk incidents emitted by trigger (score, tactic_count)",
            ),
            &["trigger"],
        )
        .unwrap();
        let risk_incident_results_total = IntCounter::with_opts(Opts::new(
            "rsigma_risk_incident_results_total",
            "Total risk incident records emitted",
        ))
        .unwrap();
        let audit_records_total = IntCounter::with_opts(Opts::new(
            "rsigma_audit_records_total",
            "Control-plane API calls recorded in the audit trail",
        ))
        .unwrap();
        let audit_write_errors_total = IntCounter::with_opts(Opts::new(
            "rsigma_audit_write_errors_total",
            "Audit trail SQLite or sink write failures",
        ))
        .unwrap();
        let audit_evicted_total = IntCounterVec::new(
            Opts::new(
                "rsigma_audit_evicted_total",
                "Audit trail rows removed by retention, by reason (max_age, max_entries)",
            ),
            &["reason"],
        )
        .unwrap();
        for reason in ["max_age", "max_entries"] {
            audit_evicted_total.with_label_values(&[reason]);
        }
        let audit_rate_limited_total = IntCounter::with_opts(Opts::new(
            "rsigma_audit_rate_limited_total",
            "Audited API writes refused with 429 by the per-token audit rate limit",
        ))
        .unwrap();
        let audit_sink_dropped_total = IntCounter::with_opts(Opts::new(
            "rsigma_audit_sink_dropped_total",
            "Audit lines dropped because the audit sink queue was full",
        ))
        .unwrap();
        let tenant_rejected_total = IntCounterVec::new(
            Opts::new(
                "rsigma_tenant_rejected_total",
                "Ingest that had no tenant binding or was skipped for lack of one",
            ),
            &["channel", "reason"],
        )
        .unwrap();
        for channel in ["rest", "otlp_http", "otlp_grpc", "engine"] {
            for reason in ["no_tenant", "untenanted_event"] {
                tenant_rejected_total
                    .with_label_values(&[channel, reason])
                    .inc_by(0);
            }
        }
        let tenant_quota_evictions_total = IntCounterVec::new(
            Opts::new(
                "rsigma_tenant_quota_evictions_total",
                "Entries evicted because a tenant hit its quota",
            ),
            &["store"],
        )
        .unwrap();
        for store in [
            "correlation_state",
            "active_alerts",
            "incidents",
            "risk_entities",
        ] {
            tenant_quota_evictions_total
                .with_label_values(&[store])
                .inc_by(0);
        }
        let detection_matches_by_tenant_total = IntCounterVec::new(
            Opts::new(
                "rsigma_detection_matches_by_tenant_total",
                "Detection and correlation matches per tenant",
            ),
            &["tenant"],
        )
        .unwrap();
        detection_matches_by_tenant_total
            .with_label_values(&["other"])
            .inc_by(0);
        registry
            .register(Box::new(tenant_rejected_total.clone()))
            .unwrap();
        registry
            .register(Box::new(tenant_quota_evictions_total.clone()))
            .unwrap();
        registry
            .register(Box::new(detection_matches_by_tenant_total.clone()))
            .unwrap();
        // Pre-materialise the fixed label sets and zero the gauges so the
        // `# HELP` / `# TYPE` lines and zero series render on the first scrape.
        for action in ["scored", "no_entity", "skipped"] {
            risk_annotations_total
                .with_label_values(&[action])
                .inc_by(0);
        }
        for trigger in ["score", "tactic_count"] {
            risk_incidents_emitted_total
                .with_label_values(&[trigger])
                .inc_by(0);
        }
        for reason in ["aged", "cap"] {
            risk_evictions_total.with_label_values(&[reason]).inc_by(0);
        }
        risk_entities_open.set(0);
        risk_state_entries.set(0);
        registry
            .register(Box::new(risk_annotations_total.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_annotation_score.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_objects_total.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_layer_duration_seconds.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_entities_open.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_state_entries.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_evictions_total.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_incidents_emitted_total.clone()))
            .unwrap();
        registry
            .register(Box::new(risk_incident_results_total.clone()))
            .unwrap();
        registry
            .register(Box::new(audit_records_total.clone()))
            .unwrap();
        registry
            .register(Box::new(audit_write_errors_total.clone()))
            .unwrap();
        registry
            .register(Box::new(audit_evicted_total.clone()))
            .unwrap();
        registry
            .register(Box::new(audit_rate_limited_total.clone()))
            .unwrap();
        registry
            .register(Box::new(audit_sink_dropped_total.clone()))
            .unwrap();

        Metrics {
            registry,
            events_processed,
            detection_matches,
            correlation_matches,
            events_parse_errors,
            detection_rules_loaded,
            correlation_rules_loaded,
            rule_parse_errors,
            runtime_placeholder_rules,
            runtime_placeholder_budget_exceeded,
            runtime_placeholder_budget_exceeded_seen: Arc::new(AtomicU64::new(0)),
            eval_undecided_total,
            correlation_state_entries,
            correlation_future_events_skipped,
            correlation_absence_pending,
            correlation_absence_fired_total,
            correlation_absence_cancelled_total,
            correlation_absence_refused_total,
            correlation_absence_evicted_total,
            correlation_absence_late_negatives_total,
            correlation_absence_held_total,
            correlation_absence_retracted_total,
            correlation_absence_restored_total,
            correlation_maintenance_total,
            correlation_maintenance_windows,
            correlation_absence_source_lag_seconds,
            correlation_reorder_held,
            correlation_reorder_late_total,
            correlation_reorder_forced_total,
            input_stalls_total,
            input_stalled_tenants,
            alert_retraction_resolutions_total,
            risk_retractions_total,
            correlation_state_evictions_total,
            correlation_window_truncated_total,
            reloads_total,
            reloads_failed,
            api_auth_failures,
            processing_latency,
            batch_phase_duration,
            uptime_seconds,
            input_queue_depth,
            output_queue_depth,
            back_pressure_events,
            input_dropped_total,
            input_invalid_utf8_total,
            input_source_failed_total,
            input_duplicate_fields_total,
            pipeline_latency,
            batch_size_histogram,
            dlq_events,
            dlq_write_failures,
            sink_queue_depth,
            sink_retries_total,
            sink_dropped_total,
            sink_delivery_failures_total,
            sink_otlp_rejected_records_total,
            webhook_requests_total,
            webhook_request_duration_seconds,
            detection_matches_by_rule,
            correlation_matches_by_rule,
            source_resolves_total,
            source_resolve_errors,
            source_resolve_latency,
            source_cache_hits,
            source_last_resolved,
            source_rebuilds_total,
            source_reloads_total,
            watchlist_indicators,
            watchlist_changes_total,
            watchlist_refresh_pending,
            watchlist_refresh_delay_seconds,
            #[cfg(feature = "stix-source")]
            stix_source_indicators,
            #[cfg(feature = "stix-source")]
            stix_source_objects_total,
            #[cfg(feature = "stix-source")]
            stix_source_skipped_total,
            enrichment_total,
            enrichment_duration_seconds,
            enrichment_queue_depth,
            enrichment_short_circuits_total,
            enrichment_circuit_open,
            enrichment_circuit_opens_total,
            enrichment_shed_total,
            enrichment_http_cache_hits_total,
            enrichment_http_cache_misses_total,
            enrichment_http_cache_expirations_total,
            enrichment_mmdb_hits_total,
            enrichment_mmdb_misses_total,
            enrichment_mmdb_reloads_total,
            enrichment_mmdb_build_epoch_seconds,
            enrichment_dns_cache_hits_total,
            enrichment_dns_cache_misses_total,
            enrichment_dns_queries_total,
            ruleset_rules_loaded,
            ruleset_matches_total,
            ruleset_events_skipped_total,
            #[cfg(feature = "daemon-otlp")]
            otlp_requests,
            #[cfg(feature = "daemon-otlp")]
            otlp_log_records,
            #[cfg(feature = "daemon-otlp")]
            otlp_errors,
            #[cfg(feature = "daemon-otlp")]
            otlp_rejected_log_records,
            #[cfg(feature = "daemon-tls")]
            tls_certificate_expiry_seconds,
            #[cfg(feature = "daemon-tls")]
            tls_active_connections,
            #[cfg(feature = "daemon-tls")]
            tls_handshake_failures_total,
            #[cfg(feature = "daemon-tls")]
            tls_handshakes_total,
            fields_observed_total,
            fields_observer_unique_keys,
            fields_observer_overflow_dropped_total,
            fields_observer_oversized_keys_total,
            fields_observer_truncated_events_total,
            events_by_schema,
            events_ambiguous_schema,
            unknown_schema_clusters,
            schema_rules_eligible,
            schema_rules_pruned,
            events_unknown_schema,
            rules_pruned_by_logsource,
            events_without_logsource,
            events_ambiguous_logsource,
            cross_rule_ac_unindexed_fields,
            tap_sessions_total,
            tap_active_sessions,
            tap_events_streamed_total,
            tap_events_dropped_total,
            tail_active_sessions,
            tail_detections_dropped_total,
            dedup_results_total,
            dedup_store_entries,
            dedup_evictions_total,
            dedup_summaries_emitted_total,
            alert_pipeline_duration_seconds,
            incidents_open,
            incidents_emitted_total,
            incident_results_total,
            incident_overmerge_total,
            alert_identity_incomplete_total,
            silenced_total,
            silences_active,
            inhibited_total,
            inhibit_sources_active,
            inhibit_sources_refused_total,
            alert_pipeline_cap_refused_total,
            rule_false_positive_ratio,
            dispositions_total,
            disposition_ingest_total,
            disposition_ingest_errors_total,
            disposition_tracked_rules,
            capture_incidents_open,
            capture_events_held,
            capture_bytes_held,
            capture_evictions_total,
            capture_events_dropped_total,
            capture_spool_jobs_total,
            capture_spool_evictions_total,
            capture_spool_bytes,
            alert_pipeline_restore_skipped_total,
            state_restore_skipped_total,
            risk_annotations_total,
            risk_annotation_score,
            risk_objects_total,
            risk_layer_duration_seconds,
            risk_entities_open,
            risk_state_entries,
            risk_evictions_total,
            risk_incidents_emitted_total,
            risk_incident_results_total,
            audit_records_total,
            audit_write_errors_total,
            audit_evicted_total,
            audit_rate_limited_total,
            audit_sink_dropped_total,
            tenant_rejected_total,
            tenant_quota_evictions_total,
            detection_matches_by_tenant_total,
        }
    }

    /// Refresh the field-observer Prometheus gauges from a snapshot.
    /// Called both by the periodic uptime tick path inside the
    /// `/metrics` handler and by the dedicated `/api/v1/fields*`
    /// endpoints so a scrape immediately after a reset reflects the
    /// new state.
    ///
    /// Prometheus counters must be monotonic, so this bridges from the
    /// observer's *lifetime* totals (which never reset) rather than from
    /// `events_observed` / `overflow_dropped` (which reset on
    /// `DELETE /api/v1/fields/observer`). Without that, a reset between
    /// scrapes silently drops every event observed before the
    /// lifetime-total bridge re-overtook the Prometheus counter's
    /// last-known value.
    pub fn update_field_observer_metrics(&self, snapshot: &rsigma_runtime::FieldObservation) {
        self.fields_observer_unique_keys
            .set(snapshot.unique_keys as i64);
        let observed_now = snapshot.lifetime_events_observed;
        let observed_prev = self.fields_observed_total.get();
        if observed_now > observed_prev {
            self.fields_observed_total
                .inc_by(observed_now - observed_prev);
        }
        let overflow_now = snapshot.lifetime_overflow_dropped;
        let overflow_prev = self.fields_observer_overflow_dropped_total.get();
        if overflow_now > overflow_prev {
            self.fields_observer_overflow_dropped_total
                .inc_by(overflow_now - overflow_prev);
        }
        let oversized_now = snapshot.lifetime_oversized_keys;
        let oversized_prev = self.fields_observer_oversized_keys_total.get();
        if oversized_now > oversized_prev {
            self.fields_observer_oversized_keys_total
                .inc_by(oversized_now - oversized_prev);
        }
        let truncated_now = snapshot.lifetime_truncated_events;
        let truncated_prev = self.fields_observer_truncated_events_total.get();
        if truncated_now > truncated_prev {
            self.fields_observer_truncated_events_total
                .inc_by(truncated_now - truncated_prev);
        }
    }

    /// Refresh the schema-observer Prometheus counters from a snapshot.
    /// Counters must be monotonic; the schema observer is not API-resettable,
    /// so the per-schema counts and the lifetime unknown total are monotonic
    /// sources bridged via `inc_by(delta)`.
    pub fn update_schema_observer_metrics(&self, snapshot: &rsigma_runtime::SchemaObservation) {
        for entry in &snapshot.by_schema {
            let counter = self
                .events_by_schema
                .with_label_values(&[entry.schema.as_str()]);
            let prev = counter.get();
            if entry.count > prev {
                counter.inc_by(entry.count - prev);
            }
        }
        let unknown_now = snapshot.lifetime_unknown;
        let unknown_prev = self.events_unknown_schema.get();
        if unknown_now > unknown_prev {
            self.events_unknown_schema
                .inc_by(unknown_now - unknown_prev);
        }
        let ambiguous_now = snapshot.lifetime_ambiguous;
        let ambiguous_prev = self.events_ambiguous_schema.get();
        if ambiguous_now > ambiguous_prev {
            self.events_ambiguous_schema
                .inc_by(ambiguous_now - ambiguous_prev);
        }
        // Cluster the current redacted discovery sample so the gauge tracks how
        // many distinct schemas discovery would propose. Empty unless the
        // observer's discovery sampler (--discover-schemas) is on; the
        // clustering-only count skips candidate selection/validation, so this
        // stays cheap to refresh on every scrape and every /api/v1/schemas call.
        let clusters = rsigma_eval::cluster_count(
            &snapshot.unrecognized_shapes,
            &rsigma_eval::DiscoveryConfig::default(),
        );
        self.unknown_schema_clusters.set(clusters as i64);
    }

    /// Refresh the per-schema logsource eligibility gauges from the router's
    /// static pruning summary. Gauges (not counters): they reflect the current
    /// ruleset partition per schema and are re-set on each refresh and reload.
    pub fn update_schema_pruning_metrics(&self, summary: &[rsigma_runtime::SchemaPruning]) {
        for entry in summary {
            self.schema_rules_eligible
                .with_label_values(&[entry.schema.as_str()])
                .set(entry.eligible as i64);
            self.schema_rules_pruned
                .with_label_values(&[entry.schema.as_str()])
                .set(entry.pruned as i64);
        }
    }

    /// Refresh the logsource-pruning Prometheus counters from the engine's
    /// monotonic totals. Both are monotonic sources bridged via `inc_by(delta)`.
    pub fn update_logsource_metrics(
        &self,
        pruned_total: u64,
        absent_total: u64,
        ambiguous_total: u64,
    ) {
        let pruned_prev = self.rules_pruned_by_logsource.get();
        if pruned_total > pruned_prev {
            self.rules_pruned_by_logsource
                .inc_by(pruned_total - pruned_prev);
        }
        let absent_prev = self.events_without_logsource.get();
        if absent_total > absent_prev {
            self.events_without_logsource
                .inc_by(absent_total - absent_prev);
        }
        let ambiguous_prev = self.events_ambiguous_logsource.get();
        if ambiguous_total > ambiguous_prev {
            self.events_ambiguous_logsource
                .inc_by(ambiguous_total - ambiguous_prev);
        }
    }

    /// Fold the processor's runtime placeholder budget run-outs, a total
    /// that survives reloads, into the counter.
    pub fn update_runtime_placeholder_budget_metrics(&self, total: u64) {
        let seen = self
            .runtime_placeholder_budget_exceeded_seen
            .fetch_max(total, Ordering::Relaxed);
        if total > seen {
            self.runtime_placeholder_budget_exceeded
                .inc_by(total - seen);
        }
    }

    pub fn update_cross_rule_ac_metrics(&self, unindexed_fields: usize) {
        self.cross_rule_ac_unindexed_fields
            .set(i64::try_from(unindexed_fields).unwrap_or(i64::MAX));
    }

    /// Remove every metric series that belongs to `source`.
    ///
    /// A source's series are per-source labels, so a removed source would
    /// otherwise leave them behind forever.
    pub fn forget_source(&self, source: &rsigma_eval::pipeline::sources::DynamicSource) {
        let id = source.id.as_str();
        for source_type in SOURCE_TYPE_LABELS {
            let _ = self
                .source_resolves_total
                .remove_label_values(&[id, source_type]);
        }
        for kind in SOURCE_ERROR_KINDS {
            let _ = self.source_resolve_errors.remove_label_values(&[id, kind]);
        }
        let _ = self.source_last_resolved.remove_label_values(&[id]);
        self.forget_watchlist_series(id);
        self.forget_stix_series(id);
    }

    /// Remove the series of `old` that its replacement `new`, a changed
    /// definition with the same ID, no longer produces.
    ///
    /// Only the old `source_type` label goes from the resolve counter, and the
    /// watchlist and STIX families go only when `new` is not one, so the
    /// series the new definition already wrote stay.
    pub fn forget_replaced_source(
        &self,
        old: &rsigma_eval::pipeline::sources::DynamicSource,
        new: &rsigma_eval::pipeline::sources::DynamicSource,
    ) {
        use rsigma_eval::pipeline::sources::SourceType;
        let id = old.id.as_str();
        let old_type = super::instrumented_resolver::source_type_label(&old.source_type);
        if old_type != super::instrumented_resolver::source_type_label(&new.source_type) {
            let _ = self
                .source_resolves_total
                .remove_label_values(&[id, old_type]);
        }
        if matches!(old.source_type, SourceType::Watchlist { .. })
            && !matches!(new.source_type, SourceType::Watchlist { .. })
        {
            self.forget_watchlist_series(id);
        }
        if super::source_reload::declares_stix(old) && !super::source_reload::declares_stix(new) {
            self.forget_stix_series(id);
        }
    }

    fn forget_watchlist_series(&self, id: &str) {
        let _ = self.watchlist_indicators.remove_label_values(&[id]);
        let _ = self.watchlist_refresh_pending.remove_label_values(&[id]);
        let _ = self
            .watchlist_refresh_delay_seconds
            .remove_label_values(&[id]);
        for op in WATCHLIST_OPS {
            let _ = self.watchlist_changes_total.remove_label_values(&[id, op]);
        }
    }

    #[cfg_attr(not(feature = "stix-source"), allow(unused_variables))]
    fn forget_stix_series(&self, id: &str) {
        #[cfg(feature = "stix-source")]
        {
            let _ = self.stix_source_indicators.remove_label_values(&[id]);
            let _ = self.stix_source_objects_total.remove_label_values(&[id]);
            for reason in STIX_SKIP_REASONS {
                let _ = self
                    .stix_source_skipped_total
                    .remove_label_values(&[id, reason]);
            }
        }
    }

    pub fn encode(&self) -> String {
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        encoder
            .encode_to_string(&metric_families)
            .unwrap_or_default()
    }
}

/// Bridge from rsigma-runtime's MetricsHook trait to the Prometheus-backed Metrics struct.
impl MetricsHook for Metrics {
    fn on_input_dropped(&self, source: &'static str, reason: &'static str) {
        self.input_dropped_total
            .with_label_values(&[source, reason])
            .inc();
    }

    fn on_input_invalid_utf8(&self, source: &'static str) {
        self.input_invalid_utf8_total
            .with_label_values(&[source])
            .inc();
    }

    fn on_input_source_failed(&self, source: &'static str) {
        self.input_source_failed_total
            .with_label_values(&[source])
            .inc();
    }

    fn on_input_duplicate_fields(&self, format: &'static str, count: u64) {
        self.input_duplicate_fields_total
            .with_label_values(&[format])
            .inc_by(count);
    }

    fn on_tenant_rejected(&self, channel: &'static str, reason: &'static str) {
        self.tenant_rejected_total
            .with_label_values(&[channel, reason])
            .inc();
    }

    fn on_correlation_future_skipped(&self, count: u64) {
        self.correlation_future_events_skipped.inc_by(count);
    }

    fn set_correlation_absence_pending(&self, count: u64) {
        self.correlation_absence_pending.set(count as i64);
    }

    fn on_correlation_absence_fired(&self, count: u64) {
        self.correlation_absence_fired_total.inc_by(count);
    }

    fn on_correlation_absence_cancelled(&self, count: u64) {
        self.correlation_absence_cancelled_total.inc_by(count);
    }

    fn on_correlation_absence_evicted(&self, reason: &'static str, count: u64) {
        self.correlation_absence_evicted_total
            .with_label_values(&[reason])
            .inc_by(count);
    }

    fn on_correlation_absence_refused(&self, reason: &'static str, count: u64) {
        self.correlation_absence_refused_total
            .with_label_values(&[reason])
            .inc_by(count);
    }

    fn on_correlation_absence_late_negatives(&self, count: u64) {
        self.correlation_absence_late_negatives_total.inc_by(count);
    }

    fn on_correlation_absence_held(&self, count: u64) {
        self.correlation_absence_held_total.inc_by(count);
    }

    fn on_correlation_absence_retracted(&self, count: u64) {
        self.correlation_absence_retracted_total.inc_by(count);
    }

    fn on_correlation_absence_restored(&self, count: u64) {
        self.correlation_absence_restored_total.inc_by(count);
    }

    fn on_correlation_maintenance(&self, kind: &'static str, count: u64) {
        self.correlation_maintenance_total
            .with_label_values(&[kind])
            .inc_by(count);
    }

    fn set_correlation_maintenance_windows(&self, origin: &'static str, count: u64) {
        self.correlation_maintenance_windows
            .with_label_values(&[origin])
            .set(count as i64);
    }

    fn set_correlation_absence_source_lag(&self, source: &str, seconds: f64) {
        self.correlation_absence_source_lag_seconds
            .with_label_values(&[source])
            .set(seconds);
    }

    fn remove_correlation_absence_source_lag(&self, source: &str) {
        let _ = self
            .correlation_absence_source_lag_seconds
            .remove_label_values(&[source]);
    }

    fn set_correlation_reorder_held(&self, count: u64) {
        self.correlation_reorder_held.set(count as i64);
    }

    fn on_correlation_reorder_late(&self, count: u64) {
        self.correlation_reorder_late_total.inc_by(count);
    }

    fn on_correlation_reorder_forced(&self, count: u64) {
        self.correlation_reorder_forced_total.inc_by(count);
    }

    fn on_input_stall(&self, count: u64) {
        self.input_stalls_total.inc_by(count);
    }

    fn set_input_stalled_tenants(&self, count: u64) {
        self.input_stalled_tenants.set(count as i64);
    }

    fn on_alert_retraction_resolution(&self, target: &'static str, count: u64) {
        self.alert_retraction_resolutions_total
            .with_label_values(&[target])
            .inc_by(count);
    }

    fn on_risk_retraction(&self, count: u64) {
        self.risk_retractions_total.inc_by(count);
    }

    fn on_correlation_window_truncated(&self, count: u64) {
        self.correlation_window_truncated_total.inc_by(count);
    }

    fn on_correlation_cap_evictions(&self, count: u64) {
        self.correlation_state_evictions_total.inc_by(count);
    }

    fn on_tenant_quota_eviction(&self, store: &'static str) {
        self.tenant_quota_evictions_total
            .with_label_values(&[store])
            .inc();
    }

    fn on_tenant_match(&self, tenant: &str) {
        self.detection_matches_by_tenant_total
            .with_label_values(&[tenant])
            .inc();
    }

    fn register_ruleset(&self, ruleset: &str) {
        for kind in ["detection", "correlation"] {
            self.ruleset_rules_loaded
                .with_label_values(&[ruleset, kind]);
            self.ruleset_matches_total
                .with_label_values(&[ruleset, kind]);
        }
        self.ruleset_events_skipped_total
            .with_label_values(&[ruleset]);
    }

    fn on_ruleset_match(&self, ruleset: &str, kind: &'static str) {
        self.ruleset_matches_total
            .with_label_values(&[ruleset, kind])
            .inc();
    }

    fn on_ruleset_events_skipped(&self, ruleset: &str, count: u64) {
        self.ruleset_events_skipped_total
            .with_label_values(&[ruleset])
            .inc_by(count);
    }

    fn on_ruleset_rules_loaded(&self, ruleset: &str, detection: usize, correlation: usize) {
        self.ruleset_rules_loaded
            .with_label_values(&[ruleset, "detection"])
            .set(detection as i64);
        self.ruleset_rules_loaded
            .with_label_values(&[ruleset, "correlation"])
            .set(correlation as i64);
    }

    fn on_parse_error(&self) {
        self.events_parse_errors.inc();
    }

    fn on_events_processed(&self, count: u64) {
        self.events_processed.inc_by(count);
    }

    fn on_detection_matches(&self, count: u64) {
        self.detection_matches.inc_by(count);
    }

    fn on_correlation_matches(&self, count: u64) {
        self.correlation_matches.inc_by(count);
    }

    fn on_alert_pipeline_result(&self, action: &str) {
        self.dedup_results_total.with_label_values(&[action]).inc();
    }

    fn set_alert_pipeline_store_entries(&self, count: i64) {
        self.dedup_store_entries.set(count);
    }

    fn on_alert_pipeline_eviction(&self) {
        self.dedup_evictions_total.inc();
    }

    fn on_alert_pipeline_summary_emitted(&self) {
        self.dedup_summaries_emitted_total.inc();
    }

    fn observe_alert_pipeline_duration(&self, seconds: f64) {
        self.alert_pipeline_duration_seconds.observe(seconds);
    }

    fn on_incident_emitted(&self, trigger: &str) {
        self.incidents_emitted_total
            .with_label_values(&[trigger])
            .inc();
        self.incident_results_total.inc();
    }

    fn set_incidents_open(&self, count: i64) {
        self.incidents_open.set(count);
    }

    fn on_alert_pipeline_overmerge(&self, guard: &str) {
        self.incident_overmerge_total
            .with_label_values(&[guard])
            .inc();
    }

    fn on_alert_identity_incomplete(&self, stage: &str) {
        self.alert_identity_incomplete_total
            .with_label_values(&[stage])
            .inc();
    }

    fn on_alert_pipeline_silenced(&self) {
        self.silenced_total.inc();
    }

    fn set_silences_active(&self, count: i64) {
        self.silences_active.set(count);
    }

    fn on_alert_pipeline_inhibited(&self, rule: &str) {
        self.inhibited_total.with_label_values(&[rule]).inc();
    }

    fn set_inhibit_sources_active(&self, count: i64) {
        self.inhibit_sources_active.set(count);
    }

    fn on_inhibit_source_refused(&self, rule: &str) {
        self.inhibit_sources_refused_total
            .with_label_values(&[rule])
            .inc();
    }

    fn on_alert_pipeline_cap_refused(&self, store: &'static str) {
        self.alert_pipeline_cap_refused_total
            .with_label_values(&[store])
            .inc();
    }

    fn on_capture_event_dropped(&self, reason: &str) {
        self.capture_events_dropped_total
            .with_label_values(&[reason])
            .inc();
    }

    fn on_capture_eviction(&self, reason: &str) {
        self.capture_evictions_total
            .with_label_values(&[reason])
            .inc();
    }

    fn set_capture_incidents_open(&self, count: i64) {
        self.capture_incidents_open.set(count);
    }

    fn set_capture_events_held(&self, count: i64) {
        self.capture_events_held.set(count);
    }

    fn set_capture_bytes_held(&self, count: i64) {
        self.capture_bytes_held.set(count);
    }

    fn on_risk_annotation(&self, action: &str) {
        self.risk_annotations_total
            .with_label_values(&[action])
            .inc();
    }

    fn observe_risk_annotation_score(&self, score: f64) {
        self.risk_annotation_score.observe(score);
    }

    fn on_risk_objects(&self, count: u64) {
        self.risk_objects_total.inc_by(count);
    }

    fn observe_risk_layer_duration(&self, seconds: f64) {
        self.risk_layer_duration_seconds.observe(seconds);
    }

    fn on_risk_incident_emitted(&self, trigger: &str) {
        self.risk_incidents_emitted_total
            .with_label_values(&[trigger])
            .inc();
        self.risk_incident_results_total.inc();
    }

    fn set_risk_entities_open(&self, count: i64) {
        self.risk_entities_open.set(count);
    }

    fn set_risk_state_entries(&self, count: i64) {
        self.risk_state_entries.set(count);
    }

    fn on_risk_eviction(&self, reason: &str) {
        self.risk_evictions_total.with_label_values(&[reason]).inc();
    }

    fn observe_processing_latency(&self, seconds: f64) {
        self.processing_latency.observe(seconds);
    }

    fn observe_batch_phase_duration(&self, phase: &str, seconds: f64) {
        self.batch_phase_duration
            .with_label_values(&[phase])
            .observe(seconds);
    }

    fn on_input_queue_depth_change(&self, delta: i64) {
        if delta > 0 {
            self.input_queue_depth.add(delta);
        } else {
            self.input_queue_depth.sub(-delta);
        }
    }

    fn on_back_pressure(&self) {
        self.back_pressure_events.inc();
    }

    fn observe_batch_size(&self, size: u64) {
        self.batch_size_histogram.observe(size as f64);
    }

    fn on_output_queue_depth_change(&self, delta: i64) {
        if delta > 0 {
            self.output_queue_depth.add(delta);
        } else {
            self.output_queue_depth.sub(-delta);
        }
    }

    fn observe_pipeline_latency(&self, seconds: f64) {
        self.pipeline_latency.observe(seconds);
    }

    fn set_correlation_state_entries(&self, count: u64) {
        self.correlation_state_entries.set(count as i64);
    }

    fn on_detection_match_detail(&self, rule_title: &str, level: &str) {
        self.detection_matches_by_rule
            .with_label_values(&[rule_title, level])
            .inc();
    }

    fn on_undecided_detection(&self, rule_title: &str) {
        self.eval_undecided_total
            .with_label_values(&[rule_title])
            .inc();
    }

    fn on_correlation_match_detail(&self, rule_title: &str, level: &str, correlation_type: &str) {
        self.correlation_matches_by_rule
            .with_label_values(&[rule_title, level, correlation_type])
            .inc();
    }

    fn on_enrichment_completed(
        &self,
        enricher_id: &str,
        kind: &str,
        status: &str,
        duration_seconds: f64,
    ) {
        self.enrichment_total
            .with_label_values(&[enricher_id, kind, status])
            .inc();
        self.enrichment_duration_seconds
            .with_label_values(&[enricher_id, kind])
            .observe(duration_seconds);
    }

    fn on_enrichment_short_circuit(&self, enricher_id: &str) {
        self.enrichment_short_circuits_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_circuit(&self, enricher_id: &str, open: bool) {
        self.enrichment_circuit_open
            .with_label_values(&[enricher_id])
            .set(i64::from(open));
        if open {
            self.enrichment_circuit_opens_total
                .with_label_values(&[enricher_id])
                .inc();
        }
    }

    fn on_enrichment_shed(&self, enricher_id: &str) {
        self.enrichment_shed_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_queue_depth_change(&self, delta: i64) {
        if delta > 0 {
            self.enrichment_queue_depth.add(delta);
        } else {
            self.enrichment_queue_depth.sub(-delta);
        }
    }

    fn on_enrichment_http_cache_hit(&self, enricher_id: &str) {
        self.enrichment_http_cache_hits_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_http_cache_miss(&self, enricher_id: &str) {
        self.enrichment_http_cache_misses_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_http_cache_expiration(&self, enricher_id: &str) {
        self.enrichment_http_cache_expirations_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_mmdb_hit(&self, enricher_id: &str) {
        self.enrichment_mmdb_hits_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_mmdb_miss(&self, enricher_id: &str) {
        self.enrichment_mmdb_misses_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_mmdb_reload(&self, database: &str, success: bool) {
        self.enrichment_mmdb_reloads_total
            .with_label_values(&[database, if success { "success" } else { "failure" }])
            .inc();
    }

    fn set_enrichment_mmdb_build_epoch(&self, database: &str, epoch_seconds: u64) {
        self.enrichment_mmdb_build_epoch_seconds
            .with_label_values(&[database])
            .set(epoch_seconds as i64);
    }

    fn register_mmdb_enricher(&self, enricher_id: &str) {
        self.enrichment_mmdb_hits_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
        self.enrichment_mmdb_misses_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
    }

    fn register_mmdb_database(&self, database: &str) {
        for result in ["success", "failure"] {
            self.enrichment_mmdb_reloads_total
                .with_label_values(&[database, result])
                .inc_by(0);
        }
        self.enrichment_mmdb_build_epoch_seconds
            .with_label_values(&[database])
            .set(0);
    }

    fn on_enrichment_dns_cache_hit(&self, enricher_id: &str) {
        self.enrichment_dns_cache_hits_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_dns_cache_miss(&self, enricher_id: &str) {
        self.enrichment_dns_cache_misses_total
            .with_label_values(&[enricher_id])
            .inc();
    }

    fn on_enrichment_dns_query(&self, enricher_id: &str, result: &'static str) {
        self.enrichment_dns_queries_total
            .with_label_values(&[enricher_id, result])
            .inc();
    }

    fn register_dns_enricher(&self, enricher_id: &str) {
        self.enrichment_dns_cache_hits_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
        self.enrichment_dns_cache_misses_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
        for result in ["answer", "no_records", "error"] {
            self.enrichment_dns_queries_total
                .with_label_values(&[enricher_id, result])
                .inc_by(0);
        }
    }

    fn register_enricher(&self, enricher_id: &str, kind: &str) {
        // Pre-create label sets so `# HELP` / `# TYPE` lines for the
        // per-enricher metrics show up on the first /metrics scrape,
        // even before the enricher has fired. `inc_by(0)` and a
        // bare `with_label_values` both materialise the entry; the
        // former is more explicit about the intent.
        for status in [
            "success", "skip", "error", "timeout", "miss", "drop", "skipped", "shed",
        ] {
            self.enrichment_total
                .with_label_values(&[enricher_id, kind, status])
                .inc_by(0);
        }
        // HistogramVec materialises its buckets in `with_label_values`
        // without observing, so this is side-effect-free: the metric
        // appears with all-zero buckets and `_count == 0` until the
        // first `observe(...)` call.
        let _ = self
            .enrichment_duration_seconds
            .with_label_values(&[enricher_id, kind]);
        self.enrichment_short_circuits_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
        self.enrichment_circuit_open
            .with_label_values(&[enricher_id])
            .set(0);
        self.enrichment_circuit_opens_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
        self.enrichment_shed_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
    }

    fn register_http_enricher_cache(&self, enricher_id: &str) {
        self.enrichment_http_cache_hits_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
        self.enrichment_http_cache_misses_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
        self.enrichment_http_cache_expirations_total
            .with_label_values(&[enricher_id])
            .inc_by(0);
    }

    fn register_sink(&self, sink: &str) {
        self.sink_queue_depth.with_label_values(&[sink]).set(0);
        self.sink_retries_total.with_label_values(&[sink]).inc_by(0);
        self.sink_dropped_total.with_label_values(&[sink]).inc_by(0);
        self.sink_delivery_failures_total
            .with_label_values(&[sink])
            .inc_by(0);
        if sink == "otlp" {
            self.sink_otlp_rejected_records_total
                .with_label_values(&[sink])
                .inc_by(0);
        }
    }

    fn on_sink_queue_depth_change(&self, sink: &str, delta: i64) {
        let gauge = self.sink_queue_depth.with_label_values(&[sink]);
        if delta > 0 {
            gauge.add(delta);
        } else {
            gauge.sub(-delta);
        }
    }

    fn on_sink_retry(&self, sink: &str) {
        self.sink_retries_total.with_label_values(&[sink]).inc();
    }

    fn on_sink_dropped(&self, sink: &str) {
        self.sink_dropped_total.with_label_values(&[sink]).inc();
    }

    fn on_sink_delivery_failed(&self, sink: &str) {
        self.sink_delivery_failures_total
            .with_label_values(&[sink])
            .inc();
    }

    fn on_sink_otlp_rejected_records(&self, sink: &str, count: u64) {
        self.sink_otlp_rejected_records_total
            .with_label_values(&[sink])
            .inc_by(count);
    }

    fn register_webhook(&self, webhook_id: &str) {
        for outcome in ["success", "permanent_failure", "rate_limited_wait"] {
            self.webhook_requests_total
                .with_label_values(&[webhook_id, outcome])
                .inc_by(0);
        }
        // Materialise the histogram series so panels render before traffic.
        self.webhook_request_duration_seconds
            .with_label_values(&[webhook_id]);
    }

    fn on_webhook_request(&self, webhook_id: &str, outcome: &'static str, duration_secs: f64) {
        self.webhook_requests_total
            .with_label_values(&[webhook_id, outcome])
            .inc();
        self.webhook_request_duration_seconds
            .with_label_values(&[webhook_id])
            .observe(duration_secs);
    }

    fn on_webhook_rate_limited(&self, webhook_id: &str) {
        self.webhook_requests_total
            .with_label_values(&[webhook_id, "rate_limited_wait"])
            .inc();
    }

    #[cfg(feature = "stix-source")]
    fn register_stix_source(&self, source_id: &str) {
        let _ = self.stix_source_indicators.with_label_values(&[source_id]);
        let _ = self
            .stix_source_objects_total
            .with_label_values(&[source_id]);
        for reason in STIX_SKIP_REASONS {
            let _ = self
                .stix_source_skipped_total
                .with_label_values(&[source_id, reason]);
        }
    }

    #[cfg(feature = "stix-source")]
    fn set_stix_source_indicators(&self, source_id: &str, count: u64) {
        self.stix_source_indicators
            .with_label_values(&[source_id])
            .set(count as i64);
    }

    fn on_watchlist_applied(&self, source_id: &str, delay: std::time::Duration) {
        self.watchlist_refresh_pending
            .with_label_values(&[source_id])
            .set(0);
        self.watchlist_refresh_delay_seconds
            .with_label_values(&[source_id])
            .observe(delay.as_secs_f64());
    }

    #[cfg(feature = "stix-source")]
    fn on_stix_source_objects(&self, source_id: &str, count: u64) {
        self.stix_source_objects_total
            .with_label_values(&[source_id])
            .inc_by(count);
    }

    #[cfg(feature = "stix-source")]
    fn on_stix_source_skipped(&self, source_id: &str, reason: &'static str, count: u64) {
        self.stix_source_skipped_total
            .with_label_values(&[source_id, reason])
            .inc_by(count);
    }
}

/// Error labels a source resolution records.
pub(crate) const SOURCE_ERROR_KINDS: &[&str] = &[
    "Fetch",
    "Parse",
    "Extract",
    "Timeout",
    "ResourceLimit",
    "Panic",
];

/// Every `source_type` label a source may resolve under.
pub(crate) const SOURCE_TYPE_LABELS: &[&str] =
    &["file", "command", "http", "nats", "watchlist", "taxii"];

/// Watchlist change operations.
pub(crate) const WATCHLIST_OPS: &[&str] = &["add", "update", "remove", "expire"];

/// The metric label for a source resolution error.
pub(crate) fn source_error_kind(kind: &rsigma_runtime::SourceErrorKind) -> &'static str {
    match kind {
        rsigma_runtime::SourceErrorKind::Fetch(_) => "Fetch",
        rsigma_runtime::SourceErrorKind::Parse(_) => "Parse",
        rsigma_runtime::SourceErrorKind::Extract(_) => "Extract",
        rsigma_runtime::SourceErrorKind::Timeout => "Timeout",
        rsigma_runtime::SourceErrorKind::ResourceLimit(_) => "ResourceLimit",
        rsigma_runtime::SourceErrorKind::Panic(_) => "Panic",
    }
}

#[cfg(feature = "stix-source")]
const STIX_SKIP_REASONS: &[&str] = &[
    "revoked",
    "expired",
    "not_yet_valid",
    "low_confidence",
    "pattern_type",
    "unsupported_pattern",
    "unmapped_observable",
    "invalid_pattern",
    "over_limit",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_latency_help_names_where_it_stops() {
        let m = Metrics::new();
        m.observe_pipeline_latency(0.001);
        assert!(m.encode().contains(
            "# HELP rsigma_pipeline_latency_seconds Latency from event dequeue to dispatch, \
             before enrichment and sink delivery\n"
        ));
    }

    #[test]
    fn undecided_detections_by_rule_label() {
        let m = Metrics::new();
        m.on_undecided_detection("Known Pair Used");
        m.on_undecided_detection("Known Pair Used");
        assert_eq!(
            m.eval_undecided_total
                .with_label_values(&["Known Pair Used"])
                .get(),
            2
        );
        assert!(
            m.encode()
                .contains("rsigma_eval_undecided_total{rule=\"Known Pair Used\"} 2")
        );
    }

    #[test]
    fn detection_matches_by_rule_labels() {
        let m = Metrics::new();
        m.on_detection_match_detail("Detect Whoami", "medium");
        m.on_detection_match_detail("Detect Whoami", "medium");
        m.on_detection_match_detail("Suspicious Login", "high");

        assert_eq!(
            m.detection_matches_by_rule
                .with_label_values(&["Detect Whoami", "medium"])
                .get(),
            2
        );
        assert_eq!(
            m.detection_matches_by_rule
                .with_label_values(&["Suspicious Login", "high"])
                .get(),
            1
        );
    }

    #[test]
    fn correlation_matches_by_rule_labels() {
        let m = Metrics::new();
        m.on_correlation_match_detail("Brute Force", "high", "event_count");
        m.on_correlation_match_detail("Brute Force", "high", "event_count");
        m.on_correlation_match_detail("Lateral Movement", "critical", "temporal");

        assert_eq!(
            m.correlation_matches_by_rule
                .with_label_values(&["Brute Force", "high", "event_count"])
                .get(),
            2
        );
        assert_eq!(
            m.correlation_matches_by_rule
                .with_label_values(&["Lateral Movement", "critical", "temporal"])
                .get(),
            1
        );
    }

    #[test]
    fn labeled_counters_appear_in_encoded_output() {
        let m = Metrics::new();
        m.on_detection_match_detail("Test Rule", "high");
        m.on_correlation_match_detail("Corr Rule", "medium", "event_count");

        let output = m.encode();
        assert!(output.contains("rsigma_detection_matches_by_rule_total"));
        assert!(output.contains(r#"rule_title="Test Rule""#));
        assert!(output.contains(r#"level="high""#));
        assert!(output.contains("rsigma_correlation_matches_by_rule_total"));
        assert!(output.contains(r#"rule_title="Corr Rule""#));
        assert!(output.contains(r#"correlation_type="event_count""#));
        assert!(output.contains("rsigma_source_reloads_total"));
        assert!(output.contains(r#"result="success""#));
        assert!(output.contains(r#"result="error""#));
    }

    fn source(id: &str) -> rsigma_eval::pipeline::sources::DynamicSource {
        rsigma_eval::pipeline::sources::DynamicSource {
            id: id.to_owned(),
            source_type: rsigma_eval::pipeline::sources::SourceType::File {
                path: std::path::PathBuf::from("feed.json"),
                format: rsigma_eval::pipeline::sources::DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: rsigma_eval::pipeline::sources::RefreshPolicy::Once,
            timeout: None,
            on_error: rsigma_eval::pipeline::sources::ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }
    }

    #[test]
    fn forgetting_a_source_removes_its_series() {
        let m = Metrics::new();
        let feed = source("feed");
        m.source_resolves_total
            .with_label_values(&["feed", "file"])
            .inc();
        m.source_resolve_errors
            .with_label_values(&["feed", "Fetch"])
            .inc();
        m.source_last_resolved.with_label_values(&["feed"]).set(1.0);
        m.watchlist_indicators.with_label_values(&["feed"]).set(2);
        m.watchlist_refresh_pending
            .with_label_values(&["feed"])
            .set(1);
        m.watchlist_refresh_delay_seconds
            .with_label_values(&["feed"])
            .observe(0.1);
        m.watchlist_changes_total
            .with_label_values(&["feed", "add"])
            .inc();
        assert!(m.encode().contains(r#"source_id="feed""#));

        m.forget_source(&feed);
        assert!(!m.encode().contains(r#"source_id="feed""#));
    }

    #[test]
    fn replacing_a_source_keeps_the_series_of_the_new_definition() {
        let m = Metrics::new();
        let old = source("feed");
        let mut new = source("feed");
        new.source_type = rsigma_eval::pipeline::sources::SourceType::Watchlist {
            max_indicators: 10,
            max_value_length: 64,
            default_ttl: None,
        };
        m.source_resolves_total
            .with_label_values(&["feed", "file"])
            .inc();
        m.source_resolves_total
            .with_label_values(&["feed", "watchlist"])
            .inc();
        m.source_last_resolved.with_label_values(&["feed"]).set(1.0);
        m.watchlist_indicators.with_label_values(&["feed"]).set(0);

        m.forget_replaced_source(&old, &new);
        let output = m.encode();
        assert!(!output.contains(r#"source_id="feed",source_type="file""#));
        assert!(output.contains(r#"source_id="feed",source_type="watchlist""#));
        assert!(output.contains(r#"rsigma_source_last_resolved_timestamp{source_id="feed"}"#));
        assert!(output.contains(r#"rsigma_watchlist_indicators{source_id="feed"}"#));

        m.forget_replaced_source(&new, &old);
        assert!(
            !m.encode()
                .contains(r#"rsigma_watchlist_indicators{source_id="feed"}"#)
        );
    }

    #[test]
    fn mmdb_metrics_record_hits_misses_reloads_and_epoch() {
        let m = Metrics::new();
        m.on_enrichment_mmdb_hit("geo");
        m.on_enrichment_mmdb_hit("geo");
        m.on_enrichment_mmdb_miss("geo");
        m.on_enrichment_mmdb_reload("/var/lib/geoip/city.mmdb", true);
        m.on_enrichment_mmdb_reload("/var/lib/geoip/city.mmdb", false);
        m.set_enrichment_mmdb_build_epoch("/var/lib/geoip/city.mmdb", 1_735_689_600);

        assert_eq!(
            m.enrichment_mmdb_hits_total
                .with_label_values(&["geo"])
                .get(),
            2
        );
        assert_eq!(
            m.enrichment_mmdb_misses_total
                .with_label_values(&["geo"])
                .get(),
            1
        );
        assert_eq!(
            m.enrichment_mmdb_reloads_total
                .with_label_values(&["/var/lib/geoip/city.mmdb", "success"])
                .get(),
            1
        );
        assert_eq!(
            m.enrichment_mmdb_reloads_total
                .with_label_values(&["/var/lib/geoip/city.mmdb", "failure"])
                .get(),
            1
        );
        assert_eq!(
            m.enrichment_mmdb_build_epoch_seconds
                .with_label_values(&["/var/lib/geoip/city.mmdb"])
                .get(),
            1_735_689_600
        );
    }

    #[test]
    fn mmdb_label_sets_are_pre_registered_in_encoded_output() {
        let m = Metrics::new();
        m.register_mmdb_enricher("geo");
        m.register_mmdb_database("/var/lib/geoip/city.mmdb");

        let output = m.encode();
        for family in [
            "rsigma_enrichment_mmdb_hits_total",
            "rsigma_enrichment_mmdb_misses_total",
            "rsigma_enrichment_mmdb_reloads_total",
            "rsigma_enrichment_mmdb_build_epoch_seconds",
        ] {
            assert!(output.contains(family), "missing {family}");
        }
        assert!(output.contains(r#"enricher_id="geo""#));
        assert!(output.contains(r#"database="/var/lib/geoip/city.mmdb""#));
        assert!(output.contains(r#"result="success""#));
        assert!(output.contains(r#"result="failure""#));
    }

    #[test]
    fn dns_metrics_record_hits_misses_and_query_results() {
        let m = Metrics::new();
        m.on_enrichment_dns_cache_hit("resolve");
        m.on_enrichment_dns_cache_hit("resolve");
        m.on_enrichment_dns_cache_miss("resolve");
        m.on_enrichment_dns_query("resolve", "answer");
        m.on_enrichment_dns_query("resolve", "no_records");
        m.on_enrichment_dns_query("resolve", "error");

        assert_eq!(
            m.enrichment_dns_cache_hits_total
                .with_label_values(&["resolve"])
                .get(),
            2
        );
        assert_eq!(
            m.enrichment_dns_cache_misses_total
                .with_label_values(&["resolve"])
                .get(),
            1
        );
        for result in ["answer", "no_records", "error"] {
            assert_eq!(
                m.enrichment_dns_queries_total
                    .with_label_values(&["resolve", result])
                    .get(),
                1,
                "missing result {result}"
            );
        }
    }

    #[test]
    fn dns_label_sets_are_pre_registered_in_encoded_output() {
        let m = Metrics::new();
        m.register_dns_enricher("resolve");

        let output = m.encode();
        for family in [
            "rsigma_enrichment_dns_cache_hits_total",
            "rsigma_enrichment_dns_cache_misses_total",
            "rsigma_enrichment_dns_queries_total",
        ] {
            assert!(output.contains(family), "missing {family}");
        }
        assert!(output.contains(r#"enricher_id="resolve""#));
        for result in ["answer", "no_records", "error"] {
            assert!(
                output.contains(&format!(r#"result="{result}""#)),
                "missing result {result}"
            );
        }
    }

    #[test]
    fn absence_metrics_appear_on_the_first_scrape() {
        let m = Metrics::new();
        let output = m.encode();
        for family in [
            "rsigma_correlation_absence_pending",
            "rsigma_correlation_absence_fired_total",
            "rsigma_correlation_absence_cancelled_total",
            "rsigma_correlation_absence_refused_total",
            "rsigma_correlation_absence_evicted_total",
            "rsigma_correlation_absence_late_negatives_total",
            "rsigma_correlation_absence_held_total",
            "rsigma_correlation_absence_retracted_total",
            "rsigma_correlation_absence_restored_total",
            "rsigma_correlation_maintenance_total",
            "rsigma_correlation_maintenance_windows",
            "rsigma_correlation_reorder_held",
            "rsigma_correlation_reorder_late_total",
            "rsigma_correlation_reorder_forced_total",
            "rsigma_input_stalls_total",
            "rsigma_input_stalled_tenants",
            "rsigma_alert_retraction_resolutions_total",
            "rsigma_risk_retractions_total",
        ] {
            assert!(output.contains(family), "missing {family}");
        }
        for label in [
            r#"kind="obligation_dropped""#,
            r#"kind="deadman_extended""#,
            r#"kind="correlation_suppressed""#,
            r#"origin="static""#,
            r#"origin="api""#,
            r#"target="dedup""#,
            r#"target="incident""#,
        ] {
            assert!(output.contains(label), "missing {label}");
        }
        for reason in ["global_cap", "tenant_quota", "group_cap"] {
            assert!(
                output.contains(&format!(r#"reason="{reason}""#)),
                "missing reason {reason}"
            );
        }
    }

    #[test]
    fn batch_phase_durations_are_exported() {
        let m = Metrics::new();
        m.observe_batch_phase_duration("parse", 0.25);
        m.observe_batch_phase_duration("evaluate", 0.75);
        m.observe_batch_phase_duration("result_merge", 0.05);

        let output = m.encode();
        assert!(output.contains(r#"rsigma_batch_phase_duration_seconds_sum{phase="parse"} 0.25"#));
        assert!(
            output.contains(r#"rsigma_batch_phase_duration_seconds_sum{phase="evaluate"} 0.75"#)
        );
        assert!(
            output
                .contains(r#"rsigma_batch_phase_duration_seconds_sum{phase="result_merge"} 0.05"#)
        );
        for phase in ["decode_merge", "observe", "dispatch"] {
            assert!(
                output.contains(&format!(
                    r#"rsigma_batch_phase_duration_seconds_sum{{phase="{phase}"}} 0"#
                )),
                "missing zeroed phase {phase}"
            );
        }
    }
}
