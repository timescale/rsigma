/// Abstraction for runtime metrics so the runtime crate does not depend on
/// `prometheus` directly. The CLI (or any other consumer) provides a concrete
/// implementation backed by Prometheus, OpenTelemetry, or whatever it prefers.
pub trait MetricsHook: Send + Sync {
    /// A JSON line failed to parse.
    fn on_parse_error(&self);
    /// `count` events were successfully evaluated.
    fn on_events_processed(&self, count: u64);
    /// `count` detection rule matches were produced.
    fn on_detection_matches(&self, count: u64);
    /// `count` correlation rule matches were produced.
    fn on_correlation_matches(&self, count: u64);
    /// Observe per-event processing latency in seconds.
    fn observe_processing_latency(&self, seconds: f64);
    /// Observe wall-clock time for one named batch-processing phase.
    ///
    /// Known phases today: `parse`, `decode_merge`, `observe`, `evaluate`,
    /// `result_merge`, and (daemon-side) `dispatch`.
    fn observe_batch_phase_duration(&self, _phase: &str, _seconds: f64) {}
    /// The input queue depth changed by `delta` (positive = enqueue, negative = dequeue).
    fn on_input_queue_depth_change(&self, delta: i64);
    /// Back-pressure event: a source tried to send but the channel was full.
    fn on_back_pressure(&self);
    /// A source dropped one input record. `source` is `stdin`, `unix`, or
    /// `nats`; `reason` is `too_long` (over the per-record cap) or `blank` (an
    /// empty NATS message, acked and skipped).
    fn on_input_dropped(&self, _source: &'static str, _reason: &'static str) {}
    /// A source read one input record that was not valid UTF-8 and passed it
    /// on with each invalid sequence replaced by U+FFFD. `source` is `stdin`,
    /// `unix`, `nats`, or `http` (`POST /api/v1/events`).
    fn on_input_invalid_utf8(&self, _source: &'static str) {}
    /// A decoded event repeated a key `count` times past its first
    /// occurrence, and the repeats were dropped. `format` is `logfmt`, `cef`,
    /// or `syslog`.
    fn on_input_duplicate_fields(&self, _format: &'static str, _count: u64) {}
    /// A source stopped on an error instead of at the end of its input.
    fn on_input_source_failed(&self, _source: &'static str) {}
    /// Observe the batch size used for a single engine lock acquisition.
    fn observe_batch_size(&self, size: u64);
    /// The output queue depth changed by `delta`.
    fn on_output_queue_depth_change(&self, delta: i64);
    /// Observe end-to-end pipeline latency (dequeue → sink) in seconds.
    fn observe_pipeline_latency(&self, seconds: f64);
    /// Report current correlation state entry count.
    fn set_correlation_state_entries(&self, count: u64);

    /// A single detection rule matched. Labels enable per-rule Prometheus counters.
    fn on_detection_match_detail(&self, _rule_title: &str, _level: &str) {}
    /// A detection fired with
    /// [`Evaluation::UndecidedBudget`](rsigma_eval::Evaluation::UndecidedBudget):
    /// the step budget left its rule or one of its filters undecided.
    fn on_undecided_detection(&self, _rule_title: &str) {}
    /// A single correlation rule matched. Labels enable per-rule Prometheus counters.
    fn on_correlation_match_detail(
        &self,
        _rule_title: &str,
        _level: &str,
        _correlation_type: &str,
    ) {
    }

    /// One enrichment call completed (success, skip, error, timeout, drop).
    /// `kind` is the enricher's declared kind (`detection` / `correlation`).
    /// `status` is one of `success`, `skip`, `error`, `timeout`, `miss`,
    /// `drop`, `skipped`, or `shed`. A miss
    /// ([`EnrichErrorKind::Miss`](crate::EnrichErrorKind::Miss)) that is
    /// skipped or injected as `null` reports `miss`. `skipped` is a call an
    /// open circuit breaker did not make, and `shed` one that got no free
    /// permit within the queue timeout.
    fn on_enrichment_completed(
        &self,
        _enricher_id: &str,
        _kind: &str,
        _status: &str,
        _duration_seconds: f64,
    ) {
    }
    /// The enrichment queue depth changed (positive = a result entered the
    /// pipeline, negative = a result completed). Sum across both kinds.
    fn on_enrichment_queue_depth_change(&self, _delta: i64) {}
    /// An enricher was not called for a result because the same request was
    /// already in flight (the result took that call's outcome) or timed out
    /// or failed to fetch within the failure cache TTL. The result still
    /// reports its usual `on_enrichment_completed` status.
    fn on_enrichment_short_circuit(&self, _enricher_id: &str) {}
    /// An enricher's circuit breaker opened (`open`) after repeated upstream
    /// failures or slow calls, or a failed probe kept it open, or a healthy
    /// probe closed it (`!open`).
    fn on_enrichment_circuit(&self, _enricher_id: &str, _open: bool) {}
    /// A result was delivered without calling an enricher because no permit
    /// came free within the queue timeout, or the daemon's sink could not
    /// start enriching its batch in time.
    fn on_enrichment_shed(&self, _enricher_id: &str) {}
    /// HTTP enrichment cache lookup hit a live entry.
    fn on_enrichment_http_cache_hit(&self, _enricher_id: &str) {}
    /// HTTP enrichment cache lookup missed (no entry).
    fn on_enrichment_http_cache_miss(&self, _enricher_id: &str) {}
    /// HTTP enrichment cache lookup found an expired entry and evicted it.
    fn on_enrichment_http_cache_expiration(&self, _enricher_id: &str) {}

    /// An MMDB enrichment lookup found a record and, when a field projection
    /// was configured, produced a non-empty object.
    fn on_enrichment_mmdb_hit(&self, _enricher_id: &str) {}
    /// An MMDB enrichment lookup had no record for the IP, or its field
    /// projection was empty. Counted whether or not a `default` was injected.
    fn on_enrichment_mmdb_miss(&self, _enricher_id: &str) {}
    /// An MMDB database reload attempt finished. `success` is false when the
    /// old reader was kept because the file was missing, partial, or corrupt.
    fn on_enrichment_mmdb_reload(&self, _database: &str, _success: bool) {}
    /// Set the build epoch of the currently loaded MMDB database, so operators
    /// can alert on staleness.
    fn set_enrichment_mmdb_build_epoch(&self, _database: &str, _epoch_seconds: u64) {}
    /// Pre-register an MMDB enricher's hit and miss label sets so those
    /// counters appear on `/metrics` from startup.
    fn register_mmdb_enricher(&self, _enricher_id: &str) {}
    /// Pre-register an MMDB database's reload counter label sets and its
    /// build-epoch gauge so they appear on `/metrics` from startup.
    fn register_mmdb_database(&self, _database: &str) {}

    /// A DNS enrichment query was answered from the response cache, including
    /// cached negative answers.
    fn on_enrichment_dns_cache_hit(&self, _enricher_id: &str) {}
    /// A DNS enrichment query went to a nameserver, including every query when
    /// caching is disabled.
    fn on_enrichment_dns_cache_miss(&self, _enricher_id: &str) {}
    /// A DNS enrichment query completed with `result`, one of `answer` (at
    /// least one record of the queried type), `no_records` (NXDOMAIN or
    /// NODATA), or `error` (SERVFAIL, refused, I/O, or a resolver timeout).
    fn on_enrichment_dns_query(&self, _enricher_id: &str, _result: &'static str) {}
    /// Pre-register a DNS enricher's cache hit and miss label sets and all
    /// three `result` values so the counters appear on `/metrics` from
    /// startup.
    fn register_dns_enricher(&self, _enricher_id: &str) {}

    /// Pre-register a ruleset's `kind`-labeled families and skipped counter.
    fn register_ruleset(&self, _ruleset: &str) {}
    /// A result was produced by `ruleset`; `kind` is `detection` or
    /// `correlation`.
    fn on_ruleset_match(&self, _ruleset: &str, _kind: &'static str) {}
    /// `count` events were kept away from `ruleset` by a `when` binding.
    fn on_ruleset_events_skipped(&self, _ruleset: &str, _count: u64) {}
    /// Report the loaded rule counts for `ruleset`.
    fn on_ruleset_rules_loaded(&self, _ruleset: &str, _detection: usize, _correlation: usize) {}

    /// Pre-register an enricher's `enricher_id` + `kind` label set so
    /// `rsigma_enrichment_total{...}` and
    /// `rsigma_enrichment_duration_seconds{...}` are emitted with their
    /// `# HELP` and `# TYPE` lines from the very first `/metrics`
    /// scrape, even before the enricher has run. Called once per
    /// configured enricher at pipeline construction.
    fn register_enricher(&self, _enricher_id: &str, _kind: &str) {}

    /// Pre-register the STIX source gauge and skip-reason counters for `source_id`.
    fn register_stix_source(&self, _source_id: &str) {}
    /// Set the number of active indicators for `source_id`.
    fn set_stix_source_indicators(&self, _source_id: &str, _count: u64) {}
    /// Count STIX objects received while resolving `source_id`.
    fn on_stix_source_objects(&self, _source_id: &str, _count: u64) {}
    /// Every change to watchlist `source_id` reached the source cache,
    /// `delay` after the oldest of them was made.
    fn on_watchlist_applied(&self, _source_id: &str, _delay: std::time::Duration) {}
    /// Count indicators or observables skipped for `reason`.
    ///
    /// `reason` is one of `revoked`, `expired`, `not_yet_valid`, `low_confidence`,
    /// `pattern_type`, `unsupported_pattern`, `unmapped_observable`, `invalid_pattern`,
    /// or `over_limit`.
    fn on_stix_source_skipped(&self, _source_id: &str, _reason: &'static str, _count: u64) {}
    /// Pre-register the three HTTP-cache counter label sets for an
    /// `HttpEnricher` instance so the cache counters are visible on
    /// `/metrics` from startup, even before any cache event fires.
    fn register_http_enricher_cache(&self, _enricher_id: &str) {}

    /// Pre-register a sink's `sink` label so its delivery metrics appear on
    /// `/metrics` from startup, before the first event flows. `sink` is the
    /// sink's kind label (`stdout` / `file` / `nats` / ...).
    fn register_sink(&self, _sink: &str) {}
    /// A sink's bounded delivery queue changed by `delta` (positive = enqueue,
    /// negative = dequeue into the worker).
    fn on_sink_queue_depth_change(&self, _sink: &str, _delta: i64) {}
    /// A sink retried a delivery after a retryable failure.
    fn on_sink_retry(&self, _sink: &str) {}
    /// A result was dropped because a lossy sink's queue was full
    /// (`on_full=drop`). Results outside the sink's scope are never queued,
    /// so they are never counted here.
    fn on_sink_dropped(&self, _sink: &str) {}
    /// A sink delivery failed for good (retries exhausted or a permanent
    /// error) and was routed to the DLQ. A webhook counts each result it
    /// parks on its own.
    fn on_sink_delivery_failed(&self, _sink: &str) {}
    /// An OTLP collector accepted an export but rejected `count` of its log
    /// records in a partial success. Rejected records are not retried.
    fn on_sink_otlp_rejected_records(&self, _sink: &str, _count: u64) {}

    /// Pre-register a webhook's `webhook_id` label so its request metrics
    /// appear on `/metrics` from the first scrape, before any traffic.
    fn register_webhook(&self, _webhook_id: &str) {}
    /// A webhook request completed with `outcome` (`success` or
    /// `permanent_failure`), taking `duration_secs`. Retryable failures are
    /// covered by the shared `on_sink_retry` / `on_sink_delivery_failed`.
    fn on_webhook_request(&self, _webhook_id: &str, _outcome: &'static str, _duration_secs: f64) {}
    /// A webhook had to wait for its rate-limiter token bucket to refill.
    fn on_webhook_rate_limited(&self, _webhook_id: &str) {}

    /// An alert-pipeline dedup outcome. `action` is one of `emitted` /
    /// `folded` / `repeat` / `resolved`.
    fn on_alert_pipeline_result(&self, _action: &str) {}
    /// Report the current number of active dedup alerts in the store.
    fn set_alert_pipeline_store_entries(&self, _count: i64) {}
    /// An active alert was evicted (resolved out of the store).
    fn on_alert_pipeline_eviction(&self) {}
    /// A dedup summary record (a `repeat` re-emit or a `resolved` record) was
    /// emitted.
    fn on_alert_pipeline_summary_emitted(&self) {}
    /// Observe the alert-pipeline stage duration in seconds.
    fn observe_alert_pipeline_duration(&self, _seconds: f64) {}

    /// An incident was emitted. `trigger` is one of `group_wait` /
    /// `group_interval` / `repeat` / `resolved`.
    fn on_incident_emitted(&self, _trigger: &str) {}
    /// Report the current number of open incidents.
    fn set_incidents_open(&self, _count: i64) {}
    /// An entity-graph guard suppressed a join. `guard` is `stop_value` or
    /// `cardinality_ceiling`.
    fn on_alert_pipeline_overmerge(&self, _guard: &str) {}
    /// A result's selector read an enrichment field whose enricher was
    /// skipped or shed for it. `stage` is `dedup`, `group`, `entity_graph`,
    /// `inhibit`, `silence`, or `risk`.
    fn on_alert_identity_incomplete(&self, _stage: &str) {}

    /// A result was muted by an active silence.
    fn on_alert_pipeline_silenced(&self) {}
    /// Report the current number of active silences.
    fn set_silences_active(&self, _count: i64) {}
    /// A result was muted by an inhibition rule. `rule` is the rule name.
    fn on_alert_pipeline_inhibited(&self, _rule: &str) {}
    /// Report the current number of active inhibition sources.
    fn set_inhibit_sources_active(&self, _count: i64) {}
    /// A result that would have opened a new inhibition source for `rule` was
    /// not tracked because `max_inhibit_sources` was reached.
    fn on_inhibit_source_refused(&self, _rule: &str) {}

    /// A risk-annotation outcome. `action` is one of `scored` / `no_entity` /
    /// `skipped` (out of scope).
    fn on_risk_annotation(&self, _action: &str) {}
    /// Observe the per-detection resolved risk score.
    fn observe_risk_annotation_score(&self, _score: f64) {}
    /// `count` risk objects were extracted from one detection.
    fn on_risk_objects(&self, _count: u64) {}
    /// Observe the risk-layer stage duration in seconds.
    fn observe_risk_layer_duration(&self, _seconds: f64) {}
    /// A risk incident was emitted. `trigger` is `score` or `tactic_count`.
    fn on_risk_incident_emitted(&self, _trigger: &str) {}
    /// Report the current number of tracked entities.
    fn set_risk_entities_open(&self, _count: i64) {}
    /// Report the current number of retained contributions across all entities.
    fn set_risk_state_entries(&self, _count: i64) {}
    /// An entity left the risk accumulator. `reason` is `aged` (its whole
    /// window elapsed) or `cap` (reclaimed to make room under
    /// `max_open_entities`).
    fn on_risk_eviction(&self, _reason: &str) {}

    /// A captured event was dropped. `reason` is one of `event_too_large`,
    /// `incident_event_cap`, `incident_byte_cap`, `global_byte_cap`, or
    /// `unsupported_result_kind`.
    fn on_capture_event_dropped(&self, _reason: &str) {}
    /// Entries were evicted because a tenant hit its quota. `store` is one of
    /// `correlation_state`, `active_alerts`, `incidents`, or `risk_entities`.
    fn on_tenant_quota_eviction(&self, _store: &'static str) {}
    /// Ingest was rejected because it had no tenant binding or because the
    /// engine skipped an untenanted event. `channel` is `rest`, `otlp_http`,
    /// `otlp_grpc`, or `engine`; `reason` is `no_tenant` or `untenanted_event`.
    fn on_tenant_rejected(&self, _channel: &'static str, _reason: &'static str) {}
    /// `count` correlation windows were dropped because the state store hit
    /// `max_state_entries`.
    fn on_correlation_cap_evictions(&self, _count: u64) {}
    /// `count` in-window correlation entries were dropped because a group
    /// reached its per-group entry cap (`max_group_entries`).
    fn on_correlation_window_truncated(&self, _count: u64) {}
    /// A result could not open a new entry because a global alert-pipeline
    /// cap was full, and passed through without one. `store` is
    /// `active_alerts` (`dedup.max_active_alerts`) or `incidents`
    /// (`group.caps.max_open_incidents`).
    fn on_alert_pipeline_cap_refused(&self, _store: &'static str) {}
    /// `count` events were skipped for correlation because their timestamp
    /// was further ahead of the wall clock than `max_future_skew`.
    fn on_correlation_future_skipped(&self, _count: u64) {}
    /// Report the current number of absence groups with a pending obligation or
    /// an armed deadman.
    fn set_correlation_absence_pending(&self, _count: u64) {}
    /// `count` absence obligations or deadmen fired without cancellation,
    /// including alerts that suppression then dropped.
    fn on_correlation_absence_fired(&self, _count: u64) {}
    /// `count` absence obligations were cancelled by a negated hit.
    fn on_correlation_absence_cancelled(&self, _count: u64) {}
    /// `count` absence hits were refused. `reason` is `global_cap`,
    /// `tenant_quota`, or `group_cap`.
    fn on_correlation_absence_refused(&self, _reason: &'static str, _count: u64) {}
    /// `count` pending absence groups were dropped to make room for a group
    /// that fires sooner. `reason` is `global_cap`.
    fn on_correlation_absence_evicted(&self, _reason: &'static str, _count: u64) {}
    /// `count` negated hits arrived after their obligation fired, or late
    /// deadman heartbeats arrived.
    fn on_correlation_absence_late_negatives(&self, _count: u64) {}
    /// `count` overdue absence obligations were held for their sources to
    /// catch up.
    fn on_correlation_absence_held(&self, _count: u64) {}
    /// `count` absence alerts were retracted by a late negated hit.
    fn on_correlation_absence_retracted(&self, _count: u64) {}
    /// `count` absence obligations were restored after a parent's chained child
    /// retracted.
    fn on_correlation_absence_restored(&self, _count: u64) {}
    /// `count` maintenance outcomes. `kind` is `obligation_dropped`,
    /// `deadman_extended`, or `correlation_suppressed`.
    fn on_correlation_maintenance(&self, _kind: &'static str, _count: u64) {}
    /// Report the loaded maintenance window count for `origin` (`static` or
    /// `api`).
    fn set_correlation_maintenance_windows(&self, _origin: &'static str, _count: u64) {}
    /// Report the largest `tenant clock - source clock` for `source`, labeled
    /// `product/category/service`.
    fn set_correlation_absence_source_lag(&self, _source: &str, _seconds: f64) {}
    /// Drop the source lag for a `source` no longer tracked.
    fn remove_correlation_absence_source_lag(&self, _source: &str) {}
    /// Report the number of correlation events held for reordering.
    fn set_correlation_reorder_held(&self, _count: u64) {}
    /// `count` events were behind the reorder watermark and applied at once.
    fn on_correlation_reorder_late(&self, _count: u64) {}
    /// `count` held events were released early at the reorder cap.
    fn on_correlation_reorder_forced(&self, _count: u64) {}
    /// `count` watched tenants stalled.
    fn on_input_stall(&self, _count: u64) {}
    /// Report the number of currently stalled watched tenants.
    fn set_input_stalled_tenants(&self, _count: u64) {}
    /// `count` alerts were resolved by a retraction or resume. `target` is
    /// `dedup` or `incident`.
    fn on_alert_retraction_resolution(&self, _target: &'static str, _count: u64) {}
    /// `count` risk contributions were subtracted by a retraction.
    fn on_risk_retraction(&self, _count: u64) {}
    /// `tenant` produced a detection or correlation match. Tenants outside the
    /// operator allowlist arrive as `other`.
    fn on_tenant_match(&self, _tenant: &str) {}
    /// A ring incident was evicted. `reason` is `ring_full` or `ttl`.
    fn on_capture_eviction(&self, _reason: &str) {}
    /// Report the current number of incidents held in the capture ring.
    fn set_capture_incidents_open(&self, _count: i64) {}
    /// Report the current number of events held in the capture ring.
    fn set_capture_events_held(&self, _count: i64) {}
    /// Report the current encoded-byte occupancy of the capture ring.
    fn set_capture_bytes_held(&self, _count: i64) {}
}

/// No-op implementation for use when metrics are disabled (e.g., `rsigma run`).
pub struct NoopMetrics;

impl MetricsHook for NoopMetrics {
    fn on_parse_error(&self) {}
    fn on_events_processed(&self, _count: u64) {}
    fn on_detection_matches(&self, _count: u64) {}
    fn on_correlation_matches(&self, _count: u64) {}
    fn observe_processing_latency(&self, _seconds: f64) {}
    fn on_input_queue_depth_change(&self, _delta: i64) {}
    fn on_back_pressure(&self) {}
    fn observe_batch_size(&self, _size: u64) {}
    fn on_output_queue_depth_change(&self, _delta: i64) {}
    fn observe_pipeline_latency(&self, _seconds: f64) {}
    fn set_correlation_state_entries(&self, _count: u64) {}
}

/// Counts [`MetricsHook::on_alert_identity_incomplete`] calls by stage.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct IncompleteIdentities(std::sync::Mutex<std::collections::HashMap<String, u64>>);

#[cfg(test)]
impl IncompleteIdentities {
    pub(crate) fn count(&self, stage: &str) -> u64 {
        self.0.lock().unwrap().get(stage).copied().unwrap_or(0)
    }
}

#[cfg(test)]
impl MetricsHook for IncompleteIdentities {
    fn on_parse_error(&self) {}
    fn on_events_processed(&self, _count: u64) {}
    fn on_detection_matches(&self, _count: u64) {}
    fn on_correlation_matches(&self, _count: u64) {}
    fn observe_processing_latency(&self, _seconds: f64) {}
    fn on_input_queue_depth_change(&self, _delta: i64) {}
    fn on_back_pressure(&self) {}
    fn observe_batch_size(&self, _size: u64) {}
    fn on_output_queue_depth_change(&self, _delta: i64) {}
    fn observe_pipeline_latency(&self, _seconds: f64) {}
    fn set_correlation_state_entries(&self, _count: u64) {}
    fn on_alert_identity_incomplete(&self, stage: &str) {
        *self.0.lock().unwrap().entry(stage.to_string()).or_default() += 1;
    }
}
