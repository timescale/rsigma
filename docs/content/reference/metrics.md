---
description: "Every Prometheus metric the RSigma daemon exposes on /metrics: evaluation, correlation, sinks, enrichment, sources, OTLP, and TLS families with labels."
---

# Prometheus Metrics

The `engine daemon` exposes Prometheus metrics on `GET /metrics` on the same `--api-addr` as the REST API. The full definition catalogue under `--all-features` (which is how the prebuilt release archives and the GHCR Docker image are built) is {{ rsigma.metrics.names }} metric names: {{ rsigma.metrics.always }} are always registered, and the OTLP ({{ rsigma.metrics.otlp }}), TLS ({{ rsigma.metrics.tls }}), and STIX source ({{ rsigma.metrics.stix }}) families are feature-gated on `daemon-otlp`, `daemon-tls`, and `stix-source` respectively. The runtime exposes the ones that have ever fired in a given process. The five field-observer surfaces always render their `# HELP`/`# TYPE` lines (and stay at zero unless `--observe-fields` was passed); the others follow the lazy-registration pattern documented per section below.

The exact source of truth is the [`daemon/metrics`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-cli/src/daemon/metrics.rs) module.

## Engine core (55 metrics)

These always show up. They cover ingest, matches, queue depth, back-pressure, reloads, and resource usage.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_events_processed_total` | counter | none | Total events processed by the engine. |
| `rsigma_events_parse_errors_total` | counter | none | JSON or log-format parse errors at the source. |
| `rsigma_detection_matches_total` | counter | none | Total detection matches emitted. |
| `rsigma_correlation_matches_total` | counter | none | Total correlation matches emitted. |
| `rsigma_detection_rules_loaded` | gauge | none | Number of detection rules currently loaded. |
| `rsigma_correlation_rules_loaded` | gauge | none | Number of correlation rules currently loaded. |
| `rsigma_rule_parse_errors` | gauge | none | Rule documents that failed to parse and were left out of the currently loaded rule set. A refused reload leaves it unchanged. {{ added "0.26.0" }} |
| `rsigma_runtime_placeholder_budget_exceeded_total` | counter | none | Rule evaluations, one per rule and event, in which a runtime placeholder or `fieldref` comparison of the rule or of one of its filters ran out of `--runtime-placeholder-budget`. It keeps counting across reloads. See [Runtime placeholder budget](modifiers.md#runtime-placeholder-budget). {{ added "0.29.0" }} |
| `rsigma_eval_undecided_total` | counter | `rule` | Detections fired with `"evaluation": "undecided_budget"`, by rule title: the budget left the rule's condition, or a filter's, undecided, so the rule fired rather than staying silent. See [Runtime placeholder budget](modifiers.md#runtime-placeholder-budget). {{ added "0.29.0" }} |
| `rsigma_runtime_placeholder_rules` | gauge | none | Loaded rules that fill `expand` placeholders from event fields at match time, whatever `--runtime-placeholders` is set to. A refused reload leaves it unchanged. {{ added "0.29.0" }} |
| `rsigma_cross_rule_ac_unindexed_fields` | gauge | none | Fields the cross-rule Aho-Corasick prefilter (`--cross-rule-ac`) left without an automaton in the current rule set, because a field had more than 100,000 distinct substring patterns or its automaton failed to build. Rules matching on such a field are always evaluated, so this only means the prefilter is doing less work. Zero without `--cross-rule-ac`. Refreshed on every scrape. {{ added "0.29.0" }} |
| `rsigma_correlation_state_entries` | gauge | none | Active entries in the correlation state. Watch versus the `max_state_entries` cap (default 100000). Pending absence groups (`rsigma_correlation_absence_pending`) are included here but do not count toward that cap. {{ added "0.29.0" }} |
| `rsigma_correlation_state_evictions_total` | counter | none | Correlation windows dropped because the state store hit `max_state_entries`: the stalest entries down to 90% of the cap. Pending absence groups are never dropped. A rising count means correlations can miss matches whose windows were dropped; raise the cap or shorten the windows. {{ added "0.29.0" }} |
| `rsigma_correlation_window_truncated_total` | counter | none | Entries dropped from inside a correlation window because the group reached its per-group entry cap (`max_group_entries` or `rsigma.max_group_entries`): distinct values for `value_count`, seconds with hits for the temporal types, and events otherwise. The aggregate of a truncated group can fall short, and a warning naming the correlation is logged at most once a minute of event time. {{ added "0.29.0" }} |
| `rsigma_correlation_future_events_skipped_total` | counter | none | Events that fed a correlation but were skipped for it because their timestamp was further ahead of the wall clock than `max_future_skew`. A rising count points at a source with a skewed clock or a timezone parsed wrong. {{ added "0.29.0" }} |
| `rsigma_correlation_maintenance_total` | counter | `kind` (`obligation_dropped`, `deadman_extended`, `correlation_suppressed`) | Correlation outcomes changed by a matching maintenance window: `obligation_dropped` for an absence obligation whose interval overlapped a window and was dropped instead of firing, `deadman_extended` for a deadman re-armed to the end of a window plus its timespan, and `correlation_suppressed` for an alert of any other correlation type raised while a window was active. Every series is registered at startup. {{ added "unreleased" }} |
| `rsigma_correlation_maintenance_windows` | gauge | `origin` (`static`, `api`) | Maintenance windows currently loaded: `static` from the `--maintenance` file, `api` from `POST /api/v1/maintenance`. Both series are registered at startup. {{ added "unreleased" }} |
| `rsigma_correlation_reorder_held` | gauge | none | Correlation events held by the reorder buffer across all tenants, which is the quantity `--max-reorder-events` bounds. Zero without `--reorder-window`. {{ added "unreleased" }} |
| `rsigma_correlation_reorder_late_total` | counter | none | Events applied to correlations at once because their timestamp was already behind the tenant's reorder watermark. A rising count means `--reorder-window` is shorter than the disorder in the input. {{ added "unreleased" }} |
| `rsigma_correlation_reorder_forced_total` | counter | none | Held events released before the watermark reached them, or incoming events applied at once, because the reorder buffer was at `--max-reorder-events`. {{ added "unreleased" }} |
| `rsigma_reloads_total` | counter | none | Total reload attempts (file watcher, SIGHUP, `POST /api/v1/reload`). |
| `rsigma_reloads_failed_total` | counter | none | Reload attempts that were refused, for example a compile error, every rule failing to parse, any parse error under `--strict-rules`, or a rule with runtime placeholders under `--runtime-placeholders reject`. The previous rules stay active. {{ added "0.29.0" }} |
| `rsigma_ruleset_rules_loaded` | gauge | `ruleset`, `kind` | Rules loaded per named ruleset, split into detection and correlation counts. Stays absent unless the daemon runs named rulesets. {{ added "0.28.0" }} |
| `rsigma_ruleset_matches_total` | counter | `ruleset`, `kind` | Matches produced per named ruleset, split into detection and correlation. Stays absent unless the daemon runs named rulesets. {{ added "0.28.0" }} |
| `rsigma_ruleset_events_skipped_total` | counter | `ruleset` | Events kept away from a named ruleset by its `when` schema binding. Stays absent unless the daemon runs named rulesets. {{ added "0.28.0" }} |
| `rsigma_tenant_rejected_total` | counter | `channel`, `reason` | Ingest that had no tenant binding or was skipped for lack of one. `channel` is `rest`, `otlp_http`, `otlp_grpc`, or `engine`; `reason` is `no_tenant` or `untenanted_event`. Registered unconditionally. {{ added "0.28.0" }} |
| `rsigma_tenant_quota_evictions_total` | counter | `store` | Entries evicted because a tenant hit its quota. `store` is `correlation_state`, `active_alerts`, `incidents`, or `risk_entities`. {{ added "0.28.0" }} |
| `rsigma_detection_matches_by_tenant_total` | counter | `tenant` | Detection and correlation matches per tenant. Tenants outside `daemon.tenancy.metrics_tenant_allowlist` count under `other`, so the label set stays bounded. Registered unconditionally and never incremented while tenancy is disabled. {{ added "0.28.0" }} |
| `rsigma_api_auth_failures_total` | counter | `reason` (`unauthorized`, `forbidden`) | API requests rejected by [bearer-token authentication](http-api.md#authentication): `unauthorized` is a missing or unrecognized token, `forbidden` a recognized token without the required permission. Each label value surfaces after its first rejection. Stays absent while authentication is disabled. |
| `rsigma_audit_records_total` | counter | none | Control-plane API calls recorded in the [audit trail](http-api-state.md#audit-trail). Stays absent when audit is disabled (no `--state-db`). |
| `rsigma_audit_write_errors_total` | counter | none | Audit trail SQLite insert or optional sink emission failures. |
| `rsigma_audit_evicted_total` | counter | `reason` (`max_age`, `max_entries`) | Audit trail rows removed by retention: `max_age` for rows past the age limit, `max_entries` for rows past their principal's share of the row cap. Both label values are present from the first scrape. {{ added "0.29.0" }} |
| `rsigma_audit_rate_limited_total` | counter | none | Audited API writes refused with `429` by the per-token `daemon.api.audit.rate_limit`. {{ added "0.29.0" }} |
| `rsigma_audit_sink_dropped_total` | counter | none | Audit lines not sent to `daemon.api.audit.sink` because its queue was full. The state database still keeps them. {{ added "0.29.0" }} |
| `rsigma_uptime_seconds` | gauge | none | Daemon uptime in seconds. |
| `rsigma_input_queue_depth` | gauge | none | Events currently buffered in the source→engine channel. Tracked for every input, including the HTTP and OTLP push receivers. |
| `rsigma_output_queue_depth` | gauge | none | Results currently buffered in the engine→sink channel. |
| `rsigma_back_pressure_events_total` | counter | none | Times a source was blocked on a full event channel, for every input including OTLP. {{ added "0.28.0" }} The matching `Input channel full, backpressure applied` warning is logged at most once every 10 seconds with a `suppressed` count. {{ added "0.28.0" }} |
| `rsigma_input_dropped_total` | counter | `source` (`stdin`, `unix`, `nats`), `reason` (`too_long`, `blank`) | Input records a source dropped: a line or NATS message over 1 MiB (`too_long`), or an empty NATS message, which is acked (`blank`). See [Line input](../cli/engine/daemon.md#line-input). Registered unconditionally. {{ added "0.29.0" }} |
| `rsigma_input_invalid_utf8_total` | counter | `source` (`stdin`, `unix`, `nats`, `http`) | Input records that were not valid UTF-8 and were evaluated with the invalid bytes replaced by `U+FFFD`. `http` is `POST /api/v1/events`. Registered unconditionally. {{ added "0.29.0" }} |
| `rsigma_input_duplicate_fields_total` | counter | `format` (`logfmt`, `cef`, `syslog`) | Repeated keys dropped from decoded key-value events, which keep the first value of each key: a logfmt key or CEF extension that appeared before in the line, a CEF extension named after a header field, or a repeated syslog structured-data parameter. Registered unconditionally. {{ added "0.29.0" }} |
| `rsigma_input_source_failed_total` | counter | `source` (`stdin`) | Times an input source stopped on a read error instead of at the end of its input. The daemon then reports not ready and exits `4`. Registered unconditionally. {{ added "0.29.0" }} |
| `rsigma_event_processing_seconds` | histogram | none | Per-event processing latency. |
| `rsigma_batch_phase_duration_seconds` | histogram | `phase` (`parse`, `decode_merge`, `observe`, `evaluate`, `result_merge`, `dispatch`) | Wall-clock duration of each batch-processing phase. `parse` is the parallel format parse; `decode_merge` is the ordered post-parse merge and optional event filter; `observe` covers field/schema observers and decoded taps; `evaluate` is engine detection/correlation; `result_merge` is per-line result assembly and counters; `dispatch` is the daemon's post-batch ack/sink enqueue loop. Compare `_sum` deltas over the same interval to rank serial share without inferring it from throughput. |
| `rsigma_pipeline_latency_seconds` | histogram | none | Latency from event dequeue to dispatch, before enrichment and sink delivery. {{ added "0.28.0" }} |
| `rsigma_batch_size` | histogram | none | Number of events processed per batch. |
| `rsigma_dlq_events_total` | counter | none | Events routed to the dead-letter queue, counted whether or not a `--dlq` sink is configured. |
| `rsigma_dlq_write_failures_total` | counter | none | Dead-letter queue entries the `--dlq` sink failed to write. Each one is a lost event that was already acked. {{ added "0.25.0" }} |
| `rsigma_sink_queue_depth` | gauge | `sink` | Results buffered in each sink's delivery queue. |
| `rsigma_sink_retries_total` | counter | `sink` | Sink delivery retries after a retryable failure. Retries are counted per result: when a whole NATS or OTLP batch fails, each result in it is retried separately, with its own backoff, and counts its own retry. {{ added "0.28.0" }} |
| `rsigma_sink_dropped_total` | counter | `sink` | Results dropped because a lossy sink's queue was full (`?on_full=drop`). Results and incidents outside a sink's scope (its tenant, a webhook's `kind` and `scope`) are never queued, so they never count here. {{ added "0.29.0" }} |
| `rsigma_sink_delivery_failures_total` | counter | `sink` | Sink deliveries that failed for good (retries exhausted or a permanent error) and were routed to the DLQ. A webhook counts each result it parks on its own. {{ added "0.29.0" }} |
| `rsigma_sink_otlp_rejected_records_total` | counter | `sink` (`otlp`) | Log records an OTLP collector accepted the request for but rejected in a partial success. They are not retried. {{ added "0.28.0" }} |
| `rsigma_webhook_requests_total` | counter | `webhook_id`, `outcome` (`success`, `permanent_failure`, `rate_limited_wait`) | Webhook requests by outcome. `rate_limited_wait` counts token-bucket waits and can co-occur with a later `success` or `permanent_failure` on the same attempt. Queue depth, retries, drops, and DLQ routing are read from the shared per-sink series above, keyed by `sink=<webhook id>` (one-to-one with `webhook_id`). |
| `rsigma_webhook_request_duration_seconds` | histogram | `webhook_id` | Per-webhook HTTP request latency. |

## Absence correlations (12 metrics)

Exposed unconditionally. The pending gauge and the `reason` label sets of the refused and evicted counters are pre-registered so they appear on the first scrape; the other counters surface after their first increment. The source lag gauge has one series per tracked source and drops the series of a source no longer tracked. {{ added "unreleased" }} See [Missing events and silent entities](../guide/correlations.md#missing-events-and-silent-entities) and [Late and delayed events](../guide/correlations.md#late-and-delayed-events).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_correlation_absence_pending` | gauge | none | Absence groups with a pending obligation or an armed deadman, which is the quantity `--max-absence-entries` bounds. {{ added "0.29.0" }} |
| `rsigma_correlation_absence_fired_total` | counter | none | Absence obligations and deadmen that fired without cancellation, including alerts that suppression then dropped. Emitted alerts also count in `rsigma_correlation_matches_total` and `rsigma_correlation_matches_by_rule_total`. {{ added "0.29.0" }} |
| `rsigma_correlation_absence_cancelled_total` | counter | none | Absence obligations cancelled by a negated hit. A deadman slide is not a cancellation, and an obligation never opened because of the pre-check is not counted. {{ added "0.29.0" }} |
| `rsigma_correlation_absence_refused_total` | counter | `reason` (`global_cap`, `tenant_quota`, `group_cap`) | Absence hits refused because the global absence cap, a tenant's state quota, or the group's pending cap was reached. {{ added "0.29.0" }} |
| `rsigma_correlation_absence_evicted_total` | counter | `reason` (`global_cap`) | Pending absence groups dropped at the global absence cap to make room for a group whose next deadline is sooner. The group that would fire last goes first. {{ added "0.29.0" }} |
| `rsigma_correlation_absence_late_negatives_total` | counter | none | Negated hits that arrived after their obligation fired, and deadman heartbeats that were late or retracted an alert. A rising count is how to size `rsigma.absence_grace`. {{ added "0.29.0" }} |
| `rsigma_correlation_absence_held_total` | counter | none | Absence obligations that were already overdue on the tenant clock when they opened, because their positive hit arrived late, and were held for up to `rsigma.absence_max_lag` from that moment so their sources can catch up. {{ added "unreleased" }} |
| `rsigma_correlation_absence_retracted_total` | counter | none | Fired absence alerts retracted by a late negated hit or a late deadman heartbeat under `rsigma.absence_retract`. Each retraction is also emitted as a result with `absence.status: retracted`. {{ added "unreleased" }} |
| `rsigma_correlation_absence_restored_total` | counter | none | Absence obligations in a parent correlation restored because the chained child alert that had cancelled them was retracted. {{ added "unreleased" }} |
| `rsigma_correlation_absence_source_lag_seconds` | gauge | `source` (`product/category/service`) | For each source of a negated rule, the largest gap across tenants between the tenant clock and the source's clock, refreshed on the idle tick and at finalize. Sources are tracked only while an absence correlation has a nonzero `rsigma.absence_max_lag`, so the gauge has no series otherwise. A source that keeps lagging holds obligations for up to the max lag. {{ added "unreleased" }} |
| `rsigma_input_stalls_total` | counter | none | Watched tenants that received no input for `--stall-after` and stalled. Each stall counts once and emits one `rsigma-input-stalled` result with `absence.status: stalled`. {{ added "unreleased" }} |
| `rsigma_input_stalled_tenants` | gauge | none | Watched tenants currently stalled. Zero without `--stall-after`. {{ added "unreleased" }} |

## Per-rule labels (2 metrics)

These counters carry labels that identify which rule fired. They surface on `/metrics` only after the first match for that kind.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_detection_matches_by_rule_total` | counter | `rule_title`, `level` | Detection matches per rule. |
| `rsigma_correlation_matches_by_rule_total` | counter | `rule_title`, `level`, `correlation_type` | Correlation matches per rule (`correlation_type` is `event_count`, `value_count`, `temporal`, `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile`, or `value_median`). |

`rule_title` is not guaranteed to be unique in a rule set. If two rules share a title, their counters add together. For collision-free per-rule analytics, scrape `rsigma_detection_matches_total` and join against your detection NDJSON stream by `rule_id` outside Prometheus.

These two families feed the silence and noisy signals of [`rule hygiene`](../cli/rule/hygiene.md) (and the production-volume column of [`rule scorecard`](../cli/rule/scorecard.md)): pass a saved scrape or a live endpoint as `--metrics` and they join per-rule by `rule_title`.

## Dynamic sources (14 metrics)

Exposed when one or more dynamic sources are configured. The labelled counters surface after the first resolve attempt for the relevant source; `source_cache_hits_total` and `source_resolve_seconds` are global (no `source_id` label).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_source_resolves_total` | counter | `source_id`, `source_type` (`file`, `http`, `command`, `nats`, `watchlist`, `taxii`) | Total dynamic source resolution attempts. Counts every attempt, successful or not. |
| `rsigma_source_resolve_errors_total` | counter | `source_id`, `error_kind` (`Fetch`, `Parse`, `Extract`, `Timeout`, `ResourceLimit`, `Panic`) | Failed dynamic source resolutions. `Panic` counts a resolver that panicked; the panic fails only that source. {{ added "0.29.0" }} |
| `rsigma_source_resolve_seconds` | histogram | none | Dynamic source resolution latency. Aggregated across all sources. |
| `rsigma_source_cache_hits_total` | counter | none | Times cached source data was served on resolution failure. Aggregated across all sources. |
| `rsigma_source_last_resolved_timestamp` | gauge | `source_id` | Unix timestamp of the last successful resolution per source. Alert on staleness. |
| `rsigma_source_rebuilds_total` | counter | `result` (`success`, `error`) | Rule rebuilds triggered by a changed pipeline source value. {{ added "0.28.0" }} |
| `rsigma_source_reloads_total` | counter | `result` (`success`, `error`) | Reloads where the declared dynamic sources differed from the running set (`success`) or could not be read or applied (`error`). A reload with unchanged declarations counts nothing. {{ added "unreleased" }} |
| `rsigma_watchlist_indicators` | gauge | `source_id` | Current unexpired indicators in a watchlist. One series per declared watchlist, starting at 0. {{ added "0.28.0" }} |
| `rsigma_watchlist_changes_total` | counter | `source_id`, `op` (`add`, `update`, `remove`, `expire`) | Watchlist indicator changes. {{ added "0.28.0" }} |
| `rsigma_watchlist_refresh_pending` | gauge | `source_id` | 1 while a watchlist change has not reached the source cache that rule rebuilds and `lookup` enrichers read, 0 otherwise. One series per declared watchlist, starting at 0. {{ added "0.29.0" }} |
| `rsigma_watchlist_refresh_delay_seconds` | histogram | `source_id` | Time from a watchlist change to the source cache holding it, measured from the oldest change a refresh applies. {{ added "0.29.0" }} |
| `rsigma_stix_source_indicators` | gauge | `source_id` | Active indicators in a STIX source after lifecycle and the cap. An indicator that emits nothing is not included. Requires `stix-source`. One series per declared STIX source, starting at 0. {{ added "0.28.0" }} |
| `rsigma_stix_source_objects_total` | counter | `source_id` | STIX objects received while resolving a STIX source. Requires `stix-source`. {{ added "0.28.0" }} |
| `rsigma_stix_source_skipped_total` | counter | `source_id`, `reason` (`revoked`, `expired`, `not_yet_valid`, `low_confidence`, `pattern_type`, `unsupported_pattern`, `unmapped_observable`, `invalid_pattern`, `over_limit`) | Indicators or observables left out of a STIX source value on that resolve. An id that stays out is not counted again on later polls. Requires `stix-source`. Each reason is registered at 0. {{ added "0.28.0" }} |

The `error_kind` values come from `rsigma_runtime::sources::SourceErrorKind`. `Fetch` covers HTTP, file, command, NATS connect-or-read, and TAXII poll failures (per-protocol details land in the `error_message` log field, not the label). `ResourceLimit` covers the 10 MiB body cap, 30 s command exec cap, and similar. `Timeout` also covers a TAXII poll that reaches `poll_timeout` without moving its cursor.

## Enrichment (13 metrics)

Exposed when the daemon is built with `daemon` and `--enrichers` is passed. Every `(enricher_id, kind, status)` triple, every HTTP-cache `enricher_id` row, every MMDB hit and miss `enricher_id` row, both MMDB reload `result` values, every DNS cache hit and miss `enricher_id` row, all three DNS query `result` values, and every short-circuit, circuit-breaker, and shed `enricher_id` row are pre-registered at startup, so all seventeen families render with their `# HELP` and `# TYPE` lines and zeroed counters on the first scrape, even before any event has fired. Filtered (kind- or scope-mismatched) enricher calls do not increment any counter, so cardinality stays bounded by the number of configured enrichers.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_enrichment_total` | counter | `enricher_id`, `kind` (`detection`, `correlation`), `status` (`success`, `skip`, `error`, `timeout`, `miss`, `drop`, `skipped`, `shed`) | Per-call outcome counter. `kind` is the enricher's declared kind (the YAML `kind:` field), not a per-result discriminator. A miss (the lookup found no data for its key) reports `miss` when it is skipped or injected as `null`, and `drop` when it drops the result; a miss covered by `default` reports `success`. {{ added "0.28.0" }} `skipped` is a call the enricher's open circuit breaker did not make (`drop` when `on_breaker_open: drop` drops the detection), and `shed` a call that got no free slot in time. {{ added "0.29.0" }} |
| `rsigma_enrichment_duration_seconds` | histogram | `enricher_id`, `kind` | Per-enricher latency. Buckets target both fast `template` calls and slower `http`/`command` invocations. |
| `rsigma_enrichment_queue_depth` | gauge | none | Pending enrichment calls, including calls waiting for one of the `max_concurrent_enrichments` or `max_concurrent_per_enricher` slots (sum across both kinds). Watch this versus `max_concurrent_enrichments`. |
| `rsigma_enrichment_short_circuits_total` | counter | `enricher_id` | Enricher calls skipped because the same request was already in flight (the detection took that call's outcome), timed out or failed to fetch within `failure_cache_ttl`, or the enricher's circuit breaker was open. A rising rate with `status="timeout"` in `rsigma_enrichment_total` points at a dead upstream. {{ added "0.29.0" }} |
| `rsigma_enrichment_circuit_open` | gauge | `enricher_id` | `1` while the enricher's circuit breaker is open and its calls are skipped (`status="skipped"`), `0` when closed. Set when at least 20 of the last 100 calls within `circuit_breaker.window` are in and at least `circuit_breaker.failures` of them, and half of them, are upstream failures or slow successes, as [each enricher type counts them](../guide/enrichers.md#call-health-and-the-breaker-window); cleared by a probe after `circuit_breaker.cooldown` that is neither, which for `dns` is a query for the root zone's `NS` records rather than a detection's call. {{ added "0.29.0" }} |
| `rsigma_enrichment_circuit_opens_total` | counter | `enricher_id` | Times the enricher's circuit breaker opened, including a failed probe that kept it open. {{ added "0.29.0" }} |
| `rsigma_enrichment_shed_total` | counter | `enricher_id` | Detections delivered without the enricher, with `"shed"` for it in `enrichment_status`, because its call got no free slot within `queue_timeout` or the sink could not start enriching the batch in time. A rising rate means the enrichers cannot keep up with the detection rate. {{ added "0.29.0" }} |
| `rsigma_enrichment_http_cache_hits_total` | counter | `enricher_id` | HTTP enricher response-cache hits. Mandatory signal for any rate-limited API recipe. |
| `rsigma_enrichment_http_cache_misses_total` | counter | `enricher_id` | HTTP enricher response-cache misses. |
| `rsigma_enrichment_http_cache_expirations_total` | counter | `enricher_id` | HTTP enricher response-cache entries evicted on expiry. |
| `rsigma_enrichment_mmdb_hits_total` | counter | `enricher_id` | MMDB lookups that found a record and, when `fields` is configured, produced a non-empty projection. |
| `rsigma_enrichment_mmdb_misses_total` | counter | `enricher_id` | MMDB lookups where there was no record for the IP or the projection was empty, whether or not `default` was injected. |
| `rsigma_enrichment_mmdb_reloads_total` | counter | `database`, `result` (`success`, `failure`) | MMDB reload attempts that reopened a changed file (`success`) and failed reopens that kept the old reader (`failure`). An unchanged file is not counted. |
| `rsigma_enrichment_mmdb_build_epoch_seconds` | gauge | `database` | Build epoch from the loaded database's metadata. Alert on `time() - rsigma_enrichment_mmdb_build_epoch_seconds > <max age>`. |
| `rsigma_enrichment_dns_cache_hits_total` | counter | `enricher_id` | DNS queries answered from the response cache, including cached negative answers. |
| `rsigma_enrichment_dns_cache_misses_total` | counter | `enricher_id` | DNS queries that went to a nameserver, including every query when caching is disabled. |
| `rsigma_enrichment_dns_queries_total` | counter | `enricher_id`, `result` (`answer`, `no_records`, `error`) | Upstream DNS query results. `answer` means at least one record of the queried type; `no_records` means NXDOMAIN or NODATA; `error` covers SERVFAIL, refused, I/O, and the resolver's own timeout. |

The `database` label is the `db_path` exactly as configured. Reload and build-epoch metrics are labeled per database rather than per enricher because one database can back several enrichers. Key errors and decode errors are not hits or misses; they appear in `rsigma_enrichment_total{status}`.

DNS counters are per query, not per enrichment call: an `IP` lookup counts two queries. A query cut off by the pipeline's outer enricher timeout never completes, so it is not counted in `queries_total`; it appears in `rsigma_enrichment_total{status="timeout"}`. Key errors send no query and are not counted.

The `kind` label is carried even though `enricher_id` typically already encodes it (`asset_lookup_det` vs `asset_lookup_corr`), so dashboards can compute `sum by (kind)` without depending on a naming convention.

## Alert pipeline (18 metrics)

Exposed when the daemon is built with `daemon`. The fixed label sets on `rsigma_dedup_results_total`, `rsigma_incidents_emitted_total`, `rsigma_incident_overmerge_total`, and `rsigma_alert_identity_incomplete_total`, plus the `rsigma_dedup_store_entries`, `rsigma_incidents_open`, `rsigma_silences_active`, and `rsigma_inhibit_sources_active` gauges, are pre-registered at startup, so they render with their `# HELP` and `# TYPE` lines and zeroed series on the first scrape, even before `--alert-pipeline` is passed or any event fires. The `rsigma_inhibited_total{rule}` series appears once a rule first inhibits. See the [Alert Pipeline](../guide/alert-pipeline.md) guide.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_dedup_results_total` | counter | `action` (`emitted`, `folded`, `repeat`, `resolved`) | Dedup outcomes: first fires emitted, duplicates folded, repeat re-emits, and resolved records. |
| `rsigma_dedup_store_entries` | gauge | none | Active dedup alerts currently tracked. |
| `rsigma_dedup_evictions_total` | counter | none | Active alerts evicted after resolving. |
| `rsigma_alert_pipeline_cap_refused_total` | counter | `store` (`active_alerts`, `incidents`) | Results that passed through without opening a new dedup alert (`dedup.max_active_alerts` full) or a new incident (`group.caps.max_open_incidents` full). They are still delivered, un-deduplicated or without an `incident_id`. Both series are registered at startup. {{ added "0.29.0" }} |
| `rsigma_dedup_summaries_emitted_total` | counter | none | Dedup summary records emitted (repeat re-emits plus resolved records). |
| `rsigma_incidents_open` | gauge | none | Open incidents currently tracked by the grouping stage. |
| `rsigma_incidents_emitted_total` | counter | `trigger` (`group_wait`, `group_interval`, `repeat`, `resolved`) | Incident emissions by trigger. |
| `rsigma_incident_results_total` | counter | none | Total incident records emitted. |
| `rsigma_incident_overmerge_total` | counter | `guard` (`stop_value`, `cardinality_ceiling`) | Entity-graph guard hits that suppressed a join. |
| `rsigma_alert_identity_incomplete_total` | counter | `stage` (`dedup`, `group`, `entity_graph`, `inhibit`, `silence`, `risk`) | Results whose dedup fingerprint, `group_by` key, `entity_graph` entities, inhibition `equal` selectors, silence matchers, or risk-object selectors read the `enrichment.<path>` of an enricher listed in their `enrichment_status`. Such a dedup or group identity also holds the result's content digest, so the result folds only with an identical one; such an entity adds no edge; such an inhibition rule neither inhibits nor is inhibited by the result; such a silence matcher does not match; and such a risk-object selector yields no entity. {{ added "0.29.0" }} |
| `rsigma_silenced_total` | counter | none | Results muted by an active silence. |
| `rsigma_silences_active` | gauge | none | Currently-active silences. |
| `rsigma_inhibited_total` | counter | `rule` | Results muted by an inhibition rule, by rule name. |
| `rsigma_inhibit_sources_active` | gauge | none | Currently-active inhibition sources. |
| `rsigma_inhibit_sources_refused_total` | counter | `rule` | Results that would have opened a new inhibition source but were not tracked because `max_inhibit_sources` or the tenant's `daemon.tenancy.quotas.inhibition_sources` was reached, by rule name. Appears once a source is first refused. {{ added "0.25.0" }} |
| `rsigma_alert_retraction_resolutions_total` | counter | `target` (`dedup`, `incident`) | Dedup alerts (`dedup`) and open incidents (`incident`) resolved because the absence alert they hold was retracted or its input stall resumed. Both series are registered at startup. {{ added "unreleased" }} |
| `rsigma_alert_pipeline_duration_seconds` | histogram | none | Alert-pipeline stage duration in seconds. |
| `rsigma_alert_pipeline_restore_skipped_total` | counter | `kind` (`dedup`, `incident`, `silence`, `inhibit_source`), `reason` (`unreadable`, `over_limit`) | Alert-pipeline snapshot entries left out on restore: `unreadable` for an entry that does not parse, `over_limit` for a silence over the API's size, regex, or count limits. The rest of the snapshot still restores. Every series is registered at startup. {{ added "0.29.0" }} |

## Risk-based alerting (11 metrics)

Exposed when the daemon is built with `daemon`. The fixed label sets on `rsigma_risk_annotations_total`, `rsigma_risk_evictions_total`, and `rsigma_risk_incidents_emitted_total`, plus the `rsigma_risk_entities_open` and `rsigma_risk_state_entries` gauges, are pre-registered at startup, so they render with their `# HELP` and `# TYPE` lines and zeroed series on the first scrape, even before `--risk` is passed or any event fires. See the [Risk-Based Alerting](../guide/risk-based-alerting.md) guide.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_risk_annotations_total` | counter | `action` (`scored`, `no_entity`, `skipped`) | Risk-annotation outcomes: scored with entities, scored with no entity, or skipped (out of scope). |
| `rsigma_risk_annotation_score` | histogram | none | Distribution of the per-detection resolved risk score. |
| `rsigma_risk_objects_total` | counter | none | Risk objects extracted from firing detections. |
| `rsigma_risk_entities_open` | gauge | none | Entities currently tracked by the risk accumulator. |
| `rsigma_risk_state_entries` | gauge | none | Sample contributions currently kept across all entities for embedding in incidents (at most `max_results_per_incident` per entity). |
| `rsigma_risk_evictions_total` | counter | `reason` (`aged`, `cap`) | Entities dropped from the accumulator: `aged` when an entity's whole window elapsed, `cap` when a tracked entity was reclaimed to make room for a new one under `max_open_entities`. The `reason` label and both series are registered at startup. {{ added "0.29.0" }} |
| `rsigma_risk_incidents_emitted_total` | counter | `trigger` (`score`, `tactic_count`, `retracted`) | Risk incidents emitted by trigger. `retracted` {{ added "unreleased" }} counts incidents emitted when a retraction or a resumed input stall drops an entity that had fired back below its thresholds; that series appears after the first one. |
| `rsigma_risk_incident_results_total` | counter | none | Total risk incident records emitted. |
| `rsigma_risk_retractions_total` | counter | none | Risk contributions withdrawn because the alert that added them was retracted or its input stall resumed: each ledger entry subtracted from an entity, or, without the incident accumulator, each negative risk event emitted for a retraction. {{ added "unreleased" }} |
| `rsigma_risk_layer_duration_seconds` | histogram | none | Risk-layer stage duration in seconds. |
| `rsigma_state_restore_skipped_total` | counter | `kind` (`risk_entity`, `risk_sample`, `risk_ledger`) | Risk snapshot entries left out on restore because they do not parse: `risk_entity` for a whole entity, `risk_sample` for one sample contribution of an entity that otherwise restores with its window aggregates, and `risk_ledger` {{ added "unreleased" }} for one absence ledger entry, whose alert can then no longer be subtracted by a retraction. The rest of the snapshot still restores. Every series is registered at startup. {{ added "0.29.0" }} |

## OTLP (4 metrics)

Exposed when the daemon is built with `daemon-otlp` and an OTLP receiver is active. The labelled counters surface after the first request of that kind.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_otlp_requests_total` | counter | `transport` (`http`, `grpc`), `encoding` (`json`, `protobuf`) | OTLP export requests received. Gzip is decompressed before the encoding label is recorded. |
| `rsigma_otlp_log_records_total` | counter | none | Log records ingested via OTLP and forwarded to the engine. |
| `rsigma_otlp_rejected_log_records_total` | counter | `transport` (`http`, `grpc`), `reason` (`too_large`, `over_budget`) | Log records rejected by the [OTLP request limits](../guide/otlp-integration.md#request-limits) and reported to the agent as a partial success: a record whose flattened event passes 1 MiB (`too_large`), or a record past the 64 MiB of events one request may produce (`over_budget`). Registered with the receiver. {{ added "0.29.0" }} |
| `rsigma_otlp_errors_total` | counter | `transport`, `reason` (`unsupported_content_type`, `decompression`, `body_too_large`, `body_read`, `receive_timeout`, `too_many_records`, `too_many_elements`, `decode`, `channel_closed`, `busy`) | OTLP request errors. `too_many_records` is a request with more log records than `--otlp-max-records`, refused before it is decoded or from the decoded request. {{ added "0.29.0" }} `busy` is a request refused with HTTP `503` or gRPC `UNAVAILABLE` because the receive budget, its peer's share of it, a decode slot, the decoded-bytes budget, or one of the 16 request slots stayed taken for 2 seconds. {{ added "0.29.0" }} `receive_timeout` is a body that took longer than 30 seconds to arrive (HTTP `408`, gRPC `DEADLINE_EXCEEDED`), and `too_many_elements` a request with more than 200,000 repeated elements, refused before it is decoded or from the decoded request. See [OTLP request limits](../guide/otlp-integration.md#request-limits). {{ added "0.29.0" }} |

## TLS (4 metrics)

Exposed when the daemon is built with `daemon-tls`. All four metrics render with their `# HELP` and `# TYPE` lines as soon as TLS is configured, even before the first handshake.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_tls_certificate_expiry_seconds` | gauge | none | Seconds until the active TLS server certificate's `not_after`. Signed: negative once expired. Updated at startup and after every successful SIGHUP-triggered reload. |
| `rsigma_tls_active_connections` | gauge | none | Currently active TLS-terminated connections on the API listener. Counts connections whose handshake completed; decrements on connection close. |
| `rsigma_tls_handshake_failures_total` | counter | `reason` (`timeout`, `error`) | TLS handshakes on the API listener that did not complete within `--tls-handshake-timeout` or failed. A burst of `timeout` means clients are connecting without speaking TLS. {{ added "0.29.0" }} |
| `rsigma_tls_handshakes_total` | counter | `kx_group` (`x25519`, `secp256r1`, `secp384r1`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `MLKEM1024`, `other`, `none`) | Completed TLS handshakes on the API listener by negotiated key exchange group. The series for every group the active listener policy advertises is present at `0` from the first scrape. Failed handshakes stay in `rsigma_tls_handshake_failures_total`. {{ added "unreleased" }} |

The share of post-quantum handshakes:

```promql
sum(rate(rsigma_tls_handshakes_total{kx_group=~".*MLKEM.*"}[5m])) / sum(rate(rsigma_tls_handshakes_total[5m]))
```


## Field observability (5 metrics)

Exposed unconditionally; values stay at zero unless the daemon was started with `--observe-fields`. All five refresh on every `/metrics` scrape and after every successful `/api/v1/fields/*` call. See [HTTP API: Field observability](http-api-observability.md#field-observability) for the matching endpoints.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_fields_observed_total` | counter | none | Total events scanned by the opt-in field observer. Advances regardless of whether the event had structured fields. |
| `rsigma_fields_observer_unique_keys` | gauge | none | Distinct field names currently tracked. Saturates at `--observe-fields-max-keys` (default `10000`). |
| `rsigma_fields_observer_overflow_dropped_total` | counter | none | New-key insert attempts dropped because the observer was at capacity. A persistent positive rate signals that `--observe-fields-max-keys` is too low for the deployment. |
| `rsigma_fields_observer_oversized_keys_total` | counter | none | Field paths the observer skipped for being longer than 512 bytes. A nested object whose own path is too long counts once for everything under it. {{ added "0.29.0" }} |
| `rsigma_fields_observer_truncated_events_total` | counter | none | Events whose field walk stopped at the per-event cap of 4,096 paths or 256 KiB of paths before it had seen every field. {{ added "0.29.0" }} |

## Schema observability (4 metrics)

Exposed unconditionally; values stay at zero unless the daemon was started with `--observe-schemas` (or `--discover-schemas`, which implies it). All refresh on every `/metrics` scrape and on every `GET /api/v1/schemas` call. See [HTTP API: Schema observability](http-api-observability.md#schema-observability) for the matching endpoint.

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_events_by_schema_total` | counter | `schema` | Events classified into each recognized schema (`ecs`, `sysmon`, `windows_eventlog`, `cef`, `ocsf`, `generic_json`, or a user-defined name). |
| `rsigma_events_unknown_schema_total` | counter | none | Events that matched no schema signature. A rising rate signals a source whose schema RSigma does not recognize; add a signature with `--schema-config`. |
| `rsigma_events_ambiguous_schema_total` | counter | none | Events where two different-name signatures tied at the winning specificity, so the name tie-break decided routing. Resolve by giving one signature a distinguishing predicate or a higher specificity. |
| `rsigma_unknown_schema_clusters` | gauge | none | Distinct clusters of unrecognized event shapes that schema discovery would propose a signature for. Zero unless the daemon was started with `--discover-schemas`; drives the [`GET /api/v1/schemas/suggestions`](http-api-observability.md#get-apiv1schemassuggestions) endpoint. |

## Logsource-aware evaluation (5 metrics)

Exposed unconditionally; values stay at zero unless the daemon was started with `--logsource-routing`. All refresh on every `/metrics` scrape. See [Logsource-Aware Evaluation](../guide/logsource-routing.md).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_rules_pruned_by_logsource_total` | counter | none | Rules skipped because their product conflicts with the event's logsource, counting both the always-evaluated rules the index's product partitioning omits and the candidate rules the residual check drops during evaluation. The scaling signal: it rises with the conflicting fraction of a mixed-product ruleset. |
| `rsigma_events_without_logsource_total` | counter | none | Events with no extractable logsource, evaluated against every rule (fail-open). A high rate means events are not carrying a logsource tag and no static override or field map is set. |
| `rsigma_events_ambiguous_logsource_total` | counter | none | Events whose winning schema tied at its specificity with a schema implying a different logsource, so they were evaluated without the schema-derived logsource (fail-open). Needs schema routing as well. A steady rate means two signatures need a distinguishing predicate or different specificities. {{ added "0.29.0" }} |
| `rsigma_schema_rules_eligible` | gauge | `schema` | Rules a schema's events evaluate after logsource pruning. Set when both schema routing and logsource routing are active; refreshed on scrape and reload. |
| `rsigma_schema_rules_pruned` | gauge | `schema` | Rules pruned for a schema by its implied logsource. The higher this is relative to eligible, the less of the ruleset that schema exercises. |

## Live event tap (4 metrics)

Exposed unconditionally; values stay at zero unless the tap is enabled (`daemon.tap.enabled: true`) and an operator opens a session. See [HTTP API: Live event tap](http-api-observability.md#live-event-tap) and [`rsigma engine tap`](../cli/engine/tap.md).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_tap_sessions_total` | counter | none | Total tap sessions opened over the daemon's lifetime. |
| `rsigma_tap_active_sessions` | gauge | none | Currently active tap sessions. Bounded by `daemon.tap.max_sessions`. |
| `rsigma_tap_events_streamed_total` | counter | none | Events streamed to tap clients. |
| `rsigma_tap_events_dropped_total` | counter | none | Events dropped from a tap (a full per-session buffer, or an unparseable line in a redacting raw capture). A positive rate means captured fixtures have gaps. |

## Live detection tail (2 metrics)

Exposed unconditionally; values stay at zero unless the tail is enabled (`daemon.tail.enabled: true`) and an operator opens a session. See [HTTP API: Live detection tail](http-api-observability.md#live-detection-tail) and [`rsigma engine tail`](../cli/engine/tail.md).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_tail_active_sessions` | gauge | none | Currently active tail sessions. Bounded by `daemon.tail.max_sessions`. |
| `rsigma_tail_detections_dropped_total` | counter | none | Detections dropped from a tail because a session buffer was full. A positive rate means a tail client could not keep up. |

## Triage feedback loop (5 metrics)

Exposed when the triage feedback loop is enabled (`daemon.dispositions.enabled: true` or `--enable-dispositions`). The ingest counters pre-register their fixed label sets so they render with zeroed series on the first scrape; `rsigma_rule_false_positive_ratio` is absent for a rule until it reaches `daemon.dispositions.min_sample`. See the [Triage Feedback Loop](../guide/triage-feedback.md) guide and [HTTP API: Dispositions](http-api-state.md#dispositions).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_rule_false_positive_ratio` | gauge | `rule_title` | Per-rule false-positive ratio over the rolling window. Absent until the rule reaches `min_sample` dispositions. With tenancy enabled, the ratio sums the rule's dispositions across tenants; per-tenant ratios are in `GET /api/v1/dispositions`. {{ added "0.28.0" }} |
| `rsigma_dispositions_total` | counter | `rule_title`, `verdict` | Analyst dispositions counted, by rule and verdict (`true_positive`, `false_positive`, `benign_true_positive`). |
| `rsigma_disposition_ingest_total` | counter | `source`, `result` | Ingest outcomes by source (`api`, `file`, `http`, `nats`) and result (`accepted`, `duplicate`, `rejected`). |
| `rsigma_disposition_ingest_errors_total` | counter | `reason` | Ingest errors by reason (`parse`, `validation`). `unknown_rule` counts a record whose `rule_id` is not a loaded rule, `rule_cap` one refused at its tenant's `daemon.dispositions.max_rules`, `rule_cap_total` one refused at `daemon.dispositions.max_rules_total`, and `batch_size` a request over 1000 records. {{ added "0.29.0" }} |
| `rsigma_disposition_tracked_rules` | gauge | none | Rules the disposition store counts across all tenants, against `daemon.dispositions.max_rules_total`; each tenant counts at most `daemon.dispositions.max_rules`. {{ added "0.29.0" }} |

## Verdict-driven capture (8 metrics)

{{ added "0.22.0" }}

Exposed when capture is compiled into the daemon. Counters pre-register their fixed label sets so they render with zeroed series on the first scrape. See [Verdict-Driven Corpora](../guide/verdict-to-corpus.md).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_capture_incidents_open` | gauge | none | Incidents currently held in the capture ring. |
| `rsigma_capture_events_held` | gauge | none | Events currently held in the capture ring. |
| `rsigma_capture_bytes_held` | gauge | none | Encoded event bytes currently held in the capture ring. |
| `rsigma_capture_evictions_total` | counter | `reason` | Ring incident evictions (`ring_full`, `ttl`). |
| `rsigma_capture_events_dropped_total` | counter | `reason` | Event drops (`event_too_large`, `incident_event_cap`, `incident_byte_cap`, `global_byte_cap`, `unsupported_result_kind`). |
| `rsigma_capture_spool_jobs_total` | counter | `result` | Disposition-bundle outcomes (`queued`, `written`, `exists`, `miss`, `queue_full`, `io_error`). |
| `rsigma_capture_spool_evictions_total` | counter | `reason` | Completed-bundle evictions from the disk budget (`budget`). |
| `rsigma_capture_spool_bytes` | gauge | none | Bytes of completed bundles in the spool, every tenant's directory included, against `daemon.capture.max_spool_bytes`. {{ added "0.29.0" }} |

## Scrape configuration

Minimum Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: rsigma
    scrape_interval: 15s
    static_configs:
      - targets: ['rsigma.internal:9090']
```

15-30 s intervals are reasonable. The histograms use the default `prometheus` bucket boundaries; alert on the `_bucket{le="..."}` quantiles you care about rather than the average, which becomes meaningless under bimodal latency.

## Useful alerts

```yaml
groups:
  - name: rsigma
    rules:
      # Engine cannot keep up.
      - alert: RsigmaBackPressure
        expr: rate(rsigma_back_pressure_events_total[5m]) > 0
        for: 10m
        labels: {severity: warning}

      # Correlation state above 80% of the default 100000 cap.
      - alert: RsigmaCorrelationStatePressure
        expr: rsigma_correlation_state_entries > 80000
        for: 10m
        labels: {severity: warning}

      # DLQ taking traffic.
      - alert: RsigmaDlqVolume
        expr: rate(rsigma_dlq_events_total[5m]) > 1
        for: 15m
        labels: {severity: warning}

      # Reloads failing means rules are broken on disk.
      - alert: RsigmaReloadsFailing
        expr: rate(rsigma_reloads_failed_total[5m]) > 0
        for: 10m
        labels: {severity: critical}

      # Sustained API auth failures: a misconfigured client or a probe.
      - alert: RsigmaApiAuthFailures
        expr: sum(rate(rsigma_api_auth_failures_total[5m])) > 1
        for: 10m
        labels: {severity: warning}

      # Dynamic source went stale (no successful resolve in 10 minutes).
      - alert: RsigmaSourceStale
        expr: time() - rsigma_source_last_resolved_timestamp > 600
        for: 5m
        labels: {severity: warning}

      # Enricher consistently failing (timeouts or fetch errors).
      - alert: RsigmaEnrichmentFailing
        expr: |
          sum by (enricher_id) (
            rate(rsigma_enrichment_total{status=~"error|timeout"}[5m])
          ) > 1
        for: 10m
        labels: {severity: warning}

      # TLS certificate expires within 14 days.
      - alert: RsigmaTlsCertExpiring
        expr: rsigma_tls_certificate_expiry_seconds < 14 * 86400
        for: 5m
        labels: {severity: warning}

      # TLS certificate has already expired.
      - alert: RsigmaTlsCertExpired
        expr: rsigma_tls_certificate_expiry_seconds < 0
        for: 1m
        labels: {severity: critical}
```

## Histograms: bucket guidance

| Metric | Typical p50 | Typical p99 | Notes |
|--------|-------------|-------------|-------|
| `rsigma_event_processing_seconds` | 1-30 µs | < 1 ms | Per-event evaluation against the loaded rule set. Spikes correlate with reload events. |
| `rsigma_pipeline_latency_seconds` | 1-100 µs | < 5 ms | From event dequeue to dispatch. Enrichment and sink delivery are not included. |
| `rsigma_batch_size` | 128 | 128 | Default `--batch-size 128`. Under light load, batches contain only the events already queued and can be smaller. |

`event_processing_seconds` p99 above 5 ms is usually a sign of misuse (regex-heavy rules without `--cross-rule-ac`, or many `|all` modifiers).

## See also

- [Observability](../guide/observability.md) for the broader observability story, including the `tracing` event targets that complement these metrics.
- [Performance Tuning](../guide/performance-tuning.md) for which metric to watch when sizing `--buffer-size`, `--batch-size`, or correlation `max_state_entries`.
- [Streaming Detection](../guide/streaming-detection.md#http-api) for how the `/metrics` endpoint fits into the broader daemon API.
- [`daemon/metrics` source](https://github.com/timescale/rsigma/blob/main/crates/rsigma-cli/src/daemon/metrics.rs) for the registry implementation.
