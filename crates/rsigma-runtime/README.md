# rsigma-runtime

Streaming runtime for [rsigma](https://github.com/timescale/rsigma), input format adapters, batch log processing, hot-reload, dynamic source resolution, and pluggable metrics.

## Features

- **Input adapters**: JSON/NDJSON, syslog (RFC 3164/5424), logfmt, CEF, EVTX (Windows Event Log), plain text, and auto-detect. Line-oriented adapters parse raw log lines into typed events implementing the `rsigma_eval::Event` trait. `EvtxFileReader` decodes `.evtx` chunks in parallel and yields `serde_json::Value` records and errors in file order. To set the worker count, call `rsigma_runtime::init_detection_pool` or `rsigma_eval::init_detection_pool` before opening the reader. Both configure the same global Rayon pool.
- **`LogProcessor`**: ordered batch evaluation pipeline with parallel input parsing, atomic engine swap via `ArcSwap`, `MetricsHook` for pluggable metrics, and `EventFilter` for JSON payload extraction (it takes the parsed line by value, so payloads move out without a clone). `process_batch_with_format_detailed` returns a `BatchProcessOutcome` whose `parse_error_indices` lets adapters route malformed lines without parsing them twice. Batches too cheap to be worth waking the Rayon pool are parsed and evaluated on the calling thread; `init_detection_pool` sizes the pool and `detection_threads` reports its size. `process_batch_with_format_detailed_for_tenants` takes a parallel tenant slice and stamps each result; `set_tenant_allowlist` bounds the tenant metric labels. `set_stall_after` watches tenants for input: a watched tenant that goes quiet for the limit gets one `stalled` absence result (rule id `rsigma-input-stalled`) and, when its input resumes, a `resumed` one, and `stalls` and `restore_stalls` carry open stalls across a restart as `StallRecord`s. `set_static_maintenance_windows`, `stage_static_maintenance_windows`, `add_maintenance_window` (with an admission check that runs under the insert lock), and `remove_maintenance_window` manage correlation maintenance windows, and the `maintenance` module parses the maintenance file and API requests.
- **`RuntimeEngine`**: wraps `Engine` and `CorrelationEngine` with rule loading, reload, and correlation state management. `set_include_event` (also on `LogProcessor`) turns event retention on or off on a running engine, and rule reloads keep the value. It forwards the absence, late-input (`source_clocks`, `watermark`, `reorder_held`, `take_correlation_counters`), and maintenance-window API on every engine variant.
- **Dynamic source resolution**: `SourceResolver` trait with `DefaultSourceResolver` implementation fetching data from files, commands, HTTP APIs, and NATS subjects (with the authentication and TLS settings given to `with_nats_config`), plus `type: watchlist` sets pushed by the caller. With `stix-source`, `type: taxii` polls a TAXII 2.1 collection and `format: stix` reads a bundle. Includes template expansion, extraction (jq/JSONPath/CEL), caching with TTL, and scheduled refresh. `SourceFetch::CacheFirst` rebuilds rules from cached values.
- **`DaemonSourceRegistry`**: unified registry of every dynamic source the daemon resolves, loaded from external `--source` files with collision-error semantics. (Pipeline files can no longer declare `sources:` inline; that form was removed in v0.19.0.) Used by the daemon to manage all dynamic sources from a single point. A reload can replace the registry: `SourceDiff::between` reports added, removed, and changed IDs, `RefreshScheduler::control` reconfigures a running scheduler, and `LogProcessor::rebuild_with_sources` rebuilds the rules against the new set with pinned values.
- **I/O**: `EventSource` trait (stdin, HTTP, NATS, Unix domain socket) and `Sink` enum (stdout, file, NATS, OTLP, webhook, Unix domain socket) with fan-out support and a shared async delivery layer (per-sink queues that take only what each sink's `DeliveryScope` admits, one batched first attempt per drained batch, bounded retry/backoff, DLQ routing of only the results a sink did not deliver, and `DeadLetters` for a sink that parks one result and goes on). Each line-oriented sink carries a `SinkFormat` (`Ndjson` by default, `Ocsf` for OCSF Detection Finding output). The `unix://` source and sink are gated behind the `uds` feature and `#[cfg(unix)]`. Stdin and Unix socket sources cut lines with `LineFramer`, which drops a line over `MAX_LINE_BYTES` (1 MiB) as it arrives and replaces bytes that are not valid UTF-8, so only an I/O error or the end of input stops them; `NatsSource` acks empty messages and terminates over-long ones so they never stall the consumer. Dropped records, records that are not valid UTF-8, and a stdin read error are reported through `MetricsHook`.
- **Embedded I/O**: `EmbeddedSource` reads events an in-process host pushes over a bounded `tokio::sync::mpsc` channel (`EmbeddedEvent { data, event_id }`, split into lines and parsed with the configured input format), and `EmbeddedSink` (`Sink::Embedded`) sends each result as the bytes the stdout sink would write, without the trailing newline, into a bounded channel through the shared delivery layer. `rsigma::embed` builds the embedded daemon from them.
- **OCSF findings**: the `ocsf` module serializes detections, correlations, incidents, and risk incidents as OCSF Detection Finding (class 2004) JSON, selected per sink with `?format=ocsf`. Incidents can instead be emitted as Incident Findings (class 2005, `ocsf_incident_class=2005`) whose `finding_info_list[]` references the Detection Findings they group. Output only: everything without a faithful OCSF home rides under `unmapped`, and nothing here deserializes OCSF.
- **Field observability**: re-exports `FieldObserver` / `FieldObservation` / `FieldObservationEntry` / `FieldCoverage` from `rsigma-eval` (the canonical home, since they only need the `Event` trait) so downstream consumers can keep importing from `rsigma_runtime`. Attach via `LogProcessor::set_field_observer(Some(observer))`; inspect via `snapshot()` / `reset()`; join against a `RuleFieldSet` via `FieldObservation::coverage()`.
- **Live event tap**: the `tap` module (`TapRegistry`, `TapStage`, `TapPayload`, `TapSessionHandle`) captures raw lines and decoded events into bounded per-session channels off the engine hot path. Attach via `LogProcessor::set_event_tap(Some(registry))`; the hot path does one `ArcSwap` load per batch when no session is active. Delivery is non-blocking (`try_send`), so a slow consumer drops events (counted) rather than ever applying backpressure to detection. Redaction and HTTP streaming live in the CLI.
- **Post-evaluation enrichment**: the `Enricher` trait and `EnrichmentPipeline` (seven primitives: `template`, `lookup`, `http`, `command`, `stix` when `stix-enrich` is enabled, `mmdb` when `mmdb-enrich` is enabled, and `dns` when `dns-enrich` is enabled, plus bespoke types via `register_builtin`), with a YAML loader in `enrichment::config` (`load_enrichers_file`, `parse_enrichers_config`, `build_enrichers`, `build_enrichers_full`, `EnricherResources`) shared by the daemon and the MCP server. Built-in entries reject keys that are unknown or do not apply to their type, and bespoke types receive extra keys through `EnricherConfig::extra`. Webhook and risk configs reject unknown keys too. A `stix` enricher (`StixEnricher`, `StixEnricherQuery`) rejects a rendered `text_search` term shorter than `MIN_TEXT_SEARCH_CHARS` (3), compares it as `StixEnricherQuery::text_match` (`text_match` in YAML: substring, token, or exact) says, and runs the store query on the blocking pool under its timeout. `lookup` and `stix` extracts read `${detection.*}` and `${correlation.*}` values as string data (jq and CEL variables, escaped JSONPath literals) rather than as program text, compile once when the enricher is built, and run on the blocking pool under result, size, step, and time limits; `render_template_json` gives a placeholder outside a JSON string literal one JSON value. Built-in enricher templates read `${detection.fields.<name>}` from the retained event when the rule did not match on `<name>`; `EnrichmentPipeline::needs_event` says whether a pipeline reads the event (only `build_enrichers` and `build_enrichers_full` compute it; a pipeline from `EnrichmentPipeline::new` reports `false`), so a caller passes it to `set_include_event` and removes the event after enrichment with `strip_auto_retained_event`, which keeps events that rules asked for and correlation payloads. A lookup that finds no data for its key returns `EnrichErrorKind::Miss` (`EnrichErrorKind` is `#[non_exhaustive]`), which the pipeline handles with `Enricher::on_miss` (defaulting to `on_error`, set on the built-in types with `with_on_miss`), logs at debug, and counts as `status="miss"`; other failures log at most one warning per enricher every 10 seconds with a `suppressed` count. `HttpEnricher::with_default` injects a default for a `null` result, and `HttpEnricher::with_miss_status` turns listed statuses into cached misses. `EnrichersConfigError::InvalidValue` rejects a `miss_status` entry outside `300..=599` and `on_miss` combined with `default`. With the `mmdb-mmap` feature, an `mmdb` entry with `mmap: true` (`EnricherConfig::mmap`) memory-maps its database instead of reading it into memory, and the file must then be replaced by renaming a new file over it. The pipeline keeps result order and runs at most `max_concurrent_enrichments` calls to enrichers that call out (`Enricher::calls_out`) at once, at most `max_concurrent_per_enricher` per enricher (`EnrichmentPipeline::with_max_concurrent_per_enricher`), with a per-enricher circuit breaker (`EnrichmentPipeline::with_circuit_breaker`, `CircuitBreakerConfig`, `circuit_breaker` in YAML) that skips calls, recording `skipped` for the enricher in `EvaluationResult::enrichment_status` or dropping the result under `OnBreakerOpen::Drop`, once most of the recent calls timed out, failed upstream (`EnrichErrorKind::Fetch`), or were slow, while request failures (`EnrichErrorKind::Rejected`, such as an HTTP 4xx) do not count, nor, for an enricher whose `Enricher::request_controls_latency` is true (`dns`, `command`), do timeouts and slow calls, and an `Enricher::probe` (the `dns` enricher's root `NS` query) stands in for a result's call when the cooldown ends; a call that gets no permit within the queue timeout is shed with `shed` there, and `EnrichmentPipeline::applies_to`, `shed`, and `intake_timeout` let a host shed whole batches, whose enrichers that only read memory still run; an enricher that returns `Enricher::request_key` (the built-in `http`, `dns`, and `command` do) shares one call between results whose request is in flight, and its timeouts and fetch failures are remembered for `EnrichmentPipeline::with_failure_cache_ttl` (`failure_cache_ttl` in YAML, default 60 seconds). The `http` response cache (`HttpResponseCache::bounded`) is bounded by entries and bytes. The `command` enricher reads its argv with each known shell's, interpreter's, and wrapper's option grammar and rejects event references outside data positions.
- **HTTP listener hardening**: the `http_guard` module (`HostGuard`, `guard_for_listener`) validates `Host` and `Origin` headers against DNS rebinding and cross-origin browser requests, and `http_server::serve` (feature `http-server`) runs an axum router with a connection cap, a read timeout for the first bytes, request heads, and request-body chunks, and HTTP/2 keep-alive pings, and hands each request its peer address as an `axum::extract::ConnectInfo` extension. The daemon API and the MCP HTTP transport share both.
- **Triage feedback loop**: the `dispositions` module (`parse_dispositions`, `Disposition`, `DispositionStore`, `triage_feed`) ingests analyst verdicts off the result stream and maintains a rolling per-rule false-positive ratio with redelivery idempotency and a versioned snapshot for persistence.
- **Verdict-driven capture**: the `capture` module (`CaptureRing`, `CaptureConfig`, `CaptureRingSink`) retains admitted `group_by` detection events under event, incident, and global byte ceilings plus a TTL. The `capture_spool` module is the versioned bundle format (`parse_manifest`, `parse_provenance`, `parse_corpus_events`) consumed by `rule tune --from-dispositions`. The ring is not persisted.
- **Alert pipeline**: the `alert_pipeline` module is a post-engine stage that silences, inhibits, and deduplicates results before grouping survivors into incidents, modeled on Alertmanager. Dedup alerts and `group_by` incidents key on their exact `IdentityKey` (tenant, rule, and typed selector values), plus the result's content digest when a selector reads the field of an enricher that was skipped or shed for it (`build_alert_pipeline` and `build_risk_layer` take `EnrichmentPipeline::enrichment_fields` to tell, and `AlertPipelineState::set_enrichment_fields` gives it to silences and inhibition, which then never act on such a field; a risk-object selector that does yields no object). It shares the field-selector namespace and scope filter with the risk layer, emits `IncidentResult`s via `Sink::send_incident`, and keeps a versioned snapshot (active alerts, open incidents, dynamic silences, inhibition sources) for persistence. `Silence::build_api` builds an API silence under the pipeline's `SilenceLimits` (`AlertPipeline::silence_limits`, from `max_silence_duration` and `allow_broad_silences`). Restoring a snapshot trims it to the pipeline's caps, and `AlertPipeline::enforce_caps` applies the same trim to state carried into a reloaded pipeline. API silences are size-limited before their regexes compile, the regexes of all API silences share a memory budget, each tenant's silences get a share of it, and part of it is kept for operator silences. A silence regex runs only against values up to `MAX_SILENCE_REGEX_SUBJECT_BYTES`. `AlertPipelineSnapshot::from_json` restores a snapshot entry by entry, so one unreadable entry does not discard the rest. A `retracted` or `resumed` absence result resolves the dedup alert it backs (its resolved summary carries `dedup_resolved_by`) and withdraws its contribution from open incidents (`IncidentResult::retracted_count`), resolving an emptied incident with trigger `retracted`; `AlertPipelineState::take_resolved` returns what the last `process` call resolved.
- **Risk-based alerting**: the `risk` module (`RiskLayer`, `RiskState`, `RiskIncidentResult`, `parse_risk_config`, `build_risk_layer`) annotates each firing with a risk score and risk objects (entities) via the shared field selector, accumulates per-entity risk over a sliding window, and emits a `RiskIncidentResult` on a score or ATT&CK-tactic-count threshold, with caps, a per-entity cooldown, and a versioned snapshot for persistence. Window scores and counts are exact aggregates kept apart from the bounded sample list, and at `max_open_entities` a new entity reclaims the lowest-scoring one; `RiskLayer::enforce_caps` applies lowered caps to state carried into a reloaded layer. `RiskStateSnapshot::from_json` restores a snapshot entity by entity, so one unreadable entity or sample does not discard the rest. A retraction subtracts the risk its fired absence alert added through a persisted ledger, can emit negated `RiskEvent`s (`retracted: true`), and re-emits a fired entity's incident with trigger `retracted` once it falls under every threshold. It runs after enrichment and before the alert pipeline.
- **OTLP**: `LogRecord`-to-JSON conversion for OpenTelemetry log ingestion (feature-gated under `otlp`). Resource and log attributes are flattened for direct Sigma rule matching. `LogRecordConverter` flattens records one at a time within `OtlpLimits` (1 MiB per event, 64 MiB of events per request, counting bytes built for rejected records too) and reports the records it rejects, and `count_log_records` / `count_log_records_json` count a request's records before decoding it so one over the record limit can be refused first. `count_request` / `count_request_json` also count its repeated elements (resources, scopes, records, attributes, and nested array and key-value list items), and `element_count` counts them in a decoded request, so a request that would decode into far more memory than its size can be refused too.

## Usage

```rust
use std::sync::Arc;
use rsigma_eval::CorrelationConfig;
use rsigma_runtime::{InputFormat, LogProcessor, NoopMetrics, RuntimeEngine};

let mut engine = RuntimeEngine::new(
    "rules/".into(),
    vec![],
    CorrelationConfig::default(),
    false,
);
engine.load_rules().unwrap();

let processor = LogProcessor::new(engine, Arc::new(NoopMetrics));

let batch = vec![r#"{"CommandLine": "cmd /c whoami"}"#.to_string()];
let results = processor.process_batch_with_format(
    &batch,
    &InputFormat::Json,
    None,
);
```

`load_rules` skips rule documents that fail to parse and counts them in `EngineStats::parse_errors`. It returns an error, keeping the previous engine, when every rule fails to parse, or on any parse error after `set_strict_rules(true)`. `set_runtime_placeholder_policy` makes it log (`Warn`, the default), ignore (`Allow`), or refuse (`Reject`) rules that fill `expand` placeholders from event fields at match time; `EngineStats::runtime_placeholder_rules` counts them, and `EngineStats` is `#[non_exhaustive]`. Links in the rules directory that resolve outside it are skipped with a warning unless `set_follow_external_links(true)`; both settings survive hot-reload.

See the [examples](examples/) directory for complete working programs.

## Named rulesets

`RuntimeEngine::with_rulesets` loads several named rulesets with per-ruleset pipelines and state, using `RuleSource`, `RulesetBinding`, and `PipelineRef`. `watch_paths(source, pipeline_paths)` returns the directories the hot-reload watcher should follow in both modes: rule sources, overlays, ruleset pipelines, and the `-p` pipeline files. Rule paths and ruleset sources may hold rsigma IR documents (`.json`), which load next to Sigma YAML; `rule_document_targets(source)` returns the rule directories and rule file names a watcher checks to tell a `.json` rule document change from an unrelated JSON change. `RuntimeEngine::take_ruleset_skipped` drains the skipped-event counts since the last call, and `load_rules` resolves dynamic pipeline sources in ruleset mode as it does in path mode. `LogProcessor` reports per-ruleset matches and skipped events through the metrics hook.

## Dynamic Source Resolution

The `sources` module provides the infrastructure for resolving external data at pipeline load time. This allows pipeline values to be populated from live data rather than hardcoded.

### Core types

```rust
use rsigma_runtime::{DefaultSourceResolver, SourceResolver, SourceCache, ResolvedValue, SourceError};

// Create a resolver with in-memory cache
let resolver = DefaultSourceResolver::new();

// Or with SQLite-backed persistence and TTL
use std::time::Duration;
let cache = SourceCache::with_sqlite_and_ttl(
    std::path::Path::new("/tmp/rsigma-cache.db"),
    Some(Duration::from_secs(3600)),
).unwrap();
let resolver = DefaultSourceResolver::with_cache(cache);
```

### Resolution flow

1. **Fetch**: the source type (file, command, HTTP, NATS, watchlist, and with `stix-source`, TAXII) determines how raw data is obtained. A watchlist reads `WatchlistRegistry` and returns the unexpired values. Without a registry it returns `[]`. A pipeline reference lowers that watchlist's cap to the placeholder limit, and `apply_reference_limits` applies the same cap from the pipelines that loaded. `restore` reports rows left above the cap. A TAXII source polls indicators and keeps an in-memory `added_after` cursor. One poll reads a budget derived from `max_indicators` and `page_size`, and the next refresh continues when that poll stops with an added-date. The retained set drops expired and revoked bodies and keeps indicators past the cap while it is under twice `max_indicators`. Call `prepare_taxii` before the first resolve so credentials are read and the egress filter is installed.
2. **Parse**: raw bytes are parsed on the blocking thread pool according to the declared `DataFormat` (JSON, YAML, lines, CSV, and with `stix-source`, STIX). `format: stix` builds the observable arrays and the `indicators` map. Array values escape `\`, `*`, and `?`. The `indicators` keys stay raw. `extract` does not apply to that format. A TAXII poll builds its value on the blocking pool too. Each parser checks the source's `timeout` itself and stops once it passes. `ParseLimits` bounds CSV to `MAX_CSV_ROWS` rows and `MAX_CSV_COLUMNS` columns of at most `MAX_CSV_HEADER_BYTES`-byte names, YAML to `MAX_YAML_NODES` values after alias expansion, and the text either holds once parsed to `PARSE_OUTPUT_FACTOR` times the payload's size cap.
3. **Extract**: an optional expression (jq, JSONPath, or CEL) selects a subset of the parsed data.
4. **Cache**: successful results are stored for `use_cached` error policy fallback.
5. **Template expansion**: `TemplateExpander` substitutes `${source.<id>}` references with resolved values, escaping `\`, `*`, and `?` in each so it matches literally, unless the source sets `wildcards: true`. Values from a TAXII or `format: stix` source, which escapes its own arrays, are spliced as built. A backslash ending the pipeline text before a value, or ending a value, stays literal and does not escape what follows.

### Resolving all sources

```rust
use rsigma_runtime::sources::resolve_all;

// sources: &[DynamicSource] from the parsed pipeline
let resolved_map = resolve_all(&resolver, &pipeline.sources).await?;
// resolved_map: HashMap<String, serde_json::Value>

// Or with PipelineState tracking:
use rsigma_runtime::sources::resolve_all_with_state;
let resolved_map = resolve_all_with_state(&resolver, &pipeline.sources, Some(&mut state)).await?;
```

Both resolve up to `MAX_CONCURRENT_RESOLVES` (8) sources at once and return the first required failure in input order. A resolver panic fails only its own source, as `SourceErrorKind::Panic`. `RefreshScheduler` resolves each triggered source in its own task, so a slow source does not hold up the others, and `RefreshResult::resolved` carries the latest value of every source refreshed so far. `RefreshScheduler::requests` hands out a `RefreshRequests` handle whose requests are never dropped and coalesce per source, and a watchlist resolves without waiting for one of the shared slots. A TAXII poll is capped by the source's `poll_timeout` (default 5 minutes). `RefreshScheduler::control` returns a `RefreshControl` that replaces or stops a running scheduler's sources; `SourceDiff::between` reports the added, removed, and changed IDs. `LogProcessor::rebuild_with_sources` rebuilds the rules against a new source set, and `resolve_all_cache_first_pinned` uses the values fetched for that rebuild in place of the cache. `WatchlistRegistry::sync` matches the registry to a new set, and `DefaultSourceResolver::retain_taxii` drops prepared TAXII definitions that are no longer declared; `prepare_taxii` adds to the prepared set instead of replacing it.

`resolve_all_cache_first(resolver, sources)` rebuilds from cached values: a watchlist with no cached value is read from its registry, and every other source with none is fetched. `resolve_all_cache_first_with_previous(resolver, sources, previous)` keeps an optional source's value in `previous`, the values the running rules were built from (`RuntimeEngine::resolved_sources`), instead of fetching it, so only a source in neither is fetched. `DefaultSourceResolver::invalidate` drops a cached value and marks a watchlist pending until a resolve stores it again.

### Extraction languages

The `extract` module supports three languages for selecting data from resolved sources:

| Language | Use case | Example |
|----------|----------|---------|
| jq | Complex transformations, array iteration, filtering | `.indicators[].ip` |
| JSONPath | Simple path queries into nested JSON | `$.data.items[*].value` |
| CEL | Typed expressions with filtering and aggregation | `data.filter(x, x.score > 7)` |

### Refresh scheduling

The `refresh` module manages automatic re-resolution:

- **Interval**: periodic timer fires resolution on a configurable cadence.
- **Watch**: file system notifications (via `notify`) trigger re-resolution when a file source changes.
- **Push**: NATS messages on the source subject trigger immediate updates.
- **OnDemand**: resolution only happens when triggered via API, SIGHUP, or NATS control subject (`rsigma.control.resolve`).

### Include expansion

The `include` module splices transformation blocks from resolved sources into the pipeline:

```rust
use rsigma_runtime::sources::include::expand_includes;

// Modifies pipeline.transformations in place, replacing Include directives
// with the resolved transformation blocks.
expand_includes(&mut pipeline, &resolved_map, allow_remote_include)?;
```

Recursive includes are rejected (max depth 1) to prevent cycles.

### Template expansion

The `template` module replaces `${source.<id>}` and `${source.<id>.<path>}` references in pipeline vars:

```rust
use rsigma_runtime::sources::TemplateExpander;

// Returns a new pipeline with vars expanded using resolved source data.
// Spliced values are escaped so they match only identical text.
let expanded_pipeline = TemplateExpander::expand(&pipeline, &resolved_map);

// Values from a source declared with `wildcards: true` keep their Sigma
// wildcard meaning.
let expanded_pipeline = TemplateExpander::expand_with_sources(&pipeline, &resolved_map, &sources);
```

## Feature flags

| Flag | Description |
|------|-------------|
| `logfmt` | Enable logfmt input adapter |
| `cef` | Enable CEF (ArcSight) input adapter |
| `evtx` | Read Windows Event Log files as `serde_json::Value` records. `EvtxFileReader::open(path)` now uses `EvtxShape::Flat` by default. Use `EvtxFileReader::open_with_shape(path, EvtxShape::Nested)` for the previous `Event` tree or `EvtxShape::Both` to keep it alongside the [flat fields](https://rsigma.io/guide/input-formats/#flat-field-names). |
| `nats` | Enable NATS JetStream source and sink, NATS dynamic sources, and NATS control subject |
| `uds` | Enable the Unix domain socket event source and sink (`unix://` input/output). Unix targets only |
| `otlp` | Enable OTLP log ingestion types and `LogRecord`-to-JSON conversion |
| `daachorse-index` | Forward to `rsigma-eval/daachorse-index`. Enables `RuntimeEngine::set_cross_rule_ac` and the cross-rule Aho-Corasick pre-filter for large substring-heavy rule sets |
| `stix-source` | `type: taxii` polling and `format: stix` bundle builds. Pulls in `rstix` with the `taxii` and `pattern` features. `prepare_taxii` reads credential environment variables and installs the egress address filter. `with_stix_clock` fixes the lifecycle clock. |

## License

MIT
