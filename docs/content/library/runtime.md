---
description: "rsigma-runtime Rust crate: an async streaming pipeline around rsigma-eval with input adapters, sinks, hot-reload, dynamic sources, and metrics."
---

# `rsigma-runtime`

The streaming runtime. Wraps `rsigma-eval` in an async pipeline with input adapters, sinks, hot-reload, dynamic source resolution, and pluggable metrics.

- [docs.rs/rsigma-runtime](https://docs.rs/rsigma-runtime)
- [README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-runtime/README.md)
- [crates.io/crates/rsigma-runtime](https://crates.io/crates/rsigma-runtime)

## When to use

- Embed the daemon shape into a larger Rust program (alternate front-end, sidecar, custom orchestrator).
- Reuse the input parsers (JSON, syslog, logfmt, CEF, EVTX) or the dynamic-source resolver outside the daemon.
- Build a custom event sink that the engine writes to.

For a one-shot evaluation against in-memory events, you do not need this crate; use [`rsigma-eval`](eval.md) directly. For the supported daemon binary, `cargo install rsigma --features daemon`.

## Install

```toml
[dependencies]
rsigma-parser = "{{ rsigma.version }}"
rsigma-eval = "{{ rsigma.version }}"
rsigma-runtime = "{{ rsigma.version }}"
tokio = { version = "1", features = ["rt-multi-thread", "sync", "macros", "io-util", "io-std", "process", "fs"] }
```

| Feature | Effect |
|---------|--------|
| `nats` | NATS JetStream as an event source, sink, and dynamic source. |
| `otlp` | OTLP/HTTP and OTLP/gRPC log decoding (`opentelemetry-proto`, `prost`). |
| `logfmt` | logfmt input parser. |
| `cef` | CEF input parser. |
| `evtx` | `.evtx` (Windows Event Log) file reader. |
| `uds` | Unix-domain socket source and sink (Unix only). |
| `daachorse-index` | Pass-through to `rsigma-eval/daachorse-index` for the cross-rule AC pre-filter. |
| `http-server` | `http_server::serve`, the connection-limited serve loop the daemon API and the MCP HTTP transport run on (`axum`, `hyper`). {{ added "unreleased" }} |

## Public surface

| Type | Purpose |
|------|---------|
| `RuntimeEngine` | Wraps an `Engine` or `CorrelationEngine` plus the on-disk rule path, pipelines, and the dynamic source resolver. Supports hot-reload via `load_rules`. `with_rulesets` loads several named rulesets with per-ruleset pipelines and state; `rule_source`, `set_ruleset_classifier`, `ruleset_classifier`, `ruleset_stats`, and `take_ruleset_skipped` (which drains the skipped-event counts since the last call) serve that mode. {{ added "0.28.0" }} It forwards the absence API across every engine variant: `has_absence_correlations`, `clock`, `follows_wall_clock`, `clocks`, `absence_tenants`, `advance_clock`, `finalize`, `absence_pending`, and `take_absence_counters` (empty or zero on a detection-only engine). {{ added "unreleased" }} |
| `RuleSource`, `RulesetBinding`, `PipelineRef`, `load_pipelines`, `watch_paths` | The rule source for path mode or named-ruleset mode, the per-ruleset spec and pipeline references, loading a binding's pipelines, and the hot-reload watch paths. `watch_paths(source, pipeline_paths)` covers rule sources, overlays, ruleset pipelines, and the `-p` pipeline files, and watches a bare file name through the working directory. {{ added "0.28.0" }} |
| `LogProcessor` | An ordered batch processor that parses formatted inputs in parallel before locking its live `RuntimeEngine`. `process_batch_with_format_detailed` returns `BatchProcessOutcome`, including input indices that failed parsing for single-parse DLQ routing. The daemon glues this to its bounded mpsc plumbing. `ruleset_stats` reports per-ruleset rule and skip counts. `process_batch_with_format_detailed_for_tenants` takes a parallel tenant slice and stamps each result. `set_tenant_allowlist` bounds the tenant metric labels. {{ added "0.28.0" }} `process_batch_with_formats_detailed_for_tenants` also takes a parallel slice of per-line formats: a `Some` entry decodes that line with its own format instead of the configured one, the way the daemon decodes OTLP records as JSON, and the raw-stage tap skips lines the configured format would decode differently. {{ added "unreleased" }} `has_absence_correlations` reports whether the engine has an absence correlation, `advance_idle` advances every tenant with absence state by the elapsed real time since its last batch, and `finalize` fires every pending obligation. Both take the batch-order lock and report absence metrics after the run. {{ added "unreleased" }} |
| `RuntimeEngine::set_include_event`, `LogProcessor::set_include_event`, `LogProcessor::include_event` | Turn engine-wide event retention on or off on a running engine, on every engine variant, without a rule reload. Rule reloads keep the value, including one set while rules are loading. `LogProcessor::set_include_event` waits for in-flight batches so each batch sees one value. {{ added "0.28.0" }} |
| `init_detection_pool`, `detection_threads` | Build the global Rayon pool that parses and evaluates batches with a given thread count, before any batch runs, and report its size. Without `init_detection_pool` the pool honors `RAYON_NUM_THREADS`. {{ added "0.28.0" }} |
| `WithTenant` | Wraps an `EventSource` and stamps every event with one tenant. {{ added "0.28.0" }} |
| `RulesetBinding.tenants`, `RulesetUnit.tenants`, `RulesetStats.tenants` | Bind a named ruleset to tenants. Empty means every tenant. {{ added "0.28.0" }} |
| `Scope::with_tenants` | Restrict an enricher, webhook, or alert-pipeline scope to listed tenants. {{ added "0.28.0" }} |
| `EventSource` trait, `Sink` trait | The plug-in surfaces for inputs and outputs. Built-in: `StdinSource`, `StdoutSink`, `FileSink`, and `NatsSource`/`NatsSink` under the `nats` feature. |
| `LineFramer`, `FramedLine`, `MAX_LINE_BYTES` | Newline framing for byte-stream inputs, fed in pieces of any size: a line over the cap (1 MiB by default) is dropped as it arrives and reported as `FramedLine::TooLong`, and bytes that are not valid UTF-8 are replaced and flagged. `StdinSource` and `UnixSocketSource` frame with it, so only an I/O error or the end of input stops them. `StdinSource::with_metrics`, `UnixSocketSource::bind_with_metrics`, and `NatsSource::with_metrics` report dropped records, records that are not valid UTF-8, and a stdin read error through the new `MetricsHook` methods `on_input_dropped`, `on_input_invalid_utf8`, and `on_input_source_failed`, which default to no-ops. `NatsSource` acks an empty message and terminates one over `MAX_LINE_BYTES` instead of leaving it unacked. {{ added "unreleased" }} `LineFramer::has_too_long_line` finds an over-long line in a whole body without copying a line, and `UnixSocketSource` reads at most 1,024 connections at once. {{ added "unreleased" }} |
| `Dispatcher`, `DeliverySink`, `DeliveryConfig`, `DeliveryContext` | The async delivery layer the daemon drives its sinks through: one bounded queue and worker per sink, retries with capped exponential backoff, and DLQ routing. `DeliverySink::deliver_batch` makes the first attempt for a drained batch and returns one outcome per attempted result. Its `backlog` flag is set when more results were already queued behind the batch, so a sink can tell when the worker is the slower side. The default ignores the flag, delivers one result at a time, and stops at the first failure; the worker retries each failed result on its own, in order, and gives each result past the last outcome its own attempt. {{ added "0.28.0" }} |
| `DeliveryScope`, `DeliverySink::scope` | A sink reports the results and incidents it acts on, and the dispatcher queues an item only when the scope admits it (a result batch when it admits at least one of its results). Built-in sinks report their tenant filter, and a webhook its `kind` and `scope`. The default `None` queues everything. {{ added "unreleased" }} |
| `DeadLetters`, `DeliverySink::attach_dead_letters`, `DeliverySink::abandon` | `attach_dead_letters` hands a sink the place where it can park one result it cannot deliver (`DeadLetters::park_results`) and go on with the rest of a delivery; the webhook sink uses it for a result that fails for good. `abandon` is called when the worker stops retrying a delivery and returns the results the sink had not delivered, which is what the DLQ record holds. The defaults ignore the handle and return every result. {{ added "unreleased" }} |
| `spawn_source(source) -> mpsc::Receiver<RawEvent>` | Convenience helper that runs an `EventSource` on its own task. |
| `RawEvent::format` | Optional format hint a source sets when it knows its payload's encoding (the OTLP receiver sets `InputFormat::Json`). `None` decodes the payload with the configured input format. {{ added "unreleased" }} |
| `EventFilter` | Type alias for `dyn Fn(Value) -> Vec<Value>`: optional jq/JSONPath-style pre-extraction applied to each input line. The filter takes the parsed line by value, so it can move payloads out instead of cloning them. {{ added "0.25.0" }} |
| `MetricsHook` trait + `NoopMetrics` | The plug-in surface that the daemon uses to wire `prometheus` counters. Reimplement to ship metrics elsewhere (Datadog, OpenTelemetry, custom registry). `register_ruleset`, `on_ruleset_match`, `on_ruleset_events_skipped`, and `on_ruleset_rules_loaded` report named rulesets and default to no-ops. `on_tenant_rejected`, `on_tenant_quota_eviction`, and `on_tenant_match` report tenancy and default to no-ops. {{ added "0.28.0" }} `on_sink_otlp_rejected_records` counts log records an OTLP collector rejected and defaults to a no-op. {{ added "0.28.0" }} `set_correlation_absence_pending`, `on_correlation_absence_fired`, `on_correlation_absence_cancelled`, `on_correlation_absence_refused`, `on_correlation_absence_evicted`, and `on_correlation_absence_late_negatives` report absence behavior and default to no-ops. {{ added "unreleased" }} |
| `input::parse_line(...)` | Format-aware line parser. Auto-detects JSON, syslog, plain text; honors format hints. `parse_line_counted` also returns how many repeated keys the event dropped (logfmt keys, CEF extensions, and syslog structured-data parameters keep their first value). A syslog line with a plain body decodes to `EventInputDecoded::Syslog` (`input::SyslogEvent`), which answers the `syslog.*` header names from the fields it holds. {{ added "unreleased" }} |
| `EvtxFileReader` (feature `evtx`) | Streaming `.evtx` reader. |
| `SourceResolver` trait + `DefaultSourceResolver` | Dynamic source resolution for pipelines and lookup enrichers: HTTP, command, file, NATS, watchlist, and, with `stix-source`, TAXII and `format: stix`. |
| `SourceCache` | TTL-aware cache for resolved source values. Optional SQLite backing for cross-restart persistence. |
| `TemplateExpander`, `RefreshScheduler`, `RefreshTrigger` | Substitutes `${source.X}` references in pipeline `vars:` and runs the refresh policies. `TemplateExpander::expand` escapes `\`, `*`, and `?` in every spliced value, and `TemplateExpander::expand_with_sources` passes values from a source with `wildcards: true`, or from a source that escapes its own values (`DynamicSource::escapes_values`: TAXII and `format: stix`), through unchanged; `sources::template::escape_wildcards` is the escaper. {{ added "unreleased" }} The pipeline text and each spliced value are joined so that a backslash ending one never escapes the start of the next. {{ added "unreleased" }} |
| `Enricher` trait + `EnrichmentPipeline` | Post-evaluation enrichment surface. Drives the seven primitives (`TemplateEnricher`, `LookupEnricher`, `HttpEnricher`, `CommandEnricher`, `StixEnricher` with `stix-enrich`, `MmdbEnricher` with `mmdb-enrich`, and `DnsEnricher` with `dns-enrich`) and any bespoke types registered via `register_builtin`. |
| `MmdbEnricher`, `MmdbDatabase`, `MmdbFields`, `MmdbLookupError` (feature `mmdb-enrich`) | MMDB lookup enricher. `MmdbDatabase` opens an operator-supplied MMDB file or builds one from bytes, `MmdbFields` parses a dotted-path field map where numeric segments are array indexes, and `MmdbEnricher` injects the decoded record or the configured default. The `MetricsHook` methods `on_enrichment_mmdb_hit`, `on_enrichment_mmdb_miss`, `on_enrichment_mmdb_reload`, `set_enrichment_mmdb_build_epoch`, `register_mmdb_enricher`, and `register_mmdb_database` report lookups and database refreshes. With the `mmdb-mmap` feature, a config entry with `mmap: true` (`EnricherConfig::mmap`) memory-maps its database instead of reading it into memory; entries that share a database must agree on it. {{ added "0.28.0" }} |
| `DnsEnricher`, `DnsRecordType`, `DnsResolverConfig`, `SUPPORTED_DNS_RECORD_TYPES` (feature `dns-enrich`) | DNS lookup enricher. `DnsRecordType` parses the `record_type` value and exposes `query_name` and `format_answers` for the name and answer normalization, `DnsResolverConfig` holds the nameservers, timeout, and cache bounds, and `DnsEnricher` injects the formatted answers or the configured default. The `MetricsHook` methods `on_enrichment_dns_cache_hit`, `on_enrichment_dns_cache_miss`, `on_enrichment_dns_query`, and `register_dns_enricher` report cache use and upstream query results. {{ added "0.28.0" }} |
| `EnricherKind`, `OnError`, `Scope`, `EnrichError`, `EnrichErrorKind` | Configuration types: declared kind, error policy, scope filter, and the typed error returned by `Enricher::enrich`. |
| `EnrichErrorKind::Miss`, `Enricher::on_miss` | `EnrichErrorKind` is `#[non_exhaustive]`; `Miss(String)` means the lookup ran and found no data for its key, and displays with a `no match:` prefix. The `lookup`, `stix`, `mmdb`, and `dns` no-data outcomes and an `http` status listed in `miss_status` return it when no default is configured. The pipeline applies `Enricher::on_miss` to a `Miss` and `Enricher::on_error` to every other error; `on_miss` defaults to `on_error`. `LookupEnricher`, `HttpEnricher`, `StixEnricher`, `MmdbEnricher`, and `DnsEnricher` take theirs from `with_on_miss`. {{ added "0.28.0" }} |
| `HttpEnricher::with_default`, `HttpEnricher::with_miss_status` | `with_default` sets the value injected when the response, after the optional extract, is `null`, or when its status is listed in `miss_status`. `with_miss_status(Vec<u16>)` lists the statuses that are misses: the body is not read, and those responses are cached for the response cache's TTL. {{ added "0.28.0" }} |
| `EgressPolicy`, `EgressDenial`, `EgressFilteredResolver`, `set_default_egress_policy`, `default_egress_policy` | Outbound HTTP deny list (link-local, cloud metadata, loopback, private) shared by HTTP sources, HTTP enrichers, webhooks, and OTLP sinks. `EgressPolicy::permit_ip` checks one address, `EgressPolicy::check_url` checks a URL whose host is an IP literal (which skips DNS), and `EgressFilteredResolver` filters resolved hostnames. Clients from `build_default_http_client` apply all three and re-check every redirect hop; a client wrapped with `HttpEnricherClient::from_reqwest` applies only what its own `reqwest::Client` configures. `check_url` {{ added "0.27.0" }} `egress::display_url` shows a URL without its user name, password, query, or fragment, for logs; request errors from these clients never print the request URL. {{ added "unreleased" }} |
| `ProxyRoutes`, `EgressPolicy::check_destination`, `EgressPolicy::check_destination_blocking` {{ added "unreleased" }} | `ProxyRoutes::from_env` reads `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY` with reqwest's matching rules (`ProxyRoutes::new` takes them explicitly, `ProxyRoutes::direct` uses none), and `proxy_for` names the proxy a URL goes through. `check_destination` checks a URL before it is sent: IP literals and cloud-metadata host names always, and for a proxied URL the addresses its host resolves to locally. The runtime's clients use these to send through the proxy and follow redirects one hop at a time with a check per hop. `EgressFilteredResolver` filters every lookup, including one for a proxy's host; the runtime reaches proxies through a separate client that connects only to them. `EgressDenial::CloudMetadataHost` is the denial for a metadata host name. |
| `http_guard::{HostGuard, Rejection, LOOPBACK_HOSTS, ANY_HOST, default_hosts, guard_for_listener}` | `Host` and `Origin` validation against DNS rebinding and cross-origin browser requests, free of HTTP framework types. `HostGuard::check(host, authority, origin)` returns a `Rejection` with its status (`400` or `403`); `guard_for_listener(bind, extra, authenticated)` builds the guard the daemon and the MCP transport use for a bind address, honoring `*`. `HostGuard` and `HostRejection` are re-exported at the crate root. {{ added "unreleased" }} |
| `http_server::{serve, ServeLimits, FirstReadDeadline, DEFAULT_MAX_CONNECTIONS, DEFAULT_READ_TIMEOUT}` (feature `http-server`) | Serve an axum `Router` on any `axum::serve::Listener` with a connection cap, a read timeout for the first bytes, each HTTP/1 request head, and each request-body chunk, HTTP/2 keep-alive pings, and graceful shutdown. {{ added "unreleased" }} Every request carries the peer address the listener reported as an `axum::extract::ConnectInfo<L::Addr>` extension, so the listener's address type must be `Clone + Sync + 'static`. {{ added "unreleased" }} |
| `Enricher::request_key`, `EnrichmentPipeline::with_failure_cache_ttl`, `EnrichmentPipeline::max_concurrent`, `DEFAULT_FAILURE_CACHE_TTL`, `EnrichersFile::failure_cache_ttl`, `MetricsHook::on_enrichment_short_circuit` | Concurrent enrichment with shared in-flight requests and a failure cache; see [Post-evaluation enrichment](#post-evaluation-enrichment). {{ added "unreleased" }} |
| `Enricher::calls_out`, `EnrichmentPipeline::with_max_concurrent_per_enricher`, `EnrichmentPipeline::max_concurrent_per_enricher`, `EnrichmentPipeline::with_circuit_breaker`, `CircuitBreakerConfig`, `EnrichersFile::max_concurrent_per_enricher`, `EnrichersFile::circuit_breaker`, `CircuitBreakerFile`, `MetricsHook::on_enrichment_circuit`, `EnrichmentPipeline::with_queue_timeout`, `EnrichmentPipeline::queue_timeout`, `EnrichmentPipeline::with_ordered_delivery`, `EnrichmentPipeline::ordered_delivery`, `EnrichersFile::queue_timeout`, `EnrichersFile::ordered_delivery` | Per-enricher concurrency shares and circuit breakers, how long a call waits for a slot (`None` waits up to the enricher's timeout), and whether a host delivers batches in arrival order; see [Post-evaluation enrichment](#post-evaluation-enrichment). {{ added "unreleased" }} |
| `Enricher::request_controls_latency`, `Enricher::probe` | `request_controls_latency` (default `false`) says that how long a call takes follows from the request, so the circuit breaker counts its timeouts and slow successes as healthy; `probe` (default `None`) is a fixed upstream check a half-open breaker runs instead of a result's call. {{ added "unreleased" }} |
| `EnrichErrorKind::Rejected`, `CircuitBreakerConfig::on_open`, `OnBreakerOpen`, `CircuitBreakerFile::on_breaker_open`, `EnrichmentPipeline::applies_to`, `EnrichmentPipeline::shed`, `EnrichmentPipeline::intake_timeout`, `MetricsHook::on_enrichment_shed` | `Rejected` is a failure that belongs to the request (an HTTP 4xx, a command's non-zero exit, a key that renders invalid, a refused destination) and does not count against the circuit breaker; `Fetch` and `Timeout` do. `on_open` (`OnBreakerOpen::Deliver` by default, or `Drop`) decides what happens to a result the open breaker skipped. `applies_to` says whether any enricher's kind and scope admit a result, `shed` (async) delivers results without the calls to enrichers that call out, with `shed` in `EvaluationResult::enrichment_status` for each of those that applies, after running the enrichers that only read memory under their `on_miss` and `on_error` policies (a result that only those apply to is enriched in full and not shed), and `intake_timeout` is how long a host that bounds the batches it enriches lets one wait before shedding it. {{ added "unreleased" }} |
| `HttpResponseCache` (re-exported from `enrichment::http_cache`) | In-memory response cache keyed on a SHA-256 digest of `(method, url, body, headers)` (`CacheKey::digest`), with a TTL. Each `HttpEnricher` instance owns its own. {{ added "unreleased" }} `HttpResponseCache::bounded(ttl, max_entries, max_bytes)` caps entries and bytes (`new` uses `DEFAULT_HTTP_CACHE_MAX_ENTRIES`, 10,000, and `DEFAULT_HTTP_CACHE_MAX_BYTES`, 64 MiB), evicting the least recently used entry; `insert_sized` charges a given response size, `insert` the value's JSON size, and a value over a sixteenth of the budget is not cached. Expired entries go on every insert and lookup. `empty_like`, `bytes`, `max_entries`, and `max_bytes` round it out. {{ added "unreleased" }} |
| `enrichment::{render_template, render_template_json, render_template_url}` | Render a `${detection.*}`, `${correlation.*}`, or `${ENV_VAR}` template against an `EvaluationResult`. `render_template` substitutes verbatim, `render_template_json` JSON-string-escapes every value, and `render_template_url` percent-encodes result values as single URL components while leaving `${ENV_VAR}` values verbatim. Use the variant that matches where the rendered text lands. `render_template_url` {{ added "0.25.0" }} These resolve `${detection.fields.<name>}` from matched fields only; the built-in enrichers also read unmatched names from the retained event. {{ added "0.28.0" }} In a JSON object or array template, `render_template_json` gives a placeholder outside a string literal one JSON value: the value itself when it is a JSON number, `true`, `false`, or `null`, and a quoted string otherwise. {{ added "unreleased" }} |
| `EnrichmentPipeline::needs_event`, `EnricherConfig::rendered_fields`, `strip_auto_retained_event` | `needs_event` reports whether a loaded enricher renders `${detection.fields.*}`, `${detection.event.*}`, or `${detection.event}`, computed by `build_enrichers` and `build_enrichers_full` from `rendered_fields`, the string fields each enricher type renders. A pipeline built with `EnrichmentPipeline::new` always reports `false`. `strip_auto_retained_event` clears a detection's event unless the rule set `rsigma.include_event: "true"`, and never touches correlation payloads. See [Post-evaluation enrichment](#post-evaluation-enrichment). {{ added "0.28.0" }} |
| `env_references(text) -> Vec<String>` | Names of every `${ENV_VAR}` reference in a template, in order of first appearance and without duplicates. Rendering expands these from the process environment, so use it to reject templates that come from an untrusted party; the MCP server does this for `evaluate_events`. {{ added "0.27.0" }} |
| `register_builtin(name, factory) -> Result<(), String>` | Process-global, append-only registry hook. External crates use it to ship a bespoke Rust-coded enricher type addressable via `type: <name>` in the daemon's enrichers config. Reserved names (`template`, `lookup`, `http`, `command`, `stix`, `mmdb`, `dns`) and duplicate registrations are rejected. |
| `enrichment::config::{load_enrichers_file, build_enrichers, build_enrichers_full, EnricherResources, EnrichersFile}` | YAML loader for an enrichers config, shared by the daemon and the MCP server. Validates template namespaces, scopes, and bespoke `type:` values. |
| `parse_enrichers_config(text) -> Result<EnrichersFile, EnrichersConfigError>` | Parse and validate an enrichers config without opening files, building clients, or resolving sources. It runs the same key, template, scope, and extract checks as `build_enrichers`, and `load_enrichers_file` calls it. A built-in entry with an unknown key fails with `EnrichersConfigError::UnknownField`, and one with a key from another type fails with `InapplicableField`. `EnricherConfig::extra` holds the keys the built-in schema does not know, which bespoke factories receive. `EnricherConfig` and `EnrichersConfigError` are `#[non_exhaustive]`, and `EnricherConfig::output` is an `Option`. {{ added "0.28.0" }} `EnricherConfig` gains `miss_status` and `on_miss`, `EnricherConfig::default` is `Some(Value::Null)` for an explicit `default: null`, and `EnrichersConfigError::InvalidValue` reports a `miss_status` entry outside `300..=599` or `on_miss` combined with `default`. {{ added "0.28.0" }} |
| `alert_pipeline::{AlertPipeline, DedupStore, Selector, AlertPipelineFile, load_alert_pipeline_file, parse_alert_pipeline_config, build_alert_pipeline}` | Post-engine alert-processing layer. Deduplicates results by a configurable fingerprint with an `active -> resolved` lifecycle. `AlertPipeline` is the validated, swappable config; `DedupStore` is the sink-task-owned active-alert state. `AlertPipeline::restore` trims restored state to the pipeline's caps, and `AlertPipeline::enforce_caps` applies the same trim when a reloaded pipeline replaces another, returning a `CapTrim` with the eviction counts. {{ added "0.25.0" }} `Selector::Event` holds the field path as written and resolves it with `rsigma_eval::json_field`, the matcher's lookup. {{ added "unreleased" }} `build_alert_pipeline(file, enrichment_fields)` and `build_risk_layer(file, enrichment_fields)` take the `Arc<HashMap<Vec<String>, Vec<String>>>` from `EnrichmentPipeline::enrichment_fields` (each `inject_field` path to the ids of every enricher that writes it; empty without enrichers, as `parse_alert_pipeline_config` and `parse_risk_config` pass). A dedup or `group_by` selector that reads the field of an enricher listed in the result's `enrichment_status` adds the result's content digest to its `IdentityKey`, a risk-object selector that does yields no object, and each calls `MetricsHook::on_alert_identity_incomplete` with `dedup`, `group`, or `risk`. {{ added "unreleased" }} |
| `alert_pipeline::{Silence, SilenceLimits, SilenceError, DEFAULT_MAX_SILENCE_DURATION}` | `Silence::build_api(spec, &limits, now)` builds an API-origin silence and refuses one without `ends_at`, ending more than `limits.max_duration` after `now`, or with no `=` matcher on a non-empty value on `rule`, `match.<field>`, or `correlation.group_key.<field>` unless `limits.allow_broad` is set. `SilenceLimits` is `#[non_exhaustive]`; start from `SilenceLimits::default()`. `AlertPipeline::silence_limits` returns the limits from `max_silence_duration` and `allow_broad_silences`. `SilenceError` is `#[non_exhaustive]` and gains `Unbounded`, `TooLong`, and `TooBroad`. {{ added "0.27.0" }} |
| `dispositions::{Disposition, DispositionStore, DispositionConfig, DispositionSnapshot, Verdict, Numerator, parse_dispositions, triage_feed}` | Triage feedback loop. `parse_dispositions` parses a POST body or source payload (object, array, or NDJSON); `Disposition::from_raw` validates one record; `DispositionStore` keeps rolling per-rule verdict counts and computes the false-positive ratio; `triage_feed` renders the `rule scorecard --triage` JSON shape. |
| `alert_pipeline::{SilenceStore, SilenceRejection, RegexLimits, MAX_SILENCE_MATCHERS, MAX_SILENCE_REQUEST_BYTES, MAX_SILENCE_REGEX_MEMORY, MAX_SILENCE_REGEX_MEMORY_PER_TENANT, MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS, SILENCE_REGEX_MEMORY_OPERATOR_RESERVE, MAX_SILENCE_REGEX_SUBJECT_BYTES, SILENCE_REGEX_LIMITS}` | `Silence::build_api` checks sizes (matcher count, selector, value, id, `created_by`, and comment lengths) before compiling, and compiles each regex within `SILENCE_REGEX_LIMITS`. `SilenceError` gains `TooManyMatchers` and `FieldTooLong`. `Silence::regex_memory` and `SilenceStore::api_regex_memory` report what counts against `MAX_SILENCE_REGEX_MEMORY`, and `SilenceStore::insert_api` returns `SilenceRejection::RegexMemory` past it. `SilenceStore::tenant_regex_memory` reports one tenant's share and `tenants_regex_memory` the share of all tenants; `insert_api` returns `SilenceRejection::TenantRegexMemory` past `MAX_SILENCE_REGEX_MEMORY_PER_TENANT` and `SilenceRejection::TenantsRegexMemory` past `MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS`, which is `MAX_SILENCE_REGEX_MEMORY` less `SILENCE_REGEX_MEMORY_OPERATOR_RESERVE`. `RegexLimits::max_subject_bytes` bounds the values a regex runs against; `SILENCE_REGEX_LIMITS` sets it to `MAX_SILENCE_REGEX_SUBJECT_BYTES`, and a longer value matches neither `=~` nor `!~`. `Selector::resolve_text` resolves a selector to the text matchers compare, borrowed from the result when the value is a string. `Matcher::compile_limited` and `MatcherSet::compile_limited` take a `RegexLimits`; a regex value must parse on its own, so it cannot escape the full-match anchors. `AlertPipeline::restore_report` restores like `restore_detailed` and also returns a `RestoreReport` with the silences left out over those limits. `AlertPipelineSnapshot::from_json` parses a snapshot entry by entry and returns `SnapshotSkips` with the entries it could not read. `IncidentStore::incident_rule_keys` reads one incident's rules by id. {{ added "unreleased" }} |
| `alert_pipeline::IdentityKey` | The exact identity of a dedup alert (`IdentityKey::dedup`) or a `group_by` incident (`IdentityKey::group`): the tenant, the rule (dedup only), and every selector with its typed value. The dedup and incident stores key on it; `IncidentStore::incident_id_for` and `IncidentStore::can_assign` take one. {{ added "unreleased" }} |
| `capture::{CaptureRing, CaptureConfig, CaptureRingSink, AdmittedEvent, CapturedEvent, event_digest}` | Byte-bounded in-memory ring of admitted `group_by` detection events. Used by the daemon capture hook after inhibition/silencing and before dedup. `AdmittedEvent::incident_key` carries the group identity behind the incident id, and an admission with a different identity or tenant under a held id starts a new generation. {{ added "unreleased" }} |
| `capture_spool::{BundleManifest, parse_manifest, parse_provenance, parse_corpus_events, bundle_id, disposition_identity}` | Versioned disposition-bundle documents. Readers reject unknown major versions and malformed NDJSON with bounded input sizes. |
| `risk::{RiskLayer, RiskState, RiskIncidentResult, RiskEntityView, RiskStateSnapshot, RiskSnapshotSkips, RiskFile, load_risk_file, parse_risk_config, build_risk_layer}` | Risk-based alerting layer. `RiskLayer` is the validated, swappable config; `RiskLayer::process` annotates each firing with a risk score and risk objects, accumulates per-entity risk in the sink-task-owned `RiskState`, and emits a `RiskIncidentResult` on a score or ATT&CK-tactic-count threshold. `RiskState::views` backs `GET /api/v1/risk`; `snapshot`/`restore` persist the accumulator. `RiskState::restore` and `restore_detailed` take the `IncidentConfig` and trim to its caps; `RiskLayer::enforce_caps` and `RiskState::enforce_caps` reclaim the lowest-scoring entities after a reload and return a `RiskCapTrim`. `MetricsHook::on_risk_eviction` takes a `reason` (`aged` or `cap`). `MetricsHook::on_correlation_cap_evictions` and `on_alert_pipeline_cap_refused` report correlation windows dropped by `max_state_entries` and results refused by the alert-pipeline caps, and default to no-ops. `risk::BucketSnapshot` holds an entity's window aggregates in a version 3 snapshot. {{ added "unreleased" }} The snapshot is now version 4: `EntitySnapshot::slices` (`risk::SliceSnapshot`, the risk sum and count of each second with contributions), `tactics`, and `sources` (each with its newest contribution time) replace the buckets, and version 3 buckets still restore. Window aggregates are exact at the edge for every window length. `MetricsHook::on_input_duplicate_fields` and `on_correlation_window_truncated` report repeated keys dropped from key-value events and in-window correlation entries dropped by a per-group cap (`RuntimeEngine::take_correlation_window_truncations`), and default to no-ops. {{ added "unreleased" }} `RiskStateSnapshot::from_json` parses a snapshot entity by entity and returns `RiskSnapshotSkips` with the entities and sample contributions it could not read; the rest still restore. {{ added "unreleased" }} |
| `lookup_builtin(name)` | Read-only registry probe used by the daemon config loader. |
| `ocsf::{detection_finding, incident_finding, risk_incident_finding, FindingSource, SystemSource, OCSF_VERSION}` | Output-only OCSF Detection Finding (class 2004) serializer for the three emitted shapes. Each entry point has a `*_with` variant taking a [`FindingSource`] so the minted `metadata.uid` and the serialization clock can be injected in tests. Selected on a sink with `?format=ocsf`; see [OCSF Findings](../guide/ocsf-findings.md) for the full mapping. |
| `ocsf::{incident_finding_2005, risk_incident_finding_2005, incident_finding_in_class, risk_incident_finding_in_class, OcsfOptions, OcsfVersion, OcsfIncidentClass}` | OCSF Incident Finding (class 2005) serializers for the two incident shapes. Each has `*_opts` and `*_with_opts` (an injected [`FindingSource`]); there is no `*_with`, because a class-2005 finding needs an assignee group. All four, and the `*_in_class` functions, return `Result` and reject a blank group or options that name none. `finding_info_list[]` references the Detection Finding uid of each retained contributor whose uid is known, carried on `FindingLinks` and never serialized on the incident. `OcsfOptions` carries the schema `version`, the `incident_class`, and the group; the `*_in_class` functions pick class 2004 or 2005 from it. {{ added "0.28.0" }} |
| `SinkFormat` | The non-exhaustive wire format a line-oriented or OTLP sink serializes into (`Ndjson`, the default, or `Ocsf`). Set with `StdoutSink::with_format` and its siblings; `Sink::format` reports it, and returns `Some` for OTLP sinks too. |
| `IncidentEnvelope`, `FormattedIncidentEnvelope` | `IncidentEnvelope` retains the native NDJSON line and NATS subject as its source-compatible public shape. `FormattedIncidentEnvelope` wraps it with alternate per-format lines for mixed-format delivery, and `with_ocsf_line` adds one OCSF line per `OcsfOptions` so sinks with different OCSF versions or incident classes each get their own. {{ added "0.28.0" }} |
| `LogProcessor::rule_metadata_batch_for_tenant`, `RuntimeEngine::rule_metadata_for_tenant` | Resolve rule keys to their documentation only from the rulesets that evaluate events of one tenant, as the incident bundle does. Without rulesets this is the same as `rule_metadata_batch`. {{ added "unreleased" }} |
| `OtlpSink`, `OtlpProtocol`, `OtlpClientTls`, `DEFAULT_OTLP_TIMEOUT` (feature `otlp`) | OTLP log-record exporter over gRPC or HTTP protobuf, with optional gzip and client TLS. Every export attempt is bounded by `DEFAULT_OTLP_TIMEOUT` (10 seconds); `OtlpSink::with_timeout` overrides it, and an expired attempt surfaces as a retryable `RuntimeError::Io` with `ErrorKind::TimedOut`. {{ added "0.25.0" }} `OtlpSink::with_format(SinkFormat::Ocsf)` (with `with_ocsf_options`) exports each result's OCSF Detection Finding as the log-record body and keeps the native attributes. {{ added "0.28.0" }} `OtlpSink::with_metrics` reports the log records a collector rejects in a partial success through `MetricsHook::on_sink_otlp_rejected_records`. {{ added "0.28.0" }} Exports follow the default egress policy and the environment's proxies: HTTP exports use the egress-checked client, and gRPC exports dial only permitted addresses. {{ added "unreleased" }} |
| `LogRecordConverter`, `OtlpLimits`, `RejectedRecords`, `RequestCounts`, `count_log_records`, `count_log_records_json`, `count_request`, `count_request_json`, `element_count`, `log_record_count` (feature `otlp`) | Bounded OTLP log intake. `LogRecordConverter` flattens a request's records into events one at a time, converting each resource's attributes once, and rejects a record whose event would pass `OtlpLimits::max_record_bytes` (1 MiB) and every record past `max_request_bytes` (64 MiB of events), reporting both in `RejectedRecords`. `count_log_records` and `count_log_records_json` count a request's records from its encoded protobuf or OTLP/JSON bytes without decoding it, so a request over `max_records` (10,000) can be refused first. `logs_request_to_raw_events` and `logs_request_to_raw_events_for` now apply `OtlpLimits::default()`. {{ added "unreleased" }} The converter measures each resource's attributes exactly once and rejects every record under ones over the limit without building it, and charges every byte it builds, for rejected records too, to `max_request_bytes`; `LogRecordConverter::spent_bytes` reports them, and `LogRecordConverter::next_record` settles one record at a time, returning after a rejected one too, so a caller can yield between records. `count_log_records_json` reads an object written as an array of its fields by position, as serde decodes it. {{ added "unreleased" }} `count_request` and `count_request_json` return a request's `RequestCounts` (its log records and its repeated elements: resources, scopes, records, attributes, entity references and their keys, and array and key-value list items at any depth) from its encoded bytes without decoding it (strings in OTLP/JSON skipped unchecked, as decoding skips ignored fields), and `element_count` counts the elements of a decoded request, so a request whose elements would decode into far more memory than its size can be refused first. A resource attribute key that repeats is converted, measured, and copied into each event once, with its last value. {{ added "unreleased" }} |
| `io::webhook::{WebhooksFile, WebhookConfig, WebhookSink, build_webhooks, load_webhooks_file}` | YAML loader and template-driven HTTP output sink. Validates `kind`, template namespaces, and retry/rate-limit bounds; the daemon drives it as a lossy (`on_full=drop`) leaf on the async delivery layer. |

The full pipeline architecture, source resolution flow, and dynamic-pipeline contract are in [the crate README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-runtime/README.md) and the [Architecture reference](../reference/architecture.md).

## Minimum example: in-process batch evaluation

```rust
use rsigma_runtime::{LogProcessor, NoopMetrics, RuntimeEngine};
use rsigma_eval::{CorrelationConfig, ProcessResultExt};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine = RuntimeEngine::new(
        "rules/".into(),         // rules_path
        Vec::new(),              // pipelines
        CorrelationConfig::default(),
        false,                   // include_event
    );
    engine.load_rules().map_err(|e| e.to_string())?;

    let processor = LogProcessor::new(engine, Arc::new(NoopMetrics));

    let lines = vec![
        r#"{"CommandLine":"cmd /c whoami"}"#.to_string(),
        r#"{"CommandLine":"powershell -enc ..."}"#.to_string(),
    ];

    let identity = |v: &serde_json::Value| vec![v.clone()];
    let outcomes = processor.process_batch_lines(&lines, &identity);
    for result in outcomes {
        for m in result.detections() {
            println!("matched: {}", m.header.rule_title);
        }
    }
    Ok(())
}
```

For a streaming daemon shape, wire an `EventSource` (`StdinSource`, `NatsSource`, …) through `spawn_source` into your own loop, batch the channel into `Vec<String>`, and feed it to `process_batch_lines`. The daemon code in `rsigma-cli/src/daemon/server.rs` is the reference implementation. `StdinSource::read_status` returns a `StdinReadStatus` that reports whether the stdin reader stopped on a read error instead of end of input, so a batch runner can tell a clean end of input from a failed read. {{ added "0.28.0" }}

Sinks work on both multi-threaded and current-thread Tokio runtimes; on a current-thread runtime the stdout and file sinks write inline. `load_rules` is synchronous, so it can only resolve dynamic sources referenced by pipelines on a multi-threaded runtime and returns an error on a current-thread one, leaving the previous engine in place. {{ added "0.25.0" }}

`load_rules` logs rule documents that fail to parse, leaves them out, and reports how many in `EngineStats::parse_errors`. It returns an error, leaving the previous engine in place, when every rule fails to parse, or on any parse error after `set_strict_rules(true)`. Hot-reload carries the strict setting forward. {{ added "0.26.0" }}

`set_runtime_placeholder_policy(RuntimePlaceholderPolicy)` sets what `load_rules` does with rules that fill `expand` placeholders from event fields at match time: `Allow` loads them, `Warn` (the default) logs one `tracing` warning per rule on every load, and `Reject` fails the load as a compile error does, keeping the previous engine. `EngineStats::runtime_placeholder_rules` counts them under every policy, `rules_with_runtime_placeholders` lists them, and hot-reload carries the policy forward. `RuntimePlaceholderPolicy` parses from and displays as `allow`, `warn`, and `reject`. `EngineStats` is `#[non_exhaustive]`: read its fields, but do not build it with a struct literal. {{ added "unreleased" }}

`set_runtime_placeholder_budget(u64)` sets the steps one rule evaluation may spend on runtime placeholder and `fieldref` comparisons on the loaded engine and every later load, and `LogProcessor::reload_rules` carries it forward. `RuntimeEngine::runtime_placeholder_budget_exceeded_total` counts the run-outs on the loaded engine; `LogProcessor::runtime_placeholder_budget_exceeded_total` keeps counting across reloads. See [Runtime placeholder budget](../reference/modifiers.md#runtime-placeholder-budget). {{ added "unreleased" }}

`set_follow_external_links(true)` makes `load_rules` follow links in the rules directory and in ruleset source and overlay directories that resolve outside them, instead of skipping them with a warning; hot-reload carries it forward too. `sources::registry::load_external_sources_with(paths, follow_external_links)` does the same for `--source` directories. {{ added "unreleased" }}

## Hot-reload

`LogProcessor` holds the live `RuntimeEngine` in an `ArcSwap`. `processor.reload_rules()` rebuilds it from disk and atomically swaps it in; in-flight batches finish against the old engine, the next batch sees the new one. Wire a file watcher (`notify`), a `SIGHUP` handler, or an HTTP endpoint to call it:

```rust
use rsigma_runtime::LogProcessor;
use std::sync::Arc;

let processor = Arc::new(processor);
let p = processor.clone();

tokio::spawn(async move {
    // On reload trigger:
    match p.reload_rules() {
        Ok(stats) => println!("reloaded {} rules", stats.detection_rules),
        Err(e) => eprintln!("reload failed: {e}"),
    }
});
```

The daemon's `notify` + SIGHUP + `POST /api/v1/reload` wiring lives in `rsigma-cli`; `LogProcessor` just exposes the primitive.

## Post-evaluation enrichment

`EnrichmentPipeline` runs after the engine has produced a `ProcessResult` and before the sink serializes it. Each enricher implements the `Enricher` trait, declares a `kind: detection | correlation` at construction, and writes into `RuleHeader::enrichments` under a configured `inject_field`. The pipeline filters per-result by declared kind against the body variant, applies the optional `Scope` filter, wraps the call in a per-enricher timeout, and applies the configured `OnError` policy on failure: `Enricher::on_miss` for an `EnrichErrorKind::Miss`, and `Enricher::on_error` otherwise. Misses log at debug level, and other failures log at most one warning per enricher id every 10 seconds with a `suppressed` count. {{ added "0.28.0" }}

```rust
use rsigma_runtime::{
    EnricherKind, EnrichmentPipeline, OnError, Scope, TemplateEnricher,
};
use std::time::Duration;

let runbook = TemplateEnricher::new(
    "runbook_det".to_string(),
    EnricherKind::Detection,
    "runbook_url".to_string(),
    "https://wiki.internal/runbooks/${detection.rule.id}".to_string(),
    Duration::from_secs(5),
    OnError::Skip,
    Scope::default(),
);

let pipeline = EnrichmentPipeline::new(
    vec![Box::new(runbook)],
    16, // max_concurrent_enrichments
);

// `results` is the engine's `Vec<EvaluationResult>`.
// pipeline.run(&mut results).await;
```

`run` enriches the results of a batch concurrently and keeps their order. Calls to enrichers whose `Enricher::calls_out` is true (the default; `template`, `lookup`, `stix`, and `mmdb` return false) take one of `max_concurrent_enrichments` permits shared by every `run` call on the pipeline, and one of the enricher's own `max_concurrent_per_enricher` permits (set with `with_max_concurrent_per_enricher`; zero picks `max_concurrent_enrichments` divided among such enrichers). A call waits for its permits at most the queue timeout and then has the enricher's full timeout. Each such enricher also has a circuit breaker (`with_circuit_breaker(CircuitBreakerConfig { failures, window, cooldown, on_open })`, a 30-second window and cooldown by default, `failures: 0` turns it off) that skips its calls once its upstream keeps failing, whatever the request, and reports through `MetricsHook::on_enrichment_circuit`. {{ added "unreleased" }} It counts timeouts, `EnrichErrorKind::Fetch` failures, and successes slower than half the timeout as unhealthy, and everything else, `EnrichErrorKind::Rejected` included, as healthy (for an enricher whose `Enricher::request_controls_latency` is true, as the built-in `dns` and `command` enrichers' is, timeouts and slow successes count as healthy too), and opens when the last 100 calls within `window` number at least 20 with at least `failures` (default 10) and half of them unhealthy. When the cooldown ends, an enricher whose `Enricher::probe` returns `Some` (the built-in `dns` enricher asks its resolver for the root zone's `NS` records) checks its upstream that way instead of letting a result's call through as the probe. {{ added "unreleased" }} A skipped call records `skipped` for the enricher's id in `EvaluationResult::enrichment_status`, leaving its `inject_field` absent, instead of applying `on_error`, or drops the result under `OnBreakerOpen::Drop`, and a call still waiting for its permits at the queue timeout is shed: it records `shed` there and calls `MetricsHook::on_enrichment_shed`. {{ added "unreleased" }} An enricher that returns a key from `Enricher::request_key` (the built-in `http`, `dns`, and `command` enrichers do) makes each distinct request once at a time, sharing the outcome with results whose request is in flight, and its timeouts and fetch failures are remembered for `with_failure_cache_ttl` (default `DEFAULT_FAILURE_CACHE_TTL`, 60 seconds; zero turns it off), so later results with the same key fail without a call. `max_concurrent()` reports the bound. {{ added "unreleased" }}

Wire a `MetricsHook` via `EnrichmentPipeline::with_metrics` to surface `rsigma_enrichment_total`, `rsigma_enrichment_duration_seconds`, and `rsigma_enrichment_queue_depth` (and the HTTP cache, MMDB, and DNS counters) into your own metrics backend. The daemon's Prometheus-backed `Metrics` struct implements the hook.

For YAML-driven configuration, use the `enrichment::config` loader: `load_enrichers_file(path)` parses an enrichers config file into an `EnrichersFile`, and `build_enrichers(file)` or `build_enrichers_full(file, EnricherResources, metrics)` turns it into an `EnrichmentPipeline` (validating template namespaces and bespoke types). Pass `EnricherResources { source_cache, stix_store }` when building `lookup` or `stix` enrichers. The daemon and the MCP server's `evaluate_events` tool share this loader.

`StixEnricher` rejects a rendered `text_search` term shorter than `MIN_TEXT_SEARCH_CHARS` (3), compares the term as `StixEnricherQuery::text_match` says (`rstix::store::TextMatch`: substring, token, or exact; `text_match` in YAML), and runs the store query on the blocking pool under the enricher timeout. {{ added "unreleased" }}

Enricher templates resolve `${detection.fields.<name>}` from the event when the rule did not match on `<name>`, and `${detection.event.*}` always reads the event, so both need the event retained on the result. When you build your own engine, pass `pipeline.needs_event()` to `RuntimeEngine::set_include_event` (or `LogProcessor::set_include_event`), and call `strip_auto_retained_event` on each result after `pipeline.run` unless you want events delivered: {{ added "0.28.0" }}

```rust
use rsigma_runtime::{EnrichmentPipeline, LogProcessor, strip_auto_retained_event};

fn wire(processor: &LogProcessor, pipeline: &EnrichmentPipeline) {
    processor.set_include_event(pipeline.needs_event());
}

async fn enrich(pipeline: &EnrichmentPipeline, results: &mut Vec<rsigma_eval::EvaluationResult>) {
    pipeline.run(results).await;
    for result in results.iter_mut() {
        strip_auto_retained_event(result);
    }
}
```

Only `build_enrichers` and `build_enrichers_full` compute `needs_event`. A pipeline assembled by hand with `EnrichmentPipeline::new` always reports `false`, so if your enrichers render `${detection.fields.*}` or `${detection.event.*}`, call `set_include_event(true)` yourself. {{ added "0.28.0" }}

For the operator-facing schema, the seven primitives, and the recipe catalog, see [Enrichers](../guide/enrichers.md).

## Custom metrics

Implement `MetricsHook` to ship metrics into your own registry. `NoopMetrics` is a no-op implementation suitable for tests and embedders that do not care. The daemon's own `prometheus`-backed implementation lives in `rsigma-cli/src/daemon/metrics.rs` and is a good template. The hook methods mirror the [Prometheus metrics](../reference/metrics.md) the daemon exposes.

```rust
use rsigma_runtime::{LogProcessor, MetricsHook};
use std::sync::Arc;

struct MyMetrics { /* fields */ }

impl MetricsHook for MyMetrics {
    // Implement the methods you care about. See the trait definition on docs.rs
    // for the full surface.
}

let processor = LogProcessor::new(engine, Arc::new(MyMetrics { /* ... */ }));
```

## Dynamic source resolution

The `SourceResolver` + `TemplateExpander` pair is exposed so you can drive it standalone, for example to validate a pipeline's sources from a CI step or to refresh source values from a custom event loop:

```rust
use rsigma_runtime::{DefaultSourceResolver, SourceResolver};
use rsigma_eval::pipeline::sources::DynamicSource;

let resolver = DefaultSourceResolver::new();
// `source` is a DynamicSource loaded from a standalone sources YAML file.
let value = resolver.resolve(&source).await?;
```

The full reusable-source spec (types, data formats, extract languages, refresh policies) lives in [Dynamic Sources](../reference/dynamic-sources.md). `RefreshScheduler` runs the periodic refresh policies; `TemplateExpander` substitutes `${source.X}` references into pipelines, and `lookup` enrichers can read the same `SourceCache`.

`LogProcessor::rebuild_from_sources` loads rules again from cached source values (`SourceFetch::CacheFirst`) and leaves the current engine in place when that load fails. `WatchlistRegistry` holds the unexpired indicators for `type: watchlist` sources. After a successful reload or rebuild, `apply_reference_limits` sets each watchlist's cap from the pipelines that loaded, and `restore` reports how many saved rows were left out because the source was already at that cap. `SourceResolver::cached` and `store_cached` let a push update the cache that a later rebuild or lookup reads. {{ added "0.28.0" }}

With the `nats` feature, `DefaultSourceResolver::with_nats_config` (or `set_nats_config`) gives `type: nats` sources the authentication and TLS settings of a `NatsConnectConfig`; its `url` is ignored, because each source names its own server. `SourceResolver::nats_connect_config` exposes them, and `RefreshScheduler` reads them from the resolver for the push subscriptions it opens, so a resolver that wraps another must forward the method. `NatsConnectConfig::connect_to(url)` connects to another server with those settings; with `require_tls`, a server that does not offer TLS fails before any credential or subscription is sent. `sources::nats::resolve_nats_initial` takes the `NatsConnectConfig` as its first argument, and `sources::refresh::nats_control_loop` takes a `NatsConnectConfig` naming the control server instead of a URL. {{ added "unreleased" }}

With the `stix-source` feature, `DefaultSourceResolver::prepare_taxii` builds the TAXII clients before the first resolve. `with_stix_clock` fixes the clock used for indicator lifecycle. File and HTTP sources with `format: stix` use the same build. Array values escape `\`, `*`, and `?`, and the `indicators` keys stay raw. A TAXII poll reads a `PollBudget` derived from `max_indicators` and `page_size`, and the next refresh continues when that poll stops with an added-date. Indicators past the cap stay while the retained set is under twice `max_indicators`. The feature-off resolver rejects both with an error that names `stix-source`. {{ added "0.28.0" }}

`RefreshScheduler::requests` returns a `RefreshRequests` handle whose `request_source` and `request_all` never fail or drop a request: requests coalesce per source, and one made while the source resolves runs it once more afterwards. A watchlist resolves without taking one of the `MAX_CONCURRENT_RESOLVES` slots. `resolve_all_cache_first` reads a watchlist with no cached value from its registry and fetches every other source with none, optional or required. `resolve_all_cache_first_with_previous` also takes `previous`, the values the running rules were built from: an optional source with no cached value keeps its value there without a fetch, and only a source in neither is fetched, so clearing a cache entry never empties the rules that use it. Rule rebuilds use it. `RuntimeEngine::resolved_sources` returns the values the loaded pipelines were expanded with and `set_resolved_sources` sets them; `LogProcessor` carries them across a reload. `RuntimeEngine::pipelines` returns the pipelines the loaded rules were built with, sources expanded, and `configured_pipelines` the pipelines as configured, which every load expands again, so a reload of pipelines given in memory applies new source values. `DefaultSourceResolver::invalidate` drops a cached value and, through `WatchlistRegistry::mark_cache_cleared`, marks a watchlist pending until a resolve stores it again. `WatchlistRegistry::mark_changed`, `values_at`, `mark_applied`, and `status` track the revision a watchlist is at and the one the source cache holds (`WatchlistStatus`), and `MetricsHook::on_watchlist_applied` reports the delay. `LogProcessor::knows_rule(tenant, rule_id)` and `RuntimeEngine::rule_identities` (a `RuleIdentities`, with `contains` and `evaluates(tenant, rule_id)`) give the identities of the loaded rules and the tenants each evaluates: a rule counts for a tenant when an unbound ruleset or one bound to that tenant holds it. `DispositionConfig::max_rules` (default `DEFAULT_MAX_RULES`) caps the rules each tenant counts, with `IngestOutcome::RuleCapReached` past it, and `DispositionConfig::max_rules_total` (default `DEFAULT_MAX_RULES_TOTAL`) caps the rules counted across all tenants, with `IngestOutcome::TotalRuleCapReached` past it; `Disposition::from_raw` enforces `MAX_DISPOSITION_ID_BYTES` and `MAX_DISPOSITION_CLOCK_SKEW_SECS`; `DispositionStore::prune` returns the rule ids it emptied, and `rule_ids` lists the tracked ones. {{ added "unreleased" }}

`resolve_all`, `resolve_all_with_state`, `resolve_all_cache_first`, and `resolve_all_cache_first_with_previous` resolve up to `MAX_CONCURRENT_RESOLVES` (8) sources at once and still return the first required failure in input order. `RefreshScheduler` resolves each triggered source in its own task and publishes its value when it lands, so `RefreshResult::resolved` holds the latest value of every source refreshed so far rather than only the last trigger's sources. A panic inside `SourceResolver::resolve` fails only that source, as `SourceErrorKind::Panic`. A TAXII poll is capped by the source's `poll_timeout`. {{ added "unreleased" }} `DefaultSourceResolver` parses each payload on the blocking pool within the source's `timeout` (default 30 seconds), failing that source with `SourceErrorKind::Timeout` past it, and `sources::file::resolve_file` parses within the 30-second default. {{ added "unreleased" }} Every format's parser checks that deadline itself every 1024 values, rows, or lines, so a timed-out parse stops instead of finishing in the background. `sources::file::parse_data_with` parses under a `ParseLimits` (the payload's size cap and the deadline): at most `MAX_CSV_ROWS` (100,000) rows, `MAX_CSV_COLUMNS` (256) columns, and `MAX_CSV_HEADER_BYTES` (256) per column name, at most `MAX_YAML_NODES` (1,000,000) YAML values after alias expansion, and parsed CSV or YAML text of at most `PARSE_OUTPUT_FACTOR` (4) times the cap, failing with `SourceErrorKind::ResourceLimit` past one. `parse_data` applies the same limits with a cap of the larger of the payload's length and `MAX_SOURCE_RESPONSE_BYTES`. {{ added "unreleased" }}

## Error handling

`RuntimeError` from `thiserror` wraps `EvalError`, `SigmaParserError`, `io::Error`, and `SourceError`. Per-event errors (failed input parse, sink write) are surfaced through the result types instead of aborting; the daemon's optional DLQ collects them.

## See also

- [Streaming Detection](../guide/streaming-detection.md) for the operator-facing daemon walkthrough.
- [Architecture](../reference/architecture.md) for the runtime data flow.
- [Dynamic Sources](../reference/dynamic-sources.md) for the source spec.
- [Dynamic Pipelines](../reference/dynamic-pipelines.md) for pipeline binding.
- [`rsigma-runtime` README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-runtime/README.md).
- [docs.rs/rsigma-runtime](https://docs.rs/rsigma-runtime).
