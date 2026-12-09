---
description: "Reference for rsigma engine daemon: run Sigma detection as a long-running service with hot-reload, health checks, Prometheus metrics, and persistent state."
sandbox: streaming
---

# `rsigma engine daemon`

{{ added "0.12.0" }}

Run as a long-running daemon with hot-reload, health checks, and Prometheus metrics.

## Synopsis

```text
rsigma engine daemon [OPTIONS] [--rules <RULES> | --ruleset <NAME> [--ruleset <NAME> ...]]
```

## Description

Loads rules and pipelines, opens an event source, evaluates events as they arrive, fans the detections out to one or more sinks, and stays alive until it receives `SIGTERM`/`SIGINT`. Reloads rules, pipelines, and the enrichers, alert-pipeline, and risk files on file change, `SIGHUP`, or `POST /api/v1/reload`. The file watcher follows `.yml` and `.yaml` changes under the rules path and in the directories that hold the `-p` pipeline files and the `--enrichers`, `--alert-pipeline`, and `--risk` files. {{ added "0.28.0" }} It does not watch TLS files, which reload on `SIGHUP` or `POST /api/v1/reload`. `--source` files are watched like rules and reload on file change, `SIGHUP`, and `POST /api/v1/reload`; `--webhook` files are read once at startup. {{ added "0.30.0" }} The `--maintenance` file is re-read on every reload, but the watcher does not follow its directory, so an edit to it alone needs `SIGHUP` or `POST /api/v1/reload`. {{ added "0.30.0" }} A reload with an invalid file keeps the previous configuration. Exposes Prometheus metrics, REST control endpoints, and OTLP log ingestion on the same `--api-addr`.

This is the long-running counterpart of [`engine eval`](eval.md). Use it when you need state to survive restarts, hot-reload across rule changes, or a Prometheus-scrapeable detection engine.

For narrative coverage see [Streaming Detection](../../guide/streaming-detection.md). For NATS-specific operations (auth, replay, consumer groups, DLQ) see [NATS Streaming](../../guide/nats-streaming.md).

The same daemon can run inside a host process instead of as a separate binary: from Python with `rsigma.Daemon` (see [Python](../../library/python.md#the-daemon-in-process)), or from Rust with `rsigma::embed` (see [Embedding](../../library/embedding.md#the-embedded-daemon)). It takes these flags, reads events the host pushes through the `embedded://` input, and hands results back through the `embedded://` output. `embedded://` is rejected on the command line. {{ added "0.30.0" }}

## Flags

### Required

| Flag | Description |
|------|-------------|
| `-r, --rules <RULES>` | Path to a Sigma rule file or directory of rules (recursive). May also be supplied via `daemon.rules` in a config file. Conflicts with `--ruleset`. Each real file loads once, and links that resolve outside the directory are skipped with a warning unless the global `--follow-external-links` is set; the file watcher follows links only with that flag, and hot-reload keeps it ([Directory loading](../../reference/security.md#directory-loading)). {{ added "0.29.0" }} Also reads [IR documents](../../guide/ir-documents.md), alone or in directories and ruleset sources; editing a `.json` document under a rules directory, or a document named as a rule file, triggers a hot reload like a YAML change. {{ added "0.30.0" }} |
| `--ruleset <NAME>` | Named rulesets from the configuration, evaluated side by side. Repeatable. May also be supplied via `daemon.rulesets` (with optional `when` schema bindings). Conflicts with `--rules`. {{ added "0.28.0" }} |

### Several rulesets

{{ added "0.28.0" }}

Repeat `--ruleset` to run several named rulesets side by side. Each ruleset keeps its own engines, pipelines, and correlation state, and every result carries a `ruleset` field. The configuration can supply the list with schema bindings:

```yaml
rulesets:
  win_a:
    sources: [rules/windows]
  cloud:
    sources: [rules/cloud]

daemon:
  rulesets:
    - win_a
    - name: cloud
      when:
        schemas: [aws_cloudtrail]
```

`when` binds a ruleset to classified schema names. Events with no classified schema reach only unbound rulesets. A CLI `--ruleset` list replaces the configured list and carries no `when`. The ruleset list and definitions are read once at startup; changing them needs a restart. Rule, overlay, and pipeline files hot-reload. `--schema-routing` is allowed with exactly one ruleset and only when it declares no pipelines.

`GET /api/v1/status` and `GET /api/v1/rules` gain a `rulesets` array with per-ruleset rule counts and `when` bindings; `rules_path` is omitted in ruleset mode. `rsigma engine status` renders the same values. The daemon exports `rsigma_ruleset_rules_loaded`, `rsigma_ruleset_matches_total`, and `rsigma_ruleset_events_skipped_total`.

### Rule loading

| Flag | Default | Description |
|------|---------|-------------|
| `--strict-rules` | off | Refuse to load a rule set in which any rule fails to parse. Config-file equivalent: `daemon.engine.strict_rules`. {{ added "0.26.0" }} |
| `--runtime-placeholders <POLICY>` | `warn` | What a load does with rules that fill [`expand` placeholders](../../reference/modifiers.md#placeholders-and-expand) from event fields at match time. `warn` logs one warning per rule on every load (with `rule_id`, `rule_title`, `ruleset`, and `placeholders` fields), `allow` loads them silently, and `reject` refuses the load as for a compile error. `rsigma_runtime_placeholder_rules` counts them under every policy. Config-file equivalent: `daemon.engine.runtime_placeholders`. {{ added "0.29.0" }} |
| `--runtime-placeholder-budget <STEPS>` | `1000000` | Steps one rule evaluation may spend on runtime placeholder and `fieldref` comparisons; see [Runtime placeholder budget](../../reference/modifiers.md#runtime-placeholder-budget). A comparison that runs out is undecided: a rule left undecided fires with `"evaluation": "undecided_budget"`, counted in `rsigma_eval_undecided_total`, and a filter left undecided does not suppress the detection. Each rule evaluation that ran out counts in `rsigma_runtime_placeholder_budget_exceeded_total`, and the daemon logs a warning naming the rule on the 1st, 2nd, 4th, 8th, and later powers of two. Config-file equivalent: `daemon.engine.runtime_placeholder_budget`. {{ added "0.29.0" }} |

Rules that fail to parse are logged, left out of the loaded rule set, and counted on `rsigma_rule_parse_errors`. A load in which every rule fails to parse is refused, and so is any load with a parse error under `--strict-rules`. A refused path-mode load at startup exits with code `2`, the same as a compile error; a refused ruleset-mode load exits with code `3`. A refused reload keeps the current rules active and increments `rsigma_reloads_failed_total`. A rules path with no rules and no parse errors still loads, with a warning. {{ added "0.26.0" }} A load refused by `--runtime-placeholders reject` behaves the same way. {{ added "0.29.0" }}

### Configuration

| Flag | Default | Description |
|------|---------|-------------|
| `--config <PATH>` | unset | Load a specific YAML config file instead of running the [discovery chain](../../reference/configuration.md#discovery). CLI flags still take precedence over file values. Unlike a discovered `./rsigma.yaml` or `.rsigmarc`, this file may set sources, enrichers, sinks, webhooks, API auth, and the other keys listed in [Project config trust](../../reference/configuration.md#project-config-trust). {{ added "0.27.0" }} |
| `--dry-run` | off | Print the effective `daemon` section (defaults < file < env) and exit `0` without binding any port. |
| `--allow-skipped-config` | off | Start even when config discovery skipped the system or user config file because another account could have written it. Without it the daemon exits with code 3 rather than run without the operator's settings, such as its API guards (see [File ownership](../../reference/configuration.md#file-ownership)). Flag only. {{ added "0.29.0" }} |

### Event input

| Flag | Default | Description |
|------|---------|-------------|
| `--input <URL>` | `stdin` | Event source. Schemes: `stdin`, `http` (accepts `POST /api/v1/events`), `nats://<host>:<port>/<subject>`, and on Unix `unix:///path/to.sock` (newline-delimited events over a Unix domain socket). |
| `--stdin-mode <MODE>` | `batch` | How a stdin input ends (config `daemon.input.stdin_mode`). `batch` exits at end of input and reports the [batch result](#batch-runs) in the exit code. `stream` keeps the daemon running after end of input until a shutdown signal, restores state like the other inputs, and exits `0`. Ignored for other inputs. {{ added "0.28.0" }} A stdin read error ends a stream-mode daemon as well: readiness drops, the events already read drain, and it exits `4`. {{ added "0.29.0" }} |
| `--input-format <FORMAT>` | `auto` | Input log format: `auto`, `json`, `syslog`, `plain`. With features: `logfmt`, `cef`. |
| `--syslog-tz <OFFSET>` | `+00:00` | Timezone offset for RFC 3164 syslog (`+HH:MM` or `-HH:MM`). |
| `--syslog-strip-bom <BOOL>` | `true` | Strip a leading UTF-8 BOM (`U+FEFF`) from RFC 5424 syslog messages. RFC 5424 treats the BOM as an encoding marker, not content. Pass `--syslog-strip-bom false` to keep it byte-for-byte. |
| `--jq <JQ>` | unset | `jq` filter to extract the event payload from each JSON object. Mutually exclusive with `--jsonpath`. The `env` builtin is not available. {{ added "0.27.0" }} Neither are `halt` and `halt_error`, which would stop the daemon. {{ added "0.29.0" }} |
| `--jsonpath <JSONPATH>` | unset | JSONPath ([RFC 9535](https://www.rfc-editor.org/rfc/rfc9535)) query to extract the event payload. |
| `--otlp-max-records <N>` | `10000` | Most log records one OTLP request (`POST /v1/logs` or gRPC) may carry, also `daemon.input.otlp_max_records`. A request with more is refused before it is decoded, and again from the decoded request, with HTTP `413` or gRPC `RESOURCE_EXHAUSTED`. Must be at least 1. Requires a `daemon-otlp` build. See [OTLP Integration: Request limits](../../guide/otlp-integration.md#request-limits). {{ added "0.29.0" }} |

#### Line input

Stdin, `unix://`, and `POST /api/v1/events` read one event per line. {{ added "0.29.0" }}

- A line may be up to 1 MiB, not counting its `\n` or `\r\n` terminator. A longer line is dropped as it arrives, without being held in memory, and counted in `rsigma_input_dropped_total{reason="too_long"}`; `POST /api/v1/events` instead refuses the whole request with `413` before it forwards any line, so a retry cannot duplicate events. It then frames and forwards the body 64 KiB at a time, so a body of many short lines is never held as lines all at once. {{ added "0.29.0" }}
- A `unix://` source reads at most 1024 connections at once; further clients wait in the listen backlog until a connection closes. {{ added "0.29.0" }}
- Bytes that are not valid UTF-8 are replaced with `U+FFFD` and the line is evaluated, so one bad line never stops a source or fails a batch. Each such line counts in `rsigma_input_invalid_utf8_total`.
- Only an I/O error or the end of input stops a source. A stdin read error counts in `rsigma_input_source_failed_total{source="stdin"}`, marks `/readyz` not ready, and makes the daemon exit `4` in both stdin modes.

A NATS message is settled when it carries no event, so it never holds the consumer's ack window: an empty or whitespace-only message is acked and one over 1 MiB is terminated so the server stops redelivering it. Both count in `rsigma_input_dropped_total` (`reason="blank"` and `reason="too_long"`). A payload that is not valid UTF-8 is evaluated with the invalid bytes replaced. {{ added "0.29.0" }}

### Output sinks and DLQ

| Flag | Default | Description |
|------|---------|-------------|
| `--output <URL>` | `stdout` | Detection sink. Schemes: `stdout`, `file://<path>`, `nats://<host>:<port>/<subject>`, `otlp(s)://<host>:<port>` (OTLP/gRPC), `otlphttp(s)://<host>:<port>` (OTLP/HTTP, posts to `/v1/logs`); the `s` variants use TLS. On Unix, `unix:///path/to.sock` writes NDJSON to a local collector socket. Repeatable for fan-out. Query params: `?on_full=drop` (best-effort), `?format=ndjson\|ocsf` (line and OTLP sinks; see [OCSF Findings](../../guide/ocsf-findings.md)), `?ocsf_version=<v>` (only with `format=ocsf`; default `1.1.0`), `?ocsf_incident_class=2004\|2005` {{ added "0.28.0" }} (only with `format=ocsf`; `2005` emits incidents as [Incident Findings](../../guide/ocsf-findings.md#incident-finding-class-2005), default `2004`; `2005` also requires `?ocsf_assignee_group=<name>`, which is rejected on class 2004 and on OTLP), `?compression=gzip` (OTLP), `?timeout=<duration>` {{ added "0.25.0" }} (OTLP per-attempt export deadline, default `10s`), and for TLS `?ca=`, `?client_cert=`, `?client_key=` (PEM paths, the last two for mutual TLS) and `?tls_domain=` (SNI override). OTLP schemes require the `daemon-otlp` build. |
| `--dlq <URL>` | unset | Dead-letter queue for events that fail parsing or sink delivery. Same schemes as `--output`. When unset, parse failures are counted on `rsigma_events_parse_errors_total` and discarded, and delivery failures are discarded with a rate-limited `warn` log that carries how many were dropped. {{ added "0.25.0" }} |
| `--include-event` | off | Embed the full event JSON in every detection match. Enrichers that read `${detection.fields.*}` or `${detection.event.*}` do not need it: the daemon retains events for them automatically and strips them before delivery (see [Enrichers](../../guide/enrichers.md#kind-and-template-namespaces)). {{ added "0.28.0" }} |
| `--match-detail <LEVEL>` | `off` | Match-detail verbosity: `off` (field + value only), `summary` (adds matcher kind, selection, case sensitivity, and reports keyword/absence matches), or `full` (also records the matched pattern). Also settable via `daemon.engine.match_detail`. See [Evaluating Rules](../../guide/evaluating-rules.md#match-detail). |
| `--pretty` | off | Pretty-print JSON output. |
| `--sink-retry-max <N>` | `3` | Max delivery retries per sink before routing the result to the DLQ. |
| `--sink-backoff-base-ms <MS>` | `100` | Base backoff for the first sink delivery retry. |
| `--sink-backoff-max-ms <MS>` | `5000` | Backoff ceiling for sink delivery retries. |
| `--sink-batch-max <N>` | `64` | Max results drained into one sink delivery batch. Must be at least 1. Stdout, `file://`, `unix://`, NATS, and OTLP sinks deliver a drained batch together: one write for the line sinks, every JetStream publish before the acks are awaited for NATS, and one export request for OTLP. Webhooks still post one request per result. {{ added "0.28.0" }} |
| `--sink-batch-flush-ms <MS>` | `0` | How long a batch smaller than `--sink-batch-max` waits for more results before it is delivered. `0` delivers whatever is queued at once; a positive value trades that much latency for larger batches. {{ added "0.28.0" }} |

Each sink serializes in its own wire format. The default is RSigma's native NDJSON; `?format=ocsf` emits [OCSF Detection Finding](../../guide/ocsf-findings.md) (class 2004) JSON instead, one finding per line. The parameter is accepted on `stdout`, `file://`, `nats://`, and `unix://` sinks only, and `format=` on an OTLP spec, the `--dlq`, or the `daemon.api.audit.sink` fails startup, as does an unknown value.

Each `--output` sink runs its own bounded queue and worker: results are delivered with bounded exponential-backoff retry, and a result is sent to the DLQ only after retries are exhausted. Fan-out is isolated up to each sink's queue depth, so a slow sink does not immediately stall the others; a slow durable sink eventually applies backpressure, the cost of preserving at-least-once delivery. An acknowledgment is released to the source only once every sink has committed the result, and `?on_full=drop` opts a sink out of that contract in favor of never stalling. A sink commits a failed result by handing it to the DLQ writer, so the ack does not wait for the DLQ sink's write; a failed DLQ write is logged and counted on `rsigma_dlq_write_failures_total`. {{ added "0.25.0" }} The file and `unix://` sinks write each result's lines in one go and do not repeat lines a failed attempt already wrote when they retry it; a line a failed file write cut off is ended before anything else is appended. {{ added "0.25.0" }}

A sink that acts on only part of the stream (a `tenant=<id>` sink, an OTLP sink, which carries no incidents, or a webhook with a `kind` and `scope`) is offered only what it acts on: the dispatcher checks before it queues a result or incident, so skipped traffic never takes a queue slot or holds that sink's share of the acknowledgment. When a `?on_full=drop` queue is full, the dropped item is counted on `rsigma_sink_dropped_total`, a rate-limited `warn` names the sink, rule id, and level, and a DLQ record of the sink's in-scope results is queued when the DLQ channel has room (the dispatcher never waits for it). When a sink gives up on a result, the DLQ record holds only the results that sink had not delivered (lines a failed write did not complete, messages JetStream did not confirm, webhook requests not yet posted), so replaying it repeats nothing that went out. {{ added "0.29.0" }}

A worker makes the first attempt for a drained batch together and retries each failed result on its own, in order, with the same retry budget, backoff, and DLQ routing as a single result. Results a failed line write never reached are not counted as failed; each gets its own attempt after the cut-off result settles. Retries do not repeat what a sink knows went out: stdout, file, and `unix://` sinks skip the lines a failed write delivered, and a stdout line cut off by a failure is ended before the next write; NATS publishes only the messages JetStream did not confirm; a webhook posts only the results that did not go out. Delivery stays at-least-once, so a message whose ack was lost, or a request that timed out after the receiver took it, is sent again. NATS publishes a whole batch before it awaits the acks, so a message retried after a failed ack can land after messages published after it. When a whole NATS or OTLP batch fails, for example because the OTLP export request fails or the NATS stream cannot be reached, each result in it is retried separately, with its own backoff, and counts its own retry on `rsigma_sink_retries_total`. Those retries run one after another, so the backoffs of one failed batch add up before its last result is delivered. Log records a collector rejects in a partial success are not retried, as the OTLP specification asks; they are counted on `rsigma_sink_otlp_rejected_records_total` and logged in a warning at most once every 10 seconds. {{ added "0.28.0" }}

Acknowledgment guarantees differ by transport. NATS is durable at-least-once: results un-acked at shutdown are redelivered on restart. The HTTP and OTLP push receivers are at-most-once on ingest, since the request is accepted as soon as the event is queued.

### Pipelines and dynamic sources

| Flag | Description |
|------|-------------|
| `-p, --pipeline <PIPELINES>` | Processing pipeline(s) to apply. Builtin names (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`) or YAML file paths. Repeatable. |
| `--source <FILE_OR_DIR>` | External source file(s) or directory of source files. Repeatable. Loads reusable dynamic source declarations for pipelines and `lookup` enrichers independently of any pipeline file. A file path loads one YAML file with a top-level `sources:` block; a directory path loads all `*.yml`/`*.yaml` files in it, alphabetically. Source IDs must be unique across every `--source` file (pipeline-embedded `sources:` blocks were removed in v0.19.0; see [Dynamic Sources](../../reference/dynamic-sources.md)). A `.yml`/`.yaml` file given here, or a top-level file of a directory given here, reloads the declarations on the same debounced full reload as rules; `SIGHUP` and `POST /api/v1/reload` apply them too. The paths themselves are read at startup. {{ added "0.30.0" }} |
| `--allow-remote-include` | Allow `include:` directives in pipelines to reference remote (HTTP/NATS) sources. Off by default for security. |
| `--egress-policy <default\|strict\|permissive>` | HTTP egress policy applied to dynamic-source and enrichment HTTP clients. `default` (the default) blocks link-local (`169.254.0.0/16`, `fe80::/10`, includes cloud-metadata `169.254.169.254`) and known cloud-metadata addresses (`fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200`). `strict` additionally blocks loopback and RFC1918 private. `permissive` allows everything. Enforced at DNS resolution time so DNS rebinding cannot defeat host-string checks, and on IP-literal request URLs and every redirect hop, which skip DNS. {{ added "0.27.0" }} Also applies to TAXII sources, webhooks, and OTLP sinks. {{ added "0.29.0" }} Behind an HTTP proxy (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, with `NO_PROXY` hosts going direct) each destination is checked before the request reaches the proxy, including the addresses its host resolves to locally and cloud-metadata host names, and redirects are followed one hop at a time with the same check. {{ added "0.29.0" }} See [Security](../../reference/security.md#http-egress-policy-ssrf-defense). |

### Post-evaluation enrichment

| Flag | Description |
|------|-------------|
| `--enrichers <PATH>` | YAML file declaring post-evaluation enrichers. Hot-reloaded on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`; failed reloads keep the previous pipeline active. See [Enrichers](../../guide/enrichers.md) for the schema, the seven primitives, and the recipes catalog. While a loaded enricher reads `${detection.fields.*}` or `${detection.event.*}`, the daemon retains each detection's event for it and strips the event after enrichment unless `--include-event`, capture, or the rule's `rsigma.include_event` asks for it; the effective value is logged when a reload changes it. {{ added "0.28.0" }} |
| `--stix-store <DIR>` | Local [`FsStore`](../../library/rstix.md#rstix-graph-marking-store) root for enrichers with `type: stix` (`stix-enrich` feature). Same layout as [`taxii sync`](../../cli/taxii/sync.md). Reloaded from disk on enricher hot-reload. Config-file equivalent: `daemon.stix_store`. {{ added "0.23.0" }} A store file that cannot be read or parsed is skipped and logged as a warning, at startup and on reload, and the other files still load. {{ added "0.29.0" }} Versions left out past 1,000 per object, and marking definitions whose file holds differing entries (the first is loaded), are logged as warnings too. {{ added "0.29.0" }} |
| `--stix-store-allow-custom` | Parse MITRE ATT&CK and other custom SDOs (`x_*` types) when loading `--stix-store` (`stix-enrich` feature). Required when the store was populated with `taxii sync --allow-custom` or `taxii store --allow-custom`. Config-file equivalent: `daemon.stix_store_allow_custom`. {{ added "0.23.0" }} Neither `daemon.stix_store` nor this key is read from a project config file. {{ added "0.29.0" }} |
| `--alert-pipeline <PATH>` | YAML file declaring the alert pipeline. It runs after enrichment and before the sinks: it silences results matching operator-defined matchers, inhibits lower-priority results while a matching source is active, deduplicates by a configurable fingerprint (first fire passes, duplicates fold, re-emit on `repeat_interval`, resolve after `resolve_timeout`), and groups survivors into incidents (`group_by` equality or an opt-in `entity_graph` union-find), annotating each pass-through result with its `incident_id` and emitting an `IncidentResult` on the `group_wait`, `group_interval`, and `repeat_interval` timers. Open incidents are readable at `GET /api/v1/incidents`; silences are managed at `/api/v1/silences`, which needs this flag and bounds API silences by `max_silence_duration` and `allow_broad_silences`. {{ added "0.27.0" }} Hot-reloaded on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`; failed reloads keep the previous pipeline active. Selector, matcher, and scope errors reject the daemon at startup. A `group.nats_subject` override must be a literal subject (no `*` or `>` token, no empty token, no whitespace) and may not overlap the input subject on the server a NATS sink shares with the input, at startup and on reload. `daemon.alert_pipeline` is ignored in a project config file. {{ added "0.29.0" }} See [Alert Pipeline](../../guide/alert-pipeline.md). |
| `--risk <PATH>` | YAML file declaring the risk-based alerting layer. It runs after enrichment and before the alert pipeline: it annotates each in-scope firing with a risk score and one or more risk objects (entities) under the reserved `risk.score` and `risk.objects` enrichment keys, accumulates risk per entity over a sliding window, and emits a high-fidelity `RiskIncidentResult` when an entity crosses the score or ATT&CK-tactic-count threshold (subject to a per-entity cooldown). Open entities are readable at `GET /api/v1/risk`. Hot-reloaded on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`; failed reloads keep the previous config active. Selector, scope, and score errors reject the daemon at startup. The `nats_subject` and `incident.nats_subject` overrides follow the same subject rules as the alert pipeline's, and `daemon.risk` is ignored in a project config file. {{ added "0.29.0" }} See [Risk-Based Alerting](../../guide/risk-based-alerting.md). |
| `--webhook <FILE_OR_DIR>` | Webhook config file (or directory of `*.yml`/`*.yaml` files) declaring template-driven HTTP output sinks. Repeatable. Each detection or correlation matching a webhook's `kind` and `scope` renders a templated URL, headers, and JSON body and POSTs it. Webhooks are best-effort (at-most-once): undeliverable results land in the `--dlq`, one result at a time, and never block the durable sinks. Validated at startup; not hot-reloaded. See [Webhooks](../../guide/webhooks.md). |

The enrichers file accepts `max_concurrent_enrichments: <N>` at the top level (default `16`), the number of detections enriched at once, plus a list of enricher entries, each declaring `kind: detection | correlation`, a primitive `type:` (`template`/`lookup`/`http`/`command`/`stix`/`mmdb`/`dns`), an `inject_field`, and primitive-specific keys (`template`, `url`/`headers`/`cache_ttl`, `command`, `source`/`extract`/`default`, `stix_id`/`text_search`/`attack_technique`/`type_filter`, `db_path`/`fields`, `record_type`/`nameservers`/`negative_cache_ttl`/`cache_max_entries`, ...). Cross-namespace template references are rejected at startup with a clear error pointing at the offending field. Keys that are unknown, or that do not apply to an entry's `type:`, are rejected at load with an error naming the key, and the same holds for unknown keys in webhooks and risk files. {{ added "0.28.0" }}

A `stix` entry also accepts `text_match: substring | token | exact`, and its rendered `text_search` term must be at least three characters long; see [`stix`: local STIX store lookup](../../guide/enrichers.md#stix-local-stix-store-lookup). {{ added "0.29.0" }}

The top-level `failure_cache_ttl: <DURATION>` (default `60s`, `0s` turns it off) sets how long a timeout or fetch failure of an `http`, `dns`, or `command` request is remembered, so later detections with the same request fail fast instead of waiting for the timeout again. Enrichment runs off the sink loop, and detections whose request is already in flight share its outcome; see [Enrichers: Concurrency and slow upstreams](../../guide/enrichers.md#concurrency-and-slow-upstreams). {{ added "0.29.0" }}

`max_concurrent_enrichments` bounds the calls to `http`, `dns`, `command`, and bespoke enrichers in flight at once, and the top-level `max_concurrent_per_enricher: <N>` (default `max_concurrent_enrichments` divided among those enrichers) bounds the calls of any one of them, so a slow upstream cannot take every call. The top-level `circuit_breaker` block (`failures`, default `10`, `0` turns it off; `window`, default `30s`; `cooldown`, default `30s`) makes an enricher whose upstream keeps failing skip its calls for the cooldown, whatever the request, then try one probe call. The top-level `queue_timeout: <DURATION>` (default: each enricher's `timeout`, must be greater than zero) sets how long a call waits for a slot; the call then gets its full `timeout`. {{ added "0.29.0" }} The breaker counts only upstream failures and slow successes, and opens when at least 20 of the last 100 calls within `window` are in, at least `failures` of them and half of them unhealthy; a skipped call records `"skipped"` for the enricher in the detection's `enrichment_status` instead of applying `on_error`, and `circuit_breaker.on_breaker_open: deliver | drop` (default `deliver`) decides whether that detection is delivered. A call that waits out `queue_timeout`, and a batch the sink cannot start enriching within it, are shed: delivered with `"shed"` in `enrichment_status` for the enrichers that call out, while `template`, `lookup`, `stix`, and `mmdb` enrichers still run. A batch no enricher applies to is delivered without waiting for an enrichment slot. See [Enrichers: Call health and the breaker window](../../guide/enrichers.md#call-health-and-the-breaker-window). {{ added "0.29.0" }} Each batch of detections is delivered, and its source events acknowledged, as soon as its own enrichment finishes rather than in arrival order; the detections of one event keep their order, and the top-level `ordered_delivery: true` restores arrival order across batches. An `http` entry also accepts `cache_max_entries` (default `10000`) and `cache_max_bytes` (default 64 MiB) to bound its response cache. {{ added "0.29.0" }}

The webhooks file (also settable as the `daemon.output.webhooks` path list) declares a list of `webhooks:` entries, each with an `id`, `kind: detection | correlation`, a `url`, optional `headers` and `body` templates, and optional `timeout`, `retry`, `rate_limit`, `scope`, and `queue_size`. Secrets are referenced via `${ENV_VAR}` rather than stored in the file. See [Webhooks](../../guide/webhooks.md) for the schema and the Slack/Teams/Discord/PagerDuty recipe catalog.

### API server

| Flag | Default | Description |
|------|---------|-------------|
| `--api-addr <ADDR>` | `127.0.0.1:9090` | Bind address for `/healthz`, `/readyz`, `/metrics`, `/api/v1/*`, and (with the `daemon-otlp` feature) `/v1/logs`. A TCP `host:port`, or on Unix `unix:///path/to.sock` for a permission-gated local socket. A `unix://` address cannot be combined with TLS (the socket file is the trust boundary) and is exempt from the plaintext and unauthenticated bind refusals. The default is loopback, so another host or a container's published port needs an explicit address such as `0.0.0.0:9090`, with TLS or `--allow-plaintext` and authentication or `--allow-unauthenticated`. {{ added "unreleased" }} |
| `--allow-plaintext` | off | Permit plaintext on a non-loopback TCP `--api-addr`. Without this flag (and without `--tls-cert`/`--tls-key`) the daemon refuses to start on any public address, in every build. {{ added "0.25.0" }} Loopback (`127.0.0.0/8`, `::1`) always allows plaintext for local development. Config-file equivalent: `daemon.api.tls.allow_plaintext`. |
| `--allow-unauthenticated` {{ added "0.25.0" }} | off | Permit an unauthenticated API on a non-loopback TCP `--api-addr`. Without this flag the daemon refuses to start on a public address unless bearer tokens (`--api-token-env` or `daemon.api.auth`) or client certificates (`--tls-client-ca`) authenticate callers. Use it only when an authenticating proxy or network policy fronts the daemon; a startup warning is logged. Config-file equivalent: `daemon.api.allow_unauthenticated`. |
| `--api-token-env <ENV_VAR>` | unset | Require bearer-token authentication on the API, with the named environment variable holding the single accepted token (full `admin` permissions). The flag names the variable, so the secret never appears on the command line; an unset or empty variable fails startup. `GET /healthz` and `GET /readyz` stay open. Mutually exclusive with the `daemon.api.auth` config block, which adds per-token roles and granular `resource:action` permissions; see [HTTP API: Authentication](../../reference/http-api.md#authentication). |
| `--api-allowed-host <HOST>` | unset | Accept this `Host` header value (a host name or `host:port`) on a TCP `--api-addr`, in addition to `localhost`, `127.0.0.1`, `::1`, and a specific bind IP. Repeatable. `*` accepts every host and needs every route except `/healthz` and `/readyz` to require a token or client certificate, so it is refused with `anonymous_permissions`. Without it, a non-loopback listener where every route needs credentials accepts every host. See [Host and Origin validation](#host-and-origin-validation). Config-file equivalent: `daemon.api.allowed_hosts`. {{ added "0.29.0" }} |
| `--api-max-connections <N>` | `1024` | Open API connections served at once. Further clients wait in the listen backlog until a connection closes. Config-file equivalent: `daemon.api.max_connections`. {{ added "0.29.0" }} |
| `--api-read-timeout <DURATION>` | `30s` | How long the API waits for a client's first bytes, each request head (including the next request on an idle keep-alive connection), and each chunk of a request body before closing the connection. Responses, including the `tap` and `tail` streams, are not limited. Config-file equivalent: `daemon.api.read_timeout`. {{ added "0.29.0" }} |

### Host and Origin validation

A TCP API listener checks the `Host` and `Origin` headers of every request before authentication and routing, OTLP included. {{ added "0.29.0" }} Without these checks, a web page open in the operator's browser could send a cross-origin `text/plain` POST to an unauthenticated loopback daemon (browsers send it without a CORS preflight), or rebind its own name to `127.0.0.1` and read the API.

- **Host.** The listener accepts `localhost`, `127.0.0.1`, `::1`, the bind IP when it is a specific address, and every `--api-allowed-host`, on any port unless the entry names one. Any other `Host` gets `403`, and a missing or malformed one `400`. A non-loopback listener where every route except the probes needs credentials (bearer tokens without `anonymous_permissions`, or `--tls-client-ca`) accepts every host unless `--api-allowed-host` narrows it; `*` asks for that explicitly and needs the same. A listener whose `daemon.api.auth` grants `anonymous_permissions` answers those routes without a token, so it accepts only the hosts listed above, like an unauthenticated one. {{ added "0.29.0" }}
- **Origin.** A request with an `Origin` header must come from `http` or `https` on an accepted host, or, when every host is accepted, from the host it addresses. Anything else, including `Origin: null`, gets `403`. Requests without `Origin` (curl, log shippers, the `rsigma` client commands) pass.
- `GET /healthz` and `GET /readyz` skip the checks, so orchestrator probes by pod address keep working.
- A `unix://` listener skips the checks; the socket file's permissions are the trust boundary.

An unauthenticated daemon reached under any other name, for example `http://rsigma:9090` behind `--allow-unauthenticated` and an authenticating proxy, needs that name in `--api-allowed-host`; a startup warning lists the accepted hosts.

### Authentication

Off by default: without `--api-token-env` or a `daemon.api.auth` config block, every route is open. {{ added "0.25.0" }} The daemon accepts that only on loopback, on a `unix://` socket, on a listener that requires client certificates (`--tls-client-ca`), or with `--allow-unauthenticated`; any other non-loopback bind refuses to start.

For anything beyond the single admin token, configure the `daemon.api.auth` block (config-file-only, like the tap and tail tuning keys): named roles as `resource:action` permission lists, per-token role assignment with env-resolved secrets, and `anonymous_permissions` for requests without a token (for example `["metrics:read"]` keeps Prometheus scraping token-free). Built-in roles: `reader`, `operator`, `ingest`, `admin`. The per-route permission table, role definitions, and failure semantics (401 vs 403, the `rsigma_api_auth_failures_total` counter) are documented in [HTTP API: Authentication](../../reference/http-api.md#authentication); the threat-model discussion is in [Security: Daemon API authentication](../../reference/security.md#daemon-api-authentication).

```yaml
daemon:
  api:
    auth:
      anonymous_permissions: ["metrics:read"]
      tokens:
        - name: grafana
          role: reader
          token_env: RSIGMA_API_TOKEN_GRAFANA
        - name: shipper
          role: ingest
          token_env: RSIGMA_API_TOKEN_SHIPPER
```

On a non-loopback TCP listener, pair authentication with TLS (below) or a TLS-terminating proxy so tokens are never sent in cleartext.

Companion CLIs that talk to a running daemon differ in whether they send a bearer token: [`engine incidents export`](incidents-export.md) does (`RSIGMA_API_TOKEN` or `--auth-token-env`); [`engine status`](status.md), [`engine tap`](tap.md), and [`engine tail`](tail.md) do not. When authentication is enabled, grant those surfaces via `anonymous_permissions` or call the HTTP endpoints with an explicit `Authorization` header.

### Audit trail (config-file-only)

When `--state-db` is set, the daemon records control-plane mutations (reload, silences, dispositions, observer resets, and similar) and serves them at `GET /api/v1/audit`. Data-plane ingest is never recorded. Tune or disable with the `daemon.api.audit` block (`enabled`, `max_entries`, `max_age`, `max_body_bytes`, `rate_limit`, optional `sink`); enabling audit without a state database fails startup. `max_entries` is a hard cap shared among principals (one token, whatever tenants its writes name), so one caller over its share evicts only its own rows. `rate_limit` (`requests`, default `600`, `0` turns it off; `per`, default `1m`) refuses a token's audited writes over the limit with `429` and records each window's refusals as one summary row. {{ added "0.29.0" }} The optional `sink` is a detection-style sink URL that receives audit JSON lines with `on_full=drop` appended when absent; `?format=` is rejected on it. See [HTTP API: Audit trail](../../reference/http-api-state.md#audit-trail).

### TLS (requires the `daemon-tls` build feature)

When TLS is configured, the daemon terminates TLS in-process for every protocol on `--api-addr` (HTTP REST API, `/metrics`, OTLP/HTTP, OTLP/gRPC). The negotiation advertises both `h2` and `http/1.1` via ALPN so legacy REST clients and modern gRPC clients share one socket.

| Flag | Env | Default | Description |
|------|-----|---------|-------------|
| `--tls-cert <PATH>` | unset | unset | PEM-encoded leaf certificate (with any intermediates) for the API listener. Requires `--tls-key`. |
| `--tls-key <PATH>` | unset | unset | PEM-encoded private key. PKCS#8, PKCS#1 (RSA), and SEC1 (EC) formats are accepted. Requires `--tls-cert`. `daemon.api.tls.cert` and `daemon.api.tls.key` are ignored in a project config file. {{ added "0.29.0" }} |
| `--tls-key-password <PASS>` | `RSIGMA_TLS_KEY_PASSWORD` | unset | Password for an encrypted `--tls-key`. Currently rejected at startup with a clear error; decrypt with `openssl rsa -in key.pem -out key-decrypted.pem` first. |
| `--tls-client-ca <PATH>` | unset | unset | PEM bundle of trusted CA certificates used to verify inbound client certificates. Enables mutual TLS: clients without a cert signed by one of the listed CAs are rejected during the handshake. Mutual TLS counts as authentication, so a public bind with it needs no bearer tokens. |
| `--tls-min-version <1.2\|1.3>` | unset | `1.3` | Minimum TLS protocol version. Drop to `1.2` only for legacy agents that cannot negotiate TLS 1.3. |
| `--tls-kx-policy <prefer-pq\|require-pq\|cnsa2>` | unset | `prefer-pq` | Key exchange policy for the API listener. `prefer-pq` advertises hybrid ML-KEM first and still reaches classical agents. `require-pq` accepts only post-quantum groups, so a classical client fails the handshake. `cnsa2` accepts only ML-KEM-1024, AES-256-GCM, and a served chain whose certificates are ECDSA P-384 or ML-DSA-87; the listener refuses to start otherwise. `require-pq` and `cnsa2` require `--tls-min-version 1.3`, because TLS 1.2 cannot negotiate ML-KEM. Config key: `daemon.api.tls.kx_policy`. The policy is fixed for the process lifetime and survives every TLS reload, like `--tls-min-version`. See [Post-quantum cryptography](../../reference/security.md#post-quantum-cryptography). {{ added "0.30.0" }} |
| `--tls-handshake-timeout <DURATION>` | unset | `10s` | How long a client may take to complete the TLS handshake before the connection is closed. Handshakes run off the accept path, at most 256 at once, so a client that connects and never sends a `ClientHello` cannot delay others. Config-file equivalent: `daemon.api.tls.handshake_timeout`. {{ added "0.29.0" }} |

Hot-reload: every reload trigger funnels through the daemon's central debounced reload task, so a single `POST /api/v1/reload` (cross-platform, including Windows), `kill -HUP <pid>` (Unix), or a YAML file change picked up by the file watcher rotates rules, pipelines, enrichers, and the TLS certificate in one pass. The active `rustls::ServerConfig` is swapped atomically via `Arc<ArcSwap<…>>`, so new handshakes pick up the rotated material without dropping inflight TLS connections. Failed reloads keep the previous certificate active, bump `rsigma_reloads_failed_total`, and log an error so a typo in the cert path cannot black-hole the listener.

Observability: the `/metrics` endpoint exposes `rsigma_tls_certificate_expiry_seconds` (signed; negative once the cert has expired), `rsigma_tls_active_connections`, `rsigma_tls_handshake_failures_total{reason="timeout"|"error"}`, and `rsigma_tls_handshakes_total{kx_group}` for completed handshakes. {{ added "0.29.0" }} {{ added "0.30.0" }} A single WARN is logged at startup (and after every reload) if the active certificate expires within 30 days.

See [TLS deployment](../../reference/security.md#tls-termination-for-the-api-listener) for more detail, including the ACME and sidecar reverse proxy alternatives that this feature replaces.

### Correlation behavior

| Flag | Default | Description |
|------|---------|-------------|
| `--suppress <DURATION>` | unset | Suppress duplicate correlation alerts within the window (`5m`, `1h`, `30s`). |
| `--action <ACTION>` | `alert` | Post-fire action: `alert` (keep state, re-alert on next match) or `reset` (clear window state). |
| `--emit-detections` | off | Emit output for rules that only feed correlations, including correlations referenced by another correlation. By default, referenced rules are emitted only when a referencing correlation has top-level `generate: true`. {{ added "0.24.0" }} |
| `--no-detections` | off | Deprecated compatibility flag. Correlation-only detections are suppressed by default. |
| `--correlation-event-mode <MODE>` | `none` | `none`, `full` (deflate-compressed full bodies), `refs` (timestamp + ID only). Results with events also carry `event_sources`, and chained correlations carry the events their child correlations retained. {{ added "0.28.0" }} |
| `--max-correlation-events <N>` | `10` | Cap on stored events per correlation window. A chained parent applies its own cap to the events its children deliver. {{ added "0.28.0" }} |
| `--max-state-entries <N>` | `100000` | Hard cap on correlation state entries across all correlations and group keys. When reached, the stalest entries are evicted to 90% capacity and a warning is logged. Absence groups with a pending obligation or an armed deadman do not count; `--max-absence-entries` bounds them. {{ added "0.29.0" }} |
| `--max-group-entries <N>` | unset | Cap on retained entries within a single correlation group's window state. Bounds within-window growth of chatty groups; oldest entries are dropped (session windows keep their span anchor). {{ added "0.25.0" }} Unset = 10,000, raised to one more than the largest threshold of an `event_count` or `value_count` condition. {{ added "0.29.0" }} |
| `--max-absence-entries <N>` | `100000` | Hard cap on absence groups with a pending obligation or an armed deadman. At the cap, a hit that would make a group pending reclaims the pending group whose next deadline is latest when that deadline is later than the newcomer's, counted in `rsigma_correlation_absence_evicted_total`, and is otherwise refused and counted in `rsigma_correlation_absence_refused_total`, so a flood of new groups never displaces a deadline that fires sooner. Refusals and evictions log a warning at most once per minute of event time. {{ added "0.29.0" }} Must not be larger than `--max-state-entries`, or the daemon exits with code 3; left at its default, it follows a lower `--max-state-entries`. {{ added "0.29.0" }} |
| `--max-future-skew <DURATION>` | `5m` | How far an event timestamp may be ahead of the wall clock. An event further ahead is skipped for correlation (detections still fire) and counted in `rsigma_correlation_future_events_skipped_total`; a smaller lead is clamped to the wall clock. Restored state gets the same bound. {{ added "0.29.0" }} |
| `--absence-max-lag <DURATION>` | `0s` | How long an absence deadline may be held while the log sources of its negated rules lag behind the tenant clock. An obligation fires once every negated source has passed its deadline, and at the latest when the tenant clock passes the deadline plus this lag. `0s` fires on the tenant clock alone. A correlation's `rsigma.absence_max_lag` overrides it. Config key: `daemon.correlation.absence_max_lag`. See [Late and delayed events](../../guide/correlations.md#late-and-delayed-events). {{ added "0.30.0" }} |
| `--absence-retract <DURATION>` | unset | How long after its deadline a fired absence alert can be retracted. A negated hit that arrives late within that horizon emits one result with `absence.status: retracted` for each alert it withdraws. Unset never retracts. A correlation's `rsigma.absence_retract` overrides it. Config key: `daemon.correlation.absence_retract`. {{ added "0.30.0" }} |
| `--reorder-window <DURATION>` | `0s` | Event-time window for reordering correlation input. Each event's correlation input is held until the tenant's watermark (its newest event time minus the window) passes it, then applied in event-time order; detections are emitted at once. An event already behind the watermark is applied at once and counted as late. Held events persist in `--state-db`. `0s` applies correlation input as it arrives. Config key: `daemon.correlation.reorder_window`. {{ added "0.30.0" }} |
| `--max-reorder-events <N>` | `100000` | Most correlation events held for reordering, across all tenants. At the cap, the incoming event's tenant releases its oldest held event early, or applies the event at once when it holds none. Must be at least 1 when `--reorder-window` is set. Config key: `daemon.correlation.max_reorder_events`. {{ added "0.30.0" }} |
| `--maintenance <PATH>` | unset | [Maintenance file](../../reference/configuration.md#maintenance-file) with static windows that suppress correlation alerts, plus the limits on windows created through [`/api/v1/maintenance`](../../reference/http-api-state.md#maintenance-windows). A file that fails to load stops startup with exit code 3. Re-read on every reload; a bad file on reload keeps the previous windows. Config key: `daemon.correlation.maintenance`, ignored in a project config file. {{ added "0.30.0" }} |
| `--stall-after <DURATION>` | unset | Stall a watched tenant that delivers no input for this long (`30s`, `5m`). Must be greater than zero, or the daemon exits with code 3. A stalled tenant gets one result with `rule_id: rsigma-input-stalled`, level `high`, and `absence.status: stalled`, and its absence clock stops advancing while it is idle; the tick after its next batch emits a `resumed` result. Stall state persists in `--state-db`. Config key: `daemon.stall_after`. {{ added "0.30.0" }} |
| `--tenancy` | off | Enable logical multi-tenancy. Requires bearer-token auth and a tenant binding on every input source; startup refuses otherwise. Equivalent to `daemon.tenancy.enabled: true`. {{ added "0.28.0" }} |
| `--max-tenant-state <N>` | unset | Per-tenant correlation state cap. At a tenant's cap, that tenant's own expired entries are evicted first, then its stalest entries. Requires tenancy. {{ added "0.28.0" }} |
| `--timestamp-field <FIELD>` | unset | Field name to prepend to the timestamp extraction list. Repeatable. |
| `--timestamp-fallback <MODE>` | `wallclock` | Behavior when no timestamp is found: `wallclock` (use wall clock time) or `skip` (skip correlation state for that event). Use `skip` for forensic replay. |

Absence correlations fire from a per-tenant event-time clock. While input is idle, a one-second tick advances each tenant with absence state by the elapsed real time, so a host that goes silent alerts after its deadline even when no further events arrive. Batches whose events are no newer than the clock, such as a stuck source replaying old records, do not restart that advance. {{ added "0.29.0" }} A streaming daemon never finalizes on shutdown. A stdin batch run (`--stdin-mode batch`) that reads to end of input without `--state-db` finalizes pending obligations like `engine eval` does, while armed deadmen stay armed. Any other end of input, such as a lost connection or a failed stdin read, leaves them pending. With `--state-db`, pending obligations, armed deadmen, and clocks persist across runs, so a cron-style `--input stdin --state-db` workflow continues where it left off. {{ added "0.29.0" }} Obligations and deadmen keep their deadlines across a restore, however long the window. {{ added "0.29.0" }}

With `--stall-after`, the idle advance stops at the stall limit: a tenant's clock moves at most that far past its last batch, so a stalled input freezes its absence deadlines instead of firing them. The daemon watches the untenanted input when tenancy is off, `daemon.input.tenant`, each `daemon.input.nats_tenants` tenant, each tenant bound to an API token, and every tenant that has delivered a batch or holds absence state. Without `--stall-after`, the idle advance is unlimited, so a long stall fires every pending obligation whose deadline passes. {{ added "0.30.0" }}

### State persistence

| Flag | Default | Description |
|------|---------|-------------|
| `--state-db <PATH>` | unset | SQLite database for persisting correlation, alert-pipeline, risk-accumulator, and watchlist-indicator state across restarts. When set, state is loaded on startup and saved periodically and on shutdown. Watchlist rows are written before the HTTP response. A restart loads at most the source cap and logs how many saved indicators were left out. The daemon refuses to start on a database that holds a trigger, a view, an extra index on an rsigma table, or an rsigma table defined differently from the ones rsigma creates, or whose `-wal`, `-shm`, or `-journal` file is a symlink. `daemon.state.db` is ignored in a project config file. See [Security: State database](../../reference/security.md#state-database). {{ added "0.29.0" }} Saved indicators of a watchlist the sources do not declare are moved to `rsigma_watchlist_removed_indicators` at startup and pruned once past their expiry or older than `daemon.state.watchlist_archive_max_age` (default `90d`). {{ added "0.30.0" }} |
| `--state-save-interval <SECONDS>` | `30` | Periodic snapshot interval. No effect without `--state-db`. |
| `--clear-state` | off | Clear stored state on startup, including watchlist indicators. With `--replay-from-*`, forces a clean slate even if the replay starts after the stored position. In a stdin batch run, the only way to start fresh when the stored state cannot be restored. {{ added "0.28.0" }} The archive of removed watchlists' indicators is cleared too. {{ added "0.30.0" }} |
| `--keep-state` | off | Force restore stored state even during replay. Use for forward catch-up where you want to preserve cross-boundary correlation windows. Mutually exclusive with `--clear-state`. |

Saved indicators of a watchlist the sources no longer declare are moved to `rsigma_watchlist_removed_indicators` and pruned once past their expiry or older than `daemon.state.watchlist_archive_max_age` (default `90d`, env `RSIGMA_DAEMON__STATE__WATCHLIST_ARCHIVE_MAX_AGE`). Re-adding the watchlist starts it empty. {{ added "0.30.0" }}

### Tenancy

See [Multi-tenancy](../../guide/multi-tenancy.md) for the binding model and the full refusal list. These keys are read at startup and are not hot-reloadable.

| Key | Default | Description |
|-----|---------|-------------|
| `daemon.tenancy.enabled` | `false` | Enable tenant isolation. Also enabled by `--tenancy`. {{ added "0.28.0" }} |
| `daemon.tenancy.quotas.correlation_state` | unset | Per-tenant correlation state cap. Also set by `--max-tenant-state`. {{ added "0.28.0" }} |
| `daemon.tenancy.quotas.active_alerts` | unset | Per-tenant active-alert cap. {{ added "0.28.0" }} |
| `daemon.tenancy.quotas.incidents` | unset | Per-tenant open-incident cap. {{ added "0.28.0" }} |
| `daemon.tenancy.quotas.risk_entities` | unset | Per-tenant risk-entity cap. {{ added "0.28.0" }} At the cap a new entity reclaims the tenant's lowest-scoring entity. {{ added "0.29.0" }} |
| `daemon.tenancy.quotas.silences` | unset | Per-tenant dynamic (API) silence cap. At the cap, `POST /api/v1/silences` returns `429`. {{ added "0.28.0" }} |
| `daemon.tenancy.quotas.maintenance` | unset | Per-tenant API maintenance window cap, applied on top of the file's `max_maintenance_windows`. At the cap, `POST /api/v1/maintenance` returns `429`. {{ added "0.30.0" }} |
| `daemon.tenancy.quotas.inhibition_sources` | unset | Per-tenant inhibition-source cap. At the cap, a new source is not tracked and counts in `rsigma_inhibit_sources_refused_total`. {{ added "0.28.0" }} |
| `daemon.tenancy.quotas.stream_sessions` | unset | Per-tenant concurrent tap and tail session cap, applied to each stream separately. At the cap, a new session returns `409`. {{ added "0.28.0" }} |
| `daemon.tenancy.quotas.capture_spool_bytes` | unset | Per-tenant share of `daemon.capture.max_spool_bytes`, in bytes. A tenant over it evicts its own oldest bundles first, and a bundle larger than it fails before commit. {{ added "0.29.0" }} |
| `daemon.tenancy.metrics_tenant_allowlist` | empty | Tenants whose match counts get their own metric label. Others count under `other`. {{ added "0.28.0" }} |
| `daemon.input.tenant` | unset | Tenant to bind to the single selected pull source (`stdin`, `unix://`, or a NATS URL with a subject). {{ added "0.28.0" }} |
| `daemon.input.nats_tenants` | empty | One tenant-bound NATS subscription per entry (`subject`, `tenant`, optional `credentials_file`). Requires a subject-less `nats://host:port` source. {{ added "0.28.0" }} |
| `daemon.rulesets[].tenants` | empty | Tenants admitted to a named ruleset. Empty means every tenant. {{ added "0.28.0" }} |
| sink `tenant=<id>` | unset | Only deliver results of one tenant to this findings sink. Refused on `--dlq` and `audit.sink`. {{ added "0.28.0" }} |
| sink `{tenant}` | unset | Render a whole NATS subject token or a whole file path component per tenant, once per findings sink. Refused on other schemes, `--dlq`, and `audit.sink`. {{ added "0.28.0" }} |
| file sink `?max_open=` | `64` | Maximum open per-tenant file handles. Only valid on a file path with `{tenant}`. {{ added "0.28.0" }} |

Each `daemon.tenancy.quotas` value must be at least 1, and setting any quota (or `--max-tenant-state`) requires `daemon.tenancy.enabled`. {{ added "0.28.0" }}

### Throughput

| Flag | Default | Description |
|------|---------|-------------|
| `--buffer-size <N>` | `10000` | Bounded mpsc capacity for source→engine and engine→sink queues, counted in events. Must be at least 1. {{ added "0.28.0" }} |
| `--batch-size <N>` | `128` | Maximum events per detection batch, capped at `--buffer-size`. Batches enable parallel detection across events. When the rule set has no correlation rules, the daemon may keep several batches in flight (see `--detect-inflight`); correlation engines stay one batch at a time. Must be at least 1. {{ added "0.28.0" }} |
| `--worker-threads <N>` | Tokio default | Tokio worker threads for ingestion, the API, and sink delivery. Unset keeps Tokio's default (`TOKIO_WORKER_THREADS`, else one per CPU core). Also `daemon.runtime.worker_threads`. {{ added "0.28.0" }} |
| `--detect-threads <N>` | `RAYON_NUM_THREADS`, else one per CPU core | Threads in the pool that parses and evaluates batches. Also `daemon.runtime.detect_threads`. {{ added "0.28.0" }} |
| `--detect-inflight <N>` | `RSIGMA_DETECT_INFLIGHT`, else scales with the detection threads (1 on one thread, up to 5 on eight or more) | Detection batches evaluated concurrently, 1 to 8, when the rule set has no correlation rules. Sink and ack order stay sequential. With correlation rules the depth is always 1, and the daemon logs why when a larger depth was requested. Also `daemon.runtime.detect_inflight`. {{ added "0.28.0" }} |
| `--drain-timeout <SECONDS>` | `5` | Seconds to wait for in-flight events to drain on shutdown. |

A zero `--buffer-size`, `--batch-size`, or `--sink-batch-max` is rejected, and so is a zero `daemon.input.buffer_size`, `daemon.input.batch_size`, or `daemon.output.batch_max` in a config file, which stops the daemon with exit code `3`. {{ added "0.28.0" }}

The flag beats the `daemon.runtime` config key, which beats the environment variable. One startup line, `Thread pools sized`, reports the effective `worker_threads`, `detection_threads`, and `detect_inflight`. {{ added "0.28.0" }}

When a source finds the event channel full, the daemon logs `Input channel full, backpressure applied` at most once every 10 seconds with a `suppressed` count of the occurrences since the previous warning, and once more when the source ends if any are pending. `rsigma_back_pressure_events_total` still counts every occurrence, for stdin, NATS, Unix socket, HTTP, and OTLP input. {{ added "0.28.0" }}

Batches that cost less than waking the detection pool are parsed and evaluated on the calling thread: detection forks across the pool once the time a batch has taken so far projects it to cost at least 500 µs, and parsing stays on the calling thread for batches under 32 KiB of input. Results and their order are the same either way. {{ added "0.28.0" }}

#### Tuning

{{ added "0.28.0" }}

Measured with `scripts/perf/stdin-daemon.sh` on an Apple M4 Pro (12 cores), stdin to stdout, medians of five runs, wall and system seconds. The all-match lane is one trivial rule that matches each of 1,000,000 events; the no-match lane is the same events and a rule that matches none; the SigmaHQ lane is the pinned 3,132-rule SigmaHQ tree over 1,000,000 Windows events (3,023,700 matches).

| Setting | all-match | no-match | SigmaHQ |
|---------|-----------|----------|---------|
| defaults | 1.32 / 1.03 | 0.36 / 0.18 | 4.93 / 7.08 |
| `--batch-size 512` | 1.40 / 2.52 | 0.33 / 0.93 | 5.02 / 3.56 |
| `--batch-size 1024` | 1.34 / 1.78 | 0.29 / 0.60 | 4.96 / 2.79 |
| `--worker-threads 2` | 1.32 / 0.96 | 0.33 / 0.13 | 4.95 / 6.95 |
| `--worker-threads 4` | 1.33 / 0.98 | 0.33 / 0.18 | 4.97 / 7.04 |
| `--detect-threads 4` | 1.29 / 0.81 | 0.53 / 0.16 | 6.22 / 2.94 |
| `--detect-threads 8` | 1.32 / 0.99 | 0.37 / 0.18 | 4.93 / 5.58 |
| `--detect-inflight 1` | 1.57 / 0.96 | 0.89 / 0.09 | 4.79 / 16.35 |
| `--detect-inflight 8` | 1.37 / 1.50 | 0.24 / 0.18 | 4.79 / 6.05 |

On that machine and these lanes:

- A larger `--batch-size` cut system time on the heavy SigmaHQ lane (7.08 s to 2.79 s at 1024) without changing wall time, and made the no-match lane faster (0.36 s to 0.29 s), while it raised system time on the trivial lanes. Measure it on your own rules before changing it.
- `--worker-threads` made no measurable difference with stdin input.
- `--detect-threads 4` slowed the SigmaHQ lane by about a quarter; 8 threads matched the default of 12 on wall time with less system time.
- `--detect-inflight 1`, the depth correlation rules force, was slower than the default on the trivial lanes and roughly level on the SigmaHQ lane at more than twice the system time. Depth 8 helped only the no-match lane.

### NATS (requires the `daemon-nats` build feature)

| Flag | Env | Description |
|------|-----|-------------|
| `--nats-creds <FILE>` | `NATS_CREDS` | NATS credentials file (`.creds`) for JWT + NKey authentication. |
| `--nats-token <TOKEN>` | `NATS_TOKEN` | NATS authentication token. |
| `--nats-user <USER>` | `NATS_USER` | NATS username (requires `--nats-password`). |
| `--nats-password <PASS>` | `NATS_PASSWORD` | NATS password (requires `--nats-user`). |
| `--nats-nkey <SEED>` | `NATS_NKEY` | NATS NKey seed. |
| `--nats-tls-cert <FILE>` | unset | TLS client certificate for mutual TLS with NATS. Setting it requires TLS, as `--nats-require-tls` does. {{ added "0.29.0" }} |
| `--nats-tls-key <FILE>` | unset | TLS client private key for mutual TLS with NATS. |
| `--nats-tls-ca <FILE>` | unset | CA certificate (PEM) the NATS server's certificate must chain to, trusted instead of the system's roots. Like a client certificate, it requires TLS. {{ added "0.30.0" }} |
| `--nats-require-tls` | off | Refuse to connect to a NATS server that does not negotiate TLS. |
| `--replay-from-sequence <SEQ>` | unset | Replay from a specific JetStream sequence number. Refused with more than one `daemon.input.nats_tenants` entry, whose streams are numbered apart. |
| `--tenant-replay-from-sequence <TENANT>=<SEQ>` | unset | Replay one tenant's stream from a sequence number of that stream; repeat it per tenant. Only with `daemon.input.nats_tenants`; the other tenants resume. {{ added "0.30.0" }} |
| `--replay-from-time <TIMESTAMP>` | unset | Replay from a wall-clock time (ISO 8601: `2026-05-15T10:00:00Z`). |
| `--replay-from-latest` | off | Start from the last existing message in the stream, then deliver new ones. |
| `--consumer-group <NAME>` | `RSIGMA_CONSUMER_GROUP` | Consumer group name for JetStream load balancing across daemon instances. |

The auth methods are mutually exclusive. See [NATS Streaming](../../guide/nats-streaming.md) for the full operational guide.

These settings apply to every NATS connection the daemon opens: the input, NATS sinks, `type: nats` dynamic sources (including a disposition pull source) and their push subscriptions, and the `rsigma.control.resolve` control subject, which listens on the server of a `nats://` input and is not started for other inputs. With `--nats-require-tls`, a server that does not offer TLS fails each of those connections before any credential or subscription is sent. {{ added "0.29.0" }}

### Performance (advanced)

| Flag | Default | Description |
|------|---------|-------------|
| `--bloom-prefilter` | off | Enable per-field bloom over positive substring needles. See [Performance Tuning](../../guide/performance-tuning.md#bloom-pre-filter-for-substring-heavy-rule-sets). |
| `--bloom-max-bytes <BYTES>` | `1048576` | Memory budget for the bloom index (1 MiB default). No effect without `--bloom-prefilter`. |
| `--cross-rule-ac` | off | Enable cross-rule Aho-Corasick. Available with the `daachorse-index` build feature. See [Performance Tuning](../../guide/performance-tuning.md#cross-rule-aho-corasick-pre-filter). |

### Field observability (advanced)

| Flag | Default | Description |
|------|---------|-------------|
| `--observe-fields` | off | Record the field keys of every event evaluated by the engine task so the `/api/v1/fields/*` endpoints can report which event fields no rule references (gap signal) and which rule fields have never appeared in an event (broken-coverage signal). Off by default; when off the engine task does not iterate event fields at all. |
| `--observe-fields-max-keys <N>` | `10000` | Hard ceiling on distinct field names tracked. Existing keys keep counting after the cap is hit; new keys are dropped and surfaced via `rsigma_fields_observer_overflow_dropped_total`. No effect without `--observe-fields`. |
| `--observe-schemas` | off | Classify every event by schema (ECS, Sysmon, Windows Event Log, CEF, OCSF, ...) and surface the per-schema breakdown and unknown rate via `GET /api/v1/schemas` and the `rsigma_events_by_schema_total` and `rsigma_events_unknown_schema_total` metrics. Off by default; when off the engine task does not classify events at all. |
| `--discover-schemas` | off | Enable schema signature discovery sampling (implies `--observe-schemas`). Records redacted, keys-only shapes of unrecognized events so `GET /api/v1/schemas/suggestions` can mine candidate signatures and the `rsigma_unknown_schema_clusters` gauge tracks how many schemas discovery would propose. Adds a per-event field-key walk for each unrecognized event, so it is not free on high-`generic_json` streams; the sample is capped, and `DELETE /api/v1/schemas` refreshes it. See [`engine discover-schemas`](discover-schemas.md) for the offline, value-aware equivalent. |
| `--schema-config <PATH>` | unset | YAML with user-defined schema signatures (merged over the built-ins) and, with `--schema-routing`, the `routing:` bindings. Used by `--observe-schemas` and `--schema-routing`. See [`engine classify`](classify.md#user-signatures) for the signature format and [Schema Routing](../../guide/schema-routing.md) for the bindings. |
| `--schema-routing` | off | Classify each event and route it to its schema's bound pipeline-set (instead of applying one pipeline set to every event); detections feed one shared correlation store, so the same entity correlates across schemas. Bindings come from the `routing:` section of `--schema-config`. |
| `--schema-partition-rules` | off | Gated: compile each platform-locked per-schema engine with only the rules whose product can apply, cutting the N-copies memory cost. Off by default. See [Per-schema rule partitioning](../../guide/schema-routing.md#per-schema-rule-partitioning). |
| `--on-unknown <POLICY>` | `warn` | Policy for events that match no schema: `warn`, `drop`, `passthrough`, or `error`. Overrides the config value. Used with `--schema-routing`. |

These schema flags may also be supplied via the `daemon.schema` block in a [config file](../../reference/configuration.md) (`observe`, `discover`, `routing`, `config`, `partition_rules`, `on_unknown`); a flag always wins over the file.

| Flag | Default | Description |
|------|---------|-------------|
| `--logsource-routing` | off | Enable conflict-based logsource pruning: skip rules whose `product`/`service`/`category` conflicts with the event's declared logsource. Fail-open. See [Logsource-Aware Evaluation](../../guide/logsource-routing.md). |
| `--logsource-field-map <MAP>` | `product=product,service=service,category=category` | Event field names each dimension is read from, as `product=...,service=...,category=...`. |
| `--event-logsource <LOGSOURCE>` | unset | Static event logsource applied when the field is absent, as `product=windows,...`, for a single-source pipeline. |

These logsource flags may also be supplied via the `daemon.logsource_routing` block in a [config file](../../reference/configuration.md) (`enabled`, `field_map`, `event_logsource`); a flag always wins over the file.

See [Observability: detection coverage](../../guide/observability.md#detection-coverage-with-observe-fields) for the operator workflow, and [HTTP API](../../reference/http-api-observability.md#field-observability) for the endpoint payloads.

### Live event tap

The daemon serves [`GET /api/v1/tap`](../../reference/http-api-observability.md#live-event-tap) (the endpoint behind [`rsigma engine tap`](tap.md)), which records a bounded window of the live event stream as a replayable NDJSON fixture. It is **disabled by default** because it can exfiltrate raw event traffic; enable it with `daemon.tap.enabled: true` and expose it only behind mTLS.

| Flag | Default | Description |
|------|---------|-------------|
| `--enable-tap` | off | Enable the tap for this run; `GET /api/v1/tap` then accepts sessions. Equivalent to `daemon.tap.enabled: true`. |

The other keys are config-file-only under `daemon.tap` (there is no flag for them):

| Key | Default | Description |
|-----|---------|-------------|
| `daemon.tap.enabled` | `false` | Accept tap sessions. Opt-in; also enabled by `--enable-tap`. |
| `daemon.tap.buffer_events` | `8192` | Per-session bounded buffer. A full buffer drops events (counted) rather than ever applying backpressure to the engine. |
| `daemon.tap.max_sessions` | `2` | Maximum concurrent capture sessions. A session over the cap is rejected with `409`. |
| `daemon.tap.max_duration` | `5m` | Largest accepted capture window. A longer `?duration` is rejected with `400`. |

The tap can exfiltrate raw events; expose the admin API only behind mTLS and redact sensitive fields. See [Security: live event tap](../../reference/security.md#live-event-tap).

### Live detection tail

The daemon also serves [`GET /api/v1/detections/stream`](../../reference/http-api-observability.md#live-detection-tail) (the endpoint behind [`rsigma engine tail`](tail.md)), which streams live detections as NDJSON. It is **disabled by default**; enable it with `daemon.tail.enabled: true`.

| Flag | Default | Description |
|------|---------|-------------|
| `--enable-tail` | off | Enable the tail for this run; `GET /api/v1/detections/stream` then accepts sessions. Equivalent to `daemon.tail.enabled: true`. |

The other keys are config-file-only under `daemon.tail`:

| Key | Default | Description |
|-----|---------|-------------|
| `daemon.tail.enabled` | `false` | Accept tail sessions. Opt-in; also enabled by `--enable-tail`. |
| `daemon.tail.buffer_events` | `8192` | Per-session bounded buffer. A full buffer drops detections (counted) rather than ever applying backpressure to the sink task. |
| `daemon.tail.max_sessions` | `2` | Maximum concurrent tail sessions. A session over the cap is rejected with `409`. |

## Triage feedback loop

The daemon serves [`POST`/`GET /api/v1/dispositions`](../../reference/http-api-state.md#dispositions), which ingest analyst verdicts and expose a per-rule false-positive ratio. It is **disabled by default**; enable it with `--enable-dispositions`, `daemon.dispositions.enabled: true`, or a configured pull source.

| Flag | Default | Description |
|------|---------|-------------|
| `--enable-dispositions` | off | Enable the loop for this run; the disposition endpoints then accept requests. Equivalent to `daemon.dispositions.enabled: true`. |
| `--disposition-source <PATH>` | none | Pull dispositions from a dynamic-source file (file, HTTP, or NATS), the same format as `--source`, whose payload is the disposition records (NDJSON or a JSON array). Refreshed per the source's policy; redelivery is idempotent. Implies the loop is enabled. Overrides `daemon.dispositions.source`. See [Disposition Source Recipes](../../guide/disposition-recipes.md) for tested TheHive/Jira/GitHub Issues configs. The file is re-read on every full reload; changed declarations replace the running subscription, and a file that declares nothing stops it. A load or prepare error keeps the running subscription. {{ added "0.30.0" }} |

The tuning keys are config-file-only under `daemon.dispositions`:

| Key | Default | Description |
|-----|---------|-------------|
| `daemon.dispositions.enabled` | `false` | Accept disposition requests and compute the ratio. Opt-in; also enabled by `--enable-dispositions` or a configured `source`. |
| `daemon.dispositions.source` | none | Pull-source file (overridden by `--disposition-source`). Re-read on every full reload; changed declarations replace the running subscription, and a file that declares nothing stops it. {{ added "0.30.0" }} |
| `daemon.dispositions.window` | `30d` | Rolling window over which dispositions are counted. |
| `daemon.dispositions.numerator` | `fp_only` | Whether benign true positives count toward the ratio numerator: `fp_only` or `fp_and_btp`. |
| `daemon.dispositions.min_sample` | `5` | Minimum dispositions a rule needs before its ratio is published. |
| `daemon.dispositions.max_rules` | `10000` | Most rules each tenant counts. A disposition for a rule new to a tenant at the cap is rejected; rules already counted keep counting. Must be at least 1. {{ added "0.29.0" }} |
| `daemon.dispositions.max_rules_total` | `100000` | Most rules counted across all tenants. A disposition for a rule new to its tenant is rejected once the store counts this many; rules already counted keep counting. Must be at least `max_rules`. {{ added "0.29.0" }} |

See the [Triage Feedback Loop](../../guide/triage-feedback.md) guide.

## Verdict-driven capture

{{ added "0.22.0" }}

The daemon can retain admitted detection events for `group_by` incidents and write TP/FP corpus bundles after an accepted disposition. It is **disabled by default** and **startup-only**: changing any `daemon.capture.*` key requires a restart. Enabling it requires dispositions, a `group.mode: group_by` alert pipeline, and `daemon.capture.spool_dir`. See [Verdict-Driven Corpora](../../guide/verdict-to-corpus.md).

| Flag | Default | Description |
|------|---------|-------------|
| `--enable-capture` | off | Enable the capture ring and disposition spool for this run. Equivalent to `daemon.capture.enabled: true`. Bounds and `spool_dir` stay config-file-only. |

The remaining keys are config-file-only under `daemon.capture`:

| Key | Default | Description |
|-----|---------|-------------|
| `daemon.capture.enabled` | `false` | Retain admitted detections and spool accepted verdicts. Also enabled by `--enable-capture`. |
| `daemon.capture.spool_dir` | none | Required when enabled. Destination for `tp/` and `fp/` bundles. |
| `daemon.capture.max_captured_incidents` | `1000` | Open incidents held in the ring. |
| `daemon.capture.max_events_per_incident` | `1000` | Events retained per incident. |
| `daemon.capture.max_event_bytes` | `1048576` | Encoded size of one event. Oversized events are dropped whole. |
| `daemon.capture.max_bytes_per_incident` | `16777216` | Encoded size of one incident. |
| `daemon.capture.max_capture_bytes` | `268435456` | Encoded size of the whole ring. |
| `daemon.capture.ttl` | `24h` | How long a ring generation is kept after last admission. |
| `daemon.capture.max_spool_bytes` | `10737418240` | Completed-bundle disk budget. A larger bundle fails before commit. Every tenant's bundles count against it, and eviction removes the oldest across all of them. {{ added "0.29.0" }} |
| `daemon.capture.spool_queue_capacity` | `128` | In-flight spool jobs. |

When capture is enabled, detection event payloads are retained internally even without `--include-event`, then stripped before sink delivery unless `--include-event` was also set. The strip keeps the event of a rule that sets `rsigma.include_event: "true"` and leaves correlation `events`, `event_refs`, and `event_sources` alone. {{ added "0.28.0" }}

## Examples

### Minimal daemon: HTTP ingest + curl

```bash
rsigma engine daemon -r rules/ --input http --api-addr 127.0.0.1:9090
```

```bash
curl -sS http://127.0.0.1:9090/readyz
curl -sS -X POST http://127.0.0.1:9090/api/v1/events \
  -H 'Content-Type: application/x-ndjson' \
  --data '{"CommandLine":"whoami /priv"}'
```

Accepts `POST /api/v1/events`; detections write to stdout. Default `--input stdin` is for a long-lived writer; closing stdin drains and exits the daemon unless `--stdin-mode stream` is set. Use [`engine eval`](eval.md) for one-shot evaluation without state, and [Batch runs](#batch-runs) for stateful batches that carry correlation windows between runs. See [Streaming Detection: Start the daemon](../../guide/streaming-detection.md#start-the-daemon).

### HTTP ingest with persistent state

```bash
rsigma engine daemon -r rules/ \
    --input http \
    --state-db /var/lib/rsigma/state.db \
    --pipeline ecs_windows
```

Correlation state survives restarts.

### NATS source + sink + DLQ

```bash
NATS_CREDS=/etc/rsigma/nats.creds \
rsigma engine daemon -r /etc/rsigma/rules/ \
    --input "nats://nats.internal:4222/events.>" \
    --output "nats://nats.internal:4222/detections" \
    --dlq "file:///var/log/rsigma/dlq.ndjson" \
    --state-db /var/lib/rsigma/state.db \
    --buffer-size 50000 \
    --batch-size 128 \
    --drain-timeout 30 \
    --nats-require-tls \
    --api-addr 127.0.0.1:9090
```

### Multi-output fan-out

```bash
rsigma engine daemon -r rules/ \
    --output stdout \
    --output "file:///var/log/rsigma/detections.ndjson" \
    --output "nats://nats.internal:4222/detections.urgent"
```

### Export detections to an OpenTelemetry collector

Each result becomes one OTLP log record (Sigma level mapped to OTLP severity, rule title as the body, the full result as attributes). With `?format=ocsf`, the body is the [OCSF finding](../../guide/ocsf-findings.md#otlp-log-bodies) and the record carries no attributes. {{ added "0.28.0" }} Requires a `daemon-otlp` build.

```bash
# OTLP/gRPC (default port 4317)
rsigma engine daemon -r rules/ --input http \
    --output "otlp://otel-collector:4317"

# OTLP/HTTP protobuf with gzip (default port 4318)
rsigma engine daemon -r rules/ --input http \
    --output "otlphttp://otel-collector:4318?compression=gzip"

# OTLP/gRPC over TLS, verifying the collector against a private CA
rsigma engine daemon -r rules/ --input http \
    --output "otlps://otel-collector:4317?ca=/etc/rsigma/tls/ca.pem"

# OTLP/HTTP over mutual TLS (client cert + key)
rsigma engine daemon -r rules/ --input http \
    --output "otlphttps://otel-collector:4318?ca=/etc/rsigma/tls/ca.pem&client_cert=/etc/rsigma/tls/client.pem&client_key=/etc/rsigma/tls/client.key"

# Post alerts to webhooks while keeping a durable NATS record
rsigma engine daemon -r rules/ --input http \
    --output "nats://nats.internal:4222/detections" \
    --webhook /etc/rsigma/webhooks/ \
    --dlq "file:///var/log/rsigma/dlq.ndjson"
```

TLS verifies the collector against the operating system's certificate store by default. {{ added "0.30.0" }} Pass `?ca=` for a private CA: over OTLP/gRPC it replaces the system roots, and over OTLP/HTTP it is trusted in addition to them. Supplying both `?client_cert=` and `?client_key=` enables mutual TLS. Use `?tls_domain=` to override the verified server name when dialing by IP.

{{ added "0.25.0" }}

Every OTLP export attempt is bounded by a deadline, `10s` by default, so a collector that accepts the connection but never answers cannot stall the sink task (and, under the default `on_full=block`, every other sink behind it). A timed-out attempt is retried under `--sink-retry-max` and then routed to the DLQ like any other transient failure. Override the deadline per sink with a humantime duration, for example `otlp://otel-collector:4317?timeout=3s`; zero and unparsable values are rejected at startup. Connection setup is separately capped at 10 seconds, and gRPC channels send HTTP/2 keepalive pings so a silently dropped connection is detected.

### HTTPS with mutual TLS

```bash
rsigma engine daemon -r rules/ \
    --input http \
    --api-addr 0.0.0.0:9090 \
    --tls-cert /etc/rsigma/tls/server.crt \
    --tls-key  /etc/rsigma/tls/server.key \
    --tls-client-ca /etc/rsigma/tls/clients-ca.crt
```

Clients connecting to `https://daemon:9090/v1/logs` (OTLP/HTTP) or `https://daemon:9090/api/v1/events` (REST) must present a certificate signed by `clients-ca.crt` or the handshake is rejected. Rotate the server cert with `cp new.crt /etc/rsigma/tls/server.crt && kill -HUP $(pidof rsigma)` on Unix, or `cp new.crt … && curl -X POST https://daemon:9090/api/v1/reload` on any platform (including Windows, where SIGHUP does not exist).

### Forensic replay from a NATS sequence

```bash
rsigma engine daemon -r rules/ \
    --input "nats://localhost:4222/events.>" \
    --replay-from-sequence 1001 \
    --state-db /var/lib/rsigma/replay-state.db \
    --timestamp-fallback skip
```

`--timestamp-fallback skip` prevents wall-clock contamination of correlation windows when replaying old events.

## Health and readiness

| Endpoint | Returns | Probe wiring |
|----------|---------|--------------|
| `/healthz` | 200 once the listener is up. | Liveness probe. |
| `/readyz` | 200 once rules + pipelines are loaded; 503 during startup or after a failed reload. 503 with `"input_failed": true` once the stdin source stopped on a read error, which no reload clears. {{ added "0.29.0" }} | Readiness probe. Drain traffic when 503. |
| `/metrics` | Prometheus text format. {{ rsigma.metrics.names }} metric names under `--all-features` ({{ rsigma.metrics.always }} always-present + {{ rsigma.metrics.otlp }} OTLP + {{ rsigma.metrics.tls }} TLS + {{ rsigma.metrics.stix }} STIX source, gated on the matching build features). A startup scrape shows a subset; the rest appear as their surfaces are exercised. | Scrape every 15-30 s. |

Full HTTP API reference: [HTTP API](../../reference/http-api.md). All metric definitions: [Prometheus metrics](../../reference/metrics.md).

## Batch runs
{{ added "0.28.0" }}

With `--input stdin` (or `--input stdin://`) and the default `--stdin-mode batch`, `engine daemon` is a one-shot batch runner: it reads stdin to end of input, evaluates every event, drains every sink and the dead-letter queue, saves `--state-db`, and exits. A correlation window that spans batches fires in the run that completes it, because the stored state is restored at startup.

The recommended shape for a serverless invocation or a cron job:

```bash
rsigma engine daemon -r rules/ --input stdin --state-db state.db --api-addr 127.0.0.1:0 --timestamp-fallback skip < batch.ndjson
```

`--api-addr 127.0.0.1:0` binds an ephemeral loopback port so concurrent runs never clash. `--timestamp-fallback skip` leaves events without a timestamp out of correlation windows instead of stamping them with the run time, which would collapse every event in a batch into the same window. Use `--output` for the findings; stdout is the default sink.

After a clean exit, `state.db` is a single file with no `-wal` or `-shm` sidecar, so copy it as one unit. Treat the exit code as the batch result. On `0`, keep the new state file and checkpoint the input position. On `4`, discard the new state and replay the batch from the previous position. On `2` or `3`, the run did not start and the stored state is unchanged, so a replay fails the same way until the rules, the configuration, or the stored state are fixed.

A generic caller that restores the last good state, runs, and keeps the new state only on success:

```sh
rm -f state.db state.db-wal state.db-shm
if [ -f last-good.db ]; then
  cp last-good.db state.db
fi
rsigma engine daemon -r rules/ --input stdin --state-db state.db --api-addr 127.0.0.1:0 --timestamp-fallback skip < batch.ndjson
code=$?
if [ "$code" -eq 0 ]; then
  cp state.db last-good.db
fi
exit "$code"
```

Removing the old files first keeps a failed run's state, or a sidecar left by a killed process, from leaking into the next run.

A run exits `3` when the stored state cannot be restored, because the snapshot version is not supported, its ruleset layout cannot be mapped onto the loaded rulesets (for example, state saved by a single engine loaded into several rulesets), or the stored JSON cannot be read. Nothing is written in that case, so the stored snapshot is left for inspection. Pass `--clear-state` to start fresh on purpose; the next save overwrites the stored snapshots. A run exits `4` (`RUNTIME_ERROR`) when it did not complete cleanly: a signal stopped it before end of input, reading stdin failed, output reached neither its sink nor the DLQ, the final state save failed, or a pipeline task panicked. The shutdown save still runs on an incomplete run, so the caller decides whether to keep it.

Callers whose input can be redelivered should store the input position next to the state file, so a replay starts where the previous batch ended. Lines that fail to parse are counted on the parse metrics and do not fail the run when no `--dlq` is set, and `on_full=drop` queue drops are the configured lossy policy, not a failure.

See [Serverless](../../deployment/serverless.md) for an AWS Lambda handler and a wrapper for scheduled container jobs.

### Long-running stdin

`--stdin-mode stream` turns the batch contract off for a writer that is not a batch, such as `tail -F app.log | rsigma engine daemon --stdin-mode stream`. The daemon keeps running after stdin ends, so the API, metrics, hot reload, and periodic state saves stay up until `SIGTERM` or `SIGINT`. A stored snapshot that cannot be restored logs a warning and starts fresh, and a signal exits `0`, the same as the HTTP, NATS, and unix-socket inputs.

End of input is held open, but a read error is not: the daemon marks itself not ready on `/readyz`, drains and delivers the events it already read, saves state, and exits `4`, so a supervisor sees the failure instead of a daemon that stays up with no input. {{ added "0.29.0" }}

## Shutdown

`SIGTERM` and `SIGINT` trigger a graceful drain bounded by `--drain-timeout`. In-flight events are processed and acknowledged before the daemon exits. With `--state-db`, the final correlation state snapshot is written during shutdown.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Normal shutdown (including `--dry-run`). |
| `2` | Initial rules could not be loaded or compiled, including rules with runtime placeholders under `--runtime-placeholders reject`. {{ added "0.29.0" }} |
| `3` | Configuration error: missing `--rules`/`daemon.rules`, bad `-p`, malformed `--suppress`, invalid `--input` URL, TLS/auth/audit misconfiguration, and similar startup failures. In a stdin batch run, also stored state that cannot be restored. {{ added "0.28.0" }} Also a system or user config file that discovery skipped, without `--allow-skipped-config`. {{ added "0.29.0" }} Also a malformed `--absence-max-lag`, `--absence-retract`, or `--reorder-window` duration, a `--stall-after` that is zero or malformed, or a `--maintenance` file that fails to load. {{ added "0.30.0" }} |
| `4` | `RUNTIME_ERROR`: a stdin batch run that did not complete cleanly, because a signal stopped it before end of input, a stdin read failed, output reached neither a sink nor the DLQ, the final state save failed, or a pipeline task panicked. {{ added "0.28.0" }} Also a stream-mode stdin daemon whose stdin read failed. {{ added "0.29.0" }} |

## See also

- [Streaming Detection](../../guide/streaming-detection.md) for the daemon walkthrough.
- [NATS Streaming](../../guide/nats-streaming.md) for auth, replay, consumer groups, and DLQ details.
- [OTLP Integration](../../guide/otlp-integration.md) for the OTLP receiver and agent recipes.
- [HTTP API](../../reference/http-api.md) for the REST surface served on `--api-addr`.
- [Prometheus Metrics](../../reference/metrics.md) for the full metric catalog.
- [Performance Tuning](../../guide/performance-tuning.md) for `--bloom-prefilter`, `--cross-rule-ac`, `--batch-size`, and `--buffer-size`.
- [Observability](../../guide/observability.md) for the RUST_LOG targets, tracing spans, and metric alerting recipes.
- [`engine eval`](eval.md) for the one-shot evaluation counterpart.
- [`engine status`](status.md), [`engine tap`](tap.md), [`engine tail`](tail.md), and [`engine incidents export`](incidents-export.md) for client commands against a running daemon.
