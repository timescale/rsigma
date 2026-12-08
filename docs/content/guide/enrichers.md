---
description: "Enrich Sigma detections with asset, identity, IP reputation, GeoIP, and runbook context using template, lookup, HTTP, command, STIX, or MMDB steps."
---

# Enrichers

{{ added "0.13.0" }}

Enrichers add context to detections and correlations after the engine produces them and before the daemon sends them to a sink. Each enricher writes one value, such as an asset owner, an IP reputation, a user identity, a GeoIP record, or a runbook URL, into the result's `enrichments` map under a field name you choose. Every downstream consumer, whether RSoar, Grafana, Loki, or your own scripts, then sees the same context without fetching it again.

This page covers the file you pass to `--enrichers`, the seven built-in enricher types (the primitives), recipes that combine them for common tasks, and how to write a bespoke enricher in Rust when the primitives are not enough. The `--enrichers` flag itself is documented under [`engine daemon`](../cli/engine/daemon.md#post-evaluation-enrichment), and the enrichment metrics under [Prometheus metrics](../reference/metrics.md#enrichment-13-metrics).

## Enrichers and processing pipelines

Processing pipelines (`-p`) run before the engine evaluates a rule: they rename fields, filter events, and inject literal values. Enrichers run after the engine has decided that a detection or correlation fired. Each fits a different job:

- Use a pipeline to normalize field names, drop noisy events, or inject a fixed list, such as threat-intel IOCs or allow-listed users, into rule conditions. A pipeline runs once per event.
- Use an enricher to attach context, such as an asset owner, an IP reputation, or a runbook URL, to a detection that fired. An enricher runs once per match, not once per event, and nothing it does changes how rules evaluate.

Because enrichers run after evaluation, the evaluation hot path does not depend on any external system. An HTTP outage can stop the daemon from enriching detections, but not from emitting them.

## Config schema

Pass a YAML file to `--enrichers <path>` on `engine daemon`. The daemon reloads it on `SIGHUP`, when the file changes, and on `POST /api/v1/reload`. A reload that fails validation logs the error and keeps the previous enrichers running, so a typo cannot silently turn enrichment off in production.

```yaml
# http, dns, command, and bespoke enricher calls in flight at once. Defaults to 16.
max_concurrent_enrichments: 16
# Calls one such enricher may have in flight. Defaults to
# max_concurrent_enrichments divided among those enrichers, at least 1.
max_concurrent_per_enricher: 8
# How long a call waits for one of those slots before the detection is
# delivered without it (status shed). Defaults to the enricher's timeout.
queue_timeout: 2s
# Deliver detection batches in arrival order instead of as each finishes.
ordered_delivery: false
# How long a timed-out or failed http, dns, or command request is remembered.
# Defaults to 60s; 0s turns it off.
failure_cache_ttl: 60s
# When an enricher's circuit breaker opens. failures: 0 turns it off.
circuit_breaker:
  failures: 10                     # unhealthy calls needed among the recent ones
  window: 30s                      # how far back calls count
  cooldown: 30s                    # calls are skipped this long, then one probe
  on_breaker_open: deliver         # deliver | drop a detection whose call was skipped

enrichers:
  - id: <unique-string>            # required, used as a Prometheus label
    kind: detection | correlation  # required, see "Kind and template namespaces"
    type: template | lookup | http | command | stix | mmdb | dns  # required, the primitive
    inject_field: <field-name>     # required, key under enrichments.<...>
    timeout: 5s                    # optional, humantime; default 5s
    on_error: skip | null | drop   # optional; default skip
    on_miss: skip | null | drop    # optional; lookup, http, stix, mmdb, dns; default on_error
    scope:                         # optional; see "Scope filtering"
      rules: [<rule-id-or-glob>, ...]
      tags:  [<tag-or-prefix.*>, ...]
      levels: [low, medium, high, critical, informational]
    # ... primitive-specific fields below ...
```

The keys above the `enrichers:` list apply to the whole file and control concurrency and failure handling; see [Concurrency and slow upstreams](#concurrency-and-slow-upstreams).

The loader rejects a key that is unknown, or that does not apply to the entry's `type:`, with an error that names the key and lists the supported ones. The same check covers the keys under `scope` and at the top level of the file. A key set to an empty value (`headers: {}`, `attack_technique: false`, `miss_status: []`, `mmap: false`) counts as absent, but `default` counts whenever it is written, including `default: null`. Bespoke types registered with `register_builtin` receive unknown keys and validate them themselves. {{ added "0.28.0" }}

## Concurrency and slow upstreams

{{ added "0.29.0" }}

The daemon enriches detections in separate tasks, so a slow or dead upstream holds up neither the alert pipeline's timers nor the detections behind it. The enrichers of a single detection still run in order.

Each batch of detections reaches the sinks, and its source events are acknowledged, as soon as its own enrichment finishes. A detection that needs only a fast enricher is therefore not delivered after detections that wait on a slow one, and the detections of one event keep their order. Set `ordered_delivery: true` when a sink needs batches in arrival order. Each batch then waits for the batches before it, so a slow enricher delays every batch behind it. {{ added "0.29.0" }}

Enrichers fall into two groups. `http`, `dns`, `command`, and bespoke types wait on something outside the daemon, while `template`, `lookup`, `stix`, and `mmdb` read memory and run without waiting for a slot. Calls in the first group share these limits: {{ added "0.29.0" }}

- At most `max_concurrent_enrichments` calls run at once.
- One enricher may hold at most `max_concurrent_per_enricher` of those slots. By default, `max_concurrent_enrichments` is divided among those enrichers.
- A call waits at most `queue_timeout` for a free slot, which defaults to the enricher's `timeout`. Once it has a slot, the call gets its full `timeout`.

Each `http`, `dns`, `command`, and bespoke enricher also has a circuit breaker that tracks the upstream as a whole, regardless of what each request asks for. An upstream that stops answering therefore costs only a few timeouts, even when every detection asks for a different name, as with random subdomains sent to a `dns` enricher, and the detections behind it are delivered without waiting. `circuit_breaker.failures: 0` turns the breakers off, and `rsigma_enrichment_circuit_open` shows which breakers are open. {{ added "0.29.0" }}

### Call health and the breaker window

{{ added "0.29.0" }}

The breaker judges the upstream, not the requests. An event decides what an enricher asks for, so an outcome caused by the request itself must not open the breaker. Each finished call is sorted into one of four classes, and only the first two count against the upstream: upstream failures, slow calls, request failures, and healthy calls (any other success). Which outcomes land in each class depends on the enricher type: {{ added "0.29.0" }}

| Enricher | Upstream failure | Slow | Request failure |
|---|---|---|---|
| `http` | A timeout, a connection or transport error, an HTTP 5xx, 408, or 429 | A success that took more than half the `timeout` | An HTTP 4xx (other than 408 and 429) or other unlisted status, a response body over the cap, a rendered URL or header value over 8 KiB or a rendered body over 1 MiB (not sent), a request the client cannot build, a destination the egress policy refuses |
| `dns` | A resolver that cannot be reached: no connection to it, connection refused, network unreachable | Never | Every answer, including SERVFAIL, REFUSED, NXDOMAIN, NODATA, and other response codes; a resolver timeout; a call that runs past `timeout`; a slow answer |
| `command` | A program that is missing or may not be run, a command that cannot be started for another reason, a command killed by a signal | Never | A non-zero exit, a timeout, a slow run, a rendered argument or environment value with a NUL byte or more than 128 KiB of rendered arguments and environment in total (not started), an argument vector the system refuses as invalid or too long |
| Bespoke | A timeout or an `EnrichErrorKind::Fetch` failure | A success that took more than half the `timeout` | Any other failure |

For every type, a key or header that renders empty or invalid, a parse or extract error, and a miss are request failures. A recursive resolver's answer, and how long it takes, depend on whoever runs the queried zone, and an event can pick the zone. A resolver that drops queries instead of refusing them therefore shows up as timeouts and does not open a `dns` breaker. {{ added "0.29.0" }}

The breaker remembers the last 100 calls made within `circuit_breaker.window`. It opens when all of these hold:

- The window holds at least 20 calls.
- At least `circuit_breaker.failures` of them (10 by default) are upstream failures or slow calls.
- Those calls make up at least half of the window.

A burst of detections built to fail on their own, such as unknown hashes that return 404, names that do not exist, or arguments a command rejects, therefore never opens the breaker, and neither does a minority of slow or failing calls. A call that waits out `queue_timeout` without getting a slot never reaches the upstream and does not count.

Give each enricher a `timeout` of at least twice its upstream's normal latency, so that an ordinary answer does not count as slow.

Once open, the breaker skips every call of that enricher for `circuit_breaker.cooldown` (30 seconds by default). During the cooldown, an `http` or `dns` enricher still answers from its response cache (`cache_ttl`) when it holds a fresh success for the request: it injects the cached value, with `extract` and `default` applied, as a success without making a call.

After the cooldown, one call goes through as a probe. An upstream failure or a slow success keeps the breaker open for another cooldown, and any other outcome closes it and clears the window. A `dns` enricher does not use a detection's query as the probe. It asks the resolver for the root zone's `NS` records instead: an answer closes the breaker and the detection's query goes ahead, and anything else keeps the breaker open for another cooldown and skips the detection. {{ added "0.29.0" }}

### Skipped and shed detections

{{ added "0.29.0" }}

When an enricher is not called because of the upstream's state or the daemon's load, the detection records that instead of applying the enricher's `on_error` policy. Such a detection is never mistaken for one whose lookup failed, and `on_error: drop` does not drop it. Its `inject_field` stays absent, and the detection's top-level `enrichment_status` object maps the enricher's `id` to one of two values: {{ added "0.29.0" }}

- `"skipped"`: the enricher's circuit breaker was open, and its response cache held no fresh success for the request. The default, `circuit_breaker.on_breaker_open: deliver`, delivers the detection; with `drop`, the detection is dropped instead.
- `"shed"`: the call got no free slot within `queue_timeout`, or the daemon could not start enriching the detection in time (see [Shedding at the sink](#shedding-at-the-sink)). A shed detection is always delivered.

For example, a detection whose `owner` enricher was skipped carries `"enrichment_status": {"owner": "skipped"}` and no `enrichments.owner`. A selector on `enrichment.owner` resolves to nothing, as it does when the enricher does not apply, so the status is never read as an enriched value. `enrichment_status` is left out when every enricher that applies was called. {{ added "0.29.0" }}

A dedup, `group_by`, or risk-object selector that reads the field of a skipped or shed enricher never folds that detection into another one; see [Alert and incident identity](alert-pipeline.md#alert-and-incident-identity). {{ added "0.29.0" }}

The rest of the enricher chain still runs on a skipped or shed detection. Both outcomes count in `rsigma_enrichment_total`, with `status="skipped"` or `status="shed"`, and shed calls also count in `rsigma_enrichment_shed_total`.

#### Shedding at the sink

The daemon's sink enriches at most four times `max_concurrent_enrichments` batches of detections at once (at least 64), and lets sixteen times as many wait for one of those slots. A batch that no enricher applies to, by kind or scope, never waits: it goes to the sinks at once, however slow the enrichers are.

A batch that waits for a slot longer than `queue_timeout`, or the longest enricher `timeout` when `queue_timeout` is not set, is shed and then delivered:

- Every `http`, `dns`, `command`, and bespoke enricher that applies records `"shed"` in `enrichment_status`.
- The `template`, `lookup`, `stix`, and `mmdb` enrichers still run, under their `on_miss` and `on_error` policies.

A detection that only memory-reading enrichers apply to is therefore enriched in full, and is shed only when the sink is flooded. When the waiting line is full, the batch that has waited longest is shed to make room. Shed batches run their memory-reading enrichers under the same kind of limit: at most as many at once as the sink enriches batches, with sixteen times as many waiting behind them. A batch shed while that queue is also full is delivered at once without running any enricher, with `"shed"` for every enricher that applies, `template`, `lookup`, `stix`, and `mmdb` included.

As a result, a flood of detections with distinct keys for a slow upstream delays neither the detections that do not use it nor, for longer than `queue_timeout`, the ones that do.

With `ordered_delivery: true`, batches keep their arrival order instead: none is shed at the sink, and the sink stops taking batches while every slot is busy.

### Request sharing and the failure cache

For `http`, `dns`, and `command` entries, each distinct request runs only once at a time. A request is identified by the rendered URL, body, and headers for `http`; the query name and record type for `dns`; and the command line and environment for `command`. Detections whose request is already in flight wait for it and take its outcome.

A request that times out or fails to fetch, through a connection error, an unlisted non-2xx status, a DNS SERVFAIL, or a non-zero exit, is remembered for `failure_cache_ttl`. Later detections with the same request get the same failure, under their own `on_error` policy, without waiting for the timeout again. Misses are not remembered here; the `http` `miss_status` cache and the `dns` negative cache handle those.

The in-flight sharing, the failure cache, and an open circuit breaker all count in `rsigma_enrichment_short_circuits_total`. A reload starts with an empty failure cache and closed breakers.

## Misses and errors

{{ added "0.28.0" }}

A miss is a lookup that ran and found no data for its key:

- `lookup`: the source cache has no value, or the extract matched nothing.
- `stix`: the query found no objects, or the extract returned `null`.
- `mmdb`: the address has no record, or the projection is empty.
- `dns`: the answer is NXDOMAIN or NODATA.
- `http`: the response status is listed in `miss_status`.

`template` and `command` have no misses. An `http` result that is `null` after the optional `extract` is not a miss either: it injects `default` when one is configured, and `null` otherwise.

Everything else that stops an enricher is a failure: a timeout, a non-2xx status that is not listed in `miss_status`, an invalid key, a store or resolver error, or an extract evaluation error. An enricher that its open circuit breaker skipped, or that was shed for lack of a free slot, is neither a miss nor a failure; see [Skipped and shed detections](#skipped-and-shed-detections). {{ added "0.29.0" }}

Three keys decide what happens:

- `default`: the value injected on a miss. `default: null` injects `null`. A miss covered by `default` counts as a success.
- `on_miss: skip | null | drop`: what to do with a miss when `default` is not set. It applies to `lookup`, `http`, `stix`, `mmdb`, and `dns`. When it is absent, a miss follows `on_error`.
- `on_error: skip | null | drop`: what to do with a failure, and with a miss when neither `default` nor `on_miss` is set.

Because `default` always handles a miss, setting `on_miss` together with `default`, even `default: null`, fails at load. So does `on_miss` on a `template` or `command` entry, because those types have no misses. `default: null` and `on_miss: null` both inject `null` on a miss, but the first reports `status="success"` in `rsigma_enrichment_total` and the second `status="miss"`. Use `on_miss: null` when dashboards should tell misses apart.

To fail closed on errors but keep detections whose lookup found nothing, drop on errors and skip on misses:

```yaml
- id: geo_src
  kind: detection
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${detection.fields.SourceIp}"
  on_error: drop                   # an invalid IP or a decode failure drops the detection
  on_miss: skip                    # an address with no record keeps it, without a geo field
```

## Using dynamic sources with `lookup` enrichers

{{ added "0.13.0" }}

Dynamic sources do not belong to processing pipelines. The daemon loads the standalone `--source` declarations into a shared cache before it builds the enrichers, and a `type: lookup` enricher reads that cache directly, so it works without any `-p` pipeline:

```yaml
# sources.yml
sources:
  - id: asset_inventory
    type: file
    path: /etc/rsigma/assets.json
    format: json
    refresh: watch
```

```yaml
# enrichers.yml
enrichers:
  - id: asset_context
    kind: detection
    type: lookup
    inject_field: asset
    source: asset_inventory
    extract: '."${detection.fields.HostName}"'
    extract_type: jq
    default: "unknown"
```

```bash
rsigma engine daemon -r rules/ \
    --source sources.yml \
    --enrichers enrichers.yml
```

Dynamic pipelines and other `lookup` enrichers can read the same source. The daemon resolves and refreshes it once, and every consumer reads the same cached value. `lookup` is the only primitive that reads dynamic sources by ID; the others have their own configuration and never read the source cache.

[Dynamic Sources](../reference/dynamic-sources.md) documents source declarations, source types, refresh policies, and error handling. [Dynamic Pipelines](../reference/dynamic-pipelines.md) documents the pipeline syntax, `${source.<id>}`.

## Kind and template namespaces

Every enricher declares `kind: detection` or `kind: correlation`. The kind controls two things:

1. Which template variables the enricher may use. A `kind: detection` enricher may reference only `${detection.*}` variables in its templated fields, and a `kind: correlation` enricher only `${correlation.*}`. The daemon rejects a reference to the other namespace at startup, with an error that names the field. Both kinds may use `${ENV_VAR}`, except in enrichers passed to the MCP server's `evaluate_events` tool, which refuses them so that a caller cannot read the server's environment (see [MCP server](mcp-server.md)). {{ added "0.27.0" }}
2. Which results the enricher runs on. The pipeline skips an enricher whose kind does not match the result before calling it, so a detection enricher costs nothing on correlation results, and the other way around.

Detection variables (`${detection.*}`):

| Variable | Resolves to |
|---|---|
| `${detection.rule.title}`/`.id`/`.level` | Rule metadata from `RuleHeader` |
| `${detection.tags}` | The rule's `tags`, joined with commas |
| `${detection.fields.<name>}` | The matched value of `<name>` from `matched_fields`; when the rule did not match on `<name>`, the value of `<name>` in the event {{ added "0.28.0" }} |
| `${detection.event.<path>}` | A field of the original event, looked up the way rules look it up: a literal dotted key first, then the nested path, following arrays and `name[N]` indices {{ added "0.29.0" }} |

`${detection.fields.<name>}` reads a matched field first, even when its value is null or empty. When no matched field has that name, it reads `<name>` from the event the way a rule does: the whole name as a top-level key first, then as a nested path (`process.parent.name`, `addresses[0]`). When that finds nothing, a numeric segment indexes an array (`addresses.0`), the form templates accepted before. If none of these exists, the variable renders empty. A path that crosses an array of objects (`hosts.name`) renders a JSON array of every element's value, as the rule sees it. {{ added "0.29.0" }} A rule therefore does not have to select on `SourceIp` for an enricher keyed on `${detection.fields.SourceIp}` to see it. {{ added "0.28.0" }}

When a loaded enricher reads `${detection.fields.*}` or `${detection.event.*}`, the daemon keeps each detection's event automatically, so these templates resolve without `--include-event`. Keeping the event serializes it into every detection, the same work `--include-event` does, so the daemon does it only while a loaded enricher reads the event. When the event is removed again depends on the other settings: {{ added "0.28.0" }}

- Without `--include-event` or capture, the event is removed right after enrichment, before the risk layer, the alert pipeline, and the sinks.
- With capture on, it is removed after capture admission.
- A rule that sets `rsigma.include_event: "true"` keeps its event either way, and `--include-event` delivers every event.

Retention follows reloads: it turns on when a reloaded enrichers file starts reading the event and off when it stops. Only the fields each type renders count: the `template` text; the `lookup` and `stix` `extract`; `stix_id` and `text_search`; the `http` `url`, `body`, and header values; `command` arguments and `env` values; and the `mmdb` and `dns` `key`. The `http` and `dns` `extract` are not templates, so they do not turn retention on. The MCP server's `evaluate_events` tool keeps and removes events the same way for the enrichers passed to it. {{ added "0.28.0" }}

Correlation variables (`${correlation.*}`):

| Variable | Resolves to |
|---|---|
| `${correlation.rule.title}`/`.id`/`.level` | Rule metadata from `RuleHeader` |
| `${correlation.tags}` | The rule's `tags`, joined with commas |
| `${correlation.type}` | `event_count`, `temporal`, `value_sum`, ... |
| `${correlation.aggregated_value}` | The value that crossed the condition threshold |
| `${correlation.timespan_secs}` | Window size in seconds |
| `${correlation.group_key.<field>}` | The value of one group-by field, by name |
| `${correlation.group_key}` | All group-by fields as one `field=value,field=value` string |

For an enricher that applies to both kinds, such as an identity lookup, a runbook URL, or any tag-based enricher, declare two entries with the same `type` and `inject_field`, each with its own `kind` and matching template namespace.

## Event values in extract expressions

{{ added "0.29.0" }}

A `lookup` or `stix` `extract` can reference `${detection.*}` and `${correlation.*}` values. The value is never pasted into the expression text. It reaches the program as a string, so a value that contains quotes, backslashes, operators, newlines, or another language's syntax matches only itself and cannot change what the expression does. How you write a reference depends on the language:

- jq: inside a string literal, a reference stands for the value, so `"${detection.fields.Host}"` is the value and `"host-${detection.fields.Host}"` joins it to a prefix. Outside a string literal, a reference is a string expression: `.assets[${detection.fields.Host}]`, `select(.name == ${detection.fields.User})`.
- CEL: the same rules. `'${...}'`, `"${...}"`, and the raw and triple-quoted forms stand for the value, and outside a literal a reference is a string expression, as in `data[${detection.fields.Host}]`. A reference right after `.` (`data.${...}`) or inside a bytes literal (`b"..."`) fails at load.
- JSONPath: the language has no variables, so each value is written into the query as an escaped string literal. Inside `'...'` or `"..."`, the value is escaped for that quote. Outside a literal, it becomes a single-quoted literal, so it is valid only where JSONPath accepts a literal: `$[?@.ip == ${detection.fields.Ip}]` and `$[${detection.fields.Host}]` work, and `$.${detection.fields.Host}` fails at load.

Every value is a string, including numbers and `true`. A reference right after a backslash inside a string literal fails at load. A program that passes a value to `test`, `match`, or a JSONPath `match` or `search` function still treats the value as a regular expression. `${ENV_VAR}` references are configuration, not event data, so they are written into the expression text when the enricher is built, at load and on every reload.

Because every value arrives as a string, an array index or a numeric comparison needs a conversion, for example `.[${detection.fields.Index} | tonumber]` or `select(.port == (${detection.fields.Port} | tonumber))` in jq, and `int(${detection.fields.Port})` in CEL. To select a field by name, use brackets: `.[${detection.fields.Name}]` in jq, `data[${detection.fields.Name}]` in CEL, and `$['${detection.fields.Name}']` in JSONPath. Expressions that quote their references, as every example on this page does, are unaffected by this behavior. An expression written for an earlier version that relied on a value being pasted in as code now sees a string.

The daemon compiles the expression once, when it builds the enricher, so an expression that does not compile fails at load instead of on every detection. Each evaluation runs off the async runtime and stops at the enricher `timeout`, after 10,000 results, after 1 MiB of results, or after 1,000,000 jq generator steps (`range`, `repeat`, `recurse`, `while`, `until`, and the filters built on them). Reaching any of these limits is an extract error, and `on_error` applies. jq's `env`, `$ENV`, `halt`, `halt_error`, and `stderr` are not available, and a jq definition that calls itself fails at load. A JSONPath expression nested more than 8 levels deep in brackets and parentheses, outside string literals, fails at load. Event values are written into string literals, so they never add levels. {{ added "0.29.0" }} The `http` and `dns` `extract` follow the same evaluation rules, but cannot read references.

## Scope filtering

`scope` narrows which results of its `kind` an enricher runs on:

- `scope.rules`: rule IDs, matched exactly, or rule-title globs such as `Suspicious *`.
- `scope.tags`: matches when the rule has any of the listed tags. A trailing `.*` matches a prefix, so `attack.*` matches `attack.t1059.001`.
- `scope.levels`: matches the rule's level (`RuleHeader::level`).

An enricher without `scope` runs on every result of its kind, which suits cheap enrichers such as `template`. The axes combine with AND, and an empty axis does not filter anything. There is no `scope.kinds`, because the top-level `kind` already decides which results the enricher sees.

## Tenancy

`scope.tenants` limits an enricher to the listed tenants. Dynamic sources, watchlists, STIX sources, MMDB databases, and DNS caches are global: the operator configures them, and every tenant shares them. For per-tenant data, declare a separate source ID for each tenant and reference it only from that tenant's ruleset. See [Multi-tenancy](multi-tenancy.md). {{ added "0.28.0" }}

## The seven primitives

| Type | What it does | Waits on an upstream |
|------|--------------|----------------------|
| [`template`](#template-pure-string-interpolation) | Builds a string from template variables | No |
| [`lookup`](#lookup-read-from-the-dynamic-source-cache) | Reads a value from the dynamic source cache | No |
| [`stix`](#stix-local-stix-store-lookup) | Queries a local STIX store | No |
| [`mmdb`](#mmdb-local-mmdb-lookup) | Looks up an IP address in a local MaxMind DB file | No |
| [`dns`](#dns-dns-lookup) | Resolves a name through DNS | Yes |
| [`http`](#http-per-result-http-fetch-with-optional-response-cache) | Calls an HTTP API | Yes |
| [`command`](#command-per-result-local-process-execution) | Runs a local program | Yes |

### `template`: pure string interpolation

The cheapest primitive. It does no I/O, and once its template has parsed at load, it cannot fail.

```yaml
- id: runbook_det
  kind: detection
  type: template
  inject_field: runbook_url
  template: "https://wiki.internal/runbooks/${detection.rule.id}"
```

### `lookup`: read from the dynamic source cache

Reads a value from the shared [dynamic source cache](../reference/dynamic-sources.md) by source ID, and can slice it with an `extract` expression in jq, JSONPath, or CEL. The expression can read `${detection.*}` or `${correlation.*}` values; see [Event values in extract expressions](#event-values-in-extract-expressions). Pipelines and other `lookup` enrichers can share the source without fetching it again.

```yaml
- id: asset_context_corr
  kind: correlation
  type: lookup
  inject_field: asset_context
  source: asset_inventory          # id of a dynamic source configured on the daemon
  extract: '.assets[] | select(.hostname == "${correlation.group_key.HostName}")'
  extract_type: jq                 # jq | jsonpath | cel; defaults to jq
  default: "unknown"               # injected on cache miss / no extract match
  on_error: skip                   # applied to errors, and to misses when default is not configured
```

How each outcome is handled:

| Situation | Result |
|---|---|
| The source is cached and the extract matches | Inject the extracted value (hit) |
| The source is cached but the extract matches nothing | Inject `default` when configured; otherwise apply `on_miss`, or `on_error` when `on_miss` is absent {{ added "0.28.0" }} |
| The source has no cached value | Inject `default` when configured; otherwise apply `on_miss`, or `on_error` when `on_miss` is absent {{ added "0.28.0" }} |
| The extract fails to evaluate, for example on a type mismatch or an evaluation limit (see [Event values in extract expressions](#event-values-in-extract-expressions)) | Apply `on_error`, even when `default` is set. An expression that does not compile fails at load. {{ added "0.29.0" }} |

A `lookup` enricher needs at least one dynamic source loaded on the daemon with `--source <file>`; without a source cache, the daemon reports an error at startup. It does not need a pipeline. See [Using dynamic sources with `lookup` enrichers](#using-dynamic-sources-with-lookup-enrichers).

The source a `lookup` enricher names must be declared. At startup, an undeclared ID only logs a warning, so existing configurations keep starting. A reload of the enrichers file that adds a `lookup` on an undeclared source is rejected: the previous enrichers stay, the error is logged, and `rsigma_reloads_failed_total` increments. A source change that removes a source that a `lookup` enricher still names is rejected too, with an error that names the source and the enrichers. The check uses the enrichers that run after the reload, so removing the enricher in the same change lets the source go. {{ added "0.30.0" }}

### `stix`: local STIX store lookup

{{ added "0.23.0" }}

Queries a local STIX store, an [`FsStore`](../library/rstix.md#rstix-graph-marking-store) that the daemon opens with `--stix-store <dir>`. The store has the same on-disk layout as [`taxii sync`](../cli/taxii/sync.md) and [`taxii store`](../cli/taxii/store.md) use. Requires the `stix-enrich` feature, which the prebuilt `--all-features` binaries include. A lookup makes no network call, because it reads only what is already imported into the store. Each matched object is injected as it was imported, with its custom (`x_*`) and extension properties. {{ added "0.29.0" }}

```yaml
- id: hash_intel
  kind: detection
  type: stix
  inject_field: stix_indicators
  text_search: "${detection.fields.SHA256}"
  type_filter: [indicator]
  max_results: 3
  extract: ".[0]"
  extract_type: jq
  default: []
  on_error: skip
```

Set at least one query mode:

| Field | Behavior |
|-------|----------|
| `stix_id` | Gets the object with this STIX ID from the store. The value is a template. |
| `text_search` | Searches the store for this term with [`StixQuery::text_search`](../library/rstix.md#rstix-graph-marking-store), compared as `text_match` sets. The value is a template. |
| `attack_technique: true` | Searches for the first `attack.t*` technique tag of the rule that fired; for example, `attack.t1059.001` searches for `1059.001`. |

`type_filter` limits results to the listed STIX 2.1 types (`indicator`, `attack-pattern`, …). Custom `x_*` MITRE types are matched through `text_search` without a filter. `max_results` defaults to `1`. On a miss, meaning no objects or an extract that returns `null`, the enricher injects `default` when configured; otherwise `on_miss` applies, or `on_error` when `on_miss` is absent, as for `lookup`. {{ added "0.28.0" }}

A `text_search` term that renders shorter than three characters, ignoring leading and trailing whitespace, fails the lookup as an error instead of matching most of the store, and `on_error` applies. {{ added "0.29.0" }}

A `text_search` term, or a term derived from an `attack.t*` tag, that is longer than 1,024 bytes fails the same way, before the store is queried. A store query that compares more than about 640 MB of indexed text (`MAX_QUERY_STEPS` in [rstix](../library/rstix.md#rstix-graph-marking-store)) also fails as an error, and releases its query slot and the store when it does. {{ added "0.29.0" }}

`text_match` sets how the `text_search` or `attack_technique` term is compared with the store's indexed text, which holds each object's type, ID, names, labels, descriptions, patterns, SCO values, and external references, lowercased. It applies only with `text_search` or `attack_technique`. {{ added "0.29.0" }}

| `text_match` | Matches when the term |
|--------------|-----------------------|
| `substring` (default) | appears anywhere, so `10.0.0.1` also matches `10.0.0.10`. |
| `token` | appears with no letter, digit, `_`, `-`, or non-ASCII character directly before or after it, so `10.0.0.1` matches `[ipv4-addr:value = '10.0.0.1']` but not `10.0.0.10`, and `evil.example` does not match `notevil.example`. Use it for terms taken from events. |
| `exact` | equals one whole indexed value, such as an indicator name or an SCO `value`. |

```yaml
- id: ip_intel
  kind: detection
  type: stix
  inject_field: stix_indicators
  text_search: "${detection.fields.DestinationIp}"
  text_match: token
  type_filter: [indicator]
```

Store queries run on the blocking thread pool under the enricher `timeout`, so a slow query times out without stalling the daemon, and only the returned page of objects is copied out of the store. {{ added "0.29.0" }}

To keep the store current:

1. Sync it with `rsigma taxii sync --store ./attck-store …`, as a batch job or from cron.
2. Start the daemon with `rsigma engine daemon --stix-store ./attck-store --enrichers enrichers.yml …`. A store synced with `--allow-custom` (MITRE ATT&CK `x-mitre-*` objects) also needs `--stix-store-allow-custom` on the daemon.
3. Reloading the enrichers reads the store from disk again, so a new sync is visible without restarting the daemon.

### `mmdb`: local MMDB lookup

{{ added "0.28.0" }}

Looks up an IP address in a MaxMind DB (MMDB) file that you supply and injects the decoded record. Any MMDB layout works, including GeoLite2 and GeoIP2 City or ASN, IP2Location, IP2Proxy, and databases you build yourself, because records are decoded generically into JSON. Requires the `mmdb-enrich` feature, which the prebuilt binaries include. rsigma does not bundle any database, so point `db_path` at a file you downloaded or generated.

```yaml
- id: geo_src
  kind: detection
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${detection.fields.SourceIp}"
  fields:                          # optional; omit to inject the full decoded record
    country_code: country.iso_code
    country_name: country.names.en
    region: subdivisions.0.iso_code
    lat: location.latitude
  default: { country_code: "unknown" }   # optional; used on miss
  on_error: skip
```

A correlation enricher reads the same database, keyed on the group key. Entries that name the same `db_path` share one loaded reader, so the file is reloaded once, however many entries use it.

```yaml
- id: geo_corr
  kind: correlation
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${correlation.group_key.SourceIp}"
```

Each value in `fields` is a dotted path into the record. A segment made only of ASCII digits is always an array index, so `subdivisions.0.iso_code` reads the first subdivision's code and `usage_types.1` reads the second element of an array. Every other segment is a map key. An empty path, an empty segment, or an empty field name fails at load. A path that does not exist is left out of the injected object, and a type mismatch, such as an index into a map, fails the lookup.

How each outcome is handled:

| Situation | Result |
|---|---|
| Record found and, with `fields`, at least one path present | Inject the object (hit) |
| No record for the IP | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `fields` configured but no path present | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `key` renders empty | Fetch error, then `on_error` |
| `key` is not an IP address | Parse error, then `on_error` |
| Record decode or path type mismatch | Parse error, then `on_error` |
| IPv6 key against an IPv4-only database, or another lookup failure | Fetch error, then `on_error` |

The daemon checks the database for changes about once a minute. It reopens a changed file and swaps it in off the hot path, keeping the previous reader if the reopen fails, and leaves an unchanged file alone. Replace a database atomically: write the new file next to the old one, then `mv` it over the old path, as `geoipupdate` already does. A bind mount of a single file pins the original inode, so mount the directory that contains it instead.

Set `mmap: true` to memory-map the database instead of reading it into memory; see [Sizing](#sizing). It needs the `mmdb-mmap` feature, which the prebuilt binaries and the Docker image include, and fails at load without it. Entries that share a `db_path` must agree on `mmap`. Always replace a mapped file and never rewrite it: writing to it in place or truncating it while the daemon has it mapped can crash the daemon with `SIGBUS`. Atomic replacement is safe, because the daemon keeps reading the old file until it maps the new one on the next check. {{ added "0.28.0" }}

```yaml
- id: geo_src
  kind: detection
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${detection.fields.SourceIp}"
  mmap: true                       # requires the mmdb-mmap feature
```

A GeoLite2 City database with a field projection:

```yaml
- id: geo_city
  kind: detection
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${detection.fields.SourceIp}"
  fields:
    country: country.iso_code
    region: subdivisions.0.iso_code
    city: city.names.en
    latitude: location.latitude
    longitude: location.longitude
```

A GeoLite2 ASN database:

```yaml
- id: geo_asn
  kind: detection
  type: mmdb
  inject_field: asn
  db_path: /var/lib/geoip/GeoLite2-ASN.mmdb
  key: "${detection.fields.SourceIp}"
  fields:
    number: autonomous_system_number
    organization: autonomous_system_organization
```

An IP2Proxy database:

```yaml
- id: geo_proxy
  kind: detection
  type: mmdb
  inject_field: proxy
  db_path: /var/lib/geoip/IP2PROXY-LITE-PX11.MMDB
  key: "${detection.fields.SourceIp}"
  fields:
    is_proxy: is_proxy
    proxy_type: proxy_type
    country_code: country_code
```

Useful alerts for this primitive:

- A stale database: `(time() - rsigma_enrichment_mmdb_build_epoch_seconds{database="/var/lib/geoip/GeoLite2-City.mmdb"}) > 86400 * 7`.
- A wrong `key` field, through the ratio of misses to hits: `sum(rate(rsigma_enrichment_mmdb_misses_total[5m])) / clamp_min(sum(rate(rsigma_enrichment_mmdb_hits_total[5m])), 1) > 0.5`.

#### Sizing

By default, the daemon reads each database fully into memory once, however many entries name its `db_path`. With `mmap: true`, it maps the file instead. The pages then live in the operating system's page cache, which every process that maps or reads the file shares and which the kernel can evict under memory pressure. The first lookup that touches a page loads it, from disk when it is not already cached. Once its pages are resident, a lookup on a mapped file costs the same as one on a file read into memory.

With a 93 MB database that merges geo, ASN, and anonymity data, the daemon's idle resident memory was 113 MB with the file read into memory and 21.5 MB with it mapped (18.5 MB without enrichers). After 100,000 lookups of random IPv4 addresses, it was 174 MB and 141 MB.

A lookup costs a few microseconds per enricher per result. Each path in `fields` is decoded separately, so a projection of a few paths costs less than the full record, while a projection of many paths can cost more. Each entry renders its key and searches the tree on its own, so one entry with several fields is cheaper than several entries on the same file: in the crate's benchmarks, one entry with 17 paths cost about 13% less than three entries with the same paths. {{ added "0.28.0" }}

### `dns`: DNS lookup

{{ added "0.28.0" }}

Resolves a name built from a template and injects the answers as strings in presentation format. Requires the `dns-enrich` feature, which the prebuilt binaries include. The enricher uses the system resolver unless `nameservers` lists servers.

```yaml
- id: resolve_domain
  kind: detection
  type: dns
  inject_field: resolved
  record_type: IP
  key: "${detection.fields.Domain}"
  cache_ttl: 5m                    # default 5m; cap on positive TTLs
  negative_cache_ttl: 1m           # default 1m; cap on negative TTLs
  cache_max_entries: 10000         # default 10000; must be greater than 0
  nameservers: ["10.0.0.53", "[2001:db8::53]:5353"]   # optional; empty uses the system resolver
  default: []                      # optional; used on miss
  on_error: skip
```

`record_type` accepts `IP` plus `A`, `AAAA`, `ANAME`, `CAA`, `CERT`, `CNAME`, `CSYNC`, `HINFO`, `HTTPS`, `MX`, `NAPTR`, `NS`, `OPENPGPKEY`, `PTR`, `SMIMEA`, `SOA`, `SRV`, `SSHFP`, `SVCB`, `TLSA`, and `TXT`. `IP` queries A and AAAA concurrently and merges the answers. Any other value fails at load with a message that lists the supported values. That includes the query-only and meta types (`ANY`, `AXFR`, `IXFR`, `OPT`, `TSIG`, `NULL`, `ZERO`) and the DNSSEC types (`DNSKEY`, `DS`, `RRSIG`, `NSEC`, and so on).

The injected value is a JSON array of the answers of the queried type, each a string in the record's presentation format. A CNAME chain is included only when `record_type` is `CNAME`. For `PTR`, `CNAME`, `NS`, `ANAME`, `MX`, and `SRV`, one trailing root dot is removed from each string. The character-strings of a TXT record are joined into one string, and bytes that are not valid UTF-8 are replaced. Duplicate strings are removed, keeping the first, and `IP` lists A answers before AAAA answers.

The key is rendered from its template and trimmed; an empty key is a fetch error. `PTR` needs an IP address, which it converts to the reverse name, and it treats an IPv4-mapped IPv6 address as the IPv4 address. Every other record type rejects an IP literal, with an error that suggests `record_type: PTR`. Domain names are lowercased, IDNA-encoded, and fully qualified, so the resolver never applies its search list.

Each enricher has its own response cache. Positive answers are cached for at most `cache_ttl`. Negative answers (NXDOMAIN and NODATA) are cached for the negative TTL derived from the response's SOA record, capped by `negative_cache_ttl`; a negative answer without an SOA record has no TTL to derive, so it is not cached. Timeouts, SERVFAIL, REFUSED, and I/O errors are never cached. Set both TTLs to `0s` to turn the cache off, or set one of them to `0s` to turn off only that kind of caching. A `cache_max_entries` of `0` is a configuration error.

Each `nameservers` entry must be an IP address with an optional port; hostnames are rejected. An empty list uses the system resolver.

How each outcome is handled:

| Situation | Result |
|---|---|
| At least one answer of the queried type | Inject the array (hit) |
| NXDOMAIN or NODATA | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `IP` where only one of A or AAAA answers | Inject the answers that came back |
| `IP` where both A and AAAA miss | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `key` renders empty | Fetch error, then `on_error` |
| `key` has the wrong form for the record type | Parse error, then `on_error` |
| Resolver timeout | Timeout error, then `on_error` |
| SERVFAIL, REFUSED, I/O failure, or another resolver error | Fetch error, then `on_error` |

Useful alerts for this primitive:

- A wrong `key` field, through the ratio of misses to hits: `sum(rate(rsigma_enrichment_dns_cache_misses_total[5m])) / clamp_min(sum(rate(rsigma_enrichment_dns_cache_hits_total[5m])), 1) > 0.5`.
- An unhealthy resolver: `sum(rate(rsigma_enrichment_dns_queries_total{result="error"}[5m])) > 0.1`.

### `http`: per-result HTTP fetch with optional response cache

Sends an HTTP request for each result, with the URL, headers, and optional body built from templates, and parses the response as JSON. An optional `extract` expression slices the response. Set `cache_ttl` to cache responses, which any rate-limited API needs in practice. The cache key is the method, the rendered URL, the body, and the rendered headers. Because the rendered headers are part of the key, a header that carries `${detection.tenant}` or an event field never shares a cached response with a different value.

The cache holds at most `cache_max_entries` responses (default 10,000) and `cache_max_bytes` bytes of response bodies (default 64 MiB), and evicts the least recently used entry when either bound is reached. A response larger than a sixteenth of `cache_max_bytes` is not cached. Expired entries are evicted as new ones arrive, whether or not anything asks for them again, so a stream of requests built from distinct event values never holds more than the bounds. The `miss_status` cache has the same bounds. {{ added "0.29.0" }}

```yaml
- id: hash_virustotal
  kind: detection
  type: http
  inject_field: file_reputation
  url: "https://www.virustotal.com/api/v3/files/${detection.fields.SHA256}"
  method: GET                      # default GET
  headers:
    x-apikey: "${VIRUSTOTAL_API_KEY}"
  cache_ttl: 1h                    # mandatory for the 4 req/min free tier
  cache_max_entries: 10000         # default 10000
  cache_max_bytes: 67108864        # default 64 MiB of response bodies
  extract: ".data.attributes.last_analysis_stats"
  extract_type: jq
  miss_status: [404]               # VirusTotal answers an unknown hash with 404
  default: null                    # injected for an unknown hash
  on_error: skip
  scope:
    tags: ["attack.execution", "attack.defense_evasion"]
```

`miss_status` lists response statuses, each from 300 to 599, that mean the API has no data for the key, not that the request failed. Use it for APIs that answer an unknown indicator with a status such as 404. It is empty by default, so every non-2xx status is a failure. A listed status is a miss: the body is not read, and `extract` does not run. An entry outside 300 to 599 fails at load. `default` is injected both for a listed status and for a `null` result. {{ added "0.28.0" }}

How each outcome is handled: {{ added "0.28.0" }}

| Situation | Result |
|---|---|
| 2xx response whose value, after the optional `extract`, is not `null` | Inject the value (hit) |
| 2xx response whose value, after the optional `extract`, is `null` | Inject `default` when configured, otherwise inject `null` |
| Status listed in `miss_status` | Inject `default` when configured, otherwise apply `on_miss` (logged at debug); the body is not read |
| `extract` evaluation error | Extract error, then `on_error` |
| Any other non-2xx status, a timeout, a transport error, a body over the cap, or invalid JSON | `on_error`, even when `default` is set |

Both 2xx responses and `miss_status` responses are cached for `cache_ttl`, and `extract` and `default` are applied again on each cache hit. {{ added "0.28.0" }}

#### Escaping event values

Event and correlation values are escaped for where they land:

- In `url`, each `${detection.*}` or `${correlation.*}` value is percent-encoded as a single URL component: everything except letters, digits, `-`, `_`, `.`, and `~` is encoded. A field value therefore cannot add path segments, start a query, or reach another path on the host. A value that is exactly `.` or `..` has its dots encoded twice, so it cannot act as a dot segment. `${ENV_VAR}` values in `url` are inserted verbatim. {{ added "0.25.0" }}
- In `body`, values are escaped as JSON strings, so a value inside a JSON string literal cannot add keys. {{ added "0.25.0" }} When the `body` is a JSON object or array, a placeholder outside a string literal receives one JSON value: the value itself when it is a JSON number, `true`, `false`, or `null`, and a quoted JSON string otherwise, so it cannot add keys or elements either. A placeholder right after a backslash inside a string literal keeps that backslash as a literal character. {{ added "0.29.0" }}
- In header values, values are not escaped. {{ added "0.25.0" }} CR, LF, DEL, and every other ASCII control character except horizontal tab are replaced with a space, so an event value cannot add a header or make the request fail. {{ added "0.29.0" }}

The loader rejects a header name that is not a valid HTTP header name or that repeats another header name regardless of case, and a `method` that is not an HTTP method token. {{ added "0.29.0" }}

#### Limits and egress

Each enricher has its own response cache, so two enrichers that call the same URL with different `Authorization` headers never share entries. Response bodies are capped at 10 MiB, the same default as HTTP dynamic sources. A request whose rendered URL or any rendered header value is over 8 KiB, or whose rendered body is over 1 MiB, is not sent, and `on_error` applies. {{ added "0.29.0" }} Outbound URLs follow the daemon's [`--egress-policy`](../reference/security.md#http-egress-policy-ssrf-defense), which defends against SSRF and cloud-metadata access by checking addresses at DNS resolution time, IP-literal URLs, and every redirect hop. {{ added "0.27.0" }}

### `command`: per-result local-process execution

Runs a local program for each result, with the argument vector and environment built from templates. The enricher captures stdout and parses it as JSON, or with `output: raw` injects it as a string. Stdout is capped at 10 MiB: a command that writes more is stopped, and the call fails. A non-zero exit status is a fetch error, with a snippet of stderr attached. A command whose rendered arguments or environment values contain a NUL byte, or add up to more than 128 KiB, is not started, and `on_error` applies. {{ added "0.29.0" }}

Event values cannot appear anywhere in `command`, whatever the program. A `${detection.*}` or `${correlation.*}` reference there fails at load with `command[N] uses an event value; pass it through env instead`. `${ENV_VAR}` references in the arguments are still allowed, because the daemon's environment belongs to the operator. Event values reach the command only through `env` values, which the program reads as data. {{ added "0.29.0" }}

#### Passing event values safely

{{ added "0.29.0" }}

- Put event values in `env`, never in the arguments.
- In shell wrappers, always quote the variable: `"$VAR"`. Never use unquoted `$VAR`, `eval`, `sh -c "$VAR"`, or backticks.
- Put `--` before the value when the tool supports it, so a value that starts with `-` is read as data and not as an option. If the tool has no `--`, prefix the value instead (for example `./"$FILE"` for file paths), or reject a leading `-` in the script: `case "$VAR" in -*) exit 1;; esac`.
- On Windows, use `pwsh` with `$env:VAR`, or `cmd /V:ON` with `!VAR!`. Never use `%VAR%` in `cmd`; rsigma refuses it.
- Prefer the built-in `http`, `dns`, and `mmdb` enrichers over a command wrapper when one of them fits.

rsigma cannot see how your script passes the value on, so quoting and `--` inside the script are your responsibility.

```yaml
# sh
- id: domain_ips
  kind: detection
  type: command
  inject_field: domain_ips
  command: ["sh", "-c", "exec dig +short -- \"$DOMAIN\""]
  env: { DOMAIN: "${detection.fields.Domain}" }
  output: raw

# sh, tool without `--`: the script exits 1 on a leading `-`, and on_error applies
- id: host_whois
  kind: detection
  type: command
  inject_field: host_whois
  command: ["sh", "-c", "case \"$HOST\" in -*) exit 1;; esac; exec whois \"$HOST\""]
  env: { HOST: "${detection.fields.Host}" }
  output: raw

# pwsh
- id: domain_dns
  kind: detection
  type: command
  inject_field: domain_dns
  command: ["pwsh", "-NoProfile", "-Command", "Resolve-DnsName -Name $env:DOMAIN | ConvertTo-Json"]
  env: { DOMAIN: "${detection.fields.Domain}" }

# python
- id: command_line_length
  kind: detection
  type: command
  inject_field: command_line_length
  command: ["python3", "-c", "import os,sys,json; print(json.dumps({'len': len(os.environ['VALUE'])}))"]
  env: { VALUE: "${detection.fields.CommandLine}" }
```

The `env` map has rules of its own, and a configuration that breaks one fails at load: {{ added "0.29.0" }}

- Keys are literal. A key that contains `${` fails with `env key must be literal`.
- A variable that can make a program load code cannot take an event value: `PATH`, `LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`, `BASH_FUNC_*`, `SHELLOPTS`, `PS4`, `IFS`, `PYTHON*`, `NODE_*`, `PERL*`, `RUBY*`, `LUA_*`, `PHP*`, `GIT_*`, `JAVA_TOOL_OPTIONS`, `CLASSPATH`, `EDITOR`, `PAGER`, `LESS*`, `COMSPEC`, `PATHEXT`, and similar names, compared without regard to case. Such a configuration fails with `env NAME loads code; it cannot take an event value`; pass the value in another variable.
- When the program is `cmd` (the file name of `command[0]` in any case, with or without `.exe` or `.com`), no argument may expand a variable that holds an event value as `%NAME%`, `%NAME:~...%`, or `%NAME:...=...%`, because `cmd` expands those before it parses its command line. Use `!NAME!` with `/V:ON`, which expands after parsing.

## Composing enrichers (recipes)

Combined, the seven primitives cover most operational needs. The recipes below use field names such as `SourceIp`, `User`, and `SHA256`; replace them with the names your pipeline actually produces, such as `cip`, `client.ip`, or `ClientIp`.

### `enrich_ip_employee`: identity lookup by source IP

Looks up the employee behind a source IP address in a JSON directory keyed by IP address.

```yaml
# sources.yml -- loaded via `rsigma engine daemon --source sources.yml`
sources:
  - id: employee_directory
    type: file
    path: /etc/rsigma/employees.json
    format: json
    extract:
      expr: 'with_entries(.value |= {user: .user, team: .team})'
      type: jq
```

```yaml
# enrichers.yml -- loaded via `--enrichers enrichers.yml`
enrichers:
  - id: enrich_ip_employee
    kind: detection
    type: lookup
    inject_field: employee
    source: employee_directory
    extract: '."${detection.fields.SourceIp}"'
    extract_type: jq
    default: "unknown"
    scope:
      levels: [high, critical]
```

`enrichments.employee` then holds an object such as `{"user": "alice", "team": "Platform"}`, or `"unknown"` on a miss.

### `enrich_username_employee`: identity lookup by username

The same pattern, keyed by user name. The source file is an object keyed by user name; if your directory has another shape, change the `extract` to match it.

```yaml
# sources.yml
sources:
  - id: employee_directory_by_user
    type: file
    path: /etc/rsigma/employees-by-user.json
    format: json
    refresh: 1h
```

```yaml
# enrichers.yml
enrichers:
  - id: enrich_username_employee
    kind: detection
    type: lookup
    inject_field: employee
    source: employee_directory_by_user
    extract: '."${detection.fields.User}"'
    extract_type: jq
    default: null
```

### `enrich_ip_geoip`: country/city/ASN by IP

Use `type: mmdb` with a local GeoLite2 or GeoIP2 database. This is the native approach: the lookup stays local, and no network call is made for each result.

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_geoip
    kind: detection
    type: mmdb
    inject_field: geoip
    db_path: /var/lib/geoip/GeoLite2-City.mmdb
    key: "${detection.fields.SourceIp}"
    fields:
      country: country.iso_code
      region: subdivisions.0.iso_code
      city: city.names.en
    default: { country: "unknown" }
```

If your GeoIP data is already exported as JSON, use `lookup` against a dynamic source instead:

```yaml
# sources.yml
sources:
  - id: geoip_db
    type: file
    path: /var/lib/geoip/ip-to-country.json   # {"203.0.113.7": {"country": "NL"}, ...}
    format: json
    refresh: 24h
```

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_geoip
    kind: detection
    type: lookup
    inject_field: geoip
    source: geoip_db
    extract: '."${detection.fields.SourceIp}"'
    extract_type: jq
    default: { country: "unknown" }
```

For a hosted GeoIP API, use `http` with a `cache_ttl`, so that repeated detections from one address cost one request per `cache_ttl`:

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_geoip
    kind: detection
    type: http
    inject_field: geoip
    url: "https://geoip.example.com/v1/${detection.fields.SourceIp}"
    headers:
      Authorization: "Bearer ${GEOIP_API_KEY}"
    cache_ttl: 24h
    extract: 'select(.country_code) | {country: .country_code, region: .region_code, city: .city}'
    extract_type: jq
    default: { country: "unknown" }
    on_error: skip
```

To use it with your provider, adapt three fields:

- `url`: the provider's lookup endpoint. The IP address is percent-encoded as one URL component, which works for IPv4 and IPv6 alike.
- `headers`: how the provider takes its key. Send the key in a header rather than a query parameter, because `${ENV_VAR}` values in `url` are inserted verbatim and a failed request logs the full URL. For a keyless tier, remove `headers`; a provider may reject an empty key instead of treating the request as keyless.
- `extract`: the paths in the provider's response, on the right of each key.

The `extract` produces the same shape as the `mmdb` recipe, and `default` injects `{country: "unknown"}` when the provider has no record for the address, so switching between a hosted API and a local database does not change what downstream consumers read. Providers commonly answer private and reserved addresses with HTTP 200 and a body that says there is no record, each in its own format. `select(.country_code)` yields `null` for any body that lacks the field you need, and `default` covers that `null`. If your provider answers an unknown address with a status such as 404 instead, add that status to `miss_status`. A rejected key or an exhausted quota usually returns another non-2xx status, which goes through `on_error`. {{ added "0.28.0" }}

Every lookup sends the address to the provider, internal addresses included. Use `mmdb` when addresses must stay inside your network.

### `enrich_ip_rdns`: reverse DNS name by IP

{{ added "0.28.0" }}

Use `type: dns` with `record_type: PTR`. The enricher injects the first name the reverse zone returns, without its trailing root dot.

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_rdns
    kind: detection
    type: dns
    inject_field: rdns
    record_type: PTR
    key: "${detection.fields.SourceIp}"
    extract: ".[0]"
    extract_type: jq
    default: null
```

`enrichments.rdns` then holds a hostname such as `host.example.com`, or `null` on a miss.

### `enrich_hash_virustotal`: hash reputation with cache

VirusTotal's free tier allows 4 requests a minute, so `cache_ttl` is required there in practice. On any tier, it saves repeat requests during bursts of duplicate detections:

```yaml
# enrichers.yml
enrichers:
  - id: enrich_hash_virustotal
    kind: detection
    type: http
    inject_field: file_reputation
    url: "https://www.virustotal.com/api/v3/files/${detection.fields.SHA256}"
    method: GET
    headers:
      x-apikey: "${VIRUSTOTAL_API_KEY}"
    cache_ttl: 1h
    extract: ".data.attributes.last_analysis_stats"
    extract_type: jq
    miss_status: [404]
    default: null
    on_error: skip
    scope:
      tags: ["attack.execution", "attack.defense_evasion"]
```

`enrichments.file_reputation` then holds the `last_analysis_stats` object, or `null` when VirusTotal has no report for the hash (HTTP 404). Injecting `null` rather than a placeholder string keeps the field an object whenever it has a value, so a sink with a typed schema accepts both forms. A 404 is cached for `cache_ttl`, like a report. {{ added "0.28.0" }}

### `enrich_cve_kev`: known-exploited-vulnerability flag

Loads the CISA KEV catalog as a dynamic source, then flags CVEs that appear in it.

```yaml
# sources.yml
sources:
  - id: kev_catalog
    type: http
    url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
    format: json
    refresh: 1h
```

```yaml
# enrichers.yml
enrichers:
  - id: enrich_cve_kev
    kind: detection
    type: lookup
    inject_field: kev
    source: kev_catalog
    extract: '.vulnerabilities[] | select(.cveID == "${detection.fields.CveId}")'
    extract_type: jq
    default: null
```

### `enrich_url_runbook`: synthesized runbook URL

String interpolation with no I/O. Use it whenever a downstream consumer such as Slack, PagerDuty, or RSoar needs a link for each detection.

```yaml
# enrichers.yml
enrichers:
  - id: enrich_url_runbook
    kind: detection
    type: template
    inject_field: runbook_url
    template: "https://wiki.internal/runbooks/${detection.rule.id}"
```

### Choosing a primitive

- Use `mmdb` for GeoIP, ASN, and proxy data that ships as a MaxMind DB file.
- Use `dns` for forward and reverse name resolution, including MX, TXT, and SRV records.
- Use `lookup` when the data is bounded and changes rarely, such as an employee directory, the KEV catalog, or a JSON GeoIP export.
- Use `http` only when the data is truly specific to each result or too large to cache, and always set `cache_ttl` for a rate-limited API.
- Use `command` only when no other primitive fits, such as for a binary parser, a vendored CLI tool, or an existing script.
- Do not use `template` for anything that could be a YAML literal.

## Promoting a recipe to a bespoke enricher

A bespoke enricher written in Rust is worth it only when at least one of these holds:

1. It bundles data, such as a dataset committed to the repository and compiled in with `include_bytes!`. Recipes cannot carry vendored data.
2. It needs a parser that the YAML primitives do not expose, such as a proprietary binary format (a flow table derived from PCAP) or the STIX 2.1 graph with parent and child resolution. Adding the parser as a generic source might cost more than shipping the enricher.
3. It provides a stable, named contract: downstream consumers read a specific `enrichments.<field>` shape. With recipes, every operator picks their own `inject_field`, which is fine for ad hoc enrichment but not for a contract between teams or organizations.
4. It implements an algorithm that is hard to get right, such as coalescing per-result hash lookups into one batched GET request. A recipe can do this, but the result is fragile.

External crates register a bespoke type with `register_builtin(name, factory)`:

```rust
use rsigma_runtime::{Enricher, register_builtin};

register_builtin(
    "enrich_my_thing",
    std::sync::Arc::new(|raw_config: &serde_json::Value| -> Result<Box<dyn Enricher>, String> {
        let cfg: MyConfig = serde_json::from_value(raw_config.clone()).map_err(|e| e.to_string())?;
        Ok(Box::new(MyEnricher::new(cfg)))
    }),
).unwrap();
```

Registration rejects the reserved names (`template`, `lookup`, `http`, `command`, `stix`, `mmdb`, `dns`) and any name that is already registered, so the global registry only grows. Bespoke types follow the same `kind`, `scope`, and template rules as the primitives. Promoting a recipe changes only the `type:` value, not the YAML shape.

## Output shape

The pipeline creates `RuleHeader::enrichments` only when an enricher writes to it, so detections and correlations that no enricher touched serialize without an empty `enrichments` object. A typical NDJSON line looks like this:

```json
{"rule_title":"Suspicious PowerShell encoded command","rule_id":"rule-pwsh-enc","level":"high","tags":["attack.t1059.001"],"matched_selections":["selection"],"matched_fields":[{"field":"CommandLine","value":"powershell -enc ..."}],"enrichments":{"asset_info":{"hostname":"dc01","owner":"IT-Ops"},"runbook_url":"https://wiki.internal/runbooks/rule-pwsh-enc"}}
```

## Logging

{{ added "0.28.0" }}

A miss without `default` logs at debug level (`Enricher found no data`), so routine misses do not flood the log. A miss covered by `default` is a success and is not logged.

Every other failure logs a warning (`Enricher failed, skipping`, `... injecting null`, or `... dropping result`), at most once every 10 seconds per enricher ID. Each warning carries a `suppressed` field with the number of failures of that enricher since the previous warning that were not logged. When the enrichers are reloaded, failures not yet reported are logged once per enricher ID as `Enricher failures suppressed since the last warning`, with the same field. {{ added "0.29.0" }}

A shed call logs `Enricher call shed` under the same rate limit. A circuit breaker logs a warning when it opens and an info line when it closes.

## Metrics

| Metric | Labels | Description |
|---|---|---|
| `rsigma_enrichment_total` | `enricher_id`, `kind`, `status` | Outcome of each call. `status` is `success`, `skip`, `error`, `timeout`, `miss`, `drop`, `skipped`, or `shed`. A miss that is skipped or injected as `null` reports `miss`. {{ added "0.28.0" }} `skipped` is a call that an open circuit breaker did not make, and `shed` is one that got no slot in time; a skipped detection that `on_breaker_open: drop` drops reports `drop`. {{ added "0.29.0" }} |
| `rsigma_enrichment_duration_seconds` | `enricher_id`, `kind` | Latency histogram for each enricher |
| `rsigma_enrichment_queue_depth` | none | Pending enrichment calls, summed across both kinds |
| `rsigma_enrichment_short_circuits_total` | `enricher_id` | Calls skipped because the same request was in flight, had timed out or failed within `failure_cache_ttl`, or the enricher's circuit breaker was open {{ added "0.29.0" }} |
| `rsigma_enrichment_circuit_open` | `enricher_id` | `1` while the enricher's circuit breaker is open and skipping its calls, `0` when it is closed {{ added "0.29.0" }} |
| `rsigma_enrichment_circuit_opens_total` | `enricher_id` | Times the enricher's circuit breaker opened, including failed probes {{ added "0.29.0" }} |
| `rsigma_enrichment_shed_total` | `enricher_id` | Detections delivered without the enricher, because its call got no free slot within `queue_timeout` or the sink could not start enriching them in time {{ added "0.29.0" }} |
| `rsigma_enrichment_http_cache_hits_total` | `enricher_id` | HTTP enricher response-cache hits |
| `rsigma_enrichment_http_cache_misses_total` | `enricher_id` | HTTP enricher response-cache misses |
| `rsigma_enrichment_http_cache_expirations_total` | `enricher_id` | HTTP enricher response-cache entries evicted on expiry |
| `rsigma_enrichment_mmdb_hits_total` | `enricher_id` | MMDB lookups that found a record and a non-empty projection |
| `rsigma_enrichment_mmdb_misses_total` | `enricher_id` | MMDB lookups with no record or an empty projection, including misses where `default` was injected |
| `rsigma_enrichment_mmdb_reloads_total` | `database`, `result` (`success`, `failure`) | MMDB reload attempts that reopened a changed file, or failed and kept the old reader |
| `rsigma_enrichment_mmdb_build_epoch_seconds` | `database` | Build epoch of the loaded MMDB database; alert on `time() - rsigma_enrichment_mmdb_build_epoch_seconds` |
| `rsigma_enrichment_dns_cache_hits_total` | `enricher_id` | DNS queries answered from the response cache, including cached negative answers |
| `rsigma_enrichment_dns_cache_misses_total` | `enricher_id` | DNS queries that went to a nameserver, including every query when caching is off |
| `rsigma_enrichment_dns_queries_total` | `enricher_id`, `result` (`answer`, `no_records`, `error`) | Results of upstream DNS queries |

DNS counters count queries, not enrichment calls, so an `IP` lookup counts two queries. A query cut off by the pipeline's outer enricher timeout never completes, so it is not counted in `queries_total`; it shows up in `rsigma_enrichment_total{status="timeout"}` instead. Key errors send no query and are not counted here.

The daemon registers these series at startup, so all seventeen metric families render at zero on the first `/metrics` scrape, before any event fires: every `(enricher_id, kind, status)` combination; the `enricher_id` series of the HTTP cache, MMDB hit and miss, DNS cache, short-circuit, circuit-breaker, and shed metrics; both MMDB reload `result` values; and all three DNS query `result` values. Calls filtered out by kind or scope increment no counter.

## See also

- [`engine daemon` reference](../cli/engine/daemon.md#post-evaluation-enrichment) for the `--enrichers` flag.
- [Dynamic Sources](../reference/dynamic-sources.md) for the shared source cache that `lookup` reads.
- [Dynamic Pipelines](../reference/dynamic-pipelines.md) for using the same sources before rule evaluation.
- [Security Hardening](../reference/security.md#http-egress-policy-ssrf-defense) for the egress policy and body size caps that apply to HTTP enrichers.
- [Prometheus metrics](../reference/metrics.md#enrichment-13-metrics) for the full metric definitions.
- [Adding enrichers](../developers/adding-enrichers.md) for shipping a bespoke `register_builtin` type.
- [`rsigma-runtime`](../library/runtime.md) for the `Enricher` trait, `EnrichmentPipeline`, and the `register_builtin` API.
