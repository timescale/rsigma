---
description: "Enrich Sigma detections with asset, identity, IP reputation, GeoIP, and runbook context using template, lookup, HTTP, command, STIX, or MMDB steps."
---

# Enrichers

{{ added "0.13.0" }}

Post-evaluation enrichers run after `engine.evaluate()` produces each `EvaluationResult` and before that result is serialized to a sink. They inject contextual data (asset info, IP reputation, identity, GeoIP, runbook URLs) into the `enrichments.<field>` map on each detection or correlation, so every downstream consumer (RSoar, Grafana, Loki, custom scripts) sees the same structured context without re-fetching it.

This page covers what to put in `--enrichers <path>`, how the seven primitives compose into the `enrich_<keyfield>_<target>` recipe catalog, and how to promote a recipe to a Rust-coded named enricher when one of the seven primitives is not enough. The CLI flag itself is documented under [`engine daemon`](../cli/engine/daemon.md#post-evaluation-enrichment); per-call Prometheus metrics live in [Prometheus metrics](../reference/metrics.md#enrichment-13-metrics).

## Why post-evaluation, not in-pipeline

Processing pipelines (`-p`) run *before* the engine evaluates a rule: they map field names, filter events, and inject literal values. Enrichers run *after* the engine has already decided that a detection or correlation fired. The two surfaces are complementary:
- Use a pipeline when you want to normalize field names, drop noisy events, or inject a fixed list (threat-intel IOCs, allow-list users) into rule conditions. The pipeline runs once per event.
- Use an enricher when you want to attach context to a *firing* detection (asset owner, IP reputation, runbook URL). The enricher runs once per match, not once per event, and its work never re-affects rule evaluation.

This split keeps the evaluation hot path independent of any external system: a downstream HTTP outage cannot stop the engine from emitting detections, only from enriching them.

## Config schema

Pass a YAML file to `--enrichers <path>` on `engine daemon`. The file is hot-reloaded on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`; a reload that fails validation logs the error and keeps the previous pipeline active, so a typo never silently degrades production to "no enrichment".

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

Keys that are unknown, or that do not apply to the entry's `type:`, are rejected at load with an error that names the key and lists the supported ones. The same holds for keys under `scope` and at the top level of the file. A key set to an empty value (`headers: {}`, `attack_technique: false`, `miss_status: []`, `mmap: false`) counts as absent. `default` counts whenever it is written, `default: null` included. Bespoke types registered with `register_builtin` receive unknown keys and validate them themselves. {{ added "0.28.0" }}

## Concurrency and slow upstreams

{{ added "unreleased" }}

The daemon enriches detections in their own tasks, so a slow or dead upstream holds up neither the alert pipeline's timers nor the detections behind it. The enricher chain of one detection still runs in order. Each batch of detections reaches the sinks, and its source events are acknowledged, as soon as its own enrichment finishes, so a detection that needs only a fast enricher is not delivered after detections that wait on a slow one; the detections of one event keep their order. Set `ordered_delivery: true` when a sink needs batches in arrival order; each batch then waits for the batches before it, and a slow enricher delays the batches behind it. {{ added "unreleased" }}

At most `max_concurrent_enrichments` calls to enrichers that wait on something outside the daemon (`http`, `dns`, `command`, and bespoke types) run at once, and one such enricher may hold at most `max_concurrent_per_enricher` of them, by default `max_concurrent_enrichments` divided among those enrichers. A call waits at most `queue_timeout` for a free slot (by default the enricher's `timeout`); once it has a slot, the call itself gets the full `timeout`. `template`, `lookup`, `stix`, and `mmdb` read memory and run without waiting. {{ added "unreleased" }}

Each `http`, `dns`, `command`, and bespoke enricher has a circuit breaker that does not depend on the request. So an upstream that stops answering costs a few timeouts, even when every detection asks for a different name, as with random subdomains passed to a `dns` enricher, and the detections behind it are delivered without waiting. `failures: 0` turns the breakers off. `rsigma_enrichment_circuit_open` shows which breakers are open. {{ added "unreleased" }}

### Call health and the breaker window

{{ added "unreleased" }}

The breaker judges the upstream, not the requests, so it sorts each finished call into one of four health classes and counts only the first two, upstream failures and slow calls, against the upstream. The other two are request failures and healthy calls (any other success). An event chooses what an enricher asks for, so outcomes that follow from the request do not count, and which outcomes those are depends on the enricher type: {{ added "unreleased" }}

| Enricher | Upstream failure | Slow | Request failure |
|---|---|---|---|
| `http` | A timeout, a connection or transport error, an HTTP 5xx, 408, or 429 | A success that took more than half the `timeout` | An HTTP 4xx (other than 408 and 429) or other unlisted status, a response body over the cap, a rendered URL or header value over 8 KiB or a rendered body over 1 MiB (not sent), a request the client cannot build, a destination the egress policy refuses |
| `dns` | A resolver that cannot be reached: no connection to it, connection refused, network unreachable | Never | Every answer, SERVFAIL, REFUSED, NXDOMAIN, NODATA, and other response codes included, a resolver timeout, a call that runs past `timeout`, a slow answer |
| `command` | A program that is missing or may not be run, a command that cannot be started for another reason, a command killed by a signal | Never | A non-zero exit, a timeout, a slow run, a rendered argument or environment value with a NUL byte or more than 128 KiB of rendered argv and environment in all (not started), an argv the system refuses as invalid or too long |
| Bespoke | A timeout or an `EnrichErrorKind::Fetch` failure | A success that took more than half the `timeout` | Any other failure |

For every type, a key or header that renders empty or invalid, a parse or extract error, and a miss are request failures. A recursive resolver's answer, and how long it takes, depend on whoever runs the queried zone, which an event can pick; so a resolver that drops queries rather than refusing them shows up as timeouts and does not open a `dns` breaker. {{ added "unreleased" }}

The breaker remembers the last 100 calls made within `circuit_breaker.window`. It opens when that window holds at least 20 calls, at least `circuit_breaker.failures` of them (10 by default) are upstream failures or slow, and at least half of them are. A burst of detections built to fail on their own (unknown hashes that answer 404, names that do not exist, arguments a command rejects) therefore never opens it, and neither does a minority of slow or failing calls. Calls that wait out `queue_timeout` without a slot, rather than reaching the upstream, do not count. Give each enricher a `timeout` of at least twice its upstream's normal latency, so an ordinary answer is not counted as slow.

Once open, the breaker skips every call of that enricher for `circuit_breaker.cooldown` (30 seconds by default). Then one call goes through as a probe: an upstream failure or a slow success keeps the breaker open for another cooldown, and any other outcome closes it and clears the window. A `dns` enricher does not use a detection's query as the probe. It asks the resolver for the root zone's `NS` records instead: an answer closes the breaker and the detection's query goes ahead, and anything else keeps the breaker open for another cooldown and skips the detection. {{ added "unreleased" }}

### Skipped and shed detections

{{ added "unreleased" }}

An enricher that was not called says so in the detection instead of applying its `on_error` policy, so a detection that is not enriched because of the upstream's state, or the daemon's load, is never mistaken for one whose lookup failed, and is not dropped by `on_error: drop`. Its `inject_field` stays absent, and the detection's top-level `enrichment_status` object maps the enricher's `id` to: {{ added "unreleased" }}

- `"skipped"` when the enricher's circuit breaker was open. With `circuit_breaker.on_breaker_open: drop`, such a detection is dropped instead; the default, `deliver`, delivers it.
- `"shed"` when the call got no free slot within `queue_timeout`, or when the daemon could not start enriching the detection in time (below). A shed detection is always delivered.

For example, a detection whose `owner` enricher was skipped carries `"enrichment_status": {"owner": "skipped"}` and no `enrichments.owner`, so a selector on `enrichment.owner` resolves to nothing, as it does when the enricher does not apply, and the status is never read as an enriched value. `enrichment_status` is left out when every enricher that applies was called. {{ added "unreleased" }}

A dedup, `group_by`, or risk-object selector that reads the field of a skipped or shed enricher never folds that detection into another one; see [Alert and incident identity](alert-pipeline.md#alert-and-incident-identity). {{ added "unreleased" }}

The rest of the enricher chain still runs on a skipped or shed detection. Both outcomes count in `rsigma_enrichment_total` with `status="skipped"` or `status="shed"`, and shed calls also in `rsigma_enrichment_shed_total`.

The daemon's sink enriches at most four times `max_concurrent_enrichments` batches of detections at once (at least 64), and lets sixteen times as many wait for one of those slots. A batch that no enricher applies to, by kind or scope, never waits: it goes to the sinks at once, however slow the enrichers are. A batch that waits longer than `queue_timeout` (without one, the longest enricher `timeout`) for a slot is shed: every `http`, `dns`, `command`, and bespoke enricher that applies records `"shed"` in `enrichment_status`, the `template`, `lookup`, `stix`, and `mmdb` enrichers still run under their `on_miss` and `on_error` policies, and the batch is delivered. A detection that only enrichers reading memory apply to is enriched in full and never shed. When the waiting line is full, the batch that has waited longest is shed to make room. So a flood of detections with distinct keys for a slow upstream delays neither the detections that do not use it nor, for longer than `queue_timeout`, the ones that do. With `ordered_delivery: true`, batches keep arrival order instead: none is shed at the sink, and the sink stops taking batches while every slot is busy.

For `http`, `dns`, and `command` entries, each distinct request (the rendered URL, body, and headers; the query name and record type; the command line and environment) is made once at a time: detections whose request is already in flight wait for it and take its outcome. A request that times out or fails to fetch (a connection error, an unlisted non-2xx status, a DNS SERVFAIL, a non-zero exit) is remembered for `failure_cache_ttl`, and later detections with the same request get the same failure, under their `on_error` policy, without waiting for the timeout again. Misses are not remembered here; the `http` `miss_status` cache and the `dns` negative cache handle those. The in-flight sharing, the failure cache, and an open circuit breaker all count in `rsigma_enrichment_short_circuits_total`, and a reload starts with an empty failure cache and closed breakers.

## Misses and errors

{{ added "0.28.0" }}

A miss is a lookup that ran and found no data for its key: a `lookup` source cache miss or an extract that matched nothing, a `stix` query with no objects or an extract that returned `null`, an `mmdb` address with no record or an empty projection, a `dns` NXDOMAIN or NODATA answer, and an `http` response whose status is listed in `miss_status`. An `http` result that is `null` after the optional `extract` is not a miss: it injects `default` when one is configured, and `null` otherwise. Everything else that stops an enricher (a timeout, a non-2xx status that is not listed, an invalid key, a store or resolver error, an extract evaluation error) is a failure. `template` and `command` have no misses. An enricher skipped by its open circuit breaker, or shed for want of a free slot, is neither a miss nor a failure; see [Skipped and shed detections](#skipped-and-shed-detections). {{ added "unreleased" }}

Three keys decide what a miss does:

- `default`: the value injected on a miss. Writing `default: null` injects `null`. A miss covered by `default` counts as a success.
- `on_miss: skip | null | drop`: what to do with a miss when `default` is not set. It applies to `lookup`, `http`, `stix`, `mmdb`, and `dns`. When it is absent, a miss follows `on_error`.
- `on_error: skip | null | drop`: what to do with a failure, and with a miss when neither `default` nor `on_miss` is set.

`default` always handles a miss, so setting `on_miss` together with `default` (including `default: null`) fails at load. `on_miss` on a `template` or `command` entry also fails at load, because those types have no misses. `default: null` and `on_miss: null` both inject `null` on a miss. The first reports `status="success"` and the second `status="miss"` in `rsigma_enrichment_total`, so pick `on_miss: null` when dashboards should tell misses apart.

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

Dynamic sources are not owned by processing pipelines. The daemon loads standalone `--source` declarations into a shared cache before it builds the enrichment pipeline. A `type: lookup` enricher reads that cache directly, so it can use a dynamic source without any `-p` pipeline:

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

The same source can also be referenced by dynamic pipelines or by additional `lookup` enrichers. It is resolved and refreshed once, and every consumer reads the shared cached value. Among enricher primitives, only `lookup` consumes dynamic sources by ID. `template`, `stix`, `http`, and `command` use their own configuration and do not read the dynamic-source cache.

Source declarations, fetch types, refresh policies, and error handling are documented in [Dynamic Sources](../reference/dynamic-sources.md). Pipeline-specific `${source.<id>}` syntax is documented separately in [Dynamic Pipelines](../reference/dynamic-pipelines.md).

## Kind and template namespaces

Every enricher declares a `kind: detection | correlation`. The kind drives two checks:

1. **Config-load-time template validation.** A `kind: detection` enricher may only reference `${detection.*}` variables in its templated fields; a `kind: correlation` enricher may only reference `${correlation.*}`. Cross-namespace references are rejected at startup with a clear error pointing at the offending field. `${ENV_VAR}` is allowed in both namespaces, except in enrichers passed to the MCP server's `evaluate_events` tool, which refuses them so a caller cannot read the server's environment (see [MCP server](mcp-server.md)). {{ added "0.27.0" }}
2. **Runtime body matching.** The pipeline skips enrichers whose declared kind does not match the current `EvaluationResult` body variant before invoking `enrich()`, so a detection-kind enricher pays no cost on correlation results and vice versa.

Detection variables (`${detection.*}`):

| Variable | Resolves to |
|---|---|
| `${detection.rule.title}`/`.id`/`.level` | Rule metadata from `RuleHeader` |
| `${detection.tags}` | Comma-joined `tags` |
| `${detection.fields.<name>}` | The matched value of `<name>` from `matched_fields`; when the rule did not match on `<name>`, the value of `<name>` in the event {{ added "0.28.0" }} |
| `${detection.event.<path>}` | A field of the original event, looked up the way rules look it up: a literal dotted key first, then the nested path, following arrays and `name[N]` indices {{ added "unreleased" }} |

`${detection.fields.<name>}` reads a matched field first, even when its value is null or empty. When no matched field has that name, it reads `<name>` from the event the way a rule reads it: the whole name as a top-level key first, then as a nested path (`process.parent.name`, `addresses[0]`). When that finds nothing, a numeric segment indexes an array (`addresses.0`), the form templates accepted before. If neither exists, it renders empty. A path that crosses an array of objects (`hosts.name`) renders the JSON array of every element's value, as the rule sees it. {{ added "unreleased" }} A rule therefore does not have to select on `SourceIp` for an enricher keyed on `${detection.fields.SourceIp}` to see it. {{ added "0.28.0" }}

The daemon retains each detection's event automatically whenever a loaded enricher reads `${detection.fields.*}` or `${detection.event.*}`, so these templates resolve without `--include-event`. Without `--include-event` or capture, the event is stripped right after enrichment, before the risk layer, the alert pipeline, and the sinks; with capture on, it is stripped after capture admission as before. A rule that sets `rsigma.include_event: "true"` keeps its event either way, and `--include-event` delivers every event. Retention follows enricher reloads: it turns on when a reloaded file starts reading the event and off when it stops. Only the fields each type renders count: the `template` text, `lookup` and `stix` `extract`, `stix_id`, `text_search`, the `http` `url`, `body`, and header values, `command` arguments and `env` values, and the `mmdb` and `dns` `key`. The `http` and `dns` `extract`, which are not templates, do not turn it on. The MCP server's `evaluate_events` tool retains and strips events the same way for the enrichers passed to it. {{ added "0.28.0" }}

Retention serializes the event into every detection only while a loaded enricher reads the payload, the same work `--include-event` does. {{ added "0.28.0" }}

Correlation variables (`${correlation.*}`):

| Variable | Resolves to |
|---|---|
| `${correlation.rule.title}`/`.id`/`.level` | Rule metadata from `RuleHeader` |
| `${correlation.tags}` | Comma-joined `tags` |
| `${correlation.type}` | `event_count`, `temporal`, `value_sum`, ... |
| `${correlation.aggregated_value}` | The value that crossed the condition threshold |
| `${correlation.timespan_secs}` | Window size in seconds |
| `${correlation.group_key.<field>}` | Look up a group-by field by name |
| `${correlation.group_key}` | Joined `field=value,field=value` string |

For enrichers that conceptually apply to both kinds (identity lookups, runbook URLs, any tag-based enricher), declare two YAML entries with the same `type` and `inject_field` but different `kind` and template namespaces.

## Event values in extract expressions

{{ added "unreleased" }}

A `lookup` or `stix` `extract` can reference `${detection.*}` and `${correlation.*}` values. A value is never pasted into the expression text. It reaches the program as a string, so a value with quotes, backslashes, operators, newlines, or another language's syntax matches only itself and cannot change what the expression does.

- jq: a reference inside a string literal stands for the value, so `"${detection.fields.Host}"` is the value and `"host-${detection.fields.Host}"` joins it in. Outside a string literal a reference is a string expression: `.assets[${detection.fields.Host}]`, `select(.name == ${detection.fields.User})`.
- CEL: the same. `'${...}'`, `"${...}"`, and the raw and triple-quoted forms stand for the value, and outside a literal a reference is a string expression, as in `data[${detection.fields.Host}]`. A reference right after `.` (`data.${...}`) and one inside a bytes literal (`b"..."`) fail at load.
- JSONPath has no variables, so each value is written into the query as an escaped string literal. Inside `'...'` or `"..."` the value is escaped for that quote. Outside a literal it becomes a single-quoted literal, so it is valid only where a JSONPath literal is: `$[?@.ip == ${detection.fields.Ip}]` and `$[${detection.fields.Host}]` work, and `$.${detection.fields.Host}` fails at load.

Every value is a string, numbers and `true` included. A reference right after a backslash inside a string literal fails at load. A program that passes a value to `test`, `match`, or a JSONPath `match` or `search` still reads it as a regular expression. `${ENV_VAR}` references are configuration rather than event data: they are written into the expression text when the enricher is built, at load and on every reload.

An expression that quoted its references, like every example on this page, behaves as before. One that relied on a value being pasted in as code now sees a string. An array index or a numeric comparison needs a conversion, for example `.[${detection.fields.Index} | tonumber]` or `select(.port == (${detection.fields.Port} | tonumber))` in jq and `int(${detection.fields.Port})` in CEL. A value that should select a field by name uses brackets: `.[${detection.fields.Name}]` in jq, `data[${detection.fields.Name}]` in CEL, and `$['${detection.fields.Name}']` in JSONPath.

The expression is compiled once, when the enricher is built, and one that does not compile fails at load instead of on every detection. Each evaluation runs off the async runtime and stops at the enricher `timeout`, after 10,000 results, after 1 MiB of result, or after 1,000,000 jq generator steps (`range`, `repeat`, `recurse`, `while`, `until`, and the filters built on them). Each of these is an extract error and applies `on_error`. jq's `env`, `$ENV`, `halt`, `halt_error`, and `stderr` are not available, and a jq definition that calls itself fails at load. A JSONPath expression nested more than 8 levels deep in brackets and parentheses, outside string literals, fails at load; event values are written into string literals, so they never add levels. {{ added "unreleased" }} The same evaluation rules apply to the `http` and `dns` `extract`, which do not read references.

## Scope filtering

`scope` limits when an enricher fires within its declared `kind`:

- `scope.rules`: list of rule IDs (exact match) or rule-title globs (`Suspicious *`)
- `scope.tags`: tag-set intersection with prefix wildcards (`attack.*` matches `attack.t1059.001`)
- `scope.levels`: severity membership against `RuleHeader::level`
- No scope = fires for every result of the enricher's declared kind (use for cheap enrichers like `template`)

There is no `scope.kinds` axis: the top-level `kind` already gates which result variant the enricher sees. Axes are AND-ed; an empty axis is not a filter.

## Tenancy

`scope.tenants` restricts an enricher to listed tenants. Dynamic sources, watchlists, STIX sources, MMDB databases, and DNS caches stay operator-global and shared. For per-tenant data, declare per-tenant source ids and reference them only from that tenant's ruleset. See [Multi-tenancy](multi-tenancy.md). {{ added "0.28.0" }}

## The seven primitives

### `template`: pure string interpolation

The cheapest primitive: it does no I/O and cannot fail past config-load-time template parse errors.

```yaml
- id: runbook_det
  kind: detection
  type: template
  inject_field: runbook_url
  template: "https://wiki.internal/runbooks/${detection.rule.id}"
```

### `lookup`: read from the dynamic source cache

Reads a value from the shared dynamic [source cache](../reference/dynamic-sources.md) by source ID and applies an `extract` expression (jq/JSONPath/CEL) that can read `${detection.*}` or `${correlation.*}` values to slice it (see [Event values in extract expressions](#event-values-in-extract-expressions)). The source can be shared with pipelines and other lookup enrichers without another fetch.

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

The decision matrix:

- **Cache hit + extract matches** → inject the extracted value
- **Cache hit + no extract match** → if `default` is configured, inject it; otherwise apply `on_miss`, or `on_error` when `on_miss` is absent {{ added "0.28.0" }}
- **Cache miss** → if `default` is configured, inject it; otherwise apply `on_miss`, or `on_error` when `on_miss` is absent {{ added "0.28.0" }}
- **Extract evaluation error** (a type mismatch, or an evaluation limit; see [Event values in extract expressions](#event-values-in-extract-expressions)) → always applies `on_error`, even with `default` set. An expression that does not compile fails at load. {{ added "unreleased" }}

Writing `default: null` injects `null` on a miss; omitting `default` leaves the miss to `on_miss` or `on_error`. See [Misses and errors](#misses-and-errors). {{ added "0.28.0" }}

`lookup` requires at least one dynamic source to be configured on the daemon via `--source <file>`. The loader surfaces a clear error at startup if a `lookup` enricher is configured without a source cache. Source declarations live only in standalone `--source` files. A pipeline is not required. See [Using dynamic sources with `lookup` enrichers](#using-dynamic-sources-with-lookup-enrichers).

### `stix`: local STIX store lookup

{{ added "0.23.0" }}

Query a local [`FsStore`](../library/rstix.md#rstix-graph-marking-store) opened by the daemon via `--stix-store <dir>` (same on-disk layout as [`taxii sync`](../cli/taxii/sync.md) and [`taxii store`](../cli/taxii/store.md)). Requires the `stix-enrich` feature (included in prebuilt `--all-features` binaries). Zero-network-cost for anything already imported into the store. Each matched object is injected as it was imported, with its custom (`x_*`) and extension properties. {{ added "unreleased" }}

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

Query modes (at least one required):

| Field | Behavior |
|-------|----------|
| `stix_id` | Template-expanded STIX id → direct store `get`. |
| `text_search` | Template-expanded term → [`StixQuery::text_search`](../library/rstix.md#rstix-graph-marking-store), compared as `text_match` says. |
| `attack_technique: true` | Uses the first `attack.t*` technique tag on the firing rule (for example `attack.t1059.001` → search `1059.001`). |

Optional `type_filter` restricts to known STIX 2.1 type names (`indicator`, `attack-pattern`, …). Custom `x_*` MITRE types are matched via `text_search` without a filter. `max_results` defaults to `1`. On a miss (no objects, or an extract that returns `null`), `default` is injected when configured; otherwise `on_miss` applies, or `on_error` when `on_miss` is absent (same contract as `lookup`). {{ added "0.28.0" }}

A `text_search` term that renders shorter than three characters, not counting leading and trailing whitespace, fails the lookup as an error (and `on_error` applies) instead of matching most of the store. {{ added "unreleased" }}

A `text_search` term, or a term derived from an `attack.t*` tag, longer than 1,024 bytes fails the lookup the same way before the store is queried. A store query that compares more than about 640 MB of indexed text (`MAX_QUERY_STEPS` in [rstix](../library/rstix.md#rstix-graph-marking-store)) fails as an error too, and frees its query slot and the store when it does. {{ added "unreleased" }}

`text_match` sets how the `text_search` or `attack_technique` term is compared with the store's indexed text (each object's type, id, names, labels, descriptions, patterns, SCO values, and external references, lowercased). It applies only with `text_search` or `attack_technique`. {{ added "unreleased" }}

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

Store queries run on the blocking thread pool under the enricher `timeout`, so a slow query times out without stalling the daemon, and only the returned page of objects is copied out of the store. {{ added "unreleased" }}

Operational loop:

1. `rsigma taxii sync --store ./attck-store …` (batch or cron).
2. `rsigma engine daemon --stix-store ./attck-store --enrichers enrichers.yml …`. A store synced with `--allow-custom` (MITRE ATT&CK `x-mitre-*` objects) also needs `--stix-store-allow-custom` on the daemon.
3. Enricher hot-reload re-reads the store from disk so a re-sync is visible without restarting the daemon.

### `mmdb`: local MMDB lookup

{{ added "0.28.0" }}

Look up an IP address in an operator-supplied MaxMind DB (MMDB) file and inject the decoded record. The lookup is vendor-neutral: any MMDB layout works, including GeoLite2 and GeoIP2 City or ASN, IP2Location, IP2Proxy, and databases you build yourself, because records are decoded generically into JSON. Requires the `mmdb-enrich` feature, which is included in the prebuilt binaries. Databases are not bundled; point `db_path` at a file you downloaded or generated.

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

A correlation-kind entry reads the same database from the group key. Entries that name the same `db_path` share one loaded reader, so a reload happens once per file.

```yaml
- id: geo_corr
  kind: correlation
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${correlation.group_key.SourceIp}"
```

Field-path syntax: each value in `fields` is a dotted path into the record. A segment made only of ASCII digits is always an array index, so `subdivisions.0.iso_code` reads the first subdivision's code and `usage_types.1` reads the second array element. Every other segment is a map key. An empty path, an empty segment, or an empty field name is rejected at config load. A path that does not exist is omitted from the injected object; a type mismatch (for example an index into a map) fails the lookup.

Miss and error handling:

| Situation | Result |
|---|---|
| Record found and, with `fields`, at least one path present | Inject the object (hit) |
| No record for the IP | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `fields` configured but no path present | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `key` renders empty | Fetch error, then `on_error` |
| `key` is not an IP address | Parse error, then `on_error` |
| Record decode or path type mismatch | Parse error, then `on_error` |
| IPv6 key against an IPv4-only database, or another lookup failure | Fetch error, then `on_error` |

The database is checked for replacement about once a minute. A changed file is reopened and swapped in off the hot path, and the previous reader stays active if the reopen fails. An unchanged file is not reloaded. Replace databases atomically: write the new file next to the old one, then `mv` it over the old path. `geoipupdate` already does this. A single-file bind mount pins the original inode, so mount the containing directory instead.

Set `mmap: true` to memory-map the database instead of reading it into memory (see the sizing notes below). It needs the `mmdb-mmap` feature, which the prebuilt binaries and the Docker image include; without the feature, `mmap: true` fails at load. Entries that share a `db_path` must agree on `mmap`. A mapped file must be replaced, never rewritten: writing to it in place or truncating it while the daemon has it mapped can crash the daemon with `SIGBUS`. The atomic replacement above is safe, because the daemon keeps reading the old file until it maps the new one on the next check. {{ added "0.28.0" }}

```yaml
- id: geo_src
  kind: detection
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${detection.fields.SourceIp}"
  mmap: true                       # requires the mmdb-mmap feature
```

GeoLite2-City example with a field projection:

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

ASN example against a GeoLite2-ASN database:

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

IP2Proxy example against a proxy database:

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

Operational metrics for this primitive:

- Alert on staleness with `(time() - rsigma_enrichment_mmdb_build_epoch_seconds{database="/var/lib/geoip/GeoLite2-City.mmdb"}) > 86400 * 7`.
- Catch a wrong `key` field with the misses-to-hits ratio: `sum(rate(rsigma_enrichment_mmdb_misses_total[5m])) / clamp_min(sum(rate(rsigma_enrichment_mmdb_hits_total[5m])), 1) > 0.5`.

Sizing: by default each database is read fully into memory once, however many entries name its `db_path`. With `mmap: true` the file is memory-mapped instead: its pages live in the operating system's page cache, which every process that maps or reads the file shares and the kernel can evict under memory pressure, and the first lookup that touches a page loads it, from disk when it is not already cached. With a 93 MB database that merges geo, ASN, and anonymity data, the daemon's idle resident memory was 113 MB with the file read into memory and 21.5 MB with it mapped (18.5 MB without enrichers), and 174 MB and 141 MB after 100,000 lookups of random IPv4 addresses. Once its pages are resident, a mapped lookup costs the same as an owned one. A lookup costs a few microseconds per enricher per result. Each path in `fields` is decoded separately, so a projection of a few paths costs less than the full record, while a projection of many paths can cost more than the full record. Each entry repeats the key render and the tree lookup, so one entry with several fields is cheaper than several entries on the same file: in the crate's benchmarks, one entry with 17 paths cost about 13% less than three entries with the same paths. {{ added "0.28.0" }}

### `dns`: DNS lookup

{{ added "0.28.0" }}

Resolve a template-expanded name through DNS and inject the answers as presentation-format strings. Requires the `dns-enrich` feature, which is included in the prebuilt binaries. The lookup uses the system resolver unless `nameservers` lists explicit servers.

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

`record_type` accepts `IP` plus `A`, `AAAA`, `ANAME`, `CAA`, `CERT`, `CNAME`, `CSYNC`, `HINFO`, `HTTPS`, `MX`, `NAPTR`, `NS`, `OPENPGPKEY`, `PTR`, `SMIMEA`, `SOA`, `SRV`, `SSHFP`, `SVCB`, `TLSA`, and `TXT`. `IP` is a shorthand that queries A and AAAA concurrently and merges the answers. Any other value, including the query-only and meta types (`ANY`, `AXFR`, `IXFR`, `OPT`, `TSIG`, `NULL`, `ZERO`) and the DNSSEC types (`DNSKEY`, `DS`, `RRSIG`, `NSEC`, and so on), is rejected at config load with a message that lists the supported values.

Each answer is a string in the record's presentation format, and the injected value is a JSON array filtered to the queried type. A CNAME chain is not included unless `record_type` is `CNAME`. For `PTR`, `CNAME`, `NS`, `ANAME`, `MX`, and `SRV`, one trailing root dot is stripped from the rendered string. TXT character-strings are joined into one lossy string. Duplicate strings are removed while preserving order, and `IP` lists A answers before AAAA answers.

The key is rendered from its template and trimmed. An empty key is a fetch error. `PTR` requires an IP address and converts it to the reverse name; an IPv4-mapped IPv6 address is canonicalized to IPv4. Every other record type rejects an IP literal and asks for `record_type: PTR` instead. Domain names are lowercased, IDNA-encoded, and fully qualified, so the resolver never applies its search list.

Each enricher owns its own response cache. Positive answers are cached for at most `cache_ttl`, and negative answers (NXDOMAIN and NODATA) are cached for at most the SOA-derived negative TTL capped by `negative_cache_ttl`. A negative answer whose response carries no SOA has no TTL to derive, so it is not cached. Timeouts, SERVFAIL, refused, and I/O errors are never cached. Setting both TTLs to `0s` disables the cache; setting one to `0s` disables only that kind of caching. A `cache_max_entries` of `0` is a config error.

`nameservers` entries must be IP literals with an optional port. Hostnames are rejected. An empty list uses the system resolver.

Miss and error handling:

| Situation | Result |
|---|---|
| At least one answer of the queried type | Inject the array (hit) |
| NXDOMAIN or NODATA | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `IP` where one of A or AAAA answers | Inject the answers from the side that answered |
| `IP` where both sides miss | Inject `default` when configured, otherwise apply `on_miss` (logged at debug) {{ added "0.28.0" }} |
| `key` renders empty | Fetch error, then `on_error` |
| `key` has the wrong form for the record type | Parse error, then `on_error` |
| Resolver timeout | Timeout error, then `on_error` |
| SERVFAIL, refused, I/O failure, or another resolver error | Fetch error, then `on_error` |

Operational metrics for this primitive:

- Catch a wrong `key` field with the misses-to-hits ratio: `sum(rate(rsigma_enrichment_dns_cache_misses_total[5m])) / clamp_min(sum(rate(rsigma_enrichment_dns_cache_hits_total[5m])), 1) > 0.5`.
- Alert on resolver health with `sum(rate(rsigma_enrichment_dns_queries_total{result="error"}[5m])) > 0.1`.

### `http`: per-result HTTP fetch with optional response cache

Per-result `reqwest` request with template-expanded URL, headers, and optional body. Parses the response as JSON, optionally sliced by an `extract` expression. The optional response cache is keyed on the method, the rendered URL, the body, and the rendered headers, with a configurable TTL; mandatory in practice for any rate-limited API. Because the rendered headers are part of the key, a header that carries `${detection.tenant}` or an event field never shares a cached response with another value.

The cache holds at most `cache_max_entries` responses (default 10,000) and `cache_max_bytes` bytes of response bodies (default 64 MiB), and drops the least recently used entry past either bound. A response larger than a sixteenth of `cache_max_bytes` is not cached. Expired entries go as new ones arrive, whether or not anything asks for them again, so a stream of requests built from distinct event values never holds more than the bounds. The same bounds apply to the `miss_status` cache. {{ added "unreleased" }}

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

`default` is the value injected for a `null` result and for a listed status. `miss_status` lists response statuses, each in `300..=599`, that mean "no data for this key" rather than a failure, for APIs that answer an unknown indicator with a status such as 404. It is empty by default, so every non-2xx status is a failure. A listed status is a miss: the body is not read and `extract` does not run. An entry outside `300..=599` fails at load. {{ added "0.28.0" }}

Miss and error handling: {{ added "0.28.0" }}

| Situation | Result |
|---|---|
| 2xx response whose value, after the optional `extract`, is not `null` | Inject the value (hit) |
| 2xx response whose value, after the optional `extract`, is `null` | Inject `default` when configured, otherwise inject `null` |
| Status listed in `miss_status` | Inject `default` when configured, otherwise apply `on_miss` (logged at debug); the body is not read |
| `extract` evaluation error | Extract error, then `on_error` |
| Any other non-2xx status, a timeout, a transport error, a body over the cap, or invalid JSON | `on_error`, even when `default` is set |

Both 2xx bodies and `miss_status` responses are cached for `cache_ttl`, and `extract` and `default` are applied again on each cache hit. {{ added "0.28.0" }}

Event and correlation values are escaped for where they land. In `url`, each `${detection.*}` or `${correlation.*}` value is percent-encoded as one URL component (everything except letters, digits, `-`, `_`, `.`, and `~`), so a field value cannot add path segments, start a query, or reach another path on the host; a value that is exactly `.` or `..` has its dots encoded twice so it cannot act as a dot segment. In `body`, values are JSON-string-escaped, so a value inside a JSON string literal cannot add keys. `${ENV_VAR}` values in `url` are inserted verbatim, and header values are not escaped. {{ added "0.25.0" }} A rendered header value has CR, LF, every other ASCII control character except horizontal tab, and DEL replaced with a space, so an event value cannot add a header or make the request fail. Header names that are not valid HTTP header names, or that repeat another one regardless of case, and a `method` that is not an HTTP method token are rejected at load. {{ added "unreleased" }}

When the `body` is a JSON object or array, a placeholder outside a string literal receives one JSON value: the value itself when it is a JSON number, `true`, `false`, or `null`, and a quoted JSON string otherwise, so it cannot add keys or elements either. A placeholder right after a backslash inside a string literal keeps that backslash as a literal character. {{ added "unreleased" }}

Each enricher instance owns its own response cache: two enrichers hitting the same URL with different `Authorization` headers do not share entries. Response bodies are capped at 10 MiB (same default as HTTP dynamic sources). A request whose rendered URL or any rendered header value is over 8 KiB, or whose rendered body is over 1 MiB, is not sent, and `on_error` applies. {{ added "unreleased" }} Outbound URLs follow the daemon [`--egress-policy`](../reference/security.md#http-egress-policy-ssrf-defense) (SSRF / cloud-metadata defense at DNS resolution time, on IP-literal URLs, and on every redirect hop). {{ added "0.27.0" }}

### `command`: per-result local-process execution

Per-result `tokio::process::Command` invocation with template-expanded argv and environment. Stdout is captured (capped at 10 MB; a command that writes more is stopped and the call fails) and parsed as JSON or as a raw string. Non-zero exit codes map to a fetch error with a snippet of stderr attached. A command whose rendered arguments or environment values contain a NUL byte, or add up to more than 128 KiB, is not started, and `on_error` applies. {{ added "unreleased" }}

```yaml
- id: ip_reputation
  kind: detection
  type: command
  inject_field: ip_reputation
  command:
    - "/usr/local/bin/check-ip-rep"
    - "${detection.fields.SourceIp}"
  env:
    REP_LOCAL_DB: "/var/lib/iprep.db"
  output: json                     # json (default) | raw
  timeout: 3s
  on_error: skip
```

The argv runs without a shell, so each rendered element reaches the program as exactly one argument. These rules keep an event value from becoming more than data: {{ added "unreleased" }}

- The argv is read the way each program listed below reads its own arguments: short options grouped or with attached values (`-pe`, `-ofile`), long options with separate or `=` values (`--user svc`, `--user=svc`), `--`, and sub-commands. Wrappers are followed into the command they run, and that command is read the same way.
- Shells read option groups their own way, and the check follows each one. In bash, dash, and busybox ash, every `-o` or `-O` in a group takes the next argument after the group, in order, so `bash -euoc pipefail SCRIPT` runs SCRIPT. zsh, yash, ksh93, and mksh take the rest of the group as the value (`-oerrexit`) or the next argument when `-o` ends the group, and ksh93 and mksh do not take a next argument that starts with `-` or `+` (`ksh -o -c CMD` runs CMD). `sh` may be any of these shells, `ash` busybox ash or another ash, and `ksh` ksh93, mksh, or OpenBSD ksh, so a reference may appear only where every one of them takes data. A lone `-` ends the options of every shell; a lone `+` ends them in zsh and the ksh family, and bash, dash, and ash skip it. `+s` turns reading the script from stdin off again. The long options a shell may take are `--rcfile`, `--init-file`, `--profile`, and `--emulate` with a value, and `--login`, `--noprofile`, `--norc`, `--posix`, `--restricted`, `--verbose`, `--version`, `--help`, `--debugger`, `--dump-strings`, `--dump-po-strings`, `--noediting`, `--pretty-print`, `--interactive`, `--no-rcs`, `--no-globalrcs`, and `--privileged`; any other long option is unknown.
- In `csh` and `tcsh`, every `-c` in the option groups takes the next argument after the group as the command, whatever it starts with (`tcsh -cf CMD`, `csh -fcb CMD`), and the last `-c` wins. `-b` ends the options after its group, and `--` does not end them, because BSD `csh` reads it as an empty group. The operands after the options are the command's `argv`.
- In `perl`, `-e` and `-E` take the rest of their group or the next argument, and switches after that value are still read, so every `-e` in `perl -le CODE -e CODE` is code. `-l` takes the octal digits attached to it and `-0` octal digits, or `x` and the rest of the group, and then the group goes on (`-lne`, `-l0e`, `-0777e`). The first operand ends the switches, so a `-e` after it is data in `@ARGV`.
- `powershell` and `pwsh` trim spaces from each argument and read a parameter name after `/`, `-`, or an en dash, em dash, or horizontal bar (U+2013, U+2014, U+2015), single or doubled, so ` -Command`, and `Command` after an en dash, both mean `-Command`. After `-File -`, or a first operand of `-` for `pwsh`, PowerShell reads commands from stdin, and the parameters after it are still its own, so `pwsh -File - -c CMD` runs CMD.
- A `${detection.*}` or `${correlation.*}` reference may appear only where the program that receives it takes data: an argument a script or inline code receives, an input file of `awk`, `sed`, or `jq`, an argument of a program not listed here, or the value of an option that takes data (`awk -v`, `jq --arg`). Everywhere else in the argv of a listed program, the config fails at load:
  - The program, `command[0]`, and the program a wrapper runs.
  - Code: the script or script path of `sh`, `bash`, `dash`, `zsh`, `ksh`, `mksh`, `yash`, `ash`, `fish`, `csh`, and `tcsh`; everything after `cmd /c`, `/k`, or `/r`; every argument to `powershell`, and to `pwsh` except the script after `-File` (or as the first operand) and its parameters, with any unambiguous prefix of a parameter name read as that parameter; the inline code, script path, and loaded modules of Python, Perl, Ruby, Lua, PHP, Node.js, Bun, Deno, Tcl, `expect`, `osascript`, and `Rscript` (`-c`, `-m`, `-e`, `-E`, `-r`, `-p`, `--eval`, `--require`, `--import`, `-M`, `-I`, `-l`, `-W`, `deno eval`, `bun run`, and similar); the `awk`, `sed`, `jq`, and `yq` program, including `-f`, `-e`, `--source`, `--expression`, `-i` and `-l` libraries, `-L` library paths, and the expression after `yq eval`; `env -S` and `--split-string`; and the command line `su -c`, `flock -c`, `sudo -s`, `sudo -i`, `watch` (without `-x`), and `wsl` (without `--exec`) hand to a shell.
  - Options and operands a wrapper or interpreter reads itself, such as a `sudo` user, a `timeout` duration, a `chroot` directory, a `nice` adjustment, or a `python -X` setting.
  - Any option or sub-command of a listed program that the parser does not know, and everything after it, because its meaning cannot be checked.
- Wrappers followed: `env`, `sudo`, `doas`, `su`, `runuser`, `timeout`, `nice`, `nohup`, `setsid`, `unbuffer`, `caffeinate`, `stdbuf`, `time`, `ionice`, `chrt`, `taskset`, `flock`, `chroot`, `xargs`, `pkexec`, `watch -x`, `wsl --exec`, and `busybox`. `ssh`, `script`, `parallel`, `systemd-run`, `nsenter`, `unshare`, `firejail`, `bwrap`, `runas`, `mshta`, `cscript`, and `wscript` run a command from their arguments with grammars of their own, so none of their arguments can use a reference. A command a wrapper would run that starts with `-` cannot be checked, so it and everything after it cannot use a reference either.
- Container and cluster CLIs: `docker`, `podman`, and `nerdctl` read-only sub-commands (`inspect`, `logs`, `ps`, `images`, `ls`, `top`, `port`, `stats`, `history`, `info`, `version`, `search`, `diff`, also under `container` and `image`) take data as their operands; their `--format` template and global options such as `-H` do not. `exec` is a wrapper: the container name and the `exec` options are its own, `-e`/`--env` follows the environment variable rules below (attached as `-eNAME=value` and `--env=NAME=value` too), and the command after the container is read as above. With `-l`/`--latest` there is no container name, so the first operand is the command. `kubectl` and `oc` read-only sub-commands (`get`, `describe`, `logs`, `top`, `explain`, `api-resources`, `api-versions`, `version`, `cluster-info`, `events`, `auth`) take data as their operands, and `exec POD [--] COMMAND` follows the command it runs. Every other sub-command, such as `run`, `compose`, or `debug`, cannot use a reference. {{ added "unreleased" }}
- An environment variable that can make a program load code cannot take its value from a reference, in the `env` map or as a `NAME=value` argument of `env` or `sudo`: `PATH`, `LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`, `BASH_FUNC_*`, `SHELLOPTS`, `PS4`, `IFS`, `PYTHON*`, `NODE_*`, `PERL*`, `RUBY*`, `LUA_*`, `PHP*`, `GIT_*`, `JAVA_TOOL_OPTIONS`, `CLASSPATH`, `EDITOR`, `PAGER`, `LESS*`, `COMSPEC`, `PATHEXT`, and similar, compared without regard to case. Nor can the name of a `NAME=value` argument, a `-e`/`--env` value without an `=` (which names the whole variable), or a variable with an empty name. A `cmd` command line also cannot expand an `env` entry that uses a reference as `%NAME%`, because `cmd` expands it before parsing; `!NAME!` with `/V:ON` expands after parsing.
- An argument whose first character comes from an event value is refused when the value starts with `-`, or with an en dash, em dash, or horizontal bar (U+2013, U+2014, U+2015), which PowerShell also reads as `-`, unless a `--` of the program that receives it comes earlier, so the value cannot pose as an option. Environment references before the event value that render empty leave the event value first. A `--` that belongs to a wrapper, or that a shell script receives as `$0`, does not count. The value of an option that takes one (`jq --arg name VALUE`) is exempt. The call fails with a fetch error and `on_error` applies.

Pass event values as separate arguments, which shells and interpreters read as data: `["sh", "-c", "lookup \"$1\"", "sh", "${detection.fields.Host}"]`, `["python3", "/opt/lookup.py", "--", "${detection.fields.Host}"]`, or through `env` for PowerShell (`$env:HOST`).

Other programs read each argument however they choose. A program that runs one of its arguments as code, and is not listed above, must not receive event values in that argument.

## Composing enrichers (recipes)

The seven primitives cover almost every operational use case via composition. Recipes are *field-parametric*: substitute the field names your pipeline actually produces (`SourceIp`, `cip`, `client.ip`, `ClientIp`, ...) for the placeholders below.

### `enrich_ip_employee`: identity lookup by source IP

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

Expected `enrichments.employee` shape: `{"user": "alice", "team": "Platform"}` or `"unknown"` on miss.

### `enrich_username_employee`: identity lookup by username

Same pattern as above, keyed by username. The source file is an object keyed by user name (or rebuild the extract to match your directory shape):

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

Use `type: mmdb` with a local GeoLite2 or GeoIP2 database. This is the native path: the lookup stays local and no per-result network call is made.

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

If the GeoIP data is already exported as JSON, use `lookup` against a dynamic source instead:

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

For a hosted GeoIP API, use `http` with a `cache_ttl`, so repeated detections from one address cost one request per `cache_ttl`:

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

To use it with a provider, adapt three fields:

- `url`: the provider's lookup endpoint. The IP is percent-encoded as one URL component, which works for IPv4 and IPv6 alike.
- `headers`: how the provider takes its key. Send the key in a header rather than a query parameter, because `${ENV_VAR}` values in `url` are inserted verbatim and a failed request logs the full URL. For a keyless tier, remove `headers`; a provider can reject an empty key instead of treating it as keyless.
- `extract`: the response paths on the right of each key.

The `extract` injects the same shape as the `mmdb` recipe, and `default` injects `{country: "unknown"}` when the provider has no record for the address, so moving between a hosted API and a local database does not change what downstream consumers read. Providers commonly answer private and reserved addresses with HTTP 200 and a body that says there is no record, and each says it differently; `select(.country_code)` yields `null` for every body without the field you need, and `default` covers that `null`. If the provider answers an unknown address with a status such as 404 instead, add it to `miss_status`. A rejected key or an exhausted quota typically returns another non-2xx status, which goes through `on_error`. {{ added "0.28.0" }}

Every lookup sends the address to the provider, internal addresses included. Use `mmdb` when addresses must stay inside your network.

### `enrich_ip_rdns`: reverse DNS name by IP

{{ added "0.28.0" }}

Use `type: dns` with `record_type: PTR`. The injected value is the first name the reverse zone returns, without its trailing root dot.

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

Expected `enrichments.rdns` shape: a hostname string such as `host.example.com`, or `null` on miss.

### `enrich_hash_virustotal`: hash reputation with cache

`cache_ttl` is mandatory for the 4 req/min free tier and saves repeat requests during duplicate-detection bursts on any tier:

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

Expected `enrichments.file_reputation` shape: the `last_analysis_stats` object, or `null` when VirusTotal has no report for the hash (HTTP 404). A `null` rather than a placeholder string keeps the field an object wherever it has a value, so a sink with a typed schema does not reject either form. A 404 is cached for `cache_ttl` like a report. {{ added "0.28.0" }}

### `enrich_cve_kev`: known-exploited-vulnerability flag

Pulls the CISA KEV catalog as a dynamic source, then flags CVEs that appear in it.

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

Pure string interpolation, no I/O. Use this any time a downstream consumer (Slack, PagerDuty, RSoar) needs a per-detection link.

```yaml
# enrichers.yml
enrichers:
  - id: enrich_url_runbook
    kind: detection
    type: template
    inject_field: runbook_url
    template: "https://wiki.internal/runbooks/${detection.rule.id}"
```

### When to pick which primitive

- Prefer `mmdb` for GeoIP, ASN, and proxy data that ships as a MaxMind DB file.
- Prefer `dns` for forward and reverse name resolution, including MX, TXT, and SRV records.
- Prefer `lookup` if the data is bounded and refreshes infrequently (employee directory, KEV catalog, a JSON GeoIP dump).
- Prefer `http` only when the data is genuinely per-result or too large to cache. Always set `cache_ttl` for rate-limited APIs.
- Prefer `command` only when no other primitive will do (a binary parser, a vendored CLI tool, an existing script).
- Never use `template` for anything that could be a YAML literal.

## Promoting a recipe to a bespoke enricher

The seven primitives cover almost every use case via composition. A bespoke Rust-coded enricher is justified only when at least one of these holds:

1. **It bundles non-trivial data** (a dataset committed to the repo and `include_bytes!`-ed at compile time). Recipes can't express vendored data.
2. **It needs a parser the YAML primitives don't expose** (e.g. a proprietary binary format such as a PCAP-derived flow table, the STIX 2.1 graph with parent/child resolution). Adding the parser as a generic source might cost more than just shipping the enricher.
3. **It provides a stable named contract**: downstream consumers reference a specific `enrichments.<field>` shape directly. A recipe-driven approach lets every operator pick their own `inject_field`, which is fine for ad-hoc enrichment but bad for a contract that crosses team or organizational boundaries.
4. **It implements a non-obvious algorithm** (e.g. coalescing per-result hash lookups into one batched-GET request). This is implementable as a recipe but the implementation is fragile.

External crates wire a bespoke type via `register_builtin(name, factory)`:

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

Reserved names (`template`, `lookup`, `http`, `command`, `stix`, `mmdb`, `dns`) are rejected at registration time; duplicate registrations of the same name are rejected to keep the global registry append-only. Bespoke types follow the same `kind`, `scope`, and template rules as the seven primitives; promotion does not change the YAML shape, only the `type:` value.

## Output shape

The pipeline writes into `RuleHeader::enrichments` lazily, so detections and correlations that no enricher touched still serialize without an empty `enrichments` object. A typical NDJSON line looks like:

```json
{"rule_title":"Suspicious PowerShell encoded command","rule_id":"rule-pwsh-enc","level":"high","tags":["attack.t1059.001"],"matched_selections":["selection"],"matched_fields":[{"field":"CommandLine","value":"powershell -enc ..."}],"enrichments":{"asset_info":{"hostname":"dc01","owner":"IT-Ops"},"runbook_url":"https://wiki.internal/runbooks/rule-pwsh-enc"}}
```

## Logging

{{ added "0.28.0" }}

A miss without `default` logs at debug level (`Enricher found no data`), so routine misses do not flood the log. A miss covered by `default` is a success and is not logged. Every other failure logs a warning (`Enricher failed, skipping`, `... injecting null`, or `... dropping result`) at most once per 10 seconds per enricher id. Every warning carries a `suppressed` field: the number of failures of that enricher since the previous warning that were not logged. When the enrichers are reloaded, failures not yet reported are logged once per enricher id as `Enricher failures suppressed since the last warning`, with the same field. {{ added "unreleased" }} A shed call logs `Enricher call shed` under the same limit, and a circuit breaker logs a warning when it opens and an info line when it closes.

## Metrics

| Metric | Labels | Description |
|---|---|---|
| `rsigma_enrichment_total` | `enricher_id`, `kind`, `status` | Per-call outcome counter; `status` is `success`/`skip`/`error`/`timeout`/`miss`/`drop`/`skipped`/`shed`. A miss that is skipped or injected as `null` reports `miss` {{ added "0.28.0" }} `skipped` is a call an open circuit breaker did not make, and `shed` one that got no slot in time; a skipped detection that `on_breaker_open: drop` drops reports `drop` {{ added "unreleased" }} |
| `rsigma_enrichment_duration_seconds` | `enricher_id`, `kind` | Per-enricher latency histogram |
| `rsigma_enrichment_queue_depth` | none | Pending enrichment calls (sum across both kinds) |
| `rsigma_enrichment_short_circuits_total` | `enricher_id` | Calls skipped because the same request was in flight, timed out or failed within `failure_cache_ttl`, or the enricher's circuit breaker was open {{ added "unreleased" }} |
| `rsigma_enrichment_circuit_open` | `enricher_id` | `1` while the enricher's circuit breaker is open and skipping its calls, `0` when closed {{ added "unreleased" }} |
| `rsigma_enrichment_circuit_opens_total` | `enricher_id` | Times the enricher's circuit breaker opened, including a failed probe {{ added "unreleased" }} |
| `rsigma_enrichment_shed_total` | `enricher_id` | Detections delivered without the enricher because its call got no free slot within `queue_timeout`, or the sink could not start enriching them in time {{ added "unreleased" }} |
| `rsigma_enrichment_http_cache_hits_total` | `enricher_id` | HTTP enricher response-cache hits |
| `rsigma_enrichment_http_cache_misses_total` | `enricher_id` | HTTP enricher response-cache misses |
| `rsigma_enrichment_http_cache_expirations_total` | `enricher_id` | HTTP enricher response-cache entries evicted on expiry |
| `rsigma_enrichment_mmdb_hits_total` | `enricher_id` | MMDB lookups that found a record and a non-empty projection |
| `rsigma_enrichment_mmdb_misses_total` | `enricher_id` | MMDB lookups with no record or an empty projection, including misses where `default` was injected |
| `rsigma_enrichment_mmdb_reloads_total` | `database`, `result` (`success`, `failure`) | MMDB reload attempts that reopened a changed file, or failed and kept the old reader |
| `rsigma_enrichment_mmdb_build_epoch_seconds` | `database` | Build epoch of the loaded MMDB database; alert on `time() - rsigma_enrichment_mmdb_build_epoch_seconds` |
| `rsigma_enrichment_dns_cache_hits_total` | `enricher_id` | DNS queries answered from the response cache, including cached negative answers |
| `rsigma_enrichment_dns_cache_misses_total` | `enricher_id` | DNS queries that went to a nameserver, including every query when caching is disabled |
| `rsigma_enrichment_dns_queries_total` | `enricher_id`, `result` (`answer`, `no_records`, `error`) | Upstream DNS query results |

DNS counters are per query, not per enrichment call: an `IP` lookup counts two queries. A query cut off by the pipeline's outer enricher timeout never completes, so it is not counted in `queries_total`; it shows up in `rsigma_enrichment_total{status="timeout"}` instead. Key errors send no query and are not counted here.

Every `(enricher_id, kind, status)` triple, every HTTP-cache `enricher_id` row, every MMDB hit and miss `enricher_id` row, both MMDB reload `result` values, every DNS cache hit and miss `enricher_id` row, all three DNS query `result` values, and every short-circuit, circuit-breaker, and shed `enricher_id` row are pre-registered at startup, so all seventeen families render at zero on the first `/metrics` scrape, before any event has fired. Filtered (kind- or scope-mismatched) calls do not increment any counters.

## See also

- [`engine daemon` reference](../cli/engine/daemon.md#post-evaluation-enrichment) for the `--enrichers` flag.
- [Dynamic Sources](../reference/dynamic-sources.md) for the shared source cache that `lookup` reads from.
- [Dynamic Pipelines](../reference/dynamic-pipelines.md) for consuming the same sources before rule evaluation.
- [Security Hardening](../reference/security.md#http-egress-policy-ssrf-defense) for egress policy on HTTP enrichers and body size caps.
- [Prometheus metrics](../reference/metrics.md#enrichment-13-metrics) for the full metric definitions.
- [Adding enrichers](../developers/adding-enrichers.md) for shipping a bespoke `register_builtin` type.
- [`rsigma-runtime`](../library/runtime.md) for the `Enricher` trait, `EnrichmentPipeline`, and `register_builtin` API.
