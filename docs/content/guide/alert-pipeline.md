---
description: "Configure the RSigma alert pipeline: inhibit, silence, deduplicate, and group Sigma detections into incidents, modeled on Prometheus Alertmanager."
sandbox: daemon
---

# Alert Pipeline

{{ added "0.18.0" }}

The alert pipeline is an optional post-engine stage in the daemon's output path. It runs after post-evaluation [enrichment](enrichers.md) (and after [risk-based alerting](risk-based-alerting.md) when `--risk` is set) and before the sinks. It is modeled on the Prometheus Alertmanager processing pipeline and is strictly post-engine: it consumes `EvaluationResult`s, passes survivors through as `EvaluationResult`s, and (when grouping is enabled) also emits `IncidentResult`s on a background tick, so the evaluation hot path is untouched.

It is configured with a separate YAML file via `--alert-pipeline <path>` (or the `daemon.alert_pipeline` config key) and is hot-reloaded on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`; a failed reload keeps the previous pipeline active.

The schema is strict: an unknown field at any level is a load error naming the field and the valid alternatives. This keeps a misspelling such as `group.wait` from silently selecting the default `group_wait`.

This page covers inhibition, silencing, deduplication, and incident grouping. The stages run in that order (the mute stages first): a muted result never dedups or opens an incident.

## Matchers

A matcher is `selector <op> value`, where the left-hand side is a [field selector](#field-selectors) and `<op>` is one of `=` (equals), `!=` (not equals), `=~` (regex match), `!~` (regex no-match). Regex operators are anchored (full match). A matcher set is ANDed: every matcher must match. The same matcher engine backs both inhibition and silencing.

## Inhibition

Inhibition mutes a *target* result while a matching *source* result is active, modeled on Alertmanager `inhibit_rules`. Each rule is `{ source_match, target_match, equal, duration }`: while a result matching `source_match` has been seen within `duration`, any result matching `target_match` that shares the same `equal` selector values is muted. The classic use is letting a `critical` alert suppress the lower-severity `high` alerts for the same entity.

```yaml
inhibit_rules:
  - name: critical-inhibits-high
    source_match:
      - selector: level
        op: "="
        value: critical
    target_match:
      - selector: level
        op: "="
        value: high
    equal:
      - match.SourceIp
    duration: 5m
```

`source_match` and `target_match` use the [matcher engine](#matchers); both are required. `equal` is a list of selectors whose values must match between source and target (an empty `equal` means any active source of the rule inhibits any target). `duration` (humantime, default `5m`) is how long a source stays active after it was last seen.

Two behaviors follow Alertmanager:

- A **self-inhibition guard**: a result matching both `source_match` and `target_match` does not inhibit itself.
- Inhibition is **non-transitive**: a *silenced* source still inhibits its targets (the source index is updated before silencing), but an *inhibited* target does not become a source.

Tracked sources across all rules are capped by `max_inhibit_sources` (default 100000), so `equal` selectors over high-cardinality values (source IPs, usernames from untrusted logs) cannot grow the store without bound. At the cap, a result that would open a new source is still checked as a target but is not tracked, and already-tracked sources keep refreshing. {{ added "0.25.0" }}

Metrics: `rsigma_inhibited_total{rule}` (results muted, by rule name), `rsigma_inhibit_sources_active` (currently-active sources), and `rsigma_inhibit_sources_refused_total{rule}` (new sources not tracked because the cap was reached). {{ added "0.25.0" }}

## Silencing

A silence mutes results matching a set of matchers for a time window, modeled on Alertmanager silences. A muted result is dropped before dedup, so it neither emits nor contributes to an incident.

Silences come from two origins:

- **static**: declared in the `--alert-pipeline` config under `silences:`. Re-seeded on hot-reload (the previous static set is replaced); use these for maintenance-as-code.
- **api**: created at runtime over `POST /api/v1/silences`, independent of the config file. Use these for ad-hoc mutes during an incident.

### Config (static silences)

```yaml
silences:
  - matchers:
      - selector: rule
        op: "="
        value: noisy-rule
      - selector: level
        op: "!="
        value: critical
    comment: "muted during migration"
    created_by: ops
    # starts_at / ends_at are optional RFC 3339 timestamps; absent means
    # active immediately / never expires.
```

### The silence API

- `POST /api/v1/silences` creates a silence from a JSON body (`matchers`, optional `starts_at`/`ends_at` RFC 3339, `created_by`, `comment`) and returns the assigned `id`. It returns `429 Too Many Requests` once the dynamic-silence cap (`max_silences`, default 1000) is reached; delete silences or raise the cap.
- API silences are bounded by default. {{ added "0.27.0" }} Each one needs an `ends_at` no more than `max_silence_duration` (default `720h`) from now, and at least one `=` matcher with a non-empty value on `rule`, `match.<field>`, or `correlation.group_key.<field>`, such as `rule = <id>` or `match.SourceIp = 10.0.0.5`. `level`, `event.*`, and `enrichment.*` matchers do not count, because their values are shared by whole classes of results. A silence that breaks either rule gets `400` with a hint naming the config key; set `max_silence_duration: 0` or `allow_broad_silences: true` to lift them. Silences declared in the config are not limited. The limits apply per silence: covering many rules takes one silence per rule, up to `max_silences`.
- API silences that exceed the current limits, such as ones restored from `--state-db` that were created before an upgrade, stay in effect until they expire or are deleted. The daemon logs their ids at startup and on alert-pipeline reload. {{ added "0.27.0" }}
- Without `--alert-pipeline`, nothing applies silences, so `POST /api/v1/silences` returns `409 Conflict` instead of accepting a silence that would have no effect. {{ added "0.27.0" }}
- API silences are size-limited before anything compiles: a 64 KiB body (`413`), at most 32 matchers, 256-byte selectors, 1024-byte values, 256-byte `id` and `created_by`, and a 4096-byte `comment` (`400`). A regex compiles with a 64 KiB size limit and must be a regex on its own, so a value such as `x)|(.*` cannot escape the full-match anchors. The regexes of all API silences share a 64 MiB budget, past which a new silence gets `429`. Static silences from the config keep the default regex limits. {{ added "0.29.0" }}
- The regexes of one tenant's API silences share an 8 MiB budget, and the regexes of all tenants' silences together share 48 MiB, the 64 MiB budget less a 16 MiB reserve that only untenanted (operator) silences use. One tenant cannot use up the budget other tenants need, and tenants at their caps cannot block new operator silences, which may use the whole 64 MiB. Past a budget, a new silence gets `429` naming the budget it would pass. Restored silences go through all three budgets. {{ added "0.29.0" }}
- A regex matcher of an API silence runs only against values of at most 4096 bytes. A longer value matches neither `=~` nor `!~`, so the silence never mutes that result. Static silences match values of any length. {{ added "0.29.0" }}
- Matching stays cheap with many silences: each result is checked only against its own tenant's silences and the untenanted ones, each selector is resolved once per result for all silences, and within a silence the `=` matchers run first, then `!=`, then the regexes. {{ added "0.29.0" }}
- `GET /api/v1/silences` lists every silence with its derived `state` (`pending`/`active`/`expired`) and `origin`.
- `DELETE /api/v1/silences/{id}` removes a silence.

Expired silences are garbage-collected on the background tick. The dynamic (API) silence count is bounded by `max_silences` so an unbounded number of silences cannot accumulate; static silences from the config do not count against it. Metrics: `rsigma_silenced_total` (results muted) and `rsigma_silences_active` (currently-active silences).

## Tenancy

With tenancy enabled, dedup, incidents, inhibition, and silences are keyed per tenant. A silence declared in this config applies to every tenant unless it sets `tenant`; an API silence from a tenant token is bound to that tenant. Inhibition always works within one tenant. `daemon.tenancy.quotas` caps active alerts and incidents per tenant. See [Multi-tenancy](multi-tenancy.md). {{ added "0.28.0" }}

## Deduplication

Deduplication collapses repeated firings of the same logical alert into a single active alert, modeled on Alertmanager's dedup behavior rather than a silent drop.

Each in-scope result is reduced to a **fingerprint**: the tenant, the rule identity, and the configured selector values (see [Alert and incident identity](#alert-and-incident-identity)). The first fire for a fingerprint passes through unchanged and opens an *active alert*. Subsequent fires within the window **fold** into that alert, incrementing its fire count and `last_seen`, instead of being emitted again. A periodic tick then:

- re-emits a still-active alert every `repeat_interval`, carrying the accumulated fire count (set `repeat_interval: 0` for pure suppression with no re-emits), and
- emits a final `resolved` record once `resolve_timeout` elapses with no further fires, and evicts the alert.

Re-emit and resolved records are ordinary NDJSON results carrying a `dedup_state` key (`repeat` or `resolved`) in their `enrichments`, so they ride the existing sink path and wire shape. They also carry `dedup_fingerprint`, `dedup_fire_count`, `dedup_first_seen`, `dedup_last_seen`, and the resolved `dedup_fields` values. A `resolved` record that a retraction or resume produced also carries `dedup_resolved_by` (`retraction` or `resume`); see [Retractions and resumes](#retractions-and-resumes). {{ added "0.30.0" }}

### Configuration

```yaml
# alert-pipeline.yml
strip_event: false
scope:
  levels: [high, critical]
  tags: [attack.*]
dedup:
  fingerprint:
    - rule
    - match.SourceIp
  repeat_interval: 1h    # 0 disables re-emits (pure suppression)
  resolve_timeout: 30m
```

| Key | Default | Description |
|-----|---------|-------------|
| `strip_event` | `false` | Retain the event for selector resolution, then drop raw event payloads (detection `event`, correlation `events`/`event_refs` and their `event_sources`) before sink delivery. {{ added "0.28.0" }} |
| `scope.rules`/`scope.tags`/`scope.levels` | empty | Restrict which results the layer acts on. Out-of-scope results pass through untouched. Same syntax as the enrichers `scope`. |
| `dedup.fingerprint` | required | Selectors that, with the tenant and the rule identity, make up the fingerprint. At least one is required when `dedup` is set. |
| `dedup.repeat_interval` | `0` | Re-emit cadence for a still-active alert (humantime, e.g. `1h`). `0` means pure suppression. |
| `dedup.resolve_timeout` | `1h` | Idle timeout after which an active alert resolves and is evicted (humantime). |
| `dedup.max_active_alerts` | `100000` | Ceiling on concurrently-active alerts. Once reached, a first-fire for a new fingerprint passes through un-deduped instead of growing the store, so a high-cardinality fingerprint cannot exhaust memory. Each such result counts in `rsigma_alert_pipeline_cap_refused_total{store="active_alerts"}`. {{ added "0.29.0" }} With a tenant quota, a tenant at its quota first evicts its own least recently seen alert, even when the global cap is also full. {{ added "0.29.0" }} |
| `max_silences` | `1000` | Ceiling on concurrently-tracked dynamic (API) silences. `POST /api/v1/silences` returns `429` past this. Static silences from the config do not count against it. |
| `max_silence_duration` | `720h` | Latest `ends_at` for an API silence, measured from when it is created (humantime). `POST /api/v1/silences` returns `400` for a silence without `ends_at` or one that ends later. `0` removes the bound. Static silences are not limited. {{ added "0.27.0" }} |
| `allow_broad_silences` | `false` | Accept API silences with no `=` matcher on a non-empty value on `rule`, `match.<field>`, or `correlation.group_key.<field>`, such as `rule =~ .*`, `rule != x`, or `level = high` alone, which mute whole classes of results. Static silences are not limited. {{ added "0.27.0" }} |
| `max_inhibit_sources` | `100000` | Ceiling on tracked inhibition sources across all `inhibit_rules`. Once reached, a result that would open a new source is not tracked (counted on `rsigma_inhibit_sources_refused_total{rule}`); it can still be inhibited, and existing sources keep refreshing. {{ added "0.25.0" }} |

### Field selectors

The fingerprint is built from selectors over the `EvaluationResult` namespace:

| Selector | Resolves to |
|----------|-------------|
| `rule` | the rule id, falling back to the rule title |
| `level` | the severity, lowercased (`high`, `critical`, ...) |
| `event.<path>` | a field of the retained event JSON, looked up the way rules look it up: a literal dotted key (`"actor.id"`) first, then the nested path, following arrays and `name[N]` indices (requires a retained event; see below) {{ added "0.29.0" }} |
| `match.<field>` | a matched field value (detection results only) |
| `enrichment.<path>` | a dotted path into `enrichments` (so [enrichers](enrichers.md) can supply fingerprint fields) |
| `correlation.group_key.<field>` | a group-by value (correlation results only) |
| `correlation.absence.status` | `retracted`, `stalled`, or `resumed` on an absence status result, and `fired` on every other correlation result; resolves to nothing for a detection {{ added "0.30.0" }} |

A selector that resolves to nothing is kept apart from every resolved value, including JSON `null`. A malformed selector rejects the daemon at startup with an error naming the offending selector.

### Alert and incident identity

{{ added "0.29.0" }}

A dedup alert and a `group_by` incident each have an exact identity. For an alert it is the tenant, the rule, and the value of every `dedup.fingerprint` selector; for an incident it is the tenant and the value of every `group.by` selector. Two results share an alert or an incident only when every part is equal:

- Values compare by type and content: the string `"123"` and the number `123`, the string `"true"` and `true`, and the string `"null"` and JSON `null` are all different values. Objects compare regardless of key order.
- A selector that resolves to nothing is different from every value, including JSON `null` and the empty string.
- A rule with an id is identified by that id, and a rule without one by its title, so a rule id never matches another rule's title.
- No value can spill into the next selector, whatever characters it contains.

An identity is incomplete when a `dedup.fingerprint` or `group.by` selector reads `enrichment.<path>` and an enricher that writes that path (one whose `inject_field` is the longest prefix of it, any of them when several share that `inject_field`) was skipped or shed for the result, as its [`enrichment_status`](enrichers.md#skipped-and-shed-detections) shows. A value that was never looked up says nothing about the result, so an incomplete identity also holds a SHA-256 of the result's content: its rule fields, its body, and the enrichment fields that were written. The digest is taken once enrichment has finished and before the event is stripped, so it covers the event whenever one was retained (with `--include-event`, a rule's `rsigma.include_event`, or an enricher that reads the event), even when the event is not delivered. When no event was retained, the digest covers the rule fields, the matched fields, and the written enrichment fields only, so two detections of one rule that differ only in fields the rule did not match still fold together. The result then folds only into an alert or incident of a result with the same content, never into one whose field is merely missing too, and counts in `rsigma_alert_identity_incomplete_total` with `stage="dedup"` or `stage="group"`. An `entity_graph` selector that reads such a field adds no edge, even when another enricher wrote a value there, and counts with `stage="entity_graph"`. An inhibition rule whose `equal` selector reads one neither inhibits nor is inhibited by the result, counting with `stage="inhibit"`; `source_match` and `target_match` are unaffected. A silence matcher that reads one matches under no operator (`=`, `!=`, `=~`, or `!~`), so that silence does not mute the result, counting with `stage="silence"`. {{ added "0.29.0" }}

The `dedup_fingerprint` on summary records and the `incident_id` of a `group_by` incident are short display ids derived from that identity: the first 128 bits of its SHA-256 digest, as 32 lowercase hex characters. The same identity gets the same id across restarts and re-emissions. If another active alert or open incident already holds that id, the next candidate is used instead, so an id never names two live alerts or two open incidents. Capture uses the same ids, and a captured incident starts a new generation whenever a different identity arrives under its id.

### Retained events and `strip_event`

`event.*` selectors only resolve when the event is retained on the result (`--include-event` or per-rule `rsigma.include_event`). If you need to fingerprint on an event field but do not want full events in the output, set `strip_event: true`: the layer reads the event for selector resolution, then removes the raw event payload from each pass-through result before delivery.

### Metrics

The dedup stage exposes (see [Metrics](../reference/metrics.md)):

- `rsigma_dedup_results_total{action}`: outcomes (`emitted`, `folded`, `repeat`, `resolved`).
- `rsigma_dedup_store_entries`: active alerts currently tracked.
- `rsigma_dedup_evictions_total`: alerts evicted after resolving.
- `rsigma_alert_pipeline_cap_refused_total{store}`: results that could not open a new alert or incident because the global cap was full. {{ added "0.29.0" }}
- `rsigma_alert_identity_incomplete_total{stage}`: results whose dedup (`dedup`), `group_by` (`group`), `entity_graph` (`entity_graph`), inhibition `equal` (`inhibit`), silence matcher (`silence`), or risk-object (`risk`) selectors read the field of a skipped or shed enricher. {{ added "0.29.0" }}
- `rsigma_dedup_summaries_emitted_total`: `repeat` plus `resolved` records emitted.
- `rsigma_alert_retraction_resolutions_total{target}`: dedup alerts (`dedup`) and incidents (`incident`) resolved by a retraction or resume. {{ added "0.30.0" }}
- `rsigma_alert_pipeline_duration_seconds`: stage duration.

### Relationship to `rsigma.suppress`

Dedup here is a sink-path stage that applies to detection and correlation results alike. It is distinct from the correlation engine's per-rule `rsigma.suppress`, which is engine-side and applies only to correlation firings. The two can be used together.

## Persistence

When the daemon runs with `--state-db <PATH>`, the alert pipeline's state is persisted to the SQLite store alongside the correlation snapshot, in its own `rsigma_alert_pipeline_state` table. The snapshot carries the active dedup alerts, open incidents, the dynamic (API) silences, and the inhibition active-source index; static silences come from config and are re-seeded on boot. It is written periodically (`--state-save-interval`) and on graceful shutdown, and restored on boot.

Restore reads the snapshot entry by entry. {{ added "0.29.0" }} An entry that does not parse is logged, counted in `rsigma_alert_pipeline_restore_skipped_total{reason="unreadable"}`, and left out; the silences, incidents, and other alerts beside it still restore, and a batch run continues. Restored API silences go through the API's size and regex limits, `max_silences`, and the tenant silence quota; one that fails is left out and counted with `reason="over_limit"`. Retained values (a dedup sample or field, an incident's `group_by` value or result) keep at most 160 levels of nesting and store anything deeper as JSON text, so every snapshot the daemon writes reads back.

Restore is window-aware: dedup alerts past `resolve_timeout`, incidents past their `resolve_timeout`, silences past `ends_at`, and inhibition sources past their rule's `duration` are dropped during restore, so stale state never lingers. Dedup fingerprints and `group_by` incident ids are preserved across the restart. The snapshot stores each alert's and incident's identity; for a snapshot written before identities were stored, restore rebuilds them from the stored selector values, and the restored alerts and incidents keep their earlier 16-character ids until they resolve. {{ added "0.29.0" }}

Restore and hot-reload also enforce the configured caps, so lowering one takes effect at once instead of when the excess ages out. {{ added "0.25.0" }} Beyond `dedup.max_active_alerts`, `group.caps.max_open_incidents`, or `max_inhibit_sources`, the least recently seen alerts, incidents, or inhibition sources are evicted (alerts and incidents without a `resolved` record), and each remaining incident is cut to `max_results_per_incident` samples and `max_entities_per_incident` values per selector. The daemon logs a warning with the eviction counts. A snapshot written by a newer release is ignored with a warning (the daemon starts fresh). `--clear-state` skips the restore (and `--keep-state` forces it), matching the correlation-state flags.

## Grouping

Grouping collapses related results into incidents and emits a higher-level `IncidentResult` on the Alertmanager timers. Pass-through results are never delayed: each survivor flows to the sinks immediately, annotated with its `incident_id` in `enrichments`. The incident itself is emitted by a background tick.

Two modes:

- `group_by` (default): group by equality on an ordered selector list. The `incident_id` is derived from the tenant and the `(selector -> value)` pairs (see [Alert and incident identity](#alert-and-incident-identity)), so the same logical incident keeps one id across restarts and re-emissions. The rule identity is deliberately excluded from the key, so an incident can span rules that share the group value.
- `entity_graph` (opt-in): union-find over `(selector, value)` entity pairs. A result joins (and merges) any open incident that shares an entity value, and the `incident_id` is a surrogate UUID. A selector that resolves to nothing or to JSON `null` contributes no entity. Only a string, number, or boolean is an entity value, as for risk objects: a selector that resolves to an object, an array, or the empty string contributes no entity either. {{ added "0.29.0" }} This mode is prone to the *giant-component* failure, where one common value (a domain controller, a shared service account, an egress NAT IP) transitively merges unrelated incidents. It ships with mandatory guards: a `stop_values` list of non-joinable values and a per-value `max_value_cardinality` ceiling above which a value stops acting as a join key (both surfaced on `rsigma_incident_overmerge_total`).

### Timers

- `group_wait`: initial batching delay before the first incident emission, so a burst lands as one incident.
- `group_interval`: minimum delay before emitting an updated incident after new results join.
- `repeat_interval`: re-emit cadence for a still-open incident (`0` disables re-emits).
- `resolve_timeout`: idle timeout after which the incident emits a final `resolved` record and is evicted.

### Configuration

```yaml
group:
  mode: group_by          # or entity_graph
  by:                     # group_by mode: the group key selectors
    - match.SourceIp
  entities:               # entity_graph mode: the join-edge selectors
    - match.SourceIp
    - match.User
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 0
  resolve_timeout: 1h
  include: refs           # refs | results
  caps:
    max_open_incidents: 10000
    max_entities_per_incident: 1000
    max_results_per_incident: 1000
    max_value_cardinality: 10000
  stop_values: ["0.0.0.0", "-", ""]   # entity_graph
  nats_subject: rsigma.incidents       # optional, route incidents to a dedicated NATS subject
```

`include: refs` (default) embeds lightweight `{rule, level}` references; `include: results` embeds the full (event-stripped) contributing results, bounded by `max_results_per_incident`.

In `entity_graph` mode, `max_entities_per_incident` bounds the values an incident stores per selector. Once a selector is full, new values for it still let a result join through its other values, but they are not recorded on the incident and do not act as join keys for later results. They also do not count toward `max_value_cardinality`, and neither does any value of a result refused by `max_open_incidents`.

A result that would open a new incident while `max_open_incidents` is full passes through without an `incident_id` and counts in `rsigma_alert_pipeline_cap_refused_total{store="incidents"}`. {{ added "0.29.0" }}

### Wire shape

An `IncidentResult` is one flat NDJSON object, disambiguated downstream by the presence of an `incident_id` key. It carries the `state` (`open`/`resolved`), the `trigger` (`group_wait`/`group_interval`/`repeat`/`resolved`, or `retracted`), the window bounds, the `max_level`, the `result_count`, per-rule `rule_counts`, the `retracted_count` of contributions withdrawn by retractions and resumes (omitted when zero), the `group_by` key (group_by mode) or `entities` map (entity_graph mode), and the `refs` or `results`. Incidents are delivered to stdout, file, NATS, and unix sinks; with `nats_subject` set, incidents publish to that dedicated subject instead of the detection stream. OTLP and webhook sinks do not receive incidents. The subject must be literal: no `*` or `>` token, no empty token, and no whitespace. When a NATS sink publishes to the server the daemon reads its input from, it may not overlap the input subject either, so incidents are never read back as events. `{tenant}` counts as any one token for that check. A project config file cannot select the alert-pipeline file; pass it with `--alert-pipeline`, `--config`, or the user or system config. {{ added "0.29.0" }}

Open incidents are also readable at `GET /api/v1/incidents`, and one at a time at `GET /api/v1/incidents/{id}`.

### Incident bundles

An incident names the rules that contributed to it by key and counts them, which is enough to route and dedupe but not enough to act on: nothing in it says what those rules look for, how confident they are, or which entities were already accumulating risk. A **bundle** answers that. It is the incident joined to the [ADS](detection-strategy.md) documentation of every contributing rule and the [risk entities](risk-based-alerting.md) it overlaps, rendered as one self-contained JSON document or Markdown report.

```bash
rsigma engine incidents export d0260e6e01b47fcfd9fa8d6d1569ff66 --bundle-format markdown -o incident.md
```

Because the join happens at read time against the currently loaded rule set, each rule in a bundle also reports how its key resolved: `unique`, `ambiguous` when several loaded rules carry that key with differing documentation, or `missing` when the rule set changed while the incident was open. A rule the bundle could not document is reported with that status instead of being dropped.

A bundle is only served once the incident has cleared `group_wait` and been reported at least once, since until then its contents can still change. The snapshot routes report that as `bundle_ready`, and the bundle route returns `409` before it.

See [`engine incidents export`](../cli/engine/incidents-export.md) and [HTTP API: incident bundles](../reference/http-api-state.md#get-apiv1incidentsidbundle).

### Metrics

- `rsigma_incidents_open`: open incidents currently tracked.
- `rsigma_incidents_emitted_total{trigger}`: incident emissions by trigger.
- `rsigma_incident_results_total`: total incident records emitted.
- `rsigma_incident_overmerge_total{guard}`: entity-graph guard hits (`stop_value`/`cardinality_ceiling`).

## Retractions and resumes

{{ added "0.30.0" }}

An absence correlation can withdraw an alert it fired. A late negated hit produces a result with `absence.status: retracted` inside the retraction window (`--absence-retract`, or `rsigma.absence_retract` per correlation), and a tenant whose input resumes after a stall produces one with `absence.status: resumed` (see [Correlations](correlations.md)). Each carries the absence key of the alert it withdraws: the tenant, the ruleset, the rule identity, the group key, `window_start`, and `deadline`.

Such a result resolves what it withdraws before it goes through scope:

- **Dedup.** When an active alert is backed by that absence key, the key is removed from the alert. Once no absence key backs it, the alert is evicted and its `resolved` record is emitted at once with `dedup_resolved_by` set to `retraction` or `resume`, instead of waiting for `resolve_timeout`. An alert keeps at most 256 absence keys; once it drops one to stay within that bound, retractions no longer resolve it and it resolves on `resolve_timeout`.
- **Grouping.** Each open incident that holds the contribution loses it: `result_count`, `rule_counts`, and the level counts shrink, `max_level` is recomputed, the stored reference or result is withdrawn, and `retracted_count` goes up. The incident is reported again on the usual `group_interval` schedule. An incident left with no results resolves at once with state `resolved` and trigger `retracted`; one that still holds other results resolves on its timeout. An incident tracks at most 256 absence contributions, and older ones stay counted.

The resolving result then goes through scope (an out-of-scope result passes through), inhibition as a target only (it never becomes an inhibition source), and silencing. It is never folded by dedup or added to an incident, `strip_event` applies to it, and it reaches the sinks. A `stalled` result is an ordinary result: it dedups, groups, and opens an alert that its `resumed` result later resolves.

The `correlation.absence.status` selector routes or mutes these results in silences, inhibition rules, fingerprints, and group keys.

## See also

- [Verdict-Driven Corpora](verdict-to-corpus.md) for capturing admitted `group_by` detections after a disposition.
- [CLI reference: `engine daemon`](../cli/engine/daemon.md) for `--alert-pipeline` and state flags.
- [Enrichers](enrichers.md) for the stage that runs immediately before this one (or before risk).
- [Risk-Based Alerting](risk-based-alerting.md) for the optional stage between enrichment and the alert pipeline.
- [Webhooks](webhooks.md) for templated detection delivery (incidents are not sent to webhook sinks).
- [Prometheus metrics reference](../reference/metrics.md) for the full alert-pipeline metric set.
- [HTTP API reference](../reference/http-api.md) for `/api/v1/silences`, `/api/v1/incidents`, and incident bundles.
