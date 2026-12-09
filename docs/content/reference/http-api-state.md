---
description: "RSigma daemon HTTP API for detection state: counters, correlation windows, incidents, risk, silences, audit trail, and analyst dispositions."
sandbox: daemon
---

# HTTP API: Detection State

The daemon's read and control endpoints for detection state: counters, correlation windows, incidents, risk, silences, the audit trail, and analyst dispositions. The [HTTP API](http-api.md#endpoint-summary) page lists every route with its permission; [authentication](http-api.md#authentication) applies to all of them.

With tenancy enabled, these reads are scoped to the token's tenant, `?tenant=` only narrows, a foreign incident id is `404`, and a tenant token gets `403` on the operator-only routes (`/api/v1/status`, `/metrics`). See [Tenancy scoping](http-api.md#tenancy-scoping). {{ added "0.28.0" }}

## Status and counters

### `GET /api/v1/status`

Snapshot of engine counters plus uptime. The `rulesets` array is present only when the daemon runs named rulesets. The `dynamic_sources` block is present only when a pipeline declares sources. {{ added "0.28.0" }}

```bash
curl -sS http://127.0.0.1:9090/api/v1/status
```

```json
{
  "status": "running",
  "detection_rules": 1,
  "correlation_rules": 0,
  "correlation_state_entries": 0,
  "events_processed": 2,
  "detection_matches": 1,
  "correlation_matches": 0,
  "uptime_seconds": 19.07,
  "rulesets": [
    { "name": "linux_edge", "detection_rules": 4, "correlation_rules": 1, "when_schemas": [] }
  ],
  "dynamic_sources": {
    "total": 2,
    "resolves_total": 4,
    "errors_total": 0,
    "cache_hits": 0
  }
}
```

The same counters are exposed in Prometheus form on `/metrics`. Use `/api/v1/status` for a quick one-shot snapshot; use `/metrics` for monitoring. For a formatted view from the command line, [`rsigma engine status`](../cli/engine/status.md) fetches this endpoint and renders it as a table (or `json`/`ndjson`/`csv`/`tsv`).

### `GET /api/v1/correlations`

The compiled correlation list with per-group counts (no window contents). Empty when the engine has no correlation rules.

```bash
curl -sS http://127.0.0.1:9090/api/v1/correlations
```

```json
{
  "correlations": [
    {
      "index": 0,
      "title": "Many Logins",
      "type": "event_count",
      "timespan_secs": 3600,
      "group_by": ["User"],
      "rule_refs": ["login-rule"],
      "threshold": ">= 3",
      "active_groups": 1
    }
  ],
  "count": 1
}
```

### `GET /api/v1/correlations/state`

The live per-group window snapshot, the live counterpart of [`engine eval --dump-correlation-state`](../cli/engine/eval.md). With tenancy, both correlation routes list definitions only from the rulesets the reader may see (the unbound ones and those bound to its tenant), and only the reader's groups; an `all_tenants` token sees every ruleset. {{ added "0.29.0" }} Each group reports the current aggregate (`got`) against the `threshold`, whether the condition is currently `met`, the window `entries`, `earliest`/`latest` timestamps, `seconds_to_eviction`, the `last_alert` and `suppression_remaining` (when applicable), and the raw `window` state. Filter with `?id=` (correlation id, name, or title) and `?group=` (substring of the rendered `field=value` key).

```bash
curl -sS 'http://127.0.0.1:9090/api/v1/correlations/state?group=admin'
```

```json
{
  "correlations": [ { "index": 0, "title": "Many Logins", "type": "event_count", "threshold": ">= 3", "active_groups": 1, "...": "..." } ],
  "groups": [
    {
      "correlation_index": 0,
      "correlation_title": "Many Logins",
      "type": "event_count",
      "group_key": [ { "field": "User", "value": "admin" } ],
      "group_key_display": "User=admin",
      "got": 2.0,
      "threshold": ">= 3",
      "met": false,
      "entries": 2,
      "timespan_secs": 3600,
      "seconds_to_eviction": 3590,
      "window": { "EventCount": { "timestamps": [1767225600, 1767225610] } }
    }
  ],
  "count": 1
}
```

### `GET /api/v1/incidents`

Open incidents from the alert-pipeline grouping stage (present when `--alert-pipeline` configures a `group` block). Each entry has the same shape as an emitted `IncidentResult`, with `state: open` and `trigger: snapshot`.

```bash
curl -sS http://127.0.0.1:9090/api/v1/incidents
```

```json
{
  "incidents": [
    {
      "incident_id": "d0260e6e01b47fcfd9fa8d6d1569ff66",
      "state": "open",
      "trigger": "snapshot",
      "first_seen": 1719412800,
      "last_seen": 1719412860,
      "max_level": "high",
      "result_count": 1,
      "rule_counts": {"5c7f3e8a-2b41-4d0e-9a6c-1f2e3d4c5b6a": 1},
      "group_by": {"rule": "5c7f3e8a-2b41-4d0e-9a6c-1f2e3d4c5b6a", "event.Computer": "srv-db01"},
      "refs": [{"rule": "5c7f3e8a-2b41-4d0e-9a6c-1f2e3d4c5b6a", "level": "high"}],
      "sample_mode": "refs",
      "bundle_ready": true
    }
  ],
  "count": 1
}
```

The `include` mode configured on the `group` block decides whether each incident carries lightweight `refs` or full `results`. See the [Alert Pipeline](../guide/alert-pipeline.md) guide.

Two fields appear only on snapshots, never on emitted incidents:

- `sample_mode` reports which sample kinds the incident actually retained: `refs`, `results`, `mixed`, or `none`. Samples are retained when a result is absorbed but reported under the mode configured at read time, so changing `include` while an incident is open leaves both kinds behind. `mixed` says so instead of hiding one of them.
- `bundle_ready` is `false` while the incident is still inside `group_wait` and has not been reported yet. Its contents can still change, so the bundle route withholds it until this is `true`.

### `GET /api/v1/incidents/{id}`

One open incident, in the same shape as a list entry. Returns `404` when the id is unknown, which includes an incident that has already resolved and been evicted, and `503` when the alert pipeline has no `group` block.

```bash
curl -sS http://127.0.0.1:9090/api/v1/incidents/d0260e6e01b47fcfd9fa8d6d1569ff66
```

### `GET /api/v1/incidents/{id}/bundle`

A self-contained incident report: the incident joined to the [ADS](../guide/detection-strategy.md) documentation of every rule that contributed and the risk entities it overlaps. Requires `incident-bundles:read`, which is deliberately separate from `incidents:read` because a bundle hands out more than the incident list does.

| Parameter | Values | Default | Description |
|---|---|---|---|
| `format` | `json`, `markdown` (`md`) | `json` | The rendering. JSON is served as `application/json`, Markdown as `text/markdown; charset=utf-8`. |

```bash
curl -sS http://127.0.0.1:9090/api/v1/incidents/d0260e6e01b47fcfd9fa8d6d1569ff66/bundle
curl -sS 'http://127.0.0.1:9090/api/v1/incidents/d0260e6e01b47fcfd9fa8d6d1569ff66/bundle?format=markdown'
```

```json
{
  "schema_version": 1,
  "generated_at": "2026-07-26T12:00:00Z",
  "sources": {"rules": true, "risk": true},
  "incident": { "incident_id": "d0260e6e01b47fcfd9fa8d6d1569ff66", "...": "as above" },
  "rules": [
    {
      "key": "5c7f3e8a-2b41-4d0e-9a6c-1f2e3d4c5b6a",
      "count": 1,
      "resolution": "unique",
      "documents": [
        {
          "identity": {"kind": "detection", "id": "5c7f3e8a-2b41-4d0e-9a6c-1f2e3d4c5b6a", "title": "Shadow copy deletion with vssadmin"},
          "level": "high",
          "tags": ["attack.impact", "attack.t1490"],
          "ads": {"sections": [{"id": "goal", "required": true, "present": true, "carrier": "description", "content": "Detects vssadmin deleting volume shadow copies, a common step before ransomware encryption."}]}
        }
      ]
    }
  ],
  "risk": [
    {"matched_on": "risk_object", "entity_type": "user", "entity_value": "alice", "score": 120, "...": "as GET /api/v1/risk"}
  ]
}
```

An incident records only a rule *key* per contributing result: the rule id, or the title for a rule without one. `resolution` reports how that key resolved against the currently loaded rule set:

- `unique`: exactly one rule carries the key, and `documents` has one entry.
- `ambiguous`: several loaded rules carry it with differing documentation, and every one is listed. A routed rule set compiles the same rule once per pipeline-set, so this appears when a pipeline rewrites a rule's documentation for one schema but not another.
- `missing`: no loaded rule carries the key, and `documents` is empty. Expected when the rule set changed while the incident was open.

With [named rulesets](../guide/rulesets.md), a key resolves only against the rulesets that evaluate the incident's tenant: the unbound ones and those bound to that tenant. A tenant's bundle never shows another tenant's overlaid copy of a shared rule, whoever reads it. {{ added "0.29.0" }}

The Markdown rendering writes every value from the incident and its rules (identifiers, grouping selectors and values, entities, rule keys, titles, tags, ADS text, and risk entities) as literal text. A character is escaped only where it could start or close Markdown. Line breaks inside a value become spaces, `<` and backticks are always escaped, `&` before an entity name, and other punctuation only where it could open emphasis, a link, an image, an autolink, a heading, a list item, a table, math, or another GitHub Flavored Markdown extension; brackets that could form a link become character references, and code spans use a fence longer than any backtick run in the value. Ordinary identifiers, paths, hashes, dotted field names, and timestamps are written unchanged, so `process_creation`, `match.CommandLine`, and `C:\Windows\System32\cmd.exe` read as they are. A value from an event therefore cannot add structure, links, or HTML to the report. {{ added "0.29.0" }} Escaping takes time linear in a value's length, each value from the incident or a risk entity (identifiers, grouping selectors and values, entities, rule keys, and risk entity types and values) longer than 4 KiB is cut at a character boundary and ends in `…(truncated)`, and the report is rendered off the threads that serve other requests, so a large or crafted event value cannot stall the daemon. Rule documentation (titles, tags, and ADS sections) comes from the loaded rules and is written in full. The JSON rendering carries every value in full. {{ added "0.29.0" }}

Risk entities join on the entity type as well as its value, so the user `alice` is never tied to the host `alice`. `matched_on` says which evidence produced the join: `risk_object` when a retained result named the entity in its `risk.objects` enrichment, and `group_key` when the incident retained only references and the join came from its own grouping key. `sources.risk` is `false` when no risk accumulator is configured, which is not the same as an incident with no risk overlap.

The route returns:

| Status | Meaning |
|---|---|
| `400` | Unknown `format`. |
| `404` | Unknown incident id, or one that has already resolved and been evicted. |
| `409` | The incident is still inside `group_wait`, so its contents can still change. |
| `503` | The alert pipeline has no `group` block, so the daemon tracks no incidents. |

The CLI wraps this route: see [`rsigma engine incidents export`](../cli/engine/incidents-export.md).

### `GET /api/v1/risk`

Open entities tracked by the risk accumulator (present when `--risk` configures an `incident` block). Each entry reports the entity, its accumulated window score, the distinct ATT&CK tactic count, the distinct contributing-source count, the retained contribution count, the window bounds, and the last-fired timestamp (when the entity has fired). Empty when no risk accumulator is configured.

```bash
curl -sS http://127.0.0.1:9090/api/v1/risk
```

```json
{
  "entities": [
    {
      "entity_type": "user",
      "entity_value": "alice",
      "score": 120,
      "tactic_count": 2,
      "source_count": 2,
      "result_count": 2,
      "window_start": 1719412800,
      "window_end": 1719412860,
      "last_fired": 1719412860
    }
  ],
  "count": 1
}
```

See the [Risk-Based Alerting](../guide/risk-based-alerting.md) guide.

### `GET /api/v1/silences`

List operator silences (static config silences and API-created ones) with their derived state.

```bash
curl -sS http://127.0.0.1:9090/api/v1/silences
```

```json
{
  "silences": [
    {
      "id": "0b6c...",
      "matchers": [{"selector": "match.CommandLine", "op": "=~", "value": "malware.*"}],
      "created_by": "ops",
      "comment": "test maintenance",
      "origin": "api",
      "state": "active"
    }
  ],
  "count": 1
}
```

### `POST /api/v1/silences`

Create a silence. The body is a JSON object with `matchers` (required; each `{selector, op, value}` where `op` is `=`, `!=`, `=~`, or `!~`), optional `id`, `starts_at` and `ends_at` (RFC 3339), `created_by`, and `comment`. Returns `201` with the assigned `id`. {{ added "0.28.0" }} An `id` that a silence visible to the caller already uses returns `409`. With tenancy enabled, ids are unique per tenant, so a tenant can reuse an id that another tenant has and never learns that it exists. A missing matcher list or a bad regex returns `400`. Once the dynamic-silence cap (`max_silences`, default 1000) is reached it returns `429`; delete silences or raise the cap. With `daemon.tenancy.quotas.silences` set, a tenant at its quota also gets `429`. {{ added "0.28.0" }}

{{ added "0.27.0" }} The alert pipeline's silence limits also return `400`, with an `error` and a `hint`:

- `ends_at` is required and must be no more than `max_silence_duration` (default `720h`) from now. `max_silence_duration: 0` removes the bound.
- At least one matcher must be `=` with a non-empty value on `rule`, `match.<field>`, or `correlation.group_key.<field>`, unless `allow_broad_silences: true` is set. `rule =~ .*`, `rule != x`, or `level = high` alone is refused.

Without an alert pipeline (`--alert-pipeline`), the endpoint returns `409`, because no stage would apply the silence.

Size limits are checked before any regex is compiled. A body over 64 KiB returns `413`. These return `400` with an `error` naming the field: {{ added "0.29.0" }}

- more than 32 matchers;
- a `selector` over 256 bytes or a `value` over 1024 bytes;
- an `id` or `created_by` over 256 bytes, or a `comment` over 4096 bytes;
- a regex whose compiled form exceeds 64 KiB, or a `value` that is not a regex on its own (such as `x)|(.*`, which would otherwise escape the full-match anchors).

The regexes of all API silences may hold 64 MiB together, each counting its compiled size plus a 64 KiB search cache. A silence that would pass that returns `429`; delete silences or use `=` matchers. {{ added "0.29.0" }} With tenancy, one tenant's silences may hold 8 MiB of it and all tenants' silences together 48 MiB, keeping 16 MiB for untenanted (operator) silences, which may use the whole 64 MiB; the `429` error names the budget a silence would pass. A regex runs only against values of at most 4096 bytes, and a longer value never mutes. Silences restored from the state database go through the same checks; one that fails is left out, logged, and counted in `rsigma_alert_pipeline_restore_skipped_total{kind="silence",reason="over_limit"}`, as is one over `max_silences` or the tenant's silence quota. {{ added "0.29.0" }}

This example uses `jq` to end the silence two hours from now:

```bash
jq -n '{matchers: [{selector: "rule", op: "=", value: "noisy-rule"}], ends_at: (now + 7200 | todate), comment: "muted"}' |
  curl -sS -X POST http://127.0.0.1:9090/api/v1/silences -d @-
```

```json
{ "status": "created", "id": "0b6c..." }
```

### `DELETE /api/v1/silences/{id}`

Remove a silence by id. Returns `200` when removed, `404` when no such silence exists. {{ added "0.28.0" }} With tenancy enabled, a tenant token removes only its own silence. An `all_tenants` token may name the tenant with `?tenant=<id>`; without it, an id that several tenants use returns `409` and nothing is removed.

```bash
curl -sS -X DELETE http://127.0.0.1:9090/api/v1/silences/0b6c...
```

## Maintenance windows

{{ added "0.30.0" }}

Maintenance windows suppress correlation alerts during planned work. Static windows come from the [maintenance file](configuration.md#maintenance-file) (`--maintenance`); API windows are created here, persist in the correlation snapshot (and so in `--state-db`), and survive reloads, which replace only the static windows. The routes need `maintenance:read` and `maintenance:write` when API authentication is enabled; the built-in `operator` role has both. Creates and deletes are recorded in the [audit trail](#audit-trail). See [Correlation Rules](../guide/correlations.md#late-and-delayed-events) for what a window does to each correlation type.

### `GET /api/v1/maintenance`

List static and API windows. With tenancy enabled, a tenant token sees its tenant's windows and the windows that apply to every tenant; an `all_tenants` token sees every window and can narrow the list with `?tenant=<id>`.

```bash
curl -sS http://127.0.0.1:9090/api/v1/maintenance
```

```json
{
  "windows": [
    {
      "id": "db-01-patching",
      "rules": ["Host stopped sending heartbeats"],
      "group": [["host.id", "db-01"]],
      "starts_at": 1797040800,
      "ends_at": 1797048000,
      "comment": "monthly patching",
      "created_by": "ops",
      "origin": "static"
    },
    {
      "id": "sunday-reindex",
      "tenant": "acme",
      "rules": ["search-heartbeat-missing"],
      "starts_at": 1796551200,
      "ends_at": 1798934400,
      "schedule": { "cron": "0 1 * * SUN", "duration_secs": 10800, "timezone": "Europe/Berlin" },
      "created_by": "rsigma-mcp",
      "origin": "api"
    }
  ],
  "count": 2
}
```

The response shape differs from the request body: `starts_at` and `ends_at` are Unix seconds, `group` is an array of `[field, value]` pairs, a schedule reports `duration_secs`, and `origin` is `static` or `api`. Fields that are unset are left out. A recurring window's `starts_at` and `ends_at` bound its series.

### `POST /api/v1/maintenance`

Create an API window. The body is a JSON object; unknown fields are rejected.

| Field | Description |
|---|---|
| `id` | Optional, at most 256 bytes. Defaults to `api-<nanoseconds>`. |
| `tenant` | Tenant the window applies to (see below). |
| `rules` | Correlation ids, names, or titles, at most 32. |
| `group` | Object of group-by field to exact value, at most 32 pairs. |
| `starts_at` | RFC 3339. Defaults to the time of the request. |
| `ends_at` | RFC 3339. Required; at most `max_maintenance_duration` after the time of the request. |
| `schedule` | Optional `{cron, duration, timezone}`: a cron expression, a duration string such as `3h` (at most `max_maintenance_duration`), and an IANA time zone (default UTC). `starts_at` and `ends_at` then bound the series. |
| `comment` | Free text, at most 4096 bytes. |
| `created_by` | At most 256 bytes. |

At least one of `rules` and `group` must be set. A window matches a correlation when one of its `rules` names it and every `group` pair is in the alert's group key; an empty `rules` matches every correlation and an empty `group` every group.

This example uses `jq` to end the window two hours from now:

```bash
jq -n '{id: "db-02-reboot", rules: ["Host stopped sending heartbeats"], group: {"host.id": "db-02"}, ends_at: (now + 7200 | todate), comment: "kernel update"}' |
  curl -sS -X POST http://127.0.0.1:9090/api/v1/maintenance -d @-
```

```json
{ "status": "created", "id": "db-02-reboot" }
```

With tenancy enabled, ids are unique per tenant across static and API windows, so tenants can reuse each other's ids. A tenant token creates windows in its own tenant, and a `tenant` naming another one returns `403`. An `all_tenants` token must send `tenant`, or the request returns `400`. With tenancy off, `tenant` is ignored.

| Status | Meaning |
|---|---|
| `201` | Created. The body carries the window's `id`. |
| `400` | Malformed JSON, an unknown field, a missing or unparsable `ends_at`, `ends_at` not after `starts_at`, a field over its size limit, no `rules` and no `group`, a bad cron expression or time zone, or a bound exceeded. |
| `409` | No correlation rule of any type is loaded, so the window would have no effect, or a window with the same `id` already exists for the tenant. |
| `413` | The body is over 64 KiB. |
| `429` | The daemon holds `max_maintenance_windows` API windows, or the tenant holds `daemon.tenancy.quotas.maintenance`. |

The `400`, `409`, `413`, and `429` responses from the window checks are JSON with an `error` string, and some with a `hint`. An `ends_at` or schedule `duration` past `max_maintenance_duration` (default `720h`) returns:

```json
{ "error": "ends_at is more than 2592000 seconds from now", "hint": "raise max_maintenance_duration in the maintenance file" }
```

Setting `max_maintenance_duration: 0` in the maintenance file lifts both bounds. The other errors look like these:

```json
{ "error": "no correlation rule is loaded, so a maintenance window has no effect", "hint": "maintenance windows apply to correlation rules" }
{ "error": "a maintenance window with id 'db-02-reboot' already exists" }
{ "error": "maintenance window limit reached (1000)", "hint": "raise max_maintenance_windows in the maintenance file" }
{ "error": "this tenant's maintenance quota is reached (100)", "hint": "raise daemon.tenancy.quotas.maintenance" }
```

### `DELETE /api/v1/maintenance/{id}`

Remove an API window in the caller's tenant scope. Returns `200` with `{"status": "deleted", "id": "<id>"}`, or `404` when no API window in scope has the id. Static windows cannot be deleted here, and return `404`; remove them from the maintenance file and reload.

```bash
curl -sS -X DELETE http://127.0.0.1:9090/api/v1/maintenance/db-02-reboot
```

```json
{ "status": "deleted", "id": "db-02-reboot" }
```

With tenancy enabled, a tenant token removes only its own tenant's windows. An `all_tenants` token may name the tenant with `?tenant=<id>`; without it, an id that several tenants use returns `409` and nothing is removed:

```json
{ "error": "several tenants have a maintenance window with id 'db-02-reboot'", "hint": "name one with ?tenant=<id>", "id": "db-02-reboot" }
```

```bash {sandbox="Needs a daemon with daemon.tenancy.enabled"}
curl -sS -X DELETE 'http://127.0.0.1:9090/api/v1/maintenance/db-02-reboot?tenant=acme'
```

## Audit trail

Append-only log of control-plane mutations (silences, dispositions, reload, source cache invalidation, field/schema observer resets). Enabled automatically when the daemon is started with `--state-db`; disable or tune retention with the `daemon.api.audit` config block. Data-plane ingest (`POST /api/v1/events`, OTLP) is never recorded. Each entry stores the HTTP method, matched route pattern, bearer token name (when authentication is enabled), response status, Unix timestamp, and an optional SHA-256 hex digest of the request body. The body itself is never stored. A request whose body exceeds `max_body_bytes` (default 64 KiB), whether declared via `Content-Length` or streamed, is rejected with `413` before the handler runs, and the rejected attempt is itself recorded (with a `null` digest).

Auth denials (`401`/`403`) are tracked separately via `rsigma_api_auth_failures_total`, not in this log.

With tenancy enabled, each entry also stores `tenant`: the token's tenant, or, for an `all_tenants` token, the tenant that its silence create, silence delete, or disposition write affected. A tenant token reads only its tenant's entries, so it also sees writes made on its behalf; an `all_tenants` token can narrow a read with `?tenant=<id>`. {{ added "0.28.0" }} An `all_tenants` write is recorded under its target tenant only when the operator configured that tenant (in a token, `daemon.input.tenant`, `nats_tenants`, or ruleset binding); a write aimed at any other tenant id is recorded with no `tenant`, so only `all_tenants` tokens read it. {{ added "0.29.0" }} Maintenance window creates and deletes are recorded under the window's tenant in the same way. {{ added "0.30.0" }}

### `GET /api/v1/audit`

Paginated read of the audit log, newest first. Query parameters: `limit` (default 100, max 1000), `offset`, `since` and `until` (Unix seconds, inclusive bounds on `ts`). Returns `503` when audit is disabled (no state database). Requires `audit:read` when authentication is enabled.

```bash
curl -sS 'http://127.0.0.1:9090/api/v1/audit?limit=50'
```

```json
{
  "count": 1,
  "entries": [
    {
      "id": 42,
      "ts": 1714500000,
      "method": "POST",
      "endpoint": "/api/v1/silences",
      "token": "op",
      "payload_digest": "a1b2...",
      "status": 201
    }
  ]
}
```

Rows older than `max_age` (default 720h) are deleted on daemon startup and on every state-save interval (default 30s), and `max_entries` (default 10000) is applied then and on every recorded write: when a write takes the table past it, the same transaction shares `max_entries` among principals, where a principal is one token, whatever tenants its writes name (anonymous requests form one principal): each keeps its newest rows up to a common share, the largest at which every principal's rows fit in `max_entries`. A principal with fewer rows than the share keeps them all and passes its unused share on, and the rows left after the even split go to the most recently active principals, so a caller writing far more than `max_entries` evicts only its own rows and the table never holds more than `max_entries`. With more principals than `max_entries`, the `max_entries` most recently active principals keep their newest row each. Rows removed by either rule are counted in `rsigma_audit_evicted_total`, and count-cap evictions are logged as a warning at most once a minute. {{ added "0.29.0" }}

Audited writes are rate limited per token with `daemon.api.audit.rate_limit` (default 600 `requests` per `1m`, with a burst of `requests`; `requests: 0` turns the limit off). A write over the limit is refused with `429` and a `Retry-After` header before its handler runs, counted in `rsigma_audit_rate_limited_total`, and not recorded on its own. Instead, the refusals of one window are recorded as one summary row with `method` and `endpoint` set to `*`, `status` `429`, and a `rejected` count, written when the window ends (or at shutdown). {{ added "0.29.0" }}

```json
{"id": 57, "ts": 1714500060, "method": "*", "endpoint": "*", "token": "a-operator", "tenant": "tenant-a", "status": 429, "rejected": 37}
```

An optional `sink` emits each record as a JSON line. Lines reach the sink through a bounded queue, so a slow sink drops lines (counted in `rsigma_audit_sink_dropped_total`, with a rate-limited warning) instead of holding API requests; the state database still keeps every row. {{ added "0.29.0" }}

## Dispositions

The triage feedback loop. Disabled by default; both routes return `503` unless the daemon was started with `daemon.dispositions.enabled: true`, `--enable-dispositions`, or a configured `daemon.dispositions.source`. See the [Triage Feedback Loop](../guide/triage-feedback.md) guide.

### `POST /api/v1/dispositions`

Ingest one or more analyst dispositions. The body is a single JSON object, a JSON array of objects, or NDJSON. Each object carries `rule_id` (required for `detection` scope, with a title fallback), `verdict` (`true_positive`, `false_positive`, or `benign_true_positive`), an optional `scope` (`detection` default, or `incident` with an `incident_id`), optional `fingerprint`/`incident_id` alert identities, an optional RFC 3339 `timestamp`, and optional `analyst` and `note` (`note` max 2048 bytes). Returns `200` with an ingest summary; a whole-body parse failure returns `400`. A body with more than 1000 records returns `413` and nothing is ingested. {{ added "0.29.0" }} Requires `dispositions:write` when API authentication is enabled. When capture is also enabled, POST additionally requires `capture:write` and the summary may include a `capture` array (`queued`, `exists`, `miss`, `queue_full`). Disposition accounting stays accepted even if corpus spooling misses. There is no API to read the capture ring or the spool. See [Verdict-Driven Corpora](../guide/verdict-to-corpus.md).

```bash
curl -sS -X POST http://127.0.0.1:9090/api/v1/dispositions \
  -d '{"rule_id":"proc-injection","verdict":"false_positive","analyst":"alice"}'
```

```json
{ "accepted": 1, "duplicate": 0, "rejected": 0 }
```

A record is counted as `rejected`, with the reason in `errors`, when: {{ added "0.29.0" }}

- its `rule_id` is not a loaded detection or correlation rule (the rule's id, or its title when it has none). With tenancy enabled, a rule counts only when a ruleset that evaluates the disposition's tenant holds it (an unbound ruleset or one bound to that tenant); a rule that only another tenant's rulesets hold gets the same `rule_id '<id>' is not a loaded rule` error, status, and counts as an unknown one, so a tenant cannot learn which rules other tenants run. {{ added "0.29.0" }}
- `rule_id`, `fingerprint`, `incident_id`, or `analyst` is over 256 bytes;
- its `timestamp` is more than 5 minutes in the future (a timestamp up to 5 minutes ahead is placed at ingest time) or older than the rolling window;
- it would start counting a rule new to its tenant while that tenant already counts `daemon.dispositions.max_rules` (default 10000) rules, or while the store already counts `daemon.dispositions.max_rules_total` (default 100000) rules across all tenants.

Rejections count in `rsigma_disposition_ingest_errors_total` by reason. An incident-scoped record reads only its own incident, so a batch costs the same however many incidents are open.

Redelivery is idempotent: records deduplicate on `(fingerprint or incident_id, verdict, rule_id)`, falling back to `(rule_id, timestamp, analyst)`. With tenancy enabled, the tenant is part of the key and each tenant keeps its own bounded set of ids. {{ added "0.28.0" }} The `rule_id` is part of the identity key so an incident-scoped fan-out does not collapse per-rule records. An `incident`-scoped record with no `rule_id` resolves to the incident's contributing rules through the live incident map; an unknown incident is reported in the summary's `errors` and counted as `rejected`.

### `GET /api/v1/dispositions`

The per-rule false-positive ratio view: the active `window_seconds`, `numerator`, and `min_sample`, plus a `rules` array (each with `rule_id`, the verdict counts, `total`, and `fp_ratio`, which is `null` until the rule reaches `min_sample`). This document deserializes directly as the `rule scorecard --triage` input. Requires `dispositions:read` when API authentication is enabled.

```bash
curl -sS http://127.0.0.1:9090/api/v1/dispositions
```

```json
{
  "window_seconds": 2592000,
  "numerator": "fp_only",
  "min_sample": 5,
  "rules": [
    { "rule_id": "proc-injection", "tenant_id": null, "true_positives": 8, "false_positives": 1, "benign_true_positives": 0, "total": 9, "fp_ratio": 0.111 }
  ]
}
```

### `GET /api/v1/rules`

Returns rule counts and the configured rules path. Useful for quickly confirming a reload picked up the expected number of rules.

```bash
curl -sS http://127.0.0.1:9090/api/v1/rules
```

```json
{
  "detection_rules": 22,
  "correlation_rules": 2,
  "rules_path": "/etc/rsigma/rules"
}
```

In ruleset mode the response carries a `rulesets` array and omits `rules_path`:

```json
{
  "detection_rules": 4,
  "correlation_rules": 1,
  "rulesets": [
    { "name": "linux_edge", "detection_rules": 4, "correlation_rules": 1, "when_schemas": [] }
  ]
}
```
{{ added "0.28.0" }}

## See also

- [HTTP API](http-api.md) for the endpoint summary, authentication, and the per-route permissions.
- [Streaming Detection](../guide/streaming-detection.md) for the daemon overview.
- [Alert Pipeline](../guide/alert-pipeline.md) for incidents and silences.
- [Risk-Based Alerting](../guide/risk-based-alerting.md) for the risk accumulator.
- [Triage Feedback Loop](../guide/triage-feedback.md) for dispositions.
