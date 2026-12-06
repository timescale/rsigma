---
description: "Set up risk-based alerting in RSigma: score Sigma detections per entity, accumulate risk over a sliding window, and raise incidents past a threshold."
---

# Risk-Based Alerting

{{ added "0.18.0" }}

Risk-based alerting (RBA) shifts the unit of alerting from the individual detection to the **entity** a detection touches. Instead of paging on every firing, the daemon annotates each firing with a risk score and one or more risk objects (entities such as a user, host, or source IP), accumulates that risk per entity over a sliding window, and raises a single high-fidelity incident only when an entity's accumulated risk crosses a threshold. This is the model Splunk RBA and Entity Risk Scoring popularized: many low-signal detections become one well-evidenced incident on the entity they implicate.

It is an optional, post-engine layer. It runs in the daemon sink path after enrichment and before the alert pipeline, so the evaluation hot path is untouched, and it is off unless you pass `--risk <path>` (or set `daemon.risk` in the config). Enabling annotation alone (no `incident:` block) is valid: every firing is scored and tagged with its entities, and you can route or accumulate that downstream.

## Where it runs

```
sources -> engine -> enrichment -> risk -> alert pipeline -> sinks
```

Risk runs before the alert pipeline deliberately. Risk must accrue on **every** firing, including duplicates, which is the opposite of dedup's intent; and the alert pipeline's silencing and inhibition stages drop results outright. Placing risk first means an entity's risk reflects everything that fired, even results that are about to be folded, silenced, or inhibited. The rare `RiskIncidentResult` bypasses the alert pipeline and flows straight to the sinks.

## Stage one: annotation

Every in-scope firing is assigned an integer **risk score** and a list of **risk objects**.

### Score sourcing

The score is resolved by a fixed precedence, so you can reason about it without reading code:

1. An explicit per-rule score: the `rsigma.risk_score` custom attribute (settable in a processing pipeline with `SetCustomAttribute`). A number or a numeric string wins outright.
2. A `tag_scores` map, scoring by tag. Keys are an exact tag or a `prefix.*` wildcard such as `attack.*`. When more than one entry matches, `tag_reducer` combines them (`sum`, the default, or `max`).
3. A `level_scores` map, mapping the severity (`informational`, `low`, `medium`, `high`, or `critical`) to a number.
4. `default_score` for everything else.

### Risk objects

Each risk object is a `{type, value}` pair extracted with the shared field-selector namespace (the same one the alert pipeline uses): `rule`, `level`, `event.<path>`, `match.<field>`, `enrichment.<path>`, and `correlation.group_key.<field>`. A selector that resolves to nothing contributes no object, so there are no phantom entities, and one firing can raise risk on several entities at once. Enrichers (for example a directory lookup that adds `enrichment.user`) can supply entity context the raw event lacks. An `enrichment.<path>` selector whose enricher was skipped or shed for the firing contributes no object either, and counts in `rsigma_alert_identity_incomplete_total{stage="risk"}` (see [Alert and incident identity](alert-pipeline.md#alert-and-incident-identity)). {{ added "0.29.0" }}

`event.<path>` selectors require the event to be retained (`--include-event` or per-rule `rsigma.include_event`). Set `strip_event: true` to retain the event for extraction and then drop raw event payloads before delivery.

The score and objects are injected into `header.enrichments` under the reserved `risk.score` and `risk.objects` keys; a collision with a user enricher logs a debug line and the layer wins. With `emit_risk_events: true`, the layer also emits one compact risk event per `(detection, risk object)` pair, disambiguated on the wire by a `risk_event` key and optionally routed to a dedicated NATS subject for external risk consumers.

## Stage two: the risk-incident layer

When an `incident:` block is configured, a per-entity sliding-window accumulator keyed by `(entity_type, entity_value)` sums risk over the window and tracks two modifiers: the **distinct ATT&CK tactic count** (read from each firing's `attack.<tactic>` tags; only known tactic short names count, with hyphen and underscore spellings normalized; technique tags like `attack.t1059` do not) and the **distinct contributing-source count** (distinct rule identities). A `RiskIncidentResult` fires when an entity crosses `score_threshold` (the window risk sum) or `tactic_count_threshold` (distinct tactics over the window), subject to a per-entity `cooldown` so one entity does not re-fire on every subsequent event. At least one of the two thresholds is required.

The incident is one flat NDJSON object disambiguated by a `risk_incident_id` (UUIDv4). It carries the entity, the window score, the contributing tactics and sources, the window bounds, the `trigger` (`score` or `tactic_count`, or `retracted` as described in [Retractions](#retractions)), and the top contributing detections (`include: refs` for lightweight references, the default, or `include: results` for full event-stripped results), bounded by the caps. It is delivered through the same sink path as the alert pipeline's incidents, optionally to a dedicated NATS subject.

The window score and the tactic, source, and result counts are exact over the window, for any window length: a contribution stops counting on the second it passes the window edge. Each entity keeps its risk sum and contribution count per second that had contributions, and the newest contribution time of each tactic and source, so its state holds at most one small entry per second of the window with contributions. {{ added "0.29.0" }}

Three caps bound memory:

- `max_open_entities` (default `100000`): at the cap, a new entity reclaims the tracked entity with the lowest window score, then the fewest distinct tactics, then the least recently seen. Entities at or above `score_threshold` or `tactic_count_threshold` are reclaimed only when every tracked entity is, so a flood of new low-risk entities cannot push out an entity that is about to fire or has fired. Each reclaim counts in `rsigma_risk_evictions_total{reason="cap"}`, and the daemon logs a rate-limited warning with the count. {{ added "0.29.0" }}
- `max_sources_per_entity` (default `1000`): distinct sources listed per incident. `source_count` is always the true total.
- `max_results_per_incident` (default `1000`): sample contributions kept per entity and embedded per incident as refs or results. Past the cap the lowest-score older sample is dropped (the oldest on ties), and the newest is always kept so the incident shows the firing that triggered it. Dropping a sample does not change the window score or counts, so `result_count` can be larger than the number of embedded refs or results. {{ added "0.29.0" }}

With tenancy, `daemon.tenancy.quotas.risk_entities` caps each tenant the same way: at a tenant's quota, its own lowest-ranked entity is reclaimed. `max_open_entities` must be at least `1`, `window` at least `1s`, and `tactic_count_threshold` between `1` and `14` (the number of ATT&CK tactics); other values reject the config. {{ added "0.29.0" }}

Entities whose whole window has aged out are dropped on a one-second tick and count as `reason="aged"`. A reload that lowers a cap or changes a threshold re-ranks the entities and reclaims down to the new caps at once.

### Retractions

{{ added "unreleased" }}

An absence correlation can withdraw an alert it fired: a late negated hit produces a result with `absence.status: retracted` inside the retraction window (`--absence-retract`, or `rsigma.absence_retract` per correlation), and a tenant whose input resumes after a stall produces one with `absence.status: resumed` (see [Correlations](correlations.md)). Results with an absence status (`retracted`, `stalled`, or `resumed`) never add risk and are not annotated; they pass through to the alert pipeline.

A fired absence alert is scored like any firing, and the accumulator keeps a ledger from the alert's absence key to the contributions it made. A `retracted` or `resumed` result with the same key subtracts them from each entity: the window score and contribution count go down and the matching sample is dropped. The entity's tactics and sources are recomputed when it still holds every sample of its window; when `max_results_per_incident` already dropped samples, they keep counting until they age out. Each subtracted contribution counts in `rsigma_risk_retractions_total` and, with `emit_risk_events`, produces a risk event with the negated `risk_score` and `retracted: true`. The ledger is pruned as its contributions leave the window.

When the subtraction takes an entity that has fired back under every threshold, the layer emits its incident again with `trigger: retracted` and the reduced score, and clears its `cooldown`, so the entity can cross again at once. This incident maps to an OCSF `Close` finding with status `Resolved` (see [OCSF Findings](ocsf-findings.md#absence-retractions-and-stalls)).

Without an `incident:` block there is no ledger. With `emit_risk_events` on, a `retracted` result then resolves the score and risk objects again from the retraction, which carries the fired alert's rule, level, tags, and group key, and emits the negated risk events.

## Configuration

```yaml
# Restrict which results the layer acts on (optional). Out-of-scope results
# pass through untouched.
scope:
  levels: [low, medium, high, critical]

# Retain the event for selector resolution, then drop raw payloads before delivery.
strip_event: false

# Score sourcing (precedence: attribute, tag_scores, level_scores, default).
# Omitting default_score leaves it at 0.
score:
  # attribute: rsigma.risk_score   # custom-attribute key (this is the default)
  tag_scores:
    "attack.*": 10
    crown-jewel: 50
  tag_reducer: sum                 # sum (default) or max
  level_scores:
    high: 40
    critical: 80
  default_score: 1

# Risk objects (at least one required).
objects:
  - type: user
    selector: enrichment.user
  - type: src_ip
    selector: match.SourceIp

# Emit a compact risk event per (detection, risk object) pair (optional).
emit_risk_events: false
# nats_subject: risk.events        # dedicated subject for risk events

# Per-entity risk-incident accumulator (optional; omit for annotation only).
incident:
  window: 24h
  score_threshold: 100             # set at least one of these two
  tactic_count_threshold: 3
  cooldown: 1h
  include: refs                    # refs (default) or results
  # nats_subject: risk.incidents   # dedicated subject for incidents
  caps:
    max_open_entities: 100000
    max_sources_per_entity: 1000
    max_results_per_incident: 1000
```

Point the daemon at it with `--risk /etc/rsigma/risk.yml` or `daemon.risk: /etc/rsigma/risk.yml`. The config hot-reloads on `SIGHUP`, file-watcher changes, and `POST /api/v1/reload`; a failed reload keeps the previous config active, and in-flight accumulators survive the swap. Like the alert pipeline config, the file rejects unknown keys at every level, so a misspelled key fails at load with an error naming it. {{ added "0.28.0" }} The `nats_subject` overrides follow the [alert pipeline's subject rules](alert-pipeline.md): literal subjects that do not overlap the daemon's input on a shared NATS server. A project config file cannot set `daemon.risk`. {{ added "0.29.0" }}

## Persistence

When `--state-db` is set, a versioned risk snapshot is saved to the SQLite store in its own `rsigma_risk_state` table on the periodic and shutdown hooks beside the correlation and alert-pipeline snapshots, and restored on boot with window-aware pruning (contributions already past the window are dropped, entities left empty are skipped). `--clear-state` skips the restore and `--keep-state` forces it, matching the other state domains; a snapshot written by a newer release starts fresh with a warning.

The snapshot holds each entity's per-second window aggregates as well as its samples, so the score and counts after a restart match those before it. A snapshot from an earlier release holds only the samples, and the restored aggregates are rebuilt from them. A restore that would exceed `max_open_entities` or a tenant's quota keeps the highest-ranked entities, in the same order the caps use. {{ added "0.29.0" }} The snapshot also holds the [retraction](#retractions) ledger, so a retraction after a restart still subtracts what its alert added. {{ added "unreleased" }}

Restore reads the snapshot entity by entity. {{ added "0.29.0" }} An entity that does not parse is logged, counted in `rsigma_state_restore_skipped_total{kind="risk_entity"}`, and left out; the entities beside it still restore, and a batch run continues. Within an entity, a sample contribution that does not parse is left out the same way and counted with `kind="risk_sample"`, while the entity's window aggregates still restore. With `include: results`, a retained result keeps at most 160 levels of nesting and stores anything deeper as JSON text, so every snapshot the daemon writes reads back.

## Observability

The open entities, each with its current window score, distinct tactic count, source count, and window bounds, are readable at `GET /api/v1/risk` when an `incident:` block is configured (annotation-only configs return an empty list). The layer exposes these Prometheus metrics: `rsigma_risk_annotations_total{action}`, `rsigma_risk_annotation_score`, `rsigma_risk_objects_total`, `rsigma_risk_entities_open`, `rsigma_risk_state_entries` (samples kept across all entities), `rsigma_risk_evictions_total{reason}` (`aged` or `cap`), `rsigma_risk_incidents_emitted_total{trigger}`, `rsigma_risk_incident_results_total`, and `rsigma_risk_layer_duration_seconds`. `rsigma_risk_retractions_total` counts contributions subtracted by retractions and resumes. {{ added "unreleased" }}

## Relationship to the alert pipeline

The risk layer and the [alert pipeline](alert-pipeline.md) are siblings built on the same post-engine plumbing: the same field-selector namespace, the same scope filter, the same incident delivery path, and the same SQLite snapshot store under a separate table. Where the alert pipeline collapses noisy duplicates into incidents, the risk layer accumulates the risk those firings represent onto the entities they touch. They compose: when both run, the order is enrichment, risk, alert pipeline, sinks.

## See also

- [CLI reference: `engine daemon`](../cli/engine/daemon.md) for `--risk` and state flags.
- [Enrichers](enrichers.md) for the stage that runs immediately before risk.
- [Alert Pipeline](alert-pipeline.md) for the stage that runs after risk.
- [Prometheus metrics reference](../reference/metrics.md) for the full risk metric set.
- [HTTP API reference](../reference/http-api.md) for `GET /api/v1/risk`.
