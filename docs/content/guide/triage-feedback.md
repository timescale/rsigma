---
description: "Capture analyst verdicts on Sigma alerts and compute a live per-rule false-positive ratio with RSigma's triage feedback loop, the key SOC quality metric."
sandbox: daemon
---

# Triage Feedback Loop

{{ added "0.18.0" }}

The triage feedback loop captures an analyst's verdict on the alerts a ruleset produces and turns the stream of verdicts into a live per-rule **false-positive ratio**, the canonical SOC detection-quality metric. Mature programs target it below 10 to 15 percent and treat it as the primary tuning signal, but computing it requires capturing a disposition on every alert and tracing it back to the rule that fired.

It is a measurement loop, not a case manager: it ingests a verdict and emits a ratio. It deliberately does not add an alert queue, ownership, an investigation timeline, ticketing, or any UI. The durable record of every alert stays in NATS, files, or your downstream SIEM.

It is opt-in and off by default. Enable it with `--enable-dispositions` or `daemon.dispositions.enabled: true`. To retain the admitted events behind a verdict as a backtest or tune corpus, see [Verdict-Driven Corpora](verdict-to-corpus.md).

## Concepts

A **disposition** is one analyst verdict on an alert. The store keeps per-rule verdict counts in time buckets over a rolling window (daily buckets, default 30 days) and recomputes the ratio on every change. The store is fed only by its ingestion paths and reads rule identity from each record, so it never sits in the evaluation or sink path and cannot affect detection throughput.

The false-positive ratio for a rule is `false_positive / total_dispositioned` over the window, across all three verdicts. It is suppressed (absent, not zero) until the rule reaches `min_sample` dispositions, so a single false positive cannot publish a misleading 100 percent.

## Disposition format

A disposition is one JSON object. The `POST` body accepts a single object, a JSON array, or NDJSON; a pull-source payload is NDJSON or a JSON array.

| Field | Required | Description |
|-------|----------|-------------|
| `rule_id` | yes (for `detection` scope) | The rule the analyst is dispositioning, with the title as the fallback the per-rule metrics use. |
| `verdict` | yes | `true_positive`, `false_positive`, or `benign_true_positive`. |
| `scope` | no (default `detection`) | `detection` or `incident`. |
| `fingerprint` | no | The alert-pipeline `dedup_fingerprint`, when carried (present on dedup `repeat`/`resolved` re-emits). |
| `incident_id` | no | The alert-pipeline `incident_id`; required when `scope` is `incident`. Present on pass-through results when grouping is enabled. |
| `timestamp` | no | RFC 3339; defaults to ingest time. Used for rolling-window placement. |
| `analyst` | no | Recorded for traceability; does not affect the ratio. |
| `note` | no | Bounded free text (max 2048 bytes), recorded for traceability. |

An `incident`-scoped verdict with no `rule_id` resolves to the incident's contributing rules through the live alert-pipeline incident map (the same state behind `GET /api/v1/incidents`). When the incident is unknown or the alert pipeline is not enabled, supply an explicit `rule_id` or the record is rejected with a pointed error.

```bash
# A single false positive on one rule.
curl -sS -X POST http://127.0.0.1:9090/api/v1/dispositions \
  -d '{"rule_id":"proc-injection","verdict":"false_positive","analyst":"alice"}'

# A batch, keyed to alert-pipeline identities for redelivery-safe ingest.
curl -sS -X POST http://127.0.0.1:9090/api/v1/dispositions -d '[
  {"rule_id":"proc-injection","verdict":"true_positive","fingerprint":"a1b2"},
  {"scope":"incident","incident_id":"7f3c","verdict":"false_positive"}
]'

# The per-rule ratio view.
curl -sS http://127.0.0.1:9090/api/v1/dispositions
```

## Ingestion paths

There are two ways in, and both are idempotent:

- **The endpoint.** `POST /api/v1/dispositions` for push-style ingest from whatever delivered the alert.
- **A pull source.** `--disposition-source <PATH>` (or `daemon.dispositions.source`) points at a dynamic-source file (the same format as `--source`) whose payload is the disposition records. File, HTTP, and NATS transports are supported, refreshed per the source's policy. The pull-source file is re-read on every full reload (`SIGHUP`, `POST /api/v1/reload`, or a file change); changed declarations replace the running subscription, and a file that declares nothing stops it. A load or prepare error keeps the running subscription and increments `rsigma_reloads_failed_total`. {{ added "0.30.0" }} See [Disposition Source Recipes](disposition-recipes.md) for copy-paste, tested configs that pull verdicts from TheHive, Jira, and GitHub Issues.

Redelivery is safe: dispositions deduplicate on `(fingerprint or incident_id, verdict, rule_id)`, falling back to `(rule_id, timestamp, analyst)` when no alert identity is carried, so a file re-read, a NATS redelivery, or an HTTP re-poll never double counts. The `rule_id` is part of the identity key so an incident-scoped verdict that fans out to contributing rules does not collapse those per-rule records into one.

## Tenancy

With tenancy enabled, disposition buckets are keyed by tenant. A tenant token's dispositions are bound to its tenant; a body `tenant` naming another tenant is `403`. The disposition view is filtered to the token's tenant. See [Multi-tenancy](multi-tenancy.md). {{ added "0.28.0" }}

## The numerator knob

By default the numerator counts false positives only. A benign-but-correct fire is still triage noise, so whether `benign_true_positive` also counts is the `daemon.dispositions.numerator` knob (`fp_only` default, or `fp_and_btp`). Set it to match whatever convention your program already reports against.

## Closing the loop with delivery

The alert delivered by the [webhook sink](webhooks.md) (or a NATS sink) is the carrier an analyst dispositions. Always include `rule_id` in the delivered payload (a webhook template field). When [alert-pipeline grouping](alert-pipeline.md) is enabled, pass-through survivors also carry `enrichments.incident_id`, which keys an `incident`-scoped verdict. Dedup alone does not stamp `dedup_fingerprint` on the first-fire pass-through; that key appears on `repeat`/`resolved` re-emits, so prefer `rule_id` (and `incident_id` when grouping) for the round-trip.

## Feeding the scorecard

The [detection scorecard](detection-scorecard.md) reads a triage feed through its `--triage` input to fold the live false-positive ratio into its keep/tune/retire verdicts. The `GET /api/v1/dispositions` view is consumable directly as that feed (a `rules` array keyed by `rule_id` carrying the true/false-positive counts and the derived `fp_ratio`):

```bash
curl -sS http://127.0.0.1:9090/api/v1/dispositions > triage.json
rsigma rule scorecard --backtest backtest.json --coverage coverage.json --triage triage.json
```

## Persistence

When the daemon runs with `--state-db`, the disposition store persists across restarts: a versioned snapshot is saved to the `rsigma_disposition_state` table in the SQLite state store on the periodic and shutdown hooks beside the correlation and alert-pipeline snapshots, and restored on boot with window-aware pruning (buckets past the window are dropped). `--clear-state` skips the restore; a version mismatch starts fresh with a warning.

## Configuration

The `daemon.dispositions` section:

```yaml
daemon:
  dispositions:
    enabled: false      # also enabled by --enable-dispositions or a configured source
    # source: /etc/rsigma/dispositions-source.yml
    window: 30d
    numerator: fp_only  # or fp_and_btp
    min_sample: 5
    max_rules: 10000    # rules each tenant counts
    max_rules_total: 100000  # rules counted across all tenants
```

## Limits

The store holds counts only for rules the daemon runs and for at most `max_rules` rules per tenant and `max_rules_total` across all tenants, so a flood of made-up rule ids cannot grow it or the per-rule metric series. {{ added "0.29.0" }} A disposition is rejected, with the reason in the summary's `errors`, when its `rule_id` is not a loaded rule (with tenancy, not one a ruleset evaluating its tenant holds; a rule only another tenant runs gets the same error as an unknown one), when it would add a rule past `max_rules` for its tenant or past `max_rules_total`, when an identity field (`rule_id`, `fingerprint`, `incident_id`, `analyst`) is over 256 bytes, or when its `timestamp` is more than 5 minutes ahead (up to 5 minutes ahead is placed at ingest time) or older than the window. `POST /api/v1/dispositions` accepts at most 1000 records per request and answers `413` for more; a pull source may carry any number, and its payload is ingested off the async runtime. `rsigma_disposition_tracked_rules` shows the rules counted across all tenants.

A dispositioned rule that a reload removes stops accepting new dispositions; its counts already in the window stay until they age out.

## Metrics

See [Triage feedback loop](../reference/metrics.md#triage-feedback-loop-5-metrics) in the metrics reference for the five series (`rsigma_rule_false_positive_ratio`, `rsigma_dispositions_total`, `rsigma_disposition_ingest_total`, `rsigma_disposition_ingest_errors_total`, `rsigma_disposition_tracked_rules`).

## See also

- [Verdict-Driven Corpora](verdict-to-corpus.md)
- [Rule Tuning](rule-tuning.md)
- [Disposition Source Recipes](disposition-recipes.md)
- [HTTP API: Dispositions](../reference/http-api-state.md#dispositions)
- [Detection Scorecard](detection-scorecard.md)
- [Alert Pipeline](alert-pipeline.md)
- [Webhooks](webhooks.md)
