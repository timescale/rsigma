---
description: "Send Sigma detections from RSigma to Slack, Microsoft Teams, Discord, PagerDuty, or any HTTP endpoint with the templated webhook sink and recipes."
sandbox: streaming
---

# Webhooks

{{ added "0.17.0" }}

The webhook sink delivers detections and correlations to any HTTP endpoint as a templated request. It is one generic, template-driven sink rather than a set of bespoke integrations: Slack, Microsoft Teams, Discord, and PagerDuty are field-parametric YAML recipes you paste and adapt (see the catalog below), and the engine stays service-agnostic.

Webhooks compose with the other `--output` sinks. The daemon fans each result into every sink, so you can keep a durable NATS or file record while a webhook posts an alert to chat.

## Reliability model: best-effort, at-most-once

A webhook is a notification channel, not a durable record. It runs in the lossy `on_full=drop` mode of the [async delivery layer](../cli/engine/daemon.md): a full webhook queue drops the result for that sink (counted on `rsigma_sink_dropped_total`) instead of backpressuring the dispatcher, and undeliverable results land in the `--dlq`. Keep your durable record on NATS or a file.

Source acknowledgment still joins every sink. An accepted webhook item holds its share of the ack-join until the worker finishes (HTTP success, permanent failure, or retry exhaustion to the DLQ); only a full-queue drop releases that share immediately, and a result outside the webhook's `kind` and `scope` is never queued, so it never holds one. Independent per-sink queues mean a slow webhook does not stall the NATS or file worker's own progress, but it can still delay the source ack until that HTTP attempt completes.

## Enabling webhooks

Declare webhooks in a YAML file and pass it with `--webhook` (repeatable; a file or a directory of `*.yml`/`*.yaml` files):

```bash
rsigma engine daemon -r rules/ --input http \
  --webhook /etc/rsigma/webhooks/slack.yaml \
  --output nats://localhost:4222/detections \
  --dlq file:///var/lib/rsigma/dlq.ndjson
```

Or in the layered config file:

```yaml
daemon:
  output:
    webhooks:
      - /etc/rsigma/webhooks/
```

Webhook configs are loaded and validated once at startup. A config that references the wrong template namespace, declares an unknown `kind`, omits `url`, or sets a malformed retry or rate-limit value rejects the daemon with a field-scoped error. An unknown key at any level, such as `retires:` for `retry:`, is rejected the same way. {{ added "0.28.0" }} Settings that would fail every request are rejected at startup too: an empty `id`, a `timeout` or `queue_size` of zero, a header name (configured or a custom signing header) that is not a valid HTTP header name or repeats another one regardless of case, and a `signing.custom.value_format` with control characters. {{ added "0.29.0" }} Hot reload is not supported: webhook changes take effect on restart.

## Config reference

```yaml
webhooks:
  - id: slack-critical              # stable id; the metric label
    kind: detection                 # detection | correlation
    url: https://hooks.slack.com/services/${SLACK_WEBHOOK_PATH}
    method: POST                    # default POST
    headers:
      Content-Type: application/json
      Authorization: "Bearer ${SLACK_TOKEN}"
    body: |
      {"text": "Sigma: ${detection.rule.title} (${detection.rule.level})"}
    timeout: 5s                     # per-request; default 10s
    retry:
      attempts: 3                   # total tries; default 3, minimum 1
      backoff: 1s                   # exponential base; default 1s
      max_backoff: 30s              # cap; default 30s
    rate_limit:
      requests: 60                  # default unset (unlimited)
      per: 1m
    scope:                          # all populated axes AND together
      levels: [high, critical]
    queue_size: 1024                # bounded queue; default 1024
    tls:                            # optional; omit for public endpoints
      ca: /etc/rsigma/tls/relay-ca.pem
      client_cert: /etc/rsigma/tls/client.pem
      client_key: /etc/rsigma/tls/client.key
    signing:                        # optional; HMAC-sign each request
      secret_env: RSIGMA_WEBHOOK_SECRET
      scheme: standard              # standard (default) | github | custom
```

| Field | Required | Default | Notes |
|-------|----------|---------|-------|
| `id` | yes | none | Stable identifier; the `webhook_id` metric label and the per-sink delivery label. Must be unique across all webhook files. |
| `kind` | yes | none | `detection` or `correlation`. Filters which result-body variant the webhook fires on. |
| `url` | yes | none | Target URL template. |
| `method` | no | `POST` | Any valid HTTP method. |
| `headers` | no | none | Header templates. Values are rendered per result. |
| `body` | no | none | Body template, rendered with JSON-string escaping (see below). |
| `timeout` | no | `10s` | Per-request timeout (humantime: `5s`, `500ms`). |
| `retry.attempts` | no | `3` | Total tries, one initial plus retries. |
| `retry.backoff` | no | `1s` | Exponential backoff base. |
| `retry.max_backoff` | no | `30s` | Backoff ceiling. |
| `rate_limit.requests` / `rate_limit.per` | no | unlimited | Token-bucket budget; burst equals `requests`. |
| `scope.rules` / `scope.tags` / `scope.levels` | no | unrestricted | Same axes as enricher [scopes](enrichers.md); each populated axis must match. |
| `scope.absence_status` | no | unrestricted | Correlation results by absence status: `fired`, `retracted`, `stalled`, or `resumed`. `fired` matches every correlation result without a status, including results of non-absence correlations. An unknown value, or the key on a `kind: detection` webhook, rejects the daemon at startup with a field-scoped error. See [Absence status](#absence-status). {{ added "0.30.0" }} |
| `queue_size` | no | `1024` | Bounded queue depth between the dispatcher and the worker. Minimum 1. Only results the webhook's `kind` and `scope` admit take a slot. {{ added "0.29.0" }} |
| `tls.ca` / `tls.client_cert` / `tls.client_key` | no | system roots | PEM file paths. `ca` trusts a private CA in addition to the system roots; `client_cert` and `client_key` (set together) enable mutual TLS. See [TLS to internal endpoints](#tls-to-internal-endpoints). |
| `signing.secret_env` | yes (if signing) | none | Environment variable holding the HMAC key. The secret is never stored in the YAML. |
| `signing.secret_encoding` | no | `utf8` | `utf8` (raw bytes) or `base64` (decoded, stripping an optional `whsec_` prefix) for a svix-issued secret. |
| `signing.scheme` | no | `standard` | `standard` (Standard Webhooks), `github` (`X-Hub-Signature-256`), or `custom`. See [Signing requests](#signing-requests). |
| `signing.rotate_secret_env` | no | none | A second key (another env var) emitted as an extra signature during rotation. Not supported by `github`. |
| `signing.custom.*` | no | none | Custom-scheme knobs: `algorithm`, `encoding`, `signature_header`, `value_format`, `signed_payload`, `timestamp_header`, `id_header`. |

The `retry.*` and `queue_size` settings override the daemon's global `--sink-*` delivery defaults for this webhook only.

## Tenancy

`scope.tenants` restricts a webhook to listed tenants. `detection.tenant` and `correlation.tenant` render the result's tenant (empty when untenanted), and a URL template may use them only in the path, not the scheme or authority. See [Multi-tenancy](multi-tenancy.md). {{ added "0.28.0" }}

## Templating

`url`, every header value, and `body` are templates rendered per result by the same engine the [enrichers](enrichers.md) use:

- `${detection.*}` or `${correlation.*}` for result data, matching the webhook's `kind`. Common paths: `${detection.rule.title}`, `${detection.rule.id}`, `${detection.rule.level}`, `${detection.tags}`, `${detection.fields.<Name>}`, `${detection.event.<dotted.path>}`; `${correlation.type}`, `${correlation.aggregated_value}`, `${correlation.group_key.<field>}`, and `${correlation.group_key}`, which renders every group-by pair as `field=value`, comma-joined.
- `${correlation.absence.status}`, `${correlation.absence.missing}`, `${correlation.absence.window_start}`, and `${correlation.absence.deadline}` for absence results. The status renders `retracted`, `stalled`, or `resumed` on a status result and `fired` on every other correlation result. `missing` renders the negated rule references that did not match, comma-joined; `window_start` and `deadline` render epoch seconds. The last three render empty for a non-absence correlation. {{ added "0.30.0" }}
- `${ENV_VAR}` (single segment, no dot) for secrets. Resolved from the daemon process environment at render time, so secrets live in the environment, never in the webhook YAML.
- `${detection.ocsf}` or `${correlation.ocsf}` in `body` only: the result's [OCSF Detection Finding](ocsf-findings.md#webhook-bodies) as raw JSON. {{ added "0.28.0" }}

The `body` is JSON-string-escaped: interpolated values (rule titles, event field strings) that land inside a JSON string literal have their quotes, backslashes, and control characters escaped, so a rule title containing a quote cannot break the payload.

Header values are not escaped, but every rendered header value has CR, LF, every other ASCII control character except horizontal tab, and DEL replaced with a space before the request is built. An event value cannot end the header and start another one, and a control character in event data no longer makes the request fail. {{ added "0.29.0" }}

When the body is a JSON object or array, a placeholder outside a string literal receives one JSON value: the value itself when it is a JSON number, `true`, `false`, or `null`, and a quoted JSON string otherwise. `{"count": ${correlation.aggregated_value}}` still sends a number, and a value such as `1, "admin": true` arrives as one string instead of adding a key. A placeholder right after a backslash inside a string literal keeps that backslash as a literal character, so the value cannot finish the escape. {{ added "0.29.0" }}

In `url`, each `${detection.*}` or `${correlation.*}` value is percent-encoded as one URL component (everything except letters, digits, `-`, `_`, `.`, and `~`), so an event value cannot add path segments, start a query, or reach another path on the host. A value that is exactly `.` or `..` has its dots encoded twice so it cannot act as a dot segment. `${ENV_VAR}` values are inserted verbatim, so `${SLACK_WEBHOOK_PATH}` can still hold a path with `/`. {{ added "0.25.0" }}

Every templated field is validated at startup against the webhook's `kind`: a `${correlation.*}` reference inside a `kind: detection` webhook rejects the daemon with a pointer at the offending field.

`${detection.ocsf}` and `${correlation.ocsf}` are not escaped: they insert a JSON object, so they must stand where a whole JSON value can (an object member value, an array element, or the entire body). Startup fails when one appears inside a string literal, in key position, in `url`, or in a header. The finding shares its identity and time with the same detection on every other sink:

```yaml
webhooks:
  - id: siem
    kind: detection
    url: https://siem.example/ingest
    headers:
      Content-Type: application/json
    body: '{"source": "rsigma", "finding": ${detection.ocsf}}'
```

`${detection.event.*}` only resolves when the event is retained. Pass `--include-event` (or set `rsigma.include_event` per rule) for recipes that interpolate raw event fields. Webhook templates do not share the enricher fallback: `${detection.fields.<name>}` resolves only fields the rule matched on, and an event the daemon retained only for enrichers is stripped before webhooks render, so `--include-event` is still required here. {{ added "0.28.0" }}

## Absence status

{{ added "0.30.0" }}

A `kind: correlation` webhook receives every correlation result, and some of those are status results that carry `absence.status`. A fired absence alert has no status. A late negated hit can withdraw it with a `retracted` result inside the retraction window (`--absence-retract`, or `rsigma.absence_retract` per correlation); the retraction carries the fired alert's rule, group key, `window_start`, and `deadline`. With `--stall-after`, a tenant whose input stops gets one `stalled` result with rule id `rsigma-input-stalled`, and its next batch brings a `resumed` result with the same `window_start` and `deadline`. See [Correlations](correlations.md) and [Streaming Detection](streaming-detection.md).

`scope.absence_status` picks which of them a webhook posts. Unset means all of them. `fired` matches every correlation result without a status, so a webhook scoped to `[fired]` still posts threshold and temporal correlations; add `scope.rules` to limit it to one absence rule. Use `[retracted]` for a resolve call, and `[stalled, resumed]` to route input-stall notices to an operations channel. A detection webhook has no correlation results to filter, so the key is rejected on `kind: detection`. The [PagerDuty recipe](#pagerduty) pairs a trigger webhook with a resolve webhook.

## Delivery, retry, and rate limiting

Each webhook is driven by one bounded queue and worker. The worker owns the queue, the retry schedule, DLQ routing, and drain on shutdown; the webhook owns the per-request behavior:

- **Scope before the queue.** The dispatcher checks the webhook's `kind` and `scope` before it queues a result, so detections a webhook would skip never take a queue slot. A busy stream of low-severity detections cannot fill a `levels: [critical]` webhook's queue and push out the critical alert. {{ added "0.29.0" }}
- **Classification.** Connection and timeout errors, HTTP `429` (honoring a numeric `Retry-After`, capped), and `5xx` are retryable. Other `4xx` are permanent: a misrendered payload will not heal on retry, so the result routes straight to the DLQ without spending the retry budget.
- **One result at a time.** One delivery can post several requests, one per matching result. A result that fails for good (a permanent `4xx`, or a request that cannot be built) is parked on the DLQ on its own, and the remaining results of the delivery are still posted. {{ added "0.29.0" }}
- **Backoff.** Retryable failures use capped exponential backoff (`backoff * 2^attempt`, up to `max_backoff`). Retries delay only this webhook's own queue.
- **No repeats.** A retry starts at the result whose request failed, so results that already went out or were parked are not posted again, and each request keeps its signing id and timestamp across retries. {{ added "0.28.0" }}
- **Rate limiting.** When a per-entry token bucket is configured, the worker waits for a token before each request, so traffic is delayed rather than dropped. A wait increments `rate_limited_wait` and the subsequent POST still records `success` or `permanent_failure`, so those labels are not mutually exclusive on one attempt.
- **Full queue.** When the bounded queue is full, the result is dropped for this webhook (`rsigma_sink_dropped_total`). The daemon logs a rate-limited warning naming the webhook, rule id, and level, and records the dropped in-scope results on the `--dlq` when there is room, without waiting for it. {{ added "0.29.0" }}
- **DLQ.** Permanent failures and retry exhaustion route to the daemon's `--dlq`, reusing the same record shape as parse errors and other sink failures. The underlying error string is prefixed `webhook <id>:`. When retries run out, the record holds only the in-scope results the webhook had not posted, so replaying it does not repeat alerts that went out. {{ added "0.29.0" }}

## Egress policy and secrets

Webhooks use the daemon's egress-filtered HTTP client, so they honor `--egress-policy`. The `strict` policy blocks RFC1918 ranges, so a webhook targeting an internal relay needs `default` (the default) or `permissive`. Outbound proxies follow the standard `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` environment variables. TLS uses rustls with the system root store.

Keep secrets in the environment and reference them with `${ENV_VAR}`; do not put tokens or signing URLs in the webhook YAML. The rendered URL never appears in an error: a transport failure is reported by its kind (`request timed out`, `connection failed`, `redirect failed`, `HTTP <status>`, ...) and its cause, with any part of the URL a cause still quotes (host, user name, password, path, query, fragment) replaced by `<redacted>`, in the retry log, the DLQ `error` field, and the dropped-failure warning at every log level. A redirect failure does not echo the `Location` header. HTTP enrichers and HTTP dynamic sources report their request errors the same way. {{ added "0.29.0" }} The HMAC signing key follows the same rule: name it with `signing.secret_env` rather than embedding it (see [Signing requests](#signing-requests)).

## TLS to internal endpoints

Public services (Slack, Teams, Discord, PagerDuty) are reached over HTTPS with the system root store, so they need no `tls:` block. For an internal relay served by a private CA, or an endpoint that requires client authentication, add a `tls:` block:

- `tls.ca` is a PEM bundle trusted in addition to the system roots, so a relay whose certificate chains to a private CA verifies.
- `tls.client_cert` and `tls.client_key` (set together) present a client certificate for mutual TLS.

```yaml
webhooks:
  - id: internal-relay
    kind: detection
    url: https://relay.internal:8443/alerts
    body: '{"text": "${detection.rule.title}"}'
    tls:
      ca: /etc/rsigma/tls/relay-ca.pem
      client_cert: /etc/rsigma/tls/client.pem
      client_key: /etc/rsigma/tls/client.key
```

Webhook TLS uses rustls and verifies the endpoint against the URL host. PEM files are read and validated at startup, so a missing file, a malformed certificate, or a `client_cert` without its `client_key` rejects the daemon with an error.

## Signing requests

A webhook can HMAC-sign every request so a receiving endpoint can confirm it came from RSigma (authenticity), that the body was not altered in transit (integrity), and, for the timestamped default, that it is not a replay. The signature covers the exact rendered body bytes, which the template engine cannot produce on its own, so signing is a first-class `signing:` block rather than a header recipe.

Signing only helps endpoints you control and write the verifier for, such as an internal relay or a custom receiver. The public services (Slack, Microsoft Teams, Discord, PagerDuty) do not verify a sender HMAC, so it adds nothing there. It complements the `tls:` and `Authorization`-header mechanisms rather than replacing them.

The key always comes from the environment via `signing.secret_env`, resolved once at startup, so a missing key fails the daemon at boot instead of silently shipping unsigned requests.

### Schemes

`signing.scheme` selects one of three conventions:

- **`standard`** (default): the cross-industry [Standard Webhooks](https://www.standardwebhooks.com/) scheme. It emits `webhook-id` (a per-delivery `msg_<uuid>`), `webhook-timestamp` (unix seconds), and `webhook-signature` (`v1,<base64 HMAC-SHA256 of "{id}.{timestamp}.{body}">`). The signed timestamp gives receivers a replay window and the id lets them dedupe, which makes it the most secure default; verification libraries exist in many languages.
- **`github`**: `X-Hub-Signature-256: sha256=<hex HMAC-SHA256 of body>`, the widely recognized GitHub convention. It signs the body only, so it has no replay protection, and rotation is not supported.
- **`custom`**: an operator-defined header name, algorithm (`sha256` or `sha512`), encoding (`hex` or `base64`), value format, and signed-payload template, for receivers like Stripe.

A retry reproduces an identical id, timestamp, and signature, so a receiver can dedupe redeliveries on `webhook-id` and enforce a replay window on `webhook-timestamp`. RSigma only generates signatures; the verifier on the receiving side must compare them in constant time.

### Standard Webhooks (default)

```yaml
webhooks:
  - id: relay-critical
    kind: detection
    url: https://relay.internal/alerts
    body: '{"text": "${detection.rule.title}"}'
    scope:
      levels: [critical]
    signing:
      secret_env: RSIGMA_WEBHOOK_SECRET
```

The key is the raw value of `$RSIGMA_WEBHOOK_SECRET`. If you generated it with a Standard Webhooks library (a `whsec_`-prefixed base64 secret), set `secret_encoding: base64` and RSigma strips the prefix and decodes it before signing. A receiver verifies with any Standard Webhooks library, or directly:

```python
import base64, hashlib, hmac

def verify(secret: bytes, headers: dict, body: bytes) -> bool:
    signed = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode() + body
    expected = "v1," + base64.b64encode(hmac.new(secret, signed, hashlib.sha256).digest()).decode()
    # webhook-signature can carry several space-separated signatures (rotation).
    sent = headers["webhook-signature"].split(" ")
    return any(hmac.compare_digest(expected, s) for s in sent)
```

### GitHub-style

For a receiver that expects the GitHub `X-Hub-Signature-256` header:

```yaml
webhooks:
  - id: github-style
    kind: detection
    url: https://receiver.internal/hook
    body: '{"text": "${detection.rule.title}"}'
    signing:
      secret_env: RSIGMA_WEBHOOK_SECRET
      scheme: github
```

### Custom (Stripe-style)

The custom scheme signs a templated payload and renders a templated header value, which covers schemes like Stripe's `t=<timestamp>,v1=<hex>`:

```yaml
webhooks:
  - id: stripe-style
    kind: detection
    url: https://receiver.internal/hook
    body: '{"text": "${detection.rule.title}"}'
    signing:
      secret_env: RSIGMA_WEBHOOK_SECRET
      scheme: custom
      custom:
        algorithm: sha256
        encoding: hex
        signature_header: X-Signature
        value_format: "t={timestamp},v1={signature}"
        signed_payload: "{timestamp}.{body}"
```

`value_format` accepts the `{signature}`, `{timestamp}`, and `{id}` tokens and must contain `{signature}`; `signed_payload` accepts `{body}`, `{timestamp}`, and `{id}`. Optional `timestamp_header` and `id_header` emit those values as separate headers.

Each template is expanded in one pass: a substituted value is never scanned for tokens again, so a body that contains the text `{timestamp}` or `{id}` is signed exactly as it is sent. A receiver verifies by rebuilding `signed_payload` with the raw body inserted verbatim. {{ added "0.29.0" }}

### Key rotation

To rotate a secret without dropping deliveries, set `rotate_secret_env` to the previous key's variable. RSigma emits a signature for each key (space-separated for the `standard` and `custom` schemes), so a receiver that accepts either verifies throughout the rollover. Drop `rotate_secret_env` once every receiver trusts the new key. Rotation is not available for `github`, which carries a single signature value.

## Observability

Per-webhook request metrics:

- `rsigma_webhook_requests_total{webhook_id,outcome}` with outcomes `success`, `permanent_failure`, and `rate_limited_wait` (`rate_limited_wait` counts token waits and can co-occur with a later `success` or `permanent_failure` on the same attempt).
- `rsigma_webhook_request_duration_seconds{webhook_id}`.

Queue depth, retries, drops, and DLQ routing are read from the shared per-sink series (`rsigma_sink_queue_depth`, `rsigma_sink_retries_total`, `rsigma_sink_dropped_total`, ...), keyed by `sink=<webhook id>` so the two series join one-to-one. Labels are pre-seeded from config at startup, so panels render before any traffic. `rsigma_sink_dropped_total` counts only in-scope results, and `rsigma_sink_delivery_failures_total` counts each result a webhook parks on its own. {{ added "0.29.0" }}

## Recipe catalog

These are starting points. Each scopes itself to a severity tier and hardcodes the service-specific styling for that tier (the template engine has no conditionals, so use one webhook per tier rather than branching in a template).

### Slack

A Slack incoming webhook with a Block Kit payload:

```yaml
webhooks:
  - id: slack-critical
    kind: detection
    url: https://hooks.slack.com/services/${SLACK_WEBHOOK_PATH}
    scope:
      levels: [critical]
    body: |
      {"blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": ":rotating_light: ${detection.rule.title}"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "*Level:* ${detection.rule.level}\n*Rule:* `${detection.rule.id}`\n*Tags:* ${detection.tags}"}}
      ]}
```

`${SLACK_WEBHOOK_PATH}` is the `T000/B000/XXXX` path segment of your incoming webhook URL, supplied via the environment.

### Microsoft Teams

Teams retired Office 365 connectors; the current shape is a Power Automate "When a Teams webhook request is received" workflow URL with an Adaptive Card:

```yaml
webhooks:
  - id: teams-high
    kind: detection
    url: ${TEAMS_WORKFLOW_URL}
    scope:
      levels: [high, critical]
    body: |
      {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {
          "type": "AdaptiveCard",
          "version": "1.4",
          "body": [
            {"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": "${detection.rule.title}"},
            {"type": "TextBlock", "text": "Level ${detection.rule.level}, rule ${detection.rule.id}", "wrap": true}
          ]
        }
      }]}
```

### Discord

A Discord webhook with a colored embed (decimal color; `15158332` is red):

```yaml
webhooks:
  - id: discord-critical
    kind: detection
    url: ${DISCORD_WEBHOOK_URL}
    scope:
      levels: [critical]
    body: |
      {"content": "Sigma detection", "embeds": [{
        "title": "${detection.rule.title}",
        "description": "Level ${detection.rule.level}\nRule ${detection.rule.id}",
        "color": 15158332
      }]}
```

### PagerDuty

PagerDuty Events API v2. The `routing_key` is the integration key for an Events API v2 service; `dedup_key` groups alerts (the rule id here):

```yaml
webhooks:
  - id: pagerduty-critical
    kind: detection
    url: https://events.pagerduty.com/v2/enqueue
    scope:
      levels: [critical]
    body: |
      {
        "routing_key": "${PAGERDUTY_ROUTING_KEY}",
        "event_action": "trigger",
        "dedup_key": "${detection.rule.id}",
        "payload": {
          "summary": "${detection.rule.title}",
          "severity": "critical",
          "source": "rsigma"
        }
      }
```

An absence correlation with retraction on can resolve the incident it opened. Two `kind: correlation` webhooks share one `dedup_key` built from the rule id, the group key, and the deadline, which together name one fired alert: the first triggers on fired results, and the second sends `event_action: resolve` on the matching retraction. {{ added "0.30.0" }}

```yaml
webhooks:
  - id: pagerduty-heartbeat-trigger
    kind: correlation
    url: https://events.pagerduty.com/v2/enqueue
    scope:
      rules: [host-heartbeat-missing]
      absence_status: [fired]
    body: |
      {
        "routing_key": "${PAGERDUTY_ROUTING_KEY}",
        "event_action": "trigger",
        "dedup_key": "${correlation.rule.id}|${correlation.group_key}|${correlation.absence.deadline}",
        "payload": {
          "summary": "${correlation.rule.title}: ${correlation.group_key}",
          "severity": "critical",
          "source": "rsigma"
        }
      }
  - id: pagerduty-heartbeat-resolve
    kind: correlation
    url: https://events.pagerduty.com/v2/enqueue
    scope:
      rules: [host-heartbeat-missing]
      absence_status: [retracted]
    body: |
      {
        "routing_key": "${PAGERDUTY_ROUTING_KEY}",
        "event_action": "resolve",
        "dedup_key": "${correlation.rule.id}|${correlation.group_key}|${correlation.absence.deadline}"
      }
```

`scope.rules` keeps other correlations, which also count as `fired`, out of the trigger webhook. PagerDuty limits `dedup_key` to 255 characters, so keep group-by values short. A retraction that the alert pipeline silences or inhibits does not reach the resolve webhook.

## See also

- [Daemon CLI](../cli/engine/daemon.md): `--webhook`, `--dlq`, `--egress-policy`, and sink delivery flags
- [Enrichers](enrichers.md): shared template engine and scope axes
- [NATS Streaming](nats-streaming.md): durable at-least-once output alongside webhooks
- [Alert Pipeline](alert-pipeline.md): silence, inhibit, dedup, and grouping before sinks
- [Metrics](../reference/metrics.md): `rsigma_webhook_*` and shared `rsigma_sink_*` series
