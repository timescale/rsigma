---
description: "Reference for rsigma engine tap: record a bounded, optionally redacted window of a daemon's live event stream into a replayable NDJSON fixture."
sandbox: daemon
---

# `rsigma engine tap`

{{ added "0.17.0" }}

Record a bounded, optionally-redacted window of a running daemon's live event stream into a replayable NDJSON fixture.

## Synopsis

```text
rsigma engine tap [OPTIONS]
```

## Description

`engine tap` answers the question "what is the daemon actually seeing right now?" without re-plumbing production traffic by hand. It opens a streaming connection to a running [`engine daemon`](daemon.md) on `GET /api/v1/tap`, captures a bounded window of the events flowing through the engine, and writes them as NDJSON. The capture replays against candidate rules with the existing `engine eval` syntax:

```bash
rsigma engine tap --duration 30s --output fixture.ndjson --redact-fields user.email,src_ip
rsigma engine eval -r rules/ -e @fixture.ndjson
```

The capture is lossy by design: it can never apply backpressure to detection. If a session's buffer fills under load, events are dropped and counted, and the final summary record reports the gap.

Like [`engine status`](status.md) it is a read-only client over the admin API. It uses a synchronous HTTP client and does not need the `daemon` build feature, and it follows the same address convention as [`config reload`](../config/reload.md): `--addr` defaults to `daemon.api.addr`, and wildcard binds (`0.0.0.0`, `[::]`) map to loopback.

The client does not send an `Authorization` header. Against a daemon with [API authentication](../../reference/http-api.md#authentication) enabled, grant anonymous `tap:read` (or a broader read role such as `reader`), or open the stream with `curl` and a bearer token. HTTP 401/403 still exit `3`.

The tap is **disabled by default** because it exfiltrates raw events. Enable it on the daemon with the `--enable-tap` flag or `daemon.tap.enabled: true` in the config, ideally only behind mTLS; otherwise the endpoint returns `503`.

### Capture stages

The `--stage` flag selects where on the decode path the capture happens:

- `decoded` (default): post-parse, post-event-filter. The capture is exactly what the engine evaluated, so it is always valid NDJSON and replays with a plain `engine eval -e @fixture.ndjson`, with no need to repeat the daemon's `--input-format`, `--jq`, or `--jsonpath` flags. This is the right default for reproducing a missed detection.
- `raw`: the input line as received, before parsing. Use it to debug the parse/filter step itself (syslog timezone issues, jq extraction bugs). The raw stage records every non-empty line, including ones that fail to parse, except on a daemon started with `--dlq`, which routes unparseable lines to the dead-letter queue before the tap sees them. Replay requires the same input-selection flags the daemon runs with, which the client prints as a hint after capture when `-o` is set. Records from the [OTLP receiver](../../guide/otlp-integration.md) are decoded as JSON whatever `--input-format` is, so the raw stage captures them only when `--input-format` is `auto` or `json`, where replaying them with the daemon's format is exact; the decoded stage captures them under every format. {{ added "0.29.0" }}

### Redaction

`--redact-fields` takes comma-separated dotted paths (e.g. `user.email,src_ip`). Redaction is server-side: the raw values for redacted fields never cross the wire, not even to the tapping operator's machine. Each value is replaced with a deterministic per-session token (`rsigma:redacted:<16 hex>`), so equal values still match across the fixture (correlation group keys and joins line up on replay) while the per-session salt prevents dictionary reversal and cross-fixture linkage.

A path redacts every value a rule would read for that field name: a top-level key equal to the whole path (`"user.email"` as one key), and the nested path, with `name[N]` indices. {{ added "0.29.0" }} Object keys descend into objects and numeric segments index arrays. When a non-numeric segment meets an array, redaction fans out to every element (a fixture that leaks one array element is a leak). On the `raw` stage, redaction applies only to JSON-parseable lines; a line that fails to parse is dropped from a redacting raw capture and counted.

::: callout warning "The tap exfiltrates raw events"
Anyone with admin API access can read live traffic through the tap. It is disabled by default; enable it (`daemon.tap.enabled: true` or `--enable-tap`) only behind mTLS, and use `--redact-fields` for sensitive fields. See [Security](../../reference/security.md#live-event-tap).
:::

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--addr <HOST:PORT or URL>` | from `daemon.api.addr` | Daemon API address as `host:port` or a full URL. `https://` URLs work for TLS deployments. |
| `--duration <D>` | `30s` | Capture window (humantime). The server rejects values above `daemon.tap.max_duration` (default `5m`) with `400`. |
| `--limit <N>` | unset | Stop after N events, before the duration if reached first. |
| `-o, --output <PATH>` | stdout | Fixture destination. |
| `--redact-fields <a,b,...>` | unset | Comma-separated dotted paths, redacted server-side (sent as the `redact` query param). |
| `--stage <decoded\|raw>` | `decoded` | Capture stage (see above). |
| `-c, --config <PATH>` | discovery chain | Explicit config file used to resolve the daemon address. |

The fixture is always NDJSON. An explicit `--output-format` other than `ndjson` prints a warning and is otherwise ignored. The global `--quiet` and `--no-stats` flags suppress the stderr stats line and replay hint; see [Output Formats](../../reference/output.md).

## Examples

### Capture 30 seconds to a fixture

```bash
rsigma engine tap --duration 30s --output fixture.ndjson
```

### Redact sensitive fields server-side

```bash
rsigma engine tap --duration 1m --redact-fields user.email,src_ip -o fixture.ndjson
```

### Stop after a fixed number of events

```bash
rsigma engine tap --limit 1000 -o sample.ndjson
```

### Debug the parse step with the raw stage

```bash
rsigma engine tap --stage raw --duration 10s -o raw.ndjson
```

### Reproduce a missed detection locally

```bash
rsigma engine tap --duration 1m -o fixture.ndjson
rsigma engine eval -r candidate-rules/ -e @fixture.ndjson
```

## Output

The stream is NDJSON: one event per line, followed by a final summary record the client uses for the stats line and keeps out of the fixture:

```json
{"rsigma_tap_summary":{"captured":842,"dropped":3,"duration_ms":30000,"stage":"decoded"}}
```

With `-o` unset and stdout a terminal, each line is made safe to show: a JSON line has the C1 controls, DEL, the Unicode line and paragraph separators, and the bidirectional controls written as `\uXXXX` escapes (it still parses to the same event), and any other line, as a `--stage raw` capture can produce, has its control characters written as visible escapes such as `\x1b`. A file or a pipe gets the lines exactly as captured. See [Output Formats](../../reference/output.md#control-characters). {{ added "0.29.0" }}

A non-zero `dropped` means the session buffer filled under load (or a redacting raw line failed to parse); the fixture has gaps. With `-o` and `--no-stats` unset, stderr also prints a one-line capture summary and a replay hint (`engine eval -e @<path>`, plus a reminder to match `--input-format`, `--jq`, and `--jsonpath` for `--stage raw`).

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | The capture completed (even with zero events). |
| `3` | The daemon could not be reached, returned a non-2xx status (`401`/`403` auth, `503` when the tap is disabled, `409` at the session cap, `400` for bad params), the stream was unreadable, or the fixture file could not be written. |

## See also

- [`engine daemon`](daemon.md) for the long-running service and the `daemon.tap.*` limits.
- [`engine eval`](eval.md) for replaying a captured fixture.
- [`engine tail`](tail.md) for the detections-out counterpart.
- [`engine status`](status.md) for the sibling daemon-client `--addr` convention.
- [HTTP API: `GET /api/v1/tap`](../../reference/http-api-observability.md#live-event-tap) for the raw endpoint, query params, and error semantics.
- [HTTP API: Authentication](../../reference/http-api.md#authentication) when the daemon requires bearer tokens (`tap:read`).
- [Security](../../reference/security.md#live-event-tap) for the exfiltration warning and mTLS guidance.
- [Prometheus Metrics](../../reference/metrics.md) for `rsigma_tap_*` counters and gauges.
