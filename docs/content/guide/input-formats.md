---
description: "Choose an event input format for RSigma: JSON, syslog, plain text, logfmt, CEF, EVTX, and OTLP, with auto-detection, timestamps, and parser options."
---

# Input Formats

RSigma can read events in seven formats, with auto-detection as the default. This page covers when to choose each format, the parser specifics, the timestamps extracted, and the format-specific flags.

Line-oriented formats (`json`, `syslog`, `plain`, and the feature-gated `logfmt`/`cef`) work in both `engine eval` and `engine daemon` via `--input-format`. For EVTX, pass a file to `engine eval` (`-e @file.evtx`) or `rule backtest` (`--corpus file.evtx`). OTLP is daemon-only (`POST /v1/logs` or gRPC). When [auto-detect](#auto-detect) applies, it tries JSON, then syslog (when the line starts with `<`), then plain text on every line.

## Format summary

| Format | Flag value | Feature flag | Typical source |
|--------|-----------|--------------|----------------|
| JSON/NDJSON | `json` | always on | Application logs, Sysmon-as-JSON, OTLP stripped of envelope, anything via Helr |
| Syslog (RFC 3164/5424) | `syslog` | always on | Network appliances, traditional Unix logs |
| logfmt | `logfmt` | `logfmt` | Go services (HashiCorp, Grafana, kubelet logs) |
| CEF | `cef` | `cef` | ArcSight, McAfee, vendor SIEM-friendly format |
| EVTX | (auto-detected by `.evtx` extension) | `evtx` | Windows Event Log binary files |
| OTLP | (separate `/v1/logs` endpoint) | `daemon-otlp` | OpenTelemetry-compatible agents (Alloy, Vector, Fluent Bit, OTel Collector; daemon only) |
| Plain text | `plain` | always on | Unstructured lines, fallback for keyword-only rules |
| Auto-detect | `auto` (default) | always on | When you do not know what you will get |

Default `cargo install` builds include JSON, syslog, and plain text (`daemon` only among optional features). logfmt, CEF, EVTX, and OTLP are feature-gated. Prebuilt release archives and the GHCR Docker image are built with `--all-features`, so those formats are available out of the box there.

## File inputs

{{ added "unreleased" }}

You can mix formats in a directory or repeat `-e @path`, for example `rsigma engine eval -r rules/ -e @logs/ -e @events.jsonl`. Eval chooses a reader for each file using the same case-insensitive extension rules as `rule backtest`:

- `.evtx` uses the Windows Event Log reader and the selected [EVTX shape](#choose-a-record-shape) for every file, including files in subdirectories.
- `.ndjson` and `.jsonl` always use JSON, one object per line.
- Other files use `--input-format` (default `auto`).

With [logsource routing](logsource-routing.md) enabled, only EVTX files default to `product: windows`. An event's product or an explicit `--event-logsource` product takes precedence. Only `flat` and `both` EVTX records promote `TimeCreated` ahead of the other [timestamp defaults](#timestamp-extraction). Explicit `--timestamp-field` values come first for every file. NDJSON keeps its usual defaults regardless of file order.

Each file has independent correlation windows. See [Directories and multiple files](evaluating-rules.md#directories-and-multiple-files) for traversal order and how to correlate across files.

## JSON/NDJSON

JSON is the universal default. Each line is parsed as a single JSON object and evaluated as one event.

```bash
cat events.ndjson | rsigma engine eval -r rules/ --input-format json
rsigma engine daemon -r rules/ --input http --input-format json
```

Fields are accessed both as flat keys (`"process.command_line"`) and as dot-notation paths (`process.command_line` -> `process.command_line` literal, then fallback to nested `{"process": {"command_line": "..."}}`). The flat key takes priority when both are present.

Use `--jq` or `--jsonpath` to extract events from inside an envelope:

```bash
rsigma engine eval -r rules/ --jq '.records[]' < envelope.ndjson
rsigma engine eval -r rules/ --jsonpath '$.event' -e '{"ts":"...","event":{"CommandLine":"whoami"}}'
```

For full event extraction details and array-unwrap semantics, see [Evaluating Rules](evaluating-rules.md#event-extraction-with-jq-and-jsonpath).

## Syslog

Both RFC 3164 (BSD) and RFC 5424 are supported.

```bash
tail -f /var/log/syslog | rsigma engine eval -r rules/ --input-format syslog
```

### Header fields

The header fields are readable under one namespace, with the same names whether the message body is plain text or a JSON object: {{ added "0.29.0" }}

| Field | From |
|-------|------|
| `syslog.timestamp` | The header timestamp, RFC 3339 |
| `syslog.hostname` | HOSTNAME |
| `syslog.appname` | APP-NAME (RFC 5424) or the tag (RFC 3164) |
| `syslog.procid` | PROCID or the PID in the tag |
| `syslog.msgid` | MSGID |
| `syslog.facility`, `syslog.severity` | The priority value |
| `syslog.sd.<id>.<param>` | Each RFC 5424 structured-data parameter |

The message body can neither replace these fields nor supply one the header lacks, so a rule on `syslog.hostname` or `syslog.appname`, and a correlation grouped on them, behaves the same for every body shape. A repeated structured-data parameter keeps its first value.

Each body shape also keeps the names it had before:

- **Plain body:** `timestamp`, `hostname`, `appname`, `procid`, `msgid`, `facility`, `severity`, each structured-data parameter as `<id>.<param>`, and the body as `_raw`. A structured-data parameter whose `<id>.<param>` would be a `syslog.*` header name (an element with ID `syslog` and a parameter named after a header field, or an ID starting with `syslog.sd.`) is kept only as `syslog.sd.<id>.<param>`. The retained event holds these fields plus the `syslog.*` names. {{ added "0.29.0" }}
- **JSON body:** the body's own fields, plus `timestamp`, `hostname`, `appname`, `procid`, `msgid`, `facility`, and `severity` as on a plain body, `syslog_timestamp`, `syslog_hostname`, `syslog_appname`, `syslog_procid`, `syslog_msgid`, `syslog_facility`, `syslog_severity`, and `sd.<id>.<param>` for each header value present. {{ added "0.29.0" }}

On a JSON body, only body content that could answer a header name moves to `body.<key>`; every other body key stays where it is: {{ added "0.29.0" }}

- A top-level `syslog` key moves whole to `body.syslog`, whatever its value: an object, an array (a field path reads every element of an array, so `{"syslog": [{"hostname": "x"}]}` could otherwise answer `syslog.hostname`), or a scalar. A path below it, such as `body.syslog.note`, does not resolve; match `body.syslog` itself.
- A top-level `syslog.<field>` key (one of the seven header fields above) or `syslog.sd.<...>` key moves, so `{"syslog.hostname": "x"}` becomes `body.syslog.hostname`.
- A top-level key with an older name of a fixed header field (`timestamp`, `hostname`, `appname`, `procid`, `msgid`, `facility`, `severity`, and their `syslog_<field>` forms) always moves, whether or not the header has that field, so `{"hostname": "x"}` becomes `body.hostname`.
- A top-level `sd.<id>.<param>` key moves only when the header writes that name.

So every name of a fixed header field holds the header's value or nothing, whatever the body holds, and the same is true of the `syslog.sd.*` names. Before, a JSON body field named `hostname`, `timestamp`, and so on kept its own value, and one named `syslog_<field>` did when the header had no such field. New rules should use the `syslog.*` names, which work for both body shapes.

Correlation windows read the header timestamp by default for both shapes, since `timestamp` now holds the header's value on a JSON body too, and `syslog.timestamp` follows `timestamp` in the default [timestamp fields](#timestamp-extraction). A JSON body's own `@timestamp` still comes first; put `--timestamp-field syslog.timestamp` first to time every line by the relay's header. A body's own `timestamp` is at `body.timestamp`; add `--timestamp-field body.timestamp` to time JSON bodies by it.

### Timezone handling

RFC 3164 syslog does not carry a timezone. RSigma assumes UTC by default. Override with `--syslog-tz`:

```bash
tail -f /var/log/syslog | rsigma engine eval -r rules/ --input-format syslog --syslog-tz +05:30
```

The value is a fixed offset in `+HH:MM`/`-HH:MM` form (`+05:30`, `-08:00`). Compact forms like `+0530` are rejected. For ambiguity-free parsing, prefer RFC 5424 sources that carry the offset inline.

### UTF-8 BOM handling

RFC 5424 section 6.4 says a UTF-8 `MSG` should begin with a byte order mark (`U+FEFF`, bytes `EF BB BF`) as an encoding marker, not as content. RSigma strips a single leading BOM from the message body by default, so it does not leak into the `_raw` field, break anchored matchers (`startswith`, exact equality), or block embedded-JSON detection (a BOM-prefixed JSON payload is parsed as JSON rather than degrading to a raw string).

To keep the message byte-for-byte instead, pass `--syslog-strip-bom false` (or set `input.syslog_strip_bom: false`/`eval.syslog_strip_bom: false` in the config file).

```bash
tail -f /var/log/syslog | rsigma engine eval -r rules/ --input-format syslog --syslog-strip-bom false
```

### Auto-detect validation

When `--input-format auto`, RSigma only attempts syslog on lines that start with `<` (a priority field). The parse must then yield structured fields beyond `_raw` before the line is accepted as syslog. Random text that happens to begin with a number does not get misparsed.

## logfmt (feature-gated)

`logfmt` is the `key=value key="quoted value"` format used by Go services. Hand-rolled parser, zero external dependencies, supports escaped quotes and bare keys.

Inside a quoted value, `\"` is a literal quote and `\\` a literal backslash; any other backslash, including one at the end of an unterminated value, is kept as written. Values are UTF-8 text, so `user="José"` and `user=José` yield the same `José`, and a rule with a non-ASCII value matches either form. {{ added "0.29.0" }}

```bash
rsigma engine eval -r rules/ --input-format logfmt < app.log
```

Build with the `logfmt` feature:

```bash
cargo install --locked rsigma --features logfmt
```

A key that appears more than once keeps its first value, for rules, for the retained event, and for selectors and templates alike. The daemon counts the dropped repeats in `rsigma_input_duplicate_fields_total`. {{ added "0.29.0" }}

Auto-detect does not consider logfmt because the format is ambiguous against plain text. Pass `--input-format logfmt` explicitly.

## CEF/ArcSight (feature-gated)

[Common Event Format](https://learn.microsoft.com/en-us/azure/sentinel/cef-name-mapping) is the ArcSight-style pipe-delimited header plus key/value extensions. Hand-rolled parser handles the full spec including `\=`, `\n`, `\\` escapes, and CEF wrapped in syslog (the parser locates the `CEF:0|` start automatically).

```bash
rsigma engine eval -r rules/ --input-format cef < arcsight.log
```

The parser produces:

- `cef_version`, `deviceVendor`, `deviceProduct`, `deviceVersion`, `signatureId`, `name`, and `severity` (the seven header fields).
- Every extension key/value pair as a top-level field.

An extension never replaces a header field: an extension named `name`, `severity`, or another header field name is dropped, and a repeated extension key keeps its first value. Rules, the retained event, selectors, and templates all see the same value, and the daemon counts the dropped keys in `rsigma_input_duplicate_fields_total`. {{ added "0.29.0" }}

In header fields `\|` is a literal pipe and `\\` a literal backslash; in extension values `\=`, `\\`, `\n`, and `\r` unescape to `=`, `\`, a newline, and a carriage return. Any other backslash, including a trailing one, is kept as written. Header and extension values are UTF-8 text, so vendor names, user names, and messages in any script reach rules unchanged. {{ added "0.29.0" }}

Build with the `cef` feature:

```bash
cargo install --locked rsigma --features cef
```

## EVTX (Windows Event Log, feature-gated)

RSigma reads binary Windows Event Log files directly and recognizes the `.evtx` extension case-insensitively. By default, rules see top-level Windows fields such as `EventID`, `Channel`, and `TargetUserName`. **If your rules, filters, or pipelines use `Event.System.*` or `Event.EventData.*`, pass `--evtx-shape nested` to keep the previous layout.** {{ added "unreleased" }}

```bash
rsigma engine eval -r rules/ -e @security.evtx
rsigma engine eval -r nested-rules/ -e @security.evtx --evtx-shape nested
rsigma engine eval -r mixed-rules/ -e @security.evtx --evtx-shape both
```

```powershell
rsigma engine eval -r rules/ -e @C:\Windows\System32\winevt\Logs\Security.evtx
```

### Choose a record shape

`--evtx-shape` applies to `.evtx` files in [`engine eval`](../cli/engine/eval.md), [`rule backtest`](../cli/rule/backtest.md), [`rule draft`](../cli/rule/draft.md) (including the baseline), and [`rule tune`](../cli/rule/tune.md) (both corpora). For `engine eval`, the flag overrides [`eval.evtx_shape`](../reference/configuration.md). {{ added "unreleased" }}

- `flat` (default) exposes fields such as `EventID` and `TargetUserName` at the top level.
- `nested` preserves the original `Event` object. Rules read `Event.System.EventID` and `Event.EventData.TargetUserName` instead.
- `both` adds the flat fields alongside the untouched `Event` object. Use it when one ruleset mixes both naming conventions. It uses more memory, and keyword searches scan duplicated values twice.

With `flat`, a rule that still references `Event.*` after pipelines run triggers a warning on stderr. Check your field mappings as well as the original rule.

### Flat field names

For example, a Windows Security logon record with `--evtx-shape flat` includes these fields: {{ added "unreleased" }}

```json
{
  "EventID": 4624,
  "Channel": "Security",
  "Computer": "WIN-HOST-01",
  "Provider_Name": "Microsoft-Windows-Security-Auditing",
  "TimeCreated": "2016-07-08T18:12:51.681640Z",
  "TargetUserName": "Administrator",
  "LogonType": 3
}
```

`flat` and `both` promote the immediate children of `Event.EventData` and `Event.UserData` to the top level. Unnamed `Data` arrays stay under `Data`. Spaced `EventData` fields such as Defender's `New Value` also appear as `NewValue`. A provider wrapper such as `UserData.Operation_ClientFailure` stays intact, and its `Operation` field also appears at the top level. These extra names never replace a direct field from the same section.

The reader maps `Event.System` to these names:

| Source under `Event.System` | Top-level fields |
|-----------------------------|------------------|
| `EventID` (or its `#text` value) and its `Qualifiers` attribute | `EventID`, `Qualifiers` |
| `Provider` attributes | `Provider_Name`, `Guid`, `EventSourceName` |
| `TimeCreated.#attributes.SystemTime` | `TimeCreated` |
| `Security` and `Correlation` attributes | `UserID`, `ActivityID` |
| `Execution` attributes | `Execution_ProcessID`, `Execution_ThreadID` |
| Other system fields, unchanged | `Channel`, `Computer`, `EventRecordID`, `Level`, `Task`, `Opcode`, `Keywords`, `Version` |

Only `System` can supply `EventID`, `Channel`, `Provider_Name`, `Computer`, and `TimeCreated`. If a reserved field is missing from `System`, it stays absent. In `both`, `Event` always holds the original tree. For other name collisions, `EventData` wins over `UserData`, which wins over `System`.

The reader supplies these fields without a pipeline. For Sysmon logs, [`-p sysmon`](../reference/builtin-pipelines.md#sysmon) adds `EventID` conditions to rules by category. Use `ecs_windows` only for events already in Elastic Common Schema.

### Correlation timestamps

For `flat` and `both`, correlation tries explicit timestamp fields first, then `TimeCreated`, then the remaining [timestamp defaults](#timestamp-extraction) such as `@timestamp`. If none parses, the configured timestamp fallback applies. {{ added "unreleased" }}

For `nested` only, specify the full path to use the Windows event time:

```bash
rsigma engine eval -r nested-rules/ -e @security.evtx --evtx-shape nested --timestamp-field 'Event.System.TimeCreated.#attributes.SystemTime'
```

### Reading EVTX files

Build with the `evtx` feature (not on by default for `cargo install`; included in release binaries and the Docker image via `--all-features`):

```bash
cargo install --locked rsigma --features evtx
```

The EVTX reader decodes chunks in parallel and yields records in file order without loading the whole file. `engine eval` and `rule backtest` evaluate detections in bounded batches on regular files. See [Offline file evaluation](performance-tuning.md#offline-file-evaluation) to set the worker count. {{ added "unreleased" }}

Use `engine eval -e @file.evtx` or `rule backtest --corpus file.evtx`. There is no `--input-format evtx` for stdin. `engine eval` prints its summary to stderr.

## OTLP (daemon only, feature-gated)

OpenTelemetry Protocol log ingestion is wired into the daemon's API server, not the `--input` flag. Agents POST to `/v1/logs` over HTTP (protobuf or JSON, optionally gzipped) or call the gRPC `LogsService/Export` on the same port.

```bash
rsigma engine daemon -r rules/ --input http --api-addr 127.0.0.1:9090
```

When the daemon is built with `daemon-otlp`, the OTLP endpoints are always active regardless of `--input`. You can pair OTLP ingestion with NATS or stdin input on the same daemon. OTLP records are decoded as JSON whatever `--input-format` is set to; the flag applies to the primary source only. {{ added "0.29.0" }}

```bash
curl -X POST http://localhost:9090/v1/logs \
    -H 'Content-Type: application/x-protobuf' \
    --data-binary @export_logs_request.pb

curl -X POST http://localhost:9090/v1/logs \
    -H 'Content-Type: application/json' \
    -d '{"resourceLogs":[...]}'
```

LogRecord fields are flattened into a JSON event:

- `timestamp` from `time_unix_nano`, ISO 8601.
- `observed_timestamp` from `observed_time_unix_nano`.
- `severity_text`, `severity_number` preserved as-is.
- `body` from the LogRecord body (string, map, or array).
- `trace_id`, `span_id` as hex strings.
- LogRecord attributes flattened to top-level keys (unprefixed; primary detection target).
- `resource.*` from `Resource.attributes`.
- `scope.name`, `scope.version` from `InstrumentationScope`.

Key-value map bodies are flattened to top-level fields so a Sigma rule against `EventID` works against an OTLP log whose `body` is `{"EventID": 4625, ...}`.

A body map key or attribute that names a record field (`timestamp`, `observed_timestamp`, `severity_number`, `severity_text`, `trace_id`, `span_id`, `body`, or `@timestamp`, even when the record leaves that field unset), a resource attribute path, or `scope.name` or `scope.version` is kept under `attr.<key>` instead, so content can neither replace record metadata nor supply a record, resource, or scope value the record does not carry. Every other key keeps its name. [OpenTelemetry Integration](otlp-integration.md) lists exactly which names move. {{ added "0.29.0" }}

Build with `daemon-otlp`:

```bash
cargo install --locked rsigma --features daemon-otlp
```

For agent configurations (Alloy, Vector, Fluent Bit, OpenTelemetry Collector), see [OTLP Integration](otlp-integration.md).

## Plain text

The fallback. Each line wraps as a `PlainEvent`, for keyword matching. Use this when your inputs are unstructured log lines and rules use field-less `keywords:` blocks.

```bash
rsigma engine eval -r rules/ --input-format plain < unstructured.log
```

Plain text is the fastest format because there is no structured parsing. Keywords match anywhere in the line. The line is also the field `_raw`, as on a syslog event with a plain body, so a selection on `_raw` matches it, and the retained event, selectors, and templates read the same value. Every other field is absent. {{ added "0.29.0" }}

## Auto-detect

The default. Each line is tried as JSON (when it starts with `{` or `[`), then as syslog (when it starts with `<` and yields structured fields), then falls back to plain text:

```bash
rsigma engine eval -r rules/ < mixed.log
rsigma engine daemon -r rules/ --input http --input-format auto
```

Auto-detect adds roughly 1 microsecond of overhead per line for the format probe. For homogeneous high-volume streams, explicitly specifying `--input-format json` (or whatever your source produces) avoids that overhead and prevents ambiguous lines from being misclassified.

logfmt and CEF are not part of the auto-detect chain because they overlap too much with arbitrary plain text. Pass them explicitly.

## Timestamp extraction

Correlation windows need a timestamp. RSigma tries a configurable list of fields in order, taking the first non-empty value that parses. For [flat and combined EVTX records](#correlation-timestamps), `TimeCreated` moves to the front of the defaults. Otherwise the default list is:

1. `@timestamp` (ECS, Elastic-style)
2. `timestamp`
3. `syslog.timestamp` (the syslog header) {{ added "0.29.0" }}
4. `EventTime` (Sysmon)
5. `TimeCreated` (Windows Event Log)
6. `eventTime` (Okta, AWS CloudTrail)

Prepend your own with `--timestamp-field` (repeatable):

```bash
rsigma engine daemon -r rules/ --timestamp-field time --timestamp-field _ts
```

Or set the engine-level default in a pipeline with `set_custom_attribute`:

```yaml
transformations:
  - id: my_timestamp
    type: set_custom_attribute
    attribute: rsigma.timestamp_field
    value: time
```

### Accepted formats

| Format | Example |
|--------|---------|
| RFC 3339 | `2026-05-15T14:30:00Z`, `2026-05-15T14:30:00+02:00` |
| ISO 8601 without zone | `2026-05-15T14:30:00`, `2026-05-15T14:30:00.123` |
| Space-separated | `2026-05-15 14:30:00`, `2026-05-15 14:30:00.123` |
| Epoch seconds | `1747315800` |
| Epoch milliseconds | `1747315800000` (auto-detected when value > 10^12) |

The time-part modifiers (`|minute`, `|hour`, `|day`, `|week`, `|month`, `|year`) read a field value with the same formats. {{ added "0.25.0" }}

When an event has no parseable timestamp, the correlation engine falls back to the wall clock by default. A value before 1970, a non-finite number, or a date past the representable range is not parseable; the engine tries the next timestamp field instead. {{ added "0.25.0" }} Pass `--timestamp-fallback skip` to instead drop the event from correlation state updates (detections still fire). The `skip` mode is the right choice for forensic replay of historical data, where wall-clock substitution would corrupt the temporal windows.

## When to use which format

| Situation | Pick |
|-----------|------|
| Modern application logs | JSON, with `--jq '.event'` if wrapped |
| Sysmon, Winlogbeat, ECS-shaped events | JSON, often paired with the `ecs_windows` builtin pipeline |
| Offline forensics on an EVTX file | `@file.evtx` |
| Cisco/Palo Alto/network appliance | syslog |
| ArcSight, McAfee export | CEF (`--features cef`) |
| Go service writing `key=value` logs | logfmt (`--features logfmt`) |
| OTel-instrumented service | OTLP via `/v1/logs` |
| Do not know yet | `auto` |
| Highest throughput, fields are guaranteed | `json` explicitly (no auto-detect overhead) |
| Keyword search on free-form text | `plain` |

## See also

- [Evaluating Rules](evaluating-rules.md) for event extraction with `--jq`/`--jsonpath`.
- [Streaming Detection](streaming-detection.md) for daemon input modes and back-pressure tuning.
- [OTLP Integration](otlp-integration.md) for the agent configurations on the producer side.
- [Feature Flags reference](../reference/feature-flags.md) for the `logfmt`, `cef`, `evtx`, `daemon-otlp` feature gates.
- [Custom Attributes reference](../reference/custom-attributes.md) for the timestamp-field override.
- [Adding input formats](../developers/adding-input-formats.md) for shipping a new line parser behind a Cargo feature.
