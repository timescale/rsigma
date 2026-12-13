---
description: "Reference for rsigma engine eval: evaluate Sigma detection and correlation rules against files, directories, stdin, or a single inline JSON event."
---

# `rsigma engine eval`

{{ added "0.12.0" }}

Evaluate Sigma rules against files, directories, stdin, or a single inline JSON event.

## Synopsis

```text
rsigma engine eval [OPTIONS] [--rules <RULES> | --ruleset <NAME> [--ruleset <NAME> ...]]
```

## Description

Loads rules from a file or directory, optionally applies one or more processing pipelines, reads events from `--event` (or stdin), and writes matched `EvaluationResult` JSON to stdout. Exits when the event source is exhausted.

Each file starts with empty correlation state, including when you use `--schema-routing` or `--ruleset`. Eval finalizes correlations once at the end of each file. It never merges files into a single timeline. {{ added "unreleased" }} To carry correlation windows between runs, use [daemon batch runs](daemon.md#batch-runs).

For regular NDJSON and EVTX files passed with `-e @path`, the engine evaluates detections in bounded parallel batches. Correlation and output follow input order. When reading stdin, the engine processes each event as it arrives, even when you redirect a file with `< events.ndjson`. {{ added "unreleased" }}

NDJSON from stdin or `@path` is read one event per line, as the daemon reads stdin: a line over 1 MiB is skipped with a note on stderr, a line that is not valid UTF-8 is evaluated with the invalid bytes replaced by `U+FFFD`, and a read error ends the input after the lines before it. Skipped lines still count in the `Processed N events` summary. {{ added "0.29.0" }}

This is the right tool for ad-hoc threat hunting, forensic replay over `.evtx` and NDJSON files, and any "run rules against this data, then exit" workflow. For a long-running daemon with hot-reload and metrics, use [`engine daemon`](daemon.md). For per-rule assertions over a corpus (a CI fixture harness with expected-vs-actual fire counts and a JUnit report), use [`rule backtest`](../rule/backtest.md).

For a narrative tutorial see [Evaluating Rules](../../guide/evaluating-rules.md).

## Flags

### Required

| Flag | Description |
|------|-------------|
| `-r, --rules <RULES>` | Path to a Sigma rule file or directory of rules (recursive). May also be supplied via `eval.rules` in a config file. Conflicts with `--ruleset`. Each real file loads once, and links that resolve outside the directory are skipped with a warning unless the global `--follow-external-links` is set ([Directory loading](../../reference/security.md#directory-loading)). {{ added "0.29.0" }} Also reads [IR documents](../../guide/ir-documents.md), alone or in directories and ruleset sources. {{ added "0.30.0" }} |
| `--ruleset <NAME>` | Named ruleset from the configuration to evaluate. Repeatable: several rulesets are evaluated side by side and every result carries its ruleset name. May also be supplied via `eval.ruleset` (one name) or `eval.rulesets` (several names, with optional `when` schema bindings). Conflicts with `--rules`. {{ added "0.28.0" }} |

### Configuration

| Flag | Default | Description |
|------|---------|-------------|
| `--config <PATH>` | unset | Load a specific YAML config file instead of running the [discovery chain](../../reference/configuration.md#discovery). CLI flags still take precedence over file values. |
| `--dry-run` | off | Print the effective `eval` section (defaults < file < env) and exit `0` without evaluating anything. |

### Input selection

| Flag | Default | Description |
|------|---------|-------------|
| `-e, --event <EVENT>` | stdin | Pass one inline JSON event or repeat `-e @path` for files and directories. You cannot repeat inline JSON or mix it with paths. {{ added "unreleased" }} |
| `--evtx-shape <flat\|nested\|both>` | `flat` | Choose the [EVTX record shape](../../guide/input-formats.md#choose-a-record-shape) before event extraction. Overrides `eval.evtx_shape`. {{ added "unreleased" }} |
| `--jq <JQ>` | unset | `jq` filter to extract the event payload from each input object. Example: `--jq '.event'`, `--jq '.records[]'`. Mutually exclusive with `--jsonpath`. The `env` builtin is not available. {{ added "0.27.0" }} Neither are `halt` and `halt_error`, which would end the process. {{ added "0.29.0" }} |
| `--jsonpath <JSONPATH>` | unset | JSONPath ([RFC 9535](https://www.rfc-editor.org/rfc/rfc9535)) query to extract the event payload. Example: `--jsonpath '$.event'`, `--jsonpath '$.records[*]'`. |
| `--input-format <FORMAT>` | `auto` | Input log format: `auto`, `json`, `syslog`, `plain`. With the `logfmt` and `cef` features: also `logfmt`, `cef`. |
| `--syslog-tz <OFFSET>` | `+00:00` | Timezone offset for RFC 3164 syslog parsing. Format: `+HH:MM` or `-HH:MM`. |
| `--syslog-strip-bom <BOOL>` | `true` | Strip a leading UTF-8 BOM (`U+FEFF`) from RFC 5424 syslog messages. RFC 5424 treats the BOM as an encoding marker, not content. Pass `--syslog-strip-bom false` to keep it byte-for-byte. |

Eval processes `@path` arguments in command-line order. It walks each directory recursively and sorts files by relative path within that directory. The [file extension](../../guide/input-formats.md#file-inputs) selects the reader for each file. {{ added "unreleased" }}

### Pipeline

| Flag | Description |
|------|-------------|
| `-p, --pipeline <PIPELINES>` | Processing pipeline(s) to apply. Accepts the builtin names (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`) or YAML file paths. Repeatable; applied in priority order. |

Dynamic sources referenced by pipelines are not resolved by `engine eval`. Dynamic references stay unresolved and a stderr note points you at [`pipeline resolve`](../pipeline/resolve.md) or [`engine daemon`](daemon.md).

### Runtime placeholders

| Flag | Default | Description |
|------|---------|-------------|
| `--runtime-placeholders <POLICY>` | `warn` | What to do with rules that fill [`expand` placeholders](../../reference/modifiers.md#placeholders-and-expand) from event fields at match time, which an event without those fields never matches. `warn` prints one line per rule to stderr after loading, `allow` prints nothing, and `reject` refuses the rules as compile errors and exits `2`. `-q` silences the warning too. Config key: `eval.runtime_placeholders`. {{ added "0.29.0" }} |
| `--runtime-placeholder-budget <STEPS>` | `1000000` | Steps one rule evaluation may spend on runtime placeholder and `fieldref` comparisons; see [Runtime placeholder budget](../../reference/modifiers.md#runtime-placeholder-budget). A comparison that runs out is undecided: a rule left undecided fires with `"evaluation": "undecided_budget"`, a filter left undecided does not suppress the detection, and each rule that ran out is named on stderr when the input ends (`-q` silences it). Config-file equivalent: `eval.runtime_placeholder_budget`. {{ added "0.29.0" }} |

The warning names the rule, its id, and its placeholders: {{ added "0.29.0" }}

```text
warning: rule 'ADCS - Certighost CDC Chase Certificate Request (CVE-2026-54121)' (c4a1f389-2e6b-4d9a-8f0c-b73e5a12d947) fills %known_cdcs% from event fields at match time; an event without those fields does not match the item. Define them with a value_placeholders pipeline to use fixed values, or pass --runtime-placeholders allow to silence this.
```

A rule whose runtime placeholder matches ran out of the budget is named once the input ends: {{ added "0.29.0" }}

```text
warning: rule 'Known DCs' (6b1b0a52-0000-4000-8000-000000000001) ran out of its runtime placeholder budget of 5 steps on 1 event; a rule left undecided fired with evaluation undecided_budget and a filter left undecided did not suppress it. Raise --runtime-placeholder-budget to let them finish.
```

### Output

The global `--output-format`, `--color`, `--quiet`, and `--no-stats` flags apply here too; see [Output Formats](../../reference/output.md). The flags below are eval-specific.

Eval checks all input paths and discovered files before creating or truncating `--output` or `eval.output`. The destination must be outside every input directory, even for a new file, and cannot refer to any input file, including through a symlink or hard link. These checks do not cover shell redirection (`>`), which opens the file before eval starts. {{ added "unreleased" }}

| Flag | Default | Description |
|------|---------|-------------|
| `-o, --output <PATH>` | stdout | Write detection and correlation results to a file instead of stdout. Eval flushes the file on exit, including when `--fail-on-detection` exits with code 1. Results use `--output-format` when set and NDJSON otherwise; `--pretty` still applies. The summary and diagnostics stay on stderr. Config key: `eval.output`. {{ added "0.25.0" }} |
| `--finding-format <FORMAT>` | `native` | `native` or `ocsf`. `ocsf` emits one class-2004 Detection Finding per match and composes with `json` or `ndjson`. `table`, `csv`, and `tsv` are a config error. Config key: `eval.finding_format`. {{ added "0.28.0" }} |
| `--ocsf-version <VERSION>` | `1.1.0` | `1.1.0` or `1.3.0`. Requires `--finding-format ocsf`. Config key: `eval.ocsf_version`. {{ added "0.28.0" }} |
| `--pretty` | off | Pretty-print JSON output. Kept for backwards compatibility; equivalent to `--output-format json` with pretty-printing on. |
| `--emit-detections` | off | Emit output for rules that only feed correlations, including correlations referenced by another correlation. By default, referenced rules are emitted only when a referencing correlation has top-level `generate: true`. {{ added "0.24.0" }} |
| `--no-detections` | off | Deprecated compatibility flag. Correlation-only detections are suppressed by default. |
| `--include-event` | off | Embed the full event JSON in every `EvaluationResult`. Equivalent to setting `rsigma.include_event: "true"` per-rule. |
| `--match-detail <LEVEL>` | `off` | Match-detail verbosity: `off` (field + value only), `summary` (adds matcher kind, selection, case sensitivity, and reports keyword/absence matches), or `full` (also records the matched pattern). See [Evaluating Rules](../../guide/evaluating-rules.md#match-detail). |

### Correlation behavior

| Flag | Default | Description |
|------|---------|-------------|
| `--suppress <DURATION>` | unset | Suppress duplicate correlation alerts within the window (`5m`, `1h`, `30s`). |
| `--action <ACTION>` | `alert` | Post-fire action for correlations: `alert` (keep state, re-alert on next match) or `reset` (clear window state). |
| `--correlation-event-mode <MODE>` | `none` | Whether to embed contributing events in correlation output: `none`, `full` (deflate-compressed full bodies), `refs` (timestamp + ID only). Results with events also carry `event_sources`, and chained correlations carry the events their child correlations retained. {{ added "0.28.0" }} |
| `--max-correlation-events <N>` | `10` | Cap on stored events per correlation window when `--correlation-event-mode` is not `none`. Oldest evicted. A chained parent applies its own cap to the events its children deliver. {{ added "0.28.0" }} |
| `--max-state-entries <N>` | `100000` | Hard cap on correlation state entries across all correlations and group keys. When reached, the stalest entries are evicted to 90% capacity and a warning is logged. Absence groups with a pending obligation or an armed deadman do not count; `--max-absence-entries` bounds them. {{ added "0.29.0" }} |
| `--max-group-entries <N>` | unset | Cap on retained entries within a single correlation group's window state. Bounds within-window growth of chatty groups; oldest entries are dropped (session windows keep their span anchor). Unset = 10,000, raised to one more than the largest threshold of an `event_count` or `value_count` condition. {{ added "0.29.0" }} Equivalent to the `rsigma.max_group_entries` custom attribute. |
| `--max-absence-entries <N>` | `100000` | Hard cap on absence groups with a pending obligation or an armed deadman. A hit that would make a group pending at the cap is refused and counted instead of evicting a pending deadline. {{ added "0.29.0" }} Must not be larger than `--max-state-entries`, or eval exits with code 3; left at its default, it follows a lower `--max-state-entries`. {{ added "0.29.0" }} |
| `--max-future-skew <DURATION>` | `5m` | How far an event timestamp may be ahead of the wall clock. An event further ahead is skipped for correlation (detections still fire); a smaller lead is clamped to the wall clock. {{ added "0.29.0" }} |
| `--absence-max-lag <DURATION>` | `0s` | How long an absence deadline may be held while the log sources of its negated rules lag behind the tenant clock. An obligation fires once every negated source has passed its deadline, and at the latest when the tenant clock passes the deadline plus this lag. `0s` fires on the tenant clock alone. Equivalent to the `rsigma.absence_max_lag` custom attribute, which overrides it per correlation. See [Late and delayed events](../../guide/correlations.md#late-and-delayed-events). {{ added "0.30.0" }} |
| `--absence-retract <DURATION>` | unset | How long after its deadline a fired absence alert can be retracted. A negated hit that arrives late within that horizon emits one result with `absence.status: retracted` for each alert it withdraws. Unset never retracts. Equivalent to the `rsigma.absence_retract` custom attribute, which overrides it per correlation. {{ added "0.30.0" }} |
| `--reorder-window <DURATION>` | `0s` | Event-time window for reordering correlation input. Each event's correlation input is held until the tenant's watermark (its newest event time minus the window) passes it, then applied in event-time order; detections are emitted at once. An event already behind the watermark is applied at once and counted as late. `0s` applies correlation input as it arrives. {{ added "0.30.0" }} |
| `--max-reorder-events <N>` | `100000` | Most correlation events held for reordering, across all tenants. At the cap, the incoming event's tenant releases its oldest held event early, or applies the event at once when it holds none. Must be at least 1 when `--reorder-window` is set. {{ added "0.30.0" }} |
| `--maintenance <PATH>` | unset | [Maintenance file](../../reference/configuration.md#maintenance-file) with windows that suppress correlation alerts. Windows are compared with the event-time clock, so a replay honors the windows that applied when the events happened; the file's API limits have no effect here. A file that fails to load exits with code 3, and without correlation rules eval warns and ignores it. {{ added "0.30.0" }} |
| `--timestamp-field <FIELD>` | unset | Field name to prepend to the timestamp extraction priority list. Default list: `@timestamp`, `timestamp`, `syslog.timestamp`, `EventTime`, `TimeCreated`, `eventTime`. Repeatable. The syslog header timestamp, `syslog.timestamp`, is in the default list. {{ added "0.29.0" }} For `flat` and `both` EVTX records, `TimeCreated` comes before the other defaults but after explicit fields. {{ added "unreleased" }} |
| `--timestamp-fallback <MODE>` | `wallclock` | If no timestamp parses, `wallclock` uses the current time and `skip` excludes the event from correlation. Detection rules still run. Overrides `eval.timestamp_fallback`. {{ added "unreleased" }} |
| `--dump-correlation-state` | off | After replaying all events and finalizing pending absence obligations, print the final correlation window state (per correlation and group: current aggregate vs threshold, window entries, last alert, seconds to eviction) to stderr as JSON, for offline "why didn't it fire?" diagnosis. Correlation mode only; ignored with `--schema-routing`. In ruleset mode the output is keyed by ruleset name, even with one ruleset, and it is printed with `--schema-routing` too and for rulesets without correlations. {{ added "0.28.0" }} Absence groups report their pending obligations, the next deadline, an armed deadman deadline, and the tenant clock. {{ added "0.29.0" }} Each absence correlation also lists the log sources of its negated rules (`negated_sources`), and each absence group the oldest clock among those sources (`absence.source_clock`), its fired alerts that a late hit can still retract (`window.Absence.fired`), and the obligations a chained child's alert cancelled (`window.Absence.cancelled_by_child`). Outside ruleset mode the output also carries `source_clocks` (per tenant, every tracked source's clock and the reorder `watermark`), `reorder_held` (events the reorder buffer still holds, zero once finalize has drained it), and `maintenance` (the loaded windows, in the [`GET /api/v1/maintenance`](../../reference/http-api-state.md#get-apiv1maintenance) shape). {{ added "0.30.0" }} |

At end of input, eval releases the events the reorder buffer still holds and fires the absence obligations still pending in deadline order, including obligations that a chained child's alert, fired in this step, opens in an absence parent. {{ added "0.30.0" }}

### Performance (advanced)

| Flag | Default | Description |
|------|---------|-------------|
| `--detect-threads <N>` | `RAYON_NUM_THREADS`, then Rayon's default | Number of workers for file-based detection and EVTX decoding. Must be at least 1. CLI only. See [Offline file evaluation](../../guide/performance-tuning.md#offline-file-evaluation). {{ added "unreleased" }} |
| `--bloom-prefilter` | off | Enable per-field bloom filter over positive substring needles. Useful for IOC-heavy rule sets against mostly-non-matching telemetry. See [Performance Tuning](../../guide/performance-tuning.md#bloom-pre-filter-for-substring-heavy-rule-sets). |
| `--bloom-max-bytes <BYTES>` | `1048576` | Memory budget for the bloom index (1 MiB default). No effect without `--bloom-prefilter`. |
| `--cross-rule-ac` | off | Enable the cross-rule Aho-Corasick pre-filter. Available when compiled with the `daachorse-index` Cargo feature. See [Performance Tuning](../../guide/performance-tuning.md#cross-rule-aho-corasick-pre-filter). |

### Field observability (offline coverage report)

The same gap and broken-coverage signals exposed by the daemon's `/api/v1/fields*` endpoints are available offline as a one-shot report:

| Flag | Default | Description |
|------|---------|-------------|
| `--observe-fields` | off | Record the field keys of every evaluated event and emit a coverage report at end-of-run. The report has the same JSON shape as `GET /api/v1/fields`, so the same `jq` queries work against either runtime (suited for CI gap analysis). |
| `--observe-fields-max-keys <N>` | `10000` | Hard ceiling on distinct field names tracked. New keys are dropped after the cap (and counted via `overflow_dropped` in the report). Paths over 512 bytes and the paths past 4,096 (or 256 KiB) in one event are not tracked either, and count in `oversized_keys` and `truncated_events`. {{ added "0.29.0" }} |
| `--observe-fields-report <PATH>` | unset | Write the report to a file. When omitted (and `--observe-fields` is set), the report goes to stderr so detections on stdout stay machine-consumable. |

```bash
# CI: keep stdout for detection NDJSON, stderr for logs, report in its own file
rsigma engine eval -r rules/ -e @events.ndjson \
    --observe-fields \
    --observe-fields-report coverage.json

# Quick interactive run: the report shows up on stderr alongside the
# "Processed N events, M matches." line
rsigma engine eval -r rules/ -e @events.ndjson --observe-fields
```

See [Observability: detection coverage](../../guide/observability.md#detection-coverage-with-observe-fields) for the operator workflow shared with the daemon path.

### Schema routing

Recognize each event's schema and evaluate it against the pipeline-set bound to that schema (instead of applying one pipeline set to every event). See the [Schema Routing](../../guide/schema-routing.md) guide.

| Flag | Default | Description |
|------|---------|-------------|
| `--schema-routing` | off | Classify each event and route it to its schema's bound pipeline-set; detections feed one shared correlation store. |
| `--schema-config <PATH>` | unset | YAML with the `schemas:` signatures and `routing:` bindings (`bindings`, `default_pipelines`, `on_unknown`). |
| `--schema-partition-rules` | off | Gated: compile each platform-locked per-schema engine with only the rules whose product can apply. See [Per-schema rule partitioning](../../guide/schema-routing.md#per-schema-rule-partitioning). |
| `--on-unknown <POLICY>` | `warn` | Policy for events that match no schema: `warn`, `drop`, `passthrough`, or `error`. Overrides the config value. |

These flags may also be supplied via the `eval.schema` block in a [config file](../../reference/configuration.md) (`routing`, `config`, `on_unknown`); a flag always wins over the file.

### Logsource-aware evaluation

Skip rules whose `product`/`service`/`category` conflicts with the event's declared logsource. Conflict-based and fail-open. See the [Logsource-Aware Evaluation](../../guide/logsource-routing.md) guide.

| Flag | Default | Description |
|------|---------|-------------|
| `--logsource-routing` | off | Enable conflict-based logsource pruning. |
| `--logsource-field-map <MAP>` | `product=product,service=service,category=category` | Event field names each dimension is read from, as `product=...,service=...,category=...`. |
| `--event-logsource <LOGSOURCE>` | unset | Static event logsource applied when the field is absent, as `product=windows,...`. With logsource routing enabled, only EVTX files default to `product: windows` when no event or static product is set. |

These flags may also be supplied via the `eval.logsource_routing` block in a [config file](../../reference/configuration.md) (`enabled`, `field_map`, `event_logsource`); a flag always wins over the file.

### CI gating

| Flag | Description |
|------|-------------|
| `--fail-on-detection` | Exit with code `1` when any detection or correlation fires. |
| `--strict-rules` | Exit with code `2` when any rule fails to parse, instead of skipping it. Config key: `eval.strict_rules`. {{ added "0.31.0" }} |

## Several rulesets

{{ added "0.28.0" }}

Repeat `--ruleset` to evaluate several named rulesets over the same events. Each ruleset is resolved independently and keeps its own pipelines and correlation state. Every result carries a `ruleset` field, and the table, CSV, and TSV views gain a leading `RULESET` column.

```bash
rsigma engine eval --ruleset win_a --ruleset win_b --event @events.ndjson
```

The configuration can supply the list, including schema bindings:

```yaml
rulesets:
  win_a:
    sources: [rules/windows]
  cloud:
    sources: [rules/cloud]

eval:
  rulesets:
    - win_a
    - name: cloud
      when:
        schemas: [aws_cloudtrail]
```

`when` binds a ruleset to schema names. A bound ruleset receives only events whose classified schema matches, and events with no classified schema reach only unbound rulesets. A CLI `--ruleset` list replaces the configured list and carries no `when`. Setting `eval.ruleset` and `eval.rulesets` together, or either with `eval.rules`, is a configuration error.

`--schema-routing` is allowed with exactly one ruleset, and only when that ruleset declares no pipelines. `--stats` adds one line per ruleset with detection matches, correlation matches, and, for bound rulesets, skipped events.

## Examples

### Single inline event

```bash
rsigma engine eval -r rules/ -e '{"CommandLine":"cmd /c whoami"}'
```

### NDJSON file with pretty output

```bash
rsigma engine eval -r rules/ --pretty -e @events.ndjson
```

### Directory and additional file

{{ added "unreleased" }}

```bash
rsigma engine eval -r rules/ -e @samples/ -e @events.ndjson -o matches.ndjson
```

### Table view for interactive triage

```bash
rsigma engine eval -r rules/ -e @events.ndjson --output-format table
```

A width-aligned `LEVEL | RULE | TYPE | DETAIL` table appears on stdout. Use `--output-format csv` or `--output-format tsv` to pipe into a spreadsheet instead. See [Output Formats](../../reference/output.md).

Use `--finding-format ocsf` when a downstream collector expects OCSF Detection Finding JSON: stdout receives one class-2004 object per match (pretty-printed on a terminal, compact NDJSON when piped), using the same serializer as the daemon's `?format=ocsf` sink. Add `--ocsf-version 1.3.0` to select the other pinned schema. The flag composes with `--output-format json` or `ndjson` and is rejected with `table`, `csv`, or `tsv`. {{ added "0.28.0" }}

### EVTX file (Windows Event Log)

```bash
rsigma engine eval -r rules/ -e @Security.evtx
rsigma engine eval -r rules/ -p sysmon -e @Microsoft-Windows-Sysmon%4Operational.evtx
rsigma engine eval -r nested-rules/ -e @Security.evtx --evtx-shape nested
```

Requires the `evtx` feature (included in release binaries and the Docker image). The default `flat` shape exposes `EventID`, `Channel`, and fields such as `TargetUserName` directly. If a rule still uses `Event.*` after pipelines run, eval warns on stderr. Pass `--evtx-shape nested` to restore the previous layout for rules, filters, and pipelines, or `--evtx-shape both` for mixed field names. See [EVTX field names and timestamps](../../guide/input-formats.md#evtx-windows-event-log-feature-gated). {{ added "unreleased" }}

### Tail a JSON log file into the engine

```bash
tail -F /var/log/app.json | rsigma engine eval -r rules/
```

### Extract events from a wrapper envelope

```bash
rsigma engine eval -r rules/ --jq '.records[]' < otlp-batch.ndjson
```

### CI fixture: assert nothing matches

```bash
rsigma engine eval -r rules/ --fail-on-detection -e @ci/negative.ndjson
```

Exits `1` if any rule fires. Exits `0` if the fixture stays quiet.

### Apply a builtin pipeline

```bash
rsigma engine eval -r rules/ -p ecs_windows -e '{"process.command_line": "whoami"}'
```

### Correlation with suppression

```bash
rsigma engine eval -r rules/ --suppress 5m --action reset \
    --correlation-event-mode refs --max-correlation-events 50 \
    < security-events.ndjson
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Events processed cleanly. With `--fail-on-detection`, no rule fired. Rules that fail to parse are logged as warnings and skipped, as long as at least one rule loads. |
| `1` | With `--fail-on-detection`, at least one detection or correlation fired. |
| `2` | The rules path or an `--event @path` input could not be read, or a rule failed to compile, including a rule with runtime placeholders under `--runtime-placeholders reject`. {{ added "0.29.0" }} Every rule failed to parse, or, with `--strict-rules`, any rule did. {{ added "0.31.0" }} Use [`rule validate`](../rule/validate.md) for a strict per-rule gate that fails on parse or compile errors. |
| `3` | Configuration error: missing `--rules`/`--ruleset`/`eval.rules`/`eval.ruleset`/`eval.rulesets`, an unknown or broken ruleset, a duplicate name, an unknown `when` schema, an invalid schema-routing combination, bad `-p`, malformed `--suppress`, invalid `--jq` filter, bad logsource options, etc. A malformed `--absence-max-lag`, `--absence-retract`, or `--reorder-window` duration, or a `--maintenance` file that fails to load. {{ added "0.30.0" }} |

## See also

- [Evaluating Rules](../../guide/evaluating-rules.md) for the narrative version with event-extraction patterns and correlation walkthroughs.
- [Input Formats](../../guide/input-formats.md) for JSON, syslog, logfmt, CEF, EVTX, OTLP, plain text, and auto-detect.
- [Processing Pipelines](../../guide/processing-pipelines.md) for `-p` semantics and the builtin pipelines (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`).
- [Performance Tuning](../../guide/performance-tuning.md) for `--detect-threads`, `--bloom-prefilter`, and `--cross-rule-ac`.
- [CI/CD](../../guide/ci-cd.md) for `--fail-on-detection` patterns.
- [Schema Routing](../../guide/schema-routing.md) and [Logsource-Aware Evaluation](../../guide/logsource-routing.md) for the routing flags above.
- [`rule backtest`](../rule/backtest.md) for per-rule corpus assertions and CI reports.
- [`engine daemon`](daemon.md) for the long-running streaming counterpart.
