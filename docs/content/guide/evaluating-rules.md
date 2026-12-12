---
description: "Evaluate Sigma rules against log events with rsigma engine eval: input modes, envelopes, non-JSON formats, correlation, match detail, and CI exit codes."
sandbox: daemon
---

# Evaluating Rules

`rsigma engine eval` runs Sigma rules against events as a one-shot command. Use it for ad-hoc hunting, forensic replay, and CI gates. For a long-running daemon with hot-reload and metrics, see [Streaming Detection](streaming-detection.md).

This page covers event inputs, envelopes and non-JSON formats, correlation flags in eval, stdout shape (`--include-event`, `--match-detail`), debugging misses with `engine explain`, and exit codes for CI.

## Modes of input

Use `-e` (`--event`) to select file inputs or one inline event. Omit it to read stdin.

| Mode | How to invoke | Behavior |
|------|---------------|----------|
| Inline JSON | `--event '{"...": "..."}'` | Parse the argument as a single JSON object and evaluate it. |
| NDJSON file | `--event @path/to/events.ndjson` | Read the file line by line, one event per line. Blank lines are skipped. |
| EVTX file | `--event @path/to/log.evtx` | Parse the Windows Event Log binary file and evaluate each record. Requires the `evtx` feature. |
| Directories and files | `-e @samples/ -e @events.ndjson` | Read each path in argument order. Walk directories recursively, sorting files by relative path. {{ added "unreleased" }} |
| stdin NDJSON | omit `--event` | Evaluate each event as it arrives. Exit after EOF. |

Every mode produces the same `EvaluationResult` JSON on stdout, one object per match (a single event can fire many rules). Stderr carries status lines.

For parallel detection, pass a regular NDJSON or EVTX file with `-e @path`. The engine evaluates bounded batches and keeps correlation and output in input order. Use `--detect-threads` to [set the worker count](performance-tuning.md#offline-file-evaluation). Redirecting a file to stdin still processes one event at a time. {{ added "unreleased" }}

### Inline events

```bash
rsigma engine eval -r rules/ -e '{"CommandLine": "cmd /c whoami"}'
```

Best for spot-checks and tiny CI fixtures. For more than one event, prefer `@file` or stdin so you do not fight shell quoting.

### Event files with the `@file` syntax

```bash
rsigma engine eval -r rules/ -e @events.ndjson
```

The `@` prefix reads from a file instead of treating the argument as inline JSON. The file is streamed line by line, so it can be larger than memory:

- One JSON object per line (no pretty-printed multiline JSON).
- Blank lines and lines starting with `//` are silently skipped, matching how detection engineers tend to keep test fixtures.
- Lines that fail to parse are skipped without a message and do not abort the run; they still count toward `Processed N events`.
- Stderr closes with `Processed N events, M matches.`

To reproduce a miss locally, capture a window from a running daemon with [`rsigma engine tap`](../cli/engine/tap.md) (optionally redacting fields), then replay it:

```bash
rsigma engine tap -o fixture.ndjson
rsigma engine eval -r candidate-rules/ -e @fixture.ndjson
```

### Directories and multiple files

{{ added "unreleased" }}

Pass `-e @samples/` to read a directory. Repeat `-e` with an `@` before each path to include more files or directories. Inline JSON must be the only `-e` argument.

```bash
rsigma engine eval -r rules/ -e @samples/ -e @events.ndjson -o matches.ndjson
```

If `samples/` contains `incident.ndjson` and `normal-day.ndjson`, eval reads them in that order, then reads `events.ndjson`. Each file uses its own [input format](input-formats.md#file-inputs). Keep `-o` outside every input directory. Eval checks all inputs before opening the output and rejects links to input files.

Files are independent. For example, two failed logins in one file and three in the next cannot satisfy a five-login threshold. To correlate across files, feed the events in the desired order as a single NDJSON stream on stdin.

### EVTX (Windows Event Log) files

```bash
rsigma engine eval -r rules/ -e @Security.evtx
rsigma engine eval -r rules/ -p sysmon -e @Microsoft-Windows-Sysmon%4Operational.evtx
rsigma engine eval -r nested-rules/ -e @Security.evtx --evtx-shape nested
```

With the `evtx` feature, the reader recognizes `.evtx` files by extension (case-insensitive). Rules see flat fields such as `EventID` and `TargetUserName` by default. If a rule still references `Event.*` after pipelines run, eval warns on stderr. Use `--evtx-shape nested` for existing dotted paths or `--evtx-shape both` for mixed rules. See [EVTX record shapes](input-formats.md#choose-a-record-shape). {{ added "unreleased" }}

For Sysmon files, `-p sysmon` adds an `EventID` condition to supported rule categories, such as `EventID: 1` for `process_creation`. [Schema classification](../reference/schema-signatures.md#specificity) identifies the event's structure. [Logsource routing](logsource-routing.md) skips incompatible rules and uses Windows as the default product for EVTX. Neither step adds those `EventID` conditions.

### stdin

Omit `--event` to read NDJSON from stdin. Collectors and `tail` can feed events until EOF, then eval exits.

```bash
cat events.ndjson | rsigma engine eval -r rules/
tail -f -n +0 /var/log/audit.json | rsigma engine eval -r rules/
helr run | rsigma engine eval -r rules/ -p ecs.yml
```

Use eval for one-shot pipes and batch replay. For a long-lived service, start [`engine daemon`](streaming-detection.md#start-the-daemon) with `--input http` (or NATS/unix) and post events with curl or a collector; a finite stdin pipe into the daemon also ends the process once the writer closes. Collectors such as [Helr](../ecosystem/helr.md) and [Vector](otlp-integration.md) fit either path depending on whether you want a one-shot run or a service.

## Loading rule directories

{{ added "0.29.0" }}

`-r` takes a rule file or a directory. A directory is walked recursively for `.yml` and `.yaml` files, the same way by `engine eval`, `engine daemon`, `rule validate`, `rule lint`, `backend convert`, and the MCP server:

- Each real directory is visited once and each real file loads once. A symlink or Windows junction back to the directory or to one of its ancestors does not loop, and two links to the same rule do not load it twice.
- A link that resolves outside the directory is skipped. The command prints a warning naming the link, never its target, and the file is not read. `rule validate` counts it as a parse warning and `rule lint` reports it as `skipped_path`.
- Pass the global `--follow-external-links` to load linked rules from elsewhere, such as a shared SigmaHQ checkout linked into a rules tree:

```bash
rsigma engine eval --follow-external-links -r rules/ -e @events.ndjson
```

A rule whose `|windash` values expand past the [windash budget](../reference/modifiers.md#the-windash-expansion-budget) is rejected when it loads; the first parse errors are printed on stderr with the rule's title.

## Pipelines and field mapping

Real event schemas almost never match Sigma field names directly. Pass any number of `--pipeline NAME_OR_PATH` (or `-p`) flags; they apply to each rule in priority order before compilation:

```bash
rsigma engine eval -r rules/ -p ecs_windows -e '{"process.command_line": "whoami"}'
rsigma engine eval -r rules/ -p sysmon -p custom.yml -e @events.ndjson
```

`ecs_windows` and `sysmon` are [builtin pipelines](../reference/builtin-pipelines.md). Anything else is a file path. Full detail: [Processing Pipelines](processing-pipelines.md).

## Event extraction with jq and JSONPath

When events sit inside an envelope (`.records[]`, `.events[]`, nested OTLP-style layouts), use `--jq` or `--jsonpath` to select the object that should be evaluated. The flags are mutually exclusive.

```bash
rsigma engine eval -r rules/ --jq '.event' -e '{"ts":"...","event":{"CommandLine":"whoami"}}'
rsigma engine eval -r rules/ --jsonpath '$.event' -e '{"ts":"...","event":{"CommandLine":"whoami"}}'
```

Both can return multiple values from one input line; each returned value is evaluated as its own event:

```bash
rsigma engine eval -r rules/ --jq '.records[]' -e '{"records":[{"CommandLine":"whoami"},{"CommandLine":"id"}]}'
```

That pattern is common for batch envelopes (`{"records": [...]}`) where you want each record evaluated individually.

## Input formats other than JSON

`--input-format` accepts `auto` (default), `json`, `syslog`, `plain`, and the feature-gated `logfmt` and `cef`. Auto-detect tries JSON, then syslog, then plain text:

```bash
tail -f /var/log/syslog | rsigma engine eval -r rules/ --input-format syslog --syslog-tz +05:30
rsigma engine eval -r rules/ --input-format logfmt < app.log
rsigma engine eval -r rules/ --input-format cef < arcsight.log
```

See [Input Formats](input-formats.md) for the full matrix and flags.

## Correlation in eval mode

Correlation rules keep state in memory for one file or stdin stream. At each file boundary, eval drains any reordered events, finalizes pending correlations once, and starts the next file with empty windows. This also applies to schema routing and named rulesets. {{ added "unreleased" }}

Use the daemon with `--state-db` when windows must survive restarts. [Correlation Rules](correlations.md) explains the correlation types, windows, and chaining.

```bash
rsigma engine eval -r rules/ --suppress 5m < events.ndjson
rsigma engine eval -r rules/ --correlation-event-mode full --max-correlation-events 20 < events.ndjson
```

By default, a detection referenced by a correlation contributes to correlation state but does not produce a standalone result. Set top-level `generate: true` on a correlation when its referenced detections should also be standalone output, or pass `--emit-detections` to emit every detection match for that invocation. {{ added "0.24.0" }}

The same applies to a correlation referenced by another correlation. In a chain where a detection feeds a child correlation that feeds a parent correlation, only the parent produces a result; the child still updates the parent's state. `generate: true` on the parent also emits the child, and `--emit-detections` emits every detection and correlation match in the chain. {{ added "0.24.0" }}

A chained parent in `full` or `refs` event mode carries the events its child correlations retained when they fired and fed it. Each event appears once, oldest first, even when a child re-fires and delivers it again, and the parent's own `timespan`, window mode, and event cap (`rsigma.max_correlation_events`, else `--max-correlation-events`) decide which events it keeps. A parent's event mode makes its children retain events even when their own mode is `none`; their own results still carry no events. Raw events that went into a child that never fired are not included, because they did not contribute to any firing. {{ added "0.28.0" }}

```yaml
title: Repeated brute force bursts
correlation:
    type: event_count
    rules:
        - brute_burst
    group-by:
        - User
    timespan: 1h
    condition:
        gte: 2
custom_attributes:
    rsigma.correlation_event_mode: full
    rsigma.max_correlation_events: 20
```

Every correlation result that carries `events` or `event_refs` also carries `event_sources`, a list of the same length where entry `i` describes event `i`. `rule` names the referenced rule the event matched, as written in the correlation's `rules:` list, which tells the two sides of a `temporal` correlation apart. `via` names the child correlation (its id, else name, else title) that delivered the event to a chained parent; in a three-level chain the top result names its immediate child. An event that reaches a parent through two children keeps the source of the child that delivered it first. An event restored from a state snapshot written by an earlier version has an empty source, `{}`. {{ added "0.28.0" }}

```json
"event_sources": [
  {"rule": "failed_login", "via": "5b0c6f7e-0000-4000-8000-000000000002"},
  {"rule": "failed_login", "via": "5b0c6f7e-0000-4000-8000-000000000002"}
]
```

When a tumbling or session parent window resets, the parent clears its events, but a child that fires in the new window can deliver older events it still holds, because they contributed to that firing. {{ added "0.28.0" }}

At the end of the input, eval fires every pending absence obligation, regardless of the clock, because a finite input is the whole observation; this matches a converted query over the same dataset. Armed deadman entities are not fired at the end: a host that went silent mid-file alerts, and a host still alive at the end does not. Output is deterministic for the same input file: absence deadlines come from event time, not the run time, so two runs produce byte-identical results. {{ added "0.29.0" }} `--dump-correlation-state` prints after this finalization.

| Flag | Purpose |
|------|---------|
| `--suppress 5m` | Suppress duplicate correlation alerts within the window. |
| `--action <alert,reset>` | After a correlation fires: `alert` keeps state and can re-fire; `reset` clears the window. |
| `--emit-detections` | Emit detection and correlation matches even when they only feed correlations. |
| `--no-detections` | Deprecated compatibility flag. Correlation-only detections are already suppressed by default. |
| `--correlation-event-mode <none,full,refs>` | Include contributing events: `none` (zero overhead), `full` (deflate-compressed bodies), `refs` (timestamp + ID only). Chained parents carry the events their child correlations retained, with `event_sources`. {{ added "0.28.0" }} |
| `--max-correlation-events N` | Cap events stored per correlation window. Default 10. A chained parent applies its own cap to the events it receives. {{ added "0.28.0" }} |
| `--max-state-entries N` | Hard cap on correlation state entries across all correlations and group keys. Default 100,000. Absence groups with a pending deadline do not count. {{ added "0.29.0" }} |
| `--max-group-entries N` | Cap retained entries within a single group's window. Unset = 10,000, raised for an `event_count` or `value_count` condition with a larger threshold. {{ added "0.29.0" }} |
| `--max-absence-entries N` | Hard cap on absence groups with a pending deadline. Default 100,000; a hit that would make a group pending at the cap is refused. {{ added "0.29.0" }} Must not be larger than `--max-state-entries`; left at its default, it follows a lower one. {{ added "0.29.0" }} |
| `--max-future-skew DURATION` | How far an event timestamp may be ahead of the wall clock before the event is skipped for correlation. Default `5m`; a smaller lead is clamped to the wall clock. {{ added "0.29.0" }} |
| `--timestamp-field FIELD` | Prepend a field name to the timestamp extraction list (default `@timestamp`, `timestamp`, `syslog.timestamp`, `EventTime`, `TimeCreated`, `eventTime`). The syslog header timestamp, `syslog.timestamp`, is in the default list. {{ added "0.29.0" }} For `flat` and `both` EVTX records, `TimeCreated` is the first default after explicit fields. {{ added "unreleased" }} |
| `--absence-max-lag DURATION` | Default max lag for absence correlations: how long a due deadline may be held while a negated source lags. Default `0s`, which never holds one. `rsigma.absence_max_lag` on a rule overrides it. {{ added "0.30.0" }} |
| `--absence-retract DURATION` | Default retraction horizon for absence correlations: how long after its deadline a fired alert can be retracted by a late negated hit. Unset disables retraction. `rsigma.absence_retract` on a rule overrides it. {{ added "0.30.0" }} |
| `--reorder-window DURATION` | Hold correlation input until the tenant watermark, the newest event time minus this window, passes it, then apply it in timestamp order. Default `0s`, which applies it as it arrives. {{ added "0.30.0" }} |
| `--max-reorder-events N` | Cap on events held for reordering, across all tenants. Default 100,000; at the cap the oldest held event is released early. {{ added "0.30.0" }} |
| `--maintenance PATH` | Maintenance window file whose `windows:` drop or suppress matching correlation alerts. {{ added "0.30.0" }} |

For continuous correlation, see [streaming detection](streaming-detection.md).

### Late events and maintenance in replays

{{ added "0.30.0" }}

A replay takes the same late-event settings as the daemon, and every decision they make is on event time, so the output stays deterministic for the same input file. [Late and delayed events](correlations.md#late-and-delayed-events) explains each one.

```bash
rsigma engine eval -r rules/ --reorder-window 30s --absence-max-lag 10m \
    --absence-retract 1h --maintenance maintenance.yml < events.ndjson
```

- `--reorder-window` holds correlation input until the watermark, the newest event time minus the window, passes it, so a file whose lines are slightly out of order correlates as if it were sorted. Detections still print as each line is read. At the end of the input, every held event is applied before the finalization.
- `--absence-max-lag` holds an absence deadline while a negated source lags behind the rest of the file. The finalization at the end of the input fires every obligation still pending, whatever it was waiting for, so the max lag only changes when a deadline fires inside the file.
- `--absence-retract` lets a negated hit later in the file retract an alert already printed, as a result with `absence.status: retracted`. An alert fired by the finalization has no later input that could retract it.
- `--maintenance` loads a maintenance file. Windows are compared with event time, so a replay of last month's logs honors last month's windows. Only the `windows:` list matters here: the limits on API windows have no effect, and eval warns when no correlation rule is loaded.

With these settings, `--dump-correlation-state` also prints each tenant's source clocks and reorder watermark and the loaded maintenance windows.

## Detection output

Each match prints one JSON `EvaluationResult` on stdout. Detection and correlation share a flat object shape; consumers tell them apart by `matched_fields` vs `correlation_type` (see [Core Concepts](../getting-started/concepts.md#output)).

```json
{
  "rule_title": "Suspicious whoami invocation",
  "rule_id": "8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a",
  "level": "medium",
  "tags": ["attack.discovery", "attack.t1033"],
  "matched_selections": ["selection"],
  "matched_fields": [
    {"field": "CommandLine", "value": "cmd /c whoami"}
  ]
}
```

`matched_selections` lists, once each, the selections whose match decides the condition, and `matched_fields` comes from those selections only. A selection that matched but did not make the rule fire is left out: `(s1 and s2) or s3` firing on `s3` reports only `s3` even when `s1` matched, and `a and not b` never reports `b`. {{ added "0.25.0" }}

A detection also carries `"evaluation": "undecided_budget"` when the rule fired because its `expand` or `fieldref` comparisons ran out of the [runtime placeholder budget](../reference/modifiers.md#runtime-placeholder-budget) before they could decide its condition, or a filter's. The field is absent from every decided detection. {{ added "0.29.0" }}

### Including the event body

`--include-event` embeds the full event JSON in every match. Useful for forensic timelines; it also bloats output:

```bash
rsigma engine eval -r rules/ --include-event -e @events.ndjson
```

For per-rule control, set `rsigma.include_event` on the rule (`"true"`/`"false"`). See [Custom Attributes](../reference/custom-attributes.md).

### Match detail

By default each `matched_fields` entry is `{field, value}`. `--match-detail` records why each field matched, which helps when triaging a noisy rule or building a downstream UI:

```bash
rsigma engine eval -r rules/ --match-detail full -e '{"CommandLine": "cmd /c whoami"}'
```

| Level | What you get |
|-------|--------------|
| `off` (default) | `{field, value}` only. Byte-for-byte the historical shape. |
| `summary` | Adds `selection`, `matcher` (for example `contains` or `endswith`), and `case_sensitive`. Also reports keyword matches (field `"keyword"`) and absence matches (`value: null`) that `off` drops. |
| `full` | Everything in `summary` plus `pattern` (truncated for very long pattern sets). |

A `full` entry looks like:

```json
{
  "field": "CommandLine",
  "value": "cmd /c whoami",
  "selection": "selection",
  "matcher": "contains",
  "pattern": "whoami",
  "case_sensitive": false
}
```

Negated matchers add `"negated": true`. Higher levels enlarge each detection line and only run when a rule matches, so they cost nothing on the non-matching hot path. The daemon exposes the same control via `--match-detail` or `daemon.engine.match_detail`.

For array object-scope matches (`field[any]`/`[all]`/`[all_or_empty]`/`[none]`), `matched_fields` records the binding members with indexed paths (`connections[0].protocol`, `connections[0]` for an element-self item) instead of the whole array container. `[any]` emits the members that satisfied the body; `[all]` emits every member up to a cap of 32 (index order); `[none]` and a vacuous `[all_or_empty]` keep the container entry. A scalar treated as one member uses the un-indexed path (`connections.protocol`) so it still resolves through field lookup. One caveat for dotted container fields: when the field itself is a dot path that crosses an array (`a.b[any]` where `a` is an array of objects), field lookup flattens the intermediate arrays into one synthesized member list, so the emitted indices refer to that flattened view and may not resolve positionally against the original document. Recorded paths are best-effort detail, never a verdict surface.

## Debugging why a rule did not match

`--match-detail` explains a match. The harder question is why a rule did not match the event you wrote it for. The answer is usually a single field: a renamed key, a wrong value, or a casing difference. [`engine explain`](../cli/engine/explain.md) runs a non-short-circuiting evaluator over one rule and one event and prints, for every condition node and field, whether it passed and why not:

```bash
rsigma engine explain -r rules/ -e '{"Image":"C:\\Windows\\cmd.exe"}'
```

```text
Suspicious PowerShell (0b5b8e47-6c0f-4a43-9a27-3f8f4c1d2e11): NO MATCH
  FAIL all of:
    FAIL selection
      FAIL Image|endswith "\\powershell.exe"  actual="C:\\Windows\\cmd.exe" (value mismatch)
      FAIL CommandLine|contains "-enc" (field absent)
    PASS not:
      FAIL filter
        FAIL User|exact "system" (field absent)
```

Each failed leaf carries a reason: `field absent`, `value mismatch` (with the actual value), `case mismatch`, an existence-check failure, or no keyword match. The verdict always agrees with `engine eval`, since it runs the same matchers. Add `--output-format json` for a machine-readable trace, `--rule-id` to focus one rule, and `-p` to explain through a pipeline (with `--show-pipeline` to print the rewrite first).

Array object-scope traces include the member index, each predicate, and nested scopes (`rules[any]` containing `ip[all]`). See [Array Matching](array-matching.md) for a worked `engine explain` tree.

When the field name itself is in doubt, [`pipeline diff`](../cli/pipeline/diff.md) shows how a pipeline rewrites the rule before evaluation:

```bash
rsigma pipeline diff -r rules/ -p ecs_windows --rule-id 0b5b8e47-6c0f-4a43-9a27-3f8f4c1d2e11
```

For correlations, [`engine eval --dump-correlation-state`](../cli/engine/eval.md) prints the final window state after a replay. The daemon exposes the same view live at `GET /api/v1/correlations/state`.

## Exit codes for CI

By default, `engine eval` exits 0 whether or not any rule fires. To fail a CI step when a detection or correlation triggers, add `--fail-on-detection`:

```bash
rsigma engine eval -r rules/ --fail-on-detection -e @test-events.ndjson
echo $?
```

| Code | Meaning |
|------|---------|
| 0 | Success. Events were processed cleanly. With `--fail-on-detection`, no rule fired. Rules that fail to parse are logged as warnings and skipped, as long as at least one rule loads. |
| 1 | Findings. With `--fail-on-detection`, at least one detection or correlation fired. |
| 2 | The rules path itself could not be read (missing directory, permission denied), or a rule failed to compile. Every rule failed to parse, or, with `--strict-rules`, any rule did. {{ added "0.31.0" }} Use `rule validate` for a strict gate that fails on per-rule parse or compile errors. |
| 3 | Configuration error. A pipeline file could not be loaded, a CLI argument was invalid, or a `--suppress` duration was malformed. |

The [CI/CD guide](ci-cd.md) shows how to plug this into GitHub Actions, GitLab CI, and similar systems.

## eval vs daemon: when to use which

| Question | Answer |
|----------|--------|
| Do I want a one-shot run that exits after EOF? | `engine eval` |
| Do I need correlation state to survive between runs? | `engine daemon` with `--state-db` |
| Do I want hot-reload of rule files? | `engine daemon` |
| Do I need a Prometheus `/metrics` endpoint? | `engine daemon` |
| Do I need HTTP, NATS, or OTLP input? | `engine daemon` |
| Am I writing a fixture or CI test? | `engine eval` |
| Am I doing forensic replay of EVTX or NDJSON? | `engine eval` |

The same rules, pipelines, and engine internals power both, so a rule that passes a CI eval behaves the same when promoted to the daemon.

## See also

- [CLI reference: `engine eval`](../cli/engine/eval.md) for the full flag table.
- [Streaming Detection](streaming-detection.md) for the daemon.
- [Input Formats](input-formats.md) for JSON, syslog, logfmt, CEF, EVTX, plain text, and auto-detect.
- [Processing Pipelines](processing-pipelines.md) for field mapping.
- [Custom Attributes](../reference/custom-attributes.md) for per-rule overrides of CLI flags.
