---
description: "RSigma output formats reference: the global selector for human, JSON, NDJSON, table, CSV, and TSV output, color policy, and noise controls."
---

# Output Formats

Structured rsigma commands can emit results in one of five formats. Artifact producers (Sigma YAML, backend query text, replay fixtures) and protocol streams keep their fixed wire format. The selector, color policy, and noise controls are global flags that resolve through the same precedence model as the rest of the [configuration](configuration.md).

## Selector

```text
--output-format <FORMAT>   # json | ndjson | table | csv | tsv
```

| Format | When to use it |
|--------|----------------|
| `json` | Default on a TTY for structured commands; a single JSON document (envelope or array), pretty-printed on a terminal. Streaming commands (`engine eval`, `engine tail`) write one JSON object per result instead. |
| `ndjson` | Default when piped for structured commands; one compact JSON object per logical record. Stream-friendly. |
| `table` | Width-aligned text table. Numeric columns are right-aligned. |
| `csv` | RFC 4180-style comma-separated values. Header row first, then one row per record. |
| `tsv` | Tab-separated equivalent of `csv`. Friendlier for `cut` and `awk`. |

## Resolution

Highest precedence first:

1. `--output-format` flag on the command line.
2. `RSIGMA_GLOBAL__OUTPUT_FORMAT` environment variable.
3. `global.output_format` in the discovered config file (or the file behind `--config`).
4. TTY-aware default for structured commands:
   - `json` when stdout is a terminal (pretty-printed for human reading).
   - `ndjson` when stdout is piped or redirected (so `| jq`, `| fluent-bit`, and `>file.ndjson` do the right thing without an extra flag).

Some commands keep a legacy human default when the selector is unset (for example `rule fields`, `rule lint`, `rule validate`, `backend targets`). Passing `--output-format` always overrides that default.

## Control characters

Event and rule data can hold characters a terminal acts on instead of showing: ANSI escape sequences, carriage returns and line feeds, the other C0 and C1 controls, DEL, the Unicode line and paragraph separators (U+2028, U+2029), and the bidirectional formatting controls that reorder how a line reads. {{ added "0.29.0" }}

| Format | How these characters are written |
|--------|----------------------------------|
| `table` | Always as visible escapes (`\n`, `\r`, `\t`, `\x1b`, `\u{2028}`, ...), so each record takes exactly one row, also in an `-o/--output` file. |
| `csv`, `tsv` | Verbatim, quoted where the format needs it, when stdout is piped or redirected and in an `-o/--output` file, so a spreadsheet or parser gets the exact value. When stdout is a terminal, as visible escapes, like `table`. |
| `json`, `ndjson` | JSON already escapes the C0 controls. When stdout is a terminal, the C1 controls, DEL, the separators, and the bidirectional controls are also written as `\uXXXX` escapes, which parse to the same value. Piped output is unchanged. |

The human views of `rule lint` and `engine explain` write rule and event text with the same visible escapes. So do the per-rule reason lines of the `rule scorecard` table, and the file paths in `rule lint` headers, verbose `OK` lines, and `--fix` messages. {{ added "0.29.0" }}

`engine tap` writes the fixture unchanged to a file or pipe. When stdout is a terminal and `-o/--output` is unset, a JSON line gets the same `\uXXXX` escapes as `json`, with any control whitespace between its tokens written as a space, and any other line (from a `--stage raw` capture) gets visible escapes. {{ added "0.29.0" }}

## Color

```text
--color <CHOICE>   # auto (default) | always | never
```

Resolved with the same precedence as `--output-format`:

1. `--color` flag.
2. `RSIGMA_GLOBAL__COLOR` env.
3. `global.color` in the config file.
4. `auto`: ANSI escapes are emitted only when stdout is a TTY and the [`NO_COLOR`](https://no-color.org/) environment variable is unset.

Use `--color always` in CI to keep colour in build logs; `--color never` to strip colour without overriding the TTY check.

## Noise control

| Flag | Effect |
|------|--------|
| `--quiet`, `-q` | Suppress every non-data line: progress (`Loaded N rules…`), stat summaries (`Processed N events, M matches.`), and unsupported-format warnings. Errors still go to stderr; exit codes are unchanged. |
| `--no-stats` | Suppress the trailing summary line only. Progress messages still appear, so you can watch a long-running stream but skip the footer when piping into a tool that does not expect one. |

`--quiet` implies `--no-stats`.

## Where output lands

* **Stdout** carries the data (matches, fields, lint findings, queries, YAML, fixtures).
* **Stderr** carries diagnostics, progress, warnings, and, for most commands, the stats summary. The human views of `rule lint` and `rule validate`, and the `table` reports of `rule backtest` and `rule coverage`, print their summary on stdout instead.

This is what lets `rsigma engine eval … | jq '.rule_title'` work cleanly: `jq` only sees the detection objects.

## Not the same as a daemon sink format

`--output-format` selects how a **command** renders its product. The streaming daemon's sinks have their own, separate wire-format selector: `?format=ndjson|ocsf` on a line or OTLP sink spec (optional `?ocsf_version=<v>`, `?ocsf_incident_class=2004|2005`, and `?ocsf_assignee_group=<name>` with `format=ocsf`), which chooses between rsigma's native NDJSON and [OCSF finding](../guide/ocsf-findings.md) JSON per sink. {{ added "0.28.0" }} `--output-format` does not apply to daemon sinks, and `?format=` does not apply to batch commands.

## Unsupported formats

When a command cannot honor an explicit `--output-format`, it prints one stderr warning and keeps its documented product:

```text
warning: `--output-format csv` is not supported by `rule reverse`; falling back to Sigma YAML.
```

`--quiet` suppresses that warning. The command never silently pretends the requested format was produced.

## Per-command behavior

### Structured (all five formats)

| Command | Implicit default | Notes |
|---------|------------------|-------|
| `engine eval` | Pretty JSON on TTY; NDJSON when piped | `table`/`csv`/`tsv` project `LEVEL \| RULE \| TYPE \| DETAIL`. In ruleset mode the projection gains a leading `RULESET` column and JSON/NDJSON results carry `ruleset`. {{ added "0.28.0" }} `--finding-format ocsf` emits one OCSF class-2004 finding per match. {{ added "0.28.0" }} `--pretty` still forces pretty JSON for backwards compatibility. |
| `engine explain` | Human table/tree | Explicit selector overrides. |
| `engine classify` | TTY-aware json/ndjson | Full five-format support. |
| `engine discover-schemas` | TTY-aware json/ndjson | Full five-format support. |
| `engine status` | TTY-aware json/ndjson | Table/csv/tsv project metric rows. |
| `engine tail` | TTY-aware json/ndjson | Streaming detections. |
| `rule lint` | Coloured human view | Explicit `json` emits `{summary, findings}`; `ndjson` one finding per line; `csv`/`tsv` use `PATH,SEVERITY,RULE,LINE,MESSAGE`. |
| `rule fields` | Table (even when piped) | Hidden `--json` aliases `--output-format json`. |
| `rule backtest` | TTY-aware json/ndjson | Full five-format support for the report. `--finding-format ocsf` writes one class-2004 finding per corpus fire to `--findings`; the report stays on stdout, the summary stays on stderr, and `--report` stays native JSON. {{ added "0.28.0" }} |
| `rule coverage`/`scorecard`/`visibility` | TTY-aware json/ndjson | Full five-format support. |
| `rule hygiene` | Table on a TTY; NDJSON when piped | Full five-format support. |
| `rule draft --emit report` | TTY-aware | Full five-format support. |
| `rule validate` | Human summary | Explicit selector emits `{summary, …}` for `json` and `PATH,STATUS,ERRORS` rows for table/csv/tsv/ndjson. |
| `backend targets`/`backend formats` | Human listing | Explicit selector emits `PROVIDER,NAME,DESCRIPTION` or `TARGET,KIND,NAME,DESCRIPTION` rows. |
| `pipeline resolve` | Compact JSON (`--pretty` optional) | Explicit selector emits `PIPELINE,SOURCE_ID,SOURCE_TYPE,STATUS,DATA_OR_ERROR` rows. |
| `pipeline diff` | Human unified diff | `json`/`ndjson` keep the AST envelope; `csv`/`tsv` emit per-rule rows with compact JSON in `BEFORE`/`AFTER`. |
| `config validate`/`show`/`path` | Text/path lines | Local `--format` (when set) wins over global `--output-format` and prints a precedence warning. Global `json`/`ndjson`/`table`/`csv`/`tsv` are honored when local `--format` is unset. `show --format yaml` remains available. |

### Query artifacts

| Command | Default | Explicit formats |
|---------|---------|------------------|
| `backend convert` | Raw backend query text | `json` wraps `{target, format, queries:[…]}`; `ndjson` emits one query record per line; `table`/`csv`/`tsv` warn and keep raw text. `--output` always writes raw text. |

### AST (json/ndjson only)

| Command | Behaviour |
|---------|-----------|
| `rule parse`/`rule condition`/`rule stdin` | Pretty JSON on a TTY; compact NDJSON when piped or redirected. `table`/`csv`/`tsv` warn and fall back to JSON. |

### Fixed artifacts and protocols

| Command | Product | Explicit incompatible formats |
|---------|---------|-------------------------------|
| `rule reverse` | Sigma YAML | Warn; keep YAML. |
| `rule draft` (default `--emit yaml`) | Sigma YAML | Warn; keep YAML. |
| `rule migrate-sources` | Source YAML + pipeline rewrites | Warn; keep file/YAML product. |
| `rule fmt` | File report, unified diff, or formatted YAML | Warn; keep text. |
| `engine tap` | Replayable NDJSON fixture | Warn unless `ndjson`; never array-wrap or pretty-print. |
| `engine daemon` | Configured sink wire format | Warn; sinks unchanged. |
| `mcp serve` | MCP protocol stream | Warn; protocol unchanged. |
| `config init`/`config reload` | File write/HTTP status | Warn; no stdout data product. |
| `config schema` | JSON Schema document | `json`/`ndjson` supported; `table`/`csv`/`tsv` warn and fall back to JSON. |

`rule fmt` writes its data product to stdout: `Would reformat:` report lines, unified diffs, or the formatted text from `--stdout`. Progress lines, `Reformatted:` lines, `skipped:` lines, errors, and the trailing summary go to stderr.

## Tenant fields

With `daemon.tenancy.enabled`, every result carries `tenant_id` when it has one, directly after `rule_id`. Incidents and risk incidents carry `tenant_id` after their id, risk events carry it at the top level, and DLQ entries carry `tenant` when the failed event or delivery had one. The field is omitted when the result is untenanted, so untenanted output is unchanged. {{ added "0.28.0" }}

## Examples

Stream detections into jq, getting compact NDJSON automatically because stdout is piped:

```bash
rsigma engine eval -r rules/ -e @events.ndjson \
  | jq '{rule: .rule_title, level: .level}'
```

Force a table on a TTY for at-a-glance triage:

```bash
rsigma engine eval -r rules/ -e @events.ndjson --output-format table
```

Export a coverage report as CSV for a spreadsheet:

```bash
rsigma rule fields -r rules/ --output-format csv > coverage.csv
```

Fail a CI job on any lint finding and dump JSON for the GitHub Actions summary:

```bash
rsigma rule lint rules/ \
  --fail-level warning \
  --output-format json \
  --quiet \
  > lint.json
```

Pin a project-wide default in `.rsigmarc`:

```yaml
global:
  output_format: ndjson
  color: auto
```

CLI flags still override the file, so a developer can flip back to a TTY view with `rsigma rule fields -r rules/ --output-format table`.
