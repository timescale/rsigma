---
description: "Convert Sigma rules to PostgreSQL, TimescaleDB, LynxDB, and Fibratus queries with RSigma, or to Splunk, Elastic, and other SIEMs through sigma-cli."
---

# Rule Conversion

`rsigma backend convert` translates Sigma rules into queries for a specific log analytics backend. Instead of evaluating rules against live events, conversion produces query strings that you can run against an existing log store: PostgreSQL/TimescaleDB, LynxDB, and Fibratus natively, plus the broader pySigma ecosystem via [sigma-cli delegation](../reference/backends/sigma-cli.md). This is the right path for historical threat hunting and for retroactive coverage testing against months of already-collected logs.

This page covers the production backends, their output formats and backend options, multi-table correlation, and the workflow for integrating converted queries into Grafana, dashboards, or SOAR playbooks.

## When to convert instead of evaluate

| You want to... | Use |
|----------------|-----|
| Stream live events through Sigma rules with sub-millisecond latency. | [Streaming Detection](streaming-detection.md). |
| Run a Sigma rule across 90 days of logs already in PostgreSQL. | `hunt run -t postgres` (executes read-only, streams exemplar NDJSON) or `backend convert -t postgres` and execute the SQL yourself. |
| Build a Grafana dashboard from Sigma rules. | `backend convert -t postgres -f view` and add the views as Grafana panels. |
| Generate a TimescaleDB continuous aggregate from a correlation rule. | `backend convert -t postgres -f continuous_aggregate`. |
| Forward Sigma rules to LynxDB. | `backend convert -t lynxdb`. |
| Generate Fibratus rule YAML for a Windows EDR sensor. | `backend convert -t fibratus -p fibratus_windows`. |

The output of conversion is plain text on stdout, one query per rule. Pipe it into `psql`, save it to a versioned `.sql` file, or wrap it in a deployment pipeline.

## Backends and targets

List what is available:

```bash
rsigma backend targets
```

```text
Available conversion targets:
  postgres  - PostgreSQL/TimescaleDB (aliases: postgresql, pg)
  lynxdb    - LynxDB log analytics engine
  fibratus  - Fibratus kernel-event detection engine
  test      - Backend-neutral test backend
```

The `test` backend produces backend-neutral text queries and is mainly used by the test suite, but it is handy for seeing how a rule lowers to a generic boolean expression.

Each backend supports one or more output formats:

```bash
rsigma backend formats postgres
```

```text
Available formats for 'postgres':
  default  - Plain PostgreSQL SQL
  view  - CREATE OR REPLACE VIEW for each rule
  timescaledb  - TimescaleDB-optimized queries with time_bucket()
  continuous_aggregate  - CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous)
  sliding_window  - Correlation queries using window functions for per-row sliding detection

Correlation methods for 'postgres' (select with -O correlation_method=NAME, default: sliding):
  sliding  - Trailing per-event window (default; preserves existing SQL)
  tumbling  - Fixed boundary-aligned buckets (time_bucket/date_bin)
  session  - Gaps-and-islands sessionization (requires a gap)
```

## Filters

A collection conversion applies [Sigma filters](https://github.com/SigmaHQ/sigma-specification/blob/0c857d07da0e71eaaab2d667b3cce6f2c8469578/specification/sigma-filters-specification.md) the way pySigma does: each filter's detections and condition are merged into the detection rules it references (by `id` or `name`, or `rules: any`), and only where the filter's `logsource` is contained in the rule's. Processing pipelines run after the merge, so a field mapping renames the filter's fields too. Pass the filter files alongside the rules, for example `rsigma backend convert rules/ filters/ -t postgres`. {{ added "0.24.0" }} Each filter's condition becomes one more operand of the rule's top-level `and`, so a rule that thousands of filters reference still converts, and the converted query has no extra parentheses for a rule whose condition is already an `and`. {{ added "0.29.0" }}

A backend without correlation support (`lynxdb` and `test`) reports each correlation rule as an `UnsupportedCorrelation` error instead of dropping it, so pass `--skip-unsupported` to convert the rest of a mixed ruleset. {{ added "0.24.0" }}

A `temporal` or `temporal_ordered` string condition that contains negated rule references is an absence correlation, evaluated by the RSigma engine at an event-time deadline. The PostgreSQL and Fibratus backends reject it with a message naming the deadline semantics, because neither can express "no B in the window" as a query. Other extended conditions keep their existing rejection message. {{ added "0.29.0" }}

## Unresolved placeholders

{{ added "0.29.0" }}

A query is built before any event exists, so conversion cannot fill an [`expand` placeholder](../reference/modifiers.md#placeholders-and-expand) from an event field the way `engine eval` does. After the pipelines run, every native backend and output format reports a rule that still has one with a single error, before any backend-specific check:

```text
Error: rule 'Known DCs' failed: unresolved placeholder(s) %known_cdcs% in field 'Attributes' in selection 'filter_main'; define them with a value_placeholders or wildcard_placeholders pipeline, since conversion cannot fill them from event fields
```

The error names the placeholders and where they occur: a field and its selection, `keyword in selection 'kw'` for an item without a field, and `of filter rule '<title>'` when a filter rule added the selection. `--skip-unsupported` skips such rules, and `backend build`, `hunt`, and the MCP `convert_rules` tool report the same error. Define the placeholders with a `value_placeholders` pipeline, or replace them with wildcards with `wildcard_placeholders`. Delegated sigma-cli targets get the same check when no pipeline is passed; see [Checks before delegating](../reference/backends/sigma-cli.md#checks-before-delegating).

## Encoding modifiers

Every native backend converts the encoding modifiers (`windash`, `wide`, `utf16le`, `utf16be`, `utf16`, `base64`, `base64offset`) the way pySigma does. Each variant the modifiers produce becomes a plain string match, and the variants are ORed together, so `CommandLine|windash|contains: ' -f '` converts to one `contains` match for each of `-`, `/`, `–`, `—`, and `―`, and `|base64offset|contains` converts to one match for each of the three byte alignments. The OR is grouped under an enclosing AND like any value list. A UTF-16 encoding without a following `base64` or `base64offset` produces NUL characters, which the PostgreSQL and Fibratus backends cannot carry in a query, so those rules fail with `UnsupportedValue`. {{ added "0.24.0" }}

## Delegated targets (sigma-cli)

The targets above are converted natively. For any other target, `rsigma backend convert` delegates to an external [sigma-cli](https://github.com/SigmaHQ/sigma-cli) when one is installed, so the full pySigma backend ecosystem (`splunk`, `elasticsearch`, `kusto`, `qradar`, `loki`, `crowdstrike`, and more) is reachable from the same command. No Python is required unless you convert to a delegated target, and native backends always take precedence.

Install sigma-cli and the backend you want, then convert as usual:

```bash
pipx install sigma-cli
sigma plugin install splunk
rsigma backend convert -t splunk rules/
```

If a target has no native backend and sigma-cli is not installed, the command exits with code `3` and tells you how to install it. Set `RSIGMA_SIGMA_CLI` to point at a specific `sigma` executable when it is not on `PATH`. See the [sigma-cli delegation reference](../reference/backends/sigma-cli.md) for the full flag mapping, discovery rules, and limitations.

## PostgreSQL and TimescaleDB

The PostgreSQL backend is the most fully featured. It uses native operators that map cleanly to Sigma modifiers:

| Sigma modifier | PostgreSQL operator |
|----------------|---------------------|
| equality, `contains`, `startswith`, `endswith` | `ILIKE` (case-insensitive) |
| `cased` variants | `LIKE`, or `=` for plain equality |
| `re` | `~` (case-sensitive regex), `~*` with `i` |
| `cidr` | `field::inet <<= 'value'::cidr` |
| `exists` | `IS NOT NULL` / `IS NULL` |
| `fieldref` | every value of one field against every value of the other, as text: `lower(a) = lower(b)` for two strings, an `EXISTS` over both fields' values otherwise {{ added "0.29.0" }} With `contains`, `startswith`, or `endswith`, a row where either field has more than 1024 values is returned for the whole rule, regardless of its other conditions. {{ added "0.29.0" }} |
| keywords | `to_tsvector() @@ plainto_tsquery()` |

### Basic conversion

```bash
rsigma backend convert rules/ -t postgres
```

For a single-detection rule:

```sql
SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'
```

### Backend options

`-O key=value` passes options into the PostgreSQL backend. The most useful ones:

| Option | Effect |
|--------|--------|
| `table` | Override the default `security_events` table name. |
| `schema` | Set the PostgreSQL schema. |
| `database` | Connection-level metadata used by some output formats. |
| `timestamp_field` | Column name for the timestamp (default `time`). |
| `json_field` | Treat fields as paths inside a JSONB column with that name (see JSONB mode below). |
| `array_fields` | Comma-separated columns that hold arrays or other JSON values (`jsonb`, `text[]`), matched the way the evaluator matches event values. See [Array columns](../reference/backends/postgres.md#array-columns). {{ added "0.29.0" }} |

Combine options for production schemas:

```bash
rsigma backend convert rules/ -t postgres \
    -O table=okta_events \
    -O json_field=data \
    -O timestamp_field=time
```

### JSONB mode

When events live as a JSONB column (`{"data": {"actor": {"name": "..."}}, "time": "..."}`), set `json_field` and Sigma field references become JSONB extraction expressions:

```sql
-- Sigma field: eventType
data->>'eventType'

-- Sigma field: securityContext.isProxy
data->'securityContext'->>'isProxy'

-- Sigma field: actor.detail.alternateId
data->'actor'->'detail'->>'alternateId'
```

Intermediate path segments use `->` (returns `jsonb`) and the last segment uses `->>` (returns `text`), which mirrors how `rsigma-eval` walks nested JSON during streaming evaluation.

Every value matcher and `fieldref` matches the way the evaluator does: a field holding an array matches when any scalar in it matches, a dotted path that crosses arrays visits every element, and numbers and booleans match string values as the evaluator prints them. String values keep the plain `->>` predicate, so an expression index on it still applies. See [JSONB mode](../reference/backends/postgres.md#jsonb-mode) for the SQL and the recommended indexes. {{ added "0.29.0" }}

### Output formats

#### `default`

Plain `SELECT * FROM table WHERE ...` queries, one per rule. Use this for ad-hoc execution in psql or for embedding into application code.

#### `view`

Wraps each rule's query in `CREATE OR REPLACE VIEW sigma_<rule-id> AS SELECT ...`, with `_1`, `_2`, and so on for a rule's later conditions and a hash ending a name past 63 bytes, so no view replaces another (see [`view`](../reference/backends/postgres.md#view)). {{ added "0.29.0" }} Useful for dashboards: each rule becomes a named view that downstream tools can query without parsing SQL.

```bash
rsigma backend convert rules/ -t postgres -f view
```

#### `timescaledb`

Adds `time_bucket()` clauses and other TimescaleDB-specific optimizations. Use this when your events sit on a TimescaleDB hypertable.

#### `continuous_aggregate`

Wraps each base detection rule in `CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous) AS ... WITH NO DATA`, an hourly count of the matching events grouped by the rule's `fields`. For a Sigma `EventID: 4625` rule, you get: {{ added "0.29.0" }}

```sql
CREATE MATERIALIZED VIEW sigma_9d2e7c48_4a3b_4f99_93c9_1c5f7c8b1a2b
    WITH (timescaledb.continuous) AS
    SELECT time_bucket('1 hour', time) AS bucket, count(*) AS event_count
    FROM security_events WHERE "EventID" = 4625
    GROUP BY time_bucket('1 hour', time)
    WITH NO DATA
```

TimescaleDB refuses subqueries in a continuous aggregate, so predicates that need one, such as array-aware JSONB matches and field references, move into `IMMUTABLE` helper functions emitted before the view. See [`continuous_aggregate`](../reference/backends/postgres.md#continuousaggregate). {{ added "0.29.0" }}

TimescaleDB then refreshes the aggregate in the background and your dashboards query the materialized result instead of the raw hypertable. Convert the base detection rules separately (or pass `--skip-unsupported`) and skip the `event_count`/`value_count` correlation rules; the materialized view above is the queryable surface you want.

#### `sliding_window`

Uses SQL window functions for `event_count` correlations, producing a per-row sliding window that emits every event that crosses the threshold. Only the correlation rule itself converts under this format; base detection rules return `unknown output format: sliding_window`, so pair the conversion with `--skip-unsupported`:

```bash
rsigma backend convert rules/ -t postgres -f sliding_window --skip-unsupported
```

```sql
WITH source AS (
    SELECT * FROM security_events
    WHERE time >= NOW() - INTERVAL '300 seconds'
),
event_counts AS (
    SELECT *, COUNT(*) OVER (
        PARTITION BY "User"
        ORDER BY time
        RANGE BETWEEN INTERVAL '300 seconds' PRECEDING AND CURRENT ROW
    ) AS correlation_event_count
    FROM source
)
SELECT * FROM event_counts WHERE correlation_event_count >= 5
```

This is the right format when you want per-event explanations of why a brute-force correlation fired, rather than a single aggregate row.

### Correlation window modes

A collection conversion emits the correlation query but omits detection rules referenced by that correlation unless the correlation has top-level `generate: true`. If several correlations reference one detection, any `generate: true` reference keeps the standalone detection query. A correlation referenced by another correlation is omitted the same way, so a chain converts to the query of its top correlation unless a referencing correlation has `generate: true`. {{ added "0.24.0" }}

Fibratus sequences and the PostgreSQL aggregate types (`event_count`, `value_count`, `value_sum`, `value_avg`, `value_percentile`, `value_median`) embed the logic of referenced detection rules in the correlation query. PostgreSQL `temporal` and `temporal_ordered` queries do not: they filter on a `rule_name` column of the source table, so set `generate: true` when the standalone detection queries are still needed. Because a correlation's output has no query to embed, a Fibratus correlation or a PostgreSQL aggregate correlation that references another correlation, or a detection rule that failed to convert, fails to convert instead of matching unrelated events. A PostgreSQL `temporal` or `temporal_ordered` correlation can reference other correlations through the `rule_name` column. {{ added "0.24.0" }}

A correlation rule can declare how its `timespan` is anchored to the event stream with the optional `window` attribute (`sliding`, `tumbling`, or `session`). The PostgreSQL backend renders the windowing strategy from this attribute, independent of the output format:

- `window` absent or `sliding`: the SQL is unchanged from before this attribute existed (the per-format aggregate, or the window-function form under `sliding_window`), so existing rules and queries are unaffected.
- `window: tumbling`: fixed, boundary-aligned buckets sized to the rule's `timespan`. On TimescaleDB this is `time_bucket('<timespan> seconds', time)`; on plain PostgreSQL it is `date_bin('<timespan> seconds', time, TIMESTAMPTZ 'epoch')`, both added to the `GROUP BY` alongside the group-by columns.
- `window: session`: a gaps-and-islands query. `LAG` flags the first event of each session (a gap larger than `gap`), a running `SUM` assigns a per-group `session_id`, and the aggregate is computed per session:

```sql
WITH source AS (SELECT * FROM security_events),
marked AS (
    SELECT *,
        CASE WHEN LAG(time) OVER (PARTITION BY "User" ORDER BY time) IS NULL
             OR time - LAG(time) OVER (PARTITION BY "User" ORDER BY time) > INTERVAL '30 seconds'
        THEN 1 ELSE 0 END AS is_new_session
    FROM source
),
sessions AS (
    SELECT *, SUM(is_new_session) OVER (
        PARTITION BY "User" ORDER BY time ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS session_id
    FROM marked
)
SELECT "User", session_id, COUNT(*) AS event_count,
    MIN(time) AS first_seen, MAX(time) AS last_seen
FROM sessions
GROUP BY "User", session_id
HAVING COUNT(*) >= 3 AND (MAX(time) - MIN(time)) <= INTERVAL '3600 seconds'
```

The `gap` is honored exactly. The `timespan` cap is enforced as the trailing `HAVING` filter, which drops sessions longer than the cap rather than splitting them mid-session as the runtime engine does; `rsigma backend convert` prints a warning to stderr noting this. Tumbling and session apply to every correlation type. For `temporal`/`temporal_ordered`, the combined detections (the `matched` CTE) are bucketed or sessionized and each window counts the distinct referenced rules with `COUNT(DISTINCT rule_name)`. `temporal_ordered` also requires the rules to hit in `rules` order within the window. {{ added "0.24.0" }}

#### Choosing the strategy at conversion time

The window strategy can also be selected at conversion time rather than taken from the rule, following pySigma's `correlation_methods` model: the converting user knows the target backend's limits, so they get the final say. The backend advertises its strategies, which `rsigma backend formats postgres` lists, and you pick one with `-O correlation_method=NAME`:

```bash
# Render every correlation as a session window, regardless of each rule's own window hint
rsigma backend convert -t postgres -O correlation_method=session rules/
```

The PostgreSQL backend offers `sliding` (default), `tumbling`, and `session`. The option overrides a rule's own `window` for that conversion; an unknown method is rejected up front. When no option is given, each rule's own `window` (default `sliding`) is used.

Because most rules declare no `gap`, batch conversions with `correlation_method=session` take a conversion-time default:

```bash
rsigma backend convert -t postgres -O correlation_method=session -O gap=5m rules/
```

A rule's own `gap` always wins over the option; a session window with no gap from either source is an error.

### Multi-table temporal correlations

When a `temporal` correlation references detection rules that target different tables (via per-logsource pipeline routing or the `postgres.table` custom attribute), the backend automatically generates a `UNION ALL` CTE:

```sql
WITH matched AS (
    SELECT *, 'process_rule' AS rule_name FROM process_events
        WHERE time >= NOW() - INTERVAL '300 seconds'
    UNION ALL
    SELECT *, 'network_rule' AS rule_name FROM network_events
        WHERE time >= NOW() - INTERVAL '300 seconds'
)
SELECT "User", COUNT(DISTINCT rule_name) AS distinct_rules,
    MIN(time) AS first_seen, MAX(time) AS last_seen
FROM matched
GROUP BY "User"
HAVING COUNT(DISTINCT rule_name) >= 2
```

When every referenced rule targets the same table, the backend emits the simpler single-table form. The multi-table form expects compatible column layouts (same columns in each `SELECT *`). If your tables differ, normalize them through pipeline field mappings or use a single-table approach with a discriminator column.

### OCSF pipelines

Two pipelines are included for OCSF-style schemas:

```bash
# Single-table: every event class goes to security_events
rsigma backend convert rules/ -t postgres -p pipelines/ocsf_postgres.yml

# Multi-table: per-logsource routing to process_events, network_events, etc.
rsigma backend convert rules/ -t postgres -p pipelines/ocsf_postgres_multi_table.yml
```

Both are bundled in the repository at `crates/rsigma-convert/pipelines/`. They are good starting points; copy and customize them for your schema.

### Custom table per rule

Three layers of precedence control the target table, schema, and database, in this order:

1. Rule-level `custom_attributes` (`postgres.table`, `postgres.schema`, `postgres.database`).
2. Pipeline state (`set_state` with `key: table`, `key: schema`).
3. CLI backend options (`-O table=...`).
4. Backend defaults (`security_events`).

Rule-level wins. This lets you keep most rules on the default table while routing exceptions:

```yaml
title: Process Creation
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
custom_attributes:
    postgres.table: process_events
    postgres.schema: siem
```

## LynxDB

The LynxDB backend produces SPL2-compatible queries. A rule renders as a native `search` expression when LynxDB's search matches every one of its values exactly, and as a `where` expression otherwise. {{ added "0.24.0" }}

::: callout tip "LynxDB's own Sigma guide"
LynxDB maintains the canonical operator-facing guide for running Sigma rules on a LynxDB cluster, including the REST API path, saved queries, and end-to-end tutorials (whoami, bulk conversion, EVTX, CloudTrail, scheduled detection). See [Sigma rules on LynxDB](https://docs.lynxdb.org/docs/sigma/) and the linked subpages (compatibility, SPL2 mapping, pipelines, cookbook, troubleshooting, limitations, drift runbook). RSigma is the engine that emits the SPL2 in that flow.
:::

`search` stays in use for strings of letters, digits, spaces, and `. - _ : \` matched case-insensitively with `*` only at the start or end, for numeric and boolean equality, and for `exists`. Anything else puts the whole condition in `where`: regexes, CIDR, `null`, empty strings, `cased`, numeric comparisons, `?`, a literal `*`, and strings with other characters such as `/` or quotes.

| Sigma feature | `search` | `where` |
|---------------|----------|---------|
| Field equality | `field="value"` | `match(field, "(?i)^value$")` |
| Wildcards | `field="prefix"*`, `field=*"contains"*` | `.*` and `.` in the `match()` regex |
| Regex (`re` modifier) | | `match(field, "pattern")` |
| CIDR (`cidr` modifier) | | `cidrmatch("cidr", field)` |
| Case-sensitive (`cased` modifier) | | `match(field, "^Value$")` |
| Numeric comparison | | `coalesce(tonumber(field)>1000, false)` |
| `null` value | | `isnull(json_extract(_raw, "field"))` |
| Boolean AND/OR/NOT | Explicit parenthesization for `search`'s non-standard precedence (`NOT > OR > AND`) | Standard precedence |

See the [LynxDB backend reference](../reference/backends/lynxdb.md#search-or-where) for the full mapping.

```bash
rsigma backend convert rules/ -t lynxdb
```

Two output formats: `default` produces a full query with index prefix (`FROM main | search ...`), and `minimal` produces just the search expression for use as an API `q` parameter.

The target index defaults to `main`. Override it via pipeline state:

```yaml
transformations:
  - type: set_state
    key: index
    value: security_logs
```

```bash
rsigma backend convert rules/ -t lynxdb -p pipeline.yml
# Output: FROM security_logs | search ...
```

## Fibratus

The Fibratus backend produces Fibratus rule YAML, the format consumed by [Fibratus](https://github.com/rabbitstack/fibratus), an Apache-2.0 kernel-event detection and EDR engine. Unlike the other two backends, Fibratus is a runtime sensor rather than a log store, so the converted rules drop directly into a Fibratus installation's `Rules/` directory and the upstream loader runs them in-place.

| Sigma feature | Fibratus syntax |
|---------------|------------------|
| Field equality (literal) | `field ~= 'value'` (case-insensitive; `=` with `\|cased`; `evt.name` always uses `=`) |
| `contains` / `startswith` / `endswith` | `field icontains 'value'`, `field istartswith 'value'`, `field iendswith 'value'` (case-insensitive by default; bare forms with `\|cased`) |
| Wildcards (`*`, `?`) | `field imatches '*pat?ern*'`; `startswith: 'net*user'` becomes `field imatches 'net*user*'` |
| Multi-value list | `field iin ('a', 'b')` (or `imatches`/`icontains`/... lists); `\|all` stays AND-joined |
| Regex (`re` modifier) | `regex(field, 'pattern') = true` (multi-value: one variadic call) |
| CIDR (`cidr` modifier) | `cidr_contains(field, '10.0.0.0/8')` (multi-value: one variadic call) |
| Numeric compare | `field > N`, `field >= N`, ... |
| `exists` / `null` | `field != ''` / `field = ''`; a `null` value compares `field = ''`, since an absent field reads as an empty string |
| Fieldref | By field type: `(field2 != '' and field1 ~= field2)` for two strings, list operators for list fields, and a rejection for pairings Fibratus cannot compare as text (see [Field references](../reference/backends/fibratus.md#field-references)) {{ added "0.29.0" }} |
| List fields (`ps.args`, `dns.answers`, ...) | `field iin ('x')`, `field icontains ('x')`, ...: any element matches; `re`, `cidr`, and numeric matchers are rejected {{ added "0.29.0" }} |
| Boolean AND/OR/NOT | Lowercase tokens, with OR groups inside AND explicitly parenthesized |

Always pair the backend with the bundled `fibratus_windows` pipeline so Sigma's PascalCase fields (`Image`, `CommandLine`, `TargetFilename`, `TargetObject`, `DestinationIp`, ...) map to Fibratus's lowercase-dotted vocabulary (`ps.exe`, `ps.cmdline`, `file.path`, `registry.path`, `net.dip`) and so each logsource category is rewritten with the matching `evt.name` discriminator (`process_creation` -> `CreateProcess`, `network_connection` -> `Connect`, `dns_query` -> `QueryDns`, ...):

```bash
rsigma backend convert rules/windows/process_creation/ -t fibratus -p fibratus_windows
```

Two output formats: `default` (also aliased as `yaml`/`rule`) emits a complete YAML rule document per Sigma rule with the `name`/`id`/`version`/`description`/`labels`/`condition`/`min-engine-version`/`action` envelope, with `---` separators when multiple rules are converted at once. `expr` strips the envelope and emits only the bare filter expression for piping into ad-hoc Fibratus commands.

Because Fibratus loads one rule per file from its `Rules/` directory, point `--output` at a directory to get a separate `<title-slug>.yml` file per rule instead of one combined stream, ready to drop straight into the sensor:

```bash
rsigma backend convert rules/windows/ -t fibratus -p fibratus_windows -o ./Rules/
```

Backend options (`-O key=value`):

```bash
# Generate rules that auto-kill the offending process when they fire.
rsigma backend convert rules/ -t fibratus -p fibratus_windows -O action=kill

# Drop the description/labels block for a minimal rule envelope.
rsigma backend convert rules/ -t fibratus -p fibratus_windows -O emit_metadata=false

# Force case-sensitive operators globally (equivalent to setting |cased on every value).
rsigma backend convert rules/ -t fibratus -p fibratus_windows -O case_sensitive=true
```

Correlation rules lower to Fibratus's inline `sequence` DSL: `temporal_ordered` and `temporal` become a sequence with one stage per referenced rule; small-threshold `event_count` and `value_count` rules expand into repeated/distinct stages capped at `-O max_repeated_slots` (default 5). The four math-aggregate types (`value_sum`/`value_avg`/`value_percentile`/`value_median`) return `UnsupportedCorrelation` because Fibratus has no running-sum or quantile primitive. See the [Fibratus backend reference](../reference/backends/fibratus.md) for the full coverage matrix and an end-to-end correlation example.

## Selecting columns with `fields:`

When a Sigma rule lists `fields:`, the PostgreSQL backend emits `SELECT field1, field2, ...` instead of `SELECT *`. Each entry is a field, `*`, or a `count`, `sum`, `avg`, `min`, or `max` call over a field (or `count(*)`), optionally followed by `AS alias`. Field names are quoted like everywhere else in the query: mixed-case names and reserved words such as `user` are double-quoted, plain lowercase names are not. This gives you control over what each generated query returns without writing the SELECT clause by hand.

```yaml
title: Sad Puppy in Dog Supply Line
logsource:
    category: dog_supply
detection:
    selection:
        status: "sad"
    condition: selection
fields:
    - dog_name
    - dog_breed
    - status as current_state
```

```sql
SELECT dog_name, dog_breed, status AS current_state
FROM security_events
WHERE status ILIKE 'sad'
```

Any other entry, such as a different function, a nested call, a sub-select, or text with `;`, quotes, or comments, fails conversion with an error that names the entry, so a rule cannot add SQL through `fields`. An aggregate call groups the query by the other listed fields. See [Selecting columns](../reference/backends/postgres.md#selecting-columns) for the full grammar and how JSONB mode and the TimescaleDB formats render the list. {{ added "0.29.0" }}

## Skipping unsupported rules

Not every rule in a large ruleset translates cleanly to every backend. Use `--skip-unsupported` to drop those rules silently and continue:

```bash
rsigma backend convert rules/ -t postgres --skip-unsupported
```

Without the flag, the first unsupported rule fails the run with exit code 2 (rule error). Use the [`rsigma rule fields`](../cli/rule/fields.md) command beforehand to audit which fields each rule depends on, before discovering at conversion time that one is unsupported by your pipeline.

## Saving output

`-o path/to/output.sql` writes to a file instead of stdout. Combine with `--skip-unsupported` for a one-shot pipeline build:

```bash
rsigma backend convert rules/ -t postgres -f view \
    -p pipelines/ocsf_postgres.yml \
    --skip-unsupported \
    -o /var/lib/rsigma/sql/views.sql
psql -f /var/lib/rsigma/sql/views.sql
```

When `-o` names a directory (an existing directory, or a path ending in a separator that is created on demand) the converter writes one file per rule into it instead of a single combined file. Each file is named after a snake_case slug of the rule title and gets the backend's native extension (`.yml` for Fibratus, `.sql` for PostgreSQL). This is the easiest way to populate a sensor's rule directory, such as a Fibratus `Rules/` folder:

```bash
rsigma backend convert rules/windows/ -t fibratus -p fibratus_windows -o ./Rules/
```

## Convert named rulesets

{{ added "0.28.0" }}

`rsigma backend build` turns the `convert:` section of `rsigma.yaml` into repeatable exports. Each group names a ruleset, a target, and an output path; the command writes the queries and a manifest next to them. This is the path for a scheduled-query pipeline that needs several targets, or for CI that regenerates every artifact on each rule change.

```yaml
rulesets:
  linux_edge:
    sources: [rules/linux]

convert:
  defaults:
    format: default
    skip_unsupported: true
  groups:
    linux_edge_lynxdb:
      ruleset: linux_edge
      target: lynxdb
      pipelines: [sysmon]
      output: build/lynxdb/linux_edge.txt
      metadata:
        rule_group: linux
        time_window: 5m
```

```bash
rsigma backend build --config rsigma.yaml
```

The manifest records the group, ruleset, target, format, pipelines, output, generator version, query count, and one entry per detection or correlation document with its canonical hash and conversion status. Values under `metadata` are copied verbatim, so a consumer can carry a rule group, a lookback, or a time window without rsigma interpreting them.

Pipelines come only from the group or the defaults, never from the ruleset. `--group` selects a subset, `--check` reports drift without writing, and a failing group does not stop the others. See [`backend build`](../cli/backend/build.md) for the full contract.

## Workflow: from rules to a Grafana dashboard

A typical detection-engineering loop with the PostgreSQL backend:

1. Author rules in a Git-tracked directory.
2. CI runs `rsigma rule lint` and `rsigma rule validate` (see [Linting Rules](linting-rules.md) and [CI/CD](ci-cd.md)).
3. On merge to `main`, CI runs `rsigma backend convert -t postgres -f view -p pipelines/ocsf_postgres.yml` and commits the SQL into a deployment repository.
4. A Terraform or Atlas migration applies the generated `CREATE VIEW` statements to your PostgreSQL.
5. Grafana panels query the resulting views.
6. Alerting rules in Grafana Managed Alerting or in Prometheus query the same views (or the underlying tables) at scheduled intervals.

This avoids the impedance mismatch of running Sigma rules through pySigma at every alert evaluation. The conversion happens once per rule change, and your alerting infrastructure speaks plain SQL.

## Converting IR documents

{{ added "unreleased" }}

`backend convert` and `backend build` accept [IR documents](ir-documents.md) wherever they accept rule files. For a native target, a document's rules convert like YAML rules. When a rule or correlation carries the `rsigma.pipeline_state` custom attribute (a mapping that a producer such as the pySigma backend writes from its pipeline state), each key seeds the conversion's pipeline state before any `-p` pipeline runs, so a pipeline that sets the same key wins. That is how a pySigma `set_state` for `table` reaches the PostgreSQL backend:

```bash
rsigma backend convert -t postgres --without-pipeline rules.json
```

A value that is not a mapping fails the rule with `rsigma.pipeline_state must be a mapping of state keys`. For a delegated sigma-cli target, rsigma loads the documents and hands sigma-cli their rules as staged Sigma YAML, because sigma-cli reads only YAML. A document that fails to load is an error there, since sigma-cli cannot report it.

To convert with pySigma pipelines and rsigma's native backends in one step, use the `rsigma_postgres`, `rsigma_lynxdb`, and `rsigma_fibratus` targets of the [pySigma backend](pysigma-backend.md#native-targets). {{ added "unreleased" }}

## See also

- [CLI reference: `backend convert`](../cli/backend/convert.md) for the full flag table.
- [CLI reference: `backend build`](../cli/backend/build.md) for repeatable multi-target exports and manifests.
- [Hunting in the archive](hunting.md) for executing converted detection rules read-only and getting exemplar-shaped events back.
- [Backends reference: PostgreSQL/TimescaleDB](../reference/backends/postgres.md) for every option, modifier mapping, and edge case.
- [Backends reference: LynxDB](../reference/backends/lynxdb.md) for SPL2 specifics.
- [Backends reference: Fibratus](../reference/backends/fibratus.md) for the coverage matrix and correlation lowering.
- [Sigma rules on LynxDB](https://docs.lynxdb.org/docs/sigma/) for LynxDB-side guides covering compatibility, pipelines, the SPL2 mapping, and operational tutorials.
- [sigma-cli delegation](../reference/backends/sigma-cli.md) for non-native targets (`splunk`, `elasticsearch`, `kusto`, and more).
- [Processing Pipelines](processing-pipelines.md) for field mapping (essential for any non-default schema).
- [Linting Rules](linting-rules.md) for catching authoring mistakes before conversion.
