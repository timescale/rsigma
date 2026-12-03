---
description: "RSigma PostgreSQL and TimescaleDB backend reference: convert Sigma rules to SQL, with output formats, backend options, correlations, and type mappings."
---

# PostgreSQL/TimescaleDB Backend

The `postgres` backend (aliases: `postgresql`, `pg`) converts Sigma rules into PostgreSQL SQL, with optional TimescaleDB-specific extensions. It is the most fully featured of the conversion backends and the default choice for SOCs running PostgreSQL or TimescaleDB as their log store.

A float matches a string value by the text the evaluator prints for it on PostgreSQL 12 or later, which prints a `float8` in its shortest round-trip digits. See [Numbers](#numbers). {{ added "unreleased" }}

For the narrative version with workflow recipes (PostgreSQL view per rule, Grafana wiring, sliding-window correlations) see [Rule Conversion](../../guide/rule-conversion.md). For the CLI surface see [`backend convert`](../../cli/backend/convert.md), [`backend targets`](../../cli/backend/targets.md), [`backend formats`](../../cli/backend/formats.md).

## Backend options

Pass options via `-O key=value` on the command line. Unknown keys are silently ignored so forward-compatible options can land without breaking existing invocations.

| Option | Default | Effect |
|--------|---------|--------|
| `table` | `security_events` | Default table name. Overridden by pipeline `set_state` and per-rule `postgres.table` custom attribute. |
| `schema` | unset | PostgreSQL schema. Final reference becomes `schema.table`. |
| `database` | unset | Connection-level metadata used by some output formats. |
| `timestamp_field` | `time` | Column used for time-windowed queries (correlation `timespan`, `time_bucket` in TimescaleDB mode). It must be a plain SQL identifier and is quoted like a field column, so `EventTime` renders as `"EventTime"` and `user` as `"user"`. {{ added "unreleased" }} |
| `json_field` | unset | When set, fields are accessed via JSONB extraction. See [JSONB mode](#jsonb-mode). It must be a plain SQL identifier and is quoted like `timestamp_field`. {{ added "unreleased" }} |
| `correlation_method` | unset | Windowing strategy for correlation rules (`sliding`/`tumbling`/`session`), overriding each rule's own `window`. See [Window modes](#window-modes). |
| `gap` | unset | Default session gap (e.g. `5m`) used when a session window is requested and the rule declares no `gap`. A rule's own `gap` wins. |
| `array_fields` | unset | Comma-separated columns that hold JSON values, such as `-O array_fields=Tags,Hosts` for `jsonb` or `text[]` columns. In column mode the backend matches them the way the evaluator matches event values. See [Array columns](#array-columns). Pipeline state `array_fields` (a comma-separated string or a list) adds more columns. {{ added "unreleased" }} |

Pipeline `set_state` with keys `table`, `schema`, `database` overrides the corresponding `-O` option for the duration of one rule's conversion. Per-rule `custom_attributes` of `postgres.table`, `postgres.schema`, `postgres.database` override pipeline state. The full precedence chain is documented in [Custom Attributes](../custom-attributes.md#postgres-attributes).

## Modifier mapping

Every Sigma modifier is translated to a native PostgreSQL construct. The mapping is verified by the `postgres` backend's golden tests in [`crates/rsigma-convert/src/backends/postgres/tests.rs`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-convert/src/backends/postgres/tests.rs).

| Sigma modifier | PostgreSQL operator |
|----------------|---------------------|
| equality (no modifier) | `"field" ILIKE 'value'` (case-insensitive, with `%`, `_`, and `\` escaped so they match literally). A value without letters, such as `'4624'` or `'10.0.0.1'`, renders as `"field" = 'value'`, which matches the same rows and also works on an integer, `inet`, or timestamp column. A value with letters needs a text column. {{ added "0.24.0" }} |
| `contains` | `"field" ILIKE '%value%'` (case-insensitive) |
| `startswith` | `"field" ILIKE 'value%'` |
| `endswith` | `"field" ILIKE '%value'` |
| `cased` (any of the above) | switches `ILIKE` to `LIKE` (case-sensitive); a plain `cased` equality renders as `"field" = 'value'` |
| `re` | `"field" ~ 'pattern'` (case-sensitive, as the Sigma specification requires); `~*` with `\|i`. `\|m` adds the `(?w)` embedded option so `^` and `$` match at line breaks, merged into a leading options group such as `(?i)` because PostgreSQL reads only one. PostgreSQL's `.` matches a line break even without `\|s`, so a regex can over-match a multi-line value but never misses one. {{ added "0.24.0" }} PostgreSQL refuses a repetition bound above 255 (`RE_DUP_MAX`), so a longer count is rewritten into nested repetitions that match the same strings: `.{1000,}` becomes `(?:(?:.){255}){3}(?:.){235}(?:.)*` and `[^\\]{1,256}` becomes `(?:[^\\]){1}(?:[^\\]){0,255}`. {{ added "unreleased" }} The rewritten repetitions of one pattern may total at most 64 KiB, and nested counts may multiply to at most 65536, past which PostgreSQL refuses the pattern as too complex anyway; a rule past either limit fails conversion with a regex error naming the repetition, instead of expanding a count near 2^32 into gigabytes. {{ added "unreleased" }} |
| `cidr` | `(CASE WHEN ("field")::text ~ '^address$' THEN ("field")::inet END) <<= 'value'::cidr`, where `address` is a pattern for an IPv4 or IPv6 address of the network's family. The value is cast only when it is such an address, so a value such as `-`, which Windows logs for a missing address, does not match instead of failing the whole query, as in the rsigma engine. In columns mode the address may carry a mask, as an `inet` column's text does. |
| `exists: true` | `"field" IS NOT NULL`; `data->'field' IS NOT NULL` in [JSONB mode](#jsonb-mode), where a dotted path tests whether the [path walk](#dotted-paths) reaches a value {{ added "unreleased" }} |
| `exists: false` | `"field" IS NULL`; `data->'field' IS NULL` in [JSONB mode](#jsonb-mode), with the same path walk for a dotted path {{ added "unreleased" }} |
| number, `lt`, `lte`, `gt`, `gte` | `"field" > 1000`; in JSONB mode every value of the field compares the way the evaluator compares it (see [Numbers](#numbers)) {{ added "unreleased" }} |
| boolean | `"field" = true`; in JSONB mode a JSON boolean, the strings `true`, `1`, and `yes` (or `false`, `0`, and `no`) in any case, and the numbers 1 and 0 match, as in the evaluator {{ added "unreleased" }} |
| `all` | values combined with `AND` instead of the default `OR` |
| `fieldref` | Every value of the field against every value of the other field, as the evaluator compares them: the scalars of an array at any depth, numbers and booleans as text, nulls and objects skipped. Two single strings compare directly, as `lower((data->>'field')) = lower((data->>'other'))` (without `lower()` under `cased`); anything else takes an `EXISTS` over the values of both fields. Columns are read through `to_jsonb`, so columns of different types compare as text. See [Field references](#field-references). {{ added "unreleased" }} |
| `fieldref` with `contains` | The same shape with `strpos(a, b) > 0`; `startswith` uses `strpos(a, b) = 1` and `endswith` uses `right(a, char_length(b)) = b`. `\|cased` drops the `lower()` calls. `%` and `_` in the referenced value stay literal. {{ added "0.23.0" }} A row where either field has more than 1024 scalar values is returned for the whole rule, regardless of its other conditions; see [Field references](#field-references). {{ added "unreleased" }} |
| `neq` | `("field" ILIKE 'value') IS NOT TRUE`, which also matches when the field is missing or null. A list negates the whole item: `("field" ILIKE 'a' OR "field" ILIKE 'b') IS NOT TRUE`. {{ added "0.24.0" }} |
| `fieldref` with `neq` | `(<fieldref>) IS NOT TRUE`, which matches when no value of the field equals a value of the other field, or when either field is missing or has no values. {{ added "unreleased" }} |
| `null` value | `"field" IS NULL` |
| keywords | `to_tsvector('simple', security_events::text) @@ plainto_tsquery('simple', 'value')` |

Keyword matching uses the `'simple'` text-search configuration (no language stemming) over the whole event: the JSONB column as text with `-O json_field=...`, or the table row as text otherwise, referenced by the unqualified table name. A `query_expression_placeholders` template that gives the table an alias hides that name, so keyword rules need the JSONB column or an unaliased table. The query matches the token against every column concatenated. This is intentionally broader than per-field FTS: keyword detections in Sigma are unbound, "search this string anywhere in the event". Full-text search matches whole tokens, not substrings, and the parser keeps file paths and host names such as `/dev/tcp/10.0.0.1/4444` and `mimikatz.exe` as single tokens, so a keyword that is only part of such a token does not match. Full-text search also ignores case, so a `cased` keyword fails conversion. {{ added "unreleased" }}

A keyword with `base64` or `base64offset` encodes to fragments of a longer base64 string, which full-text search can't find, so each fragment is a substring match over the same event text: `security_events::text ILIKE '%SUVY%'`, or `LIKE` with `cased`. {{ added "unreleased" }}

Nested conditions are parenthesized by SQL precedence (`NOT` > `AND` > `OR`): an `OR` under an `AND`, such as a value list in a selection that also tests another field, becomes `("Image" ILIKE E'%\\\\a.exe' OR "Image" ILIKE E'%\\\\b.exe') AND "CommandLine" ILIKE '%x%'`, and every negation, such as `not 1 of filter_*`, becomes `(... OR ...) IS NOT TRUE`. {{ added "0.24.0" }}

A comparison on a missing field is NULL in SQL, and `NOT NULL` is still NULL, so `NOT` would drop an event that Sigma matches: `selection and not filter` must match when the event lacks the field `filter` tests. `IS NOT TRUE` maps NULL to true, which matches Sigma and the rsigma engine. {{ added "0.24.0" }}

Field names other than plain lowercase identifiers are double-quoted (`"CommandLine"`). String literals are always single-quoted with PostgreSQL-standard escaping (`'don''t'`). Identifiers passed through `-O table=...` are validated against `^[A-Za-z_][A-Za-z0-9_$]*$` before insertion; non-matching identifiers fail conversion with `InvalidIdentifier`. See [Security Hardening: SQL injection prevention](../security.md#sql-injection-prevention).

A `"` inside a quoted field name is doubled (`"a""b"`), so it cannot end the identifier. {{ added "0.28.0" }}

### String constants and `standard_conforming_strings`

{{ added "unreleased" }}

With `standard_conforming_strings` off, a backslash in a plain `'...'` constant starts an escape, so `'C:\Temp\'` would read as `C:Temp'` and run on into the rest of the query. A string literal that holds a backslash therefore renders as an escape string constant with each backslash doubled, which reads the same whatever the setting is: `"Image" ILIKE E'%\\\\System32\\\\'` for `Image|endswith: '\System32\'` (each backslash in the value is doubled once as the `LIKE` escape and again for the constant), `"CommandLine" ~ E'\\x27'` for a regex, and `rule_name IN (E'a\\b')` for a correlation over a rule named `a\b`. Literals without a backslash stay plain constants. The fixed patterns the backend adds for numeric casts and CIDR matching use `[.]` instead of `\.`, so they hold no backslash. `rsigma_convert::backends::postgres::string_literal` renders a constant this way for code that builds its own SQL.

A lowercase field name that is a reserved PostgreSQL keyword, such as `user`, `group`, `order`, or `current_user`, is double-quoted too, in predicates, `fields`, `GROUP BY`, `PARTITION BY`, and aggregates. Unquoted, `user` and `current_user` read as the session user and `group` and `order` fail to parse. A table or schema name that is a reserved keyword is quoted in its lowercase form (`-O table=User` renders as `"user"`), so it names the same table an unquoted name would. {{ added "unreleased" }}

A `query_expression_placeholders` template can use `{query}`, `{table}`, `{rule.title}`, and `{rule.id}`. Each placeholder is substituted once, so placeholder text inside a rule's values stays literal. The rule title and ID render with single quotes doubled, so place them inside a string literal such as `'{rule.title}'`. {{ added "0.28.0" }}

The rule title and ID render for where the template places them, always on one line: {{ added "unreleased" }}

- In an escape string constant (`E'{rule.title}'`), with backslashes and single quotes doubled. Use this form for metadata that can hold a backslash.
- In a plain constant (`'{rule.title}'`) or a `U&'...'` constant, with single quotes doubled. A value with a backslash fails conversion, since no plain constant reads a backslash the same with `standard_conforming_strings` on and off.
- In a quoted identifier (`"{rule.title}"`), with double quotes doubled.
- In a `--` or `/* */` comment, as is. A value holding `/*` or `*/` fails conversion in a block comment.
- In a dollar-quoted constant (`$$...$$`), as is. A value holding `$` fails conversion.
- Anywhere else the text would read as SQL, so conversion fails with `InvalidQueryTemplate`.

`{query}` and `{table}` must be in SQL code: in a string constant, a quoted identifier, or a comment, the generated SQL's own constants would end the template's and a rule value could read as SQL, so conversion fails with `InvalidQueryTemplate`. The template is read past each substituted value the way PostgreSQL reads the value, and the rendered query is read again from the start: a value whose first or last character joins the template text next to it into one token fails conversion, such as `*` after a `/` in a block comment, which opens a nested comment, `/` after a `*`, which ends it, or a title that completes a `$tag$` delimiter with the template's `$` characters. {{ added "unreleased" }}

[`hunt run`](../../cli/hunt/run.md) refuses rules whose pipeline sets a template. {{ added "unreleased" }}

## Output formats

Pick the format with `-f <format>`. List available formats with [`backend formats postgres`](../../cli/backend/formats.md).

### `default`

Plain `SELECT * FROM <table> WHERE ...`, one per rule:

```sql
SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'
```

Use for ad-hoc execution in `psql`, embedding into application code, or as the source for materialized views built elsewhere.

### `view`

Wraps each rule's query in `CREATE OR REPLACE VIEW sigma_<sanitized-id> AS SELECT ...`:

```sql
CREATE OR REPLACE VIEW sigma_8b1d8c97_5b3a_4d77_9b48_7c5f7c8b1a2a AS
    SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'
```

The view of a rule's second and later conditions (a `condition` list) ends in `_1`, `_2`, and so on, so each condition keeps its own view. Within one conversion run (`backend convert`, `backend build`, the MCP `convert_rules` tool, or `convert_collection`), a rule whose views would take names an earlier rule's views already have, such as two rules without IDs whose titles sanitize to the same text (`Same Name` and `same-name`), takes the next free suffix on its base name instead: `sigma_same_name_2`, then `sigma_same_name_3`. Names that are already unique are unchanged, and a rule converted on its own through `Backend::convert_rule` keeps its plain name. {{ added "unreleased" }} A name longer than the 63 bytes PostgreSQL keeps would be truncated into the name of another rule's view, so it keeps its first 46 bytes and ends in 16 hex digits of a SHA-256 of the whole name. The same names apply to `continuous_aggregate`. {{ added "unreleased" }}

Useful for dashboards: each rule becomes a named view that Grafana, Superset, or any SQL client can query without parsing rsigma's SQL. Combine with a CI pipeline that runs `backend convert -f view ... > views.sql` and `psql -f views.sql` to keep the database in sync with the rule repo.

### `timescaledb`

Adds `time_bucket('1 hour', <timestamp_field>) AS bucket` to the projection. Use when your events sit on a TimescaleDB hypertable:

```sql
SELECT time_bucket('1 hour', time) AS bucket, *
    FROM security_events WHERE "EventID" = 4625
```

When the rule's `fields` include an aggregate call, the query groups by the bucket and the other listed fields. {{ added "unreleased" }}

### `continuous_aggregate`

Wraps each detection rule in `CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous) AS ... WITH NO DATA`. TimescaleDB requires a continuous aggregate to group by a time bucket, so the query groups by the hourly bucket and the rule's listed fields, and counts the matching events as `event_count` unless `fields` has an aggregate call of its own. A rule without `fields` becomes an hourly event count, and `*` in `fields` fails conversion. {{ added "unreleased" }}

```sql
CREATE MATERIALIZED VIEW sigma_9d2e7c48_4a3b_4f99_93c9_1c5f7c8b1a2a
    WITH (timescaledb.continuous) AS
    SELECT time_bucket('1 hour', time) AS bucket, count(*) AS event_count
    FROM security_events WHERE "EventID" = 4625
    GROUP BY time_bucket('1 hour', time)
    WITH NO DATA
```

TimescaleDB refreshes the aggregate in the background; your dashboards query the materialized result instead of the raw hypertable.

TimescaleDB refuses CTEs and subqueries in a continuous aggregate, which the array-aware predicates of [JSONB mode](#jsonb-mode), [dotted paths](#dotted-paths), [field references](#field-references), array blocks, and [array columns](#array-columns) need. In this format each such predicate moves into an `IMMUTABLE` SQL function emitted before the view. The view calls it with the JSONB column, or with `to_jsonb` of each column the predicate reads, and the string arm of a top-level field stays in the view. The function body is dollar-quoted with a tag that does not occur in it. {{ added "unreleased" }}

A function's name is the first 40 bytes of the view name and 16 hex digits of a SHA-256 over the rule's ID (or title), the condition's index, the function's parameters, and its body. Two functions share a name only when they have the same definition, so `CREATE OR REPLACE FUNCTION` never changes the function of another view, even when two rules' view names sanitize or truncate to the same text. A predicate repeated in one query becomes one function. Within one conversion run, a function name already recorded with a different definition, in the same query or for an earlier rule, fails conversion with an error naming both rules. {{ added "unreleased" }}

```sql
CREATE OR REPLACE FUNCTION sigma_2c9a7c55_0e3d_4c6b_8d9e_5a1f7c3e2b_<16 hex digits>(data jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $sigma_p0$ SELECT EXISTS (WITH RECURSIVE ...) $sigma_p0$;

CREATE MATERIALIZED VIEW sigma_2c9a7c55_0e3d_4c6b_8d9e_5a1f7c3e2b40
    WITH (timescaledb.continuous) AS
    SELECT time_bucket('1 hour', time) AS bucket, data->>'User' AS "User", count(*) AS event_count
    FROM security_events
    WHERE (((jsonb_typeof(data->'CommandLine') = 'string' AND data->>'CommandLine' ILIKE '%whoami%')
        OR (jsonb_typeof(data->'CommandLine') = 'number' AND <digits of an i64 integer> ILIKE '%whoami%'))
        OR (<any other number, a boolean, or an array>
            AND sigma_2c9a7c55_0e3d_4c6b_8d9e_5a1f7c3e2b_<16 hex digits>(data)))
    GROUP BY time_bucket('1 hour', time), data->>'User'
    WITH NO DATA
```

Run each rule's statements in order, since the view calls its functions. `CREATE OR REPLACE FUNCTION` lets the output be applied again. {{ added "unreleased" }}

The format applies to base detection rules. Correlation rules are not the right shape for continuous aggregates; convert them separately with `default` or `sliding_window`.

### `sliding_window`

Uses SQL window functions for `event_count` correlations, producing a per-row sliding window that emits every event crossing the threshold:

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

Use when you want per-event explanations of why a brute-force correlation fired (every row above the threshold appears in the output, not just a single aggregate row). Base detection rules return `unknown output format: sliding_window` and must be skipped with `--skip-unsupported`.

## JSONB mode

Setting `-O json_field=data` switches the backend from bare column references to JSONB extraction. Useful when events land in a single JSONB column (Okta logs, CloudTrail, OCSF, any "blob" shape).

Top-level fields use `->>` (returns `text`):

```sql
-- Sigma field: eventType
data->>'eventType'
```

Dotted field paths emit chained operators. Every intermediate segment uses `->` (returns `jsonb`); the final segment uses `->>` (returns `text`):

```sql
-- Sigma field: securityContext.isProxy
data->'securityContext'->>'isProxy'

-- Sigma field: actor.detail.alternateId
data->'actor'->'detail'->>'alternateId'
```

Field values are matched the way the evaluator matches event values: a field holding an array matches when any scalar in it matches, at any depth, and nulls and objects never match. A string matches as itself, and a number or boolean matches string values as the evaluator prints it. {{ added "unreleased" }}

A top-level field keeps the text predicate for string values and tests any other value with an SQL/JSON path predicate, which follows arrays the way the evaluator does. JSONB mode therefore needs PostgreSQL 12 or later. {{ added "unreleased" }}

```sql
-- Sigma: CommandLine|contains: whoami
((jsonb_typeof(data->'CommandLine') = 'string' AND data->>'CommandLine' ILIKE '%whoami%')
  OR (jsonb_typeof(data->'CommandLine') IN ('boolean','array') AND (CASE
    WHEN jsonb_path_exists(data->'CommandLine', 'strict $.** ? (@.type() == "object")')
    THEN jsonb_path_exists(data->'CommandLine', 'lax $[*][*]...[*] ? (<filter>)')
    ELSE jsonb_path_exists(data->'CommandLine', 'strict $.** ? (<filter>)') END)))
-- <filter>: (@.type() == "string" && @ like_regex "(?:[Ww][Hh][Oo][Aa][Mm][Iiİ])" flag "s")
```

Strict `.**` reaches every array level of a value that holds no object. Lax mode never enters an object, and its path repeats `[*]` 126 times, which with the two levels its filter unwraps reaches 128 levels, as deep as rsigma reads JSON. A pattern becomes a `like_regex` anchored as its modifier requires, with the `s` flag so that `*` and `?` match a newline as `%` and `_` do. A case-insensitive pattern writes each letter as the class of the characters that lowercase to the same character, which is how `ILIKE` compares under a libc collation. A boolean matches when its text, `true` or `false`, matches the pattern. A boolean matcher such as `Elevated: true` reads booleans, the words `true`, `1`, and `yes` in any case, and the numbers that round to 1 as an `f64` (0 for `false`), through exact decimal bounds. An IPv4 `cidr` becomes a regex over the addresses of the network. {{ added "unreleased" }}

These matchers keep the subquery, an `EXISTS` that walks the value's arrays and tests the text of each scalar, because no path predicate matches exactly what the evaluator matches: {{ added "unreleased" }}

- A string pattern that can match a number's text, such as `5` or `1.5`, and `re`: a path cannot print a number as the evaluator does. `.string()`, from PostgreSQL 17, prints `1.0` as `1.0` where the evaluator prints `1`.
- Numeric comparisons: a path cannot read a numeric string as the evaluator does. `.double()` fails on `"1e400"`, which the evaluator reads as an infinity, and on PostgreSQL 12 to 15 it rounds `"4688.000000000001"` to 4688 and accepts `" 4688"`; `.number()` arrives only in PostgreSQL 17.
- An IPv6 `cidr`: a path has no address type.
- [Dotted paths](#dotted-paths): lax mode unwraps only one array level at a key step, and strict `.**` enters objects.
- [Field references](#field-references): a path compares typed values, so `5` does not equal `"5"`, and takes a regex only as a literal.

The subquery form for such a matcher keeps the text predicate for string values and matches a JSON integer in the `i64` range through its digits:

```sql
-- Sigma: CommandLine|contains: '1'
(((jsonb_typeof(data->'CommandLine') = 'string' AND data->>'CommandLine' ILIKE '%1%')
  OR (jsonb_typeof(data->'CommandLine') = 'number' AND (CASE WHEN jsonb_typeof(data->'CommandLine') = 'number'
    THEN <the value is an i64 integer> AND (data->'CommandLine')::numeric::text ILIKE '%1%' END)))
  OR ((jsonb_typeof(data->'CommandLine') IN ('number','boolean','array') AND <the value is not an i64 integer>) AND EXISTS (
    WITH RECURSIVE __sigma_c(v) AS (
      SELECT data->'CommandLine'
      UNION ALL SELECT __sigma_x.v FROM __sigma_c AS __sigma_d
        CROSS JOIN LATERAL unnest(ARRAY(SELECT jsonb_array_elements(__sigma_d.v))) AS __sigma_x(v)
        WHERE jsonb_typeof(__sigma_d.v) = 'array')
    SELECT 1 FROM __sigma_c AS __sigma_r CROSS JOIN LATERAL (SELECT <text of __sigma_r.v> AS t) AS __sigma_s
    WHERE COALESCE(jsonb_typeof(__sigma_r.v) IN ('string','number','boolean') AND (__sigma_s.t ILIKE '%1%'), false))))
```

The values of a value list on one field are joined with `OR` inside each arm, and into one `like_regex` alternation in a path predicate, so the list is tested in one pass. {{ added "unreleased" }}

Two expression indexes keep this form fast. An index on `(data->>'CommandLine')` serves the string arm, and an index on `(jsonb_typeof(data->'CommandLine'))` finds the rows that take the second arm, so the planner can combine both in a bitmap scan: {{ added "unreleased" }}

```sql
CREATE INDEX ON security_events ((data->>'CommandLine'));
CREATE INDEX ON security_events ((jsonb_typeof(data->'CommandLine')));
```

PostgreSQL does not run a query in parallel workers while its filter holds a correlated subquery, so a rule whose matchers all take the path predicate scans in parallel, and a rule with one subquery scans in one process. The planner also adds a subquery's cost to every row, so on a large table the estimate of such a rule passes `jit_above_cost` and its inlining and optimization thresholds, and compiling a long rule can take seconds. Turn JIT off for the role that runs detection queries (`ALTER ROLE detections SET jit = off`) or raise `jit_above_cost` when queries spend their time in JIT, as `EXPLAIN (ANALYZE)` reports. The path predicates cost little to plan and do not reach the JIT thresholds. {{ added "unreleased" }}

`exists` tests the `->` (jsonb) form, which is SQL NULL only when the key is absent. A key whose value is JSON `null` exists, as Sigma requires. Flat columns cannot make this distinction, because a typed column stores an absent field and a null value as the same SQL NULL.

### Dotted paths

{{ added "unreleased" }}

A dotted or indexed field follows the evaluator's path rules: a key equal to the whole path (`"a.b"`) wins when present; otherwise a key step on an array visits every element, at any depth, and an index step selects one element of an array. When the path reaches one value without crossing an array, the direct chain decides; otherwise a recursive walk collects every value the path reaches:

```sql
-- Sigma: securityContext.isProxy: 'true'
(CASE WHEN jsonb_typeof(data->'securityContext'->'isProxy') = 'string' AND (data->'securityContext.isProxy') IS NULL
  THEN data->'securityContext'->>'isProxy' ILIKE 'true'
  WHEN <the direct chain reaches an i64 integer> THEN (data->'securityContext'->'isProxy')::numeric::text ILIKE 'true'
  ELSE EXISTS (WITH RECURSIVE __sigma_w(v, i) AS (...), __sigma_v(v) AS (...), __sigma_c(v) AS (...) SELECT 1 FROM __sigma_c ...) END)
```

The walk steps through two constant arrays: the kind of each step (`'k'` for a key, `'i'` for an index) and its argument. `exists` on a dotted path tests whether the walk reaches a value, and a `null` value matches when it reaches none or a single JSON `null`, since several values form an array, which is not null.

PostgreSQL returns a scalar itself for `scalar -> 0`, where the evaluator finds nothing, so every index step is guarded by `jsonb_typeof(<parent>) = 'array'`, in predicates and in `fields` and correlation columns. An index beyond the `int` range is clamped to it, since no `jsonb` array is that long.

### Numbers

{{ added "unreleased" }}

Numeric comparisons read each value the way the evaluator reads it. A JSON integer in the `i64` range, and a string of decimal digits in that range, compare exactly. Any other JSON number, and a string in Rust's `f64` grammar (`1.5`, `.5`, `12.`, `1e3`, and `inf` or `infinity` in any case), compares as a `float8`. Magnitudes past the `float8` range saturate to an infinity or to zero as Rust does, where a plain cast would fail the query, and so does an exponent of five or more digits. The test for an infinity runs before any arithmetic, so JSONB numbers up to the `numeric` limits of about 10^131072 and 10^-16383 read without the overflow error that would fail the whole query. {{ added "unreleased" }} `NaN` never matches, and a string longer than 1001 characters is not read as a number, so the casts cannot overflow. An integer literal compares against a float exactly, through the float's floor, since a `float8` to `numeric` cast keeps only 15 digits. A float literal compares against the value as an `f64`, with equality within `f64::EPSILON`, as the evaluator does.

A JSON integer in the `i64` range compared with integer literals does not need the subquery: it compares as `numeric` (`(data->'ProcessId')::numeric > 1000`), a list of equalities as one `IN` list, and other values take the candidates below. {{ added "unreleased" }}

```sql
-- Sigma: ProcessId|gt: 1000, inside the EXISTS over the candidates
(CASE WHEN __sigma_s.i IS NOT NULL THEN __sigma_s.i > 1000
  ELSE COALESCE((CASE WHEN __sigma_s.f IS NULL THEN NULL ... WHEN floor(__sigma_s.f)::bigint > 1000 THEN 1 ... END) > 0, false) END)
```

A number matches string values as the evaluator prints it: an `i64` integer in decimal, and any other number as its `f64` value in the shortest round-trip digits without an exponent, so `1.0` reads as `1`, `1e300` as `1` followed by 300 zeros, and `1.5e-7` as `0.00000015`. The text reads the `float8` output, those shortest round-trip digits from PostgreSQL 12 on while `extra_float_digits` is positive (the default), as `numeric`, which drops the exponent. JSONB stores numbers as `numeric`, so it keeps an exponent-form integer such as `9.007199254740993e15` exact and reads `-0.0` as 0, and the evaluator reads JSON numbers the same way. A number past the `float8` range reads as `Infinity` or `-Infinity`, spelled out rather than cast through `numeric`, which has no infinity before PostgreSQL 14. {{ added "unreleased" }}

Each path segment is validated against `^@?[A-Za-z_][A-Za-z0-9_$]*(-[A-Za-z0-9_$]+)*$` before insertion, which admits identifiers, hyphenated names such as `cs-method` and `c-uri`, and `@timestamp`; malformed and empty segments fail conversion. {{ added "unreleased" }} See [Security Hardening](../security.md#sql-injection-prevention).

### Array matching

In JSONB mode the backend lowers the experimental [array matching](../../guide/array-matching.md) constructs:

- **Positional index** `field[N]` follows the [dotted path](#dotted-paths) rules. Negative indices count from the end through PostgreSQL's native negative subscripts (`->-1`, PG 11+). The direct chain applies only when the indexed value is an array: {{ added "unreleased" }}

```sql
-- Sigma field: args[0]
(CASE WHEN jsonb_typeof(data->'args'->0) = 'string' AND (data->'args[0]') IS NULL AND jsonb_typeof(data->'args') = 'array'
  THEN data->'args'->>0 ILIKE 'cmd.exe' ELSE EXISTS (...) END)
```

- **Object-scope blocks** `field[any]:`, `[all]`, `[all_or_empty]`, and `[none]` iterate the members of the field's value with `jsonb_array_elements`, as the evaluator does: an array's elements are its members, any other value is one member, and a missing or null value has none. `[all]` also requires a member, and `[all_or_empty]` and `[none]` match an empty or missing array. {{ added "unreleased" }}

```sql
-- connections[any]: { protocol: TCP, ip|cidr: 123.1.0.0/16 }
EXISTS (SELECT 1 FROM jsonb_array_elements((CASE WHEN data->'connections' IS NULL OR jsonb_typeof(data->'connections') = 'null' THEN '[]'::jsonb
    WHEN jsonb_typeof(data->'connections') = 'array' THEN data->'connections' ELSE jsonb_build_array(data->'connections') END)) AS __sigma_e0
  WHERE <protocol ILIKE 'TCP' on __sigma_e0> AND <ip in 123.1.0.0/16 on __sigma_e0>)

-- connections[all]
(jsonb_array_length(<members>) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(<members>) AS __sigma_e0 WHERE (<body>) IS NOT TRUE))

-- containers[none], then containers[all_or_empty]
NOT EXISTS (SELECT 1 FROM jsonb_array_elements(<members>) AS __sigma_e0 WHERE <body>)
NOT EXISTS (SELECT 1 FROM jsonb_array_elements(<members>) AS __sigma_e0 WHERE (<body>) IS NOT TRUE)
```

Inside a block, a field resolves within the member and takes the first value it reaches, as the evaluator does, and its values match the way a top-level field's values do. A field-less item, a `.` element reference, and keywords match the member itself, so a block over scalars, nested arrays, or numbers matches as in the evaluator. A `fieldref` inside a block compares the member's field with the referenced field of the whole event. {{ added "unreleased" }}

An **extended** block body (a `condition:` plus named element-scoped sub-selections) lowers to the same primitive, with the condition compiled into the inner predicate as a boolean expression over the member (`AND`, `OR`, and `NOT`, grouped by SQL precedence).

In column mode, array matching works on the columns declared in [`array_fields`](#array-columns) and on dotted paths into them, and reports `UnsupportedArrayMatching` for any other column. {{ added "unreleased" }}

### Field references

{{ added "unreleased" }}

A `fieldref` collects the values of both fields the way the value matchers do and compares every pair as text. When both fields hold a single string, they compare directly; any other combination takes the `EXISTS`:

```sql
-- Sigma: Image|fieldref: ParentImage
(CASE WHEN jsonb_typeof(data->'Image') = 'string' AND jsonb_typeof(data->'ParentImage') = 'string'
  THEN lower((data->>'Image')) = lower((data->>'ParentImage'))
  ELSE EXISTS (WITH RECURSIVE __sigma_a_c(v) AS (...), __sigma_b_c(v) AS (...)
    SELECT __sigma_a_s.t FROM __sigma_a_c AS __sigma_a_r CROSS JOIN LATERAL (SELECT lower(<text of __sigma_a_r.v>) AS t) AS __sigma_a_s
      WHERE <__sigma_a_r.v is a scalar>
    INTERSECT
    SELECT __sigma_b_s.t FROM __sigma_b_c AS __sigma_b_r CROSS JOIN LATERAL (SELECT lower(<text of __sigma_b_r.v>) AS t) AS __sigma_b_s
      WHERE <__sigma_b_r.v is a scalar>) END)
```

Equality intersects the two sets of texts, which PostgreSQL does by hashing or sorting, so its work grows with the number of values rather than the number of pairs. A substring operator (`contains`, `startswith`, `endswith`) has to test pairs, so it compares the first 1024 scalar values of each field, which bounds the work at about a million comparisons per row. Rows where either side of a substring `fieldref` has more than 1024 scalar values are not compared in full, so such rows are returned for the whole rule, regardless of its other conditions. This can produce false positives, never false negatives. {{ added "unreleased" }}

Two arrays match when they share a value, and a scalar matches an array that holds it, on either side. Two empty arrays, two nulls, and two equal objects do not match, and `cased` compares text, so `5` equals `"5"`. In column mode each column is read through `to_jsonb("column")`, so `text`, numeric, `jsonb`, and array columns compare by the same rules. A field-to-field comparison cannot use an index, so its cost is per row and grows with the number of values on each side.

### Array columns

{{ added "unreleased" }}

In column mode a column holds one value unless its type is `jsonb` or an array type, which the backend cannot see. Name such columns in `array_fields`, and the backend matches them through `to_jsonb("column")` by the rules of JSONB mode: any scalar of an array matches, numbers and booleans match as the evaluator prints them, positional indexes and array blocks apply, and a dotted field whose first segment is a declared column walks into it, unless a declared column is named like the whole path. Other columns keep the direct comparison, so their indexes still apply, and an undeclared array column fails with a type error instead of mismatching.

```bash
rsigma backend convert -t postgres -O array_fields=Tags,Hosts rules/
```

```sql
-- Sigma: Tags: malware, with Tags declared
(CASE WHEN jsonb_typeof(to_jsonb("Tags")) = 'string' THEN (to_jsonb("Tags")) #>> '{}' ILIKE 'malware' ELSE EXISTS (...) END)
```

A declared `double precision` or `boolean` column also matches string values by the text the evaluator prints for its value, instead of failing with a type error.

## Selecting columns

A rule's `fields` list replaces `SELECT *` with the listed columns. Each entry must be one of: {{ added "unreleased" }}

- `*`.
- A field name: identifier segments joined by `.`, each optionally hyphenated or led by `@` (`CommandLine`, `userIdentity.arn`, `c-uri`, `@timestamp`), plus positional `[N]` indices in [JSONB mode](#jsonb-mode). It is quoted like any other field.
- A call to `count`, `sum`, `avg`, `min`, or `max` (in any case) over a field, or `count(*)`.

A field or call can end with `AS alias` (in any case), where the alias is a plain SQL identifier. Anything else fails conversion with `InvalidSelectField`, which names the entry: other functions, nested calls, sub-selects, operators, quotes, comments, and `;`. Rule content therefore never reaches the query as SQL. For a projection outside this grammar, set a pipeline `query_expression_template`, which replaces the whole query shape and ignores `fields`.

```yaml
fields:
    - CommandLine as cmd
    - user
    - count(*) AS hits
```

```sql
SELECT "CommandLine" AS cmd, "user", count(*) AS hits
    FROM security_events WHERE ... GROUP BY "CommandLine", "user"
```

When the list has an aggregate call, the query groups by the other listed fields, and `*` cannot appear with it. In JSONB mode an extracted field is named after the Sigma field (`data->>'Image' AS "Image"`), so a view over several fields has distinct column names, and `sum` and `avg` aggregate the value cast to `numeric` as numeric comparisons do. A pipeline `query_expression_template` ignores `fields`, and [`hunt run`](../../cli/hunt/run.md) clears them.

## Correlation rules

The backend handles every aggregation type:

| Correlation type | Strategy |
|------------------|----------|
| `event_count` | `GROUP BY <group-by> HAVING COUNT(*) >= N`. With `sliding_window` format, uses `COUNT(*) OVER (PARTITION BY ... ORDER BY <ts> RANGE BETWEEN INTERVAL '<timespan>' PRECEDING AND CURRENT ROW)`. |
| `value_count` | `GROUP BY <group-by> HAVING COUNT(DISTINCT <field>) >= N`. |
| `value_sum` | `GROUP BY ... HAVING SUM(<field>) >= N`. |
| `value_avg` | `GROUP BY ... HAVING AVG(<field>) >= N`. |
| `value_percentile` | `GROUP BY ... HAVING PERCENTILE_CONT(p) WITHIN GROUP (ORDER BY <field>) >= N`. |
| `value_median` | Same as `value_percentile` with `p = 0.5`. |
| `temporal` | CTE: the referenced rules' hits selected from the source table in `WITH matched AS (SELECT * FROM <table> WHERE rule_name IN (...))`, then a `SELECT <group-by>, COUNT(DISTINCT rule_name) AS distinct_rules FROM matched HAVING ... >= N`. |
| `temporal_ordered` | The `temporal` query plus one CTE per referenced rule that takes the earliest hit of that rule at or after the previous rule's step, per group (`MIN(CASE WHEN rule_name = '<rule>' AND <ts> >= __step_<n-1> THEN <ts> END) OVER (PARTITION BY <group-by>)`). `HAVING ... AND MAX(__step_<last>) IS NOT NULL` keeps a group only when the rules hit in `rules` order; equal timestamps count as in order. {{ added "0.24.0" }} |

Non-temporal correlations that reference detection rules in the same collection auto-wrap the detection logic in `WITH combined_events AS (q1 UNION ALL q2 ...)`. Each embedded query is the rule's `default` query with every column, whatever the output format and the rule's `fields`, so the correlation can read its group-by and value fields, and `-f view`, `-f continuous_aggregate`, and `-f sliding_window` produce valid correlation SQL. {{ added "unreleased" }} A non-temporal correlation that references another correlation, or a detection rule whose `default` query fails to convert, fails to convert, because there is no detection query to embed. {{ added "0.24.0" }} Multi-table temporal correlations (where referenced detection rules target different tables via pipeline routing) generate `UNION ALL` CTEs with a `rule_name` discriminator column.

### Window modes

A correlation rule's `window` attribute selects the windowing strategy, independent of the output format:

| `window` | Strategy |
|----------|----------|
| absent or `sliding` | Unchanged from before the attribute existed: the per-format aggregate (or the window-function form under `sliding_window`). |
| `tumbling` | Boundary-aligned buckets sized to the rule's `timespan`: `time_bucket('<timespan> seconds', <ts>)` on TimescaleDB, `date_bin('<timespan> seconds', <ts>, TIMESTAMPTZ 'epoch')` on plain PostgreSQL, added to the `GROUP BY`. |
| `session` | Gaps-and-islands: `LAG` marks the first event of each session (gap larger than `gap`), a running `SUM` assigns a per-group `session_id`, and the aggregate is grouped per session. |

In JSONB mode the group-by columns are named after their Sigma fields (`data->>'User' AS "User"`), and `value_sum`, `value_avg`, `value_percentile`, and `value_median` aggregate the value cast to `numeric`, as numeric comparisons do, since PostgreSQL has no `SUM` or `PERCENTILE_CONT` over text. {{ added "unreleased" }}

Tumbling and session apply to every correlation type. For the aggregate types (`event_count`, `value_count`, `value_sum`, `value_avg`, `value_percentile`, `value_median`) the per-window aggregate is computed over the events; for `temporal`/`temporal_ordered` the combined detections are bucketed (tumbling) or sessionized (session) and each window counts the distinct referenced rules. `temporal_ordered` enforces the order within each bucket or session. {{ added "0.24.0" }}

For session windows the `gap` is honored exactly, but the `timespan` cap is enforced as a `HAVING (MAX(<ts>) - MIN(<ts>)) <= INTERVAL '<timespan> seconds'` filter, which drops sessions longer than the cap rather than splitting them mid-session as the runtime engine does. `rsigma backend convert` emits a stderr warning noting this approximation.

A `temporal` or `temporal_ordered` string condition with negated rule references is an absence correlation, which this backend cannot express as a query because "no B in the window" has no aggregate form. The rule fails with `UnsupportedCorrelation` and a message explaining the deadline semantics. {{ added "unreleased" }}

The strategy can also be chosen at conversion time with `-O correlation_method=NAME`, following pySigma's `correlation_methods` model. The backend advertises `sliding` (default), `tumbling`, and `session` (run `rsigma backend formats postgres` to list them); the option overrides a rule's own `window` for that conversion and is rejected if it is not one of the advertised methods. With no option, the rule's own `window` is used. For `correlation_method=session` over rules that declare no `gap`, pass `-O gap=5m` as the conversion default; a rule's own `gap` always wins over the option.

Unlike the sliding queries, tumbling and session queries carry no `NOW() - INTERVAL` bound (their windows derive from the data, and a session may extend arbitrarily far back), so they scan the whole table or view they run against. Schedule them against time-partitioned tables (hypertables) or bound the source with a view to keep scan costs predictable.

## Custom attributes

The backend reads three per-rule attributes from `custom_attributes:`:

| Attribute | Effect |
|-----------|--------|
| `postgres.table` | Per-rule table override. Highest precedence. |
| `postgres.schema` | Per-rule schema override. |
| `postgres.database` | Per-rule database metadata. |

See [Custom Attributes](../custom-attributes.md#postgres-attributes) for the precedence chain.

## OCSF pipelines

Two pipelines ship with `rsigma-convert` for Open Cybersecurity Schema Framework deployments:

| Pipeline | What it does |
|----------|--------------|
| [`pipelines/ocsf_postgres.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-convert/pipelines/ocsf_postgres.yml) | Single-table: every event class routes to `security_events`. |
| [`pipelines/ocsf_postgres_multi_table.yml`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-convert/pipelines/ocsf_postgres_multi_table.yml) | Per-logsource routing: `process_events`, `network_events`, `dns_events`, etc. |

Both are starting points; copy and customize for your schema.

Encoding modifiers (`windash`, `wide`, `utf16le`, `utf16be`, `utf16`, `base64`, `base64offset`) convert to an OR of one `ILIKE` (or `=`) per encoded variant, as pySigma does. PostgreSQL text cannot hold a NUL character, so a UTF-16 encoding without a following `base64` or `base64offset` fails with `UnsupportedValue`. {{ added "0.24.0" }} There is no `prepared` output format today.

## Executing hunts

[`rsigma hunt run`](../../cli/hunt/run.md) converts detection rules with this backend's `default` format and executes the wrapped query read-only against your archive, streaming matching rows back as exemplar-shaped NDJSON. The `-O` options above (`table`, `schema`, `json_field`, `timestamp_field`) pass through unchanged; the wrapper adds `--since`/`--until` predicates on the `timestamp_field`, `ORDER BY`, and `--limit`. In JSONB mode the `json_field` column is emitted verbatim as the event; flat-column rows are reconstructed into JSON keys. Correlation rules are not huntable (aggregate rows, not events); convert them and run the SQL manually. See [Hunting in the archive](../../guide/hunting.md) for the workflow.

## See also

- [Rule Conversion](../../guide/rule-conversion.md) for the workflow walkthrough.
- [`backend convert`](../../cli/backend/convert.md) for the CLI flag table.
- [Custom Attributes](../custom-attributes.md) for `postgres.*` per-rule overrides.
- [LynxDB backend reference](lynxdb.md) for the alternate target.
- [Security Hardening](../security.md#sql-injection-prevention) for identifier validation and escape rules.
- [`crates/rsigma-convert/src/backends/postgres`](https://github.com/timescale/rsigma/tree/main/crates/rsigma-convert/src/backends/postgres) for the implementation.
