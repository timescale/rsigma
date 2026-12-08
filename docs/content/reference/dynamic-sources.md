---
description: "Reference for reusable RSigma dynamic sources: file, command, HTTP, NATS, watchlist, and TAXII types, extraction, refresh, errors, and limits."
---

# Dynamic Sources

{{ added "0.10.0" }}

A dynamic source is a named value that the daemon fetches from outside the rules: a local file, the output of a command, an HTTP endpoint, a NATS subject, a TAXII collection, or a watchlist of indicators pushed over the HTTP API. The daemon keeps every source value in a shared cache and refreshes it on the schedule you set. Two features read that cache: [dynamic pipelines](dynamic-pipelines.md) splice source values into processing pipelines before rules are evaluated, and [`lookup` enrichers](../guide/enrichers.md#lookup-read-from-the-dynamic-source-cache) attach source values to detections after a rule fires. Any number of pipelines and enrichers can share one source, and the daemon fetches it once for all of them.

This page covers how to declare sources: each source type and its fields, the data formats, the `extract` languages, refresh and error policies, reloads, and resource limits. Related pages:

- [Dynamic Pipelines](dynamic-pipelines.md) for the `${source.<id>}` and `include:` syntax in pipelines.
- [Enrichers: dynamic sources](../guide/enrichers.md#using-dynamic-sources-with-lookup-enrichers) for lookups after a detection fires.
- [`pipeline resolve`](../cli/pipeline/resolve.md) for testing sources without starting the daemon.
- [Prometheus metrics: dynamic sources](metrics.md#dynamic-sources-14-metrics) for runtime metrics.

## Source declaration

Declare sources in a standalone YAML file. The file has a top-level `sources:` list with one mapping per source:

```yaml
# sources.yml
sources:
  - id: employee_directory
    type: file
    path: ./data/employees.json
    format: json
  - id: kev_catalog
    type: http
    url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
    format: json
    extract: ".vulnerabilities"
    refresh: 1h
```

Load the file into the daemon with `--source`, next to the consumers that use it:

```bash
rsigma engine daemon -r rules/ \
    --source sources.yml \
    -p pipeline.yml \
    --enrichers enrichers.yml
```

The pipeline (`-p`) and enricher (`--enrichers`) flags are independent, so leave out the one you do not need.

`--source` is repeatable, so you can split sources across several files:

```bash
rsigma engine daemon -r rules/ -p pipeline.yml \
    --source infra-sources.yml \
    --source threat-intel-sources.yml
```

A directory path loads every `*.yml` and `*.yaml` file in it, in alphabetical order:

```bash
rsigma engine daemon -r rules/ -p pipeline.yml --source sources.d/
```

[`pipeline resolve --source-file`](../cli/pipeline/resolve.md) reads the same files, so you can resolve sources offline:

```bash
rsigma pipeline resolve -p pipeline.yml --source-file sources.yml --pretty
```

### Schema

Every entry in the `sources:` list has this shape:

```yaml
sources:
  - id: <source-id>           # required, used in ${source.<id>} refs
    type: <file|http|command|nats|watchlist|taxii>
    # type-specific fields…
    format: <json|yaml|lines|csv|stix>
    extract: <expression>     # optional
    refresh: <once|<duration>|watch|push|on_demand>
    required: <true|false>    # default true
    timeout: <duration>       # default 30s; also bounds the parse
    poll_timeout: <duration>  # taxii type only; default 5m
    on_error: <use_cached|fail|use_default>
    default: <value>          # required if on_error=use_default
    wildcards: <true|false>   # default false
    max_body_size: <bytes>    # http type only; default 10485760 (10 MiB)
    max_stdout: <bytes>       # command type only
```

The Rust type is [`rsigma_eval::pipeline::sources::DynamicSource`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/src/pipeline/sources.rs), and the parser is [`rsigma_eval::pipeline::parsing`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/src/pipeline/parsing.rs).

A declaration fails to load, with an error that names the source and the key, in any of these cases: {{ added "0.28.0" }}

- It sets a key that is unknown or that does not apply to its `type:`, such as `path` on an `http` source or `refresh` on a `watchlist`.
- A `stix:`, `auth:`, or `extract:` mapping has an unknown key.
- `format`, `on_error`, `refresh`, `timeout`, or `required` has an unsupported value.

A sources file with any top-level key other than `sources` fails the same way.

A source ID is one or more ASCII letters, digits, `_`, or `-`, such as `ip_blocklist`, `threat-intel`, or `1st_feed`. Pipelines reference the source as `${source.<id>}`, and `lookup` enrichers name it in their `source:` field. An ID with any other character, such as a dot or a space, fails to load with an error that names it. {{ added "0.25.0" }}

### Wildcards in source values

{{ added "0.29.0" }}

By default, a pipeline escapes `\`, `*`, and `?` in every value it splices in from a source, so each value matches only identical text. Set `wildcards: true` to splice the values in unchanged, so that `*` and `?` act as Sigma wildcards. Set it only on a source you trust to supply patterns. `wildcards` applies to every source type and accepts only `true` or `false`.

TAXII sources and `format: stix` sources escape `\`, `*`, and `?` in their observable arrays themselves. Pipelines splice their values in as built, and `wildcards: true` on such a source fails to load.

A backslash at the end of the pipeline text before a value, or at the end of a value, stays a literal backslash and does not escape what follows it. See [Dynamic Pipelines](dynamic-pipelines.md#source-values-match-literally).

### Unique source IDs

Source IDs must be unique across every `--source` file, including every file in a directory passed to the flag. When two declarations share an ID, the daemon exits at startup with an error that names both files.

::: callout warning "Pipeline-embedded `sources:` was removed in v0.19.0"
A pipeline file can no longer declare `sources:` ([#137](https://github.com/timescale/rsigma/issues/137)). The parser rejects such a pipeline with an error that points to the migration tool. Sources live only in standalone `--source` files, which also lets enrichers reuse them.

To move an inline `sources:` block into its own file, run `rsigma rule migrate-sources -p <pipelines-dir-or-file> -o sources.yml`, then load the result with `--source sources.yml`. The [`rule migrate-sources` reference](../cli/rule/migrate-sources.md) covers its flags, including the `--strategy per-pipeline` mode.
:::

## Source types

| Type | Reads from | Refresh policies |
|------|------------|------------------|
| [`file`](#file) | A local file | `once`, interval, `watch`, `on_demand` |
| [`http`](#http) | An HTTP or HTTPS endpoint | `once`, interval, `on_demand` |
| [`command`](#command) | The stdout of a local program | `once`, interval, `on_demand` |
| [`nats`](#nats) | Messages on a NATS subject | `once`, interval, `push`, `on_demand` |
| [`watchlist`](#watchlist) | Indicators pushed over the HTTP API | None; the value changes with each push |
| [`taxii`](#taxii) | A TAXII 2.1 collection | `once`, interval, `on_demand` |

### `file`

Reads a local file and parses it as `format`, then applies `extract` if one is set.

```yaml
- id: field_config
  type: file
  path: /etc/rsigma/fields.json
  format: json
  refresh: watch
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `path` | string | yes | Path to the file. A relative path resolves against the working directory of the rsigma process. |
| `format` | enum | yes | `json`, `yaml`, `lines`, `csv`, or `stix`. |
| `extract` | string or object | no | Filter applied after parsing. Not allowed with `format: stix`. |
| `stix` | object | no | Options for `format: stix`. See [format: stix](#format-stix). |
| `timeout` | duration | no | How long parsing the file may take. Default `30s`. See [Parse timeout](#parse-timeout). {{ added "0.29.0" }} |

`refresh: watch` reads the file again whenever it changes on disk, using file-system change notifications. Only `file` sources support it.

### `http`

Sends an HTTP request and parses the response body as `format`, then applies `extract` if one is set. The request is a `GET` unless you set `method`. A request can carry a `body` for query APIs that need one, such as GraphQL, `_search` endpoints, or TheHive 5's `/api/v1/query`; a request with a body defaults to `POST`.

```yaml
- id: ip_blocklist
  type: http
  url: https://feeds.example.com/blocklist.json
  format: json
  extract: ".ips"
  method: GET                  # default (POST when a body is set)
  headers:                     # optional
    Authorization: "Bearer ${FEED_TOKEN}"
  timeout: 10s                 # default 30s
  refresh: 300s
  on_error: use_cached
```

A `POST` query with a request body:

```yaml
- id: thehive_cases
  type: http
  url: https://thehive.example.com/api/v1/query
  headers:
    Authorization: "Bearer ${THEHIVE_API_KEY}"
    Content-Type: application/json
  body: |
    {"query": [{"_name": "listCase"}, {"_name": "filter", "_field": "status", "_value": "Resolved"}]}
  format: json
  extract: ".[]"
  refresh: 300s
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `url` | string | yes | Full HTTP or HTTPS URL. |
| `method` | string | no | `GET`, `POST`, `PUT`, or another HTTP method. Defaults to `GET`, or to `POST` when `body` is set. |
| `headers` | mapping | no | Request headers. `${VAR}` references are expanded from the environment at fetch time, so tokens stay out of the committed YAML. |
| `body` | string | no | Request body, sent as written after `${VAR}` expansion. The engine does not infer a content type, so set `Content-Type` in `headers`. |
| `format` | enum | yes | `json`, `yaml`, `lines`, `csv`, or `stix`. |
| `extract` | string or object | no | Filter applied after parsing. Not allowed with `format: stix`. |
| `stix` | object | no | Options for `format: stix`. See [format: stix](#format-stix). |
| `timeout` | duration | no | Request timeout. Default `30s`. Parsing the response gets the same amount of time again; see [Parse timeout](#parse-timeout). {{ added "0.29.0" }} |
| `max_body_size` | bytes | no | Overrides the 10 MiB response body cap for this source. A positive integer. {{ added "0.28.0" }} |

Requests follow the daemon's [HTTP egress policy](security.md#http-egress-policy-ssrf-defense).

### `command`

Runs a local program, captures its stdout, and parses it as `format`, then applies `extract` if one is set. Use it to call an inventory tool, to run a script that queries an internal API with credentials only the host has, or to generate transformation YAML on demand.

```yaml
- id: enrichment_rules
  type: command
  command: ["/usr/local/bin/generate-transformations", "--format", "json"]
  format: json
  refresh: once
  timeout: 5s
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `command` | array of strings | yes | The argument vector. The first element is the program. |
| `format` | enum | yes | `json`, `yaml`, `lines`, or `csv`. |
| `extract` | string or object | no | Filter applied after parsing. |
| `timeout` | duration | no | How long the program may run. Default `30s`. Parsing stdout gets the same amount of time again; see [Parse timeout](#parse-timeout). {{ added "0.29.0" }} |
| `max_stdout` | bytes | no | Overrides the 10 MiB stdout cap for this source. A positive integer. {{ added "0.28.0" }} |

Stderr is capped at 64 KiB, whatever `max_stdout` is set to. The daemon logs stderr when the command fails and never parses it.

### `nats`

Subscribes to a NATS subject and replaces the source value with each message. Requires the `daemon-nats` build feature.

```yaml
- id: live_iocs
  type: nats
  url: nats://nats.internal:4222
  subject: rsigma.iocs.current
  format: json
  refresh: push
  required: false
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `url` | string | yes | `nats://host:port`. The connection uses the `--nats-*` authentication and TLS flags of `engine daemon`, `pipeline resolve`, or `rule validate`. {{ added "0.29.0" }} |
| `subject` | string | yes | NATS subject. Wildcards are not supported. |
| `format` | enum | yes | `json`, `yaml`, `lines`, or `csv`. |
| `extract` | string or object | no | Filter applied after parsing. |

With `refresh: push`, which only NATS sources support, each message on the subject replaces the source value and is stored in the source cache, so a later rebuild from the cache and any `lookup` enricher see it.

The initial fetch and the push subscription both present the configured credentials (`--nats-creds`, `--nats-token`, `--nats-user` and `--nats-password`, or `--nats-nkey`) and client certificate. With `--nats-require-tls`, a server that does not offer TLS fails the source before any credential or subscription is sent, and the daemon never falls back to cleartext. {{ added "0.29.0" }}

### `watchlist`

{{ added "0.28.0" }}

Holds indicators that clients push over the HTTP API, so the daemon has nothing to fetch. The source resolves to its unexpired values as a JSON array of strings, sorted by bytes. Outside the daemon, where no watchlist registry exists, it resolves to `[]`.

```yaml
- id: c2_ips
  type: watchlist
  max_indicators: 100000
  max_value_length: 2048
  default_ttl: 30d
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `max_indicators` | integer | no | The most unexpired values the watchlist may hold. Default `100000`. `0` is a configuration error. When a pipeline references the watchlist, the cap is the smaller of this value and 4096. |
| `max_value_length` | integer | no | The longest accepted value, in bytes. Default `2048`. `0` is a configuration error. |
| `default_ttl` | duration | no | How long an indicator lives when its push sets no expiry. `30d` is 30 days. Without it, indicators stay until they are deleted. |

A watchlist rejects `refresh`, `format`, `extract`, and `timeout`, and it accepts and ignores `required` and `on_error`. A watchlist cannot use the ID `resolve` or `cache`, because its indicator endpoints would be ambiguous with `/api/v1/sources/resolve` and `/api/v1/sources/cache`.

Clients push, replace, delete, and list indicators through `/api/v1/sources/{source_id}/indicators`. See [HTTP API](http-api.md#watchlist-indicators) and [Threat intel watchlists](../guide/threat-intel-watchlists.md).

A pipeline that expands `%c2_ips%` rebuilds whenever the set changes. Each indicator matches only its own text: `*`, `?`, and `\` in a pushed value are literal characters unless the source sets `wildcards: true`. {{ added "0.29.0" }} An empty watchlist expands to a condition that matches nothing.

A watchlist that a pipeline references is capped at 4096 indicators, and a push past that cap returns `422` and changes nothing. A watchlist that no pipeline references keeps its `max_indicators` cap, which is how a `lookup` enricher can read a larger set. Each successful reload works out the cap again: a pipeline edit that starts referencing the watchlist lowers the cap, and one that stops referencing it restores `max_indicators`.

### `taxii`

{{ added "0.28.0" }}

Polls a TAXII 2.1 collection and turns its indicators into the value described under [`format: stix`](#format-stix). Requires the `stix-source` build feature.

Set `url` to the API root; the daemon does not run TAXII discovery. `collection` is the collection ID, a UUID. `refresh` accepts a duration, `once`, or `on_demand`, and defaults to `once`. With `once`, a collection larger than one poll loads only the objects of the first poll, and the daemon logs a warning, so give a large collection a refresh interval. A TAXII source rejects `watch`, `push`, `extract`, and `format`.

```yaml
- id: ti
  type: taxii
  url: https://taxii.example/api1/
  collection: 91a7b528-80eb-42ed-a74d-c6fbd5a26116
  refresh: 15m
  page_size: 500
  auth:
    bearer_token_env: TAXII_TOKEN
  stix:
    min_confidence: 50
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `url` | string | yes | TAXII API root. Checked against the daemon's egress policy before the first poll. |
| `collection` | string | yes | Collection ID. Must be a UUID (`8-4-4-4-12` hex). |
| `page_size` | integer | no | Objects requested per page. Default `500`. Must be greater than 0. |
| `auth` | object | no | Credentials. Leave it out when the collection needs none. When present, it holds exactly one method: bearer, basic, or API key. Each field names an environment variable, which is read when the resolver is built; a missing variable is a startup error that names it. |
| `auth.bearer_token_env` | string | no | Variable that holds a bearer token, sent as `Authorization: Bearer`. |
| `auth.basic_user_env` | string | no | Variable that holds the basic-auth user. Requires `basic_password_env`. |
| `auth.basic_password_env` | string | no | Variable that holds the basic-auth password. Requires `basic_user_env`. |
| `auth.api_key_env` | string | no | Variable that holds an API key. |
| `auth.api_key_header` | string | no | Header that carries the API key. Default `X-API-Key`. |
| `stix` | object | no | Same options as [`format: stix`](#format-stix). Without it, the source emits every observable kind, with no confidence floor and a cap of 100000 active indicators. |
| `timeout` | duration | no | Timeout for each request. Default `30s`. Each objects page, and the value built after the poll, must also parse within it; see [Parse timeout](#parse-timeout). {{ added "0.29.0" }} |
| `poll_timeout` | duration | no | How long one poll may take in total, across its pages, preflight requests, and retries. Default `5m`. Must be greater than zero. {{ added "0.29.0" }} |

#### Incremental polling

The first poll reads the whole collection. Each later poll sends `added_after`, set to the `X-TAXII-Date-Added-Last` of the previous poll, and merges the objects that come back. This cursor lives in process memory, so the first poll after a restart reads the whole collection again.

One poll reads at most `max_indicators` objects plus one page, and requests no more pages than that budget needs. When the server has more, the poll keeps the pages it applied, logs a warning, and sets the cursor one microsecond before the last page's `X-TAXII-Date-Added-Last`. `added_after` is exclusive and objects on the next page can share that date, so the next refresh reads those objects again instead of skipping them. A collection larger than one poll therefore loads over several refreshes.

A poll fails in any of these cases:

- It stops on the budget but cannot move the cursor, because the last page has no added date or one added date covers more objects than the budget.
- A page repeats the cursor.
- Recovering from HTTP `416` would send the same filter again.

A failed poll returns the error and keeps the pages it applied, but leaves the cached value and the cursor unchanged. With `on_error: use_cached`, the source keeps serving the last good value, and the next poll reads those pages again.

#### Poll timeout and retries

{{ added "0.29.0" }}

A poll that reaches `poll_timeout` after its pages have moved the cursor ends like a budget stop: it keeps those pages, logs a warning, and the next refresh continues from the cursor. A poll that reaches `poll_timeout` without moving the cursor fails with a timeout, and `on_error` applies.

Retries honor the server's `Retry-After` up to the client's 60-second retry cap; a longer `Retry-After` fails the request instead of waiting. The cursor is the server's own time from `X-TAXII-Date-Added-Last`, so the daemon sends it back as received and does not adjust it by the server's `Date` header.

#### Memory use

The process keeps the indicators that are in the value. Indicators that miss the `max_indicators` cap stay in memory while the retained set is smaller than twice `max_indicators`, so a freed slot can be filled from them without reading the collection again. Past that bound they are dropped until a restart. Indicators that are not yet valid use the room left under the same bound.

Revoked and expired IDs are kept only as a `modified` time, in a list capped at `max_indicators`. That stops an older version of the object from bringing them back, without letting memory grow with every ID the feed has ever sent.

`rsigma_stix_source_skipped_total` counts an indicator in the resolve that leaves it out. An ID that stays out is not counted again on later polls.

#### Network and parsing

The client follows the daemon's egress policy, including for absolute URLs that the server returns. {{ added "0.29.0" }} It uses the proxy named by `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY`, and checks each destination against the policy before the proxy sees it. Redirects are followed one hop at a time, with the policy applied to each target. See [HTTP egress policy](security.md#http-egress-policy-ssrf-defense).

Each objects page is capped at 64 MiB and parsed with a depth limit, a string limit, and an object-count limit of twice `page_size`. The parser accepts objects that are not indicators, including custom objects, and then ignores them.

## Data formats

| Format | Library | Notes |
|--------|---------|-------|
| `json` | `serde_json` | Standard JSON. |
| `yaml` | `yaml_serde` 0.10 | A single document; a payload with more than one document fails to parse. Aliases may expand the document to at most 1,000,000 values; see [Parsed size limits](#parsed-size-limits). |
| `lines` | (internal) | One value per non-blank line. The value is a JSON array of strings. |
| `csv` | `csv` crate | Requires a header row. Each later row becomes an object keyed by the header names. At most 100,000 rows and 256 columns, with each column name at most 256 bytes long; see [Parsed size limits](#parsed-size-limits). |
| `stix` | `rstix` | A STIX 2.1 bundle. `file` and `http` sources only, and requires the `stix-source` feature. `extract` is not allowed. See [format: stix](#format-stix). {{ added "0.28.0" }} |

Every format is parsed on the blocking thread pool, so a large payload or STIX bundle does not stall the rest of the daemon. A TAXII poll builds its value there as well. {{ added "0.29.0" }}

### Parsed size limits

{{ added "0.29.0" }}

A small payload can parse into a much larger value: every CSV row repeats the column names, and a YAML alias repeats the value it names. To bound this, the parse fails with `SourceErrorKind::ResourceLimit`, and `on_error` applies, when:

- a CSV payload has more than 100,000 rows (`MAX_CSV_ROWS`), more than 256 columns (`MAX_CSV_COLUMNS`), or a column name longer than 256 bytes (`MAX_CSV_HEADER_BYTES`);
- the column names and values of all CSV rows, counted once per cell, take more than four times the payload's size cap (`PARSE_OUTPUT_FACTOR`);
- a YAML payload holds more than 1,000,000 values with its aliases expanded (`MAX_YAML_NODES`), or its strings take more than four times the payload's size cap.

The payload's size cap is `max_body_size` for an `http` source, `max_stdout` for a `command` source, and 10 MiB for a `nats` message, so with the defaults the limit is 40 MiB. A `file` source has no read cap, so its size cap is the larger of the file's size and 10 MiB. YAML is checked before its value is built, so an alias bomb fails without allocating its expansion.

### Parse timeout

{{ added "0.29.0" }}

A source's `timeout` (default `30s`) also bounds parsing what the source fetched, counted from when the parse starts. That covers the file a `file` source read, the response an `http` source received, the stdout of a `command` source, and the value a TAXII source builds after its poll. Each TAXII objects page must also parse within `timeout`. A `nats` source parses its messages under the 30-second default.

A parse that runs past its timeout fails the source with a timeout, `on_error` applies, and other sources are not held up. Every parser checks the clock itself, so a JSON, YAML, CSV, lines, or STIX parse, and the value built from it, stops at the deadline instead of finishing in the background. When a TAXII poll runs out of time while building its value, it keeps the pages it applied and its cursor, as a failed poll does. A parse that has not stopped five seconds after its timeout is abandoned.

### `format: stix`

{{ added "0.28.0" }}

`format: stix` on a `file` or `http` source parses the payload as a STIX bundle and builds the same value a TAXII source builds. Everything else about the source stays the same: a file can still use `refresh: watch`, and an HTTP source keeps the egress policy and the 10 MiB body cap. Each resolve starts from scratch, with no cursor.

```yaml
- id: ti_file
  type: file
  path: ./intel/indicators.json
  format: stix
  refresh: watch
  stix:
    min_confidence: 70
    observables: [ipv4, domain]
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `stix.min_confidence` | integer | no | Drops indicators whose confidence is set and lower than this value, from 0 to 100. Indicators with no confidence are kept. |
| `stix.observables` | list of strings | no | The observable kinds to emit, from the table below. Without it, the source emits every kind; with `[]`, it emits none. An unknown name is a configuration error that lists the valid names. |
| `stix.max_indicators` | integer | no | The most active indicators kept. Default `100000`. `0` is a configuration error. Past the cap, the highest confidence wins, and between equal confidences the smaller ID wins. The rest count as `over_limit`. An indicator that emits none of the configured kinds does not take a slot. For how a TAXII source keeps indicators that miss the cap, see [Memory use](#memory-use). |

An indicator is kept when all of these hold:

- `pattern_type` is `stix`.
- `revoked` is not true.
- `valid_from` is at or before the resolve time, and `valid_until` is unset or after it.
- Confidence is unset or at least `min_confidence`.
- The pattern is simple, as defined below.
- At least one comparison in the pattern is a configured kind.

A simple pattern is one observation, or several joined only by `OR`, with no qualifier (`WITHIN`, `REPEATS`, `START`, `STOP`), no `AND`, no `FOLLOWEDBY`, and no negated comparison. Each comparison uses `=` or `IN` against a string or an integer. Any other pattern counts as `unsupported_pattern`, and the indicator is dropped. A comparison whose path is not one of the kinds in the table below increments `unmapped_observable` and is left out of the arrays. When every comparison is unmapped, the indicator is left out and does not count as active.

Each array value has `\`, `*`, and `?` escaped, so a Sigma `|expand` comparison stays exact: the `?` before a URL query string is not a single-character wildcard, and a value of `*` does not match every event. The `indicators` object is keyed by the raw value, so a lookup still compares the event's own text. Pipelines splice the values of STIX and TAXII sources in as built, without escaping them a second time. {{ added "0.29.0" }}

Objects that are not indicators are ignored. When two versions of the same ID arrive, the one with the greater `modified` wins, and a newer version with `revoked: true` removes the indicator. Expiry is applied at resolve time, so an indicator stays in the value until the first refresh after its `valid_until`.

The value has one key per configured kind, always present, each holding a sorted and deduplicated array. It also has an `indicators` object that maps each value to at most 16 metadata objects, sorted by confidence from highest to lowest and then by ID. A metadata object has these fields:

- `id`.
- `name`, left out when unset.
- `confidence`, left out when unset.
- `valid_until` as RFC 3339, left out when unset.
- `labels`, the indicator types. Always present, possibly empty.
- `kill_chain_phases`, each with `kill_chain_name` and `phase_name`. Always present.

| Key | Taken from |
|-----|------------|
| `ipv4` | `ipv4-addr:value` with no `/` |
| `ipv4_cidr` | `ipv4-addr:value` containing `/` |
| `ipv6` | `ipv6-addr:value` with no `/`. The text is not lowercased. |
| `ipv6_cidr` | `ipv6-addr:value` containing `/` |
| `domain` | `domain-name:value`, lowercased |
| `url` | `url:value` |
| `email` | `email-addr:value` |
| `file_name` | `file:name` |
| `md5` | `file:hashes.MD5`, lowercased |
| `sha1` | `file:hashes.'SHA-1'`, lowercased |
| `sha256` | `file:hashes.'SHA-256'`, lowercased |
| `sha512` | `file:hashes.'SHA-512'`, lowercased |
| `registry_key` | `windows-registry-key:key` |
| `mutex` | `mutex:name` |
| `mac` | `mac-addr:value`, lowercased |
| `asn` | `autonomous-system:number`, as a decimal number |

With `observables` set to `ipv4`, `ipv4_cidr`, `domain`, `url`, and `sha256`, a resolved value looks like this:

```json
{
  "domain": ["bad.example.com"],
  "indicators": {
    "198.51.100.7": [
      {
        "confidence": 80,
        "id": "indicator--01234567-89ab-4cde-8fab-0123456789ab",
        "kill_chain_phases": [
          {"kill_chain_name": "mitre-attack", "phase_name": "command-and-control"}
        ],
        "labels": ["malicious-activity"],
        "name": "c2",
        "valid_until": "2026-12-01T00:00:00Z"
      }
    ]
  },
  "ipv4": ["198.51.100.7"],
  "ipv4_cidr": ["203.0.113.0/24"],
  "sha256": ["abcdef"],
  "url": []
}
```

`command` and `nats` sources cannot use `format: stix`, and a `stix:` block on a source with any other format is a configuration error. See [Threat intel watchlists](../guide/threat-intel-watchlists.md#stix-indicator-sources) for how STIX sources compare with watchlists and with `taxii sync`.

## Extract languages

The optional `extract:` reshapes the parsed data before it is cached. It supports three languages:

| Language | Library | Best for |
|----------|---------|----------|
| `jq` | [`jaq`](https://github.com/01mf02/jaq) | Complex transformations, iterating over arrays, and filtering. Familiar to most operators. |
| `jsonpath` | [`jsonpath-rust`](https://docs.rs/jsonpath-rust) (RFC 9535) | Simple path queries. The fastest of the three. |
| `cel` | [`cel`](https://docs.rs/cel) | Typed expressions with filtering and aggregation. Slower, so keep it for small datasets. |

A plain string is a jq expression. Use the object form to pick the language explicitly:

```yaml
# Shorthand: jq
extract: ".indicators[].ip"

# Explicit jq
extract:
  type: jq
  expr: ".indicators[].ip"

# JSONPath
extract:
  type: jsonpath
  expr: "$.indicators[*].ip"

# CEL
extract:
  type: cel
  expr: "data.indicators.filter(i, i.severity > 7).map(i, i.ip)"
```

An extract that produces no results resolves the source to `null`. An extract that produces several results resolves it to an array of them.

jq's `env`, `$ENV`, `halt`, `halt_error`, and `stderr` are not available in an extract, and a jq definition that calls itself is rejected. An extract fails, and the source's `on_error` applies, when it produces more than 10,000,000 results or more than 256 MiB of results, takes more than 10,000,000 jq generator steps (`range`, `repeat`, `recurse`, `while`, `until`, and the filters built on them), or runs for more than 60 seconds. {{ added "0.29.0" }}

A JSONPath expression may nest brackets and parentheses at most 8 levels deep, not counting those inside string literals; `$.a[?(@.b[?(@.c[?(@.d == 1)])])]` uses 6. A deeper expression fails to compile, because the JSONPath parser's time grows about threefold with each level of nested filters and function calls. {{ added "0.29.0" }}

## Refresh policies

`refresh:` sets when the daemon fetches a source again. Without it, the source is fetched once, at startup.

| Policy | Behavior | Works with |
|--------|----------|------------|
| `once` (default) | Fetch at startup only. | Every type except `watchlist` |
| `<duration>` (`30s`, `5m`, `1h`) | Fetch again at a fixed interval. The minimum is 1 second (`MIN_REFRESH_INTERVAL`); a shorter interval is raised to 1 second and logs a warning. | Every type except `watchlist` |
| `watch` | Fetch again when the file changes on disk. | `file` |
| `push` | Take each NATS message as the new value. | `nats` |
| `on_demand` | Fetch at startup, then only when triggered by `SIGHUP`, `POST /api/v1/sources/resolve`, or a message on the NATS control subject `rsigma.control.resolve`. | Every type except `watchlist` |

To update a value faster than once a second, use a `nats` source with `refresh: push`, or trigger resolves on demand.

Sources resolve concurrently, at most eight at a time (`MAX_CONCURRENT_RESOLVES`), at startup and on every trigger. Each source refreshes on its own, so a slow or hung source delays only itself: the others publish their values as they finish, and startup waits at most for the slowest source's own timeout. A trigger for a source that is still resolving runs it once more when the current resolve ends. {{ added "0.29.0" }}

## Error policies

`on_error:` sets what a source resolves to when a fetch fails, for example because the network is down, the command exits with a non-zero status, the payload does not parse, or the extract fails.

| Policy | Behavior |
|--------|----------|
| `use_cached` (default) | Use the last value that resolved successfully. When there is no cached value, the source fails. |
| `fail` | Fail the source. |
| `use_default` | Use the `default:` value declared on the source. Requires `default:`. |

When a source fails and no cached or default value covers it, `required` decides what happens next:

- A required source (`required: true`, the default) fails the load. At startup the daemon exits; at runtime the previous rules keep running.
- An optional source (`required: false`) logs a warning and resolves to null, and the pipeline loads without it.

With `required: true` and `on_error: use_cached`, startup therefore succeeds only when a cached value exists from a previous run, which requires `--state-db`.

A resolver that panics fails only its own source, with the error kind `Panic`, and these policies apply to it like any other failure. Other sources and later refreshes keep running. {{ added "0.29.0" }}

## Consumers

### Dynamic pipelines

A pipeline reads a source through `${source.<id>}` in `vars:` or through an `include:` directive. [Dynamic Pipelines](dynamic-pipelines.md) documents the substitution rules, examples, limits, and validation commands.

### Lookup enrichers

A `type: lookup` enricher names a cached source with `source: <id>` and can apply a jq, JSONPath, or CEL expression to it for each result before injecting the value. `${detection.*}` and `${correlation.*}` values reach that expression as string data, never as expression text; see [Event values in extract expressions](../guide/enrichers.md#event-values-in-extract-expressions).

```yaml
enrichers:
  - id: asset_context
    kind: detection
    type: lookup
    inject_field: asset
    source: asset_inventory
    extract: '."${detection.fields.HostName}"'
    extract_type: jq
    default: "unknown"
```

The source only needs to be declared in a `--source` file. No pipeline has to reference it, and the daemon does not need `-p` just because an enricher reads a source. See [Using dynamic sources with `lookup` enrichers](../guide/enrichers.md#using-dynamic-sources-with-lookup-enrichers) for the full configuration.

## Triggers and hot-reload

| Trigger | What runs |
|---------|-----------|
| A referenced source value changes, through a file watch, an interval, a NATS message, a watchlist push, or a resolve that returns a new value | A rebuild: the rules are rebuilt from cached source values, without fetching the sources that are already cached. If the rebuild fails, the previous rules keep running. |
| A `.yml` or `.yaml` rules or pipeline file changes on disk | A [full reload](#full-reloads). {{ added "0.29.0" }} |
| A `.yml` or `.yaml` file passed to `--source` changes, or a top-level file in a directory passed to it | A full reload that also applies the new source declarations. Added, changed, and removed sources are applied together with the rule rebuild, or the whole source change is rejected and the previous sources and rules keep running. See [Adding, changing, and removing sources](#adding-changing-and-removing-sources). {{ added "0.30.0" }} |
| `SIGHUP` | A full reload. |
| `POST /api/v1/reload` | A full reload. |
| `POST /api/v1/sources/resolve` | Resolves every dynamic source again. The request body is ignored. The rules reload only if a referenced value changes. |
| `POST /api/v1/sources/resolve/{source_id}` | Resolves that source again. Takes no request body. An unknown ID returns `404`. {{ added "0.29.0" }} |
| `DELETE /api/v1/sources/cache/{source_id}` | Clears the cached value and resolves the source again, so the cache fills without another request. A watchlist reports `pending` until then. The running rules keep the value they were built with. Always returns `200 OK`, even for an unknown ID. {{ added "0.29.0" }} |
| A NATS message on `rsigma.control.resolve` | Resolves every dynamic source again, or only the source whose ID is the message payload. The daemon subscribes on the server of its `nats://` input, with its `--nats-*` settings. {{ added "0.29.0" }} |
| A source's `refresh:` interval elapses | Resolves that source again. |

### Full reloads

{{ added "0.29.0" }}

A full reload reads the rules and pipelines again and builds them from cached source values. It then fetches every dynamic source again in the background, and a value that changed rebuilds the rules once more. A slow or unresponsive source cannot hold up the reload, with one exception: when the source has no cached value and the running rules hold none either, the reload waits for it, up to the source's `timeout`.

When a full reload and a rebuild are both pending, only the full reload runs. A rebuild does not fetch sources that already have a cached value, and it does not schedule another rebuild. For a source with no cached value:

- A watchlist is read from its indicator set.
- An optional source keeps the value the running rules were built with, without a fetch. Its cache is empty because its last refresh failed or its cache was cleared, and the scheduler fetches it again on its `refresh:` policy or after the cache was cleared.
- A required source, or a source the running rules hold no value for, is fetched during the rebuild. An optional source that still fails expands to null.

The daemon never drops a resolve request, whether it comes from the API, `SIGHUP`, a watchlist change, or a watchlist expiry. Requests for one source coalesce, and a request that arrives while the source is resolving runs it once more afterward. Network, command, and TAXII sources share the `MAX_CONCURRENT_RESOLVES` slots. A watchlist resolves from memory without taking a slot, so sources that never answer cannot delay indicator pushes.

## Adding, changing, and removing sources

{{ added "0.30.0" }}

A reload reads every `--source` path again and compares the declarations by `id`:

- A new ID is added.
- A missing ID is removed.
- An ID whose declaration changed is removed and added again, so its tasks restart and its value is fetched again.

The daemon reads the list of `--source` paths only at startup. A reload picks up changes inside those files and directories, not new paths.

The daemon applies a source change together with the rule rebuild, or rejects the change as a whole. It reads the new declarations and checks them for duplicate IDs, prepares TAXII clients, fetches the added and changed sources, and rebuilds the rules against them. If any step fails, the previous sources, cached values, TAXII cursors, and rules keep running, the error is logged, and `rsigma_source_reloads_total{result="error"}` increments. Rule edits in the same reload still apply, against the previous sources. Failures include:

- a file that cannot be read;
- a duplicate ID;
- a missing TAXII credential;
- a required source that does not resolve;
- a pipeline that still uses a removed source;
- a removed source that a `lookup` enricher still reads.

So a pipeline can use a source only once the source is declared, and a source can be removed only once no pipeline uses it. Write the sources file before the pipeline, or change both in one write. If the two changes arrive in separate bursts, the first reload is rejected and the second one applies.

The rebuild uses exactly the values fetched for the added and changed sources, so an older definition that was still refreshing cannot leak into the new rules. After the change commits, those values replace anything the old definition stored in the meantime. Removed sources are dropped from the cache, so nothing reads their last value. Their metric series are removed too, including `rsigma_source_resolves_total`, `rsigma_source_resolve_errors_total`, `rsigma_source_last_resolved_timestamp`, the watchlist series, and the STIX source series when the build includes them, and `dynamic_sources.total` in `/api/v1/status` drops.

A watchlist added at runtime starts empty, and the sweeper that expires indicators in declared watchlists expires its indicators too. When a watchlist is removed, its in-memory indicators are dropped and its saved rows move to the `rsigma_watchlist_removed_indicators` archive; adding it back starts empty. Archived rows are pruned once they expire or become older than `daemon.state.watchlist_archive_max_age` (default `90d`). A changed watchlist keeps its indicators and takes the new caps and default TTL. A lowered cap applies to later pushes.

A changed TAXII definition gets a new client and poll cursor, while the old definition keeps its cursor until the change commits. A rejected reload drops only the clients and cursors it added. A removed source's cursor is dropped with it.

`rsigma_source_reloads_total{result}` counts `success` for a reload whose declarations differed from the running set and were applied, and `error` for one whose declarations could not be read or applied. A reload with unchanged declarations counts nothing. Rule reload failures are counted in `rsigma_reloads_failed_total`.

## Resource limits

The runtime enforces these limits on every source. The last column names the setting that overrides a limit.

| Limit | Constant | Default | Override |
|-------|----------|---------|----------|
| HTTP response body size | `MAX_SOURCE_RESPONSE_BYTES` | 10 MiB | `max_body_size` |
| Command stdout size | `MAX_SOURCE_RESPONSE_BYTES` | 10 MiB | `max_stdout` |
| Command stderr size | (hard-coded) | 64 KiB | not configurable |
| Command execution timeout | `DEFAULT_COMMAND_TIMEOUT` | 30 s | `timeout` |
| HTTP request timeout | (hard-coded default) | 30 s | `timeout` |
| TAXII poll duration | `DEFAULT_TAXII_POLL_TIMEOUT` | 5 min | `poll_timeout` {{ added "0.29.0" }} |
| Payload parse duration | (hard-coded default) | 30 s | `timeout` ([Parse timeout](#parse-timeout)) {{ added "0.29.0" }} |
| CSV rows | `MAX_CSV_ROWS` | 100,000 | not configurable {{ added "0.29.0" }} |
| CSV columns | `MAX_CSV_COLUMNS` | 256 | not configurable {{ added "0.29.0" }} |
| CSV column name length | `MAX_CSV_HEADER_BYTES` | 256 bytes | not configurable {{ added "0.29.0" }} |
| YAML values after alias expansion | `MAX_YAML_NODES` | 1,000,000 | not configurable {{ added "0.29.0" }} |
| Parsed CSV or YAML text | `PARSE_OUTPUT_FACTOR` | 4 times the payload size cap | through `max_body_size` or `max_stdout` ([Parsed size limits](#parsed-size-limits)) {{ added "0.29.0" }} |
| Concurrent source resolves | `MAX_CONCURRENT_RESOLVES` | 8 (watchlists take no slot) | not configurable {{ added "0.29.0" }} |
| Minimum refresh interval | `MIN_REFRESH_INTERVAL` | 1 s | not configurable; shorter intervals are raised to it with a warning |
| NATS message size | `MAX_SOURCE_RESPONSE_BYTES` | 10 MiB | not configurable |
| Include nesting depth | `MAX_INCLUDE_DEPTH` | 1 | not configurable |
| Remote include resolution | none | off | `--allow-remote-include` daemon flag |

A payload over a size or count limit fails the source with `SourceErrorKind::ResourceLimit` and a message that names the limit, and a source that runs out of time fails with a timeout. In both cases `on_error` applies. See [Security Hardening](security.md) for the other limits the runtime enforces.

## See also

- [Dynamic Pipelines](dynamic-pipelines.md) for the pipeline side of `${source.<id>}`, `vars:`, and `include:`.
- [Enrichers](../guide/enrichers.md#using-dynamic-sources-with-lookup-enrichers) for reading source values after a detection or correlation fires.
- [Disposition Source Recipes](../guide/disposition-recipes.md) for complete HTTP sources (authentication headers from the environment, a `POST` `body`, a jq `extract`) that pull case-system verdicts into the triage loop.
- [`pipeline resolve`](../cli/pipeline/resolve.md) for testing sources offline.
- [`rule validate --resolve-sources`](../cli/rule/validate.md) for a strict CI check.
- [Prometheus metrics: dynamic sources](metrics.md#dynamic-sources-14-metrics) for what each successful and failed resolve exposes.
- [HTTP API: sources](http-api.md#dynamic-sources) for the daemon control endpoints.
- [Security Hardening](security.md) for every other resource limit the runtime enforces.
- [`rsigma_runtime::sources`](https://github.com/timescale/rsigma/tree/main/crates/rsigma-runtime/src/sources) for the implementation.
