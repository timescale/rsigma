# rsigma

[![CI](https://github.com/timescale/rsigma/actions/workflows/ci.yml/badge.svg)](https://github.com/timescale/rsigma/actions/workflows/ci.yml)

`rsigma` is a command-line interface for parsing, validating, linting, evaluating, converting, inspecting field usage, and running [Sigma](https://github.com/SigmaHQ/sigma) detection rules as a long-running daemon.

This binary is part of the [rsigma workspace].

## Installation

```bash
cargo install rsigma
```

The same binary, built with every feature, is on PyPI as `rsigma-cli`:

```bash
pip install rsigma-cli
```

## Quick Start

```bash
# Single event (inline JSON)
rsigma engine eval -r path/to/rules/ -e '{"CommandLine": "cmd /c whoami"}'

# Stream NDJSON from stdin (auto-selected when piped)
cat events.ndjson | rsigma engine eval -r path/to/rules/

# Table view for interactive triage
rsigma engine eval -r path/to/rules/ -e @events.ndjson --output-format table

# CSV for spreadsheets / data tools
rsigma engine eval -r path/to/rules/ -e @events.ndjson --output-format csv

# Recognize which schema each event is (ECS, Sysmon, CEF, OCSF, ...)
cat events.ndjson | rsigma engine classify --output-format table

# Long-running daemon with hot-reload, health checks, and Prometheus metrics
hel run | rsigma engine daemon -r rules/ -p ecs_windows --api-addr 127.0.0.1:9090

# With a builtin pipeline (no external file needed)
rsigma engine eval -r rules/ -p ecs_windows -e '{"process.command_line": "whoami"}'

# Or use a custom pipeline YAML file
rsigma engine eval -r rules/ -p pipelines/custom.yml -e '{"src_ip": "10.0.0.1"}'

# Convert rules to backend-native queries
rsigma backend convert -r rules/ -t test

# Convert to PostgreSQL SQL
rsigma backend convert -r rules/ -t postgres

# List all fields referenced by rules (with optional pipeline mapping)
rsigma rule fields -r rules/ -p ecs_windows

# Draft a detection or a grouped temporal correlation
rsigma rule draft -e @incident.ndjson --baseline @normal.ndjson
rsigma rule draft --groups @observed.ndjson --negative @benign.ndjson
# Draft from a STIX 2.1 bundle (stix-draft feature)
rsigma rule draft --from-stix indicators.json --date 2026-06-01

# Propose a verified filter from classified false-positive and true-positive events
rsigma rule tune -r rules/ --rule <RULE_ID> --fp @false-positives.ndjson --tp @true-positives.ndjson

# Or derive those corpora from accepted daemon dispositions
rsigma rule tune -r rules/ --from-dispositions /var/lib/rsigma/capture

# List available conversion backends
rsigma backend targets
```

## Global flags

These flags work with every subcommand, mirroring how `--log-format` does, and they also resolve from the YAML config and the `RSIGMA_*` env layer (see [Output Formats](https://rsigma.io/reference/output/)).

| Flag | Default | Description |
|------|---------|-------------|
| `--output-format <FORMAT>` | TTY-aware (pretty `json` on a terminal, `ndjson` when piped) | One of `json`, `ndjson`, `table`, `csv`, `tsv`. `engine eval`, `rule fields`, and `rule lint` honour every value; `backend convert` honours `json` (wraps queries) and warns + falls back to raw text for `table`/`csv`/`tsv`. |
| `--color <CHOICE>` | `auto` | One of `auto`, `always`, `never`. `auto` honours `NO_COLOR` and disables colour when stdout is not a TTY. |
| `--tls-client-kx-policy <POLICY>` | `prefer-pq` | One of `prefer-pq`, `require-pq`, `cnsa2`. Key exchange policy for every outbound TLS connection. `require-pq` accepts only post-quantum groups; `cnsa2` restricts key exchange to ML-KEM-1024, cipher suites to AES-256-GCM, and certificate algorithms to ECDSA P-384 or ML-DSA-87. Config key: `global.tls_client_kx_policy`; env: `RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY`. |
| `--quiet`, `-q` | off | Suppress every non-data line (progress, stats, fallback warnings). Errors still go to stderr. |
| `--no-stats` | off | Suppress only the trailing summary; progress messages still appear. |
| `--log-format <FORMAT>` | unset | When set, initialises a stderr `tracing` subscriber in `text` or `json`. Diagnostic logs only; does not affect stdout. |

`--version` and `--features` are top-level introspection flags (not per-command globals). `--features` prints the Cargo features compiled into this binary, one name per line; `--version` and the `--help` footer carry the same list.

## Subcommands

Commands are grouped into noun-led groups: `engine` (eval/explain/classify/discover-schemas/status/incidents/tap/tail/daemon), `rule` (parse/validate/lint/fmt/fields/draft/tune/reverse/doc/test/backtest/coverage/scorecard/visibility/hygiene/condition/stdin/migrate-sources), `backend` (convert/targets/formats), `pipeline` (diff/resolve), `ruleset` (list/show/build/diff), `hunt` (run), `mcp` (serve, `mcp` feature), `config` (init/validate/show/schema/path/reload), and `taxii` (sync/store, `taxii-sync` feature). The standalone `completions` command prints a shell completion script.

### `hunt run`: Execute converted rules against a PostgreSQL archive

Convert detection rules with the shipped PostgreSQL backend, execute the query read-only against your archive, and stream matching rows back as exemplar-shaped NDJSON for `rule draft`, `rule tune`, `rule test`, and `rule backtest`. Requires the `hunt-postgres` feature for execution; `--emit sql` (review the wrapped query without connecting) works in every build.

```bash
# Review the wrapped SQL, then run the hunt read-only.
rsigma hunt run -r rule.yml -t postgres --since 7d --emit sql
rsigma hunt run -r rule.yml -t postgres --dsn postgres://hunter@archive/siem \
    --since 7d -o hunted.ndjson
```

The session enforces `default_transaction_read_only` and a statement timeout; the DSN may come from `RSIGMA_HUNT_DSN` and its password is never rendered in logs or errors. Detection rules only (correlation queries return aggregates, not events); `--target postgres` is the only executable target. See the [CLI reference](https://rsigma.io/cli/hunt/run/) and the [hunting guide](https://rsigma.io/guide/hunting/).

### `taxii sync` / `taxii store`: Populate a local STIX store

Persist objects under a local [`FsStore`](https://rsigma.io/library/rstix/#rstix-graph-marking-store) directory. Requires the **`taxii-sync`** feature (included in prebuilt `--all-features` binaries). Both commands use **`Validator::producer_strict()`** validate-on-ingest; default **`--strict`** exits **1** when validation rejects objects. Re-import is idempotent (`objects_deduplicated`).

**Network ingest:** paginated TAXII collection fetch (`--limit`, default **64**):

```bash
rsigma taxii sync \
  --server https://attack-taxii.mitre.org/ \
  --api-root https://attack-taxii.mitre.org/api/v21/ \
  --collection x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019 \
  --store ./attck-store \
  --allow-custom
```

**Local bundle file:** air-gap, MITRE ATT&CK JSON releases, fixtures (`--allow-custom` for `x-mitre-*` types):

```bash
rsigma taxii store \
  --bundle ./enterprise-attack-19.2.json \
  --store ./attck-store \
  --allow-custom
```

For TAXII feeds that require auth, pass `--bearer-token`, `--basic-user` with `--basic-password` (or `RSIGMA_TAXII_BASIC_PASSWORD`), or `--api-key`. At most one method. See [taxii sync](https://rsigma.io/cli/taxii/sync/) and [taxii store](https://rsigma.io/cli/taxii/store/).

Point the daemon at the same directory with **`--stix-store`** and a `type: stix` enricher (`stix-enrich` feature) to attach store intel to firings. A store written with `--allow-custom` also needs `--stix-store-allow-custom` on the daemon. See [Enrichers](https://rsigma.io/guide/enrichers/#stix-local-stix-store-lookup).

A running daemon can also poll a collection itself. `type: taxii`, and `format: stix` on a file or HTTP source, need the **`stix-source`** feature. That path expands observables into a pipeline value. It does not write an `FsStore`. See [Threat intel watchlists](https://rsigma.io/guide/threat-intel-watchlists/#stix-indicator-sources).

### `config`: YAML configuration

Both `engine daemon` and `engine eval` accept their settings via a YAML config file in addition to CLI flags and environment variables. Precedence is **CLI flag > env > project file > user file > system file > compiled default**, applied per leaf (a project `.rsigmarc` that only sets `eval.rules` does not erase the rest of the user config). Project files cannot set security-sensitive keys such as `mcp.daemon_url`, `mcp.allow_operate_writes`, or a URL for `coverage.atomics` or `scorecard.metrics`; those are ignored with a warning and read only from `--config`, the user or system config, the environment, or flags. See [Project config trust](https://rsigma.io/reference/configuration/#project-config-trust).

```bash
# Scaffold a commented template at ./rsigma.yaml.
rsigma config init

# Discover files, deserialize, fail on unknown keys, and report inert sections.
rsigma config validate

# Print the effective config with the source of each leaf.
rsigma config show --for daemon

# Emit the JSON Schema (paired with a $schema header in the template).
rsigma config schema > rsigma.schema.json

# List the config files that would load.
rsigma config path

# Hot-reload a running daemon (POST /api/v1/reload, cross-platform).
rsigma config reload
```

`engine daemon`, `engine eval`, `rule backtest`, `rule coverage`, `rule scorecard`, `rule visibility`, `rule doc`, and `rule hygiene` also support `--config <PATH>` (load only that file) and `--dry-run` (print the effective section and exit `0`).

Discovery walks: `/etc/rsigma/config.yaml` (`%ProgramData%\rsigma\config.yaml` on Windows) → `~/.config/rsigma/config.yaml` → nearest `.rsigmarc` (walked up from CWD, no further than the repository root, `$HOME`, or the current filesystem) → `./rsigma.yaml`. A discovered file is read only when it and its directory belong to you or an administrator and other accounts cannot write it; otherwise it is skipped with a warning. Override with `--config`, which is read as given. `rsigma config path` lists every location searched. The project files (`.rsigmarc` and `./rsigma.yaml`) cannot set security-sensitive keys such as `daemon.enrichers`, `daemon.output.sinks`, `daemon.api.auth`, `daemon.state.db`, or `mcp.daemon_url`; rsigma ignores them with a warning, and they resolve from `--config`, the user or system file, environment variables, or flags. Outputs a project file names stay inside the project and out of `.git`, replace only files that already hold rsigma output, and cannot make `backend build` run sigma-cli with values the project chose unless the operator allows it. The full schema, environment-variable scheme (`RSIGMA_<SECTION>__<KEY>`), and secrets policy live in the [Configuration Reference](https://rsigma.io/reference/configuration/).

### `completions`: Shell completion scripts

Print a tab-completion script for bash, zsh, fish, PowerShell, or elvish. Without an argument the shell comes from the `SHELL` environment variable.

```bash
# Load completions in every new bash shell (add to ~/.bashrc).
source <(rsigma completions bash)

# Install for fish.
rsigma completions fish > ~/.config/fish/completions/rsigma.fish
```

See [`rsigma completions`](https://rsigma.io/cli/completions/) for where each shell loads the script from.

### `rule parse`: Parse a single rule

Parse a Sigma YAML file and output the AST as JSON.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `path` | positional | required | Path to a Sigma YAML file |
| `--pretty` / `-p` | flag | | Accepted for compatibility; has no effect. Use `--output-format json` for pretty JSON through a pipe |

```bash
rsigma rule parse rule.yml                  # pretty JSON on a terminal, compact JSON when piped
rsigma rule parse rule.yml --output-format json | less  # pretty JSON through a pipe
```

### `rule validate`: Validate a rule file or a directory of rules

Parse and compile a rule file, or all rules in a directory, reporting errors. Parse warnings, such as an invalid `status` or `level` that the parser ignores, are counted separately and do not fail validation unless `--fail-level warning` is set.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `path` | positional | required | Sigma YAML file, or directory searched recursively for Sigma YAML files |
| `--verbose` / `-v` | flag | `false` | Show details for each file (parse errors, parse warnings, compile errors) |
| `--pipeline` / `-p` | repeatable | `[]` | Processing pipeline YAML file(s) to apply before compilation |
| `--resolve-sources` | flag | `false` | Also resolve dynamic pipeline sources during validation. Sources must be reachable (file/command/HTTP) for validation to pass |
| `--source` | repeatable | `[]` | External source file(s) or directory to load alongside pipeline-declared sources (for validating pipelines that reference external sources) |
| `--fail-level` | `error`\|`warning` | `error` | Lowest parse diagnostic severity that exits `2`; `warning` also fails on parse warnings |

```bash
rsigma rule validate path/to/rules/ -v              # verbose output
rsigma rule validate path/to/rule.yml               # validate a single file
rsigma rule validate rules/ -p pipelines/ecs.yml    # validate with pipeline
rsigma rule validate rules/ --fail-level warning    # CI: fail on parse warnings too
rsigma rule validate rules/ -p dynamic.yml --resolve-sources  # validate + test source resolution
rsigma rule validate rules/ -p pipe.yml --source sources.yml --resolve-sources  # validate with external sources
```

### `rule lint`: Lint rules against the Sigma specification

Run 97 built-in lint rules with optional JSON schema validation.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `path` | positional | required | Path to a Sigma rule file or directory |
| `--schema` / `-s` | string | none | `"default"` to download the official schema (cached 7 days), or a path to a local JSON schema file |
| `--verbose` / `-v` | flag | `false` | Show details for all files, including those that pass |
| `--disable` | string | `""` | Comma-separated lint rule IDs to suppress |
| `--config` | path | none | Explicit path to `.rsigma-lint.yml` (otherwise auto-discovered by walking ancestor directories) |
| `--exclude` | string | none | Glob pattern for paths to skip (repeatable, relative to lint root) |
| `--tag-namespace` | string | none | Allow an additional tag namespace beyond the built-in spec set (repeatable). Tags using the namespace no longer trigger `unknown_tag_namespace`. Values are lowercased. |
| `--fix` | flag | `false` | Automatically apply safe fixes (lowercase keys, correct typos, remove duplicates, etc.) |
| `--fail-level` | string | `"error"` | Minimum severity for non-zero exit: `error` (default), `warning`, or `info` |

```bash
rsigma rule lint path/to/rules/                     # lint all rules
rsigma rule lint path/to/rules/ -v                  # verbose (show passing files + info-only)
rsigma rule lint path/to/rules/ --schema default    # + JSON schema validation (downloads + caches)
rsigma rule lint rule.yml --schema my-schema.json   # local JSON schema
rsigma rule lint path/to/rules/ --color always      # force color (global flag)
rsigma rule lint path/to/rules/ --output-format json # machine-readable {summary,findings}
rsigma rule lint rules/ --disable missing_description,missing_author  # suppress specific rules
rsigma rule lint rules/ --config my-lint.yml        # explicit config file
rsigma rule lint rules/ --exclude "config/**"       # skip non-rule files
rsigma rule lint rules/ --exclude "config/**" --exclude "**/unsupported/**"  # multiple patterns
rsigma rule lint rules/ --tag-namespace myorg --tag-namespace internal  # allow custom tag namespaces
rsigma rule lint rules/ --fix                       # auto-fix safe issues
rsigma rule lint rules/ --fail-level warning        # CI: fail on warnings too
rsigma rule lint rules/ --fail-level info           # CI: fail on any finding
```

**Lint output summary format:**

```
Checked N file(s): X passed, Y failed (A error(s), B warning(s), C info(s))
```

**Schema validation skips** documents with `action: global`, `action: reset`, or `action: repeat` (action fragments).

### `rule fmt`: Format rules into the canonical layout

Rewrite rule files into rsigma's canonical layout while keeping comments, anchors, aliases, tags, and directives. The formatter runs a semantic guard before returning changed text and refuses any rewrite that would change what a rule means.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `paths` | positional | current directory | Rule files or directories. Directories are walked recursively for `*.yml` and `*.yaml`. |
| `--check` | flag | `false` | Report files that would change and exit `1` if any would be reformatted |
| `--diff` | flag | `false` | Print a unified diff for each file that would change and exit `1` if any would be reformatted |
| `--write` | flag | `false` | Rewrite files in place with an atomic rename |
| `--stdout` | flag | `false` | Print the formatted text of exactly one file |

```bash
rsigma rule fmt rules/                         # report files that are not canonical
rsigma rule fmt --check rules/                 # CI gate: exit 1 when a file would change
rsigma rule fmt --diff rules/whoami.yml        # review the rewrite before applying it
rsigma rule fmt --write rules/                 # apply the canonical layout
rsigma rule fmt --stdout rules/whoami.yml      # format one file to stdout
```

`--write` cannot be combined with `--check`, `--diff`, or `--stdout`; `--stdout` cannot be combined with `--check` or `--diff` and needs exactly one file path. Files that are not Sigma documents are skipped. See the [Formatting Rules guide](https://rsigma.io/guide/formatting-rules/) for the canonical style and the constructs the formatter refuses.

### `mcp serve`: Run the MCP server for AI agents

Expose the toolchain to MCP-aware agents (Cursor, Claude Code, ...) over stdio. The agent calls structured tools (`parse_rule`, `parse_condition`, `lint_rules`, `validate_rules`, `evaluate_events`, `tune_rules`, `convert_rules`, `list_backends`, `list_fields`, `resolve_pipeline`, `list_builtin_pipelines`) and gets back JSON. Point `--daemon-url` at a running daemon to add the Operate-cycle tools (incidents, risk, silences, dispositions); `--allow-operate-writes` is required for `create_silence` and `post_disposition`.

```bash
rsigma mcp serve                                   # stdio MCP server
rsigma mcp serve --rules-dir rules/                # default root for relative path args
rsigma mcp serve --lint-config .rsigma-lint.yml    # config for the lint_rules tool
```

Register it in your agent's config, e.g. Cursor `mcp.json`:

```json
{ "mcpServers": { "rsigma": { "command": "rsigma", "args": ["mcp", "serve"] } } }
```

The command is gated behind the opt-in `mcp` Cargo feature (build with `--features mcp`; the prebuilt binaries and Docker image, built with `--all-features`, include it). See the [MCP server guide](https://rsigma.io/guide/mcp-server/).

### `engine daemon`: Run as a long-running detection service

Run rsigma as a long-running daemon that continuously reads NDJSON from stdin, evaluates against rules, writes matches to stdout, and exposes health/metrics/management APIs over HTTP.

Unlike `engine eval`, the daemon stays alive after stdin reaches EOF and supports hot-reload: adding, modifying, or removing `.yml`/`.yaml` files in the rules directory or any pipeline file passed via `-p` triggers an automatic reload (rules and pipelines are re-read together). SIGHUP and the `/api/v1/reload` endpoint also trigger reloads. The daemon is designed for production deployment behind a log collector (e.g. `hel run | rsigma engine daemon ...`) or an event bus.

> [!TIP]
> `engine eval` correlates events within one file or stdin stream. Use `engine daemon` for continuous correlation with hot-reload and state persistence.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--rules` / `-r` | path | required | Path to Sigma rule file or directory |
| `--pipeline` / `-p` | repeatable | `[]` | Processing pipeline YAML file(s), applied in priority order |
| `--input` | string | `"stdin"` | Event input source: `stdin`, `http`, or `nats://<host>:<port>/<subject>` |
| `--stdin-mode` | string | `"batch"` | How a stdin input ends: `batch` exits at end of input with the batch result as the exit code, `stream` keeps running until a shutdown signal |
| `--output` | repeatable | `["stdout"]` | Detection output sink (fan-out): `stdout`, `file://<path>`, `nats://<host>:<port>/<subject>` |
| `--input-format` | string | `"auto"` | Input log format: `auto`, `json`, `syslog`, `plain`, `logfmt`\*, `cef`\* |
| `--syslog-tz` | string | `"+00:00"` | Default timezone for RFC 3164 syslog (e.g. `+05:00`, `-08:00`) |
| `--syslog-strip-bom` | bool | `true` | Strip a leading UTF-8 BOM from RFC 5424 syslog messages. Pass `false` to keep it byte-for-byte |
| `--jq` | string | none | jq filter to extract event payload (conflicts with `--jsonpath`) |
| `--jsonpath` | string | none | JSONPath (RFC 9535) query (conflicts with `--jq`) |
| `--include-event` | flag | `false` | Include full event JSON in each detection match. Enrichers that read `${detection.fields.*}` or `${detection.event.*}` do not need it; the daemon retains events for them and strips them before delivery |
| `--pretty` | flag | `false` | Pretty-print JSON output |
| `--api-addr` | string | `127.0.0.1:9090` | Address for health, metrics, and management API server |
| `--api-token-env` | string | none | Require bearer-token auth on the API; the named environment variable holds the single accepted token (full admin permissions). For per-token roles and granular `resource:action` permissions use the `daemon.api.auth` config block instead (mutually exclusive). `GET /healthz` and `GET /readyz` stay open. |
| `--allow-plaintext` | flag | `false` | Permit plaintext on a non-loopback `--api-addr`. Loopback and `unix://` always allow plaintext. |
| `--allow-unauthenticated` | flag | `false` | Permit an unauthenticated API on a non-loopback `--api-addr`. Without it, a public bind needs bearer tokens or `--tls-client-ca`. |
| `--api-allowed-host` | string (repeatable) | none | Accept this `Host` header value on a TCP API listener, in addition to `localhost`, `127.0.0.1`, `::1`, and a specific bind IP. `*` accepts every host and needs every route except `/healthz` and `/readyz` to require a token or client certificate, so it is refused with `anonymous_permissions`. Requests whose `Origin` names another site get `403` either way (config: `daemon.api.allowed_hosts`) |
| `--api-max-connections` | integer | `1024` | Open API connections served at once (config: `daemon.api.max_connections`) |
| `--api-read-timeout` | duration | `30s` | Time allowed for a client's first bytes, each request head, and each request-body chunk (config: `daemon.api.read_timeout`) |
| `--suppress` | string | none | Suppression window for correlation alerts (e.g. `5m`, `1h`) |
| `--action` | string | none | `alert` or `reset`, the action taken after correlation fires |
| `--emit-detections` | flag | `false` | Emit detection and correlation matches that only feed correlations |
| `--no-detections` | flag | `false` | Deprecated compatibility flag; correlation-only detections are suppressed by default |
| `--correlation-event-mode` | string | `"none"` | `none`, `full`, or `refs` |
| `--max-correlation-events` | integer | **10** | Max events stored per correlation window |
| `--timestamp-field` | repeatable | `[]` | Event field(s) for timestamp extraction |
| `--bloom-prefilter` | flag | `false` | Enable bloom-filter pre-filtering of positive substring matchers (workload-dependent; see `crates/rsigma-eval/README.md`) |
| `--bloom-max-bytes` | integer | **1048576** | Memory budget for the bloom index (no effect without `--bloom-prefilter`) |
| `--cross-rule-ac` | flag | `false` | Enable cross-rule Aho-Corasick pre-filter (requires `--features daachorse-index`; see `crates/rsigma-eval/README.md`) |
| `--logsource-routing` | flag | `false` | Enable conflict-based logsource pruning: skip rules whose `product`/`service`/`category` conflicts with the event's logsource (fail-open; see `docs/guide/logsource-routing.md`) |
| `--logsource-field-map` | string | unset | Event field names per dimension, as `product=...,service=...,category=...` (default `product`/`service`/`category`) |
| `--event-logsource` | string | unset | Static event logsource when the field is absent, as `product=windows,...` (an `-e @file.evtx` input implies `product: windows`) |
| `--observe-fields` | flag | `false` | Record the field keys of every event evaluated by the engine so `/api/v1/fields*` can report gap and broken-coverage signals. Off by default; when off the engine task does not iterate event fields at all |
| `--observe-fields-max-keys` | integer | **10000** | Hard ceiling on distinct field names tracked by the observer. Overflow drops are counted via `rsigma_fields_observer_overflow_dropped_total`. No effect without `--observe-fields` |
| `--buffer-size` | integer | **10000** | Bounded channel capacity for source-to-engine and engine-to-sink queues, in events. At least 1 |
| `--batch-size` | integer | **128** | Maximum events per detection batch, capped at `--buffer-size`. At least 1 |
| `--worker-threads` | integer | Tokio default | Tokio worker threads for ingestion, the API, and sink delivery (`daemon.runtime.worker_threads`) |
| `--detect-threads` | integer | `RAYON_NUM_THREADS`, else one per core | Threads in the pool that parses and evaluates batches (`daemon.runtime.detect_threads`) |
| `--detect-inflight` | integer | `RSIGMA_DETECT_INFLIGHT`, else scales with the detection threads | Detection batches evaluated concurrently, 1 to 8; always 1 with correlation rules (`daemon.runtime.detect_inflight`) |
| `--drain-timeout` | integer | **5** | Seconds to wait for in-flight events to drain on shutdown |
| `--dlq` | string | none | Dead-letter queue: `stdout`, `file://<path>`, or `nats://<host>:<port>/<subject>` |
| `--state-db` | path | none | Path to SQLite database for persisting correlation state across restarts |
| `--state-save-interval` | integer | **30** | Seconds between periodic state snapshots (only with `--state-db`) |
| `--clear-state` | flag | `false` | Clear correlation state on startup (conflicts with `--keep-state`) |
| `--keep-state` | flag | `false` | Force restore correlation state on startup, even during replay (conflicts with `--clear-state`) |
| `--timestamp-fallback` | string | `"wallclock"` | `wallclock` (substitute current time) or `skip` (omit from correlation) when events lack parseable timestamps |
| `--max-future-skew` | duration | **5m** | How far an event timestamp may be ahead of the wall clock; events further ahead skip correlation, a smaller lead is clamped (`daemon.correlation.max_future_skew`) |
| `--source` | repeatable | `[]` | External source file(s) or directory of source files. Loads dynamic source declarations independently of pipeline files. Reloads without a restart on file change, `SIGHUP`, and `POST /api/v1/reload`; the paths are read at startup. See [External source files](#external-source-files) |
| `--allow-remote-include` | flag | `false` | Allow `include` directives in dynamic pipelines to reference remote (HTTP/NATS) sources. Local sources (file/command) are always permitted |
| `--strict-rules` | flag | `false` | Refuse to load a rule set in which any rule fails to parse. Without it, rules that fail to parse are skipped and only a load in which every rule fails is refused. A refused startup load exits with code 2; a refused reload keeps the current rules |

**NATS flags** (require `daemon-nats` feature):

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--replay-from-sequence` | integer | none | Replay from a specific JetStream stream sequence number; refused with more than one `nats_tenants` entry, whose streams number their messages apart |
| `--tenant-replay-from-sequence` | `TENANT=SEQ` | none | Replay one tenant's `nats_tenants` stream from a sequence of that stream; repeat per tenant, the tenants not named resume |
| `--replay-from-time` | string | none | Replay from a timestamp (ISO 8601, e.g. `2026-01-15T10:00:00Z`) |
| `--replay-from-latest` | flag | `false` | Start from the latest message, skipping stream history |
| `--consumer-group` | string | none | Shared durable consumer name for load balancing across daemon instances (env: `RSIGMA_CONSUMER_GROUP`) |
| `--nats-creds` | path | none | Credentials file (`.creds`) for JWT + NKey auth (env: `NATS_CREDS`) |
| `--nats-token` | string | none | Authentication token (env: `NATS_TOKEN`) |
| `--nats-user` | string | none | Username (requires `--nats-password`, env: `NATS_USER`) |
| `--nats-password` | string | none | Password (requires `--nats-user`, env: `NATS_PASSWORD`) |
| `--nats-nkey` | string | none | NKey seed (env: `NATS_NKEY`) |
| `--nats-tls-cert` | path | none | Client certificate for mutual TLS (requires `--nats-tls-key`); also requires TLS on NATS connections |
| `--nats-tls-key` | path | none | Client private key for mutual TLS (requires `--nats-tls-cert`) |
| `--nats-tls-ca` | path | none | CA certificate (PEM) the server's certificate must chain to, trusted instead of the system's roots; also requires TLS on NATS connections |
| `--nats-require-tls` | flag | `false` | Require TLS on NATS connections |

**TLS flags** (require `daemon-tls` feature):

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--tls-cert` | path | none | PEM-encoded leaf certificate (chain) for the API listener. Requires `--tls-key`. |
| `--tls-key` | path | none | PEM-encoded private key (PKCS#8, PKCS#1, or SEC1). Requires `--tls-cert`. |
| `--tls-key-password` | string | none | Password for an encrypted `--tls-key` (env: `RSIGMA_TLS_KEY_PASSWORD`). Currently rejected with a clear hint pointing at `openssl rsa` for offline decryption. |
| `--tls-client-ca` | path | none | PEM bundle of trusted CAs for inbound client certificate verification (mTLS). |
| `--tls-min-version` | string | `"1.3"` | Minimum TLS protocol version: `1.2` or `1.3`. |
| `--tls-kx-policy` | string | `"prefer-pq"` | Key exchange policy for the API listener: `prefer-pq`, `require-pq`, or `cnsa2`. `require-pq` and `cnsa2` need TLS 1.3; `cnsa2` also requires an ECDSA P-384 or ML-DSA-87 served chain (config: `daemon.api.tls.kx_policy`). |
| `--tls-handshake-timeout` | duration | `10s` | Time allowed to complete the TLS handshake. Handshakes run off the accept path, at most 256 at once (config: `daemon.api.tls.handshake_timeout`) |

Every build refuses to start on a non-loopback TCP `--api-addr` without `--tls-cert`/`--tls-key` or an explicit `--allow-plaintext`, and without authentication (bearer tokens or `--tls-client-ca`) or an explicit `--allow-unauthenticated`. With TLS configured, the same socket serves HTTP REST, `/metrics`, OTLP/HTTP, and OTLP/gRPC over a single TLS connection via ALPN (advertises both `h2` and `http/1.1`). Crypto provider is `aws-lc-rs` with hybrid ML-KEM offered first on TLS 1.3; `--tls-kx-policy` can require post-quantum groups or CNSA 2.0 algorithms. Certificate hot-reload is cross-platform: any of the hot-reload triggers below re-reads the cert/key from disk and atomically swaps the active `rustls::ServerConfig` via `Arc<ArcSwap<…>>` without dropping inflight TLS connections.

\* Feature-gated: `logfmt` requires the `logfmt` feature, `cef` requires the `cef` feature.

**Usage:**

```bash
# Basic daemon: stream events, detect, output matches
hel run | rsigma engine daemon -r rules/ -p ecs.yml

# Accept events via HTTP POST instead of stdin
rsigma engine daemon -r rules/ --input http
# Then: curl -X POST http://localhost:9090/api/v1/events -d '{"CommandLine":"whoami"}'

# NATS JetStream source and sink
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> --output nats://localhost:4222/detections

# Fan-out: write detections to both stdout and a file
hel run | rsigma engine daemon -r rules/ --output stdout --output file:///tmp/detections.ndjson

# NATS with authentication (credentials file)
rsigma engine daemon -r rules/ --input nats://nats.example.com:4222/events.> --nats-creds /etc/rsigma/nats.creds

# NATS with token auth (via environment variable)
NATS_TOKEN=secret rsigma engine daemon -r rules/ --input nats://localhost:4222/events.>

# NATS with mutual TLS
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> \
  --nats-tls-cert /etc/rsigma/client.pem --nats-tls-key /etc/rsigma/client-key.pem --nats-require-tls

# Dead-letter queue for failed events
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> \
  --dlq file:///var/log/rsigma-dlq.ndjson

# Replay from a specific stream sequence
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-sequence 42

# Replay from a point in time
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-time 2026-04-30T00:00:00Z

# Start from the latest message, ignoring history
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> --replay-from-latest

# Consumer groups for horizontal scaling
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> --consumer-group detection-workers

# Terminate TLS in-process (requires the daemon-tls feature); a public bind also needs authentication
RSIGMA_API_TOKEN=... rsigma engine daemon -r rules/ --input http --api-addr 0.0.0.0:9090 \
  --tls-cert /etc/rsigma/tls/server.crt \
  --tls-key  /etc/rsigma/tls/server.key \
  --api-token-env RSIGMA_API_TOKEN

# Mutual TLS: every agent must present a CA-signed client cert
rsigma engine daemon -r rules/ --input http --api-addr 0.0.0.0:9090 \
  --tls-cert /etc/rsigma/tls/server.crt \
  --tls-key  /etc/rsigma/tls/server.key \
  --tls-client-ca /etc/rsigma/tls/clients-ca.crt

# With SQLite state persistence (correlation state survives restarts)
hel run | rsigma engine daemon -r rules/ -p ecs.yml --state-db ./rsigma-state.db

# Force clear state on startup (ignore any saved state)
rsigma engine daemon -r rules/ --state-db ./state.db --clear-state

# Force restore state during replay (forward catch-up scenario)
rsigma engine daemon -r rules/ --input nats://localhost:4222/events.> \
  --state-db ./state.db --replay-from-sequence 1001 --keep-state

# Skip events without timestamps for correlation (forensic replay)
rsigma engine daemon -r rules/ --timestamp-fallback skip

# Tune pipeline: micro-batch 64 events per lock, 50K buffer, 10s drain on shutdown
rsigma engine daemon -r rules/ --batch-size 64 --buffer-size 50000 --drain-timeout 10

# With all options
rsigma engine daemon \
  -r rules/ \
  -p ecs.yml \
  --jq '.event' \
  --suppress 5m \
  --action reset \
  --api-addr 127.0.0.1:9090 \
  --state-db /var/lib/rsigma/state.db
```

**HTTP endpoints:**

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/healthz` | GET | Always returns `{"status": "ok"}` |
| `/readyz` | GET | Returns 200 when rules are loaded, 503 otherwise |
| `/metrics` | GET | Prometheus metrics (events processed, matches, latency, rules loaded, etc.) |
| `/api/v1/status` | GET | Full daemon status (rules, state entries, counters, uptime) |
| `/api/v1/rules` | GET | Rule counts and rules path |
| `/api/v1/reload` | POST | Trigger a manual reload of rules, pipelines, enrichers, and (with `daemon-tls`) the TLS certificate. Cross-platform alternative to `SIGHUP`. |
| `/api/v1/events` | POST | Ingest events (NDJSON body, one event per line). Only available with `--input http` |
| `/api/v1/sources` | GET | List dynamic sources and their resolution status |
| `/api/v1/sources/resolve` | POST | Trigger re-resolution of all dynamic sources (or specific ones via request body) |
| `/api/v1/sources/cache/{source_id}` | DELETE | Invalidate the cached value for a specific source |
| `/api/v1/fields` | GET | Combined snapshot with summary, unknown (gap signal), and missing (broken coverage). Returns 503 unless `--observe-fields` is set. Paginated via `?limit=&offset=` |
| `/api/v1/fields/unknown` | GET | Event fields no rule references, sorted by descending count. Requires `--observe-fields`. Paginated |
| `/api/v1/fields/missing` | GET | Rule fields never observed in events, with sample rule titles. Requires `--observe-fields`. Paginated |
| `/api/v1/fields/observer` | DELETE | Clear the observer's counters and return `{previous_keys, previous_events}`. Requires `--observe-fields` |
| `/api/v1/tap` | GET | Stream a bounded, optionally-redacted window of the live event stream as chunked NDJSON (`?duration=&limit=&stage=&redact=`). Disabled by default (enable with `daemon.tap.enabled: true`); returns 503 when disabled, 409 at the session cap, 400 over `daemon.tap.max_duration` |
| `/api/v1/detections/stream` | GET | Stream live detections as chunked NDJSON (`?duration=&limit=&level=&rule=`). Disabled by default (enable with `daemon.tail.enabled: true`); returns 503 when disabled, 409 at the session cap, 400 on bad params |
| `/v1/logs` | POST | OTLP log ingestion (`application/x-protobuf` or `application/json`, gzip supported). Requires `daemon-otlp` feature |

**OTLP log ingestion** (requires `daemon-otlp` feature):

When built with `daemon-otlp`, the daemon accepts [OpenTelemetry Protocol (OTLP)](https://opentelemetry.io/docs/specs/otlp/) log export requests on `/v1/logs` (HTTP) and via gRPC on the same port. The endpoint is always active regardless of `--input`. This lets you point any OpenTelemetry-compatible agent (Grafana Alloy, Vector, Fluent Bit, OTel Collector) at rsigma for real-time detection.

Both transports support gzip compression. OTLP `LogRecord` fields are flattened to JSON: resource attributes are prefixed with `resource.`, log attributes are unprefixed, and key-value map bodies are flattened to top-level fields for direct Sigma rule matching.

```bash
# Send OTLP logs via protobuf
curl -X POST http://localhost:9090/v1/logs \
  -H 'Content-Type: application/x-protobuf' \
  --data-binary @export_logs_request.pb

# Send OTLP logs via JSON
curl -X POST http://localhost:9090/v1/logs \
  -H 'Content-Type: application/json' \
  -d '{"resourceLogs":[...]}'

# Grafana Alloy config (forward to rsigma)
# otelcol.exporter.otlphttp "rsigma" {
#   client { endpoint = "http://rsigma:9090" }
# }

# Vector config
# [sinks.rsigma]
# type = "http"
# uri = "http://rsigma:9090/v1/logs"
# encoding.codec = "native"  # protobuf
```

**Hot-reload triggers:**

- File system changes to `.yml`/`.yaml` files in the rules directory, or in the directory of a `-p` pipeline file or of the `--enrichers`, `--alert-pipeline`, or `--risk` file (debounced 500ms)
- `SIGHUP` signal (Unix only) -- triggers both rule reload and dynamic source re-resolution
- `POST /api/v1/reload` -- cross-platform; the recommended cert-rotation path on Windows
- `POST /api/v1/sources/resolve` -- re-resolves dynamic sources without reloading rules
- NATS control subject `rsigma.control.resolve` (when using NATS sources) -- payload can be empty (resolve all) or `{"source_id": "..."}` (resolve one)

The first three triggers all funnel through one debounced reload task that re-reads rules, pipelines, enrichers, the alert pipeline, the risk config, and (when `daemon-tls` is built in) the TLS certificate and key. A failed reload of any component bumps `rsigma_reloads_failed_total`, logs an error, and leaves the previous in-memory state active so a typo on disk cannot black-hole the daemon.

**Prometheus metrics:**

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `rsigma_events_processed_total` | counter | | Total events processed |
| `rsigma_detection_matches_total` | counter | | Total detection matches (aggregate) |
| `rsigma_detection_matches_by_rule_total` | counter | `rule_title`, `level` | Detection matches per rule |
| `rsigma_correlation_matches_total` | counter | | Total correlation matches (aggregate) |
| `rsigma_correlation_matches_by_rule_total` | counter | `rule_title`, `level`, `correlation_type` | Correlation matches per rule |
| `rsigma_events_parse_errors_total` | counter | | JSON parse errors on input |
| `rsigma_detection_rules_loaded` | gauge | | Number of detection rules loaded |
| `rsigma_correlation_rules_loaded` | gauge | | Number of correlation rules loaded |
| `rsigma_rule_parse_errors` | gauge | | Rule documents that failed to parse and were skipped in the loaded rule set |
| `rsigma_correlation_state_entries` | gauge | | Active correlation state entries |
| `rsigma_correlation_future_events_skipped_total` | counter | | Events skipped for correlation because their timestamp was further ahead of the wall clock than `max_future_skew` |
| `rsigma_reloads_total` | counter | | Total rule reload attempts |
| `rsigma_reloads_failed_total` | counter | | Failed rule reload attempts |
| `rsigma_event_processing_seconds` | histogram | | Per-event processing latency |
| `rsigma_batch_phase_duration_seconds` | histogram | `phase` | Per-batch phase duration (`parse`, `decode_merge`, `observe`, `evaluate`, `result_merge`, `dispatch`) |
| `rsigma_pipeline_latency_seconds` | histogram | | End-to-end latency from event dequeue to sink send |
| `rsigma_batch_size` | histogram | | Number of events processed per batch |
| `rsigma_input_queue_depth` | gauge | | Current events buffered in source-to-engine channel |
| `rsigma_output_queue_depth` | gauge | | Current results buffered in engine-to-sink channel |
| `rsigma_back_pressure_events_total` | counter | | Times a source was blocked on a full event channel |
| `rsigma_uptime_seconds` | gauge | | Daemon uptime in seconds |
| `rsigma_dlq_events_total` | counter | | Events routed to the dead-letter queue, with or without a `--dlq` sink |
| `rsigma_dlq_write_failures_total` | counter | | Dead-letter queue entries the `--dlq` sink failed to write |
| `rsigma_source_resolves_total` | counter | `source_id` | Total dynamic source resolution attempts |
| `rsigma_source_resolve_errors_total` | counter | `source_id` | Total dynamic source resolution failures |
| `rsigma_source_resolve_latency_seconds` | histogram | | Source resolution latency |
| `rsigma_source_cache_hits_total` | counter | | Times a cached value was served instead of fetching fresh |
| `rsigma_source_last_resolved_timestamp` | gauge | `source_id` | Unix timestamp of last successful resolution per source |
| `rsigma_otlp_requests_total` | counter | `transport`, `encoding` | OTLP export requests received (requires `daemon-otlp`) |
| `rsigma_otlp_log_records_total` | counter | | Log records ingested via OTLP (requires `daemon-otlp`) |
| `rsigma_otlp_errors_total` | counter | `transport`, `reason` | OTLP request errors (requires `daemon-otlp`) |
| `rsigma_tls_certificate_expiry_seconds` | gauge | | Seconds until the active TLS server certificate's `not_after` (signed; negative once expired). Requires `daemon-tls` |
| `rsigma_tls_active_connections` | gauge | | Currently active TLS-terminated connections on the API listener (requires `daemon-tls`) |
| `rsigma_tls_handshake_failures_total` | counter | `reason` | TLS handshakes that timed out or failed (requires `daemon-tls`) |

The per-rule labeled counters (`_by_rule_total`) enable per-rule alerting in Grafana or other Prometheus-based tools. A single PromQL query like `increase(rsigma_detection_matches_by_rule_total[5m]) > 0` produces separate alert instances for each `{rule_title, level}` combination. The aggregate counters (`_total`) remain for lightweight total-throughput monitoring.

**Logging:** structured JSON to stderr, configurable via `RUST_LOG` environment variable (default: `info`). Useful filter targets:

- `RUST_LOG=info,tower_http=debug`: HTTP API access logs (method, URI, status, latency) for every request to `/api/v1/*`, `/healthz`, `/metrics`.
- `RUST_LOG=info,rsigma=debug`: verbose batch processing (`Batch processed` events with `batch_size`, `matches`, `elapsed_ms`), DLQ routing, source resolution timing, state snapshot duration, and OTLP per-request fields.
- `RUST_LOG=info,rsigma_runtime::sources=debug`: dynamic source resolution and refresh scheduler details.
- `RUST_LOG=info,rsigma_eval=debug`: correlation engine internals (chain depth limits, hard-cap eviction warnings already emit at `warn`).

The `tracing` spans installed on hot paths (batch processing, source resolution, OTLP ingest, rule loading) double as profiling hooks consumable by `tokio-console` or `tracing-timing` without code changes. Swap in the corresponding subscriber layer.

**CLI subcommand logging:** non-daemon subcommands (everything outside `rsigma engine daemon`, that is, `rsigma engine eval`, the `rsigma rule *` group, `rsigma backend *`, `rsigma pipeline resolve`) default to human-readable stdout/stderr output only. Pass the global `--log-format json` (or `--log-format text`) to additionally install a tracing subscriber on stderr for CI/log aggregation use cases. Verbosity follows `RUST_LOG` (default `info`). Human-readable output is unchanged when the flag is set.

**State persistence:** when `--state-db` is set, correlation state (window entries, suppression timestamps, event buffers) is persisted to a SQLite database. State is loaded on startup, saved periodically (default every 30s, configurable via `--state-save-interval`), and saved on graceful shutdown. This allows correlation windows to survive daemon restarts. For example, an `event_count` correlation that saw 2 of 3 required events before a restart will resume from 2 after restarting. The database uses WAL journal mode and stores a single JSON snapshot row. Correlation entries are keyed by stable rule identifiers (id/name), so state survives rule reloads even if internal ordering changes.

**State restore during replay:** when restarting with a NATS replay flag (`--replay-from-sequence`, `--replay-from-time`, `--replay-from-latest`), the daemon automatically decides whether to restore or clear correlation state based on the replay direction. The last-acked NATS stream sequence and timestamp are stored in SQLite alongside the snapshot. If the replay starts after the stored position (forward catch-up), state is restored safely. If the replay starts at or before the stored position (backward replay or forensic investigation), state is cleared to prevent double-counting. Use `--keep-state` to override the automatic decision and always restore, or `--clear-state` to always start fresh. With `daemon.input.nats_tenants`, each tenant's stream keeps its own stored position and each tenant is decided against it: the tenants whose replay would count events twice have their correlation state cleared and the others' is restored, and alert-pipeline, risk, and disposition state are restored only when every tenant's is.

**Timestamp fallback:** the `--timestamp-fallback` flag controls how correlation windows handle events without parseable timestamp fields. The default `wallclock` substitutes the current time (suitable for live streaming). The `skip` mode omits the event from correlation state updates while still firing stateless detections, which prevents wall-clock times from corrupting temporal windows during forensic replay of historical data.

**At-least-once delivery:** when using NATS JetStream input, messages are held in an `AckToken` until the sink confirms delivery. If the daemon crashes before acknowledging, NATS redelivers the message after the consumer's `ack_wait` expires.

**Dead-letter queue:** events that fail processing (parse errors, sink delivery failures) are routed to the `--dlq` target instead of being silently discarded. Each DLQ entry is a JSON object containing `original_event`, `error`, and `timestamp`.

**Consumer groups:** the `--consumer-group` flag sets a shared durable consumer name. Multiple daemon instances using the same group pull from a single JetStream consumer, and NATS distributes messages for load balancing. When not specified, the consumer name is derived from the subject.

**Feature flags:** the daemon subcommand requires the `daemon` feature (enabled by default). NATS flags require the `daemon-nats` feature. OTLP log ingestion (HTTP and gRPC) requires the `daemon-otlp` feature. `type: taxii` and `format: stix` require the `stix-source` feature. `rule draft --from-stix` requires the `stix-draft` feature. Without it, `rsigma rule draft --help` does not list the flag. To build without daemon dependencies: `cargo build --no-default-features`.

### `engine status`: Query a running daemon

Fetch a running daemon's `/api/v1/status` snapshot (rules loaded, events processed, detections and correlations fired, correlation state entries, uptime, and the dynamic-source summary when configured) and render it through the shared output layer instead of reaching for `curl`.

```bash
# Default address (daemon.api.addr from the resolved config)
rsigma engine status

# A specific daemon, width-aligned table view
rsigma engine status --addr 10.0.0.5:9090 --output-format table

# A TLS deployment
rsigma engine status --addr https://daemon.internal:9443

# Machine-readable, for a script
rsigma engine status --output-format json | jq '.events_processed'
```

`--addr` takes a `host:port` or full URL and defaults to `daemon.api.addr`; wildcard binds map to loopback. The command uses the synchronous `ureq` client, so it builds and runs without the `daemon` feature, and exits `3` when the daemon is unreachable or returns an error. It shares the `--addr` convention with `config reload`.

### `engine tap`: Record the live event stream

Stream a bounded, optionally-redacted window of a running daemon's live events (`GET /api/v1/tap`) into a replayable NDJSON fixture. This closes the "reproduce a missed detection locally" loop: capture what the daemon is actually seeing, then replay it against candidate rules with `engine eval`.

```bash
# Capture 30 seconds to a fixture
rsigma engine tap --duration 30s -o fixture.ndjson

# Redact sensitive fields server-side (raw values never leave the daemon)
rsigma engine tap --duration 1m --redact-fields user.email,src_ip -o fixture.ndjson

# Stop after a fixed number of events
rsigma engine tap --limit 1000 -o sample.ndjson

# Capture the raw input line (pre-parse) instead of the decoded event
rsigma engine tap --stage raw --duration 10s -o raw.ndjson

# Reproduce a missed detection locally
rsigma engine tap --duration 1m -o fixture.ndjson
rsigma engine eval -r candidate-rules/ -e @fixture.ndjson
```

The capture is lossy by design and can never apply backpressure to detection: a full per-session buffer drops events (counted in a trailing summary record). Redaction is server-side and deterministic (per-session salted hashing), so equal values still match across the fixture while raw values never cross the wire. The tap exfiltrates raw events, so it is **disabled by default**: enable it with `--enable-tap` (or `daemon.tap.enabled: true`) and expose the admin API only behind mTLS. Like `engine status`, it uses the synchronous `ureq` client and shares the `--addr` convention.

### `engine tail`: Stream live detections

Stream a running daemon's live detections (`GET /api/v1/detections/stream`) to the terminal, the detections-out counterpart to `engine tap`. Each result is the same `EvaluationResult` shape the sinks emit, so `engine tail` and a saved sink file are the same format.

```bash
# Watch high-severity detections
rsigma engine tail --level high

# Follow a specific rule and pipe to jq
rsigma engine tail --rule "suspicious login" | jq '.matched_fields'

# Capture a fixed window to a file
rsigma engine tail --duration 5m --output-format ndjson > detections.ndjson
```

Optional server-side `--level` (minimum severity) and `--rule` (case-insensitive title/id substring) filters keep a noisy daemon readable; `--duration` and `--limit` bound the stream (unset streams until interrupted). The stream is lossy by design and never backpressures the sink task: a full per-session buffer drops detections (counted in a trailing summary record). The tail is **disabled by default**: enable it with `--enable-tail` (or `daemon.tail.enabled: true`). Output goes through the global `--output-format` layer; like `engine status` it uses the synchronous `ureq` client and shares the `--addr` convention.

### `engine eval`: Evaluate events against rules

Evaluate events from files, directories, stdin, or an inline JSON argument against Sigma detection and correlation rules.

> [!TIP]
> Each file is independent. Eval finalizes correlations at the end of each file and starts the next with empty windows. To correlate across files, send one ordered NDJSON stream to stdin.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--rules` / `-r` | path | required | Path to Sigma rule file or directory |
| `--event`/`-e` | string | stdin | One inline JSON event or repeated `-e @path` arguments for files and directories. Inline JSON cannot be repeated or mixed with paths |
| `--evtx-shape` | string | `flat` | Record layout for `.evtx` files: `flat`, `nested`, or `both`. Overrides `eval.evtx_shape` |
| `--detect-threads` | integer | `RAYON_NUM_THREADS`, then Rayon's default | Workers for parallel detection on regular NDJSON and EVTX files and for EVTX decoding. CLI only |
| `--output`/`-o` | path | stdout | Create or truncate the results file after checking all inputs. NDJSON unless `--output-format` is set; the summary stays on stderr |
| `--pretty` | flag | **false** | Pretty-print JSON output |
| `--pipeline` / `-p` | repeatable | `[]` | Processing pipeline YAML file(s), applied in priority order |
| `--jq` | string | none | jq filter to extract event payload (conflicts with `--jsonpath`) |
| `--jsonpath` | string | none | JSONPath (RFC 9535) query (conflicts with `--jq`) |
| `--suppress` | string | none | Suppression window for correlation alerts (e.g. `5m`, `1h`, `30s`) |
| `--action` | string | none | `alert` or `reset`, the action taken after correlation fires |
| `--emit-detections` | flag | `false` | Emit detection and correlation matches that only feed correlations |
| `--no-detections` | flag | `false` | Deprecated compatibility flag; correlation-only detections are suppressed by default |
| `--include-event` | flag | `false` | Include full event JSON in each detection match |
| `--correlation-event-mode` | string | `"none"` | `none`, `full`, or `refs` |
| `--max-correlation-events` | integer | **10** | Max events stored per correlation window |
| `--timestamp-field` | repeatable | `[]` | Event field(s) for timestamp extraction (prepended to the default list) |
| `--input-format` | string | `"auto"` | Input log format: `auto`, `json`, `syslog`, `plain`, `logfmt`\*, `cef`\* |
| `--syslog-tz` | string | `"+00:00"` | Default timezone for RFC 3164 syslog (e.g. `+05:00`, `-08:00`) |
| `--syslog-strip-bom` | bool | `true` | Strip a leading UTF-8 BOM from RFC 5424 syslog messages. Pass `false` to keep it byte-for-byte |
| `--fail-on-detection` | flag | `false` | Exit with code 1 when any detection or correlation fires. Useful for CI/CD pipelines |
| `--strict-rules` | flag | `false` | Exit with code 2 when any rule fails to parse. Without it, rules that fail to parse are skipped and only a load in which every rule fails exits 2 |
| `--bloom-prefilter` | flag | `false` | Enable bloom-filter pre-filtering of positive substring matchers (see `crates/rsigma-eval/README.md` for the trade-off) |
| `--bloom-max-bytes` | integer | **1048576** | Memory budget for the bloom index (no effect without `--bloom-prefilter`) |
| `--cross-rule-ac` | flag | `false` | Enable cross-rule Aho-Corasick pre-filter (requires `--features daachorse-index`; see `crates/rsigma-eval/README.md`) |
| `--logsource-routing` | flag | `false` | Enable conflict-based logsource pruning: skip rules whose `product`/`service`/`category` conflicts with the event's logsource (fail-open; see `docs/guide/logsource-routing.md`) |
| `--logsource-field-map` | string | unset | Event field names per dimension, as `product=...,service=...,category=...` (default `product`/`service`/`category`) |
| `--event-logsource` | string | unset | Static event logsource when the field is absent, as `product=windows,...`. With logsource routing enabled, only EVTX files default to Windows when no product is set |
| `--observe-fields` | flag | `false` | Record the field keys of every evaluated event and emit a coverage report at end-of-run (gap signal + broken-coverage signal). Same JSON shape as the daemon's `GET /api/v1/fields` endpoint |
| `--observe-fields-max-keys` | integer | **10000** | Hard ceiling on distinct field names tracked. Overflow is counted via `overflow_dropped` in the report. No effect without `--observe-fields` |
| `--observe-fields-report` | path | none | Path to write the report. Defaults to stderr when omitted so detections on stdout stay machine-consumable. No effect without `--observe-fields` |

\* Feature-gated: `logfmt` requires the `logfmt` feature, `cef` requires the `cef` feature, `evtx` requires the `evtx` feature.

**Basic evaluation:**

```bash
# Single event (inline JSON)
rsigma engine eval -r path/to/rules/ -e '{"CommandLine": "whoami"}'

# Read events from a file (@file syntax, streams as NDJSON, one event per line)
rsigma engine eval -r path/to/rules/ -e @events.ndjson

# Stream NDJSON from stdin
cat events.ndjson | rsigma engine eval -r path/to/rules/

# With processing pipeline(s), applied in priority order
rsigma engine eval -r rules/ -p sysmon.yml -p custom.yml -e '...'
```

**Directories and multiple files:**

```bash
rsigma engine eval -r rules/ -e @logs/ -e @events.jsonl -o matches.ndjson
```

Eval reads paths in argument order and walks each directory recursively, sorting files by relative path. It reads `.ndjson` and `.jsonl` as JSON lines, applies `--evtx-shape` to every `.evtx` file, and uses `--input-format` for other files. Keep `-o` outside all input directories, even for a new output file. Eval rejects symlinks and hard links to any input file.

**EVTX (Windows Event Log) files** (requires `evtx` feature):

Files with a `.evtx` extension expose flat Windows fields such as `EventID`, `Computer`, and `TargetUserName` by default. For rules, filters, or pipelines that use `Event.System.*` or `Event.EventData.*`, add `--evtx-shape nested` to restore the previous layout. Use `--evtx-shape both` for mixed rules. With `flat` and `both`, correlation prefers `TimeCreated` over generic defaults unless you specify a timestamp field.

Use the same [EVTX shape](https://rsigma.io/guide/input-formats/#choose-a-record-shape) for `rule backtest` corpora, `rule draft` exemplars and baselines, and `rule tune` false-positive and true-positive files. Only `engine eval` reads `eval.evtx_shape` from config.

```bash
# Evaluate Sigma rules against a Windows Event Log file
rsigma engine eval -r rules/ -e @security.evtx

# Add Sysmon EventID conditions by rule category
rsigma engine eval -r rules/ -p sysmon -e @Microsoft-Windows-Sysmon.evtx --pretty
```

**Event extraction (jq / JSONPath):**

`--jq` and `--jsonpath` are mutually exclusive. Both can return multiple values (e.g. `.records[]`, `$.records[*]`), and each returned value is evaluated as a separate event.

```bash
# Unwrap nested payloads with jq syntax
rsigma engine eval -r rules/ --jq '.event' -e '{"ts":"...","event":{"CommandLine":"whoami"}}'

# JSONPath (RFC 9535)
rsigma engine eval -r rules/ --jsonpath '$.event' -e '{"ts":"...","event":{"CommandLine":"whoami"}}'

# Array unwrapping: yields one event per element
rsigma engine eval -r rules/ --jq '.records[]' -e '{"records":[{"CommandLine":"whoami"},{"CommandLine":"id"}]}'

# Stream with extraction
hel run | rsigma engine eval -r rules/ -p ecs.yml --jq '.event'
```

**Detection output:**

```bash
# Include the full matched event JSON in detection output
rsigma engine eval -r rules/ --include-event -e '{"CommandLine": "whoami"}'
```

**Correlation options:**

```bash
# Suppress duplicate correlation alerts within a time window
rsigma engine eval -r rules/ --suppress 5m < events.ndjson

# Reset state after alert fires (default: alert)
rsigma engine eval -r rules/ --suppress 5m --action reset < events.ndjson

# Include full contributing events in correlation output (compressed in memory)
rsigma engine eval -r rules/ --correlation-event-mode full < events.ndjson

# Include lightweight event references (timestamp + ID) instead
rsigma engine eval -r rules/ --correlation-event-mode refs < events.ndjson

# Cap stored events per correlation window (default: 10)
rsigma engine eval -r rules/ --correlation-event-mode full --max-correlation-events 20 < events.ndjson

# Emit every detection match, including rules that only feed correlations
rsigma engine eval -r rules/ --emit-detections < events.ndjson

# Custom timestamp field for correlation windowing
rsigma engine eval -r rules/ --timestamp-field time < events.ndjson
```

### Custom rule attributes

Sigma rules can include `rsigma.*` custom attributes to override CLI defaults on a per-rule basis. These attributes are set in the rule YAML under `custom_attributes` (or via pipeline `SetCustomAttribute` transformations) and take precedence over engine-level settings.

| Attribute | Applies to | Description |
|-----------|-----------|-------------|
| `rsigma.include_event` | detection rules | `"true"` or `"false"`, include the matched event in detection output |
| `rsigma.suppress` | correlation rules | Suppression window (e.g. `"5m"`, `"1h"`), overrides `--suppress` |
| `rsigma.action` | correlation rules | `"alert"` or `"reset"`, overrides `--action` |
| `rsigma.correlation_event_mode` | correlation rules | `"none"`, `"full"`, or `"refs"`, overrides `--correlation-event-mode` |
| `rsigma.max_correlation_events` | correlation rules | Integer as string (e.g. `"25"`), overrides `--max-correlation-events` |

Set on a chained parent, `rsigma.correlation_event_mode` and `rsigma.max_correlation_events` also make its child correlations retain events up to that cap, so the parent's result carries the events behind each child firing along with `event_sources`. The children's own output keeps their own mode.

Example rule YAML:

```yaml
title: Brute Force Detection
logsource:
    product: okta
    service: system
correlation:
    type: event_count
    rules: failed_login
    group-by: actor.displayName
    timespan: 5m
    condition:
        gte: 10
custom_attributes:
    rsigma.suppress: "10m"
    rsigma.action: "reset"
    rsigma.correlation_event_mode: "refs"
    rsigma.max_correlation_events: "50"
level: high
```

### `backend convert`: Convert rules to backend-native queries

Convert Sigma rules into query strings for a specific backend (SQL, SPL, KQL, Lucene, etc.).

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `<rules>` | positional, repeatable | required | Path(s) to Sigma rule file(s) or directory |
| `--target` / `-t` | string | required | Backend target name (see `backend targets`) |
| `--pipeline` / `-p` | repeatable | `[]` | Processing pipeline YAML file(s) |
| `--format` / `-f` | string | `"default"` | Output format (see `backend formats`) |
| `-O` / `--option` | repeatable | `[]` | Backend options as `key=value` pairs (e.g. `-O table=logs -O schema=public`) |
| `--output` / `-o` | path | stdout | Write output to a file instead of stdout |
| `--skip-unsupported` / `-s` | flag | `false` | Skip unsupported rules instead of failing |
| `--without-pipeline` | flag | `false` | Skip pipeline requirement check |

Native backends: `postgres` (aliases: `postgresql`, `pg`), `lynxdb`, `fibratus`, and the backend-neutral `test` backend. Any other target is delegated to an installed sigma-cli.

```bash
# Convert rules using the test backend
rsigma backend convert rules/ -t test

# Convert with a pipeline and specific output format
rsigma backend convert rules/ -t test -p pipelines/ecs.yml -f state

# Convert a single rule
rsigma backend convert rule.yml -t test

# Convert to PostgreSQL SQL
rsigma backend convert rules/ -t postgres

# Convert to PostgreSQL with OCSF field mapping (single table)
rsigma backend convert rules/ -t postgres -p pipelines/ocsf_postgres.yml

# Convert with per-logsource table routing (multi-table)
rsigma backend convert rules/ -t postgres -p pipelines/ocsf_postgres_multi_table.yml

# Generate PostgreSQL views
rsigma backend convert rules/ -t postgres -f view

# Generate TimescaleDB continuous aggregates
rsigma backend convert rules/ -t postgres -f continuous_aggregate

# Custom backend options (table, schema, timestamp field, etc.)
rsigma backend convert rules/ -t postgres -O table=security_logs -O schema=public -O timestamp_field=created_at

# JSONB mode: access fields inside a JSONB column
rsigma backend convert rules/ -t postgres -O table=okta_events -O json_field=data -O timestamp_field=time

# Skip rules that the backend does not support
rsigma backend convert rules/ -t postgres --skip-unsupported

# Write output to a file
rsigma backend convert rules/ -t postgres -o queries.sql
```

### `backend targets`: List available conversion backends

List the native conversion backends, plus the sigma-cli targets when sigma-cli is installed.

```bash
rsigma backend targets
# Output:
#   Available conversion targets:
#     postgres  - PostgreSQL/TimescaleDB (aliases: postgresql, pg)
#     lynxdb    - LynxDB log analytics engine
#     fibratus  - Fibratus kernel-event detection engine
#     test      - Backend-neutral test backend
```

### `backend formats`: List output formats for a backend

List the output formats supported by a specific backend.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `<target>` | positional | required | Backend target name |

```bash
rsigma backend formats postgres
# Output:
#   Available formats for 'postgres':
#     default               - Plain PostgreSQL SQL
#     view                  - CREATE OR REPLACE VIEW for each rule
#     timescaledb           - TimescaleDB-optimized queries with time_bucket()
#     continuous_aggregate  - CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous)
#     sliding_window        - Correlation queries using window functions for per-row sliding detection
#
#   Correlation methods for 'postgres' (select with -O correlation_method=NAME, default: sliding):
#     sliding   - Trailing per-event window (default; preserves existing SQL)
#     tumbling  - Fixed boundary-aligned buckets (time_bucket/date_bin)
#     session   - Gaps-and-islands sessionization (requires a gap)
```

### `rule fields`: List all fields referenced by Sigma rules

Extract and display every field name referenced across detection rules, correlation rules, filter rules, and rule metadata. Useful for building a field catalog, auditing pipeline coverage, or understanding which fields a ruleset depends on.

When pipelines are provided, fields are shown after pipeline transformations (field name mappings, prefixes, suffixes), so you can verify that your pipeline maps every field your rules need.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--rules` / `-r` | path | required | Path to a Sigma rule file or directory |
| `--pipeline` / `-p` | repeatable | `[]` | Processing pipeline YAML file(s). When provided, fields are shown after transformations |
| `--no-filters` | flag | `false` | Exclude fields contributed by filter rules |
| `--json` | flag | `false` | Output as JSON instead of a table |

**Field sources:** each field is annotated with where it was found:

| Source | Description |
|--------|-------------|
| `detection` | Field names from detection block items (`selection`, `filter`, etc.) |
| `correlation` | `group-by` fields, `condition.field`, and alias mapping values |
| `filter` | Fields from filter rule detection blocks |
| `metadata` | Fields listed in the rule's `fields:` metadata section |

```bash
# List all fields in a ruleset
rsigma rule fields -r rules/

# Show fields after ECS pipeline mapping
rsigma rule fields -r rules/ -p pipelines/ecs.yml

# Exclude filter-contributed fields
rsigma rule fields -r rules/ --no-filters

# JSON output for scripting
rsigma rule fields -r rules/ --json

# Pipe JSON to jq for further analysis
rsigma rule fields -r rules/ --json | jq '.fields[] | select(.sources[] == "detection") | .field'
```

**Table output** writes field data to stdout and a summary line to stderr, so you can pipe the table or redirect it without mixing in summary text.

**JSON output** includes a `summary` object (rule/correlation/filter counts, unique fields, pipelines applied), a `fields` array, and when pipelines are applied, a `pipeline_mappings` array showing each field name transformation.

### `rule doc`: Report or scaffold the ADS detection-strategy document

Assembles each rule's [Alerting and Detection Strategy](https://github.com/palantir/alerting-detection-strategy-framework) document from the reused fields (`description`, `attack.*` tags, `falsepositives`, `level`) plus the `rsigma.ads.*` custom attributes, and reports present and missing required sections.

```bash
rsigma rule doc rules/                              # ADS status table for a ruleset
rsigma rule doc rules/windows/whoami.yml --format markdown   # canonical ADS document
rsigma rule doc rules/ --missing-only               # only rules below the ADS bar
rsigma rule doc rules/ --fail-on-missing            # CI gate: exit 1 if any rule is below the bar
rsigma rule doc --scaffold rules/windows/whoami.yml --in-place  # fill the missing rsigma.ads.* sections
```

The ADS bar (enforced statuses and required sections) is read from the `ads:` block in a discovered or `--lint-config` `.rsigma-lint.yml`, defaulting to enforce `stable` and require every section. Exit codes: `0` met or plain render, `1` under `--fail-on-missing` when a rule is below the bar, `2` unreadable rule, `3` bad flag. See the [`rule doc` reference](https://rsigma.io/cli/rule/doc/) and the [Detection Strategy guide](https://rsigma.io/guide/detection-strategy/).

### `rule test`: Replay embedded `rsigma.exemplars`

Runs the example events stored on each detection or correlation rule and asserts the expected `match` / `no-match` outcome. Detection exemplars isolate the target rule plus collection filters; correlation exemplars replay timestamped sequences against the full collection. Use `--fail-on-missing` in CI so every rule carries at least one exemplar.

```bash
rsigma rule test -r rules/windows/whoami.yml
rsigma rule test -r rules/ --fail-on-missing
rsigma rule test -r rules/ --output-format json
```

Exit codes: `0` all assertions passed, `1` a failed assertion or `--fail-on-missing`, `2` unreadable or uncompilable rules, `3` invalid shape, ambiguous title, pipeline, or missing correlation reference. See the [`rule test` reference](https://rsigma.io/cli/rule/test/).

### `rule backtest`: Replay a corpus and diff per-rule fires against expectations

Walks an event corpus (a file or a directory, recursively), evaluates every record, tallies per-rule and per-corpus-file fire counts, and diffs them against an optional expectations file. It is the per-rule fixture harness: a positive fixture can require a rule to fire at least once, a negative fixture can require a rule to fire exactly zero times, and any rule that fires without a covering expectation is surfaced as a potential false positive.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--rules` / `-r` | path | required | Sigma rule file or directory (or `backtest.rules` in a config file) |
| `--corpus` | repeatable | required | Corpus file or directory; `.ndjson`/`.jsonl` as NDJSON, `.evtx` via the evtx feature, else `--input-format` |
| `--evtx-shape` | string | `flat` | Record layout for all `.evtx` corpus files: `flat`, `nested`, or `both` |
| `--detect-threads` | integer | `RAYON_NUM_THREADS`, then Rayon's default | Workers for detection within each regular NDJSON or EVTX file and for EVTX decoding. CLI only |
| `--expectations` | path | none | Expectations YAML (per-rule assertions); without it, backtest prints per-rule stats only |
| `--unexpected` | string | `warn` | Policy for an uncovered fire: `fail`, `warn`, `ignore`. Overrides the expectations-file default |
| `--pipeline` / `-p` | repeatable | `[]` | Processing pipeline(s) to apply |
| `--junit` | path | none | Write a JUnit XML report |
| `--report` | path | none | Write the full JSON report to a file |

```bash
# Assert a fixture suite against expectations
rsigma rule backtest -r rules/ --corpus ci/corpus/ --expectations ci/expectations.yml

# Fail CI on any uncovered fire and emit a JUnit report
rsigma rule backtest -r rules/ --corpus ci/benign/ \
    --expectations ci/expectations.yml --unexpected fail --junit backtest.xml

# Per-rule statistics with no expectations
rsigma rule backtest -r rules/ --corpus samples/ --output-format json | jq '.rules'
```

Exit codes: `0` all expectations met, `1` a failed expectation (or an uncovered fire under `--unexpected fail`), `2` unreadable rules, `3` a bad expectations file or missing corpus path. The full flag table, expectations schema, and report shape are in the [`rule backtest` reference](https://rsigma.io/cli/rule/backtest/).

### `rule coverage`: Map a ruleset onto MITRE ATT&CK

Reads the `attack.*` tags off every detection and correlation rule, exports an ATT&CK Navigator layer (format 4.5, scored by rule count), and reports coverage gaps against three optional cross-references.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--rules` / `-r` | repeatable | required | Sigma rule file or directory of rules (or `coverage.rules`) |
| `--navigator` | path | none | Write an ATT&CK Navigator layer (format 4.5) to this file |
| `--atomics` | path/URL | none | Atomic Red Team index (bare flag = upstream `index.yaml`), a local `index.yaml`, or an `atomics/` directory (or `coverage.atomics`) |
| `--baseline` | path/URL | none | Baseline Navigator layer (bare flag = SigmaHQ heatmap) (or `coverage.baseline`) |
| `--targets` | path | none | Target technique list, one ID per line (or `coverage.targets`) |
| `--fail-on-gaps` | flag | off | Exit `1` when a requested cross-reference reports uncovered techniques (or `coverage.fail_on_gaps`) |
| `--emit` | `report` / `atomics-plan` | `report` | `report` is the coverage document. `atomics-plan` emits `Invoke-AtomicTest` invocations for uncovered-but-testable techniques (requires `--atomics`) |
| `--platforms` | list | none | Comma-separated platform filter for `--emit atomics-plan` (`windows,linux,macos,...`) |

```bash
# Export a Navigator heatmap of the ruleset
rsigma rule coverage -r rules/ --navigator coverage.json

# Find techniques that have an Atomic Red Team test but no rule
rsigma rule coverage -r rules/ --atomics --output-format json | jq '.atomics.atomics_without_rule'

# Emit ready-to-paste Invoke-AtomicTest invocations for those gaps
rsigma rule coverage -r rules/ --atomics --emit atomics-plan --platforms windows --output-format tsv

# Gate CI on a target technique list
rsigma rule coverage -r rules/ --targets threat-model.txt --fail-on-gaps
```

Exit codes: `0` success, `1` uncovered techniques under `--fail-on-gaps`, `2` unreadable rules, `3` an unfetchable cross-reference input. The full flag table and report shape are in the [`rule coverage` reference](https://rsigma.io/cli/rule/coverage/).

### `rule scorecard`: Fuse the rule-side reports into keep/tune/retire verdicts

Reads the JSON the toolkit already emits and turns it into a decision: it joins the `rule backtest` report (precision proxy, recall, corpus false-positive signal), the `rule coverage` report (ATT&CK mapping and sole-coverage analysis), an optional Prometheus production-volume snapshot, and an optional triage feed into a per-rule keep/tune/retire verdict table. It runs no evaluation and re-reads no corpus.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--backtest` | path | required | The `rule backtest --report` JSON document (or `scorecard.backtest`) |
| `--coverage` | path | required | The `rule coverage --output-format json` document (or `scorecard.coverage`) |
| `--metrics` | path/URL | none | Prometheus exposition snapshot or `/metrics` URL (or `scorecard.metrics`) |
| `--metrics-window` | duration | none | Range-query window when `--metrics` is a query-API base (or `scorecard.metrics_window`) |
| `--triage` | path | none | Triage disposition feed for the live false-positive ratio and MTTD/MTTR (or `scorecard.triage`) |
| `--fail-on` | none/tune/retire | `none` | Exit `1` on verdicts at or worse than the policy (or `scorecard.fail_on`) |
| `--report` | path | none | Write a markdown/HTML artifact (extension dispatch; `--report-format` overrides) |
| `--min-precision`, `--tune-max-precision`, `--retire-max-precision`, `--min-volume`, `--stale-window`, `--max-fp-ratio` | number | SOC defaults | Verdict thresholds (or the matching `scorecard.*` keys) |

```bash
# Corpus-derived scorecard from the two required reports
rsigma rule scorecard --backtest backtest.json --coverage coverage.json

# Enrich with production volume + analyst dispositions, write the review artifact
rsigma rule scorecard --backtest backtest.json --coverage coverage.json \
    --metrics http://localhost:9090/metrics --triage triage.json --report scorecard.md

# Gate CI on retire-grade rules
rsigma rule scorecard --backtest backtest.json --coverage coverage.json --fail-on retire
```

A retire candidate that is the sole coverage for an ATT&CK technique is downgraded to tune, so the program never silently drops coverage. Exit codes: `0` success or under `--fail-on`, `1` verdicts hit `--fail-on`, `2` an input is missing or unfetchable, `3` a bad flag or a malformed/version-mismatched report. The full reference is in the [`rule scorecard` reference](https://rsigma.io/cli/rule/scorecard/).

### `rule visibility`: Score telemetry visibility against ATT&CK data sources

Joins the field-observability signal with the rule logsource inventory through a bundled, overridable ATT&CK mapping table to score data-source visibility on DeTT&CT's 0-4 scale, emitting a [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) administration pair and a visibility Navigator layer. Where `rule coverage` reports the detection axis, `rule visibility` reports the data axis: which fields and logsources you actually see, and which rules depend on data you do not receive.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--rules` / `-r` | repeatable | required | Sigma rule file or directory of rules |
| `--observed` | path | none | `engine eval --observe-fields` JSON, a saved `GET /api/v1/fields` snapshot, or `-` for stdin (omit for the rule-expected baseline) |
| `--addr` | host:port/URL | none | Fetch the observed snapshot from a live daemon (`GET /api/v1/fields`) |
| `--mapping` | path/URL | bundled | Override the logsource/field to ATT&CK data-source table (bare flag = curated default URL) (or `visibility.mapping`) |
| `--dettect-data-sources` | path | none | Write the DeTT&CT data-source administration YAML |
| `--dettect-techniques` | path | none | Write the DeTT&CT technique-administration YAML |
| `--navigator` | path | none | Write the visibility Navigator layer (format 4.5) |
| `--fail-on-blind-spots` | flag | off | Exit `1` when a rule-expected data source has no observed telemetry (or `visibility.fail_on_blind_spots`) |

```bash
# Score visibility from an eval observe-fields report
rsigma rule visibility -r rules/ --observed fields.json

# Emit the DeTT&CT files and a visibility Navigator layer
rsigma rule visibility -r rules/ --observed fields.json \
    --dettect-data-sources data-sources.yaml --navigator visibility.json

# Gate CI on blind spots (rules for data you do not receive)
rsigma rule visibility -r rules/ --observed fields.json --fail-on-blind-spots
```

Exit codes: `0` success, `1` blind spots under `--fail-on-blind-spots`, `2` unreadable rules, `3` an unfetchable mapping table or malformed observed report. The full flag table and report shape are in the [`rule visibility` reference](https://rsigma.io/cli/rule/visibility/).

### `rule hygiene`: Flag retirement and clean-up candidates

Assembles the signals rsigma already produces into one report of retirement and clean-up candidates: never-fired (silence) and noisy over a Prometheus snapshot or endpoint, untagged (the same `attack.*` notion `rule coverage` uses), no-owner, incomplete ADS, broken field coverage over a field-observability snapshot, and deprecated/stale status. The static signals need only `--rules`; `--metrics` adds silence and noise, `--fields` adds broken coverage.

```bash
# Static signals from the rules alone
rsigma rule hygiene -r rules/

# Add production fire volume for silence and noise, then add broken field coverage
rsigma rule hygiene -r rules/ --metrics http://localhost:9090/metrics --fields fields.json

# Gate CI on rules silent past a year, and on rules with no owner
rsigma rule hygiene -r rules/ --metrics metrics.txt --silent-threshold 365d \
    --fail-on silent --fail-on no-owner
```

The report renders through the global `--output-format` (TTY table, json/ndjson/csv/tsv) plus a `--report` JSON file. `--fail-on` is repeatable over `silent`, `noisy`, `untagged`, `no-owner`, `incomplete-ads`, `broken-fields`, `deprecated`, or `any`. Exit codes: `0` success or report-only, `1` a selected `--fail-on` condition matched, `2` unreadable rules, `3` a bad flag or an unreadable metrics/fields input. The full reference is in the [`rule hygiene` reference](https://rsigma.io/cli/rule/hygiene/).

### `pipeline resolve`: Test dynamic source resolution

Resolve all dynamic sources declared in the given pipeline(s) and/or external source files and print the resulting data as JSON. Useful for testing source configuration without running the daemon.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--pipeline` / `-p` | repeatable | required | Processing pipeline(s) containing dynamic sources |
| `--source` / `-s` | string | none | Resolve only a specific source by ID |
| `--source-file` | repeatable | `[]` | External source file(s) or directory of source files (same as daemon `--source`) |
| `--pretty` | flag | `false` | Pretty-print JSON output |
| `--dry-run` | flag | `false` | Show what would be resolved (source metadata) without performing resolution |

```bash
# Resolve all sources in a dynamic pipeline
rsigma pipeline resolve -p pipelines/dynamic.yml --pretty

# Resolve a specific source by ID
rsigma pipeline resolve -p pipelines/dynamic.yml --source threat_intel

# Resolve external source files alongside pipeline sources
rsigma pipeline resolve -p pipelines/dynamic.yml --source-file sources.yml --pretty

# Dry-run: list sources and metadata without fetching
rsigma pipeline resolve -p pipelines/dynamic.yml --dry-run

# Test multiple pipelines at once
rsigma pipeline resolve -p pipeline1.yml -p pipeline2.yml
```

**Output format (normal mode):**

```json
{
  "pipeline": "dynamic_example",
  "source_id": "field_map",
  "status": "ok",
  "data": { "CommandLine": "process.command_line", "User": "user.name" }
}
```

**Output format (dry-run mode):**

```json
{
  "pipeline": "dynamic_example",
  "source_id": "field_map",
  "source_type": "File",
  "required": true,
  "refresh": "Watch"
}
```

### `rule condition`: Parse a condition expression

Parse a Sigma condition expression and output the AST as pretty-printed JSON. Output is always pretty-printed.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `expr` | positional | required | The condition expression to parse |

```bash
rsigma rule condition 'selection and not filter'
```

### `rule stdin`: Parse YAML from stdin

Read Sigma YAML (one or more documents) from stdin and output the AST as JSON.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--pretty` / `-p` | flag | | Accepted for compatibility; has no effect. Use `--output-format json` for pretty JSON through a pipe |

```bash
cat rule.yml | rsigma rule stdin
```

### `rule migrate-sources`: Extract pipeline sources into standalone files

Extract pipeline-embedded `sources:` blocks into standalone source files. Pipeline-embedded sources were removed in v0.19.0; this tool automates the migration to the `--source` flag for any pipeline that still declares them.

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `--pipeline` / `-p` | repeatable | required | Pipeline file or directory to migrate |
| `--output` / `-o` | path | required | Output file (single strategy) or directory (per-pipeline strategy) |
| `--strategy` | string | `"single"` | `single` consolidates all sources into one file; `per-pipeline` writes one file per pipeline |
| `--dry-run` | flag | `false` | Preview extracted sources on stdout without writing |

```bash
rsigma rule migrate-sources -p pipelines/ -o sources.yml                     # consolidate
rsigma rule migrate-sources -p pipelines/ -o sources.d/ --strategy per-pipeline  # one file per pipeline
rsigma rule migrate-sources -p pipeline.yml -o sources.yml --dry-run         # preview
```

## File Discovery

Rule directories are scanned recursively for `.yml` and `.yaml` files. Event directories use the input formats below.

- **Rule loading:** Files are parsed individually; parse errors are accumulated (not fatal). Rules, correlations, and filters from all files are merged into a single collection.
- **Lint config discovery:** Walks ancestor directories from the target path upward, looking for `.rsigma-lint.yml` or `.rsigma-lint.yaml`, no higher than the working directory for a relative path or `$HOME` and the current filesystem for an absolute one. A config above the checkout being linted is skipped when another account could have written it. The `--config` flag overrides auto-discovery.

## Event Input Modes

| Mode | Input format | Behavior |
|------|-------------|----------|
| `rsigma engine eval -e '...'` | Inline JSON string | Parses the string as a single JSON object and evaluates it |
| `rsigma engine eval -e @events.ndjson` | NDJSON or JSONL file | Reads one event per line and evaluates regular files in bounded parallel batches. Correlation and output follow input order |
| `rsigma engine eval -e @path.evtx` | EVTX binary file | Decodes chunks in parallel and evaluates bounded batches in file order (requires `evtx` feature) |
| `rsigma engine eval -e @logs/ -e @events.jsonl` | Directories and files | Reads paths in argument order and sorts each directory by relative path. Correlation state resets between files |
| `rsigma engine eval` (no `--event`) | NDJSON from stdin | Evaluates each event immediately, even when stdin is redirected from a file. Skips blank lines and exits after EOF |
| `rsigma engine daemon` | NDJSON from stdin | Continuous stdin reader; stays alive after EOF. Exposes HTTP APIs for management |
| `rsigma engine daemon --input http` | NDJSON via HTTP POST | Events sent to `POST /api/v1/events`. Stays alive, exposes all APIs |
| `rsigma engine daemon --input nats://...` | NATS JetStream | Subscribes to a JetStream subject. At-least-once delivery with deferred ack |
| OTLP (any `--input` mode) | OTLP protobuf/JSON via HTTP POST or gRPC | Agents send `ExportLogsServiceRequest` to `/v1/logs` (HTTP) or the gRPC `LogsService/Export` endpoint. Requires `daemon-otlp` feature |
| `rsigma rule stdin` | Single YAML document | Parses as Sigma YAML → outputs AST as JSON |

Event filters (`--jq`/`--jsonpath`) are applied to every event regardless of input mode.

## Output Format

### Detection match (JSON)

```json
{
  "rule_title": "Detect Whoami",
  "rule_id": "abc-123-...",
  "level": "medium",
  "tags": ["attack.execution"],
  "matched_selections": ["selection"],
  "matched_fields": [
    { "field": "CommandLine", "value": "cmd /c whoami" }
  ],
  "event": null
}
```

The `event` field is present only when `--include-event` is set.

### Correlation match (JSON)

```json
{
  "rule_title": "Brute Force",
  "rule_id": null,
  "level": "high",
  "tags": [],
  "correlation_type": "event_count",
  "group_key": [["User", "admin"]],
  "aggregated_value": 3.0,
  "timespan_secs": 300,
  "events": null,
  "event_refs": null
}
```

`events` is populated when `--correlation-event-mode full`; `event_refs` when `--correlation-event-mode refs`.

### Stderr messages

- `Loaded N rules from PATH` (detection-only) or `Loaded N detection rules + M correlation rules from PATH`
- `Loaded pipeline: NAME (priority N)` per pipeline
- `Event filter: jq 'EXPR'` or `Event filter: jsonpath 'EXPR'` when using `--jq`/`--jsonpath`
- `No matches.` when a single event yields no matches
- `Invalid JSON event: ...` on parse error (single event)
- `Processed N events, M matches.` (detection-only) or `Processed N events, M detection matches, K correlation matches.` (with correlations)

## Pipeline Loading

- Each `-p NAME_OR_PATH` loads one pipeline. The argument is first checked against builtin names; if no builtin matches, it is treated as a file path.
- **Builtin pipelines** (no external file needed):
  - `ecs_windows` -- maps Sigma/Sysmon field names to Elastic Common Schema (ECS) fields (e.g. `CommandLine` becomes `process.command_line`). Use with Winlogbeat/Elastic Agent output.
  - `sysmon` -- adds Sysmon `EventID` conditions for logsource routing. Use when evaluating against raw Sysmon JSON that includes `EventID`.
- Pipelines are sorted by `priority` (ascending); lower priority runs first.
- All pipelines are applied in sequence to each rule before compilation.
- In daemon mode, pipeline files are watched for changes and re-read on reload (alongside rules). Builtin pipelines are embedded at compile time and are not file-watched. If a pipeline file becomes invalid, the reload fails and the previous configuration stays active.
- `merge_pipelines` is not used by the CLI; each pipeline remains separate with its own state.

## Dynamic Pipelines

Dynamic pipelines extend static Sigma pipelines with external data sources. Any string, list, or mapping value in the pipeline YAML can contain `${source.<id>}` template references that are resolved at runtime.

### Source declaration

Declare sources in a standalone YAML file with a top-level `sources:` list and load them with the repeatable `--source` flag. The pipeline file references each source by `id`:

```yaml
# sources.yml
sources:
  - id: ip_blocklist
    type: http
    url: https://feeds.example.com/blocklist.json
    format: json
    extract: ".ips"
    refresh: 300s
    timeout: 10s
    on_error: use_cached
    required: true

  - id: field_config
    type: file
    path: /etc/rsigma/fields.json
    format: json
    refresh: watch

  - id: enrichment_rules
    type: command
    command: ["generate-transformations", "--format", "json"]
    format: json
    refresh: once
```

```yaml
# pipelines/dynamic_threat_intel.yml
name: dynamic_threat_intel
transformations:
  - id: map_fields
    type: field_name_mapping
    mapping: ${source.field_config}

  - id: block_known_bad
    type: add_condition
    conditions:
      - field: DestinationIp
        value: ${source.ip_blocklist}

  - include: ${source.enrichment_rules}
```

```bash
rsigma engine daemon -r rules/ -p pipelines/ --source sources.yml
rsigma engine daemon -r rules/ -p pipelines/ --source sources.d/   # loads all *.yml/*.yaml in directory
```

External source files decouple source configuration from pipeline logic, so pipelines stay reusable across environments. Source IDs must be unique across every `--source` file. The flag is repeatable, so multiple files can be combined (each with its own per-team or per-data-source ownership).

> **Removed in v0.19.0.** Declaring `sources:` inline in a pipeline file is no longer accepted (tracked in [#137](https://github.com/timescale/rsigma/issues/137)); the parser rejects such a pipeline with a hard error pointing at the migration tool. Migrate with `rsigma rule migrate-sources -p <dir-or-file> -o sources.yml` and load the result via `--source sources.yml`.

### Source types

| Type | Description |
|------|-------------|
| `file` | Read from a local file. Supports `refresh: watch` for automatic reload on change |
| `http` | Fetch from an HTTP endpoint. Supports `method`, `headers`, `timeout` |
| `command` | Run a local command and capture stdout |
| `nats` | Subscribe to a NATS subject for push-based updates (requires `daemon-nats` feature) |

### Data formats

| Format | Description |
|--------|-------------|
| `json` | Parsed with serde_json |
| `yaml` | Parsed with yaml_serde |
| `lines` | One value per line (produces a JSON array of strings) |
| `csv` | Comma-separated values |

### Extraction languages

After parsing the source data, an optional `extract` expression selects a subset:

```yaml
# jq (default) -- plain string is always jq
extract: ".indicators[].ip"

# JSONPath -- structured syntax
extract:
  type: jsonpath
  expr: "$.indicators[*].ip"

# CEL (Common Expression Language) -- structured syntax
extract:
  type: cel
  expr: "data.indicators.filter(i, i.severity > 7)"
```

| Language | Syntax | Library |
|----------|--------|---------|
| jq | Plain string or `{ type: jq, expr: "..." }` | jaq |
| JSONPath | `{ type: jsonpath, expr: "..." }` | jsonpath-rust |
| CEL | `{ type: cel, expr: "..." }` | cel-rust |

### Refresh policies

| Policy | Behavior |
|--------|----------|
| `once` | Fetch at startup only |
| `<duration>` (e.g. `300s`, `5m`) | Re-fetch on a fixed interval |
| `watch` | Watch the file for changes (file sources only) |
| `push` | Updated on each incoming NATS message (NATS sources only) |
| `on_demand` | Fetch at startup, then only when triggered via API or SIGHUP |

### Error policies

| Policy | Behavior |
|--------|----------|
| `use_cached` | Serve the last successfully fetched value on failure |
| `fail` | For required sources: block startup. For optional sources: log and use null |
| `use_default` | Fall back to the `default` value declared in the source config |

### Include directives

The `include` transformation type injects an entire block of transformations from a resolved source:

```yaml
transformations:
  - include: ${source.dynamic_transforms}
```

The source must resolve to a JSON array of transformation objects. Nested includes are rejected (max depth 1). Remote sources (HTTP/NATS) require `--allow-remote-include` for security.

### Startup behavior

- **Required sources** (`required: true`, the default): the daemon blocks until resolution succeeds. If `on_error: fail`, it exits on failure.
- **Optional sources** (`required: false`): if resolution fails at startup, the daemon starts with a null fallback and retries in the background.

### Caching

Resolved values are cached in memory (and optionally SQLite). The cache supports TTL-based expiration. The `use_cached` error policy serves stale data from the cache when a fresh fetch fails. Cache entries can be invalidated per-source via `DELETE /api/v1/sources/cache/{source_id}`.

## Enrichers

Post-evaluation enrichers run after `engine.evaluate()` produces a `ProcessResult` and before each result is serialized to a sink. They inject contextual data (asset info, IP reputation, identity, GeoIP, runbook URLs, ...) into `enrichments.<field>` on each detection or correlation.

Enrichers are configured in a YAML file passed via `--enrichers <path>` to `engine daemon`:

```bash
rsigma engine daemon -r rules/ --enrichers /etc/rsigma/enrichers.yml
```

The config is hot-reloaded on `SIGHUP`, on file-watcher changes, and on `POST /api/v1/reload`. A reload that fails validation logs the error and keeps the previous pipeline active; the daemon never silently degrades to "no enrichment" because of a typo.

### Config schema

```yaml
# Detections enriched at once, across batches. Defaults to 16 if omitted.
max_concurrent_enrichments: 16
# How long a timed-out or failed http, dns, or command request is remembered,
# so later detections with the same request fail fast. Defaults to 60s; 0s
# turns it off.
failure_cache_ttl: 60s

enrichers:
  - id: <unique-string>            # required, used as a Prometheus label
    kind: detection | correlation  # required, see "Kind and template namespaces"
    type: template | lookup | http | command | stix | mmdb | dns  # required; stix needs stix-enrich + --stix-store, mmdb needs mmdb-enrich, dns needs dns-enrich
    inject_field: <field-name>     # required, key under enrichments.<...>
    timeout: 5s                    # optional, humantime; default 5s
    on_error: skip | null | drop   # optional; default skip
    on_miss: skip | null | drop    # optional; lookup, http, stix, mmdb, dns; default on_error
    scope:                         # optional; see "Scope filtering"
      rules: [<rule-id-or-glob>, ...]
      tags:  [<tag-or-prefix.*>, ...]
      levels: [low, medium, high, critical, informational]
    # ... primitive-specific fields below ...
```

Keys that are unknown, or that do not apply to the entry's `type:`, are rejected at load with an error that names the key and lists the supported ones. The same holds for keys under `scope` and at the top level of the file. A key set to an empty value (`headers: {}`, `attack_technique: false`, `miss_status: []`, `mmap: false`) counts as absent. `default` counts whenever it is written, `default: null` included. Bespoke types registered with `register_builtin` receive unknown keys and validate them themselves.

### Misses and errors

A miss is a lookup that ran and found no data for its key: a `lookup` cache miss or an extract that matched nothing, a `stix` query with no objects or an extract that returned `null`, an `mmdb` address with no record or an empty projection, a `dns` NXDOMAIN or NODATA answer, and an `http` response whose status is listed in `miss_status`. An `http` result that is `null` after the optional `extract` is not a miss: it injects `default` when one is configured, and `null` otherwise. Everything else that stops an enricher is a failure. `template` and `command` have no misses.

- `default` is injected on a miss, and a miss it covers counts as a success. Writing `default: null` injects `null`.
- `on_miss: skip | null | drop` handles a miss when `default` is not set. It applies to `lookup`, `http`, `stix`, `mmdb`, and `dns`, and falls back to `on_error` when absent.
- `on_error` handles failures, and misses when neither `default` nor `on_miss` is set.

Setting `on_miss` together with `default` (including `default: null`) fails at load, because `default` always handles the miss. `default: null` and `on_miss: null` both inject `null`; the first reports `status="success"` and the second `status="miss"`. To fail closed on errors but keep detections whose lookup found nothing, set `on_error: drop` and `on_miss: skip`:

```yaml
- id: geo_src
  kind: detection
  type: mmdb
  inject_field: geo
  db_path: /var/lib/geoip/GeoLite2-City.mmdb
  key: "${detection.fields.SourceIp}"
  on_error: drop
  on_miss: skip
```

### Kind and template namespaces

Every enricher declares a `kind: detection | correlation`. The kind drives two checks:

1. **Config-load-time template validation.** A `kind: detection` enricher may only reference `${detection.*}` variables in its templated fields (`url`, `template`, `headers`, `body`, `command`, `env`, `extract`); a `kind: correlation` enricher may only reference `${correlation.*}`. Cross-namespace references are rejected at startup with a clear error pointing at the offending field. `${ENV_VAR}` is allowed in both namespaces, except in enrichers passed to the MCP server's `evaluate_events` tool, which refuses them so a caller cannot read the server's environment.
2. **Runtime body matching.** The pipeline skips enrichers whose declared kind does not match the current `EvaluationResult` body variant before invoking `enrich()`, so a detection-kind enricher pays no cost on correlation results and vice versa.

Detection variables (`${detection.*}`):

| Variable | Resolves to |
|---|---|
| `${detection.rule.title}` / `.id` / `.level` | Rule metadata from `RuleHeader` |
| `${detection.tags}` | Comma-joined `tags` |
| `${detection.fields.<name>}` | The matched value of `<name>` from `matched_fields`; when the rule did not match on `<name>`, the value of `<name>` in the event |
| `${detection.event.<dotted.path>}` | JSON path into the original event |

A matched field wins, even when its value is null or empty. Otherwise `<name>` is read from the event as a whole top-level key first, then as a dotted path, and renders empty when neither exists. The daemon retains each detection's event automatically while a loaded enricher reads `${detection.fields.*}` or `${detection.event.*}`, and strips it right after enrichment unless `--include-event`, capture, or the rule's `rsigma.include_event: "true"` asks for it. Webhook templates do not fall back and still need `--include-event` for event fields.

Correlation variables (`${correlation.*}`):

| Variable | Resolves to |
|---|---|
| `${correlation.rule.title}` / `.id` / `.level` | Rule metadata from `RuleHeader` |
| `${correlation.tags}` | Comma-joined `tags` |
| `${correlation.type}` | `event_count`, `temporal`, `value_sum`, ... |
| `${correlation.aggregated_value}` | The value that crossed the condition threshold |
| `${correlation.timespan_secs}` | Window size in seconds |
| `${correlation.group_key.<field>}` | Look up a group-by field by name |
| `${correlation.group_key}` | Joined `field=value,field=value` string |

For enrichers that conceptually apply to both kinds (identity lookups, runbook URLs, any tag-based enricher), declare two YAML entries. The plan below shows the YAML-anchor pattern for cutting duplication.

### Scope filtering

`scope` limits when an enricher fires within its declared `kind`:

- `scope.rules`: list of rule IDs (exact match) or rule-title globs (`Suspicious *`)
- `scope.tags`: tag-set intersection with prefix wildcards (`attack.*` matches `attack.t1059.001`)
- `scope.levels`: severity membership against `RuleHeader::level`
- No scope = fires for every result of the enricher's declared kind (use for cheap enrichers like `template`)

There is no `scope.kinds` axis: the top-level `kind` already gates which result variant the enricher sees. Axes are AND-ed; an empty axis is not a filter.

### `template`: pure string interpolation

Cheapest primitive. No I/O. Cannot fail past config-load-time template parse errors.

```yaml
- id: runbook_det
  kind: detection
  type: template
  inject_field: runbook_url
  template: "https://wiki.internal/runbooks/${detection.rule.id}"
```

### `lookup`: read from the dynamic-pipelines source cache

Reads a value from the dynamic-pipelines `SourceCache` by `source_id` and applies an `extract` expression (jq/JSONPath/CEL) with template-expanded variables to slice it. Zero-network-cost for anything already loaded as a dynamic source.

```yaml
- id: asset_context_corr
  kind: correlation
  type: lookup
  inject_field: asset_context
  source: asset_inventory          # id of a dynamic source configured on the daemon
  extract: '.assets[] | select(.hostname == "${correlation.group_key.HostName}")'
  extract_type: jq                 # jq | jsonpath | cel; defaults to jq
  default: "unknown"               # injected on cache miss / no extract match
  on_error: skip                   # applied to errors, and to misses when default is not configured
```

The decision matrix:

- **Cache hit + extract matches** → inject the extracted value
- **Cache hit + no extract match** → if `default` is configured, inject it; otherwise apply `on_miss`, or `on_error` when `on_miss` is absent
- **Cache miss** → if `default` is configured, inject it; otherwise apply `on_miss`, or `on_error` when `on_miss` is absent
- **Extract evaluation error** (invalid jq, type mismatch) → always applies `on_error`, even with `default` set

`lookup` requires at least one dynamic source to be configured on the daemon via `--source <file>`. The loader surfaces a clear error at startup if a `lookup` enricher is configured without a source cache. (Pipeline-embedded `sources:` blocks also populate the cache but are deprecated; see [Source declaration](#source-declaration).)

### `http`: per-result HTTP fetch with optional response cache

Per-result `reqwest` request with template-expanded URL, headers, and optional body. Parses the response as JSON, optionally sliced by an `extract` expression. The optional response cache is keyed on the exact `(method, url, body, headers)` with a configurable TTL; mandatory in practice for any rate-limited API.

```yaml
- id: hash_virustotal
  kind: detection
  type: http
  inject_field: file_reputation
  url: "https://www.virustotal.com/api/v3/files/${detection.fields.SHA256}"
  method: GET                      # default GET
  headers:
    x-apikey: "${VIRUSTOTAL_API_KEY}"
  cache_ttl: 1h                    # mandatory for the 4 req/min free tier
  extract: ".data.attributes.last_analysis_stats"
  extract_type: jq
  miss_status: [404]               # VirusTotal answers an unknown hash with 404
  default: null                    # injected for an unknown hash
  on_error: skip
  scope:
    tags: ["attack.execution", "attack.defense_evasion"]
```

Each enricher instance owns its own response cache: two enrichers hitting the same URL with different `Authorization` headers do not share entries.

Miss and error handling:

- A 2xx value, after the optional `extract`, that is not `null` is injected; a `null` value injects `default` when one is configured, and `null` otherwise.
- A status listed in `miss_status` (each entry in `300..=599`) injects `default` when one is configured, and is otherwise a miss handled by `on_miss` (logged at debug). The body is not read.
- An `extract` evaluation error applies `on_error`.
- Any other non-2xx status, a timeout, a transport error, a body over the cap, or invalid JSON applies `on_error`, even when `default` is set.

Both 2xx bodies and `miss_status` responses are cached for `cache_ttl`, and `default` is applied again on each hit.

### `command`: per-result local-process execution

Per-result `tokio::process::Command` invocation with template-expanded argv and environment. Stdout is captured (capped at 10 MB) and parsed as JSON or as a raw string. Non-zero exit codes map to `EnrichErrorKind::Fetch` with a snippet of stderr attached to the error message.

```yaml
- id: ip_reputation
  kind: detection
  type: command
  inject_field: ip_reputation
  command:
    - "/usr/local/bin/check-ip-rep"
  env:
    SOURCE_IP: "${detection.fields.SourceIp}"
    REP_LOCAL_DB: "/var/lib/iprep.db"
  output: json                     # json (default) | raw
  timeout: 3s
  on_error: skip
```

### YAML-anchor pattern for kind-agnostic enrichers

Some enrichers conceptually apply to both kinds (identity lookups, runbook URLs, any tag-based enricher). Declare two entries with the same `type` and `inject_field` but different `kind` and template namespaces; YAML anchors cut the duplication where the loader allows them, but the safest portable form is two explicit entries:

```yaml
enrichers:
  - id: runbook_det
    kind: detection
    type: template
    inject_field: runbook_url
    template: "https://wiki.internal/runbooks/${detection.rule.id}"

  - id: runbook_corr
    kind: correlation
    type: template
    inject_field: runbook_url
    template: "https://wiki.internal/runbooks/${correlation.rule.id}"
```

### Output shape

The pipeline writes into `RuleHeader::enrichments` lazily, so detections and correlations that no enricher touched still serialize without an empty `enrichments` object. A typical NDJSON line looks like:

```json
{"rule_title":"Suspicious PowerShell encoded command","rule_id":"rule-pwsh-enc","level":"high","tags":["attack.t1059.001"],"matched_selections":["selection"],"matched_fields":[{"field":"CommandLine","value":"powershell -enc ..."}],"enrichments":{"asset_info":{"hostname":"dc01","owner":"IT-Ops"},"runbook_url":"https://wiki.internal/runbooks/rule-pwsh-enc"}}
```

### Composing enrichers (recipe catalog)

Operators rarely need new Rust code. Every recipe below composes one of the seven primitives against a dynamic-pipelines source, a local database, or a remote API. Field names like `${detection.fields.SourceIp}` are illustrative; substitute the names your pipeline actually produces.

#### `enrich_ip_employee`: identity lookup by source IP

```yaml
# sources.yml -- loaded via `rsigma engine daemon --source sources.yml`
sources:
  - id: employee_directory
    type: file
    path: /etc/rsigma/employees.json
    format: json
    extract:
      expr: 'with_entries(.value |= {user: .user, team: .team})'
      type: jq
```

```yaml
# enrichers.yml -- loaded via `--enrichers enrichers.yml`
enrichers:
  - id: enrich_ip_employee
    kind: detection
    type: lookup
    inject_field: employee
    source: employee_directory
    extract: '."${detection.fields.SourceIp}"'
    extract_type: jq
    default: "unknown"
    scope:
      levels: [high, critical]
```

Expected `enrichments.employee` shape: `{"user": "alice", "team": "Platform"}` or `"unknown"` on miss.

#### `enrich_username_employee`: identity lookup by username

Same source as above, key by username instead:

```yaml
- id: enrich_username_employee
  kind: detection
  type: lookup
  inject_field: employee
  source: employee_directory_by_user
  extract: '."${detection.fields.User}"'
  extract_type: jq
  default: null
```

#### `enrich_ip_geoip`: country/city/ASN by IP

Use `mmdb` with a local GeoLite2 or GeoIP2 database. The lookup stays local, and the database is reloaded when the file changes:

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_geoip
    kind: detection
    type: mmdb
    inject_field: geoip
    db_path: /var/lib/geoip/GeoLite2-City.mmdb
    key: "${detection.fields.SourceIp}"
    fields:
      country: country.iso_code
      region: subdivisions.0.iso_code
      city: city.names.en
    default: { country: "unknown" }
```

The database is read into memory once per file, however many entries name it. With the `mmdb-mmap` feature (included in the prebuilt binaries and the Docker image), `mmap: true` memory-maps the file instead, which drops a 93 MB database's idle cost from about 95 MB of resident memory to about 3 MB and shares its pages with other processes; the file must then be replaced by renaming a new file over it, because writing to it in place can crash the daemon with `SIGBUS`. Entries that name one file must agree on `mmap`. Each entry repeats the key render and tree lookup, so one entry with several fields is cheaper than several entries on the same file.

If the GeoIP data is already exported as JSON, use `lookup` against a dynamic source instead:

```yaml
# sources.yml
sources:
  - id: geoip_db
    type: file
    path: /var/lib/geoip/cidr-to-country.json
    format: json
    refresh: 24h
```

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_geoip
    kind: detection
    type: lookup
    inject_field: geoip
    source: geoip_db
    extract: '.[] | select(.cidr | test("${detection.fields.SourceIp}"))'
    extract_type: jq
    default: { country: "unknown" }
```

For a hosted GeoIP API, use `http` with a `cache_ttl`. Send the key in a header, because `${ENV_VAR}` values in `url` are inserted verbatim and a failed request logs the full URL. The `extract` injects the same shape as the `mmdb` recipe. It yields `null` for private and reserved addresses that the provider answers with a no-record body, and `default` injects `{country: "unknown"}` for them:

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_geoip
    kind: detection
    type: http
    inject_field: geoip
    url: "https://geoip.example.com/v1/${detection.fields.SourceIp}"
    headers:
      Authorization: "Bearer ${GEOIP_API_KEY}"
    cache_ttl: 24h
    extract: 'select(.country_code) | {country: .country_code, region: .region_code, city: .city}'
    extract_type: jq
    default: { country: "unknown" }
    on_error: skip
```

Adapt `url`, `headers`, and the response paths in `extract` to the provider. If the provider answers an unknown address with a status such as 404, add it to `miss_status`. See [Enrichers: recipes](https://rsigma.io/guide/enrichers/#composing-enrichers-recipes) for the details.

#### `enrich_ip_rdns`: reverse DNS for an IP

Use `dns` with `record_type: PTR` to resolve an event-supplied IP address to a hostname. `extract: ".[0]"` keeps the first answer, and `default` covers addresses with no PTR record:

```yaml
# enrichers.yml
enrichers:
  - id: enrich_ip_rdns
    kind: detection
    type: dns
    record_type: PTR
    key: "${detection.fields.SourceIp}"
    inject_field: src_hostname
    extract: ".[0]"
    default: "unknown"
```

Forward lookups take `record_type: A`, `AAAA`, or `IP` (both), and `key` then holds a hostname such as `${detection.fields.DestinationHostname}`. See [Enrichers: `dns`](https://rsigma.io/guide/enrichers/#dns-dns-lookup) for the record types and cache behavior.

#### `enrich_hash_virustotal`: hash reputation with cache

`cache_ttl` is mandatory for the 4 req/min free tier and a major win for duplicate-detection bursts on any tier:

```yaml
- id: enrich_hash_virustotal
  kind: detection
  type: http
  inject_field: file_reputation
  url: "https://www.virustotal.com/api/v3/files/${detection.fields.SHA256}"
  headers:
    x-apikey: "${VIRUSTOTAL_API_KEY}"
  cache_ttl: 1h
  extract: ".data.attributes.last_analysis_stats"
  extract_type: jq
  miss_status: [404]
  default: null
  on_error: skip
  scope:
    tags: ["attack.execution"]
```

Expected `enrichments.file_reputation` shape: the `last_analysis_stats` object, or `null` when VirusTotal has no report for the hash (HTTP 404, cached for `cache_ttl`). A `null` rather than a placeholder string keeps the field an object wherever it has a value, so a sink with a typed schema does not reject either form.

#### `enrich_cve_kev`: known-exploited-vulnerability flag

Pulls the CISA KEV catalog as a dynamic-pipelines source, then flags CVEs that appear in it:

```yaml
# sources.yml
sources:
  - id: kev_catalog
    type: http
    url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
    format: json
    refresh: 1h
```

```yaml
# enrichers.yml
enrichers:
  - id: enrich_cve_kev
    kind: detection
    type: lookup
    inject_field: kev
    source: kev_catalog
    extract: '.vulnerabilities[] | select(.cveID == "${detection.fields.CveId}")'
    extract_type: jq
    default: null
```

#### `enrich_url_runbook`: synthesized runbook URL

Pure string interpolation, no I/O. Use this any time a downstream consumer (Slack, PagerDuty, RSoar) needs a per-detection link:

```yaml
- id: enrich_url_runbook
  kind: detection
  type: template
  inject_field: runbook_url
  template: "https://wiki.internal/runbooks/${detection.rule.id}"
```

#### When to pick which primitive

- Prefer `mmdb` for GeoIP, ASN, and proxy data that ships as a MaxMind DB file.
- Prefer `dns` for PTR, A, AAAA, MX, TXT, and the other DNS record types that a resolver can answer directly.
- Prefer `lookup` if the data is bounded and refreshes infrequently (employee directory, KEV catalog, a JSON GeoIP dump).
- Prefer `http` only when the data is genuinely per-result or too large to cache. Always set `cache_ttl` for rate-limited APIs.
- Prefer `command` only when no other primitive will do (a binary parser, a vendored CLI tool, anything that already exists as a script).
- Never use `template` for anything that could be a YAML literal.

### Bespoke (Rust-coded) enrichers

The seven primitives cover almost every use case via composition. A bespoke Rust-coded enricher is justified only when at least one of these holds:

1. **It bundles non-trivial data** (e.g. a dataset committed to the repo and `include_bytes!`-ed at compile time). Recipes can't express vendored data.
2. **It needs a parser the YAML primitives don't expose** (e.g. a proprietary binary format such as a PCAP-derived flow table, the STIX 2.1 graph with parent/child resolution). Adding the parser as a generic source might cost more than just shipping the enricher.
3. **It provides a stable named contract**: downstream consumers reference a specific `enrichments.<field>` shape directly. A recipe-driven approach lets every operator choose their own `inject_field`, which is fine for ad-hoc enrichment but bad for a contract that crosses team or organisational boundaries.
4. **It implements a non-obvious algorithm** (e.g. coalescing per-result hash lookups into one batched-GET request). This is implementable as a recipe but the implementation is fragile.

Otherwise, ship a recipe and only promote when one of the criteria above bites.

#### `register_builtin(name, factory)`

External crates register a bespoke enricher type via:

```rust
use rsigma_runtime::{Enricher, register_builtin};

register_builtin(
    "enrich_my_thing",
    std::sync::Arc::new(|raw_config: &serde_json::Value| -> Result<Box<dyn Enricher>, String> {
        let cfg: MyConfig = serde_json::from_value(raw_config.clone()).map_err(|e| e.to_string())?;
        Ok(Box::new(MyEnricher::new(cfg)))
    }),
).unwrap();
```

Reserved names (`template`, `lookup`, `http`, `command`, `stix`, `mmdb`, `dns`) are rejected at registration time; duplicate registrations of the same name are rejected to keep the global registry append-only. Bespoke types follow the same `kind` / `scope` / template rules as the seven primitives; promotion does not change the YAML shape, only the `type:` value.

### Logging

A miss without `default` logs at debug level (`Enricher found no data`). A miss covered by `default` is a success and is not logged. Every other failure logs a warning at most once per 10 seconds per enricher id, and each warning carries a `suppressed` field with the number of that enricher's failures since the previous warning that were not logged. When the enrichers are reloaded, failures not yet reported are logged once per enricher id.

### Metrics

The enrichment pipeline reports seventeen Prometheus metrics:

| Metric | Labels | Description |
|---|---|---|
| `rsigma_enrichment_total` | `enricher_id`, `kind`, `status` | Per-call outcome counter; `status` is `success`/`skip`/`error`/`timeout`/`miss`/`drop`/`skipped`/`shed`. A miss that is skipped or injected as `null` reports `miss`; `skipped` is a call an open circuit breaker did not make, and `shed` one that got no free slot in time |
| `rsigma_enrichment_duration_seconds` | `enricher_id`, `kind` | Per-enricher latency histogram |
| `rsigma_enrichment_queue_depth` | none | Pending enrichment calls (sum across both kinds) |
| `rsigma_enrichment_short_circuits_total` | `enricher_id` | Enricher calls not made because the same request was in flight, recently failed, or the circuit breaker was open |
| `rsigma_enrichment_circuit_open` | `enricher_id` | `1` while the enricher's circuit breaker is open and skipping its calls, `0` when closed |
| `rsigma_enrichment_circuit_opens_total` | `enricher_id` | Times the enricher's circuit breaker opened, including a failed probe |
| `rsigma_enrichment_shed_total` | `enricher_id` | Detections delivered without the enricher because no call slot or sink enrichment slot came free within the queue timeout |
| `rsigma_enrichment_http_cache_hits_total` | `enricher_id` | HTTP enricher response-cache hits |
| `rsigma_enrichment_http_cache_misses_total` | `enricher_id` | HTTP enricher response-cache misses |
| `rsigma_enrichment_http_cache_expirations_total` | `enricher_id` | HTTP enricher response-cache entries evicted on expiry |
| `rsigma_enrichment_mmdb_hits_total` | `enricher_id` | MMDB lookups that found a record and a non-empty projection |
| `rsigma_enrichment_mmdb_misses_total` | `enricher_id` | MMDB lookups with no record or an empty projection, including misses where `default` was injected |
| `rsigma_enrichment_mmdb_reloads_total` | `database`, `result` (`success`, `failure`) | MMDB reload attempts that reopened a changed file, or failed and kept the old reader |
| `rsigma_enrichment_mmdb_build_epoch_seconds` | `database` | Build epoch of the loaded MMDB database; alert on `time() - rsigma_enrichment_mmdb_build_epoch_seconds` |
| `rsigma_enrichment_dns_cache_hits_total` | `enricher_id` | DNS queries answered from the response cache, including cached negative answers |
| `rsigma_enrichment_dns_cache_misses_total` | `enricher_id` | DNS queries that went to a nameserver, including every query when caching is disabled |
| `rsigma_enrichment_dns_queries_total` | `enricher_id`, `result` (`answer`, `no_records`, `error`) | Upstream DNS query results; `error` covers SERVFAIL, refused, I/O, and the resolver's own timeout |

The `kind` label is carried even though `enricher_id` typically already encodes it (`asset_lookup_det` vs `asset_lookup_corr`), so dashboards can compute `sum by (kind)` without depending on a naming convention. Every label combination, including the MMDB hit and miss `enricher_id` rows, both MMDB reload `result` values, and all three DNS `result` values, is pre-registered at startup, so all seventeen families render at zero on the first `/metrics` scrape, before any event has fired. Filtered (kind- or scope-mismatched) calls do not increment any counters.

## Environment Variables

| Variable | Scope | Behavior |
|----------|-------|----------|
| `NO_COLOR` | `lint` only | When set, disables color output regardless of `--color` setting |
| `RUST_LOG` | `daemon` only | Log level filter (e.g. `info`, `debug`, `rsigma=debug`). Default: `info` |
| `NATS_CREDS` | `daemon` | NATS credentials file path (alternative to `--nats-creds`) |
| `NATS_TOKEN` | `daemon` | NATS authentication token (alternative to `--nats-token`) |
| `NATS_USER` | `daemon` | NATS username (alternative to `--nats-user`) |
| `NATS_PASSWORD` | `daemon` | NATS password (alternative to `--nats-password`) |
| `NATS_NKEY` | `daemon` | NATS NKey seed (alternative to `--nats-nkey`) |
| `RSIGMA_CONSUMER_GROUP` | `daemon` | Consumer group name (alternative to `--consumer-group`) |

## Feature Flags

| Flag | Default | Description |
|------|---------|-------------|
| `daemon` | **on** | Enables the `engine daemon` subcommand (tokio, axum, prometheus, notify, rusqlite) (implies `ocsf`) |
| `ocsf` | **on** (via `daemon`) | Enables `--finding-format ocsf` on `engine eval` and `rule backtest` |
| `mcp` | off | Enables `mcp serve`, the Model Context Protocol server |
| `daemon-nats` | off | Enables NATS JetStream input/output, authentication, replay, and consumer groups (implies `daemon`) |
| `daemon-otlp` | off | Enables OTLP log ingestion via HTTP (protobuf/JSON) and gRPC on `/v1/logs`, and the OTLP output sink (implies `daemon`) |
| `daemon-tls` | off | Enables TLS termination and optional mTLS on the daemon API listener (implies `daemon`) |
| `logfmt` | off | Enables `logfmt` input format in `daemon` and `eval` |
| `cef` | off | Enables CEF (ArcSight) input format in `daemon` and `eval` |
| `evtx` | off | Enables EVTX (Windows Event Log) input format |
| `daachorse-index` | off | Enables the `--cross-rule-ac` flag and links in [daachorse](https://crates.io/crates/daachorse) for cross-rule Aho-Corasick pre-filtering of large substring-heavy rule sets |
| `hunt-postgres` | off | Enables `hunt run --emit events` against PostgreSQL (`--emit sql` works without it) |
| `taxii-sync` | off | Enables `taxii sync` and `taxii store` |
| `stix-draft` | off | Enables `rule draft --from-stix` |
| `stix-enrich` | off | Enables `engine daemon --stix-store` and `type: stix` enrichers (implies `daemon`) |
| `stix-source` | off | Enables `type: taxii` sources and `format: stix` on file and HTTP sources (implies `daemon`) |
| `mmdb-enrich` | off | Enables `type: mmdb` enrichers (implies `daemon`) |
| `mmdb-mmap` | off | Enables `mmap: true` on `type: mmdb` enrichers (implies `mmdb-enrich`) |
| `dns-enrich` | off | Enables `type: dns` enrichers (implies `daemon`) |

`rsigma --features` prints the features a binary was built with. See the [feature flags reference](https://rsigma.io/reference/feature-flags/) for what each one pulls in.

```bash
# Build with all features
cargo build --release --all-features

# Build without daemon (parser, eval, convert, lint only)
cargo build --release --no-default-features
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success. For `eval`: events processed (detections may or may not have fired, unless `--fail-on-detection` is set). For `lint`: no findings at the configured `--fail-level`. For `validate`: all rules parsed and compiled. |
| `1` | Findings. For `eval --fail-on-detection`: at least one detection or correlation fired. For `lint`: at least one finding at or above `--fail-level` severity. |
| `2` | Rule error. A Sigma rule could not be parsed, compiled, or converted. |
| `3` | Configuration error. A pipeline file could not be loaded, a CLI argument was invalid, or the tool was otherwise misconfigured. |

### CI/CD flags

Use `--fail-on-detection` with `eval` to fail a CI pipeline when a detection rule matches:

```bash
rsigma engine eval -r rules/ --fail-on-detection -e @test-events.ndjson
echo $?  # 0 = no detections, 1 = detections fired, 2 = rule error, 3 = config error
```

Use `--fail-level` with `lint` to control the minimum severity that triggers a non-zero exit:

```bash
rsigma rule lint rules/ --fail-level warning   # exit 1 on warnings or errors
rsigma rule lint rules/ --fail-level info      # exit 1 on any finding
rsigma rule lint rules/                        # default: exit 1 only on errors
```

## Library

The crate also builds an `rsigma` library next to the `rsigma` binary. `rsigma::run()` is the whole CLI as a function returning `ExitCode`, and behind the `daemon` feature `rsigma::embed` runs `engine daemon` inside the host process:

```rust,no_run
use std::time::Duration;
use rsigma::embed::{EmbedOptions, EmbeddedEvent, start};

let mut daemon = start(
    vec!["--rules".to_string(), "rules/".to_string()],
    EmbedOptions::default(),
)
.unwrap();
daemon
    .push_blocking(EmbeddedEvent {
        data: br#"{"EventID":4625}"#.to_vec(),
        event_id: None,
    })
    .unwrap();
let _ = daemon.recv_result_timeout(Duration::from_secs(2));
daemon.stop(Duration::from_secs(10)).unwrap();
```

`start` takes `engine daemon` flags without the subcommand words, adds the in-process `embedded://` input (unless `--input` is given) and output, and returns a `DaemonHandle` once the rules are loaded. Errors are a `DaemonExit` with the CLI exit code and message instead of a process exit. The HTTP API opens only with `--api-addr`. The egress policy, the TLS key-exchange policy, and the detection thread pool size are process-wide, so a second daemon in the same process must use the same values. The Python bindings' `rsigma.Daemon` wraps this API. See [Embedding](https://rsigma.io/library/embedding/).

## License

MIT License.

[rsigma workspace]: https://github.com/timescale/rsigma
