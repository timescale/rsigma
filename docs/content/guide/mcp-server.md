---
description: "Give AI agents like Cursor and Claude Code structured Sigma tools with the RSigma MCP server: parse, lint, evaluate, convert, and tune rules as typed calls."
---

# MCP Server

{{ added "0.16.0" }}

`rsigma mcp serve` runs a [Model Context Protocol](https://modelcontextprotocol.io) server that gives any MCP-aware agent (Cursor, Claude Code, and others) a structured tool surface over the RSigma Sigma toolchain. Instead of shelling out to the CLI and scraping text, an agent calls typed tools and gets back machine-readable JSON: ASTs, lint findings with spans and fix availability, evaluation matches, backend queries, reverse-converted drafts, and field inventories.

The server is gated behind the opt-in `mcp` Cargo feature. Build from source with `--features mcp`; the prebuilt binaries and Docker image (built with `--all-features`) include it.

## Why an MCP server

A detection engineer working with an agent wants a grounded write-lint-evaluate loop: the agent drafts a rule, the linter tells it exactly what is wrong (with the spec rule id and whether a safe fix exists), it evaluates the rule against sample events to confirm it fires, and it converts the rule to the target backend. Every step returns structured data the agent can reason over.

## Transport

The server speaks JSON-RPC over **stdio**: stdin and stdout are the transport, so the server keeps stdout clean and sends any diagnostics to stderr. You normally run it under an MCP client, not interactively.

```bash {sandbox="Speaks MCP over stdin and stdout to an AI client"}
rsigma mcp serve --rules-dir /path/to/rules
```

`--rules-dir` sets a root so an agent can pass `path` arguments relative to a rules tree, and confines every path argument to it: absolute paths, `../`, and symlinks that leave the root are refused, and so are directory inputs that contain symlinks. Set it whenever the agent processes untrusted content; without it, tools can read any file the server's OS user can read. Without a root, stdio prints a startup warning, `fix_rules` cannot write, and `--http` refuses to start unless `--allow-unconfined-paths` is set. {{ added "0.25.0" }} Without a root, a directory input is walked like any rules directory: each real file loads once, and links that resolve outside it are skipped unless the server runs with the global `--follow-external-links`. {{ added "0.29.0" }} See [Security Hardening](../reference/security.md#mcp-server-tool-surface). `--lint-config` points the `lint_rules` tool at a `.rsigma-lint.yml` (disabled rules, severity overrides, extra tag namespaces). Its `pipelines:` list turns on the `unresolved_placeholder` check. {{ added "0.29.0" }} Relative pipeline paths resolve against the working directory, and with `--rules-dir` each file must lie inside it; without a root, a lint config from a project file (`mcp.lint_config` in `./rsigma.yaml` or `.rsigmarc`) may only name pipeline files inside that project. A file outside gets `lint config pipeline '<spec>' is outside the allowed root` whether it exists or not. Each pipeline file must be a regular file of at most 1 MiB. {{ added "0.29.0" }}

## Client setup

### Cursor

Add an entry to your `mcp.json` (project `.cursor/mcp.json` or the global one):

```json
{
  "mcpServers": {
    "rsigma": {
      "command": "rsigma",
      "args": ["mcp", "serve", "--rules-dir", "/path/to/rules"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add rsigma -- rsigma mcp serve --rules-dir /path/to/rules
```

Either way the client launches `rsigma mcp serve` as a subprocess and talks to it over stdio.

## Tool reference

Seventeen Engineer-cycle tools always register. When `--daemon-url` (or `mcp.daemon_url`) points at a running daemon, seven Operate-cycle read tools join `tools/list`; `--allow-operate-writes` adds the three mutating tools. Content-bearing Engineer tools accept **either** inline content (`yaml`, `condition`, `events`, `query`), a file `path`, or, for the rule-loading tools, a named `ruleset` from the server's configuration, never more than one. Path arguments resolve against `--rules-dir` when relative (and `tune_rules` and `test_exemplars` path inputs stay confined to that root when it is set). {{ added "0.28.0" }} A `ruleset` input resolves through the server's `rsigma.yaml`; every source, overlay file or directory, and pipeline file must stay inside `--rules-dir` when one is set, and builtin pipeline names are allowed. Outputs are JSON with an `ok` flag plus tool-specific fields. Content errors (a rule that fails to parse, a backend that cannot represent a rule, or a daemon that returns non-2xx) come back inside a successful response as `{ "ok": false, ... }` so the agent can read and act on them; only malformed requests return MCP errors.

| Tool | Input | Output |
|------|-------|--------|
| `parse_rule` | `yaml` or `path` | AST as JSON, plus rule/correlation/filter counts, `parse_errors`, and `parse_warnings`. `ok` is false only when a document fails to parse; an ignored invalid value such as `status: draft` is reported in `parse_warnings` instead. {{ added "0.25.0" }} `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `parse_condition` | `condition` | The parsed condition expression tree. |
| `lint_rules` | `yaml` or file/dir `path` | Findings per file: lint rule id, severity, message, 1-indexed line, `fixable`, and the fix title. With a lint config that sets `pipelines:`, the findings include `unresolved_placeholder`. {{ added "0.29.0" }} `yaml` and `path` also take an [IR document](ir-documents.md); its findings name the entry, such as `/rules/0`. {{ added "0.30.0" }} |
| `validate_rules` | rules (`yaml`, file/dir `path`, or `ruleset`), `pipelines`, `resolve_sources`, `fail_level` | Parse + compile + correlation-reference results, with per-rule compile errors and separate `parse_errors` and `parse_warnings`. `fail_level` is `error` (default) or `warning`; at `warning`, a parse warning also sets `ok` to false. {{ added "0.25.0" }} The `ruleset` input resolves a named curation and uses its pipelines when `pipelines` is empty. {{ added "0.28.0" }} `summary.runtime_placeholders` counts the rules that fill `expand` placeholders from event fields at match time, and `runtime_placeholders` lists each with its `title`, `id`, and `placeholders`. Filter rules are merged into the rules they target before the pipelines run. {{ added "0.29.0" }} `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `evaluate_events` | rules (`yaml`, `path`, `ruleset`, or `rulesets`), events (`events` array or `events_path` NDJSON), `pipelines`, `match_detail`, `emit_detections`, `enrichers`/`enrichers_path` | Matches with `event_index`, a summary of detection/correlation counts, and, with `rulesets`, a per-ruleset `matches` summary. With `enrichers` the matches are run through an enrichment pipeline first. Rules referenced only by correlations without `generate: true`, detections and correlations alike, produce no matches unless `emit_detections` is `true`. {{ added "0.24.0" }} The `ruleset` input resolves a named curation and uses its pipelines when `pipelines` is empty. `rulesets` evaluates several curations side by side and stamps each result with its ruleset name. {{ added "0.28.0" }} Results fired at the end of input, such as an absence correlation that reached its deadline, carry `event_index: null`. `warnings` has one `{ rule_title, rule_id, warning }` entry per rule that fills `expand` placeholders from event fields at match time. `events_path` lines are read as [`engine eval` reads them](../reference/modifiers.md#numbers); inline `events` arrive already parsed by the MCP transport. {{ added "0.29.0" }} `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `lower_rules` | rules (`yaml`, `path`, or `ruleset`), optional `pipelines` (builtin names or confined paths), `skip_unsupported` | The same document as [`rule lower`](../cli/rule/lower.md): `ok: true`, `document` (the IR document as a JSON object), and `skipped` entries (`kind` is `parse`, `rule`, or `correlation`, plus `title` and `message`). Without `skip_unsupported`, a rule that fails to parse or lower comes back as `{ "ok": false, "errors": [...] }` with entries of the same shape, and a broken ruleset comes back the same way with `kind: "ruleset"`. A `ruleset` brings its own pipelines unless `pipelines` is set. {{ added "0.30.0" }} |
| `convert_rules` | rules (`yaml`, `path`, or `ruleset`), `target`, `format`, `pipelines`, `options`, `skip_unsupported` | Backend queries per rule, plus errors and warnings. Native targets (`postgres`/`lynxdb`/`fibratus`) convert in-process; with `--allow-sigma-cli`, any other target is delegated to an installed [sigma-cli](../reference/backends/sigma-cli.md) and the result carries `engine: "sigma-cli"`, a per-line `queries` split, the verbatim `raw` output (authoritative for multi-line formats), and sigma-cli's diagnostics as `warnings`. A `ruleset` input ignores the ruleset's pipelines. {{ added "0.28.0" }} A rule converted natively or delegated with `expand` placeholders no pipeline resolves is an error that names them; delegated, without `pipelines`, sigma-cli does not run unless `skip_unsupported` drops those rules. Delegated rules that use `fieldref` get a `rule_warnings` entry. {{ added "0.29.0" }} `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `reverse_convert` | `query`, optional `dialect` (`lucene`), plus metadata the query cannot carry (`title`, `id`, `level`, `status`, `logsource_product`/`category`/`service`). At least one logsource key is required. | Draft Sigma YAML (or `{ "ok": false, ... }` for constructs with no Sigma equivalent or a missing logsource). Same surface as [`rsigma rule reverse`](../cli/rule/reverse.md). {{ added "0.24.0" }} A query longer than 64 KiB, nested more than 64 levels deep, or with a field name longer than 256 bytes also returns `{ "ok": false, ... }`. {{ added "0.29.0" }} |
| `list_backends` | (none) | Conversion targets with their formats and correlation methods; with `--allow-sigma-cli`, installed sigma-cli targets are appended with `engine: "sigma-cli"`. |
| `list_fields` | rules (`yaml`, `path`, or `ruleset`), `pipelines`, `include_filters` | Each referenced field with the rules and source kinds that use it. The `ruleset` input uses its pipelines when `pipelines` is empty. {{ added "0.28.0" }} `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `resolve_pipeline` | `pipeline` (builtin name or path), `resolve_sources` | Pipeline name, priority, transformation count, dynamic sources. |
| `list_builtin_pipelines` | (none) | The builtin pipelines (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`). |
| `fix_rules` | `yaml` or file `path`, `lint_rules`, `write` | Applies safe auto-fixes; returns the fixed YAML and applied/failed/skipped-unsafe counts. `write: true` (path only, and only with `--rules-dir`) persists to disk. An [IR document](ir-documents.md) comes back as canonical JSON with the safe fixes applied to its rules. {{ added "0.30.0" }} |
| `format_rules` | `yaml` or file `path`, `write` | Rewrites Sigma YAML into the canonical layout and returns the formatted YAML and whether it changed. The semantic guard refuses rewrites that would change meaning, and non-Sigma documents come back as `skipped`. `write: true` (path only, and only with `--rules-dir`) persists to disk. {{ added "0.27.0" }} An [IR document](ir-documents.md) comes back as canonical JSON. {{ added "0.30.0" }} |
| `author_ads` | `yaml` or file/dir `path` | Per rule: the current ADS sections, the required sections missing under the active config, and a `rsigma.ads.*` scaffold to complete. `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `tune_rules` | rules (`yaml` or confined file/dir `path`), target `rule`, inline `false_positives` and `true_positives`, optional `pipelines` and tuning bounds | A verified `TuneReport` containing filter YAML, field rationale, clusters, FP coverage, warnings, and before/after counts. `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `test_exemplars` | rules (`yaml`, confined file/dir `path`, or `ruleset`), optional `pipelines` | The shared exemplar report: per-entry expect/actual/pass plus rules with no exemplars. A `ruleset` input replays exemplars added by overlays. {{ added "0.22.0" }} {{ added "0.28.0" }} `yaml` and `path` also take an [IR document](ir-documents.md). {{ added "0.30.0" }} |
| `list_incidents` | optional `min_level`, `limit` | Open incidents from `GET /api/v1/incidents`. Registers when a daemon URL is set. {{ added "0.22.0" }} |
| `get_incident` | `id` | One open incident from `GET /api/v1/incidents/{id}`. 404 and grouping-disabled 503 come back as content errors. {{ added "0.22.0" }} |
| `get_incident_bundle` | `id`, optional `format` (`json` or `markdown`) | Evidence bundle from `GET /api/v1/incidents/{id}/bundle`. {{ added "0.22.0" }} |
| `list_risk_entities` | (none) | Open risk entities from `GET /api/v1/risk`. Empty responses include a note so a disabled accumulator is not mistaken for a clean estate. {{ added "0.22.0" }} |
| `get_rule_quality` | optional `rule_id` | Per-rule quality view from `GET /api/v1/dispositions`. {{ added "0.22.0" }} |
| `list_silences` | (none) | Operator silences from `GET /api/v1/silences`, with `origin` and `state`. {{ added "0.22.0" }} |
| `list_maintenance_windows` | (none) | Correlation maintenance windows from `GET /api/v1/maintenance`, each with its `origin` (`static` or `api`), rules, group-key fields, time bounds, and schedule. {{ added "0.30.0" }} |
| `create_silence` | `matchers`, exactly one of `ends_at` or `duration`, optional `id`/`starts_at`/`comment`/`created_by`/`tenant` | Write-gated. Creates a TTL-bounded silence; a retried client `id` returns the existing entry. {{ added "0.22.0" }} |
| `create_maintenance_window` | `ends_at`, at least one of `rules` or `group`, optional `id`/`starts_at`/`schedule` (`cron`, `duration`, `timezone`)/`comment`/`created_by`/`tenant` | Write-gated. Creates an API maintenance window through `POST /api/v1/maintenance` and returns its `id`. A duplicate `id` comes back as `{ "ok": false }` with the daemon's `409`. {{ added "0.30.0" }} |
| `post_disposition` | `verdict` plus `fingerprint` or `incident_id`, optional `rule_id`/`scope`/`timestamp`/`analyst`/`note`/`tenant` | Write-gated. Returns the ingest summary; a redelivered identity is `duplicate`, not an error. {{ added "0.22.0" }} |

## Operate cycle

{{ added "0.22.0" }}

The operate tools are thin wrappers over the daemon control-plane API. They register only when the MCP server is pointed at a daemon, and the three mutating tools take a second explicit gate. An agent discovers what it is allowed to do from `tools/list`.

```bash {sandbox="Speaks MCP over stdin and stdout to an AI client"}
# Read-only triage against a loopback daemon
rsigma mcp serve --rules-dir /path/to/rules --daemon-url http://127.0.0.1:9090

# Same, plus silences, maintenance windows, and dispositions
rsigma mcp serve --rules-dir /path/to/rules \
  --daemon-url http://127.0.0.1:9090 \
  --allow-operate-writes
```

Three registration tiers:

| Configuration | Tools in `tools/list` |
|---------------|----------------------|
| No daemon URL | The 17 Engineer-cycle tools. |
| `--daemon-url` set | Those 17 plus the seven read tools. |
| `--daemon-url` and `--allow-operate-writes` | Those 24 plus `create_silence`, `create_maintenance_window`, and `post_disposition`. |

`--allow-operate-writes` mirrors `--allow-sigma-cli`: default off, flag beats config (`mcp.allow_operate_writes`). A daemon running API authentication needs `--daemon-token` (or `RSIGMA_MCP_DAEMON_TOKEN`); the token is flag/env-only. The read tools need only `incidents:read`, `incident-bundles:read`, `risk:read`, `dispositions:read`, and `silences:read`, plus `maintenance:read`, so give a read-only bridge a custom role with exactly those rather than the built-in `reader` (`*:read`), which also reads metrics, status, rules, the audit log, the tap, and the detection stream. The read tools gained `maintenance:read` with the maintenance window tools. {{ added "0.30.0" }} The write tools add `silences:write` and `dispositions:write` (and `capture:write` when capture is enabled). {{ added "0.29.0" }} `create_maintenance_window` adds `maintenance:write`, which can mute correlation rules for the window's span; leave it out of a role that does not need it. {{ added "0.30.0" }} 401/403 come back as `{ "ok": false }` with a hint naming the flag, the required permission, and the minimal read set.

```yaml
daemon:
  api:
    auth:
      roles:
        mcp-bridge: ["incidents:read", "incident-bundles:read", "risk:read", "dispositions:read", "silences:read", "maintenance:read"]
      tokens:
        - name: mcp
          role: mcp-bridge
          token_env: RSIGMA_MCP_BRIDGE_TOKEN
```

`get_incident` and `get_incident_bundle` accept only ids of 1 to 128 ASCII letters, digits, `_`, and `-`, as the daemon reports them; anything else is an input error. Every daemon URL is built from the base path and fixed route segments, so an argument cannot reach another route. A `--daemon-url` with a query or fragment is refused. {{ added "0.29.0" }}

`--daemon-ca <PATH>` adds a PEM root CA for a self-signed daemon TLS listener. Unix-socket daemon URLs are unsupported; use TCP loopback.

`create_silence` refuses an unbounded window: supply `ends_at` (RFC 3339) or `duration` (humantime, converted at call time). The daemon also applies its silence limits, so a window past `max_silence_duration` or a silence without a scoped `=` matcher comes back as `{ "ok": false }` with the daemon's hint. {{ added "0.27.0" }} An optional client `id` is checked against `GET /api/v1/silences` first so a retried create is a no-op. `post_disposition` requires `fingerprint` or `incident_id` so the disposition store's redelivery key engages; without an identity a retry would double-count.

`create_maintenance_window` refuses a window with neither `rules` nor `group`; with both, the window covers only those groups of those rules. `starts_at` defaults to the call time, and a `schedule` repeats the window on a five- or six-field `cron` expression for `duration` each time, in `timezone` (UTC by default). Unlike `create_silence`, a retried client `id` is not checked first, so the daemon answers a second create with `409`. The daemon caps `ends_at` at `max_maintenance_duration` and the number of API windows at `max_maintenance_windows`, and returns its hint as `{ "ok": false }` past either. There is no delete tool; remove an API window with `DELETE /api/v1/maintenance/{id}`. See [HTTP API: maintenance windows](../reference/http-api-state.md#maintenance-windows). {{ added "0.30.0" }}

Against a daemon with tenancy enabled, the write tools take an optional `tenant`. {{ added "0.28.0" }} `create_maintenance_window` takes it too and binds the window to that tenant. {{ added "0.30.0" }} An `all_tenants` daemon token must send it, or the daemon returns `400`. A tenant-bound token may omit it or send its own tenant; naming another tenant comes back as `{ "ok": false }` with the daemon's `403`.

A bridge acts with the reach of its daemon token, and incident content includes event fields that the monitored sources control, so treat it as untrusted input to the agent. Run one bridge per tenant with a tenant-bound token. A bridge that holds an `all_tenants` token should stay read-only (a token with only the read permissions above and no `--allow-operate-writes`), so text injected through one tenant's events cannot lead the agent to silence alerts, open maintenance windows, or post verdicts for another tenant. See [Multi-tenancy](multi-tenancy.md#api-scoping).

A typical triage loop calls `list_incidents` (optionally with `min_level` or `limit`), then `get_incident` or `get_incident_bundle`, then `list_risk_entities` and `get_rule_quality`, then `create_silence` with a TTL and `post_disposition`, and finally `tune_rules` if the verdict is a false positive.

## Resources

The server exposes read-only MCP resources so an agent can ground itself on the exact vocabulary without spending tool calls:

| URI | Contents |
|-----|----------|
| `rsigma://lint/catalogue` | The full lint catalogue ({{ rsigma.lint.total }} rules) as JSON: id, default severity, fix disposition, one-line description. |
| `rsigma://ads/schema` | The ADS section catalogue as JSON: section id, carrier field, default-required, description. |
| `rsigma://reference/modifiers` | Sigma field modifiers with descriptions. |
| `rsigma://reference/mitre-tactics` | MITRE ATT&CK tactics with descriptions. |

## Enrichment

`evaluate_events` accepts several named `rulesets` to evaluate side by side. Names must be distinct, and the list cannot be longer than the number of rulesets the server defines; both are checked before any ruleset is resolved. Each is resolved through the same confinement rule as a single `ruleset`, and the response carries `rulesets: [{ name, detection_rules, correlation_rules, matches }]`. MCP has no `when` bindings; every listed ruleset receives every event. Use the daemon or `engine eval` when schema-bound fan-out is needed. {{ added "0.28.0" }}

`evaluate_events` accepts an optional `enrichers` (inline YAML/JSON) or `enrichers_path`. The config follows the daemon's enrichers schema, restricted to `template` enrichers (with kind-aware template namespaces) that use only `${detection.*}` or `${correlation.*}` references; the matches are enriched before being returned. Because the loader validates the config (including template-namespace checks) and surfaces failures as structured errors, the tool doubles as a template-enricher validator. `command` and `http` enrichers are refused so a tool call cannot run local programs or reach network endpoints, and `lookup` and `stix` enrichers need resources only the daemon has; configure all four on the daemon. {{ added "0.27.0" }} An enricher with a `${ENV_VAR}` reference in any templated field is refused too, because it would render the server's environment variables (API keys, tokens) into the result returned to the caller.

### Example calls

Parse a rule:

```json
{ "name": "parse_rule", "arguments": { "yaml": "title: Whoami\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel\n" } }
```

Evaluate it against an event:

```json
{
  "name": "evaluate_events",
  "arguments": {
    "yaml": "title: Whoami\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel\nlevel: medium\n",
    "events": [ { "CommandLine": "cmd /c whoami" } ],
    "match_detail": "summary"
  }
}
```

Convert it to PostgreSQL:

```json
{ "name": "convert_rules", "arguments": { "path": "windows/proc.yml", "target": "postgres", "format": "view" } }
```

Draft a rule from a Lucene query:

```json
{
  "name": "reverse_convert",
  "arguments": {
    "query": "CommandLine:*whoami* AND NOT User:SYSTEM",
    "dialect": "lucene",
    "title": "Whoami",
    "logsource_product": "windows",
    "logsource_category": "process_creation"
  }
}
```

Propose a filter while protecting a known true positive:

```json
{
  "name": "tune_rules",
  "arguments": {
    "path": "windows/backup-tool.yml",
    "rule": "929a690e-bef0-4204-a928-ef5e620d6fcc",
    "false_positives": [
      { "Image": "C:\\Program Files\\Veeam\\backup.exe", "User": "svc_backup" },
      { "Image": "C:\\Program Files\\Veeam\\backup.exe", "User": "svc_backup" }
    ],
    "true_positives": [
      { "Image": "C:\\Temp\\backup.exe", "User": "attacker" }
    ],
    "filter_id": "3f7b1c2e-9a44-4d1e-8f61-2b0c5d9e7a10"
  }
}
```

## sigma-cli delegation

By default the server is pure in-process Rust and `convert_rules` only accepts the native targets. Starting it with `--allow-sigma-cli` (config key `mcp.allow_sigma_cli`) lets `convert_rules` delegate any other target to an installed [sigma-cli](../reference/backends/sigma-cli.md), reaching the full pySigma backend set (`splunk`, `elasticsearch`, `kusto`, `qradar`, `loki`, and more):

```json
{ "name": "convert_rules", "arguments": { "path": "windows/proc.yml", "target": "splunk" } }
```

The delegated result carries `engine: "sigma-cli"`, a per-line `queries` split, the verbatim `raw` output (read this for multi-line formats like Loki `ruler`), and sigma-cli's diagnostics as `warnings`. When sigma-cli is not installed, the result is `{ "ok": false, ... }` with install guidance.

Delegation is off by default because it spawns a subprocess, a category change from the server's in-process posture. When enabled it stays bounded: `path` and file-based `pipelines` arguments are confined to `--rules-dir` when one is configured (a path that escapes it is refused), inline `yaml` is staged through a private temporary file, each invocation is killed after 60 seconds, and at most two delegations run concurrently. A `ruleset`, or the rules left after `skip_unsupported` skips some, is written out as Sigma YAML for sigma-cli, and each document must read back with the same id, name, title, and custom attributes; one that would not fails the call with an error naming the rule. {{ added "0.29.0" }} RSigma builtin pipeline names (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`) are not translated for delegated targets; pass sigma-cli pipeline names or YAML paths. Discovery honors the `RSIGMA_SIGMA_CLI` override and otherwise resolves `sigma` on `PATH`; note that the prebuilt Docker image bundles no Python, so delegation is effectively a local-stdio feature.

## The agentic loop

A pattern an agent can run end to end:

1. **Draft** a rule (hand-authored YAML, or `reverse_convert` from a Lucene query) and call `parse_rule` to confirm it is structurally valid.
2. **Lint** with `lint_rules`; for each finding, the `rule` id and `fixable` flag tell the agent whether to apply a known-safe correction or rewrite by hand.
3. **Evaluate** with `evaluate_events` against a handful of positive and negative sample events to confirm the rule fires where expected and stays quiet otherwise. `match_detail: "summary"` (or `"full"`) explains *why* each event matched. When the events live on the rule as `rsigma.exemplars`, `test_exemplars` is the closed runner.
4. **Tune** a noisy rule with `tune_rules`, supplying classified false positives and a protected true-positive set, then review the returned filter and evidence.
5. **Validate** the whole set with `validate_rules` (optionally with `pipelines`) before shipping.
6. **Convert** with `convert_rules` to the deployment backend.

## HTTP deployment

For remote agents, serve over the Streamable HTTP transport instead of stdio with `--http <addr>` (the MCP endpoint is mounted at `/mcp`):

```bash
rsigma mcp serve --http 127.0.0.1:9100 --rules-dir /path/to/rules
```

- **Auth.** `--auth-token <token>` (or `RSIGMA_MCP_AUTH_TOKEN`) requires a static bearer token on every request; requests without `Authorization: Bearer <token>` get `401`. The token is compared in constant time and is flag/env-only (never read from config files).
- **Auth off loopback.** A non-loopback `--http` bind refuses to start without `--auth-token` unless `--allow-unauthenticated` is set. {{ added "0.27.0" }}
- **Host validation.** Requests whose `Host` header is not accepted get `403`, which stops DNS-rebinding pages from reaching a local server. Loopback binds accept `localhost`, `127.0.0.1`, `::1`, and the bind IP. A non-loopback bind with a token accepts any host unless `--allowed-host` (repeatable) narrows it. A browser request whose `Origin` does not name an accepted host gets `403` as well, so a web page on another site cannot drive a local server. See [`rsigma mcp serve`](../cli/mcp/serve.md#streamable-http) for the full table. {{ added "0.27.0" }}
- **Connection limits.** At most `--max-connections` (default 1024) connections are served at once, a client must send each request within `--read-timeout` (default 30 s), and a TLS handshake must finish within `--tls-handshake-timeout` (default 10 s) without blocking other clients. {{ added "0.29.0" }}
- **TLS.** `--tls-cert`/`--tls-key` terminate TLS in-process using the same rustls loader as the daemon (requires a build with the `daemon-tls` feature). Alternatively terminate TLS at a sidecar proxy and bind plaintext with `--allow-plaintext`.
- **Plaintext safety.** Binding plaintext on a non-loopback address is refused unless `--allow-plaintext` is set.
- **Path confinement.** `--http` refuses to start without `--rules-dir` unless `--allow-unconfined-paths` is set. {{ added "0.25.0" }}

The `--http`, `--lint-config`, `--rules-dir`, `--allow-unconfined-paths`, `--allow-sigma-cli`, `--daemon-url`, `--daemon-ca`, and `--allow-operate-writes` settings also resolve from the layered config (`mcp` section) and the `RSIGMA_MCP__*` environment layer (for example `RSIGMA_MCP__HTTP_ADDR=127.0.0.1:9100`); the MCP HTTP auth token and the daemon token stay flag/env-only. {{ added "0.27.0" }} A project file (`./rsigma.yaml` or `.rsigmarc`) cannot set `mcp.http_addr`, `mcp.allow_unconfined_paths`, `mcp.allow_sigma_cli`, `mcp.daemon_url`, `mcp.daemon_ca`, `mcp.allow_operate_writes`, or a `mcp.rules_dir` or `mcp.lint_config` outside the project, so opening an agent in a cloned repository cannot turn these on. Set them with flags, `RSIGMA_MCP__*` environment variables, the user or system config, or an explicit `--config <PATH>` (see [Project config trust](../reference/configuration.md#project-config-trust)). When discovery skips the system or user config because another account could have written it, the server refuses to start unless `--allow-skipped-config` is passed. {{ added "0.29.0" }}

## IR documents

{{ added "0.30.0" }}

Every tool that reads rules accepts an rsigma IR document inline or by path, and directories and rulesets may mix YAML and IR documents. Inline text has no file name, so it counts as a document only when it is one complete, well-formed document. `lower_rules` mirrors [`rsigma rule lower`](../cli/rule/lower.md) and returns the document as a JSON object plus the rules it skipped. See [IR Documents](ir-documents.md) for the envelope, schema, and pipeline-state forwarding.

## See also

- [`rsigma mcp serve`](../cli/mcp/serve.md) for the flag reference.
- [Configuration](../reference/configuration.md) for the `mcp.*` config keys.
- [Linting Rules](linting-rules.md) for the lint vocabulary the `lint_rules` tool reports.
- [Rule Conversion](rule-conversion.md) for what `convert_rules` produces.
- [`rsigma rule reverse`](../cli/rule/reverse.md) for the CLI sibling of `reverse_convert`.
- [Feature Flags](../reference/feature-flags.md) for the `mcp` feature.
