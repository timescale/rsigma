---
description: "Reference for rsigma mcp serve: run the Model Context Protocol server that gives AI agents such as Cursor and Claude Code typed Sigma rule tools."
---

# `rsigma mcp serve`

{{ added "0.16.0" }}

Run the [Model Context Protocol](https://modelcontextprotocol.io) server, exposing the RSigma Sigma toolchain (parse, lint, validate, evaluate, convert, reverse-convert, tune, test exemplars, fields, pipelines) as MCP tools to AI agents such as Cursor and Claude Code.

## Synopsis

```text
rsigma mcp serve [OPTIONS]
```

The server speaks JSON-RPC over stdio: stdin and stdout are the transport, so all human-readable diagnostics go to stderr. Run it under an MCP client rather than interactively.

## Description

`mcp serve` starts a stdio MCP server backed by the same crates the CLI uses. An agent connects, calls `tools/list` to discover the tool surface, and calls tools with either inline content (e.g. `yaml` or `query`) or a file `path`. Tool outputs are structured JSON: ASTs, lint findings with spans and fix availability, evaluation matches, backend queries, reverse-converted drafts, and field inventories.

Every tool that reads rules accepts an rsigma IR document inline or by path; directories and rulesets may mix YAML and IR documents. Inline text counts as a document only when it is one complete, well-formed document. See [IR Documents](../../guide/ir-documents.md). {{ added "unreleased" }}

The server reads `rulesets:` from the same layered configuration and exposes a `ruleset` input on `validate_rules`, `evaluate_events`, `list_fields`, `convert_rules`, and `test_exemplars`. A ruleset input resolves against `--rules-dir` when one is set, and every source, overlay, and pipeline file must stay inside it. {{ added "0.28.0" }} `lower_rules` takes a `ruleset` input too. {{ added "unreleased" }}

For the full tool reference, client setup, and the agentic write-lint-evaluate loop, see the [MCP server guide](../../guide/mcp-server.md).

The command is gated behind the opt-in `mcp` Cargo feature: build from source with `--features mcp`. The prebuilt binaries and Docker image (built with `--all-features`) include it. See [Feature Flags](../../reference/feature-flags.md).

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--config <PATH>` | discovery | Load only this YAML config file instead of the discovery chain. Unlike a discovered project file, it may set the security-sensitive `mcp.*` keys (see [Project config trust](../../reference/configuration.md#project-config-trust)). CLI flags still override its values. {{ added "0.27.0" }} |
| `--allow-skipped-config` | off | Start even when config discovery skipped the system or user config file because another account could have written it. Without it the server exits with code 3 rather than run without the operator's settings (see [File ownership](../../reference/configuration.md#file-ownership)). Flag only. {{ added "0.29.0" }} |
| `--lint-config <PATH>` | lint defaults | A lint config file (`.rsigma-lint.yml`) applied by the `lint_rules` tool (disabled rules, severity overrides, extra tag namespaces). Config key: `mcp.lint_config`. The pipeline files its `pipelines:` list names must lie inside `--rules-dir` when it is set, or inside the project when the lint config came from a project file. {{ added "0.29.0" }} |
| `--rules-dir <PATH>` | none | Root directory for path arguments in tool calls. Relative paths resolve against it, and any path that leaves it (absolute, `../`, or through a symlink) is refused. Without it, tools can read any file the server's OS user can read, `fix_rules` cannot write, `--http` refuses to start, and stdio prints a startup warning. Config key: `mcp.rules_dir`. Without it, directory inputs skip links that resolve outside them unless the global `--follow-external-links` is set; with it, links never leave the root. {{ added "0.29.0" }} |
| `--allow-unconfined-paths` | off | Run without `--rules-dir`, leaving path arguments unconfined. Required to serve `--http` without a root; on stdio it silences the startup warning. `fix_rules` still cannot write without a root. Config key: `mcp.allow_unconfined_paths`. {{ added "0.25.0" }} |
| `--allow-sigma-cli` | off | Allow the `convert_rules` tool to delegate targets without a native backend to an installed [sigma-cli](../../reference/backends/sigma-cli.md), reaching the full pySigma backend set. Delegated calls spawn a subprocess (60s timeout, at most 2 concurrent); `path` and file-based `pipelines` inputs stay confined to `--rules-dir` when it is set. Config key: `mcp.allow_sigma_cli`. |
| `--daemon-url <URL>` | none | Base URL of a running rsigma daemon (`http://127.0.0.1:9090`). Registers the Operate-cycle read tools against that API. Unix-socket URLs are unsupported; use TCP loopback. Config key: `mcp.daemon_url`. {{ added "0.22.0" }} |
| `--daemon-ca <PATH>` | none | Extra root CA (PEM) for a self-signed daemon TLS listener. Config key: `mcp.daemon_ca`. {{ added "0.22.0" }} |
| `--daemon-token <TOKEN>` | none | Bearer token sent to the daemon as `Authorization: Bearer <token>`. Also read from `RSIGMA_MCP_DAEMON_TOKEN`. Flag/env only: secrets are never read from config files. {{ added "0.22.0" }} |
| `--allow-operate-writes` | off | Register `create_silence` and `post_disposition`. Requires `--daemon-url`. Config key: `mcp.allow_operate_writes`. {{ added "0.22.0" }} Also registers `create_maintenance_window`. {{ added "unreleased" }} |
| `--http <ADDR>` | stdio | Serve over the Streamable HTTP transport on this address (e.g. `127.0.0.1:9100`) instead of stdio. The MCP endpoint is mounted at `/mcp`. Config key: `mcp.http_addr`. |
| `--auth-token <TOKEN>` | none | Require this static bearer token on every HTTP request (`Authorization: Bearer <token>`); requests without it get `401`. Also read from `RSIGMA_MCP_AUTH_TOKEN`. Flag/env only: secrets are never read from config files. |
| `--allow-unauthenticated` | off | Serve `--http` on a non-loopback address without `--auth-token`. Without it, such a bind refuses to start, because anyone who can reach the port could call every tool. Loopback binds never need it. Flag only. {{ added "0.27.0" }} |
| `--allowed-host <HOST>` | see below | Accept this `Host` header value (a host name or `host:port`) on the HTTP transport. Repeatable. Adds to `localhost`, `127.0.0.1`, `::1`, and a specific bind IP; other hosts get `403`. Without it, a non-loopback bind with `--auth-token` accepts any host. `*` accepts every host and needs `--auth-token`. {{ added "0.29.0" }} Flag only. {{ added "0.27.0" }} |
| `--max-connections <N>` | `1024` | Open HTTP connections served at once. Further clients wait in the listen backlog until a connection closes. Flag only. {{ added "0.29.0" }} |
| `--read-timeout <DURATION>` | `30s` | How long the HTTP transport waits for a client's first bytes, each request head (including the next request on an idle keep-alive connection), and each chunk of a request body before closing the connection. Flag only. {{ added "0.29.0" }} |
| `--tls-handshake-timeout <DURATION>` | `10s` | How long a client may take to complete the TLS handshake. Handshakes run off the accept path, at most 256 at once, so a client that never sends a `ClientHello` cannot delay others. Flag only. {{ added "0.29.0" }} |
| `--tls-kx-policy <POLICY>` | `prefer-pq` | Key exchange policy for the MCP HTTP TLS listener: `prefer-pq`, `require-pq`, or `cnsa2`. `require-pq` and `cnsa2` need TLS 1.3 and accept only post-quantum groups; `cnsa2` also restricts cipher suites to AES-256-GCM and the served chain to ECDSA P-384 or ML-DSA-87. Flag only. {{ added "unreleased" }} |
| `--allow-plaintext` | off | Allow binding plaintext HTTP on a non-loopback address without TLS. Loopback binds never need it. |
| `--tls-cert <PATH>` | none | TLS certificate (PEM) for the HTTP transport. Requires `--tls-key` and a build with the `daemon-tls` feature. |
| `--tls-key <PATH>` | none | TLS private key (PEM) for the HTTP transport. Requires `--tls-cert`. |

`--http`, `--lint-config`, `--rules-dir`, `--allow-unconfined-paths`, `--allow-sigma-cli`, `--daemon-url`, `--daemon-ca`, and `--allow-operate-writes` also resolve from the layered config (`mcp` section) and the `RSIGMA_MCP__*` environment layer; the MCP HTTP auth token and the daemon token stay flag/env-only.

The global flags (`--log-format`, `--quiet`, …) are accepted but stdout stays reserved for the MCP transport; use `--log-format` to send structured diagnostics to stderr.

## Tools

| Tool | Purpose |
|------|---------|
| `parse_rule` | Parse Sigma YAML (rules, correlations, filters) to AST JSON. Also parses an IR document. {{ added "unreleased" }} |
| `parse_condition` | Parse a condition expression to a parse-tree. |
| `lint_rules` | Lint rules; findings carry rule id, severity, line, and fix availability. Also lints an IR document; findings name the entry, such as `/rules/0`. {{ added "unreleased" }} |
| `validate_rules` | Parse + compile + correlation checks, optional pipelines, source resolution, and `fail_level`. Accepts IR documents. {{ added "unreleased" }} |
| `evaluate_events` | Run events against rules (detections and correlations). Accepts IR documents. {{ added "unreleased" }} |
| `lower_rules` | Lower rules to an rsigma IR document (`yaml`, `path`, or `ruleset`), with optional pipelines and `skip_unsupported`, like [`rule lower`](../rule/lower.md). A rule that fails to parse or lower comes back as `{ "ok": false, "errors": [...] }`. {{ added "unreleased" }} |
| `convert_rules` | Convert rules to a backend query (`postgres`/`lynxdb`/`fibratus` natively; other targets via sigma-cli with `--allow-sigma-cli`). Accepts IR documents. {{ added "unreleased" }} |
| `reverse_convert` | Reverse-convert a SIEM query (`dialect: lucene`) into a draft Sigma rule (YAML). |
| `list_backends` | List conversion targets and their formats (plus installed sigma-cli targets with `--allow-sigma-cli`). |
| `list_fields` | List the event fields rules reference, with provenance. Accepts IR documents. {{ added "unreleased" }} |
| `resolve_pipeline` | Inspect a builtin or file pipeline; optionally resolve dynamic sources. |
| `list_builtin_pipelines` | List the builtin pipelines (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`). |
| `fix_rules` | Apply safe auto-fixes; optionally persist with `write: true` (requires `--rules-dir`). An IR document comes back as canonical JSON with the fixes applied. {{ added "unreleased" }} |
| `format_rules` | Format Sigma YAML into the canonical layout; optionally persist with `write: true` (requires `--rules-dir`). {{ added "0.27.0" }} An IR document comes back as canonical JSON. {{ added "unreleased" }} |
| `author_ads` | Scaffold or render ADS detection metadata for a rule. Accepts IR documents. {{ added "unreleased" }} |
| `tune_rules` | Propose a verified Sigma filter from false-positive and true-positive event arrays. Accepts IR documents. {{ added "unreleased" }} |
| `test_exemplars` | Replay embedded `rsigma.exemplars` and return the pass/fail report. {{ added "0.22.0" }} Accepts IR documents. {{ added "unreleased" }} |
| `list_incidents` | List open incidents (`--daemon-url`). {{ added "0.22.0" }} |
| `get_incident` | Fetch one open incident by id. {{ added "0.22.0" }} |
| `get_incident_bundle` | Fetch the evidence bundle for one incident (`json` or `markdown`). {{ added "0.22.0" }} |
| `list_risk_entities` | List open risk entities. {{ added "0.22.0" }} |
| `get_rule_quality` | Fetch the per-rule quality view. {{ added "0.22.0" }} |
| `list_silences` | List operator silences. {{ added "0.22.0" }} |
| `list_maintenance_windows` | List correlation maintenance windows, static and API. {{ added "unreleased" }} |
| `create_silence` | Create a TTL-bounded silence (`--allow-operate-writes`). {{ added "0.22.0" }} |
| `create_maintenance_window` | Create a [maintenance window](../../reference/http-api-state.md#post-apiv1maintenance) that suppresses correlation alerts for named rules or group values; `ends_at` is required (`--allow-operate-writes`). {{ added "unreleased" }} |
| `post_disposition` | Record an analyst verdict (`--allow-operate-writes`). {{ added "0.22.0" }} |

Plus four read-only resources: `rsigma://lint/catalogue`, `rsigma://ads/schema`, `rsigma://reference/modifiers`, and `rsigma://reference/mitre-tactics`. See the [MCP server guide](../../guide/mcp-server.md#operate-cycle) for the three-tier registration model.

## Example: register with Cursor

Add to your `mcp.json`:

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

## Streamable HTTP

For remote agents, serve over HTTP instead of stdio:

```bash
# Local, loopback (no TLS or token required)
rsigma mcp serve --http 127.0.0.1:9100 --rules-dir /path/to/rules

# Authenticated (bearer token), behind a TLS-terminating proxy
RSIGMA_MCP_AUTH_TOKEN=$(openssl rand -hex 32) \
  rsigma mcp serve --http 0.0.0.0:9100 --rules-dir /path/to/rules --allow-plaintext

# Native TLS (requires the `daemon-tls` feature), restricted to one host name
rsigma mcp serve --http 0.0.0.0:9100 --rules-dir /path/to/rules \
  --auth-token "$TOKEN" --allowed-host mcp.example.com \
  --tls-cert /etc/rsigma/tls/cert.pem --tls-key /etc/rsigma/tls/key.pem
```

The endpoint is `https?://<addr>/mcp`. Plaintext binds on non-loopback addresses are refused unless `--allow-plaintext` is set (use it when a sidecar proxy terminates TLS). Native TLS reuses the daemon's rustls loader and is only available when the binary is built with `daemon-tls`.

{{ added "0.27.0" }} A non-loopback bind also needs `--auth-token`, or `--allow-unauthenticated` to opt out. Every request's `Host` header is checked to stop DNS-rebinding pages from reaching the server. The accepted hosts depend on the bind:

| Bind | Accepted `Host` values |
|------|------------------------|
| Loopback, such as `127.0.0.1:9100` | `localhost`, `127.0.0.1`, `::1`, the bind IP, and each `--allowed-host`. |
| Non-loopback with `--auth-token` and no `--allowed-host` | Any host. The bearer token is the access control, and startup logs a note. |
| Non-loopback with `--allowed-host` | The loopback names, a specific bind IP (not `0.0.0.0` or `::`), and each `--allowed-host`. |
| Non-loopback with `--allow-unauthenticated` | The same list. Startup logs the accepted hosts; pass `--allowed-host` for the names clients use. |

A host without a port matches any port. Other hosts get `403 Forbidden`.

A request carrying an `Origin` header must name one of the accepted hosts over `http` or `https` (for example `http://localhost:6274` for a browser-based inspector), or it gets `403 Forbidden`. Requests without `Origin` are unaffected. A bind that accepts any host accepts an `Origin` only when it names the host the request addresses. {{ added "0.29.0" }} The daemon API applies the same rules; see [Host and Origin validation](../engine/daemon.md#host-and-origin-validation).

`--http` refuses to start without `--rules-dir` unless `--allow-unconfined-paths` is set, because any client that reaches the endpoint could otherwise read files outside a rules tree. {{ added "0.25.0" }}

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | The server ran and the client disconnected cleanly. |
| `2` | The server failed (transport error). |
| `3` | The `--lint-config` file could not be loaded, an invalid config value (e.g. `mcp.http_addr`), `--http` without `--rules-dir` or `--allow-unconfined-paths`, a non-loopback `--http` without `--auth-token` or `--allow-unauthenticated`, an empty `--auth-token` or `RSIGMA_MCP_AUTH_TOKEN`, or a plaintext non-loopback `--http` without `--tls-cert`/`--tls-key` or `--allow-plaintext`. |

## See also

- [MCP server guide](../../guide/mcp-server.md) for the full workflow, tool reference, and client setup.
- [Feature Flags](../../reference/feature-flags.md) for the `mcp` feature.
