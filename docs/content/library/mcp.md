---
description: "rsigma-mcp Rust crate: a Model Context Protocol server built on rmcp that exposes Sigma parse, lint, evaluate, convert, and tune tools to AI agents."
---

# `rsigma-mcp`

{{ added "0.16.0" }}

A [Model Context Protocol](https://modelcontextprotocol.io) server that exposes the RSigma toolchain (parse, lint, validate, evaluate, convert, reverse-convert, tune, fields, pipelines, ADS authoring) as MCP tools for AI agents. Built on [`rmcp`](https://crates.io/crates/rmcp), the official Rust MCP SDK.

- [docs.rs/rsigma-mcp](https://docs.rs/rsigma-mcp)
- [README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-mcp/README.md)
- [crates.io/crates/rsigma-mcp](https://crates.io/crates/rsigma-mcp)

## When to use

- You are wiring RSigma into an MCP client (Cursor, Claude Code): use the [`rsigma mcp serve`](../cli/mcp/serve.md) command, which embeds this crate.
- You are building your own agent host and want to serve the RSigma tool surface from your binary: depend on this crate and call `serve_stdio` (or `serve_http` with the `http` feature).

For the end-to-end workflow, client setup, and the tool reference with example calls, see the [MCP server guide](../guide/mcp-server.md).

## Install

```toml
[dependencies]
rsigma-mcp = "{{ rsigma.version }}"
# Optional Streamable HTTP transport:
# rsigma-mcp = { version = "{{ rsigma.version }}", features = ["http"] }
```

| Feature | Effect |
|---------|--------|
| `http` | Exposes `serve_http`, `http_router`, and their `HttpOptions` variants for the Streamable HTTP transport. |

## Public surface

| Item | Purpose |
|------|---------|
| `RsigmaMcp::new(root, lint_config, allow_sigma_cli)` | Build the handler with an optional default root for relative path-based tool calls, a lint configuration, and the sigma-cli delegation switch for `convert_rules` (pass `false` to keep conversion native-only). |
| `RsigmaMcp::with_daemon(..., connect, allow_operate_writes)` | Same as `new`, plus a [`DaemonConnect`](https://docs.rs/rsigma-mcp) so Operate-cycle tools register against a running daemon. Write tools register only when `allow_operate_writes` is true. |
| `RsigmaMcp::with_follow_external_links(bool)` | Follow links out of directory inputs when no root is set. With a root, links never leave it. {{ added "0.29.0" }} |
| `DaemonClient` / `DaemonConnect` / `DaemonError` | HTTP client pointed at the daemon control-plane API. `get(segments, query)` and `post(segments, body)` take a route as path segments, each sent as one percent-encoded segment, and `route_url` returns the checked URL; a URL that does not parse back to the route is refused. `connect` refuses a base URL with a query or fragment, and `base_url` leaves out its credentials. {{ added "0.29.0" }} |
| `RsigmaMcp::default()` | A handler with no root, default lint configuration, and delegation disabled. |
| `serve_stdio(handler)` | Serve the handler over stdio, blocking until the client disconnects. The caller owns the tokio runtime. |
| `serve_http` / `http_router` (`http` feature) | Serve over Streamable HTTP (`/mcp`), or obtain the axum router for embedding. The optional bearer token is the only setting, and only loopback `Host` headers are accepted. |
| `serve_http_with` / `http_router_with(handler, HttpOptions)` (`http` feature) | Same, with `HttpOptions { auth_token, allowed_hosts }`. `AllowedHosts` is `Loopback` (`LOOPBACK_HOSTS`, the default), `List(hosts)` (empty means loopback), or `Any`; requests with any other `Host`, or with an `Origin` that names any other host, get `403`. `Any` turns off the `Host` check, so use it only when a bearer token guards the endpoint. Both types are `#[non_exhaustive]`: start from `HttpOptions::default()` and set the fields. {{ added "0.27.0" }} Under `Any`, an `Origin` must name the host the request addresses. The checks are those of `rsigma_runtime::http_guard`, shared with the daemon API, and an `AllowedHosts::List` entry that does not parse is skipped with a warning. `HttpOptions::limits` (`ServeLimits`: a connection cap and a read timeout for the first bytes, each request head, and each request-body chunk; defaults 1024 and 30 s) applies to `serve_http` and `serve_http_with`, which run on `rsigma_runtime::http_server::serve`. {{ added "0.29.0" }} |

The handler implements `rmcp::ServerHandler`, so it can also be served over any rmcp transport.

**Breaking change:** `DaemonClient::get` and `DaemonClient::post` take route segments (and, for `get`, query pairs) instead of a path string: `client.get("/api/v1/incidents/abc")` becomes `client.get(&["api", "v1", "incidents", "abc"], &[])`, and `post(path, body)` becomes `post(segments, body)`. {{ added "0.29.0" }}

The `create_silence` and `post_disposition` tools accept an optional `tenant` argument. Send it when the daemon token can see every tenant; the daemon ignores it for a tenant-bound token. {{ added "0.28.0" }} `create_maintenance_window` accepts it the same way and binds the window to that tenant. {{ added "unreleased" }}

## Minimum example

```rust,no_run
use rsigma_mcp::RsigmaMcp;
use rsigma_parser::LintConfig;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let handler = RsigmaMcp::new(None, LintConfig::default(), false);
    rsigma_mcp::serve_stdio(handler).await
}
```

## See also

- [MCP server guide](../guide/mcp-server.md) for the full tool reference and client setup.
- [`rsigma mcp serve`](../cli/mcp/serve.md) for the CLI command.
- [`rsigma-parser`](parser.md), [`rsigma-eval`](eval.md), [`rsigma-convert`](convert.md), [`rsigma-runtime`](runtime.md) for the crates it wraps.
