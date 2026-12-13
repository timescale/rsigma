---
description: "Every environment variable rsigma reads: secret-bearing names for NATS and TLS, the RSIGMA_SECTION__KEY config overrides, and how CLI flags take precedence."
sandbox: streaming
---

# Environment Variables

`rsigma` reads two parallel families of environment variables in addition to its CLI flags:

1. **Legacy single-underscore names** bound to specific clap flags (`NATS_CREDS`, `RSIGMA_CONSUMER_GROUP`, `RSIGMA_TLS_KEY_PASSWORD`, …). These are how secrets stay out of process tables and shell history.
2. **Uniform `RSIGMA_<SECTION>__<KEY>`** names that mirror every non-secret config-file key, using `__` as the nesting separator. See [Configuration](configuration.md#environment-layer) for the full scheme and examples.

Where a variable has a corresponding CLI flag, the flag takes precedence. For `engine daemon`, `RAYON_NUM_THREADS` and `RSIGMA_DETECT_INFLIGHT` are fallbacks for `--detect-threads` and `--detect-inflight` and their `daemon.runtime` config keys. {{ added "0.28.0" }}

## Variables

| Variable | Type | Default | Subcommand(s) | Effect |
|----------|------|---------|---------------|--------|
| `RUST_LOG` | `tracing-subscriber` filter directive | `info` | All (always for `engine daemon`; otherwise only when `--log-format` is set) | Controls verbosity of structured diagnostic logs on stderr. See [Observability](../guide/observability.md#rustlog-filter-targets) for the target catalog. |
| `NO_COLOR` | `0`/`1` (presence-only) | unset | All subcommands that emit colored stdout/stderr | Disables ANSI colors when `--color auto`. Follows the [NO_COLOR convention](https://no-color.org/). |
| `RSIGMA_GLOBAL__OUTPUT_FORMAT` | `json`/`ndjson`/`table`/`csv`/`tsv` | unset | All | Default value for `--output-format`. See [Output Formats](output.md). |
| `RSIGMA_GLOBAL__COLOR` | `auto`/`always`/`never` | unset | All | Default value for `--color`. |
| `RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY` | `prefer-pq`/`require-pq`/`cnsa2` | unset | All | Default key exchange policy for every outbound TLS connection. Equivalent to `--tls-client-kx-policy`. See [Post-quantum cryptography](../reference/security.md#post-quantum-cryptography). {{ added "0.30.0" }} |
| `XDG_CONFIG_HOME` | path | `~/.config` | All | Honored when locating the user config (`$XDG_CONFIG_HOME/rsigma/config.yaml`). See [Configuration discovery](configuration.md#discovery). |
| `XDG_STATE_HOME` | path | `~/.local/state` (the local application data folder on Windows) | All | Where rsigma records the outputs it wrote at paths a project config file named (`$XDG_STATE_HOME/rsigma/artifacts`), so a later run may replace or remove them. See [Artifact registry](configuration.md#artifact-registry). {{ added "0.29.0" }} |
| `RSIGMA_<SECTION>__<KEY>` | YAML scalar | unset | `engine daemon`, `engine eval`, `mcp serve` | Uniform env layer for non-secret config keys (e.g. `RSIGMA_DAEMON__API__ADDR`, `RSIGMA_GLOBAL__LOG_FORMAT`, `RSIGMA_MCP__HTTP_ADDR`). See [Configuration: environment layer](configuration.md#environment-layer). |
| `RSIGMA_MCP_AUTH_TOKEN` | string | unset | `mcp serve --http` | Static bearer token required on every HTTP request (`Authorization: Bearer <token>`). Equivalent to `--auth-token`. Required for a non-loopback bind unless `--allow-unauthenticated` is set; an empty value is refused (exit `3`). {{ added "0.27.0" }} Secret: flag/env only, never read from config files. |
| `RSIGMA_MCP_DAEMON_TOKEN` | string | unset | `mcp serve --daemon-url` | Bearer token the MCP server sends to the daemon (`Authorization: Bearer <token>`). Equivalent to `--daemon-token`. Secret: flag/env only, never read from config files. {{ added "0.22.0" }} |
| `RSIGMA_CONSUMER_GROUP` | string | unset | `engine daemon` with `--input nats://` | NATS JetStream consumer group name. Equivalent to `--consumer-group`. Multiple daemons sharing the same group name load-balance across a single durable pull consumer. |
| `RAYON_NUM_THREADS` | integer | unset (Rayon uses available parallelism) | `engine daemon`, `engine eval`, `rule backtest` | The daemon uses this worker count for parsing and detection when neither `--detect-threads` nor `daemon.runtime.detect_threads` is set. The pool size also sets the default for `--detect-inflight`. {{ added "0.28.0" }} For [offline file evaluation](../guide/performance-tuning.md#offline-file-evaluation), it sets the worker count for detection and EVTX decoding unless `--detect-threads` is set. {{ added "unreleased" }} |
| `RSIGMA_DETECT_INFLIGHT` | integer 1-8 | scales with rayon (1 on one worker, up to 5 on eight or more) | `engine daemon` | Maximum detection-only batches evaluated concurrently when the loaded rule set has no correlation rules, when `--detect-inflight` and `daemon.runtime.detect_inflight` are unset. {{ added "0.28.0" }} Sink and ack order stay sequential via a sequence-numbered reducer. Ignored (forced to 1) when correlation rules are present. |
| `RSIGMA_TLS_KEY_PASSWORD` | string | unset | `engine daemon` with `--tls-key` | Password for an encrypted TLS key. Currently rejected at startup with a clear error; decrypt the key first (`openssl rsa -in key.pem -out key-decrypted.pem`). |
| `RSIGMA_SIGMA_CLI` | path | unset | `backend convert`, `mcp serve` (with `--allow-sigma-cli`) | Override path to the external `sigma` executable used for delegated conversion. |
| `RSIGMA_BIN` | path | unset | Not read by `rsigma`; read by the `rsigma_postgres`, `rsigma_lynxdb`, and `rsigma_fibratus` pySigma targets and by the Python test suites | The `rsigma` binary the [pySigma native targets](../guide/pysigma-backend.md#native-targets) run when the Python bindings are not installed (after the `rsigma_bin` backend option, before `rsigma` on `PATH`), and the binary the `rsigma` and `pysigma-backend-rsigma` tests compare against. {{ added "0.30.0" }} |
| `RSIGMA_HUNT_DSN` | string | unset | `hunt run` | PostgreSQL connection string for hunt execution. Equivalent to `--dsn`; keeps the password out of `ps aux` and shell history. Secret: flag/env only, never read from config files. {{ added "0.22.0" }} |
| `RSIGMA_TAXII_BEARER_TOKEN` | string | unset | `taxii sync` (`taxii-sync` feature) | Bearer token for TAXII collection ingest (`Authorization: Bearer …`). Equivalent to `--bearer-token`. Mutually exclusive with basic auth and `--api-key`. Secret: flag/env only. {{ added "0.23.0" }} |
| `RSIGMA_TAXII_BASIC_PASSWORD` | string | unset | `taxii sync` (`taxii-sync` feature) | HTTP Basic password for TAXII ingest. Requires `--basic-user`. Equivalent to `--basic-password`. Mutually exclusive with bearer and API key auth. Secret: flag/env only. {{ added "0.23.0" }} |
| `RSIGMA_TAXII_API_KEY` | string | unset | `taxii sync` (`taxii-sync` feature) | API key header value for TAXII ingest. Equivalent to `--api-key`. Mutually exclusive with bearer and basic auth. Secret: flag/env only. {{ added "0.23.0" }} |
| `RSIGMA_TAXII_CLIENT_P12_PASSWORD` | string | unset | `taxii sync` (`taxii-sync` feature) | Decryption password for `--client-p12` mTLS client identity. Equivalent to `--client-p12-password`. Secret: flag/env only. {{ added "0.23.0" }} |
| `RSIGMA_API_TOKEN` | string | unset | `engine incidents export` | Default bearer token env var for daemon-client auth. Override the variable name with `--auth-token-env`. |
| `NATS_CREDS` | path to `.creds` file | unset | `engine daemon` with a NATS input, sink, or `type: nats` dynamic source; `pipeline resolve` and `rule validate --resolve-sources` with a `type: nats` source {{ added "0.29.0" }} | NATS credentials file (JWT + NKey). Equivalent to `--nats-creds`. |
| `NATS_TOKEN` | string | unset | same | NATS authentication token. Equivalent to `--nats-token`. |
| `NATS_USER` | string | unset | same | NATS username (requires `NATS_PASSWORD`). Equivalent to `--nats-user`. |
| `NATS_PASSWORD` | string | unset | same | NATS password (requires `NATS_USER`). Equivalent to `--nats-password`. |
| `NATS_NKEY` | NKey seed | unset | same | NATS NKey seed authentication. Equivalent to `--nats-nkey`. |

The five NATS auth variables are mutually exclusive. The first configured method wins, in the order listed in `--nats-*` flag definition. See [NATS Streaming: authentication](../guide/nats-streaming.md#authentication).

Config-named secrets are separate: `daemon.api.auth.tokens[].token_env` and webhook `signing.secret_env` and `rotate_secret_env` name arbitrary environment variables resolved at startup. Those names are not fixed on this page.

## Precedence

CLI flags always take precedence. Concretely:

```bash
NATS_TOKEN=foo rsigma engine daemon -r rules/ \
    --input "nats://nats.internal:4222/events.>" \
    --nats-token bar
```

uses `bar`, not `foo`. The env var is convenient for not putting the token in `ps aux` or shell history; the flag is the override.

## Variables NOT read by rsigma

Common variables that `rsigma` does NOT consume, in case operators are wondering why setting them has no effect:

- `SIGMA_RULES_DIR`, `RSIGMA_RULES`: not implemented. Use `--rules` on the command line or `daemon.rules`/`eval.rules` in a config file (or set the corresponding `RSIGMA_DAEMON__RULES`/`RSIGMA_EVAL__RULES`).
- `OTEL_EXPORTER_OTLP_*`: rsigma is an OTLP *receiver*, not an exporter. These env vars apply to the agent publishing logs into rsigma (see [OTLP Integration](../guide/otlp-integration.md)), not to rsigma itself.
- `PROMETHEUS_*`: the daemon exposes `/metrics` on `--api-addr`; no client-side env vars are involved.

## See also

- [NATS Streaming: authentication](../guide/nats-streaming.md#authentication) for the auth-method semantics and TLS flags.
- [Observability](../guide/observability.md) for the canonical `RUST_LOG` target list and useful filter recipes.
- [`engine daemon` CLI reference](../cli/engine/daemon.md) for the matching `--flag` versions of every variable.
