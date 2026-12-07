---
description: "Every rsigma command group (engine, rule, backend, pipeline, ruleset, hunt, taxii, mcp, config), config precedence, and feature requirements."
---

# CLI Reference

`rsigma` is a single binary that exposes every operation through noun-led command groups: `engine`, `rule`, `backend`, `pipeline`, `hunt`, `taxii`, `mcp`, and `config`, plus the standalone `completions` command. Each subcommand is independent and self-contained; there is no global state. A YAML config file is optional but supported, with strict flag > env > file > default precedence. See the [Configuration Reference](../reference/configuration.md).

`engine daemon` and `pipeline resolve` require the `daemon` Cargo feature; `mcp` requires the `mcp` feature; `taxii sync` and `taxii store` require the `taxii-sync` feature; `hunt run --emit events` requires the `hunt-postgres` feature (`--emit sql` works without it). Prebuilt release archives and the GHCR Docker image are built with `--all-features`, so those commands are present there. Source builds need the matching features enabled.

This reference documents every subcommand with its flag table, verified examples, and exit-code semantics. For narrative walkthroughs see the [User Guide](../guide/evaluating-rules.md).

## Quick navigation

| Group | Subcommands | What it does |
|-------|-------------|--------------|
| [`engine`](engine/eval.md) | `eval`, `explain`, `classify`, `discover-schemas`, `status`, `incidents export`, `tap`, `tail`, `daemon` | Run and inspect Sigma rules against events: one-shot, explain, classify, or long-running |
| [`rule`](rule/parse.md) | `parse`, `lower`, `validate`, `lint`, `fmt`, `fields`, `draft`, `tune`, `reverse`, `doc`, `test`, `backtest`, `coverage`, `scorecard`, `visibility`, `hygiene`, `condition`, `stdin`, `migrate-sources` | Inspect, lower, draft, lint, format, tune, reverse-convert, backtest, score, and ATT&CK-map Sigma rule files |
| [`backend`](backend/convert.md) | `convert`, `build`, `targets`, `formats` | Convert Sigma rules into backend-native queries (PostgreSQL, LynxDB, Fibratus, and delegated sigma-cli targets), and build every configured group into query files and manifests |
| [`pipeline`](pipeline/diff.md) | `diff`, `resolve` | Diff pipeline rewrites and test dynamic sources |
| [`ruleset`](ruleset/list.md) | `list`, `show`, `build`, `diff` | Curate named rule sets declared in `rsigma.yaml`, materialize them, and compare them with a lockfile {{ added "0.28.0" }} |
| [`hunt`](hunt/run.md) | `run` | Hunt a PostgreSQL/TimescaleDB archive with converted rules, streaming matches back as events |
| [`mcp`](mcp/serve.md) | `serve` | Run the Model Context Protocol server for agent tooling (`mcp` feature) |
| [`taxii`](taxii/sync.md) | `sync`, `store` | TAXII collection sync and local bundle import into a STIX store (`taxii-sync` feature) |
| [`config`](config/init.md) | `init`, `validate`, `show`, `schema`, `path`, `reload` | Scaffold, validate, introspect, and reload the YAML config file |
| [`completions`](completions.md) | | Print a tab-completion script for bash, zsh, fish, PowerShell, or elvish {{ added "0.29.0" }} |

## Global flags

Every subcommand accepts seven global flags. The output, color, and TLS client policy flags share the same layered precedence as the rest of the configuration: **flag > `RSIGMA_GLOBAL__*` env > `global.*` in the YAML config > built-in default**. The `--output-format` and `--color` defaults are TTY-aware where a command emits structured or tabular data; see the [Output reference](../reference/output.md) for per-command defaults.

| Flag | Default | Values | Effect |
|------|---------|--------|--------|
| `--log-format` | unset | `json`, `text` | Emit structured diagnostic logs to stderr via `tracing-subscriber`. Verbosity controlled by `RUST_LOG` (default `info`). Has no effect on `engine daemon`, which always logs JSON. |
| `--output-format` | TTY-aware | `json`, `ndjson`, `table`, `csv`, `tsv` | Selects the wire format for any tabular data the subcommand emits. Many structured commands default to pretty `json` on a TTY and `ndjson` when piped; human-oriented commands often default to `table`. |
| `--color` | `auto` | `auto`, `always`, `never` | Controls ANSI color on human-readable paths (lint findings, summaries). Honors [`NO_COLOR`](https://no-color.org/) when `auto`. |
| `--tls-client-kx-policy` | `prefer-pq` | `prefer-pq`, `require-pq`, `cnsa2` | Key exchange policy for every outbound TLS connection the process opens: HTTP enrichers and sources, webhooks, OTLP export, TAXII, NATS, the daemon client, the CLI's own HTTPS clients, and `hunt run` against PostgreSQL. `prefer-pq` advertises hybrid ML-KEM first while still reaching classical peers; `require-pq` accepts only post-quantum groups; `cnsa2` restricts key exchange to ML-KEM-1024, cipher suites to AES-256-GCM, and certificate algorithms to ECDSA P-384 or ML-DSA-87. Config key: `global.tls_client_kx_policy`; env: `RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY`. See [Post-quantum cryptography](../reference/security.md#post-quantum-cryptography). {{ added "unreleased" }} |
| `--quiet` / `-q` | off | flag | Suppress every non-data line (progress, summary, fallback warnings). Errors still go to stderr. |
| `--no-stats` | off | flag | Suppress only the trailing summary/stats line. Progress messages still appear. |
| `--follow-external-links` | off | flag | Follow symlinks and junctions in rule, ruleset, pipeline source, and corpus directories that resolve outside the directory being loaded, instead of skipping them with a warning. Cycles are still detected and each file still loads once. It has no environment variable or config key, so a project config file cannot turn it on. See [Directory loading](../reference/security.md#directory-loading). {{ added "0.29.0" }} |

`--log-format` adds the diagnostic-log stream alongside the existing stdout/stderr output; it never replaces them. See [Observability](../guide/observability.md) for the full RUST_LOG target catalog. For the output formats and color resolution model see the [Output reference](../reference/output.md).

`--version` and `--features` are top-level introspection flags, not per-command globals. `--features` prints the Cargo features compiled into this binary, one name per line. `--version` and the `--help` footer carry the same list. See [Feature Flags](../reference/feature-flags.md#detecting-features-at-runtime).

## Command tree

```text
rsigma
├── engine
│   ├── eval                   one-shot evaluation against fixed input
│   ├── explain                explain why a rule matched or missed an event
│   ├── classify               report which schema each event matches
│   ├── discover-schemas       mine unrecognized events into candidate schemas
│   ├── status                 query a running daemon's /api/v1/status snapshot
│   ├── incidents
│   │   └── export             export one incident's evidence bundle
│   ├── tap                    capture a bounded window of the live event stream
│   ├── tail                   stream a running daemon's live detections
│   └── daemon                 long-running streaming detection (`daemon` feature)
├── rule
│   ├── parse                  parse a single rule file, dump AST as JSON
│   ├── lower                  print rules as a versioned IR JSON document
│   ├── validate               parse + compile a rule file or a directory of rules
│   ├── lint                   run the {{ rsigma.lint.rules }} lint checks
│   ├── fmt                    format rules into the canonical layout
│   ├── fields                 list every field referenced by the rules
│   ├── draft                  draft a rule from exemplar events (optional baseline)
│   ├── tune                   propose a verified filter from FP/TP exemplars
│   ├── reverse                reverse-convert a SIEM query into a draft Sigma rule
│   ├── doc                    report or scaffold ADS detection-strategy documents
│   ├── test                   replay embedded rsigma.exemplars against their rules
│   ├── backtest               replay a corpus and diff per-rule fires vs expectations
│   ├── coverage               map rules onto ATT&CK; Navigator export + gap analysis
│   ├── scorecard              fuse backtest/coverage into keep/tune/retire verdicts
│   ├── visibility             score telemetry visibility (DeTT&CT + Navigator layer)
│   ├── hygiene                flag hygiene and retirement candidates
│   ├── condition              parse a condition expression, dump AST
│   ├── stdin                  parse a rule from stdin
│   └── migrate-sources        extract pipeline-embedded sources into standalone files
├── backend
│   ├── convert                emit backend-native queries from rules
│   ├── build                  convert every configured group into queries and manifests
│   ├── targets                list compiled-in backends
│   └── formats                list output formats for one backend
├── pipeline
│   ├── diff                   show how pipelines rewrite a rule before evaluation
│   └── resolve                offline source resolution + dry-run (`daemon` feature)
├── ruleset
│   ├── list                   list declared rulesets and their resolution status
│   ├── show                   show the documents a ruleset resolves to
│   ├── build                  materialize a ruleset with a lockfile
│   └── diff                   compare a ruleset with its lockfile
├── hunt                       (`hunt-postgres` feature for `--emit events`)
│   └── run                    hunt a PostgreSQL archive with converted rules
├── mcp                        (`mcp` feature)
│   └── serve                  run the Model Context Protocol server
├── config
│   ├── init                   scaffold a commented rsigma.yaml
│   ├── validate               check files for unknown keys and inactive sections
│   ├── show                   print the effective config with per-leaf sources
│   ├── schema                 emit the JSON Schema
│   ├── path                   list the config files that would be loaded
│   └── reload                 hot-reload a running daemon (POST /api/v1/reload)
├── taxii                      (`taxii-sync` feature)
│   ├── sync                   import a TAXII collection into a local store
│   └── store                  import a local STIX bundle file into a store
└── completions                print a shell completion script
```

## Exit codes

Every subcommand uses the same four-code scheme. Full table and CI patterns are in the [Exit Codes](../reference/exit-codes.md) reference and the [CI/CD guide](../guide/ci-cd.md#exit-codes).

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Findings: `eval --fail-on-detection`, `lint --fail-level`, `fmt --check`/`--diff`, `hygiene`/`scorecard --fail-on`, or per-source failures from `pipeline resolve` |
| `2` | Rule error: rules could not be parsed, compiled, or converted |
| `3` | Configuration error: bad pipeline file, malformed argument, unreachable daemon client call |

## Environment variables

| Variable | Effect | Applies to |
|----------|--------|------------|
| `RUST_LOG` | `tracing-subscriber` filter directive. Default `info`. | Any subcommand running with `--log-format`, or always for `engine daemon`. |
| `NO_COLOR` | Disable ANSI colors in human-readable output. Honored by `rule lint` and other commands that emit colored stderr. | All. |
| `NATS_CREDS`, `NATS_TOKEN`, `NATS_USER`, `NATS_PASSWORD`, `NATS_NKEY` | NATS authentication, mutually exclusive. | `engine daemon` with `--input nats://` or `--output nats://`. |
| `RSIGMA_CONSUMER_GROUP` | NATS JetStream consumer group name for horizontal scaling. | `engine daemon`. |
| `RSIGMA_API_TOKEN` | Bearer token for daemon-client calls that send auth (for example `engine incidents export`). | Selected daemon clients. |
| `RSIGMA_MCP_AUTH_TOKEN` | Bearer token for `mcp serve --http`. | `mcp serve`. |

See [Environment Variables reference](../reference/environment-variables.md) for the complete list, including the layered `RSIGMA_<SECTION>__*` config overrides.

## See also

- [Installation](../getting-started/installation.md) for how to obtain the binary.
- [Quick Start](../getting-started/quick-start.md) for the three-minute "run your first rule" path.
- [User Guide](../guide/evaluating-rules.md) for narrative walkthroughs of each command.
- [Feature Flags](../reference/feature-flags.md) for the `daemon`, `mcp`, and related Cargo features.
