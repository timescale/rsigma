---
description: "Reference for rsigma rule validate: parse and compile a Sigma rule file or a whole rule directory recursively, and report errors for CI gates."
---

# `rsigma rule validate`

{{ added "0.12.0" }}

Parse a Sigma rule file, or all Sigma rules in a directory (recursive), and report results.

## Synopsis

```text
rsigma rule validate [OPTIONS] [<PATH> | --ruleset <NAME>]
```

## Description

Parses a single Sigma file, or walks a directory and parses every `*.yml`/`*.yaml` Sigma file, with `rsigma-parser`, optionally applies one or more processing pipelines, and compiles each rule with the evaluator's compiler. Reports the counts on stdout (human summary by default). Pass `--output-format json|ndjson|table|csv|tsv` for a structured envelope or `PATH,STATUS,ERRORS` rows. Exits with code `2` if any rule fails to parse or compile. See [Output Formats](../../reference/output.md).

The parser reports two kinds of problems. A parse error drops the document: malformed YAML, a missing condition, conflicting modifiers, an unknown detection reference. A parse warning keeps the document but ignores an invalid value: a `status` or `level` outside the allowed set, a malformed `related` entry, or an unreadable `sigma-version`. Parse warnings are reported but do not fail validation unless you pass `--fail-level warning`. {{ added "0.25.0" }}

Correlation references are checked as compile errors too. A correlation fails validation when it references a rule `id` or `name` that no detection or correlation rule carries. A reference that resolves to more than one rule also fails validation, which happens when rules share the referenced `id` or `name`, or when one rule's `name` equals another rule's `id`. {{ added "0.24.0" }}

This is the cheapest CI gate: no events are evaluated, just rules and pipelines. Wire it as the first step of every detection-as-code pipeline before [`rule lint`](lint.md) and [`engine eval`](../engine/eval.md) fixture tests.

For narrative coverage see [Linting Rules](../../guide/linting-rules.md) and [CI/CD](../../guide/ci-cd.md).

## Flags

| Flag | Description |
|------|-------------|
| `<PATH>` | A Sigma YAML file, or a directory searched recursively for Sigma YAML files. Single files are accepted. Required unless `--ruleset` is set. {{ added "0.24.0" }} Each real file loads once, and links that resolve outside the directory are skipped and counted as parse warnings unless the global `--follow-external-links` is set ([Directory loading](../../reference/security.md#directory-loading)). {{ added "0.29.0" }} Also reads [IR documents](../../guide/ir-documents.md), alone or in directories and ruleset sources. {{ added "unreleased" }} |
| `--ruleset <NAME>` | Named ruleset from the configuration to validate instead of `PATH`. Conflicts with `PATH`. {{ added "0.28.0" }} |
| `--config <PATH>` | Path to an rsigma config file. Overrides config-file discovery. {{ added "0.28.0" }} |
| `-v, --verbose` | Show details for each file, not just the summary. With `--ruleset`, the per-document origin list covers the kept documents. {{ added "0.28.0" }} |
| `-p, --pipeline <PIPELINES>` | Processing pipeline(s) to apply. Builtin names (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`) or YAML file paths. Repeatable. |
| `--source <FILE_OR_DIR>` | External source file(s) or directory of source files. Repeatable. Same standalone `sources:` YAML shape as the daemon's `--source`. Required for meaningful `--resolve-sources` runs after the v0.19.0 removal of pipeline-embedded `sources:`. |
| `--resolve-sources` | Resolve and fetch every loaded dynamic source during validation. Sources must be reachable for validation to pass. |
| `--nats-creds`, `--nats-token`, `--nats-user`, `--nats-password`, `--nats-nkey`, `--nats-tls-cert`, `--nats-tls-key`, `--nats-tls-ca`, `--nats-require-tls` | NATS authentication and TLS for `type: nats` sources resolved by `--resolve-sources`, with the same meaning and environment variables (`NATS_CREDS`, `NATS_TOKEN`, `NATS_USER`, `NATS_PASSWORD`, `NATS_NKEY`) as on [`engine daemon`](../engine/daemon.md). With `--nats-require-tls`, a server that does not offer TLS fails validation before any credential or subscription is sent. Requires the `daemon-nats` feature. {{ added "0.29.0" }} `--nats-tls-ca` names the CA the server's certificate must chain to. {{ added "unreleased" }} |
| `--fail-level <FAIL_LEVEL>` | Lowest parse diagnostic severity that exits `2`: `error` (default) fails on parse errors and compile errors, and `warning` also fails on parse warnings. Same flag name and default as [`rule lint --fail-level`](lint.md). {{ added "0.25.0" }} |
| `--runtime-placeholders <POLICY>` | Rules that fill [`expand` placeholders](../../reference/modifiers.md#placeholders-and-expand) from event fields at match time are counted on the `Runtime placeholders:` line and listed with `-v` under every policy. `reject` also counts each of them as a compile error, so validation exits `2`. `allow` and `warn` (the default) report them without failing. Flag only; the config file does not set it. {{ added "0.29.0" }} |

## Examples

### Plain validation

```bash
rsigma rule validate rules/
```

Output:

```text
Parsed 24 documents from rules/
  Detection rules:   22
  Correlation rules: 2
  Filter rules:      0
  Parse errors:      0
  Parse warnings:    0
  Pipeline applied:  0 pipeline(s)
  Compiled OK:       24
  Compile errors:    0
  Runtime placeholders: 0
```

`Runtime placeholders` counts the rules that still fill `expand` placeholders from event fields after the pipelines ran; with a pipeline that defines them, it drops to `0`. Filter rules are merged into the rules they target before the pipelines run, as `engine eval` and `backend convert` do, so their compile errors and placeholders are reported too. The JSON envelope carries the count in `summary.runtime_placeholders` and the rules in `runtime_placeholders`. {{ added "0.29.0" }}

### Validate a single file

{{ added "0.24.0" }}

```bash
rsigma rule validate rules/windows/proc_creation_whoami.yml
```

A YAML syntax error in the file counts as a parse error and exits with code `2`, the same as a broken file inside a directory.

### Fail on parse warnings

{{ added "0.25.0" }}

```bash
rsigma rule validate rules/ --fail-level warning
```

A rule with `status: draft` still parses and compiles, so plain `rule validate` reports it under `Parse warnings` and exits `0`. With `--fail-level warning` the same run exits `2`. [`rule lint`](lint.md) reports the same value as an `invalid_status` error.

### Structured output

{{ added "0.25.0" }}

With `--output-format json`, the envelope carries `summary` (including `parse_errors` and `parse_warnings` counts), `parse_errors`, `parse_warnings`, and `compile_errors` arrays of messages. With `ndjson`, `table`, `csv`, or `tsv`, each finding is one row whose `status` is `parse_error`, `parse_warning`, or `compile_error`, and a clean run emits a single `ok` row.

### Validate with a pipeline applied

```bash
rsigma rule validate rules/ -p pipelines/ecs.yml
```

Catches rules that reference fields the pipeline drops or renames in an incompatible way.

### Strict CI: also exercise dynamic sources

```bash
rsigma rule validate rules/ -p pipelines/dynamic.yml --source sources.yml --resolve-sources
```

The job fails with exit `3` if any HTTP, file, or command source is unreachable. Use this on PR builds for repos that ship dynamic pipelines.

### Verbose per-file output

```bash
rsigma rule validate rules/ -v
```

Lists each parse error, parse warning, and compile error under its own heading after the summary.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Every rule parsed and compiled. Parse warnings do not change the exit code unless `--fail-level warning` is set. |
| `2` | At least one parse or compile error, or at least one parse warning with `--fail-level warning`. Under `--runtime-placeholders reject`, a rule with runtime placeholders is a compile error. {{ added "0.29.0" }} |
| `3` | Pipeline file could not be loaded, `--source` load failure, `--resolve-sources` failed on a dynamic source, or the binary lacks the `daemon` feature needed for source resolution. |

## See also

- [`rule lint`](lint.md) for the spec-conformance gate ({{ rsigma.lint.rules }} lint rules, auto-fix).
- [`rule parse`](parse.md) for a single-file AST dump.
- [Linting Rules](../../guide/linting-rules.md) and [Processing Pipelines](../../guide/processing-pipelines.md).
- [CI/CD](../../guide/ci-cd.md) for the validate/lint/eval pipeline pattern.
