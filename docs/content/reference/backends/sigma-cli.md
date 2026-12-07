---
description: "Reach Splunk, Elasticsearch, Kusto, QRadar, Loki, and 30+ pySigma backends from rsigma backend convert by delegating to an installed sigma-cli."
---

# sigma-cli delegation

{{ added "0.17.0" }}

rsigma converts a handful of targets natively (`postgres`, `lynxdb`, `fibratus`). For any other target, `rsigma backend convert` delegates to an external [sigma-cli](https://github.com/SigmaHQ/sigma-cli) when one is installed, so the full pySigma backend ecosystem (`splunk`, `elasticsearch`, `kusto`, `qradar`, `loki`, `crowdstrike`, and 30+ more) is reachable through the same `rsigma backend convert` command. This is a light subprocess wrapper, not an embedded Python interpreter: no Python runtime is required unless you actually convert to a delegated target.

## Resolution order

`rsigma backend convert -t <target>` resolves the target in this order:

1. **Native backend.** If rsigma has a native backend for the target (`postgres`/`postgresql`/`pg`, `lynxdb`, `fibratus`), it is used.
2. **Delegated to sigma-cli.** Otherwise, if a `sigma` executable is discoverable, rsigma runs `sigma convert` with the original rule files and a mapped flag set, and relays its output. The result is identical to running sigma-cli directly.
3. **Error.** If neither is available, the command exits with code `3` and prints guidance to install sigma-cli (or fix the discovery override).

Native backends always take precedence over sigma-cli for the same target name.

## Discovery

rsigma finds sigma-cli in this order:

1. The `RSIGMA_SIGMA_CLI` environment variable, when set to a path to the `sigma` executable. An empty value is treated as unset.
2. A bare `sigma` resolved on `PATH`.

A spawn that fails because the executable is missing is reported as "not found" with install guidance, rather than as a conversion failure.

## Installing sigma-cli

```bash
pipx install sigma-cli
sigma plugin install <target>   # e.g. splunk, elasticsearch, loki, kusto
```

Confirm what is installed:

```bash
sigma plugin list --plugin-type backend
rsigma backend targets           # lists native targets plus sigma-cli's
```

## Flag mapping

`rsigma backend convert` flags map almost 1:1 to `sigma convert`:

| rsigma flag | sigma-cli flag |
|-------------|----------------|
| `-t, --target <TARGET>` | `-t, --target` |
| `-f, --format <FORMAT>` | `-f, --format` |
| `-p, --pipeline <P>` (repeatable) | `-p, --pipeline` |
| `--without-pipeline` | `--without-pipeline` |
| `-s, --skip-unsupported` | `-s, --skip-unsupported` |
| `-O, --option key=value` | `-O, --backend-option key=value` |
| `-O correlation_method=<m>` | `-c, --correlation-method <m>` |
| `[RULES]...` | `INPUT...` |

`-O correlation_method=<m>` is the only transform: rsigma's option style becomes sigma-cli's dedicated `-c/--correlation-method` flag.

## Checks before delegating

{{ added "0.29.0" }}

rsigma reads the rules before it runs sigma-cli:

- **Unresolved placeholders.** pySigma cannot fill an [`expand` placeholder](../modifiers.md#placeholders-and-expand) from an event field, and some pySigma versions emit the placeholder as literal text. Without `-p`, a rule whose `expand` values still have a placeholder fails with the same `unresolved placeholder(s)` error as a native backend, naming the placeholders, the field and selection, and the filter rule that added them, and sigma-cli does not run. With `--skip-unsupported`, those rules are skipped with a warning and the rest are delegated. With `-p`, rules are delegated as they are, and pySigma resolves the placeholders or rejects the rule.
- **`fieldref`.** A rule that uses `fieldref` is delegated with a warning, `warning: rule '<title>' uses fieldref; the <target> backend's own field comparison applies, which may not match array elements as rsigma does`, because rsigma matches any value of either field (see [`fieldref`](../modifiers.md#fieldref)) and the target's query language decides what its comparison does.

- **Rules written back out.** {{ added "0.29.0" }} The rules left after `--skip-unsupported` skips some, and a ruleset passed to the MCP `convert_rules` tool, are written out as Sigma YAML for sigma-cli. Each document is parsed again and must read back with the same id, name, title, and custom attributes; one that would not fails the conversion with an error naming the rule, and sigma-cli does not run.

`backend build` groups and the MCP `convert_rules` tool apply the same checks; MCP reports the warnings under `rule_warnings`.

A `backend build` group is not delegated when sigma-cli would receive a `target`, `format`, `pipelines`, or `options` value from a project config file (`./rsigma.yaml`, `.rsigmarc`), because those values choose the pySigma backend and pipelines that run. The group fails with exit `3` before sigma-cli starts unless the operator passes `--allow-delegation` or sets `convert.allow_delegation: true`. See [`backend build`](../../cli/backend/build.md). {{ added "0.29.0" }}

## Output

sigma-cli's stdout is captured and routed through rsigma's normal output handling, so `-o <file>` and `--output-format json`/`ndjson` behave as they do for native backends. With an explicit `--output-format json`, delegated queries are wrapped as a single object `{ "target", "format", "engine": "sigma-cli", "queries": [ { "query": ... }, ... ] }`. With `--output-format ndjson`, each query is one line `{ "target", "format", "engine": "sigma-cli", "query": ... }`.

## Limitations

- **Per-rule directory output is native-only.** `-o <dir>/` (one file per rule) reuses a native backend's finalizer, which a delegated stream has no equivalent of, so delegated mode rejects a directory `--output`. Use a file path or stdout.
- **Pipeline shortcut names are not translated.** rsigma's builtin pipeline names (`ecs_windows`, `sysmon`) are not mapped to sigma-cli pipeline identifiers. In delegated mode, pass a sigma-cli pipeline name (see `sigma list pipelines`) or a YAML file path to `-p`.
- **CLI and (opt-in) MCP.** Delegation applies to `rsigma backend convert` (and `backend targets`/`backend formats`) unconditionally, and to the MCP `convert_rules` tool when the server runs with [`--allow-sigma-cli`](../../cli/mcp/serve.md) (off by default; delegated `path` inputs stay confined to `--rules-dir`, the subprocess is bounded by a 60s timeout and a 2-deep concurrency cap). The `rsigma_convert` library API converts with native backends only.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Conversion succeeded. |
| `2` | sigma-cli ran but exited non-zero (an unknown target, an unconvertible rule, and so on). Its stderr is relayed verbatim. Also a rule with unresolved `expand` placeholders and no `-p`, before sigma-cli runs. {{ added "0.29.0" }} |
| `3` | No native backend and sigma-cli was not found, a directory `--output` in delegated mode, or another CLI configuration error. |

## The rsigma plugin

{{ added "unreleased" }}

The [`pysigma-backend-rsigma`](../../guide/pysigma-backend.md) plugin adds four sigma-cli targets: `rsigma`, which emits rsigma [IR documents](../../guide/ir-documents.md), and `rsigma_postgres`, `rsigma_lynxdb`, and `rsigma_fibratus`, which convert through rsigma's native backends after the pySigma pipeline has run. Once the plugin is installed, `rsigma backend targets` lists them among the sigma-cli targets, and `rsigma backend convert -t rsigma` delegates to sigma-cli like any other sigma-cli target, applying sigma-cli's pipelines and printing the document. Load the document with `rsigma engine eval --rules`. For the native backends without pySigma pipelines, use `-t postgres`, `-t lynxdb`, or `-t fibratus` directly.

## See also

- [Rule Conversion](../../guide/rule-conversion.md#delegated-targets-sigma-cli) for the narrative workflow.
- [`backend convert`](../../cli/backend/convert.md), [`backend targets`](../../cli/backend/targets.md), [`backend formats`](../../cli/backend/formats.md).
- [PostgreSQL](postgres.md), [LynxDB](lynxdb.md), and [Fibratus](fibratus.md) for the native backends.
