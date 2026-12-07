---
description: "Reference for rsigma rule lower: lower Sigma rules, directories, or rulesets to a versioned IR JSON document for rsigma and pySigma."
---

# `rsigma rule lower`

{{ added "unreleased" }}

Lower Sigma rules to a versioned IR JSON document.

## Synopsis

```text
rsigma rule lower [OPTIONS] <PATH>...
rsigma rule lower [OPTIONS] --ruleset <NAME>
```

## Description

Loads one or more rule files, directories, or a named ruleset, merges filters into the rules they target, applies the processing pipelines, and prints a single IR document. Inputs may themselves be IR documents, so lowering a document again gives the same document.

The command is strict by default. A rule file that fails to parse prints `error: <file>: <error>` on stderr, and a rule or correlation that cannot be represented in the IR prints `error: rule '<title>': <error>`. In either case nothing is printed on stdout and the command exits with code `2`. With `--skip-unsupported`, a file that fails to parse prints `warning: skipping <file>: <error>`, each rule that cannot be lowered prints `warning: skipping rule '<title>': <error>`, and the document of everything else prints. A correlation that references a skipped rule or a skipped correlation is skipped with a warning too, through any chain of correlations.

The document has `format: "rsigma-ir"` and `ir_schema_version: 4`, and its `producer` is `rsigma <version>`. Object keys are sorted, so the output is stable across runs. See [IR Documents](../../guide/ir-documents.md) for the envelope, loading, and pipeline-state forwarding.

## Flags

### Input

| Flag | Description |
|------|-------------|
| `<PATH>...` | One or more Sigma rule files, IR documents, or directories. Required unless `--ruleset` is given. Conflicts with `--ruleset`. |
| `--ruleset <NAME>` | Lower a named ruleset from the configuration instead of paths. Without `-p`, the ruleset's own pipelines apply. |
| `--config <PATH>` | Path to an rsigma config file. Overrides config-file discovery. |
| `-p, --pipeline <PIPELINE>` | Processing pipeline to apply before lowering: a builtin name (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`) or a YAML file path. Repeatable. |
| `--skip-unsupported` | Skip rule files that fail to parse and rules that cannot be lowered, and print a warning for each. Correlations that reference a skipped rule or correlation are skipped too. |

### Output

| Flag | Description |
|------|-------------|
| `--output-format <FORMAT>` | `json` (pretty on a terminal, compact when an explicit `json` is piped), `ndjson` (one compact document), or a table format (warns and falls back to pretty JSON). |
| `-q, --quiet` | Suppress progress and statistics on stderr. |

## Examples

Lower a rule file and evaluate events against the document:

```bash
rsigma rule lower rule.yml --output-format ndjson > rule.json
rsigma engine eval --rules rule.json < events.ndjson
```

Lower a ruleset with a builtin pipeline and a pipeline file:

```bash
rsigma rule lower --ruleset production -p sysmon -p field-mapping.yml --output-format ndjson > rules.json
```

Keep going when a rule is unsupported:

```bash
rsigma rule lower rules/ --skip-unsupported --output-format ndjson > supported.json
```

Check that a document round-trips: lowering it again gives the same bytes.

```bash
rsigma rule lower rules/ --output-format ndjson > first.json
rsigma rule lower first.json --output-format ndjson > second.json
diff first.json second.json
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | The document was printed, including when `--skip-unsupported` skipped rules. |
| `2` | A rule path is missing or unreadable, an IR document named on the command line cannot be loaded, no rules were found, or, without `--skip-unsupported`, a rule file failed to parse or a rule or correlation could not be lowered. |
| `3` | Configuration error: an unknown or broken ruleset, an unreadable config file, or a pipeline that fails to load. |

## See also

- [IR Documents](../../guide/ir-documents.md)
- [`rsigma rule lint`](lint.md)
- [`rsigma rule fmt`](fmt.md)
- [MCP `lower_rules` tool](../../guide/mcp-server.md)
