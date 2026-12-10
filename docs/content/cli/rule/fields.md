---
description: "Reference for rsigma rule fields: list every field referenced by a directory of Sigma rules, to check rules against the fields your logs carry."
---

# `rsigma rule fields`

{{ added "0.12.0" }}

List all fields referenced by a directory of Sigma rules.

## Synopsis

```text
rsigma rule fields [OPTIONS] [--rules <RULES> | --ruleset <NAME>]
```

## Description

Walks every rule under `--rules`, optionally applies one or more processing pipelines, then prints a table by default (or uses `--output-format json|ndjson|csv|tsv` when set) of every distinct field name those rules touch, sorted by name, with the count of rules that reference each field and the kinds of rule it appears in (`detection`, `correlation`, `filter`). The table is preceded on stderr by a summary line of rule, pipeline, and field counts. `--json` is a deprecated alias for `--output-format json`.

Useful for two operational tasks: confirming your event schema covers every field a ruleset depends on (so you know which fields a pipeline must produce or map to), and auditing rule sets before deploying them against a specific log source.

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-r, --rules <RULES>` | required unless `--ruleset` | Path to a Sigma rule file or directory of rules. Conflicts with `--ruleset`. Also reads [IR documents](../../guide/ir-documents.md), alone or in directories and ruleset sources. {{ added "0.30.0" }} |
| `--ruleset <NAME>` | none | Named ruleset from the configuration to inspect instead of `--rules`. Conflicts with `--rules`. {{ added "0.28.0" }} |
| `--config <PATH>` | discovery | Path to an rsigma config file. Overrides config-file discovery. {{ added "0.28.0" }} |
| `-p, --pipeline <PIPELINES>` | unset | Processing pipeline(s) to apply before extracting fields. Builtin names (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`) or YAML file paths. Repeatable. When set, fields are reported after the pipeline rewrite (so an `ecs_windows` pipeline against Sysmon rules will show `process.command_line`, not `CommandLine`). |
| `--no-filters` | off | Exclude fields that only appear in filter rules. |
| `--json` | off | Deprecated alias for `--output-format json`. |

## Examples

### Audit fields used by a Sigma corpus

```bash
rsigma rule fields -r rules/
```

```text
Rules: 10 detection, 0 correlation, 0 filter | Pipelines: 0 | Unique fields: 8

FIELD               RULES  SOURCES
------------------  -----  ---------
CommandLine             6  detection
EventID                 1  detection
Image                   5  detection
User                    1  detection
eventName               1  detection
eventSource             1  detection
eventType               1  detection
target.displayName      1  detection
```

### See fields as they will look after a pipeline rewrite

```bash
rsigma rule fields -r rules/ -p ecs_windows
```

Outputs ECS-mapped field names (`process.command_line`, `process.executable`, `user.name`, etc.).

### Machine-readable output for tooling

```bash
rsigma rule fields -r rules/ --output-format json | jq '.fields[].field'
```

### Cross-check against an event schema

```bash {sandbox-exit=1}
rsigma rule fields -r rules/ --output-format json --no-filters \
    | jq -r '.fields[].field' > rule-fields.txt
diff <(sort rule-fields.txt) <(sort schema-fields.txt)
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success. Rules that fail to parse are reported as a stderr warning and skipped, as long as at least one rule loads. |
| `2` | Rules path could not be read, or every rule failed to parse. {{ added "unreleased" }} |
| `3` | Pipeline file could not be loaded. |

For a strict gate that fails on per-rule parse or compile errors, use [`rule validate`](validate.md).

## See also

- [Processing Pipelines](../../guide/processing-pipelines.md) for `-p` semantics.
- [Rule Conversion](../../guide/rule-conversion.md#skipping-unsupported-rules) for using `rule fields` to audit before converting to PostgreSQL.
- [`rule lint`](lint.md) for spec-conformance checks on the same rule set.
