---
description: "Reference for rsigma rule lint: lint Sigma rules against the v2.1.0 specification with built-in checks, severity levels, suppressions, and auto-fix."
---

# `rsigma rule lint`

{{ added "0.12.0" }}

Lint Sigma rules against the v2.1.0 specification with {{ rsigma.lint.rules }} built-in checks.

## Synopsis

```text
rsigma rule lint [OPTIONS] <PATH>
```

## Description

Reads one rule file or every `*.yml`/`*.yaml` in a directory, runs each rule through the linter's check pipeline, and reports findings on stdout. Each finding has a severity (`error`, `warning`, `info`, `hint`), a rule ID, a message, and a JSON-pointer location.

{{ rsigma.lint.autofix }} of the {{ rsigma.lint.rules }} rules carry safe auto-fixes; pass `--fix` to apply them in place. The command also supports optional JSON schema validation, three suppression tiers (CLI, config file, inline comments), and a tiered `--fail-level` for CI gating.

For the narrative version with the full lint-rule catalog and CI patterns see [Linting Rules](../../guide/linting-rules.md).

### Collections

{{ added "unreleased" }}

Multi-document YAML files apply `action: global`, `action: repeat`, and `action: reset` the same way as [`rule validate`](validate.md) before checks run. A following document inherits fields from the active global template, so a rule that only declares a condition still has its inherited `logsource` and selections linted as one complete document. Pure action fragments are not treated as standalone rules (exemplar checks still run on them). Finding line spans prefer the document that produced the finding; when a field is missing there, the span follows the collection inheritance chain (for `action: repeat`, each previous emit and that emit's active global, then the current emit's global), not an unrelated earlier sibling. {{ added "unreleased" }} See [Action chains](../../guide/formatting-rules.md#action-chains) for how those actions compose.

## Flags

### Input

| Flag | Description |
|------|-------------|
| `<PATH>` | Path to a Sigma rule file or a directory of rules (recursive). Hidden directories are skipped, each real file is linted once, and links that resolve outside the directory are reported as `skipped_path` instead of being read, unless the global `--follow-external-links` is set ([Directory loading](../../reference/security.md#directory-loading)). {{ added "0.29.0" }} Also lints [IR documents](../../guide/ir-documents.md): each rule and correlation in a document is raised to Sigma and linted, findings name the entry (`/rules/0/tags`), `--fix` rewrites the document as canonical JSON, `--schema` validates each raised rule, and a document that cannot be loaded is one `ir_document_error` finding. {{ added "0.30.0" }} |
| `--exclude <GLOB>` | Exclude paths matching a glob (relative to `<PATH>`). Repeatable: `--exclude "config/**" --exclude "**/unsupported/**"`. |

### Output

The wire format and color resolution are controlled by the global `--output-format`, `--color`, `--quiet`, and `--no-stats` flags documented in the [CLI overview](../index.md#global-flags); `rule lint` adds one local flag below.

| Flag | Default | Description |
|------|---------|-------------|
| `-v, --verbose` | off | Show details for all files, including those with zero findings. |

The human-readable table renderer is the default when `--output-format` is unset; `rule lint` does not use the TTY-aware NDJSON fallback. It writes control characters in messages and file paths (file headers, verbose `OK` lines, and `--fix` messages) as visible escapes such as `\x1b`, so a rule or file name cannot send escape sequences to the terminal. {{ added "0.29.0" }} When `--output-format` is set explicitly, the machine renderers take over:

| Format | What it emits |
|--------|--------------|
| `json` | A JSON envelope with `summary` (`files_checked`, `files_failed`, `errors`, `warnings`, `infos`) and a flat `findings` array. Pretty-printed. |
| `ndjson` | One `{"path", "severity", "rule", "message", "line"}` object per finding, no envelope. Stream-friendly for `jq`. |
| `csv`, `tsv` | One header row plus one row per finding (`PATH,SEVERITY,RULE,LINE,MESSAGE`). Stream-friendly for spreadsheet tools. |

`--quiet`/`-q` suppresses both the "Loaded lint config: …" stderr progress line and the trailing "Checked N file(s) …" summary on stdout; findings still print. `--no-stats` keeps the progress line but drops the summary.

### Severity gate

| Flag | Default | Description |
|------|---------|-------------|
| `--fail-level <LEVEL>` | `error` | Minimum severity that causes exit `1`. `error` fails on errors only; `warning` fails on warnings or errors; `info` fails on any finding (info, warning, error). Hint never fails. |

### Suppression

| Flag | Description |
|------|-------------|
| `--disable <IDS>` | Disable specific lint rules. Comma-separated: `--disable missing_author,missing_description`. |
| `--config <PATH>` | Path to a `.rsigma-lint.yml`. If unset, ancestors of `<PATH>` are searched, no higher than the working directory for a relative path or your home directory for an absolute one, and a discovered file above the checkout that another account could have written is skipped. {{ added "0.29.0" }} |
| `--tag-namespace <NS>` | Allow an additional tag namespace (repeatable). Tags using the given namespace no longer trigger `unknown_tag_namespace`. Example: `--tag-namespace myorg --tag-namespace internal`. |

Inline `# rsigma-disable` and `# rsigma-disable-next-line` comments also work; see [Linting Rules: suppression](../../guide/linting-rules.md#suppression-three-tiers).

### Pipelines

| Flag | Description |
|------|-------------|
| `-p, --pipeline <PIPELINE>` | Processing pipeline for the [`unresolved_placeholder`](../../reference/lint-rules.md#unresolved_placeholder) check: a builtin name or a YAML file path (repeatable). Replaces the `pipelines:` list of the lint config. Without pipelines the check does not run. {{ added "0.29.0" }} |

### Auto-fix

| Flag | Description |
|------|-------------|
| `--fix` | Apply safe auto-fixes in place. Uses `yamlpath`/`yamlpatch` to preserve formatting and comments. Files that resolve outside the linted path, such as a symlinked rule or a file under a symlinked directory, are reported and left unchanged. {{ added "0.29.0" }} Each fix prefers the YAML document whose lines contain the finding's span, then falls back to later documents if that patch cannot land; a finding without a span is applied only in a single-document file, so a missing location cannot rewrite an unrelated later field. `Remove` fixes that target an `action: global` / `reset` template fail without searching other documents, so a shared inherited field is not deleted from the template and a sibling override of the same path is not removed either. {{ added "unreleased" }} Renamed keys are quoted when YAML needs it, and a fix is kept only when the document then reads back as exactly that edit with no new parse error; any other fix is counted as failed and leaves the file as it was. {{ added "0.29.0" }} Keys are found by the text YAML reads, whatever their style: plain, single-quoted with `''`, double-quoted with escapes, or an explicit `? ` key (including a block scalar), so a rename edits exactly that key and never another one with the same text between its quotes. {{ added "0.29.0" }} |

### JSON schema validation

| Flag | Description |
|------|-------------|
| `-s, --schema <SCHEMA>` | Validate each rule against a JSON schema. `default` downloads the official SigmaHQ schema (cached for 7 days), or pass a path to a local schema file. The download follows the `default` [egress policy](../../reference/security.md#cli-downloads) and the environment's proxy settings; a build without the `daemon` (or `ocsf`) feature fetches the fixed SigmaHQ URL directly and follows no redirects. {{ added "0.29.0" }} Findings appear as the `schema_violation` lint rule and respect the suppression mechanisms. Multi-document collections are validated after the same `action: global` merge as lint. Soft collection-action errors and merge failures (unknown `action`, `MergeTooDeep`, and similar) stay on the normal lint pass as `yaml_parse_error` and are not re-emitted by `--schema`. {{ added "unreleased" }} |

## Examples

### Run the default `error`-level gate

```bash
rsigma rule lint rules/
```

```text
Checked 1 file(s): 1 passed, 0 failed (0 error(s), 0 warning(s), 1 info(s))
```

### Find placeholders a pipeline leaves for match time

{{ added "0.29.0" }}

```bash
rsigma rule lint rules/ -p pipelines/known-dcs.yml
```

Each `|expand` item whose placeholders `known-dcs.yml` does not define is reported as `unresolved_placeholder`.

### Stricter gate for shared repos

```bash
rsigma rule lint rules/ --fail-level warning
```

### Apply safe fixes in place, then commit

```bash
rsigma rule lint rules/ --fix
git diff
```

### Validate against the official Sigma schema

```bash {sandbox="The sandbox has no internet access to download the SigmaHQ schema"}
rsigma rule lint rules/ --schema default
```

### Suppress specific rules in CI

```bash
rsigma rule lint rules/ --disable missing_author,missing_description --fail-level info
```

### Verbose per-file output

```bash
rsigma rule lint rules/windows/whoami.yml -v
```

```text
rules/windows/whoami.yml
  info[missing_description]: missing recommended field 'description'
    --> /description
  info[missing_author]: missing recommended field 'author'
    --> /author

────────────────────────────────────────────────────────────
Checked 1 file(s): 1 passed, 0 failed (0 error(s), 0 warning(s), 2 info(s))
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | No findings at or above `--fail-level`. |
| `1` | At least one finding at or above `--fail-level`. |
| `2` | The rules path could not be read. |
| `3` | Schema file read/download/parse/compile error, bad config, or other CLI configuration error. |

## See also

- [Linting Rules](../../guide/linting-rules.md) for the full rule catalog, suppression tiers, and CI patterns.
- [`rule validate`](validate.md) for the cheaper parse-and-compile gate.
- [Lint Rules reference](../../reference/lint-rules.md) for the complete {{ rsigma.lint.rules }}-rule catalog.
- [CI/CD](../../guide/ci-cd.md#fail-level-for-rule-lint) for pre-commit hooks and pipeline patterns.
