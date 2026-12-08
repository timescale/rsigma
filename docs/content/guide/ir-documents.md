---
description: "rsigma IR documents: lower Sigma rules to versioned JSON with rule lower, load them wherever rules load, and forward pySigma pipeline state."
---

# IR Documents

{{ added "0.30.0" }}

An IR document is a versioned JSON file that carries lowered detection rules and correlations: the intermediate representation rsigma compiles, with filters and pipelines already applied. It is the interchange format between rsigma and other producers. pySigma writes it through the [pySigma backend](pysigma-backend.md), `rsigma rule lower` writes it from Sigma YAML, and rsigma loads it wherever it loads Sigma YAML.

Use a document when rules are produced by another tool (a pySigma pipeline, a generator, an agent), when you want to ship rules with every transformation already applied, or when you want a schema-checked, machine-friendly form of a rule set. Keep authoring in Sigma YAML: a document is an output, not a replacement for the rule files.

## Producing a document

`rsigma rule lower` prints rules, directories, or a named ruleset as one document. It merges filters into the rules they target and applies processing pipelines first, exactly as conversion does, so the document holds no filters and needs no pipeline at load time:

```bash
rsigma rule lower rules/ --output-format ndjson > rules.json
rsigma rule lower --ruleset production -p sysmon > rules.json
```

By default the command is strict: a rule file that fails to parse, or a rule or correlation that cannot be lowered, prints an error and exits with code `2`. `--skip-unsupported` skips it with a warning, and also skips every correlation that references it, directly or through another skipped correlation. See [`rsigma rule lower`](../cli/rule/lower.md) for every flag. The MCP `lower_rules` tool and the Python `rsigma.lower` function produce the same document.

## The envelope

Every document starts with four envelope keys:

```json
{
  "format": "rsigma-ir",
  "ir_schema_version": 4,
  "producer": "rsigma 0.30.0",
  "rules": [],
  "correlations": []
}
```

| Key | Meaning |
|-----|---------|
| `format` | Always `"rsigma-ir"`. |
| `ir_schema_version` | The IR schema version the document was written for. rsigma loads only its own version. |
| `producer` | Optional and informational, such as `rsigma 0.30.0` or `pysigma-backend-rsigma 0.30.0 (pySigma 2.4.0)`. |
| `$schema` | Optional JSON Schema URI for editors. rsigma never writes it and keeps it when it rewrites a document. |

A document from another schema version fails before any rule is read, with a message that names both versions and the producer (`an unknown producer` when the document has none):

```text
IR schema version 3 is not supported; this rsigma reads version 4. The document was written by an unknown producer. Regenerate it with a matching version
```

Regenerate the document with a producer of the same rsigma version. The pySigma backend and the `rsigma` Python package carry the rsigma version for this reason.

## The JSON Schema

The committed schema is [`crates/rsigma-ir/schema/ir-document.schema.json`](https://github.com/timescale/rsigma/blob/main/crates/rsigma-ir/schema/ir-document.schema.json). Every object in it is closed, so a validator flags a misspelled key the same way rsigma does. Point `$schema` at it to get completion and validation in an editor's JSON support:

```json
{
  "$schema": "https://raw.githubusercontent.com/timescale/rsigma/main/crates/rsigma-ir/schema/ir-document.schema.json",
  "format": "rsigma-ir",
  "ir_schema_version": 4,
  "rules": [],
  "correlations": []
}
```

## How documents are recognized

A file is an IR document when its extension is `.json` and its content is a JSON object that declares `"format": "rsigma-ir"` (or an `ir_schema_version`). A truncated document, or several documents concatenated in one file, still counts when the file contains `"rsigma-ir"`, so it reports a load error instead of being skipped. Any other JSON file, such as `package.json`, is not a rule file, so directory walks ignore it as before. A Sigma rule saved with a `.json` extension still parses as Sigma.

Inline text (MCP `yaml` input, `rule stdin`, Python functions that take text) has no file name, so it counts only when it is one complete, well-formed document. YAML that mentions `rsigma-ir` is never taken for a document.

A file may hold several concatenated documents, which is what sigma-cli writes for a multi-rule YAML file. They are merged into one: rules, then correlations, in order of first appearance, with exact duplicates dropped.

## Where documents work

Documents work anywhere rules are read, alone or mixed with Sigma YAML in a directory or ruleset:

- Collection commands: `engine eval`, `engine explain`, `rule validate`, `rule parse`, `rule stdin`, `rule fields`, `rule tune`, `rule doc`, `rule test`, `rule backtest`, `rule coverage`, `rule visibility`, `rule hygiene`, `hunt run`, `pipeline diff`, `backend convert`, and `backend build`.
- [Rulesets](rulesets.md): sources may hold documents, and `ruleset build` writes their rules as Sigma YAML.
- `engine daemon`: the initial load and every reload. Editing a `.json` document under a rules directory, or a document named as a rule file, triggers a hot reload like a YAML change. A `.json` change anywhere else keeps its previous behavior.
- Delegated sigma-cli conversion: sigma-cli reads only YAML, so `backend convert` loads the documents and hands sigma-cli their rules as one staged Sigma YAML file.

```bash
rsigma engine eval --rules rules.json < events.ndjson
rsigma rule validate out/
rsigma engine daemon --rules out/
```

## Strict loading

Documents are machine-generated, so rsigma loads them strictly:

- An unknown key anywhere in the document fails it with `unknown key '<path>' in IR document`, instead of being ignored. Keys under `logsource` are free-form, as in YAML.
- Loading is all-or-nothing per document. The first rule or correlation that does not raise back to Sigma fails the whole document with `cannot load IR rule '<id or title>' at /rules/<i>: <reason>`. A correlation is checked like a parsed one: its timespan must match its `original` text, extended condition identifiers must be in `rules`, and a `session` window needs a gap.
- A leading byte order mark is stripped, and nesting deeper than the IR allows fails before decoding starts.
- In a directory or ruleset, a document that fails becomes a file diagnostic like a broken YAML file, and the other files still load. A document named directly on the command line exits with the command's rule error code.

## Lint, fix, format, and scaffold

The source-text commands treat a document's rules as its source:

- `rule lint` raises each rule and correlation to Sigma and lints it. A finding's path starts with its entry, such as `/rules/1/tags`, and cross-file checks see the rules of every document in the directory. A document that cannot be loaded is one [`ir_document_error`](../reference/lint-rules.md) finding. `--schema` validates each raised rule.
- `rule lint --fix` applies the safe fixes to the raised rules and writes the document back as canonical JSON.
- `rule fmt` rewrites a document as canonical JSON: sorted keys, two-space indentation, and a trailing newline. Concatenated documents are merged into one. See [Formatting Rules](formatting-rules.md#ir-documents).
- `rule doc --scaffold` on a document with exactly one detection rule prints the ADS template as `custom_attributes`, and `--in-place` adds the missing keys to that rule.

```bash
rsigma rule lint rules.json
rsigma rule lint --fix rules.json
rsigma rule fmt --write rules.json
```

## Pipelines and documents

A document is usually already transformed by its producer. Engine pipelines given with `-p` still apply to the rules raised from it, so pass only pipelines the producer did not apply; applying the same field mapping twice maps fields that are already mapped.

## Pipeline state

pySigma pipelines can set state, such as the SQL table a backend targets. The IR has no state field, so producers write non-empty state as the `rsigma.pipeline_state` custom attribute, a mapping, on each rule and correlation. rsigma's native conversion backends seed their pipeline state from that attribute, then apply any rsigma pipelines over it, so a key set by an rsigma pipeline wins over a document key:

```bash
# The document carries {"table": "proc"} in rsigma.pipeline_state.
rsigma backend convert -t postgres --without-pipeline rules.json
```

A value that is not a mapping is a conversion error. The evaluator ignores the attribute, and the linter does not flag it. See [Converting IR documents](rule-conversion.md#converting-ir-documents).

## pySigma

Install the backend and sigma-cli with `pip install pysigma-backend-rsigma sigma-cli`, or run `sigma plugin install rsigma` if you already have sigma-cli. Then:

```bash
sigma convert -t rsigma rules/ -o rules.json
sigma convert -t rsigma rules/ --output-dir out --output-filename-template "{stem}.json"
rsigma engine eval --rules out/ < events.ndjson
```

With `-o`, the default format merges every rule into one document. With `--output-dir`, each source file gets its own self-contained document (a correlation's file also holds the rules it references), so every file loads on its own and the directory loads as a whole. The `text` format emits one canonical JSON document per rule as a line, which rsigma reads as concatenated documents. See the [pySigma backend guide](pysigma-backend.md) for what carries over, the matcher, and native targets.

## MCP and editors

Every MCP tool that reads rules accepts a document inline or by path, and the `lower_rules` tool mirrors `rsigma rule lower`. See [MCP Server](mcp-server.md#ir-documents).

The language server diagnoses, formats, and fixes documents: decode errors land on their JSON line and column, lint and compile findings land on their entry, formatting returns the canonical JSON, and a fix-all code action applies the safe lint fixes. Completion and hover come from the editor's JSON support through `$schema`. The VS Code extension activates on JSON files and leaves JSON that is not an IR document alone. See [VS Code and Cursor](../editors/vscode.md) and [Neovim, Helix, Zed](../editors/neovim.md).

## See also

- [`rsigma rule lower`](../cli/rule/lower.md)
- [Rule Conversion](rule-conversion.md)
- [pySigma Backend](pysigma-backend.md)
- [Security: IR documents](../reference/security.md#ir-documents)
