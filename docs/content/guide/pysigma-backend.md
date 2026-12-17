---
description: "Run pySigma output on rsigma: emit IR documents with sigma convert, match events with RSigmaMatcher, and use native targets, validators, and pipelines."
---

# pySigma Backend

{{ added "0.30.0" }}

`pysigma-backend-rsigma` connects pySigma and rsigma. pySigma stays the authoring frontend, with its pipelines, filters, and plugins, and rsigma becomes the execution target: the backend turns a pySigma rule collection into an rsigma [IR document](ir-documents.md) that every rsigma command loads. The package also ships a matcher, native conversion targets, validators, and pipeline factories built on the rsigma engine.

## Install

```bash
pip install pysigma-backend-rsigma
```

With [sigma-cli](https://github.com/SigmaHQ/sigma-cli) installed, you can install the backend from the [pySigma plugin directory](https://github.com/SigmaHQ/pySigma-plugin-directory) instead. `sigma plugin list` shows it as `rsigma`, and sigma-cli picks the release compatible with its pySigma:

```bash
sigma plugin install rsigma
```

The backend itself is pure Python and needs only pySigma 2.4 or newer. Two extras add rsigma. `sigma plugin install` installs neither, so add them with pip:

| Extra | Installs | Needed for |
|-------|----------|-----------|
| `engine` | the [`rsigma` Python bindings](../library/python.md) | `RSigmaMatcher`, the validators, the pipeline factories, and in-process native targets |
| `cli` | the `rsigma-cli` wheel (the `rsigma` binary) | native targets without the bindings, and loading the output with `rsigma` |

```bash
pip install "pysigma-backend-rsigma[engine,cli]"
```

The `sigma convert` and `sigma list` commands below come from [sigma-cli](https://github.com/SigmaHQ/sigma-cli), which the backend does not install: add it with `pip install sigma-cli`. Without extras, `sigma convert -t rsigma` works fully, and native targets use an `rsigma` binary found on the system. `sigma list targets` lists `rsigma`, `rsigma_postgres`, `rsigma_lynxdb`, and `rsigma_fibratus`.

## Emit IR documents

`RSigmaBackend` is the `rsigma` target. Convert with sigma-cli, then load the output in rsigma:

```bash
sigma convert -t rsigma --without-pipeline rules/ -o rules.json
rsigma engine eval --rules rules.json < events.ndjson
```

- With `-o` or stdout, the default format merges every rule and correlation into one document.
- With `--output-dir`, sigma-cli writes one file per source file. Pass `--output-filename-template "{stem}.json"`, because sigma-cli's default `{stem}.txt` is not recognized as a rule file. Each file is a self-contained document (a correlation's file also carries the rules it references), so every file loads on its own and the directory loads as a whole:

  ```bash
  sigma convert -t rsigma --without-pipeline rules/ --output-dir out --output-filename-template "{stem}.json"
  rsigma engine eval --rules out/ < events.ndjson
  rsigma rule lint out/
  ```

- `-f text` emits one canonical JSON document per rule as one line of text. Untransformed, the lines are concatenated documents that rsigma loads; the format exists for query postprocessing and string finalizers.

The documents carry the pySigma pipeline's work, so do not pass the same field mapping to rsigma with `-p` again.

## What carries over

Every pySigma rule feature reaches rsigma:

- **Modifiers.** pySigma applies them before the backend runs, so wildcards, regular expression flags, CIDR, comparisons, `exists`, `fieldref`, timestamp parts, `expand`, and the encodings (`base64`, `base64offset`, `wide`, `windash`, and so on) arrive already resolved.
- **Pipelines.** Field mappings, conditions, and every other transformation apply as in pySigma. Pipeline state, such as `set_state` for the table a SQL backend uses, is written as the `rsigma.pipeline_state` custom attribute, which rsigma's native backends read; a rule that already sets that attribute keeps its own keys.
- **Query expressions.** A `QueryExpressionPlaceholderTransformation` becomes an `expand` placeholder for rsigma to resolve, and the target query template is dropped. Supply the values with an rsigma pipeline passed to `rsigma ... -p`, such as `rsigma engine eval --rules rules.json -p admins.yml`:

  ```yaml
  name: admins
  vars:
      admins: [alice, bob]
  transformations:
      - type: value_placeholders
  ```

- **Postprocessing and finalizers.** Query postprocessing items see each rule's document as canonical JSON text. With the default format, the result must still be an IR document, or conversion fails with `query postprocessing turned the IR document of rule '<title>' into text that is not an IR document; use -f text to keep the postprocessed text`. With `-f text`, the postprocessed text is returned as is. Finalizers run on the list of per-rule documents (default format) or per-rule strings (`text`); `ConcatenateQueriesFinalizer` needs `-f text`. sigma-cli's `--output-dir` path does not run finalizers, as for every backend.
- **Filters.** pySigma merges filters into the rules they target before the backend runs.
- **Correlations.** All eight types, extended conditions, aliases, chained correlations, and `generate`. `window:` and `gap:` inside the `correlation:` section are kept by pySigma 2.4 and mapped, and so are the `rsigma.window` and `rsigma.gap` attributes, which win when both are set. `window: session` needs a gap.
- **`rsigma.*` attributes.** pySigma keeps unknown top-level rule keys in `custom_attributes`, so `rsigma.timestamp_field`, `rsigma.window`, and every other `rsigma.*` key reach the engine whether written at the top level or set with `set_custom_attribute`. Custom attribute values must be representable as JSON (strings, booleans, numbers, `null`, lists, string-keyed mappings, dates, and UUIDs); anything else fails the rule with `SigmaValueError`.
- **`N of` selectors.** `2 of selection_*` and other counts are kept as selectors, so rsigma reports the same matched selections as for the YAML (see the next section).
- **Array paths.** With `sigma-version: 3`, `connections[any].ip|cidr: 10.0.0.0/8` and the other [array matching](array-matching.md) paths become array matchers. Field mappings apply to the full bracketed name before the path is decoded.

## What pySigma cannot pass on

One construct never reaches the backend: a mapping-form array block, where a YAML mapping is the value of a bracketed key. pySigma rejects it while loading the rule, before any backend runs:

```text
SigmaTypeError: Unsupported type: <class 'dict'>
```

Two ways around it:

- Rewrite the block in path form when every field is scalar: `connections[any]: {ip|cidr: 10.0.0.0/8}` becomes `connections[any].ip|cidr: 10.0.0.0/8`. For one field under `[any]` the two are equivalent. With several fields they are not: a block requires one array element to match every field, while separate paths let different elements match each one.
- Lower the rule with `rsigma rule lower` and load that document next to the pySigma output. Directories and rulesets accept both.

`N of` conditions with a count other than 1 load in pySigma, because conditions are parsed lazily, and the backend parses conditions with rsigma's grammar, so they convert. No pySigma 2.4 processing transformation or condition parses the condition, so pipelines apply to these rules. Anything else that parses the condition with pySigma's grammar rejects them with `SigmaConditionError: Expected end of text, found 'of'`: the `dangling_detection` and `dangling_condition` validators, `sigma check`, other pySigma backends, and pySigma's `SigmaMatcher`.

## Versions

`pysigma-backend-rsigma`, `rsigma`, `rsigma-cli`, and the `rsigma` binary share one version number, and the extras pin the exact matching version. Documents declare `ir_schema_version` 4, and an rsigma that reads another schema version rejects them before reading any rule:

```text
IR schema version <found> is not supported; this rsigma reads version <expected>. The document was written by <producer>. Regenerate it with a matching version
```

The producer of a backend document is `pysigma-backend-rsigma <version> (pySigma <version>)`.

Keep the backend and rsigma on the same version, and regenerate documents after upgrading either.

## Matching events in Python

`RSigmaMatcher` mirrors pySigma's `SigmaMatcher` and evaluates events with the in-process rsigma engine. It needs the `engine` extra and raises `ImportError` naming it otherwise.

```python
from datetime import datetime, timezone

from sigma.backends.rsigma.matching import RSigmaMatcher
from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource

collection = SigmaCollection.from_yaml(open("rule.yml").read())
with RSigmaMatcher(collection) as matcher:
    matches = matcher.match(
        Event(
            timestamp=datetime(2025, 1, 1, tzinfo=timezone.utc),
            logsource=EventLogSource(product="windows"),
            data={"CommandLine": "whoami"},
        )
    )
```

`RSigmaMatcher(collection, pipeline=None, max_workers=None, max_events_per_match=100, max_correlation_state=10_000, policy=None, collect_errors=False, max_correlation_groups=100_000, *, logsource_mode="strict", **correlation_options)` takes `SigmaMatcher`'s arguments. It converts `collection.rules` with `RSigmaBackend` (filters are not applied, as in `SigmaMatcher`) and loads the document into an `rsigma.CorrelationEngine`.

- `match(event)` and `bulk_match(events)` return `SigmaMatch` objects whose `rule` is the original rule and whose `events` are the original `Event` objects, in engine order. `close()` and the context manager release the engine.
- `get_matchers(logsource)` returns the detection rules an event with that logsource can match, by pySigma's logsource containment; the matcher calls it per event, so a subclass that overrides it narrows dispatch. `rule_matchers` returns the compiled rule dicts from the engine, keyed by rule id (or title).
- `max_correlation_state` and `max_correlation_groups` must be positive integers or `None`, otherwise `SigmaConfigurationError`. A correlation whose threshold exceeds `max_correlation_state` raises `SigmaConfigurationError`, or is recorded in `errors` under `collect_errors=True`. A regular expression rsigma cannot compile (lookaround or backreferences) raises `SigmaRegularExpressionError` naming the rule.

The defaults reproduce `SigmaMatcher`: strict logsource dispatch (an event logsource that leaves a dimension empty matches no rule that sets it, and an empty `EventLogSource()` matches nothing), no clamping of future timestamps, detection results for every matching rule, and correlation event references kept so matches carry their events. The limits map to rsigma's: `max_events_per_match` to `max_correlation_events` (`None` means 1,000,000), `max_correlation_state` to `max_group_entries` (`None` means no per-group cap), and `max_correlation_groups` times the number of correlations to `max_state_entries`. `**correlation_options` overrides any rsigma correlation setting, such as `emit_detections`, and `logsource_mode="conflict"` switches to rsigma's own dispatch. Timestamps are truncated to whole seconds, and a naive `datetime` is UTC.

Where the two matchers differ, by design:

- With `emit_detections=False`, a rule referenced by a `generate: false` correlation produces no detection match, as in rsigma; `SigmaMatcher` always emits base matches.
- Correlations chain: a correlation over another correlation fires. `SigmaMatcher` does not chain.
- The group cap is global (`max_correlation_groups` times the number of correlations) rather than per correlation.
- `errors` holds only `"compile"` entries, because rsigma raises nothing per rule while matching.
- `correlation_state_statistics` returns rsigma's counters (`correlations`, `groups`, `entries`) instead of pySigma's per-matcher objects.
- Keyword detections search the event's raw JSON, which the matcher adds under a reserved top-level key only when the collection has keyword detections.

The [conformance report](../reference/python-conformance.md) lists every measured difference.

## Native targets

Three pySigma targets convert with rsigma's native backends:

| Identifier | Backend | Formats |
|------------|---------|---------|
| `rsigma_postgres` | [PostgreSQL and TimescaleDB](../reference/backends/postgres.md) | `default`, `view`, `timescaledb`, `continuous_aggregate`, `sliding_window` |
| `rsigma_lynxdb` | [LynxDB](../reference/backends/lynxdb.md) | `default`, `minimal` |
| `rsigma_fibratus` | [Fibratus](../reference/backends/fibratus.md) | `default`, `expr`, `yaml`, `rule` |

```bash
sigma convert -t rsigma_postgres --without-pipeline rules/ -o queries.sql
```

A target builds the same IR document as `RSigmaBackend`, so pipelines, state, filters, and correlations are handled the same way, then converts it on one of two paths:

- With the `engine` extra, in process through `rsigma.convert_ir`.
- Otherwise, by running `rsigma backend convert` on a temporary document. The binary is the `rsigma_bin` backend option, then the `RSIGMA_BIN` environment variable, then `rsigma` on `PATH` (which the `cli` extra provides). Its `--version` must equal the package version exactly; a mismatch raises `SigmaConfigurationError` naming both versions, and no binary at all raises one naming both extras. A rule the binary cannot convert raises `SigmaConversionError` with its message.

With `collect_errors=True`, which `sigma convert --skip-unsupported` sets, a rule the rsigma backend rejects on either path is recorded in `errors` and left out, and the other rules are converted: an unsupported feature as `SigmaFeatureNotSupportedByBackendError`, any other failure as `SigmaConversionError`. sigma-cli lists them under `Ignored errors`. {{ added "unreleased" }}

```bash
pip install "pysigma-backend-rsigma[cli]"
sigma convert -t rsigma_postgres --without-pipeline rules/ -O rsigma_bin=/usr/local/bin/rsigma
```

`-O prefer_cli=true` takes the binary path even when the bindings are installed. Every other `-O` option goes to the rsigma backend, as `-O` does for `rsigma backend convert`. Pipeline state reaches the backend on both paths, so a pySigma `set_state` for `table` selects the PostgreSQL table.

## Validators

`sigma.validators.rsigma` registers one pySigma validator per rsigma lint rule when the bindings are installed, keyed `rsigma_<lint_rule>`. Lint rules about files and documents (`yaml_parse_error`, `not_a_mapping`, `file_read_error`, `schema_violation`, `skipped_path`, `ir_document_error`) are left out.

```python
from sigma.validators.rsigma import validators

validator = validators["rsigma_missing_description"]()
issues = validator.validate(rule)
```

Each validator lints a rule once (its source file when it has one) and returns the findings of its own lint rule. Severities map `error` to `HIGH`, `warning` to `MEDIUM`, and `info` and `hint` to `LOW`. Without the bindings, the module exports an empty `validators` dict, so pySigma's plugin discovery never fails.

## Pipelines

`sigma.pipelines.rsigma` exposes rsigma's builtin pipelines as pySigma pipelines, named `rsigma_ecs_windows`, `rsigma_ecs_linux`, `rsigma_fibratus_windows`, and `rsigma_sysmon` in `sigma list pipelines`:

```python
from sigma.pipelines.rsigma import rsigma_ecs_windows_pipeline

pipeline = rsigma_ecs_windows_pipeline()
```

The factories are `rsigma_ecs_windows_pipeline`, `rsigma_ecs_linux_pipeline`, `rsigma_fibratus_windows_pipeline`, and `rsigma_sysmon_pipeline`. Each builds a `ProcessingPipeline` from the YAML rsigma ships, and raises `ImportError` naming the `engine` extra without the bindings.

## Conformance

The repository measures agreement between pySigma and rsigma instead of claiming it: a clean-room suite runs the same cases through both matchers, pySigma's own matching tests run against `RSigmaMatcher`, and a SigmaHQ corpus comparison records per-rule agreement. See [pySigma Conformance](../reference/python-conformance.md). The matching benchmarks are in [Benchmarks](../benchmarks.md).

## See also

- [IR Documents](ir-documents.md)
- [Python bindings](../library/python.md)
- [Rule Conversion](rule-conversion.md)
- [sigma-cli delegation](../reference/backends/sigma-cli.md)
