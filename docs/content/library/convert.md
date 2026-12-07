---
description: "rsigma-convert Rust crate: convert Sigma rules into backend query strings through a shared IR, with PostgreSQL, LynxDB, and Fibratus backends included."
---

# `rsigma-convert`

Convert Sigma rules into backend-native query strings. A rule is lowered to the intermediate representation (`rsigma-ir`) once, and the `Backend` trait renders from that HIR; ships with PostgreSQL/TimescaleDB, LynxDB, and Fibratus backends, and lets you add your own.

- [docs.rs/rsigma-convert](https://docs.rs/rsigma-convert)
- [README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-convert/README.md)
- [crates.io/crates/rsigma-convert](https://crates.io/crates/rsigma-convert)

## When to use

- Generate SQL for an existing log store: PostgreSQL, TimescaleDB.
- Generate SPL2 for LynxDB.
- Build a custom backend (Elasticsearch DSL, Loki LogQL, ClickHouse SQL, Splunk SPL, KQL, anything that can be expressed as a text query). Implement `Backend` once and reuse the rule-walking machinery.

For event evaluation (running rules against in-memory events), use [`rsigma-eval`](eval.md).

## Install

```toml
[dependencies]
rsigma-parser = "{{ rsigma.version }}"
rsigma-convert = "{{ rsigma.version }}"
```

No features. The crate is pure Rust + `regex`.

## Public surface

| Type | Purpose |
|------|---------|
| `Backend` trait | The plug-in surface. Value leaves consume the faithful HIR (`IrPattern`, `IrStrOp`, `IrNumber`, `RegexFlags`, `CompareOp`) with no parser types; implement one leaf per matcher shape and return the query as a string. |
| `TextQueryConfig` | ~90-field config struct that drives most text-query backends declaratively. Mirrors pySigma's `TextQueryBackend` class variables (precedence, boolean operators, wildcards, string and field quoting, regex and CIDR templates, IN-list optimization, deferred parts, query envelope). |
| `PostgresBackend` | The PostgreSQL/TimescaleDB backend. Output formats: `default`, `view`, `timescaledb`, `continuous_aggregate`, `sliding_window`. |
| `LynxDbBackend` | The LynxDB backend. Output formats: `default`, `minimal`. |
| `FibratusBackend` | The Fibratus backend. Output formats: `default`, `expr`, `yaml`, `rule`. |
| `TextQueryTestBackend` | A backend-neutral text format used by the test suite and useful for debugging how a rule lowers to a generic boolean expression. It renders values, in-lists, and CIDR matches the way pySigma's `TextQueryTestBackend` does, so the two can be compared output for output. `cased` values stay out of in-lists, which pySigma would render case-insensitively, and selections keep name order rather than definition order. {{ added "0.24.0" }} A `fieldref` with `startswith`, `endswith`, or `contains` renders as `A=fieldref_startswith(B)`, `A=fieldref_endswith(B)`, or `A=fieldref_contains(B)`, a field-less `contains` value gets `*` on both ends, and regexes escape `bar` as well as `/`, all as in pySigma. {{ added "0.29.0" }} |
| `convert_collection(backend, &SigmaCollection, &[Pipeline], output_format)` | Convert a whole collection, applying pipelines per rule. Returns a `ConversionOutput` with per-rule `queries` and per-rule `errors`. The collection's filters are merged into the rules they target before pipelines run, and each correlation is an `UnsupportedCorrelation` error on a backend without correlation support. {{ added "0.24.0" }} Each rule's and correlation's `PipelineState` is seeded from its `rsigma.pipeline_state` custom attribute (a mapping that an [IR document](../guide/ir-documents.md#pipeline-state) producer writes) before the pipelines run, so a pipeline key wins; a value that is not a mapping is `ConvertError::InvalidPipelineState`. {{ added "unreleased" }} |
| `Backend::convert_rule(rule, output_format, &PipelineState)` | Lower-level single-rule entry point on the trait. |
| `Backend::convert_rule_in_scope(rule, output_format, &PipelineState, &mut ConversionScope)` | `convert_rule` for a rule converted as part of a collection. `convert_collection` passes every emitted detection rule one `ConversionScope` for the whole run, which records the named objects (such as PostgreSQL views and helper functions) its queries create, as `ScopedObject { owner, definition }` under a kind and name, so a backend keeps later rules' names apart. The provided default ignores the scope and calls `convert_rule`. {{ added "0.29.0" }} |
| `backends::native_backend(target, &options) -> Option<Box<dyn Backend>>`, `backends::NATIVE_TARGETS` | The factory behind `rsigma backend convert`, the MCP server, and the Python bindings: resolves `postgres` (and its aliases `postgresql` and `pg`), `lynxdb`, and `fibratus` with their `-O` options, plus the internal `test` backends, and returns `None` for any other target. `NATIVE_TARGETS` lists the canonical advertised names. {{ added "unreleased" }} |
| `ConversionOutput`, `ConversionResult`, `ConversionState`, `PipelineState` | Collection/result wrappers, the per-condition conversion state (`ConversionState`), and the per-rule pipeline state (`PipelineState` from `rsigma-eval`). |

The full Backend trait method list and the per-backend modifier mapping are in [the crate README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-convert/README.md) and in the [PostgreSQL](../reference/backends/postgres.md) and [LynxDB](../reference/backends/lynxdb.md) backend references.

## Minimum example

```rust
use rsigma_convert::{convert_collection, backends::postgres::PostgresBackend};
use rsigma_parser::parse_sigma_yaml;

let rule_yaml = r#"
title: Whoami
id: 8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a
logsource: { product: windows, category: process_creation }
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
"#;

let collection = parse_sigma_yaml(rule_yaml)?;
let backend = PostgresBackend::new();

let output = convert_collection(&backend, &collection, &[], "default")?;
for result in &output.queries {
    for q in &result.queries {
        println!("-- {}\n{}\n", result.rule_title, q);
    }
}
// -- Whoami
// SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'
```

## Backend options

`PostgresBackend::from_options(&HashMap<String, String>)` reads the CLI `-O key=value` map. Recognised keys:

| Key | Effect |
|-----|--------|
| `table` | Default table name (default `security_events`). |
| `schema` | PostgreSQL schema. |
| `database` | Connection-level metadata for some output formats. |
| `timestamp_field` | Column name for the timestamp (default `time`). |
| `json_field` | Treat field references as JSONB extraction paths in this column. |
| `array_fields` | Comma-separated columns that hold `jsonb` or array values, matched through `to_jsonb` the way the evaluator matches event values; kept in the public `array_fields` field and merged with the pipeline state key of the same name. {{ added "0.29.0" }} |

`timestamp_field` and `json_field` must be plain SQL identifiers; conversion fails with `InvalidIdentifier` otherwise. `PostgresBackend::timestamp_column` returns the timestamp column as the backend renders it in SQL, quoted when it is mixed-case or a reserved word. {{ added "0.29.0" }}

`rsigma_convert::backends::postgres::string_literal(s)` renders `s` as a PostgreSQL string constant that reads the same whatever `standard_conforming_strings` is set to: `E'...'` with backslashes and single quotes doubled when `s` holds a backslash, `'...'` with single quotes doubled otherwise. The backend renders every string literal it generates this way. {{ added "0.29.0" }}

LynxDB has no CLI `-O` options; its only knob is the target index, controlled via pipeline `set_state` with `key: index` (default `main`).

## Writing a custom backend

A backend implements `Backend`. The required methods are `name`, `formats`, `convert_rule`, the condition combinators (`convert_condition_and`, `convert_condition_or`, `convert_condition_not`), `escape_and_quote_field`, the value leaves (`convert_field_str`, `convert_field_eq_num`, `convert_field_regex`, `convert_keyword_str`, and the rest), `finish_query`, `finalize_query`, and `finalize_output`. The other methods have defaults.

`convert_rule` usually delegates to `condition_ir::convert_rule_via_ir`, which lowers the rule to `IrRule`, walks the resulting `IrDetection` and `IrCondition`, and calls the leaves. A text backend holds a `&'static TextQueryConfig` and implements the leaves with the `text_*` helpers in `rsigma_convert::backend` (e.g. `text_convert_field_str_ir`, `text_convert_ir_pattern`), which render values the way pySigma's `TextQueryBackend` does, and writes its own rendering only where the target differs. `TextQueryConfig` has no `Default` impl, so start from an existing config such as `backends::test::TEXT_QUERY_TEST_CONFIG` and set every field.

A keyword with `cased` goes to `convert_keyword_str_cased` instead of `convert_keyword_str`. The default rejects it with `UnsupportedModifier`, since a full-text search usually ignores case; override it when your backend can match a keyword case-sensitively. {{ added "0.29.0" }}

A field-less value with `contains`, such as `'|contains': whoami`, goes to `convert_keyword_contains`. The default renders it as a regular keyword, which already matches a substring; the test backend overrides it to add `*` on both ends, as pySigma does. {{ added "0.29.0" }}

`TextQueryConfig` has `field_eq_field_startswith_expression`, `field_eq_field_endswith_expression`, and `field_eq_field_contains_expression` next to `field_eq_field_expression`, for `fieldref` with `startswith`, `endswith`, or `contains`. {{ added "0.29.0" }}

A keyword with `base64` or `base64offset` encodes to fragments of a longer base64 string, and each fragment goes to `convert_keyword_substr`. The default renders it as a regular keyword; override it when your keyword search matches whole words only, as PostgreSQL and LynxDB do. {{ added "0.29.0" }}

The numeric leaves (`convert_field_eq_num`, `convert_field_compare_op`, `convert_keyword_num`) receive a `rsigma_ir::NumericLiteral` rather than an `f64`, so integers above 2^53 reach the backend exactly. Render it with `to_string()` to get the exact digits. {{ added "0.25.0" }}

`Backend::correlation_source_query` returns the query a correlation embeds for a detection rule it references, which `convert_collection` passes to the correlation in the `_rule_queries` state. The default `None` reuses the rule's first converted query; PostgreSQL returns the rule's `default` query without its `fields` projection. {{ added "0.29.0" }}

`render_query_template(template, lookup)` substitutes `{name}` placeholders in a query template in one pass: `lookup` returns the text for a name, or `None` to keep the placeholder as written. Substituted text is never scanned again, so a rule value or title that contains a placeholder stays literal. `text_finish_query` uses it, and a backend with its own `finish_query` should too, rather than calling `str::replace` on a string that already holds the rendered detection. {{ added "0.28.0" }} The built-in backends substitute `{rule.title}` and `{rule.id}` through `rsigma_parser::sanitize_single_line`, so a line break in rule metadata cannot leave a comment or a line of the template. {{ added "0.29.0" }}

See [Adding Backends](../developers/adding-backends.md) for the step-by-step walkthrough, the testing pattern, and how to wire a new backend into `rsigma backend convert` if you also want CLI integration.

## Error handling

`ConvertError` from `thiserror`. Variants include `RuleConversion` (a rule could not be converted with the chosen backend or format), `UnsupportedModifier`, `InvalidIdentifier` (a table, schema, `timestamp_field`, `json_field`, or JSONB path segment failed validation), and `Pipeline` (a pre-conversion pipeline step failed).

`InvalidSelectField` reports a rule's `fields` entry outside the PostgreSQL SELECT list grammar, with the `entry` and a `reason`. {{ added "0.29.0" }}

`InvalidQueryTemplate` reports a PostgreSQL `query_expression_template` that places `{rule.title}` or `{rule.id}` where the rule's text would read as SQL or could end the surrounding constant or comment, with the `placeholder` and a `reason`. {{ added "0.29.0" }}

`UnresolvedPlaceholder { placeholders, locations }` reports `expand` placeholders the pipelines left for match time, which a query cannot fill from event fields. `convert_collection` checks each rule once, after its pipelines and before the backend, so field items, keyword items, and array blocks all report it, and a location names the filter rule that added a selection (`field 'F' in selection 'sel' of filter rule 'Title'`). A backend called directly through `Backend::convert_rule` returns it for a field item, with the field as the location. It replaces the earlier `UnsupportedModifier("expand placeholder(s) ...")`. {{ added "0.29.0" }}

With the `sigma-cli` feature, `sigma_cli::review_delegated_rules(collection, target, with_pipelines)` returns a `DelegationReview` for rules handed to sigma-cli: the rules with unresolved placeholders (when no pipeline is passed) and a warning for each rule that uses `fieldref`. `sigma_cli::without_rules` and `sigma_cli::emit_collection` stage the rules that remain. {{ added "0.29.0" }} `emit_collection` returns `Result<String, String>`: it checks every document it writes with `rsigma_parser::verify_emitted` and returns the first error, which names the rule, when a document would read back differently. {{ added "0.29.0" }}

## See also

- [Rule Conversion](../guide/rule-conversion.md) for the operator-facing workflow.
- [PostgreSQL backend reference](../reference/backends/postgres.md), [LynxDB backend reference](../reference/backends/lynxdb.md), and [Fibratus backend reference](../reference/backends/fibratus.md).
- [Adding Backends](../developers/adding-backends.md) for the contributor walkthrough.
- [`rsigma-convert` README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-convert/README.md) for the full Backend trait reference.
- [docs.rs/rsigma-convert](https://docs.rs/rsigma-convert).
