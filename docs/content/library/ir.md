---
description: "rsigma-ir Rust crate: the shared intermediate representation for Sigma rules between the parser AST and the evaluation and conversion crates."
---

# `rsigma-ir`

{{ added "0.20.0" }}

Shared intermediate representation (HIR) for Sigma rules. Sits between the parser AST and the eval/convert consumers so modifier resolution happens once.

- [docs.rs/rsigma-ir](https://docs.rs/rsigma-ir)
- [README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-ir/README.md)
- [crates.io/crates/rsigma-ir](https://crates.io/crates/rsigma-ir)

## When to use

- Lower a parsed `SigmaRule` into a modifier-resolved form before custom analysis.
- Share one canonical rule shape between evaluation and query conversion.
- Inspect detections, conditions, correlation, or filter shapes without compiling regex/`IpNet` matchers.

Most embedders never depend on `rsigma-ir` directly: [`rsigma-eval`](eval.md) routes `compile_rule` through `lower_rule` → `compile_to_compiled` already.

## Install

```toml
[dependencies]
rsigma-parser = "{{ rsigma.version }}"
rsigma-ir = "{{ rsigma.version }}"
```

The crate is sync-only (no tokio/reqwest).

## Public surface

| Type / function | Purpose |
|-----------------|---------|
| `IrRule` / `IrDetection` / `IrMatcher` / `IrCondition` | Detection-rule HIR. `IrCondition::Selector` keeps the quantifier and name pattern. |
| `IrMatcher::Str` + `IrPattern` | Faithful, wildcard-aware, original-case string match. |
| `IrMatcher::Encoded` + `IrEncoding` | Explicit encoding transforms (`base64`, `wide`, `windash`, …) over a wildcard-aware `pattern`. {{ added "0.24.0" }} |
| `encoding::expand_encoded` / `encoding::expand_encoded_detections` / `encoding::expand_encoded_matcher` | Replay an `Encoded` matcher into the plain string matches its encodings produce (windash variants, UTF-16, base64 and base64offset), for one value, a whole detection map, or one matcher. Eval compiles them and conversion renders them, so both agree on the variants. `encoding::MAX_WINDASH_DASHES` caps windash expansion of one value. {{ added "0.24.0" }} `lower_rule`, `lower_filter`, `lower_detection`, and `lower_detection_item` reject detections over the `\|windash` budget (see `rsigma_parser::validate::check_windash_budget`), after any pipeline has run, with an error naming the rule. {{ added "0.29.0" }} `encoding::expand_encoded_detection` covers one detection, and `encoding::check_encodable` rejects a value an encoding chain cannot represent, as lowering does. {{ added "0.29.0" }} |
| `IrMatcher::Expand` | A `\|expand` value with placeholders left for match time, with the string operator in `op`. {{ added "0.24.0" }} |
| `IrNumber` / `NumericLiteral` | A numeric matcher value. `NumericLiteral` keeps a rule integer as an exact `i64` and a fractional value as an `f64`, and its `Display` renders integers digit for digit. {{ added "0.25.0" }} |
| `IrCorrelation` / `IrFilter` | Correlation and filter HIR. |
| `IrRuleMetadata` | Metadata superset used when projecting eval `RuleHeader`. |
| `lower_rule` / `lower_detection` / `lower_condition` | AST → HIR. |
| `lower_correlation` / `lower_filter` | Parallel walkers for those shapes. |
| `LowerOptions` | Strict (default) vs placeholder-preserving lowering. |
| `optimize_rule` / `flatten_condition` / `eliminate_dead_detections` | Opt-in, semantics-preserving HIR passes. |
| `common_subexpressions` / `CseReport` | Non-mutating analysis of repeated detection items. |
| `encode_rules` / `decode_rules` / `HirCacheHeader` | Versioned HIR cache (CBOR) with a schema-version check. |

## HIR cache

`cache::*` serializes lowered rules to a versioned, self-describing blob, the on-disk HIR cache. It is what [`rsigma-eval`](eval.md)'s `Engine::save_hir` and `load_hir` use for a restart cache that skips parse, pipeline, and lowering; the engine keeps the HIR to save only after `Engine::set_retain_hir(true)`.

- The blob is a `HirCacheHeader` (schema version + producing crate version) followed by the rules. `decode_rules` reads and version-checks the header before decoding the rules, rejecting a blob written under an incompatible `HIR_SCHEMA_VERSION`.
- CBOR is the binary format: the HIR embeds `LogSource`, whose `#[serde(flatten)]` custom-key map serializes with an unknown length that fixed-layout encoders reject.
- `cache::to_json` gives a human-readable debug export of the same header-plus-rules shape.
- All HIR types derive `serde::{Serialize, Deserialize}`; the embedded `rsigma-parser` types gained `Deserialize` so the HIR round-trips.
- Deserializing an `IrCondition`, `IrDetection`, or `IrMatcher` fails once the tree is deeper than `MAX_HIR_DEPTH` (256), counting the levels of all three together, so a crafted blob cannot build a tree that later walks overflow the stack on. `decode_rules` allows the CBOR nesting every such tree needs, so the deepest rule the parser accepts round-trips, and it decodes on its own stack so the caller's stack size does not matter. {{ added "0.29.0" }}

## Optimization passes

`optimize::*` provides opt-in, total functions on the HIR for offline tooling (pack building, analysis). They are **not** run by the default eval or convert paths, so compiled-matcher behavior and byte-identical backend output are unchanged.

- `flatten_condition` merges nested same-kind boolean groups, collapses `Not(Not(x))`, unwraps single-child `And`/`Or`, and drops idempotent duplicate siblings.
- `eliminate_dead_detections` removes detections no condition can reference (honoring `them`/glob selector patterns) and recurses into `Conditional` bodies.
- `common_subexpressions` reports detection items that occur more than once, the candidates a consumer could evaluate once and share.
- `optimize_rule` applies the two structural passes in order.

Each pass preserves the match decision and the set of matched selections and fields. Reported order and multiplicity of matched selections are not part of the contract: dropping a duplicate reference reports a selection once, and pruning changes a selector's `HashMap`-ordered reporting.

## Lowering notes

- Lowering is purely structural: it resolves *which* comparison applies but never lowercases, compiles regexes, or expands encodings. Eval does that at compile time; convert expands encodings on fields, and renders keyword encodings itself so a base64 fragment can match inside a word. It also renders wildcards to backend tokens. This keeps the HIR lossless.
- Selectors such as `1 of selection_*` and `all of them` are preserved as `IrCondition::Selector`, so evaluation stays count-based and reports every matching detection. `them` and every pattern that does not start with `_` skip `_`-prefixed detection names; a pattern that starts with `_`, such as `1 of _filter*`, selects them. A selector that matches no detection name fails lowering with `IrError::NoSelectorMatches`, so evaluation and conversion reject the rule alike. {{ added "0.24.0" }}
- Modifier contradictions (`|cidr|contains`, `|base64|base64offset`, …) fail at lower time with the same error kinds eval previously surfaced from `compile_rule`. So do values an encoding cannot represent: a wildcard under `|base64` or `|base64offset`, and a non-ASCII value under a UTF-16 encoding with no base64 step. {{ added "0.24.0" }}
- An `|expand` value whose placeholders are all resolved by the pipeline lowers to an ordinary string matcher; only values with placeholders left become `IrMatcher::Expand`. {{ added "0.24.0" }}
- An empty value list (`Field: []`) lowers to `IrMatcher::Null`, or `Not(Null)` under `|neq`. {{ added "0.24.0" }}

## IR documents

{{ added "unreleased" }}

`rsigma_ir::document` is the versioned JSON form of the HIR that `rsigma rule lower`, the pySigma backend, and the Python bindings write, and that every rsigma rule loader reads. See [IR Documents](../guide/ir-documents.md) for the format.

| Type / function | Purpose |
|-----------------|---------|
| `IrDocument` | The envelope: optional `$schema`, `format` (`IR_DOCUMENT_FORMAT`, `"rsigma-ir"`), `ir_schema_version` (`HIR_SCHEMA_VERSION`), optional `producer`, `rules`, and `correlations`. `IrDocument::new` builds one for the current version, and `into_collection` raises it into a `SigmaCollection`, failing the whole document on the first entry that does not raise. |
| `encode_document_json` | Canonical JSON: keys sorted at every level, compact or pretty, with no trailing newline. |
| `decode_document_json` / `decode_document_stream` | Decode one document, or one or more concatenated documents merged into one. Both check the envelope first, reject unknown keys, strip a byte order mark, and refuse nesting past `MAX_DOCUMENT_NESTING`. |
| `document_entry_ranges` | The pointer (`/rules/0`) and byte range of every entry of the first document, for editors. It never fails. |
| `DocumentError` | Why a document could not be read, decoded, or loaded (`#[non_exhaustive]`). `into_parser_error` turns it into a `SigmaParserError` so callers report documents and YAML through one path. |
| `raise_correlation` | Raise an `IrCorrelation` back to a parsed correlation, rechecking the timespan, the extended condition identifiers, and the window and gap. `raise_rule` does the same for rules. |
| `looks_like_ir_document` / `is_ir_document_file` / `is_rule_file` | Recognize a document by path and content. Without a path only a complete document counts. `is_rule_file` accepts Sigma YAML files and `.json` documents. |
| `parse_rules_text` / `parse_rules_file` / `parse_rules_directory` | Load Sigma YAML or IR documents into a `SigmaCollection`. |
| `contains_ir_documents` | Whether any of the given paths is, or holds, a document. |
| `RULE_FILE_READER` | A `rsigma_parser::RuleFileReader` that reads YAML and documents. Put it in `ResolveOptions::reader` or pass it to `parse_rules_directory_with` and the `*_with_reader` lint functions. |
| `RuleSources` / `SourceEntry` | A document's rules and correlations emitted as Sigma YAML, with each entry's pointer and line range, and `remap` to move a lint finding back to its entry. |
| `format_document` / `FormattedDocument` | Rewrite a document as canonical pretty JSON with a trailing newline. |
| `fix_document` / `FixedDocument` | Apply the safe lint fixes to a document's rules and re-encode it. Behind the `fix` feature. |
| `set_rule_custom_attributes` | Add missing custom attributes to the single detection rule of a document, as `rule doc --scaffold --in-place` does. |
| `document_schema` | The JSON Schema of `IrDocument`, with every object closed. Behind the `schema` feature; the committed copy is `crates/rsigma-ir/schema/ir-document.schema.json`. |

```rust
use rsigma_ir::{DocumentError, IrDocument, decode_document_stream, encode_document_json};

fn round_trip() -> Result<(), DocumentError> {
    let document = IrDocument::new(vec![], vec![], Some("example".into()));
    let text = encode_document_json(&document, true)?;
    let collection = decode_document_stream(&text)?.into_collection()?;
    assert!(collection.rules.is_empty());
    Ok(())
}
```

Two features are off by default: `schema` (pulls in `schemars` for `document_schema`) and `fix` (enables `fix_document` through `rsigma-parser`'s `fix` feature).

## Related

- [`rsigma-eval`](eval.md): `compile_rule` (IR path), `Engine::save_hir` and `load_hir` (HIR restart cache), and `lower_document`.
- [`rsigma-parser`](parser.md): source AST and `RuleFileReader`.
- [IR Documents](../guide/ir-documents.md): the document format for users.
