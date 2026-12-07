# rsigma-ir

[![CI](https://github.com/timescale/rsigma/actions/workflows/ci.yml/badge.svg)](https://github.com/timescale/rsigma/actions/workflows/ci.yml)

`rsigma-ir` is the intermediate representation for [Sigma](https://github.com/SigmaHQ/sigma) rules shared by evaluation and conversion.

This library is part of [rsigma].

## Role

```text
YAML → parser(AST) → static pipelines → lower(HIR) → compile(CompiledRule)
                                           │
                                       convert(backends)
```

The HIR is modifier-resolved. Quantified selectors keep their quantifier and name pattern so evaluation stays count-based. Compiled artifacts (`Regex`, `IpNet`, Aho-Corasick automata) are materialised later in `rsigma-eval`.

Because the matcher model is faithful and lossless, lowering is reversible: [`raise_rule`] turns an `IrRule` back into a parser `SigmaRule` (reconstructing the `field|modifier` surface each `IrMatcher` implies), the inverse of [`lower_rule`]. This is the pivot the `rsigma-convert` reverse conversion uses to raise a query into Sigma YAML.

## Public API

| Item | Description |
|------|-------------|
| [`IrRule`] / [`IrDetection`] / [`IrMatcher`] / [`IrCondition`] | Detection-rule HIR |
| [`IrCorrelation`] / [`IrFilter`] | Correlation and filter HIR shapes |
| [`lower_rule`] / [`lower_detection`] / [`lower_condition`] | AST → HIR |
| [`lower_correlation`] / [`lower_filter`] | Parallel walkers for those shapes |
| [`raise_rule`] / [`RaiseOptions`] / [`ir_pattern_to_sigma`] | HIR → AST, the inverse of `lower_rule` (used by reverse conversion) |
| [`LowerOptions`] | Strict vs placeholder-preserving lowering |
| [`expand_encoded`] / [`expand_encoded_detections`] / [`expand_encoded_detection`] / [`expand_encoded_matcher`] | Replay encoding modifiers into the plain string matches eval compiles and backends render |
| [`check_encodable`] | Reject a value an encoding chain cannot represent, such as a wildcard under base64 |
| [`optimize_rule`] / [`flatten_condition`] / [`eliminate_dead_detections`] | Opt-in, semantics-preserving HIR passes |
| [`common_subexpressions`] | Non-mutating analysis of repeated detection items |
| [`encode_rules`] / [`decode_rules`] / [`HirCacheHeader`] | Versioned HIR cache (CBOR) with schema-version check |
| [`raise_correlation`] | HIR → AST for correlations, rechecking the timespan, extended condition identifiers, and the window and gap |
| [`IrDocument`] / [`encode_document_json`] / [`decode_document_json`] / [`decode_document_stream`] | The versioned IR JSON document (see below) |

## HIR cache

`cache::*` serializes a slice of lowered rules to a versioned, self-describing blob for an on-disk cache (e.g. a daemon restart cache that skips parse, pipeline, and lowering). The blob is a [`HirCacheHeader`] (schema version + producing crate version) followed by the rules; `decode_rules` reads and version-checks the header before decoding the rules, rejecting an incompatible [`HIR_SCHEMA_VERSION`]. CBOR is the wire format because the HIR embeds `LogSource`, whose `#[serde(flatten)]` map has an unknown length that fixed-layout encoders reject. `cache::to_json` gives a human-readable debug export.

## Optimization passes

`optimize::*` are opt-in, total functions on the HIR for offline tooling. They are not run by the default eval or convert paths, so compiled-matcher behavior and byte-identical backend output are unchanged. `flatten_condition` normalizes boolean groups, `eliminate_dead_detections` prunes detections no condition can reference (honoring `them`/glob patterns), and `common_subexpressions` reports repeated detection items. Each pass preserves the match decision and the set of matched selections and fields.

## IR documents

`document::*` is the versioned JSON envelope that `rsigma rule lower`, the pySigma backend, and the Python bindings write and every rsigma rule loader reads. [`IrDocument`] holds an optional `$schema`, `format` (`"rsigma-ir"`), `ir_schema_version` (equal to [`HIR_SCHEMA_VERSION`]), an optional `producer`, `rules`, and `correlations`; `into_collection` raises it into a `SigmaCollection`, all or nothing.

- Encode and decode: [`encode_document_json`] writes canonical JSON with sorted keys. [`decode_document_json`] reads one document and [`decode_document_stream`] one or more concatenated documents merged into one. Decoding checks the format and version first, rejects unknown keys, strips a byte order mark, and refuses nesting past `MAX_DOCUMENT_NESTING`. `document_entry_ranges` gives each entry's pointer and byte range for editors.
- Sniffing and loading: `looks_like_ir_document`, `is_ir_document_file`, and `is_rule_file` recognize documents; `parse_rules_text`, `parse_rules_file`, and `parse_rules_directory` load YAML or documents; `contains_ir_documents` checks paths; [`RULE_FILE_READER`] is the `rsigma_parser::RuleFileReader` for directory walks, rulesets (`ResolveOptions::reader`), and the `*_with_reader` lint functions.
- Editing: `RuleSources` emits a document's entries as Sigma YAML with line ranges and remaps lint findings to `/rules/<i>`; `format_document` re-encodes canonically; `fix_document` applies safe lint fixes; `set_rule_custom_attributes` adds missing custom attributes to a single-rule document.
- Features: `schema` adds `document_schema` (the committed copy is `schema/ir-document.schema.json`), and `fix` adds `fix_document`. Both are off by default.

## Constraints

- Sync-only: no tokio, reqwest, or other async runtime dependencies.
- Default lowering rejects unresolved `${source.*}` placeholders.
- All HIR types derive `serde::{Serialize, Deserialize}` for the cache and JSON export.

## License

MIT. See the repository root.

[rsigma]: https://github.com/timescale/rsigma
[`IrRule`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/struct.IrRule.html
[`IrDetection`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/enum.IrDetection.html
[`IrMatcher`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/enum.IrMatcher.html
[`IrCondition`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/enum.IrCondition.html
[`IrCorrelation`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/struct.IrCorrelation.html
[`IrFilter`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/struct.IrFilter.html
[`lower_rule`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/fn.lower_rule.html
[`lower_detection`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/lower/fn.lower_detection.html
[`lower_condition`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/lower/fn.lower_condition.html
[`lower_correlation`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/lower/fn.lower_correlation.html
[`lower_filter`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/lower/fn.lower_filter.html
[`raise_rule`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/fn.raise_rule.html
[`RaiseOptions`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/struct.RaiseOptions.html
[`ir_pattern_to_sigma`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/fn.ir_pattern_to_sigma.html
[`LowerOptions`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/struct.LowerOptions.html
[`expand_encoded`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/encoding/fn.expand_encoded.html
[`expand_encoded_detections`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/encoding/fn.expand_encoded_detections.html
[`expand_encoded_detection`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/encoding/fn.expand_encoded_detection.html
[`expand_encoded_matcher`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/encoding/fn.expand_encoded_matcher.html
[`check_encodable`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/encoding/fn.check_encodable.html
[`optimize_rule`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/optimize/fn.optimize_rule.html
[`flatten_condition`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/optimize/fn.flatten_condition.html
[`eliminate_dead_detections`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/optimize/fn.eliminate_dead_detections.html
[`common_subexpressions`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/optimize/fn.common_subexpressions.html
[`encode_rules`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/cache/fn.encode_rules.html
[`decode_rules`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/cache/fn.decode_rules.html
[`HirCacheHeader`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/cache/struct.HirCacheHeader.html
[`HIR_SCHEMA_VERSION`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/cache/constant.HIR_SCHEMA_VERSION.html
[`raise_correlation`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/fn.raise_correlation.html
[`IrDocument`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/document/struct.IrDocument.html
[`encode_document_json`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/document/fn.encode_document_json.html
[`decode_document_json`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/document/fn.decode_document_json.html
[`decode_document_stream`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/document/fn.decode_document_stream.html
[`RULE_FILE_READER`]: https://docs.rs/rsigma-ir/latest/rsigma_ir/document/constant.RULE_FILE_READER.html
