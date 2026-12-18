---
description: "rsigma-parser Rust crate: parse Sigma detection, correlation, and filter rules and condition expressions into a typed AST, with linting and formatting."
---

# `rsigma-parser`

Parse Sigma rule YAML, correlation rules, filter rules, and condition expressions into a typed AST. The only crate that touches Sigma source; every other rsigma crate consumes the AST shapes defined here.

- [docs.rs/rsigma-parser](https://docs.rs/rsigma-parser)
- [README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-parser/README.md)
- [crates.io/crates/rsigma-parser](https://crates.io/crates/rsigma-parser)

## When to use

- A CI tool that needs to parse rules without compiling them. Cheaper than the full eval pipeline.
- A custom linter or migration tool that operates on the AST shape.
- A different evaluator front-end that wants to reuse the parser but not the matcher.
- The first step of any pipeline that ends in `rsigma-eval` or `rsigma-convert`.

For full rule loading, compilation, and event evaluation, layer [`rsigma-eval`](eval.md) on top. For backend query generation, use [`rsigma-convert`](convert.md).

## Install

```toml
[dependencies]
rsigma-parser = "{{ rsigma.version }}"
```

The crate has no RSigma dependencies and pulls in `yaml_serde` 0.10 (the maintained `serde_yaml` fork), `regex`, `regex-syntax` and `fancy-regex` (regular-expression validation), `pest`, and `thiserror`. Default features enable YAML source fixes via the optional `fix` feature (`yamlpatch` and `yamlpath`) and the comment-preserving formatter via the `fmt` feature (`tree-sitter` and `tree-sitter-yaml`).

## Public surface

| Type | Purpose |
|------|---------|
| `parse_sigma_yaml(&str) -> Result<SigmaCollection, SigmaParserError>` | The main entry point. Accepts single-document or multi-document YAML (`---` separator). |
| `merge_collection_documents(&str) -> Result<CollectionMerge, SigmaParserError>` | Apply `action: global` / `repeat` / `reset` the same way as `parse_sigma_yaml` and return merged documents, each document's source stream index, previous-ancestry fallback indices, the active global at emit time (for `repeat`, searched after that ancestry), and soft collection-action error messages (unknown `action`, and similar). `MergeTooDeep` is returned as an error. {{ added "unreleased" }} |
| `parse_sigma_file(&Path)`, `parse_sigma_directory(&Path)` | File and directory variants. |
| `parse_sigma_directory_with(&Path, &WalkOptions)` | Directory variant with explicit walk options. `parse_sigma_directory` uses the defaults: each real directory and file is visited once, and links that resolve outside the directory are skipped and recorded as `DiagnosticKind::SkippedPath` warnings that name the entry but not its target. {{ added "0.29.0" }} |
| `walk::{walk_files, WalkOptions, Walk, WalkedFile, SkippedEntry, SkipReason, has_yaml_extension, any_file}` | The directory walker every rule, ruleset, source, and corpus loader uses. `WalkOptions` sets `follow_external_links`, a `confine_to` boundary other than the walked directory, hidden-entry skipping, `max_depth`, and the file filter. A `WalkedFile` carries the path as reached (for display) and its canonical `real_path` (to open). {{ added "0.29.0" }} |
| `ruleset::{resolve_ruleset, resolve_loaded, load_sources, validate_spec}` | Resolve a named ruleset spec into a `ResolvedRuleset`: walk sources, apply selectors and dependency policies, apply overlays, and report decisions and warnings. The spec types (`RulesetSpec`, `RuleSelector`, `OverlayEntry`, `OverlayPatch`) are public. `ResolveOptions { confine_to }` rejects paths outside a root. {{ added "0.28.0" }} `ResolveOptions::follow_external_links` (ignored with `confine_to`) and `FsOverlayLoader::with_follow_external_links` follow links out of source and overlay directories; otherwise source entries are skipped with a `SkippedPath` diagnostic and overlay entries are a `Confinement` error. {{ added "0.29.0" }} |
| `SigmaCollection` | A bag of `SigmaRule`, `CorrelationRule`, and `FilterRule` parsed from one input, plus the `diagnostics` found while parsing it. |
| `CollectionDiagnostic`, `DiagnosticKind`, `DiagnosticSeverity` | One parse error or parse warning, with its kind, severity, message, document index, file path, and source location. See [Error handling](#error-handling). {{ added "0.25.0" }} |
| `SigmaRule` | A detection rule (`title`, `id`, `sigma_version`, `logsource`, `detection`, `condition`, …). |
| `CorrelationRule` | A correlation rule (`correlation:` block plus shared metadata). |
| `FilterRule` | A filter rule (`filter:` block plus shared metadata). |
| `version::{resolve_major, array_matching_enabled, is_unsupported, SPEC_VERSION_*}` | Sigma specification-version targeting: resolves the optional `sigma-version` attribute (absent ⇒ fixed floor, major 2) and gates version-sensitive syntax such as array-matching brackets (active at major 3+). |
| `ConditionExpr`, `ConditionOperator` | The parsed condition expression AST (Pratt parser, `not > and > or` precedence). |
| `parse_condition(&str) -> Result<ConditionExpr, SigmaParserError>` | Standalone condition-expression parser. |
| `absence::{analyze_absence, analyze_absence_parts, AbsenceKind, AbsenceShape, AbsenceShapeError}` | Analyze a `temporal` or `temporal_ordered` string condition for deferred absence semantics: negation normal form, the accepted shapes, and the reasons a deadline cannot decide one. `analyze_absence_parts` takes the correlation type, window mode, `rules:`, and whether a `group-by` is present, which is what the linter resolves from raw YAML. `analyze_absence` wraps it for a parsed `CorrelationRule`. {{ added "0.29.0" }} |
| `Detection`, `DetectionItem`, `FieldSpec`, `SigmaValue`, `Modifier` | Detection-block building blocks. |
| `LogSource` | The `logsource:` block (`product`, `category`, `service`). |
| `validate::{check_detection_item, check_modifiers, check_regex, check_cidr, exists_flag}` | The semantic checks the parser runs on every detection item, exposed for tools that build or rewrite detection items in code. {{ added "0.24.0" }} |
| `validate::{windash_variant_count, check_item_windash_budget, check_detection_windash_budget, check_windash_budget, MAX_WINDASH_VARIANTS_PER_ITEM, MAX_WINDASH_VARIANTS_PER_RULE, WINDASH_CHARS}` | The `\|windash` expansion budget: 4,096 variants per detection item and 16,384 per rule or filter. The parser, IR lowering, and the linter run the same check. A rule over it is rejected with `SigmaParserError::WindashBudget` (kind `WindashBudget`): by the parser directly, and by lowering and compiling inside `rsigma_ir::IrError::Parser` and `rsigma_eval::EvalError::Parser`. {{ added "0.29.0" }} |
| `lint_yaml_directory_with_options(&Path, &LintConfig, WalkOptions)` | Directory lint with explicit walk options, such as following external links. Skipped entries are reported as `skipped_path`. {{ added "0.29.0" }} |
| Linter (`lint::*`) | {{ rsigma.lint.rules }} spec-conformance checks (including cross-document reference checks over a directory). See [Lint Rules reference](../reference/lint-rules.md). |
| `lint::catalogue::catalogue() -> Vec<LintRuleInfo>` | Programmatic metadata for every lint rule: stable id, default severity, fix disposition, one-line description. |
| `ads::ads_catalogue() -> Vec<AdsSectionInfo>` | The nine [ADS](../guide/detection-strategy.md) sections: id, carrier field, default-required, description. `AdsSection`/`AdsDocument` read present and missing sections off a `SigmaRule`. |
| `lint::fix::apply_fixes_to_source(&str, &[&LintWarning]) -> SourceFixOutcome` | Apply every safe fix to a YAML source string, preserving comments and formatting; reports applied/failed counts. Each fix lands on the first document it changes and is kept only when that document reads back as exactly the requested edit with no new parse error. {{ added "0.29.0" }} |
| `lint::FixPatch::ReplaceBool { path, new_value }` | A fix patch that writes a YAML boolean, used by the wildcard-only fix to write `\|exists: true`. {{ added "0.29.0" }} |
| `emit_rule_yaml`, `emit_correlation_yaml`, `emit_filter_yaml`, `emit_collection_yaml` | Canonical emitters for detection, correlation, and filter rules. `emit_collection_yaml` covers detection rules only. {{ added "0.28.0" }} A key of 1024 bytes or more is written in the explicit `? key` form, a custom attribute's tag is percent-encoded, and a mapping key that is a collection or a tagged value is written in flow style; see [Writing attributes back out](../reference/custom-attributes.md#writing-attributes-back-out). {{ added "0.29.0" }} |
| `verify_emitted(kind, id, name, title, custom_attributes, yaml) -> Result<(), String>` | Check that `yaml`, the emitted text of one document, parses back as exactly one document of `kind` (a `ruleset::DocumentKind`) with the same id, name, title, and custom attributes. The error names the document by kind and title. `ruleset build` and the sigma-cli staging in `rsigma-convert` run it on every document they write. {{ added "0.29.0" }} |
| `count_yaml_documents(&str) -> Result<usize, String>` | Count the documents in a YAML stream, returning the first parse error instead of looping: iterating `yaml_serde::Deserializer::from_str` yields a syntax error again on every call, so counting its items never ends for malformed input. More than 1024 documents is an error. {{ added "0.29.0" }} |
| `push_yaml_key_value(&mut String, indent, key, value)` | Write one mapping entry from already-written YAML text, `{indent}{key}: {value}`, or `{indent}{key}:` for an empty `value` whose value follows on deeper lines. A key of 1024 bytes or more is written in the explicit `? key` form. {{ added "0.29.0" }} |
| `is_reserved_attribute_name(&str) -> bool` | Whether a custom attribute is named after a standard key of any document kind or the collection `action` key. The parser keeps such attributes, with a `DiagnosticKind::CustomAttribute` warning when they appear in the `custom_attributes:` block, the emitters write them under `custom_attributes:`, and ruleset overlays refuse to set them. {{ added "0.29.0" }} |
| `quote_yaml_string(&str) -> String` | Quote any string as a one-line YAML scalar that reads back exactly: single-quoted when possible, double-quoted with escapes for line breaks and control characters. Valid as a value, and as a mapping key when the quoted text is shorter than 1024 bytes; write a longer key with `push_yaml_key_value`. {{ added "0.29.0" }} |
| `sanitize_single_line(&str) -> Cow<str>` | Replace line breaks (LF, CR, NEL, U+2028, U+2029) and control characters with spaces, for rule text written into a comment or another line-oriented output. {{ added "0.29.0" }} |
| `format_yaml(&str) -> Result<FormatOutcome, FormatError>` | Rewrite a Sigma YAML file into the canonical layout, keeping comments, anchors, tags, and directives. See [Formatting](#formatting). |
| `format_yaml_range(&str, usize, usize) -> Result<Option<RangeEdit>, FormatError>` | Format only the smallest block mapping that contains a byte range, for editor selection formatting. |
| `reference::{MODIFIERS, MITRE_TACTICS}` | Field-modifier descriptions and MITRE ATT&CK tactic metadata, shared with the LSP and the MCP server. |
| `RuleFileReader`, `LintSourceFn`, `lint::LintSource` | A pluggable rule file reader: `accept` picks the files a walk reads, `parse` parses one file's text (the path is stamped on its diagnostics), and `lint_source` may substitute Sigma YAML to lint for a file, with a `remap` function that moves each finding back. `RuleFileReader::YAML` is the default; `rsigma_ir::document::RULE_FILE_READER` also reads [IR documents](ir.md#ir-documents). {{ added "0.30.0" }} |
| `parse_rules_directory_with(&Path, &WalkOptions, &RuleFileReader)` | Directory parse through a reader. `parse_sigma_directory_with` is the same walk with `RuleFileReader::YAML`. {{ added "0.30.0" }} |
| `ResolveOptions::reader` | The reader ruleset sources are walked and parsed with, `RuleFileReader::YAML` by default. A struct literal that names every field adds `reader: RuleFileReader::YAML`, or ends with `..Default::default()`. {{ added "0.30.0" }} |
| `lint_str_with_reader`, `lint_file_with_reader`, `lint_yaml_directory_with_reader` | Lint text, a file, or a directory through a reader. Findings on substituted text are remapped to the file, cross-document reference checks index the substituted text, and a substitution that fails is one `ir_document_error` finding. {{ added "0.30.0" }} |
| `SigmaParserError::IrDocument` | An IR document that could not be decoded or loaded, with the JSON line and column when known (kind `IrDocument`). A directory walk records it as a `File(IrDocument)` diagnostic. {{ added "0.30.0" }} |

The full enumeration of modifiers (30+), correlation types (8), and condition operators lives in [the crate README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-parser/README.md).

## Minimum example

```rust
use rsigma_parser::parse_sigma_yaml;

let yaml = r#"
title: Whoami
id: 8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
level: medium
"#;

let collection = parse_sigma_yaml(yaml).unwrap();
assert_eq!(collection.rules.len(), 1);
assert_eq!(collection.rules[0].title, "Whoami");
```

## Linting

The linter runs the {{ rsigma.lint.rules }} spec-conformance checks against parsed (or partially parsed) rules and returns `LintWarning`s. `lint_yaml_str`, directory lint, and related helpers apply `merge_collection_documents` before full checks so multi-document collections inherit `action: global` the same way as parse/validate. {{ added "unreleased" }}

```rust
use rsigma_parser::lint::{lint_yaml_directory, LintConfig};

let config = LintConfig::default();
let results = lint_yaml_directory("rules/".as_ref(), &config)?;

for file in &results {
    for w in &file.warnings {
        println!("{}: [{}] {}", file.path.display(), w.rule, w.message);
    }
}
```

The full lint catalogue (severities, fix availability, worked examples) is the [Lint Rules reference](../reference/lint-rules.md). The `lint::Fix` machinery powers `rule lint --fix`.

### Programmatic catalogue and fixes

`lint::catalogue::catalogue()` returns the rule metadata as data, so a tool can enumerate the vocabulary without scraping the rule modules:

```rust
use rsigma_parser::lint::catalogue::catalogue;

for info in catalogue() {
    println!("{} ({}) fixable={}", info.name, info.default_severity, info.fix.is_some());
}
```

`lint::fix::apply_fixes_to_source` applies the safe fixes attached to a set of `LintWarning`s directly to a YAML string (the string-level core behind `rule lint --fix`, also used by the LSP and MCP server):

```rust
use rsigma_parser::lint::{lint_yaml_str, fix::apply_fixes_to_source};

let source = "title: Test\nStatus: test\nlogsource:\n    category: test\ndetection:\n    sel: {field: value}\n    condition: sel\n";
let warnings = lint_yaml_str(source);
let fixable: Vec<_> = warnings.iter().filter(|w| w.fix.is_some()).collect();
let outcome = apply_fixes_to_source(source, &fixable);
println!("applied {} fix(es)", outcome.applied);
```

## Formatting

{{ added "0.27.0" }}

`format_yaml` rewrites a whole Sigma file into the canonical layout used by `rsigma rule fmt` and the LSP. It keeps comments, anchors, aliases, tags, and directives, and it runs a semantic guard before returning changed text. `format_yaml_range` formats only the smallest block mapping that contains a byte range and returns the replacement plus the byte span to splice; it returns `Ok(None)` when that mapping is already canonical.

```rust
use rsigma_parser::{format_yaml, format_yaml_range};

let source = "title: Test\nlogsource:\n  category: test\ndetection:\n  selection:\n    Field: value\n  condition: selection\n";

let outcome = format_yaml(source).unwrap();
assert!(outcome.changed);
assert!(outcome.formatted.contains("\n    category: test\n"));

let start = source.find("selection:").unwrap();
let end = source.find("condition: selection").unwrap() + "condition: selection".len();
if let Some(edit) = format_yaml_range(source, start, end).unwrap() {
    let mut formatted = String::new();
    formatted.push_str(&source[..edit.start]);
    formatted.push_str(&edit.replacement);
    formatted.push_str(&source[edit.end..]);
    assert!(formatted.contains("\n      Field: value\n"));
}
```

`FormatError` distinguishes the reasons a file is left alone:

| Variant | Meaning |
|---------|---------|
| `Yaml` | The input is not valid YAML. The message carries a one-based line and column. |
| `NotSigma` | A document is empty, not a mapping, or has none of `detection`, `logsource`, `correlation`, or `filter`. |
| `InvalidSigma` | The YAML parses but the Sigma parser reports an error. |
| `Unsupported` | Valid YAML the formatter cannot lay out safely, such as a comment between a key and its scalar value, an explicit complex key, a comment inside a flow sequence, more than 64 levels of nesting, or output larger than 16 times the input. |
| `Guard` | The rewrite would change values, parsed rules, diagnostics, comments, anchors, aliases, tags, directives, or `action` values. |
| `Range` | The requested range is outside the document, splits a character, or cannot be formatted on its own. |

The `fmt` feature is enabled by default and pulls in `tree-sitter` and `tree-sitter-yaml`. Disable default features for parser-only `wasm32-unknown-unknown` builds. See [Formatting Rules](../guide/formatting-rules.md) for the layout, key order, comment placement, and refused constructs.

## Condition parsing

The condition parser is exposed standalone so a tool that just wants to operate on `condition:` strings does not have to build a full rule:

```rust
use rsigma_parser::parse_condition;

let ast = parse_condition("selection_a and not (selection_b or selection_c)")?;
println!("{ast:#?}");
```

Bounds: `MAX_CONDITION_LEN = 64 KiB`, `MAX_CONDITION_DEPTH = 64`. See [Security Hardening](../reference/security.md#input-size-and-depth-caps).

Parentheses and each `not` in a run of `not` operators count toward `MAX_CONDITION_DEPTH` together. Deserializing a `ConditionExpr` fails once the tree is deeper than `condition::MAX_CONDITION_TREE_DEPTH` (256 nodes from the root), which leaves room for every condition the parser accepts plus the levels that filters add. {{ added "0.29.0" }}

A `temporal` or `temporal_ordered` correlation with a string `condition:` may omit `rules:`, in which case the parser derives the references from the condition in order of first appearance; a selector there requires `rules:`. Every identifier in the condition must appear in `rules:`, and a missing one is an `InvalidCorrelation` parse error. A listed rule the condition never references is left for the linter. {{ added "0.29.0" }}

## Semantic validation

{{ added "0.24.0" }}

The parser validates rule semantics, not only structure. A detection or filter rule fails to parse when its `logsource` is missing or sets none of `category`, `product`, and `service`, when a field combines conflicting modifiers (`|gt|lt`), when a value has the wrong type for its modifiers (a number under `contains`, a string under `gt`), when a `re` or `cidr` value is invalid, when a named detection is empty, or when the condition references a detection that does not exist. Each error is collected per document in `SigmaCollection::diagnostics` and names the field. The usable-logsource requirement is stricter than pySigma's parser, which accepts an empty `logsource` mapping.

The checks live in the `validate` module. `rsigma-ir` reruns `check_detection_item` when it lowers a rule, so detection items a processing pipeline rewrites after parsing are checked too. Invalid regex syntax still reaches the evaluator's regex compiler so library callers retain the specific `EvalError::InvalidRegex` error.

```rust
use rsigma_parser::validate::{check_modifiers, check_regex};
use rsigma_parser::Modifier;

assert!(check_modifiers(&[Modifier::Gt, Modifier::Lt]).is_err());
assert!(check_regex("a(b").is_err());
assert!(check_regex("(?<!x)y").is_ok());
```

`check_regex` accepts lookaround and backreferences, as pySigma does. The `rsigma-eval` regex engine does not support them, so such a rule parses and then fails to compile.

## Error handling

`SigmaParserError` from `thiserror` (also re-exported as `error::Result<T>`). Variants cover YAML syntax errors, missing required fields, invalid modifiers and modifier combinations (`InvalidModifiers`), invalid values and detections, condition-expression errors, and the size/depth caps above. `Condition` errors carry a `SourceLocation` so callers can highlight the offending location in source, and `kind()` returns the variant as a payload-free `SigmaParserErrorKind`.

The parse functions return `Err` only when they cannot start, for example when a file cannot be read. Problems inside the input are recorded on the returned collection as `CollectionDiagnostic` values in `SigmaCollection::diagnostics`, so one bad document does not hide the others: {{ added "0.25.0" }}

- `severity` is `Error` when a document, a file, or the rest of the YAML stream was dropped, and `Warning` when a document was kept with an invalid `status`, `level`, `related` entry, or `sigma-version` ignored.
- `kind` says what failed: `YamlSyntax`, `NotAMapping`, `CollectionAction`, `Document(SigmaParserErrorKind)`, `Metadata`, or `File(SigmaParserErrorKind)`. A `CustomAttribute` warning reports a `custom_attributes:` entry named after a standard Sigma key or `action`, which is kept as a custom attribute and does not set that key. {{ added "0.29.0" }}
- `document` is the zero-based index of the YAML document, `path` is the file when the collection was read from disk, and `location` is set for YAML syntax and condition errors.
- `Display` prints `message`.

`has_errors()`, `error_count()`, and `into_result()` count only errors, so warnings alone are not a failure. `warning_count()`, `errors()`, and `warnings()` give the rest.

```rust
use rsigma_parser::parse_sigma_yaml;

let collection = parse_sigma_yaml(yaml)?;
for warning in collection.warnings() {
    eprintln!("warning: {warning}");
}
let collection = collection.into_result().map_err(|diagnostics| {
    diagnostics.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
})?;
```

## See also

- [`rsigma-eval`](eval.md) for the next layer: compile and evaluate.
- [`rsigma-convert`](convert.md) for generating backend queries from the AST.
- [Lint Rules reference](../reference/lint-rules.md) for the {{ rsigma.lint.rules }} lint checks the crate ships.
- [`rsigma-parser` README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-parser/README.md) for the full AST reference and modifier matrix.
- [docs.rs/rsigma-parser](https://docs.rs/rsigma-parser) for the generated API documentation.
