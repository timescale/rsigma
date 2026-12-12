# rstix

[![CI](https://github.com/timescale/rsigma/actions/workflows/ci.yml/badge.svg)](https://github.com/timescale/rsigma/actions/workflows/ci.yml)

`rstix` is a Rust library crate for **STIX 2.1** in the rsigma workspace. With the default **`serde`** feature it provides a typed object model for all 42 built-in STIX types (3 meta, 19 SDO, 2 SRO, 18 SCO), `StixObject` dispatch, `Bundle` parsing with streaming (`parse_reader`) for ATT&CK-scale corpora, deterministic SCO ID derivation, and advisory semantic checks via **`Bundle::validate()`** (T1, see [Validation tiers](#validation-tiers)). Without `serde`, `core`, `id`, `vocab`, and programmatic **`model`** types are available, but not bundle parse/serialize or `Bundle::validate()`.

Six optional Cargo features extend the default `serde` bundle model (each implies `serde` unless noted):

- `pattern`: STIX patterning engine: parse, type-check, Level 1-3 evaluation, canonical printer, and `Indicator` wiring via `IndicatorBuilder`.
- `validate`: profile-based Validation Pipeline: all twelve checks, `STIX-E/W/I/H` diagnostics, and raw-JSON entry points (implies `pattern`).
- `graph`: property graph construction and traversal over parsed bundles (SRO edges, inlined `_ref`/`_refs`, indicator-centric expansion).
- `marking`: effective TLP and statement marking resolution (object-level and granular property selectors).
- `store`: in-memory STIX store with typed queries, SCO fingerprint reporting, and bundle import.
- `store-fs`: filesystem-backed durable store (`FsStore`; implies `store`).
- `taxii`: TAXII 2.1 HTTP client: discovery, collections, object CRUD, manifest, status polling, auth providers, pagination, retry, rustls TLS (PEM and PKCS#12 mTLS via `ClientCertificate`; `TaxiiClient`; implies `serde`).
- `taxii-store`: TAXII collection ingest into [`StixStore`](store::StixStore) via [`ingest_collection`](taxii::ingest_collection) (implies `taxii` and `store`).

## Install

```toml
[dependencies]
rstix = "0.31.0"
# Pattern Engine + Validation Pipeline:
# rstix = { version = "0.31.0", features = ["pattern", "validate"] }
# Graph, marking, store (combine as needed):
# rstix = { version = "0.31.0", features = ["graph", "marking", "store"] }
```

This library is part of [rsigma].

## Public API

### Entry points

- `parse_bundle(json: &str)`: parse a STIX 2.1 bundle into a typed [`Bundle`](model::Bundle) (alias for [`Bundle::parse`](model::Bundle::parse)).
- `model::Bundle::parse_reader(R: Read)`: stream-parse large bundles with default [`ParseOptions`](model::ParseOptions).
- `model::Bundle::parse_with_options(json, opts)` / `parse_reader_with_options`: bundle parse with custom types and limits.
- `core::StixId::parse(id: &str)`: parse and validate STIX object IDs in `{type}--{uuid}` form. The type name must be 3 to 250 characters of `a-z`, `0-9`, and `-`, starting with a letter, and the UUID must be hyphenated.
- `core::StixId::generate(type_name: &str)`: create a random UUIDv4-based STIX ID for a type prefix.
- `id::generate_sco_id(kind, value)`: generate deterministic SCO IDs using canonicalized contributing properties.
- `id::select_id_contributing_properties(kind, value)`: extract SCO id-contributing fields.
- `id::jcs_canonicalize(value)`: canonicalize JSON for deterministic ID derivation.

### Error types

- `ParseError`: top-level parse error enum (JSON errors, bundle shape, duplicate ids, object limits, unknown types, a passed `ParseOptions::deadline` as `DeadlineExceeded`, and wrapped `ModelError`).
- `model::ModelError`: model-level invariant violations at T0 parse (for example non-empty `source_name`, external-reference §2.5.2 detail fields, granular-marking selectors).
- `core::StixIdError`: errors for STIX ID parsing and typed-ID conversion.
- `core::TimestampError`: errors for STIX/TAXII timestamp parsing.
- `core::ConfidenceError`: confidence range and scale-label errors.
- `core::LanguageTagError`: language tag parsing errors.
- `id::DeterministicIdError` / `id::JcsError`: deterministic SCO-ID derivation errors.

### API by feature

Rust modules (`core`, `model`, …) are implementation layout. Enable capabilities with **Cargo features** and the phase names below.

| Cargo feature | Phase | Primary API |
| ------------- | ----- | ----------- |
| *(always on)* | **Core Foundation** | `StixId`, typed ID wrappers, `StixTimestamp`, `TaxiiTimestamp`, `Confidence`, `SpecVersion`, `LanguageTag`; `generate_sco_id`, JCS canonicalization; vocabulary tables in `vocab` |
| `serde` (default) | **Data Model + Serialization** | `parse_bundle`, `Bundle::parse` / `parse_reader`, `StixObject`, `ParseOptions`, `TypeRegistry`, serialize, T1 `Bundle::validate()` |
| `pattern` | **Pattern Engine** | `Pattern::parse`, `Pattern::evaluate`, `matches_single`, `matches_single_with_bundle`, `evaluate_observed_data`, `Pattern::canonical`, `IndicatorPattern` AST at deserialize, `IndicatorBuilder` |
| `validate` | **Validation Pipeline** | `Validator`, profiles, `ValidationPhase`, structured `STIX-E/W/I/H` diagnostics, raw JSON entry points |
| `graph` | **Graph + Marking + Store** (graph) | `StixGraph`, `EdgeTraversal`, `RelationshipExpander` |
| `marking` | **Graph + Marking + Store** (marking) | `MarkingResolver`, `TlpV2Level`, granular selector resolution |
| `store` | **Graph + Marking + Store** (store) | `StixStore`, `MemoryStore`, `StixQuery`, `TextMatch`, `ImportReport` |
| `store-fs` | **Graph + Marking + Store** (durable store) | `FsStore` (implies `store`) |
| `taxii` | **TAXII Client** | `TaxiiClient`, `TaxiiEnvelope`, auth, pagination, TLS/DANE |
| `taxii-store` | **TAXII collection ingest** | `ingest_collection` into `StixStore` (implies `taxii` + `store`) |

## Feature flags

- `serde` (default): enables serialization and deserialization support.
- `pattern`: STIX patterning lexer, Level 1-3 parser, SCO schema type-checker, and evaluator (`Pattern::parse`, `Pattern::evaluate`). Implies `serde` (evaluation uses typed bundle/SCO model types).
- `validate`: profile-based Validation Pipeline (`Validator`, structured `STIX-E/W/I/H` diagnostics, raw JSON entry). Implies `serde` and `pattern`.
- `graph`: STIX property graph over parsed bundles (`StixGraph::from_bundle`, SRO traversal, inlined refs, `RelationshipExpander`). Implies `serde`.
- `marking`: TLP and statement marking resolution (`MarkingResolver`, `TlpV2Level`, granular selectors). Implies `serde`.
- `store`: in-memory STIX object store (`MemoryStore`, `StixQuery`, `TextMatch`, `ImportReport`). Implies `serde`.
- `store-fs`: filesystem-backed durable store (`FsStore`). Implies `store`.
- `taxii`: TAXII 2.1 HTTP client (`TaxiiClient`, `TaxiiEnvelope`, Bearer/Basic/API-key auth, cursor + header pagination, retry, rustls TLS with PEM and PKCS#12 mTLS). Implies `serde`.
- `taxii-store`: paginated collection fetch into `MemoryStore` / `FsStore` via `ingest_collection`. Implies `taxii` and `store`.

## Current status

```mermaid
flowchart TB
    CF["Core Foundation<br/>(always on)"]
    SERDE["Data Model + Serialization<br/>`serde` default"]
    PAT["Pattern Engine<br/>`pattern`"]
    VAL["Validation Pipeline<br/>`validate`"]
    GMS["Graph · Marking · Store<br/>`graph` · `marking` · `store` · `store-fs`"]
    TAX["TAXII Client · ingest<br/>`taxii` · `taxii-store`"]

    CF --> SERDE
    SERDE --> PAT
    PAT --> VAL
    SERDE --> GMS
    SERDE --> TAX
```

Solid arrows are **feature dependencies** (`validate` → `pattern` → `serde`; `store-fs` → `store`; `taxii-store` → `taxii` + `store`). `graph`, `marking`, `store`, and `taxii` each require `serde` only.

| Phase | Cargo feature(s) | Status |
| ----- | ---------------- | ------ |
| **Core Foundation** | *(always on)* | Typed IDs, timestamps, confidence, vocabulary tables, programmatic model types, deterministic SCO IDs |
| **Data Model + Serialization** | `serde` (default) | Full typed object model, bundle parse/stream, ref validation, advisory `Bundle::validate()`: see [Validation tiers](#validation-tiers) and [Wire conformance](#wire-conformance-stix-21) |
| **Pattern Engine** | `pattern` | Level 1-3 parse, type-check, evaluation, canonical printer, Indicator wiring |
| **Validation Pipeline** | `validate` | Twelve phases, four profiles, 39 structured diagnostics, conformance corpus + per-code coverage tests |
| **Graph + Marking + Store** | `graph`, `marking`, `store`, `store-fs` | Property graph, TLP/granular resolution, in-memory and filesystem store |
| **TAXII Client** | `taxii`, `taxii-store` | All seven TAXII 2.1 endpoint groups, auth, pagination, rustls TLS (PEM + PKCS#12 mTLS), collection ingest |
| **Optional corpus** | none | MITRE ATT&CK via `RSTIX_ATTCK_BUNDLE`; CI uses synthetic 5 000-object streaming tests |

Phase delivery is **complete** for the above surfaces. **STIX 2.1 wire conformance** at parse and under `interop_strict` is documented in [Wire conformance (STIX 2.1)](#wire-conformance-stix-21).

## Usage

```rust
use rstix::core::{IndicatorId, StixId, StixTimestamp};
use rstix::model::common::SdoSroCommonProps;
use rstix::parse_bundle;

let bundle = parse_bundle(
    r#"{"type":"bundle","id":"bundle--00000000-0000-0000-0000-000000000000","objects":[]}"#,
)
.unwrap();
assert_eq!(bundle.id().type_name(), "bundle");

let id = StixId::generate("indicator");
let typed = IndicatorId::from_stix_id(id).unwrap();
assert_eq!(typed.as_stix_id().type_name(), "indicator");

let ts = StixTimestamp::parse("2016-05-12T08:17:27.000Z").unwrap();
let common = SdoSroCommonProps::new(StixId::generate("campaign"), ts.clone(), ts);
let json = serde_json::to_string(&common).unwrap();
assert!(json.contains("\"spec_version\":\"2.1\""));
```

## Bundle parsing

Requires the **`serde`** feature (default).

### Methods

| Method | Use when |
| ------ | -------- |
| `Bundle::parse(&str)` | Entire JSON is in memory. |
| `Bundle::parse_with_options(&str, &ParseOptions)` | Custom types or stricter limits. |
| `Bundle::parse_reader(R: Read)` | Large files (MITRE ATT&CK ~50 MiB); streaming reader with byte cap. |
| `Bundle::parse_reader_with_options(R, &ParseOptions)` | Streaming + options. |

### Navigation

| Method | Description |
| ------ | ----------- |
| `bundle.objects()` | All objects in document order. |
| `bundle.into_objects()` | Take the objects, in document order, without cloning them. |
| `bundle.get(&StixId)` | Untyped lookup by id. |
| `bundle.get_typed::<T>(&StixId)` | Typed lookup (`Malware`, registered custom types, …). |
| `bundle.objects_of_type::<T>()` | Iterator over all objects of type `T`. |
| `bundle.extra_properties(&StixId)` | Properties captured beside the typed fields at parse: top-level `x_*` keys, top-level extension properties, and other unknown top-level keys. |
| `bundle.objects_with_extra_properties()` | Every object with its captured properties carried on the object itself, so each one serializes as it was read. Stores keep this form. |
| `Bundle::from_objects(id, objects)` | Build a bundle without reference validation. A typed object's captured properties move to `extra_properties`; a custom object keeps all of its properties. |
| `bundle.validate_refs()` | Re-run in-bundle ref existence and ref-kind checks (normally called during parse). |
| `bundle.validate()` | Collect T1 SHOULD-level semantic warnings (see below). |

The originally sketched `get::<T>()` API is implemented as **`get_typed::<T>()`** to avoid clashing with untyped `get`.

### `ParseOptions` defaults

| Field | Default | Purpose |
| ----- | ------- | ------- |
| `max_nesting_depth` | 64 | Reject deeply nested JSON (DoS guard). |
| `max_string_length` | 1_048_576 (1 MiB) | Max length of any JSON string value. |
| `max_bundle_bytes` | 256 MiB | Max bytes read from stream / checked for string parse. |
| `max_object_count` | `usize::MAX` | Max objects in one bundle. |
| `allow_custom` | `false` | Unknown `type` → error unless registered or allowed. |
| `decode_email_encoded_words` | `true` | Decode RFC 2047 encoded-words in `email-message` headers while parsing, in time linear in each header's length. Turn off for STIX JSON whose values are already decoded. |
| `deadline` | `None` | Stop with `ParseError::DeadlineExceeded` once this `Instant` has passed; checked before each object and before reference validation. Set with `ParseOptions::deadline(instant)`. `FsStore` drops it. |

Register custom STIX types on a `ParseOptions` instance (not global). Implement [`BundleObjectCast`](model::BundleObjectCast) on your type and call `ParseOptions::register_custom_type::<T>("x-my-type")`. See `tests/integration.rs`.

### Semantic validation (`Bundle::validate`)

Default **`serde` parse** enforces T0 MUST rules wired at the deserialize boundary (see [Validation tiers](#validation-tiers) and [Model invariant decisions](#model-invariant-decisions)). **`Bundle::validate()`** collects T1 **SHOULD**-level and advisory findings without rejecting the bundle. Callers requiring structured pass/fail gates use the optional **`validate`** feature (`Validator` profiles). There is no `strict` parse flag on `Bundle::parse`.

```rust
use rstix::model::{Bundle, ValidationCode};

let report = bundle.validate();
assert!(report.is_clean()); // warnings only; never fails the bundle
for w in report.warnings_with_code(ValidationCode::StixW0031TlpV1Encoding) {
    eprintln!("{}: {}", w.object_id.as_deref().unwrap_or("?"), w.message);
}
```

| `ValidationCode` | Meaning |
| ---------------- | ------- |
| `StixW0031TlpV1Encoding` | Legacy TLP 1.x marking encoding or TLP1 marking ref (STIX-W0031). |
| `ScoDeterministicIdMismatch` | SCO `id` does not match UUIDv5 from id-contributing properties. |
| `GranularSelectorSemanticInvalid` | Granular-marking selector does not resolve on the object (also rejected at parse). |
| `LanguageContentValueMismatch` | Translation type, list length, or nested object shape does not mirror the target (§7.1.1; also rejected at parse). |
| `LanguageContentObjectModifiedMismatch` | `object_modified` does not match target `modified` (§7.1.1 MUST; also rejected at parse). |
| `LocationCountryNotIso3166` | `country` is not ISO 3166-1 alpha-2. |
| `LocationRegionNotInOpenVocab` | `region` is not in STIX `region-ov`. |
| `InvalidCapecExternalReference` | CAPEC `external_id` shape (attack-pattern). |
| `InvalidCveExternalReference` | CVE `external_id` shape (vulnerability). |
| `RelationshipEndpointMatrixInvalid` | Relationship source/target types outside STIX 2.1 matrix (also `STIX-I0002` under `interop_strict`). |

`GranularSelectorSemanticInvalid`, `LanguageContentValueMismatch`, and `LanguageContentObjectModifiedMismatch` are enforced at parse (`ModelError`) and mirrored as T1 warnings when validating bundles built via `Bundle::from_objects()` without re-parsing wire JSON. Language-content keys for properties that do not exist on the target object are silently ignored at parse and validation (§7.1.1 MUST be ignored). Artifact `encryption_algorithm` and other T0 MUST rules are rejected at parse (`ModelError`), not only via this advisory table.

## Pattern Engine (STIX §9)

The optional **`pattern`** feature adds the full STIX patterning engine: parse, type-check, evaluate Levels 1-3, canonical printing, and Indicator AST wiring at deserialize time.

```mermaid
flowchart LR
    subgraph PE ["Pattern Engine, `pattern` feature"]
        SRC["Pattern string"] --> LEX["Lexer"]
        LEX --> PAR["Parser<br/>Levels 1-3"]
        PAR --> AST["PatternAst"]
        AST --> TCK["SCO type checker"]
        TCK --> PAT["Pattern<br/>(validated)"]
        IND["Indicator STIX pattern<br/>(`serde` + `pattern`)"] --> PAT
        PAT --> EVAL["Evaluator"]
        CTX["ObservationContext"] --> EVAL
        PATH["Path resolver<br/>(_ref, extensions, CIDR)"] --> EVAL
        SEC["Regex safety<br/>(MATCHES)"] --> EVAL
        EVAL --> OUT["match result"]
        PAT --> CANON["Canonical printer"]
    end
```

| Component | Role | Status |
| --------- | ---- | ------ |
| Lexer | Tokenizer; 64 KiB input cap | Done |
| Parser | Recursive-descent parser; dict keys, ref-list `[*]`, custom SCO types; 64-level depth (parentheses, `NOT`, `IN` lists, and qualifiers), 256 observations, and 256 comparisons per observation, all enforced while parsing | Done |
| SCO type checker | Property paths, `extensions.'…'`, `_ref.type`, ISSUBSET on CIDR strings | Done |
| Evaluator | Level 1-3 evaluation, `matches_single`, `matches_single_with_bundle`, `evaluate_observed_data`; each observation expression is matched against each observation once, within a step limit | Done |
| Observation context | `ObservationContext`, `TimestampedObservation`, observed-data builder | Done |
| Path resolver | Object-path resolution (extensions, ref lists, binary fields), CIDR, `_ref` via bundle; each dereference step keeps every object once and is capped | Done |
| Regex safety | Regex compile size limit + PCRE DOTALL for `MATCHES`; regexes compiled once and shared by every pattern, within a 64 MiB cache | Done |
| Canonical printer | `Pattern::canonical`, `Display` | Done |
| Observable extraction | `Pattern::simple_observables` | Done. Exact `=` and `IN` values only. Qualifiers, `AND`, `FOLLOWEDBY`, and `NOT` return `UnsupportedReason`. |

```rust
use rstix::Pattern;
use rstix::model::sdo::Indicator;
use rstix::pattern::{ObservationContext, TimestampedObservation};

let pattern = Pattern::parse("[ipv4-addr:value = '198.51.100.1/32']")?;
assert_eq!(pattern.observed_types().len(), 1);
assert_eq!(pattern.canonical(), "[ipv4-addr:value = '198.51.100.1/32']");

// Level 1: single SCO
let sco = /* ... */;
assert!(pattern.matches_single(&sco)?);

// Levels 2-3: timestamped observations
let ctx = ObservationContext::from_scos(&observations);
assert!(pattern.evaluate(&ctx)?);

// Indicator: STIX patterns carry parsed AST at deserialize time (pattern + serde)
let indicator: Indicator = serde_json::from_str(json)?;
indicator.pattern.parsed_pattern()?.evaluate(&ctx)?;

// Programmatic construction (always available; STIX patterns parse at build when `pattern` is on)
use rstix::model::sdo::IndicatorBuilder;
let indicator = IndicatorBuilder::with_timestamps(created, modified)
    .stix_pattern("[ipv4-addr:value = '198.51.100.3']", None)
    .valid_from(valid_from)
    .build()?;
```

### Scope (Pattern Engine: complete)

| Shipped in the `pattern` feature |
| ---------------------------------- |
| Lexer, Level 1-3 parser, `PatternAst`, type-checker |
| `Pattern::parse`, `Pattern::evaluate`, `matches_single`, `matches_single_with_bundle`, `evaluate_observed_data` |
| Full §9 evaluation: comparisons (including `MATCHES`, hex/binary), temporal qualifiers, `_ref` paths, custom SCO types |
| `ObservationContext`, observed-data context builder (embedded SRO skipped) |
| Canonical printer + §9.8 parse/print round-trip tests |
| `IndicatorPattern::Stix { parsed }` at deserialize; `IndicatorPattern::evaluate` |
| `IndicatorBuilder`: fluent STIX/external pattern construction; setters store config, validation (parse + [`Indicator::validate`]) at `build()`, same materialization boundary as deserialize |
| `fuzz_stix_pattern` fuzz target |
| Spec §9.8 fixture-backed parse + eval tests (`tests/pattern_spec_eval.rs`) |

Authoritative grammar: **STIX Specification §9** (not §8). The `Pattern` struct holds a validated `PatternAst` after parse and type-check.

Evaluation notes (STIX §9):

- **`TimestampedObservation::at`**: `Option<StixTimestamp>`; patterns with `WITHIN`, `FOLLOWEDBY`, `REPEATS`, or `START`/`STOP` return `MissingTimestamp` when any observation lacks a timestamp. Plain observation expressions accept `at: None`.
- **`matches_single_with_bundle`**: pass a bundle when Level 1 patterns dereference `_ref` paths. Absent optional `_ref` properties yield no match for comparisons and `false` for `EXISTS`; present refs that cannot be resolved in the bundle still return `RefResolution`.
- **`LIKE` / `MATCHES` (§9.6.1)**: pattern constants and string property values are NFC-normalized before comparison; `MATCHES` compiles with PCRE DOTALL (`.` matches newlines) and a 1 MiB compile-size cap.
- **Custom SCO types** (`x-usb-device`, …): vendor types deserialize as `CustomSco`; parsed and type-checked permissively (leaf properties as string).
- **`process:name`**: resolved from `image_ref` → file name when a bundle is present, otherwise from the executable token in `command_line`.
- **`file:created`**: alias for `ctime`.
- **`network-traffic:dst_ref.type`**: `_ref` dereference then `type` property on the target SCO.
- **`file:hashes.MD5`**: dictionary dot-key syntax per §9.7.3.
- **`extensions.'…'`**: predefined SCO extension paths (e.g. `windows-pebinary-ext.sections[*].entropy`).
- **`ISSUBSET` / `ISSUPERSET` on string**: IP/CIDR subset checks per §9.6.

### Evaluation limits

| Limit | Value | When exceeded |
| ----- | ----- | ------------- |
| `MAX_REF_DEREFERENCES` | 8 `_ref` or `_refs` dereferences in one object path | `Pattern::parse` fails with `PatternError::TypeError`. |
| `MAX_PATH_TARGETS` | 10,000 distinct objects reached by one dereference step | Evaluation fails with `PatternMatchError::PathTooWide`. |
| `MAX_EVAL_STEPS` | 10,000,000 steps in one evaluation | Evaluation fails with `PatternMatchError::StepLimitExceeded`. |
| `MATCHES_REGEX_CACHE_BYTES_GLOBAL` | 64 MiB of compiled `MATCHES` regexes kept for every pattern in the process | The least recently used regexes are dropped and compiled again when next used. |

Each dereference step keeps every object it reaches once, so a chain of `_refs[*]` over objects that reference each other visits each object once per step instead of once per path. Evaluation records whether each observation expression matches each observation, so nested `AND`, `OR`, `FOLLOWEDBY`, `WITHIN`, `REPEATS`, and `START`/`STOP` do not re-evaluate their operands. A step is one object visited on a path, one observation expression checked against one observation, one `IN` list item, or 64 bytes of a string scanned by `LIKE`. A `MATCHES` search walks the regex's lazy DFA with a fresh cache and costs one step per 64 bytes of the string it reads (at least one) and one per 16 bytes of DFA states it builds, charged every 4 KiB, so a long search stops at the limit as it goes and the same search always costs the same steps. When the lazy DFA quits (on a non-ASCII byte next to a Unicode word boundary) or gives up (when it keeps rebuilding its states), the search falls back to the full regex engine, whose work per byte grows with the regex's NFA states active at once: it costs one step per 64 bytes of the string for every 16 NFA states of the regex (at least one), charged before it starts, so it does not start when that does not fit in the steps left. Over 107 distinct `MATCHES` regexes from published STIX content (the OASIS elevator and slider idioms, the STIX 2.1 specification examples, the OASIS pattern validator tests, and the spuc examples) and common detection shapes (Unicode `\w`, `\d`, and `\b`, large repetitions, alternations), each evaluated against 1, 16, and 256 observations of 1 KiB to 64 KiB strings, ASCII or not, none reaches `MAX_EVAL_STEPS`. In a release build, regexes built to defeat the lazy DFA stop at it after 0.6 to 1.3 s when the lazy DFA gives up on them, and after 1.2 to 4 s when a Unicode `\b` sends non-ASCII strings to the full engine, the longest for the largest such regex a pattern can hold (`[ab]*a[ab]{14000}\b`, which keeps up to 14,000 NFA states active at once). Compiling a `MATCHES` regex costs one step per 8 bytes of the size limit it compiles under: 64 KiB, or 1 MiB for larger regexes. `MATCHES` regexes are compiled on first use and kept in one cache shared by every pattern, measured by the heap bytes of each compiled regex and its lazy DFA, and each fallback search reuses a search cache that no other search is using. `LIKE` places each `%`-separated segment at its leftmost match in one pass.

Fixtures: `tests/fixtures/pattern/` (§9.8 examples) and `tests/fixtures/pattern/sco-fields/` (manifest-driven SCO field paths, 276 cases). Integration tests: `tests/pattern_parse.rs`, `tests/pattern_spec_eval.rs`, `tests/pattern_eval_operators.rs`, `tests/pattern_eval_sco_fields.rs`, `tests/pattern_eval_errors.rs`, `tests/pattern_eval_security.rs`, `tests/pattern_indicator.rs` (requires `pattern` feature).

### Pattern Engine design decisions

Recorded engineering choices for the `pattern` feature and Indicator integration. Summaries also appear on the [rstix library page](https://github.com/timescale/rsigma/blob/main/docs/content/library/rstix.md#pattern-engine-design-decisions).

<a id="dd-pe-001--indicatorbuilder-validates-at-build-not-in-setters"></a>

#### DD-PE-001: `IndicatorBuilder` validates at `build()`, not in setters

| | |
| --- | --- |
| **Status** | Accepted (PR #296) |
| **Applies to** | `model::sdo::IndicatorBuilder`, `IndicatorBuilderError` |
| **Feature** | `pattern` optional for STIX parse; builder API always available |

**Context.** Indicators carry a detection pattern (`pattern` / `pattern_type` / `pattern_version` on the wire). STIX patterns (`pattern_type = stix`) must parse and type-check when the Pattern Engine is enabled. Callers can construct indicators from JSON (deserialize) or programmatically (`IndicatorBuilder`).

**Decision.** `IndicatorBuilder` setters (`stix_pattern`, `name`, `valid_from`, …) only store configuration and return `Self`. All validation runs in `build()`:

1. Required fields present (`common`, `pattern`, `valid_from`).
2. STIX pattern parse and type-check (`Pattern::parse`) when the `pattern` feature is enabled.
3. `Indicator::validate()` (time window, kill-chain phases, SDO common props).

`stix_pattern()` stores the raw string; it does **not** parse or return `Result`.

**Rationale.**

- **Same materialization boundary as deserialize.** JSON deserialization parses STIX patterns in `indicator_pattern_from_wire` when the full `Indicator` is constructed, not when individual fields are read. `build()` is the programmatic equivalent of that boundary.
- **Single validation choke point.** One `IndicatorBuilderError` surface for missing fields, pattern errors, and model invariants: consistent with fluent builders elsewhere (`http::Request::builder`, client builders).
- **Fluent chain.** Setters return `Self`, so callers use one `?` at the end of the chain instead of after every setter.

**Alternatives considered.**

| Alternative | Why not chosen |
| ----------- | -------------- |
| Parse in `stix_pattern() -> Result<Self, _>` | Fail-fast at the call site, but breaks the infallible setter chain (`?` after every step). |
| Error accumulation (parse in `stix_pattern`, store `Err`, return at `build()`) | Same user-visible outcome as `build()`-time parse with more internal state; no clear benefit for rstix. |
| Type-state builder (`MissingPattern` → `HasPattern` → `Ready`) | Strongest compile-time guarantees; rejected as disproportionate for the current Pattern Engine API. |

**Consequences.**

- Invalid STIX patterns surface as `IndicatorBuilderError::Pattern` from `build()`, not from `stix_pattern()`.
- With `pattern` disabled, `build()` stores `IndicatorPattern::Stix { raw, pattern_version }` without an AST (same as serde-only deserialize).
- Pre-parsed patterns can be supplied via `.pattern(IndicatorPattern::stix(...)?)` or `.pattern(...)` after calling `Pattern::parse` / `IndicatorPattern::stix` directly.

User-facing docs: [rstix library page](https://github.com/timescale/rsigma/blob/main/docs/content/library/rstix.md#pattern-engine-stix-9).

## Graph

The optional **`graph`** feature builds a property graph from a parsed [`Bundle`](model::Bundle):

- **SRO edges:** each `relationship` object indexes an outgoing edge from `source_ref` to `target_ref`; each `sighting` indexes an edge from the sighting id to `sighting_of_ref` (type `"sighting"`). Full SRO payloads are available via [`SroEdgePayload`](graph::SroEdgePayload) on [`Edge`](graph::Edge).
- **Inlined refs:** every typed `_ref` / `_refs` property (including SCO extensions such as `archive-ext.contains_refs` and `body_multipart[].body_raw_ref`) is indexed with a property path for [`StixGraph::unresolved_references`](graph::StixGraph::unresolved_references).
- **Traversal:** [`StixGraph::from`](graph::StixGraph::from) returns a [`TraversalBuilder`](graph::TraversalBuilder); chain `out_edges_matching` / `in_edges_matching` → [`EdgeTraversal`](graph::EdgeTraversal) → `targets` / `targets_as::<T>()`, plus `out_refs` / `in_refs`.
- **Expansion:** [`RelationshipExpander::expand_from`](graph::RelationshipExpander::expand_from) (any start node) and [`expand_from_indicator`](graph::RelationshipExpander::expand_from_indicator) walk matrix-valid relationship types up to a configurable depth (outgoing and incoming SRO edges).

```rust
use rstix::graph::{EdgePredicate, StixGraph};
use rstix::model::sdo::Malware;
use rstix::parse_bundle;

let bundle = parse_bundle(json)?;
let graph = StixGraph::from_bundle(&bundle)?;

let malware: Vec<&Malware> = graph
    .from(indicator_id)
    .out_edges_matching(EdgePredicate::Type("indicates"))
    .targets_as::<Malware>()
    .collect();

for (path, target_id) in graph.from(indicator_id).out_refs() {
    println!("ref {path} -> {target_id}");
}
```

Integration tests: `tests/graph.rs` (`graph` feature). Ref path inventory is shared with bundle ref validation at parse time.

## Marking

The optional **`marking`** feature resolves effective TLP and statement markings at query time:

- **`TlpV2Level`:** all five predefined TLP 2.0 UUIDs; `TLP:AMBER` vs `TLP:AMBER+STRICT` preserved with distinct `permits_disclosure` behavior.
- **`MarkingResolver`:** indexes `marking-definition` objects from a bundle; `effective_for_object` (most restrictive wins), `effective_for_property` / `effective_for_selector` (object-level markings plus the granular markings that cover the selector, most restrictive wins), `permits_disclosure(audience)` (object-level and every granular marking), `permits_property_disclosure(selector, audience)`, and `EffectiveMarking::language_tags` for granular language markings.
- **Fail closed:** the nine predefined TLP 1.x and 2.0 ids resolve from a built-in table whether or not their definitions are in the bundle, and a definition stored under one of them cannot change its level. A ref nothing resolves is in `EffectiveMarking::unresolved_marking_refs`; a custom definition whose TLP 2.0 extension, legacy `tlp` definition, or `TLP:` name claims an unknown level is in `unrecognized_tlp_refs`; a custom object's marking entry that does not parse is in `invalid_marking_refs`, as written. Markings on a marking definition apply transitively. `EffectiveMarking::is_resolved` is false while any of these lists is non-empty, and disclosure is then refused (`EffectiveMarking::permits_disclosure`).
- **Granular selectors:** syntax validated at parse; `selector_matches_target` resolves selectors against wire JSON at marking resolution time, including the custom (`x_*`) and extension properties the bundle captured for the object.

```rust
use rstix::marking::{MarkingResolver, TlpV2Level};
use rstix::parse_bundle;

let bundle = parse_bundle(json)?;
let resolver = MarkingResolver::new(&bundle);
let effective = resolver.effective_for_object(&indicator_object);
assert_eq!(effective.tlp_level, Some(TlpV2Level::Red));
```

Acceptance tests: `tests/marking.rs` (`marking` feature).

## Store

The optional **`store`** feature provides an object-safe [`StixStore`](store::StixStore) trait and [`MemoryStore`](store::MemoryStore):

- **Every property kept:** stores keep each object with the properties a parse captured beside its typed fields (`x_*` properties, top-level extension properties, and other unknown top-level properties) on the object itself, as `Bundle::objects_with_extra_properties` gives them. `import_bundle` stores that form, `FsStore` writes and loads it, `get` returns it, and `export_bundle` hands the properties back to the bundle's `extra_properties`, so an exported bundle serializes, and resolves markings, as the bundle it came from. TAXII envelope objects carry the same form.
- **Versioned SDO/SRO storage:** versions of an SDO, SRO, or custom object are kept in `modified` order. A version whose `modified` time is already stored deduplicates when identical and replaces the stored one otherwise; an older version joins the history without becoming the latest, so re-importing history cannot bring back a revoked object. Objects without a `modified` time keep their order of arrival, ahead of the versions that have one; storing one that is already kept makes it the newest of them again instead of adding a copy, so writing a history back leaves it as it was. At most [`MAX_VERSIONS_PER_ID`](store::MAX_VERSIONS_PER_ID) versions are kept per id: storing another drops the oldest, and a version older than all of them is not stored ([`ImportReport::versions_dropped`](store::ImportReport::versions_dropped) counts both). Storing a version costs the same however many versions the id has.
- **Marking definitions are never versioned (STIX §7.2.1):** a marking definition that arrives under a stored definition's id with different content is not stored, so a permissive definition cannot replace a restrictive one. `import_objects` and `import_bundle` list the id in [`ImportReport::marking_conflicts`](store::ImportReport::marking_conflicts), and `export_bundle` returns the stored definition. A `FsStore` file holding differing entries for one marking definition loads the first and lists the id in `LoadReport::marking_conflicts`.
- **SCO asserted-id preservation:** store key is always the source `id`; UUIDv5 fingerprint is computed for dedup **reporting** only (`FingerprintConflict` in [`ImportReport`](store::ImportReport)). An import reports the conflicts of the SCOs it imports, so paginated ingest lists each conflict once.
- **Typed queries:** [`StixQuery`](store::StixQuery) builder with type-indexed scans, id filter, `modified_after`, labels, **`text_search`**, pagination (`QueryCursor` / `next_cursor`), and `StoreError::InvalidQuery` for out-of-range cursors. [`StixQuery::text_match`](store::StixQuery::text_match) compares `text_search` as a substring (default), a [`TextMatch::Token`](store::TextMatch::Token) with a boundary on both sides, or a [`TextMatch::Exact`](store::TextMatch::Exact) indexed value. `MemoryStore::query` filters borrowed objects against their indexed text, sorts the matching ids, and clones only the returned page. Every match mode reads each object's indexed text in one pass; a token search that finds an occurrence without a boundary continues from the term's longest overlap with itself instead of searching again one character later, so it finds overlapping occurrences without rescanning. A query fails with `StoreError::Budget` past [`MAX_QUERY_STEPS`](store::MAX_QUERY_STEPS) steps (one per object checked and one per 64 bytes of indexed text compared), or past [`StixQuery::step_limit`](store::StixQuery::step_limit), and releases the store when it does.
- **Existence checks:** [`StixStore::contains`](store::StixStore::contains) checks for an id; `MemoryStore` and `FsStore` answer without cloning the object.
- **SCO updates:** changed SCO content under the same asserted id updates the stored payload (`ImportReport::objects_updated`).
- **Export / delete:** [`StixStore::export_bundle`](store::StixStore::export_bundle) and [`StixStore::delete`](store::StixStore::delete) on all store backends.
- **`FsStore`** (`store-fs` feature): durable JSON-on-disk store with hot in-memory index; reopens persistently across process restarts. [`FsStore::reload_from_disk`](store::FsStore::reload_from_disk) re-reads object envelopes so long-lived handles (for example daemon `--stix-store` enrichment) observe writes from `taxii sync` without reopening the root directory. A file that cannot be read or parsed under the store's `ParseOptions` is skipped and listed in the [`LoadReport`](store::LoadReport) that `reload_from_disk` returns and [`FsStore::load_report`](store::FsStore::load_report) keeps; the other files still load. A write whose stored form would not load back is refused with `StoreError::NotReloadable` before anything changes. `import_objects` and `import_bundle` write each id's file once per call, however many of its versions the call holds.

```rust
use rstix::store::{FsStore, MemoryStore, StixQuery, StixStore};
use rstix::core::{SdoKind, StixObjectKind};
use rstix::parse_bundle;

let store = MemoryStore::new();
let report = store.import_bundle(&bundle)?;
let indicators = store.query(
    &StixQuery::new().type_filter(vec![StixObjectKind::Sdo(SdoKind::Indicator)])
)?;
let durable = FsStore::open("/var/lib/rstix/store")?;
```

Acceptance tests: `tests/store.rs` (`store` feature), `tests/store_fs.rs` (`store-fs` feature).

### Store and ingest limits

| Limit | Value | When exceeded |
| ----- | ----- | ------------- |
| `store::MAX_QUERY_STEPS` | 10,000,000 steps in one query: one per object checked, one per 64 bytes of indexed text compared | The query fails with `StoreError::Budget`. `StixQuery::step_limit` sets a lower or higher limit for one query. |
| `store::MAX_VERSIONS_PER_ID` | 1,000 versions of one object id | The oldest version is dropped, or the incoming one when it is older than all kept; `ImportReport::versions_dropped` and `LoadReport::versions_dropped` count them. |
| `IngestOptions::max_pages_per_sync` | 10,000 objects pages in one ingest (`DEFAULT_MAX_PAGES_PER_SYNC`) | The ingest fails with `TaxiiError::SyncLimitExceeded`; the pages already imported stay in the store. |
| `IngestOptions::max_objects_per_sync` | 1,000,000 objects in one ingest (`DEFAULT_MAX_OBJECTS_PER_SYNC`) | The ingest fails with `TaxiiError::SyncLimitExceeded` before importing the page that would pass it. |
| Ingest page size | Twice the filter's `limit` objects on one page | The ingest fails with `TaxiiError::OversizedPage` before the page's objects are parsed. |

### Graph + Marking + Store invariant decisions

| Area | Enforced behavior | Notes |
| ---- | ----------------- | ----- |
| Graph SRO edges | `relationship` and `sighting` indexed; sighting type is `"sighting"`. | Full payload via `SroEdgePayload` / `Edge::relationship()` / `Edge::sighting()`. |
| Graph ref traversal | `out_refs` / `in_refs` return owned `(path, id)` pairs (including dangling targets). | Zero-copy not possible for owned inlined target ids outside the bundle. |
| Marking resolution | Most restrictive TLP wins, across object-level markings, the granular markings that apply, and markings on those marking definitions; predefined TLP ids resolve without their definitions; granular selectors use JSON path matching on the object with its captured custom and extension properties; custom objects read wire common props. | `MarkingResolver` is query-time; validation pipeline emits separate TLP encoding warnings. |
| Marking disclosure | `permits_disclosure(audience)` uses `created_by_ref` vs audience for SameOrganization vs ThirdParty, counts every granular marking, and is false while any marking is unresolved or claims an unknown TLP level. | Amber+Strict blocks third parties per TLP 2.0 rules. |
| Store object-safety | `StixStore::get` returns owned clones; `MemoryStore::get_sco` returns owned `StoredSco`. | Required for `dyn StixStore` vtable safety. |
| Store SCO keys | Asserted source id is always the store key; UUIDv5 fingerprint is reporting-only. | Never silently rewrite SCO ids. |
| Store import refs | `ImportReport::unresolved_references` lists targets missing from **both** the imported bundle and the store. | Supports incremental TAXII ingest (`taxii-store`). |
| Store search | Full-text index updated on upsert; `StixQuery::text_search` is a case-insensitive substring, token, or exact match per `StixQuery::text_match`, each one pass over an object's indexed text. | Typed filters compose with text search; only the returned page is cloned; a query is bounded by `MAX_QUERY_STEPS`. |
| FsStore durability | One JSON file per object id under `objects/`; atomic write via temp file + rename. An id that does not map to a plain file name fails with `StoreError::InvalidObjectId` before anything is written. | `store-fs` feature implies `store`. |
| FsStore load | Each `objects/*.json` file loads on its own. An unreadable or unparseable file, or one that holds an id other than its file name, is skipped and reported in `LoadReport::skipped`; leftover `*.json.tmp` files are ignored. Loading never applies RFC 2047 decoding, since stored values are already decoded. | Open the store with the `ParseOptions` it is written with, for example the same `allow_custom`. |
| FsStore writes | Every object is serialized and parsed back under the store's `ParseOptions` before the in-memory index or disk changes; an object that fails is `StoreError::NotReloadable` and the whole call writes nothing. | Keeps every saved object loadable. |

## TAXII Client

The optional **`taxii`** feature provides an OASIS TAXII 2.1 HTTP client for all normative endpoint groups except Channels (spec §6), which are reserved and not implemented. Wire payloads use [`TaxiiEnvelope`](taxii::TaxiiEnvelope), **not** [`Bundle`](model::Bundle). Never POST a STIX Bundle to `add_objects`.

### Public API surface (`rstix::taxii`)

#### Client

| Type | Role |
| ---- | ---- |
| [`TaxiiClient`](taxii::TaxiiClient) | Async HTTP client for all TAXII 2.1 endpoints. |
| [`TaxiiClientConfig`](taxii::TaxiiClientConfig) | Builder-style configuration (see builder methods below). |

**`TaxiiClient` methods**

| Method | HTTP / behavior |
| ------ | ---------------- |
| `new(config)` | Build client with rustls (TLS 1.2 **and** 1.3; TLS 1.3 prefers hybrid ML-KEM key exchange). |
| `discover()` | `GET /taxii2/` |
| `discover_via_srv(domain, config)` | DNS SRV `_taxii2._tcp.{domain}` then discovery. Unless the SRV record is DNSSEC-validated, the server certificate must be valid for `domain`, not the SRV target, and credentials are sent only after that check. |
| `api_root(url)` | `GET {api_root}/` |
| `collections(url)` / `collection(url, id)` | List / get collection |
| `objects` / `objects_stream` / `poll_objects` / `poll_object_pages` | Paginated GET objects. `poll_object_pages` takes a [`PollBudget`](taxii::PollBudget) and delivers each page, returning [`PollStop::Budget`](taxii::PollStop) when the server still has more. `poll_objects` collects those pages and returns `PollBudgetExceeded` at that stop. |
| `get_object` / `object_stream` | GET object-by-id (section 5.6) |
| `add_objects` | POST envelope → 202 + status (auto-polls by default) |
| `delete_object` | DELETE with version filter |
| `manifest` / `manifest_stream` | Manifest resource |
| `object_versions` / `object_versions_stream` | Version list |
| `get_status` / `poll_status` | Status resource polling |

**`TaxiiClientConfig` builder methods**

| Method | Default | Purpose |
| ------ | ------- | ------- |
| `new(base_url)` | none | Server base URL (HTTPS required unless opted out). |
| `base_url(s)` | none | Override base URL. |
| `auth(provider)` | none | [`BearerAuth`](taxii::BearerAuth), [`BasicAuth`](taxii::BasicAuth), [`ApiKeyHeader`](taxii::ApiKeyHeader). |
| `timeout(d)` | 30s | HTTP timeout, and the time each objects page may take to parse. |
| `user_agent(s)` | `rstix/{version}` | User-Agent header. |
| `retry_policy(p)` | exponential | [`RetryPolicy`](taxii::RetryPolicy). No wait exceeds `max_delay`; a `Retry-After` longer than that ends the retries with the server's error. |
| `preflight(p)` | `Enabled` | [`PreflightPolicy`](taxii::PreflightPolicy): client-side `can_read`/`can_write` guards. |
| `post_submit(p)` | `PollUntilComplete` | [`PostSubmitPolicy`](taxii::PostSubmitPolicy): poll status after POST 202. |
| `capability(p)` | `Enforce` | [`CapabilityPolicy`](taxii::CapabilityPolicy): verify API Root `versions` + collection `media_types`. |
| `server_trust(p)` | `SystemRoots` | [`ServerTrustPolicy`](taxii::ServerTrustPolicy): PKIX against the operating system's certificate store, SPKI pin, or DANE. |
| `tlsa_cache(c)` | empty | [`TlsaCache`](taxii::TlsaCache): shared TLSA store for DANE. |
| `dns_nameserver(addr)` | system resolver | Override DNS for SRV/TLSA lookups (local CoreDNS). |
| `dane_require_dnssec(b)` | `true` | When `server_trust` is `Dane`: DNSSEC-validate TLSA prefetch and SRV and use only records proven Secure; set `false` for unsigned lab DNS only. |
| `server_identity(name)` | URL host | Check the server certificate (and, under `Dane`, look up TLSA) for `name` instead of the URL host. The connection, SNI, and `Host` header keep the URL host. |
| `clock_skew_correction(b)` | `true` | Shift a caller-supplied `added_after` by the server's HTTP `Date` offset. Cursors taken from `X-TAXII-Date-Added-Last` during pagination are never shifted, and an offset over 24 hours is ignored. Turn off when the caller's own `added_after` came from the server. |
| `client_certificate(c)` | none | [`ClientCertificate`](taxii::ClientCertificate): mTLS (PEM or PKCS#12, rustls). |
| `allow_insecure_http(b)` | `false` | Allow `http://` (tests/interop only). |
| `address_filter(f)` | none | Keep only destinations `f` accepts. Name lookup drops rejected addresses and fails when none remain. IP literals are checked on every request, including absolute URLs from the server. Requests go through the proxy the environment (or `proxies`) names, and each destination is checked before the proxy sees it: an IP literal, a cloud-metadata host name when `f` rejects `169.254.169.254`, or a host that resolves locally to a rejected address is refused. Redirects are followed one hop at a time with the same check, at most 10 hops, never from HTTPS to HTTP unless `allow_insecure_http` is set, and credentials go only to the original origin. With no filter, resolver, redirect, and proxy behavior stay unchanged. |
| `proxies(http, https, no_proxy)` | environment | Proxy URLs for `http://` and `https://` destinations and the `NO_PROXY` list, in place of `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY`. The proxy's own host is exempt from `address_filter`. |
| `max_response_bytes(n)` | 512 MiB | Reject oversized bodies (`Content-Length` or streaming cap) → [`TaxiiError::ResponseTooLarge`](taxii::TaxiiError::ResponseTooLarge). |
| `parse_options(o)` | default | STIX parse options for envelope objects. |
| `status_poll_interval(d)` | 1s | Delay between status polls. |
| `status_max_polls(n)` | 120 | Max polls before [`TaxiiError::StatusPollTimeout`](taxii::TaxiiError::StatusPollTimeout). |

#### TLS and server trust (section 8.5)

| Type / function | Purpose |
| --------------- | ------- |
| [`ServerTrustPolicy`](taxii::ServerTrustPolicy) | `SystemRoots` (default; the operating system's certificate store), `PinnedSpki`, `PinnedSpkiOnly`, `Dane`. |
| [`SpkiPin`](taxii::SpkiPin) | SHA-256 SPKI pin (`from_hex`). |
| [`TlsaCache`](taxii::TlsaCache) | Thread-safe TLSA record cache for DANE verification. |
| [`TlsaRecord`](taxii::TlsaRecord) | Parsed TLSA association data (RFC 6698). |
| [`build_rustls_config`](taxii::build_rustls_config) | Build rustls `ClientConfig` with the process-default provider, falling back to aws-lc-rs (TLS 1.2+1.3 only; optional `ClientCertificate` for mTLS on the rustls path). |
| [`resolve_tlsa(host, port)`](taxii::resolve_tlsa) | DNS TLSA lookup via system resolver (`_{port}._tcp.{host}`). |
| [`resolve_tlsa_with(host, port, nameserver)`](taxii::resolve_tlsa_with) | TLSA lookup via optional custom nameserver. |
| [`resolve_tlsa_with_options(...)`](taxii::resolve_tlsa_with_options) | TLSA lookup with [`DnsLookupOptions`](taxii::DnsLookupOptions). |
| [`DnsLookupOptions`](taxii::DnsLookupOptions) | `validate_dnssec` for `*_with_options` helpers (default `false`; TAXII client sets from `dane_require_dnssec` when `Dane`). |

[`ServerTrustPolicy::Dane`](taxii::ServerTrustPolicy::Dane) prefetches TLSA into [`TlsaCache`](taxii::TlsaCache) before HTTPS, then matches the server certificate at handshake (RFC 7671, fail-closed, usages 0-3). With default [`dane_require_dnssec(true)`](taxii::TaxiiClientConfig::dane_require_dnssec), those TLSA lookups and SRV records in [`discover_via_srv`](taxii::TaxiiClient::discover_via_srv) are DNSSEC-validated (TAXII §8.5.2 SHOULD), and only records the resolver proves Secure are used: an answer that is Insecure, Bogus, or Indeterminate is an `InvalidServerTrust` error before any connection. Set `dane_require_dnssec(false)` only for unsigned lab DNS. [`dns_nameserver`](taxii::TaxiiClientConfig::dns_nameserver) overrides the resolver target; it does not disable DNSSEC.

Usage 3 (DANE-EE) accepts a matching end-entity certificate without PKIX. Usage 2 (DANE-TA) builds the chain to the TLSA-matched anchor and checks name and expiry. Usage 1 (PKIX-EE) requires a matching end-entity certificate and PKIX. Usage 0 (PKIX-TA) requires PKIX and a match on an intermediate or the trust anchor of the validated path itself; a matching certificate the server sends but the path does not use does not count.

```mermaid
flowchart LR
    subgraph TAXII ["TAXII Client, `taxii` feature"]
        TRUST["ServerTrustPolicy::Dane"] --> TLSA["TLSA prefetch"]
        TLSA --> DNSSEC{"dane_require_dnssec"}
        DNSSEC -->|true| VAL["DNSSEC validate"]
        DNSSEC -->|false| RAW["plain DNS"]
        VAL --> HS["TLS handshake"]
        RAW --> HS
        HS --> MATCH["DANE certificate match"]
    end
```

TLS version policy: `build_rustls_config` passes `[&TLS12, &TLS13]` to rustls. Negotiation prefers the highest mutually supported version (typically TLS 1.3), where the aws-lc-rs provider offers hybrid ML-KEM (`X25519MLKEM768`) first. TLS 1.0/1.1 are not enabled.

#### Discovery and DNS

| Type / function | Purpose |
| --------------- | ------- |
| [`TaxiiDiscovery`](taxii::TaxiiDiscovery) | Discovery resource; `resolved_api_roots`, **`default_api_root()`**. |
| [`resolve_taxii_srv(domain)`](taxii::resolve_taxii_srv) | SRV lookup (system resolver) with RFC 2782 weighted random; skips `"."` targets. |
| [`resolve_taxii_srv_with(domain, nameserver)`](taxii::resolve_taxii_srv_with) | SRV lookup via optional custom nameserver (e.g. local CoreDNS). |
| [`resolve_taxii_srv_with_options(...)`](taxii::resolve_taxii_srv_with_options) | SRV lookup with [`DnsLookupOptions`](taxii::DnsLookupOptions). |
| [`TAXII2_SRV_SERVICE`](taxii::TAXII2_SRV_SERVICE) | Constant `"_taxii2._tcp"`. |
| [`HttpsPolicy`](taxii::HttpsPolicy) | HTTPS enforcement for URL resolution. |

#### Filters, pagination, wire types

| Type | Purpose |
| ---- | ------- |
| [`TaxiiFilter`](taxii::TaxiiFilter) / [`ObjectByIdFilter`](taxii::ObjectByIdFilter) / [`VersionsQueryFilter`](taxii::VersionsQueryFilter) / [`DeleteObjectFilter`](taxii::DeleteObjectFilter) | Query encoding (`match[type]`, `added_after`, `next`, …). |
| [`VersionFilter`](taxii::VersionFilter) / [`VersionSelector`](taxii::VersionSelector) / [`ObjectVersion`](taxii::ObjectVersion) | Version match encoding. |
| [`TaxiiEnvelope`](taxii::TaxiiEnvelope) | Wire envelope (not `Bundle`). |
| [`parse_envelope`](taxii::parse_envelope) | Parse envelope bytes with the same nesting, string, and object-count limits as `Bundle::parse_with_options`. |
| [`TaxiiPaged<T>`](taxii::TaxiiPaged) / [`TaxiiPageHeaders`](taxii::TaxiiPageHeaders) | Page body + `X-TAXII-Date-Added-*` headers. |
| [`TaxiiStatus`](taxii::TaxiiStatus) / [`StatusDetail`](taxii::StatusDetail) / [`StatusState`](taxii::StatusState) | POST 202 / status polling. |
| [`ManifestRecord`](taxii::ManifestRecord) / [`ManifestResponse`](taxii::ManifestResponse) | Manifest entries. |
| [`TaxiiApiRoot`](taxii::TaxiiApiRoot) / [`TaxiiCollection`](taxii::TaxiiCollection) / [`VersionsResponse`](taxii::VersionsResponse) | Server metadata resources. |

#### Auth and HTTP errors

| Type | Purpose |
| ---- | ------- |
| [`TaxiiAuthProvider`](taxii::TaxiiAuthProvider) | Trait implemented by auth helpers. |
| [`BearerAuth`](taxii::BearerAuth) / [`BasicAuth`](taxii::BasicAuth) / [`ApiKeyHeader`](taxii::ApiKeyHeader) | Credential injection (`secrecy::SecretString`). |
| [`AuthChallenge`](taxii::AuthChallenge) / [`parse_www_authenticate`](taxii::parse_www_authenticate) | Parsed `WWW-Authenticate` on HTTP 401. |
| [`TaxiiError`](taxii::TaxiiError) | Full HTTP + client error mapping (see table below). |
| [`RetryPolicy`](taxii::RetryPolicy) | Retry/backoff for 5xx/429/network. |
| [`PreflightPolicy`](taxii::PreflightPolicy) / [`PostSubmitPolicy`](taxii::PostSubmitPolicy) / [`CapabilityPolicy`](taxii::CapabilityPolicy) | Client-side policy enums. |

**Selected [`TaxiiError`](taxii::TaxiiError) variants**

| Variant | When |
| ------- | ---- |
| `ReadNotPermitted` / `WriteNotPermitted` / `DeleteNotPermitted` | Preflight guards (`PreflightPolicy::Enabled`). |
| `MissingContentType` / `InvalidContentType` | Success response media type checks. |
| `ResponseTooLarge` | Body exceeds `max_response_bytes`. |
| `MissingPaginationHeaders` | `more=true` without `next` or `X-TAXII-Date-Added-Last`. |
| `StatusPollTimeout` | Status polling exceeded `status_max_polls`. |
| `UnsupportedApiRoot` / `UnsupportedCollectionMedia` | Capability checks failed. |
| `InvalidServerTrust` | Pinning/DANE/TLS config error; DANE TLSA missing/mismatch; DNSSEC-validated DNS failure, or an answer with no Secure record, when `dane_require_dnssec(true)`; an invalid `server_identity`. |
| `RateLimited` / `ServerError` | HTTP 429 / 5xx after retries, or at once when `Retry-After` exceeds `RetryPolicy::max_delay`. |
| `RepeatedPaginationCursor` | A page did not advance `next` or `added_after`. |
| `Unauthorized { challenges, .. }` | HTTP 401 with parsed auth challenges. |
| `RequestedRangeNotSatisfiable` | HTTP 416 (streams recover automatically). |

### Testing

```bash
cargo test -p rstix --features taxii --test taxii_client
cargo test -p rstix --features taxii-store --test taxii_store
```

`tests/taxii/dane_tests.rs` runs discovery against a local DNS responder and TLS server: an unvalidated TLSA answer fails before any connection, and an SRV target whose certificate names only itself receives no request or credential.

Optional live TLS / DNS / mTLS harness ([`tests/taxii-live/README.md`](tests/taxii-live/README.md)):

```bash
./crates/rstix/tests/taxii-live/run-live-tests.sh
cargo test -p rstix --features taxii --test taxii_live -- --ignored --nocapture
```

```rust
use futures::StreamExt;
use rstix::taxii::{
    BearerAuth, CapabilityPolicy, PostSubmitPolicy, ServerTrustPolicy, SpkiPin,
    TaxiiClient, TaxiiClientConfig, TaxiiEnvelope, TaxiiFilter,
};

let client = TaxiiClient::new(
    TaxiiClientConfig::new("https://taxii.example.com")
        .auth(BearerAuth::new(token))
        .server_trust(ServerTrustPolicy::PinnedSpki(vec![
            SpkiPin::from_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")?,
        ]))
        .post_submit(PostSubmitPolicy::PollUntilComplete)
        .capability(CapabilityPolicy::Enforce),
)?;

let discovery = client.discover().await?;
let filter = TaxiiFilter::new().object_type("indicator");
let mut stream = client.objects_stream("https://taxii.example.com/api1/", "col1", filter);
while let Some(obj) = stream.next().await {
    let _obj = obj?;
}

let status = client
    .add_objects("https://taxii.example.com/api1/", "col1", &TaxiiEnvelope::new(vec![indicator]))
    .await?; // HTTP 202 → TaxiiStatus
```

#### Collection ingest (`taxii-store`)

[`ingest_collection`](taxii::ingest_collection) paginates [`TaxiiClient::objects_stream`](taxii::TaxiiClient::objects_stream), imports each page via [`StixStore::import_objects`](store::StixStore::import_objects), and returns an [`IngestReport`](taxii::IngestReport) with [`ImportReport`](store::ImportReport) counters. Requires **`taxii-store`** (`taxii` + `store`). Works with [`MemoryStore`](store::MemoryStore) or [`FsStore`](store::FsStore).

```rust
use rstix::store::{MemoryStore, StixStore};
use rstix::taxii::{ingest_collection, TaxiiClient, TaxiiClientConfig, TaxiiFilter};

let client = TaxiiClient::new(TaxiiClientConfig::new("https://taxii.example.com"))?;
let store = MemoryStore::new();
let report = ingest_collection(&client, &store, api_root_url, "col1", TaxiiFilter::new()).await?;
println!("added {}", report.import.objects_added);
```

**Validate-on-ingest** (requires **`validate`** in addition to `taxii-store`):

By default, [`ingest_collection`](taxii::ingest_collection) does **not** run the validation pipeline. Attach a validator via [`IngestOptions`](taxii::IngestOptions) to validate each object before import. Prefer [`IngestOptions::producer_strict()`](taxii::IngestOptions::producer_strict), which skips References so TAXII pages are not treated as closed bundles.

```rust
use rstix::taxii::{IngestOptions, ingest_collection_with_bundle_id};

let report = ingest_collection_with_bundle_id(
    &client,
    &store,
    api_root_url,
    "col1",
    TaxiiFilter::new(),
    bundle_id,
    IngestOptions::producer_strict(),
)
.await?;
assert!(report.validation.is_valid());
```

Each object is validated as a one-object synthetic [`Bundle`](model::Bundle) before import. [`Validator::producer_strict`](validate::Validator::producer_strict) skips References, so TAXII pages are not treated as closed bundles. Invalid objects are skipped by default when a validator is set (`reject_invalid_objects: true`); diagnostics are in [`IngestValidationReport`](taxii::IngestValidationReport). [`IngestOptions::interop_strict()`](taxii::IngestOptions::interop_strict) adds zero leniency and still runs References on each one-object bundle (outbound refs must resolve in that wrapper), not for paginated ingest.

Notes:

- Each TAXII page is imported separately (memory bounded by page size). A page holding more than twice the filter's `limit` objects fails the ingest with `TaxiiError::OversizedPage` before its objects are parsed.
- An ingest fetches at most [`IngestOptions::max_pages_per_sync`](taxii::IngestOptions::max_pages_per_sync) pages (default 10,000) and receives at most [`IngestOptions::max_objects_per_sync`](taxii::IngestOptions::max_objects_per_sync) objects (default 1,000,000). Past either it fails with `TaxiiError::SyncLimitExceeded`, and the pages imported before stay in the store.
- With **no validator**, reference checks run **after all pages** against the full store (forward refs across pages resolve correctly). With a validator, unresolved refs are still audited post-ingest via [`ImportReport::unresolved_references`](store::ImportReport::unresolved_references).
- Re-ingest is **idempotent** (`ImportReport::objects_deduplicated`).
**Offline test:**

```bash
cargo test -p rstix --features taxii-store --test taxii_store --locked
cargo test -p rstix --features taxii-store,validate --test taxii_store --locked
```

### TAXII TXC interop self-certification (CSD01 Table 51)

Authority: **TAXII 2.1 Interoperability Test Document Version 1.0** Committee Specification Draft 01 (2022-03-30). Persona: **TXC** (TAXII Client). **TXS** and TAXII Channels (§6 RESERVED) are out of scope.

| Component | Path | Role |
| --------- | ---- | ---- |
| Suite | `tests/taxii_interop/` | Custom runner (`harness = false`); 39 Mandatory scenarios |
| Manifest | `tests/fixtures/taxii-interop/manifest.toml` | Table 51 `req_id` → `test_id` → disposition |
| Gate expectations | `tests/fixtures/taxii-interop/gate-expectations.json` | Manifest-derived golden rows for Table 51 and traceability CSV (regenerate with `scripts/generate-taxii-interop-gate-expectations.py` when the manifest changes) |
| Mock TXS | wiremock + local rustls mTLS acceptor (§3.1.3) | OASIS-shaped responses; no network; §3.1.3 mints ephemeral PEMs with `rcgen` (no `taxii-live` fixtures); aws-lc-rs provider pinned |
| Report | `target/taxii-interop-report/` | `txc-table-51.md`, `traceability.csv`, `summary.json`, `risks.md` |
| CI gate | `scripts/taxii-interop-report-gate.py` | Content + freshness (`TAXII_INTEROP_RUN_START`) |

**Claim boundaries:** every Mandatory Table 51 cell is filled from automated results (`Pass`). The five Optional §3.13.2 additional-filter rows are `REPORT_ONLY`. This is **self-certification evidence**, not an OASIS-issued certificate. The counterparty is an in-repo mock TXS authored from the CSD01 tables, so results bound client behavior against that reading of the spec rather than against an independent TAXII Server (unlike the STIX suite, where fixtures are published bytes with provenance sidecars).

**Assertion depth:** scenarios follow CSD01 Tables 2-50, not only checklist titles, including `User-Agent` (§2.1.4), `WWW-Authenticate` challenges (Table 2), absolute+relative `api_roots`, collections ordered by `id`, `X-TAXII-Date-Added-*` headers, versions pagination via `added_after` from `X-TAXII-Date-Added-Last` (Tables 48-49), Status Table 28 fields, and envelope/Status `x_*` custom properties (Table 50 / `TaxiiEnvelope::with_custom`).

**Runner order:** scenarios execute in registry/section order (Table 51), not lexicographic `test_id` sort (`tc_3_10` must not run before `tc_3_1_3`).

**Three-layer gate** (run order):

| Layer | Where | What it catches |
| ----- | ----- | ---------------- |
| 1: export invariants | `tests/taxii_interop/harness/certification.rs` | Empty/wrong checklist `Result`, incomplete CSV, export before coverage passes |
| 2: manifest sync | `tests/taxii_interop/harness/gate_expectations.rs` + committed `gate-expectations.json` | Stale golden expectations after `manifest.toml` changes |
| 3: CI artifact gate | `scripts/taxii-interop-report-gate.py` | Stale/missing report, wrong Table 51 cells, CSV row/order/outcome drift, summary count mismatch |

Regenerate expectations after manifest edits:

```bash
python3 scripts/generate-taxii-interop-gate-expectations.py
```

```bash
export TAXII_INTEROP_RUN_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cargo test -p rstix --test taxii_interop --features taxii --locked
python3 scripts/taxii-interop-report-gate.py
```

Request invariants (all calls): `Accept: application/taxii+json;version=2.1`, `User-Agent: rstix/{VERSION}` (override via config), trailing slash on endpoint URLs, discovery at fixed `{base}/taxii2/`.

### TAXII Client invariant decisions

| Area | Enforced behavior | Notes |
| ---- | ----------------- | ----- |
| Envelope vs Bundle | POST/GET object pages deserialize `TaxiiEnvelope` | Bundle rejected at API boundary |
| Envelope parse limits | `parse_envelope` rejects nesting, string length, and `objects` length using the caller's `ParseOptions`, with the same `ParseError` variants as bundle parse | HTTP decoding passes the client's `ParseOptions` |
| Envelope custom props | Flattened `x_*` on `TaxiiEnvelope` / `TaxiiStatus` | `with_custom`; CSD01 §3.15.1 |
| Response media type | Success responses must include TAXII JSON `Content-Type` | `MissingContentType` / `InvalidContentType` |
| TLS | rustls with **TLS 1.2 and TLS 1.3** (no 1.0/1.1), aws-lc-rs, and hybrid ML-KEM on TLS 1.3; optional SPKI pinning and DANE | `ServerTrustPolicy`, `build_rustls_config`, `SpkiPin`, `TlsaCache`, `resolve_tlsa` |
| DANE (`ServerTrustPolicy::Dane`) | Fail-closed TLSA association (RFC 7671 usages 0-3); default `dane_require_dnssec(true)` DNSSEC-validates TLSA prefetch and SRV and uses only Secure records. PKIX-TA matches only CAs on the validated path | `evaluate_dane`, `dane_require_dnssec`, TLSA prefetch in `TaxiiHttp` |
| SPKI pin-only | `PinnedSpkiOnly` accepts matching pin without hostname or expiry checks (spec section 8.5.2 pinning) | Documented on `ServerTrustPolicy::PinnedSpkiOnly` |
| Response size cap | Rejects when `Content-Length` exceeds `max_response_bytes` before read; streaming bodies capped chunk-by-chunk | `read_response_body` |
| Capability checks | With `Enforce`: collection `media_types` must include TAXII 2.1 and/or STIX 2.1 object types; API Root `versions` must include TAXII 2.1; `max_content_length` must be integer **> 0** | `CapabilityPolicy::Disabled` skips checks (interop only); wire JSON is never coerced |
| POST status | Poll until complete by default (`PostSubmitPolicy`) | `ReturnInitial` for one-shot 202 |
| Pagination continuation | `more=true` requires `next` or `X-TAXII-Date-Added-Last`. `poll_object_pages` returns `PollStop::Budget` when the page or object budget is exhausted. Every paginated call (`poll_object_pages`, the streams, and `ingest_collection`) ends with `RepeatedPaginationCursor` when a page does not advance the filter. `poll_objects` reports the budget stop as `PollBudgetExceeded` | `MissingPaginationHeaders`, `PollBudgetExceeded`, `RepeatedPaginationCursor` |
| HTTP 416 recovery | Streams, `poll_object_pages`, and `ingest_collection` reset the cursor and restore baseline `added_after` once, then return the 416 when recovery would repeat the same filter | Pagination streams and `PollBudget` |
| Clock skew | When a prior response cached skew seconds, adjust the caller's `added_after` by that delta; **when skew is unset, leave `added_after` unchanged** (do not drop the filter). A cursor taken from a response during pagination is sent unchanged, a `Date` more than 24 hours off is ignored, and `clock_skew_correction(false)` turns the shift off. Shifts saturate at the RFC 3339 range instead of overflowing | `with_clock_skew_*`; unit-tested |
| Retry-After | A server delay up to `RetryPolicy::max_delay` is honored; a longer one, including a far-future date, ends the retries with the server's error instead of sleeping | `RateLimited` / `ServerError` keep `retry_after` |
| HTTP 401 | `WWW-Authenticate` challenges parsed on `Unauthorized`; auth-params must not become fake schemes (CSD01 Table 2 multi-challenge) | `AuthChallenge`, `parse_www_authenticate` |
| SRV selection | RFC 2782 weighted random; `"."` targets, port 0, and targets that are not plain host names are skipped | `resolve_taxii_srv` |
| SRV identity | Without a DNSSEC-validated SRV record, `discover_via_srv` checks the certificate against the queried domain (RFC 6125 §6.2.1); `server_identity` overrides the name | Credentials leave only after the TLS check |
| Discovery default | `TaxiiDiscovery::default_api_root()` helper | Optional `default` field |
| Status detail version | Optional on wire (spec example omits it) | `StatusDetail.version: Option<String>` |
| `added_after` precision | Six fractional digits via `TaxiiTimestamp`; digits past the microsecond are dropped at parse so a timestamp equals its wire form | Filter encode + header fallback consume |
| Pagination cursor | `next` is opaque; never constructed client-side | Header fallback when `next` absent |
| Envelope parsing | Envelope bodies are parsed on the Tokio blocking pool within the client's `timeout` (or an earlier `ParseOptions::deadline`), failing with `ParseError::DeadlineExceeded` past it; other JSON responses over 64 KiB are parsed there too; paging reads `X-TAXII-Date-Added-Last` from the response without copying the page | Async runtime threads stay free during large pages, and a slow page cannot run on unbounded |
| Auth secrets | `SecretString`; redacted `Debug` | Credentials never in `TaxiiError` messages |
| Pagination headers | `TaxiiPaged<T>` exposes `X-TAXII-Date-Added-First` / `Last` | One-shot GETs and streams |
| HTTPS | Required by default; `allow_insecure_http(true)` for tests | Spec section 3.3 |
| Destination filter | `address_filter` rejects IP literals before the request and drops rejected DNS answers. Behind a proxy it checks each destination before the proxy sees it, and redirects are followed one hop at a time with a check per hop | `TaxiiError::DestinationRejected` for a rejected destination, `TaxiiError::Redirect` for a redirect that cannot be followed. No filter leaves redirects and the default resolver in place |
| DELETE preflight | Requires both `can_read` and `can_write` | Spec section 5.7 |
| Manifest Accept | TAXII + STIX media types | Spec section 5.3 |
| DNS SRV discovery | `resolve_taxii_srv` + `TaxiiClient::discover_via_srv` | `_taxii2._tcp` records |
| Collection ingest | `ingest_collection` streams pages → `StixStore::import_objects`; optional per-object `Validator` via `IngestOptions` (`validate` feature; prefer `producer_strict`) | `taxii-store`; validate-on-ingest when `validate` enabled |
| ATT&CK-scale ingest | Paginated wiremock ingest; synthetic 5 000-object CI test; optional `RSTIX_ATTCK_BUNDLE` corpus (`allow_custom` parse options) | `tests/taxii/ingest_attck_tests.rs`; page size 64 |
| mTLS / rustls crypto | PEM or PKCS#12 via [`ClientCertificate`](taxii::ClientCertificate); `build_rustls_config` takes the process-default provider and falls back to aws-lc-rs | Hybrid ML-KEM on TLS 1.3, and a caller-installed provider is honored |
| Channels | **Not implemented** | Spec §6 RESERVED |
| Filter validation | `limit > 0`; `all` version rules enforced | Invalid filters rejected before HTTP |

## Validation Pipeline

The optional **`validate`** feature adds a profile-based validator distinct from advisory [`Bundle::validate()`](model::Bundle::validate) (see **DD-VP-001** below).

```rust
use rstix::validate::{Validator, ValidationPhase, DiagnosticCode};

let report = Validator::consumer_strict().validate_json_str(untrusted_json);
if !report.is_valid() {
    for diag in report.errors() {
        eprintln!("{}: {}", diag.code, diag.message);
    }
}

let custom = Validator::builder()
    .with_phase(ValidationPhase::Schema)
    .with_phase(ValidationPhase::References)
    .build();
```

| Profile | Phases | Use case |
| ------- | ------ | -------- |
| `consumer_permissive` | JSON well-formedness, type discrimination, schema, references (4 of 12) | Mixed-trust ingest |
| `consumer_strict` | all 12 | Untrusted external input |
| `producer_strict` | all except references (11 of 12) | Publishing/export |
| `interop_strict` | all 12, zero leniency | OASIS interop tests |

### Validation Pipeline design decisions

Recorded engineering choices for the `validate` feature. Summaries also appear on the [rstix library page](https://github.com/timescale/rsigma/blob/main/docs/content/library/rstix.md#validation-pipeline).

<a id="dd-vp-001--bundlevalidate-vs-validatevalidator"></a>

#### DD-VP-001: `Bundle::validate()` vs `validate::Validator`

| | |
| --- | --- |
| **Status** | Accepted |
| **Applies to** | `validate` feature, `model::Bundle::validate` |
| **`Bundle::validate()`** | Warning-only SHOULD findings; `model::ValidationReport` + `ValidationCode` enum |
| **`validate::Validator`** | Profile-driven pipeline; Error/Warning/Info/Hint; OASIS-style string codes |

**Decision.** Use **`Validator`** (`validate` feature) for untrusted JSON and named profiles. **`Bundle::validate()`** (`serde` feature) always returns warning-only SHOULD findings. When both features are enabled, T1 advisory checks share the same semantic implementations as the Validation Pipeline so codes stay aligned. Prefer [`PipelineValidationReport`](crate::PipelineValidationReport) at the crate root when both report types are in scope.

**Current status.** All twelve checks are implemented and active. The in-repo conformance corpus (`tests/fixtures/conformance/`) and `validate_diagnostic_coverage` integration test assert one pipeline case per `DiagnosticCode::ALL` entry (39 codes).

### Data Model + Serialization design decisions

Recorded engineering choices for wire parsing and SCO value validation. Summaries also appear on the [rstix library page](https://github.com/timescale/rsigma/blob/main/docs/content/library/rstix.md#data-model--serialization-design-decisions).

<a id="dd-dm-001--wire-must-at-parse"></a>

#### DD-DM-001: Wire MUST at parse (`domain-name`, `email-addr`, `url`)

| | |
| --- | --- |
| **Status** | Accepted (#327) |
| **Applies to** | `serde` feature (default), `domain-name`, `email-addr`, `url` SCO types |
| **Spec** | STIX 2.1 §6.4, §6.5, §6.15 |

**Context.** STIX **MUST** rules require well-formed `domain-name.value` (RFC 1034 / RFC 5890), `email-addr.value` (RFC 5322 addr-spec), and `url.value` (RFC 3986). PR #315 gated strict IDNA / RFC 5322 / URL checks behind the optional `validate` feature (`STIX-I0002` findings). [Issue #267](https://github.com/timescale/rsigma/issues/267) directs a general split: MUST at parse, SHOULD via explicit `Bundle::validate()`.

**Decision.** For these three SCO fields only, rstix **rejects malformed values at the default `serde` parse boundary** (hard `ParseError` / `ModelError`), not only when the Validation Pipeline runs. Optional deps `idna`, `email_address`, and `url` are enabled by the `serde` feature; `Bundle::validate()` and the pipeline schema phase re-run the same checks on typed objects.

**Rationale.** The spec marks these as MUST on the wire; accepting invalid values at parse and failing later breaks the “invalid JSON never becomes a typed object” contract for the most common SCO format mistakes.

**Consequences.** `--no-default-features` builds omit format-validator deps and skip strict checks until `serde` is enabled. URL validation uses full RFC 3986 parse via the `url` crate (any valid absolute URL), not a scheme whitelist.

### Wire-format validation (DD-DM-001)

STIX **MUST** rules for `domain-name.value` (RFC 1034 / RFC 5890), `email-addr.value` (RFC 5322 addr-spec), and `url.value` (RFC 3986) are enforced at the **default `serde` parse boundary** per **DD-DM-001** above, via optional deps (`idna`, `email_address`, `url`, `base64`, `encoding_rs`) pulled in by the `serde` feature. A `--no-default-features` build omits those deps and wire parse; `core`, `id`, `vocab`, and programmatic `model` types remain.

| Field | Spec reference | Parse boundary (`serde`) |
| ----- | -------------- | ------------------------ |
| `domain-name.value` | RFC 1034 / 5890 | IDNA (UTS #46) + label rules |
| `email-addr.value` | RFC 5322 | RFC 5322 addr-spec (`email_address`) |
| `url.value` | RFC 3986 | RFC 3986 URL parse (`url` crate) |

The Validation Pipeline re-runs the same checks on typed objects during the schema phase.

SCO `*_enc` properties (§3.1 / §3.9.1) MUST be IANA character-set names and MUST NOT appear without their base property. Typed fields: **`file.name_enc`**, **`directory.path_enc`**, **`email-message.subject_enc`**, **`email-message.body_enc`**. Vendor `_enc` keys in [`ScoCommonProps::extra`](model::common::ScoCommonProps) follow the same pairing and charset rules via [`validate_vendor_enc_pairings`](model::common::ScoCommonProps::validate_vendor_enc_pairings) on every SCO type.

`email-message` RFC 2047 encoded-words in header string fields (`subject`, `message_id`, `received_lines`, `additional_header_fields`) are decoded once, on wire ingest (§6.6): `parse_bundle`, `parse_object*`, and TAXII envelopes decode while [`ParseOptions::decode_email_encoded_words`](model::ParseOptions) is on (the default). `body` is message content and is not decoded. Serde deserialization never decodes, so serializing and deserializing a message returns it unchanged, and `FsStore` loads with decoding off. A malformed encoded-word or an unknown charset is kept as written. Pattern evaluation can still address vendor `_enc` siblings through `common.extra` (for example `[email-message:subject_enc = 'UTF-8']` when the wire object carries `subject_enc` alongside `subject`).

Negative fixtures: `tests/fixtures/spec/sco/file-name-enc-*.json`, `directory-path-enc-*.json`, `file-extra-enc-without-base.json`; observed-data SRO embedding: `tests/fixtures/spec/sdo/observed-data-deprecated-objects-sro.json`; standalone `x_*` custom props: `tests/fixtures/spec/sdo/identity-standalone-extra.json`; bundle unmodeled top-level capture: `tests/bundle.rs` (`unmodeled_top_level_property_captured_in_extra_properties`).

<a id="local-mitre-attck-corpus-test"></a>

### Local MITRE ATT&CK corpus test

The full ATT&CK STIX bundle (~51 MiB) is tested locally against the pinned MITRE **`enterprise-attack-19.2.json`** release. CI uses synthetic 5 000-object streaming tests. For local verification, download that bundle (or copy your local copy) and point the integration test at it:

```bash
# Point at a local ATT&CK bundle file (download separately; not in the repo)
RSTIX_ATTCK_BUNDLE=/path/to/enterprise-attack-19.2.json \
  cargo test -p rstix --features serde attck_corpus_roundtrip_when_present -- --nocapture
```

Or place the file at `tests/fixtures/corpus/enterprise-attack-19.2.json` (see `tests/fixtures/corpus/README.md`). When **`RSTIX_ATTCK_BUNDLE` is set**, the path must exist (the test **fails** if the file is missing); when unset, the test **skips** if the default corpus file is absent.

This runs `parse_reader` → serialize → reparse and asserts object count stability. Verified locally against `enterprise-attack-19.2.json` (~51 MiB).

<a id="attack-scale-paginated-taxii-ingest"></a>

### ATT&CK-scale paginated TAXII ingest

CI runs a **synthetic 5 000-object** paginated ingest (`ingest_attck_scale_synthetic_paginated`) with `IngestOptions::producer_strict()` and a fixed page size of **64** objects (`ATTCK_INGEST_PAGE_SIZE` in `tests/taxii/ingest_support.rs`). The test mounts paginated wiremock responses; ingest fetches **one TAXII page at a time** (same as production `ingest_collection`).

With a local ATT&CK bundle, run the env-gated corpus test:

```bash
RSTIX_ATTCK_BUNDLE=/path/to/enterprise-attack-19.2.json \
  cargo test -p rstix --features taxii-store,validate --test taxii_store \
  ingest_attck_corpus_paginated_when_present --locked -- --nocapture
```

Optional manual CI: workflow **ATT&CK ingest proof** (`.github/workflows/attck-ingest.yml`, `workflow_dispatch`) downloads the pinned MITRE **`enterprise-attack-19.2.json`** bundle and runs the corpus test. It is **not** a PR gate.

## Development Notes

- `rstix` follows rsigma workspace standards for MSRV, edition, lint policy, and CI checks.
- Release notes belong to the repository root `CHANGELOG.md` only.
- Public API and behavior updates must be synchronized with workspace docs under `docs/`.

### Serialization map conventions

Follow sibling types in `model/` when choosing a map type (PR #213 / #201 review lessons):

| Use | Map type | Examples |
| --- | -------- | -------- |
| Wire JSON object properties where **stable key order** matters for strict round-trip, JCS canonicalization, or deterministic re-serialize | **`BTreeMap`** | `ExtensionMap`, `ExternalReference.hashes`, `LanguageContent.contents`, `SdoSroCommonProps::extra`, `ScoCommonProps::extra`, SCO `hashes`, `Bundle.extra_properties()` **values** |
| Internal **indexes** keyed by STIX id or opaque string where iteration order is irrelevant | **`HashMap`** | `Bundle.id_index`, `Bundle.extra_properties` **keys** (object id → peeled props), `StixGraph` adjacency, `MemoryStore` buckets, `MarkingResolver` marking index |

Do not introduce `HashMap` for a new wire-facing property bag that participates in `roundtrip_strict` or bundle serialize merge, use `BTreeMap` to match `ExtensionMap` and avoid silent key-order drift.

### Testing layout

Two layers, consistent across the Data Model + Serialization phase:

| Layer | Location | Purpose |
| ----- | -------- | ------- |
| **Wire / JSON** | `tests/spec.rs` + `tests/fixtures/spec/` | Deserialize → serialize → reparse; negative fixtures; `roundtrip_strict` for complete types, subset `roundtrip` for common-property-only structs. Coverage includes observed-data embedded SRO, standalone `common.extra`, and extra `_enc` rejection. |
| **Bundle integration** | `tests/bundle.rs` | Bundle container, ref validation, `x_*` and toplevel-property-extension round-trip via `extra_properties`. |
| **Semantic validation** | `tests/validation.rs` + `tests/fixtures/validation/` | `Bundle::validate()` advisory codes (granular selectors, language-content, ISO 3166, region-ov, STIX-W0031, …). |
| **Validation Pipeline** | `tests/validate_conformance.rs`, `tests/validate_diagnostic_coverage.rs`, `tests/validate_pipeline.rs` + `tests/fixtures/conformance/` | Profile-driven pipeline; one case per `DiagnosticCode::ALL` entry. Requires `validate` feature. |
| **OASIS STIX 2.1 Interop test suite** | `tests/interop/main.rs` + `tests/fixtures/interop/` | Traceability harness for OASIS STIX 2.1 Interoperability (`stix-2.1-interop-v1.0-csd01`; SXP + SXC, 21 use cases). Requires `validate`, `marking`, and `graph`. See [OASIS interop test suite](#oasis-interop-test-suite). |
| **Graph / Marking / Store** | `tests/graph.rs`, `tests/marking.rs`, `tests/store.rs`, `tests/store_fs.rs` | Optional features; `store-fs` for durable backend. |
| **TAXII Client** | `tests/taxii_client.rs` (`--features taxii`) | wiremock HTTP integration; auth, pagination, POST/DELETE, errors, retry. |
| **Streaming / custom types / ATT&CK** | `tests/integration.rs` | `parse_reader`, `TypeRegistry`, optional local ATT&CK corpus via `RSTIX_ATTCK_BUNDLE`. |
| **ATT&CK-scale TAXII ingest** | `tests/taxii/ingest_attck_tests.rs` (`taxii-store` + `validate`) | Synthetic 5 000-object paginated ingest in CI; env-gated real corpus via `RSTIX_ATTCK_BUNDLE`. |
| **Pattern parse + type-check** | `tests/pattern_parse.rs`, `tests/pattern_eval*.rs`, `tests/pattern_indicator.rs`, `tests/pattern_eval_security.rs` + `tests/fixtures/pattern/` | STIX §9.8 examples and manifest-driven SCO field paths; requires `pattern` feature. |
| **Unit** | `#[cfg(test)]` in `src/` | Invariants, normative constant pins, and parse smoke tests that do not need a dedicated fixture file (or that use `include_str!` for a single inline read). |

Do not duplicate wire-format coverage in unit tests. Do not put fixture-backed integration tests under `src/test_support/`.

### STIX version vs TLP marking encoding

Developers often conflate three independent ideas. They are **not** the same axis:

| Concept | JSON signal | What it means | rstix API |
| ------- | ----------- | ------------- | --------- |
| **STIX object model** | `"spec_version": "2.1"` on any object | The object follows STIX **2.1** field rules. | `SpecVersion::V2_1` |
| **TLP v1 encoding** (legacy) | `"definition_type": "tlp"` and `"definition": {"tlp":"white"}` | Old way to embed a TLP label inside a `marking-definition`. **Deprecated for new markings** in STIX 2.1, but still in real bundles. | Match ids with `TLP1_WHITE_ID`, …, `TLP1_RED_ID`; read `MarkingDefinition::definition_type` / `definition` |
| **TLP v2 encoding** (current) | `"extensions": { … "tlp_2_0": "clear" }` | Current way predefined TLP markings are represented. | Match ids with `TLP2_CLEAR_ID`, …, `TLP2_RED_ID`; read `MarkingDefinition::extensions` |

**Key point:** a STIX **2.1** bundle routinely contains `marking-definition` objects that use the **legacy TLP v1 encoding**. That is why a fixture named `marking-definition-tlp-v1-white-stix21.json` has both `spec_version: "2.1"` and `definition_type: "tlp"`, the filename means *TLP wire encoding v1*, not *STIX version 1*.

```
STIX 2.1 bundle
└── marking-definition  (spec_version: "2.1")
    ├── Legacy path  ──► definition_type + definition     ← TLP v1 encoding (parse-only for ingestion)
    └── Current path ──► extensions.tlp_2_0             ← TLP v2 encoding (preferred for new content)
```

**What is deprecated in STIX 2.1 (meta objects):**

- Only the **TLP v1 encoding** (`definition_type` / `definition` for TLP labels). STIX 2.1 says producers should use TLP v2 (`extensions`) for new markings. rstix still **parses** v1 because ATT&CK and other feeds reference the four predefined v1 UUIDs.
- Call [`Bundle::validate()`](model::Bundle::validate) to collect **STIX-W0031** warnings when v1 encoding or TLP1 marking refs are present.

**What is not deprecated:** `ExtensionDefinition`, `LanguageContent`, statement markings (`definition_type: "statement"`), and all five TLP v2 predefined markings.

**How to use the constants in application code:**

```rust
use rstix::core::StixId;
use rstix::model::meta::{MarkingDefinition, TLP1_WHITE_ID, TLP2_CLEAR_ID};

fn is_legacy_tlp_white(marking_id: &StixId) -> bool {
    marking_id.as_str() == TLP1_WHITE_ID
}

fn is_current_tlp_clear(marking_id: &StixId) -> bool {
    marking_id.as_str() == TLP2_CLEAR_ID
}

// After parsing a MarkingDefinition from JSON:
fn tlp_encoding(m: &MarkingDefinition) -> &'static str {
    if !m.extensions.is_empty() {
        "tlp-v2-extensions"
    } else if m.definition_type.as_deref() == Some("tlp") {
        "tlp-v1-legacy"
    } else {
        "other"
    }
}
```

Prefer **id comparison** (`TLP1_*` / `TLP2_*`) on `object_marking_refs` when you only need to know which predefined marking was applied. Inspect `definition` vs `extensions` only when you need the on-object encoding details.

**Test fixtures** under `tests/fixtures/spec/meta/` follow the naming pattern `marking-definition-tlp-v{1|2}-<level>-stix21.json`: TLP **encoding** version + level + STIX **2.1** object model.

### TLP marking-definition UUID constants

`model::meta::marking_def` exports nine public `TLP*` constants (four TLP 1.x + five TLP 2.0 predefined `marking-definition` ids from the STIX specification). Callers compare `object_marking_refs` and granular markings against these ids without loading JSON.

**Why the values are hardcoded:** they are normative spec identifiers, not application configuration. The constants are the public API surface for known TLP markings (the same pattern as Core Foundation SCO ID golden vectors).

**Why `constants_match_spec_ids` exists:** the unit test `constants_match_spec_ids` in `marking_def.rs` pins all nine ids against the spec literals so a mistaken edit to a `pub const` fails CI. It does not parse JSON; it guards the full constant set in one place.

**Relationship to wire tests:** `tests/spec.rs` round-trips `marking-definition-tlp-v1-white-stix21.json` (legacy TLP v1 encoding on a STIX 2.1 object) and `marking-definition-tlp-v2-clear-stix21.json` (current TLP v2 encoding). Parsed ids must match `TLP1_WHITE_ID` and `TLP2_CLEAR_ID`. See [STIX version vs TLP marking encoding](#stix-version-vs-tlp-marking-encoding) above.

**Test scope:** `constants_match_spec_ids` compares each constant to a duplicate literal in the test. It catches const drift relative to the test’s spec copy; wire round-trips independently validate parsing for the fixtures that exist.

<a id="validation-tiers"></a>

### Validation tiers

rstix splits STIX rule enforcement across three surfaces. Use this table to choose the right API for your trust model.

| Tier | API | Severity | Examples |
| ---- | --- | -------- | -------- |
| **T0: parse** | `Bundle::parse`, `parse_reader`, leaf `Deserialize` (`serde`) | Hard error (`ParseError` / `ModelError`) | Type discriminants, bundle container rules, in-bundle ref existence and ref kinds, DD-DM-001 domain/email/url format, ipv4/ipv6/mac address format, hash-algorithm-ov keys, closed enumerations at parse, granular selector semantics, language-content §7.1.1 mirroring for existing target fields, SCO MUST in `validate()` at deserialize, `_enc` IANA charset + pairing |
| **T1: advisory** | `Bundle::validate()` (`serde`) | Warnings in `ValidationReport` (never rejects bundle) | CAPEC/CVE external refs, TLP v1 encoding (STIX-W0031), location ISO 3166, SCO deterministic id; parse-enforced rules still warn on bundles assembled without wire re-parse |
| **T2: pipeline** | `Validator` profiles (`validate` feature) | Structured `STIX-E/W/I/H` diagnostics; profile + leniency control pass/fail | All twelve validation phases; open-vocabulary extensions (`STIX-I0001`, Info: spec-legal custom values do not fail `interop_strict` per STIX §2.14); relationship matrix (`STIX-I0002`, Warning, fails `interop_strict`) |

There is no `strict` parse flag. Callers that need warnings to fail ingestion use **`Validator`** with `Leniency::Zero` (`interop_strict` profile) or inspect `Bundle::validate()` warnings explicitly.

<a id="wire-conformance-stix-21"></a>
<a id="conformance-notes-stix-21"></a>

### Wire conformance (STIX 2.1)

The tables above describe **implemented** behavior. Negative and rich fixtures for enforced rules live under `tests/fixtures/spec/`, `tests/fixtures/validation/`, and `tests/fixtures/conformance/`. Wire-negative fixtures under `tests/fixtures/spec/` (empty SDO names, empty `object_refs`, invalid address/hash/url formats, and similar) are wired to `assert_fixture_rejects` in `tests/spec.rs` and fail under `Validator::interop_strict()`.

<a id="oasis-interop-test-suite"></a>

### OASIS interop self-certification suite

Test harness for **STIX 2.1 Interoperability Version 1.0, Committee Specification Draft 01** (`stix-2.1-interop-v1.0-csd01`, 2021-10-23). Against that **CSD01** document, `rstix` **self-certifies** as a STIX 2.1 Producer (**SXP**) and Consumer (**SXC**) across all **21** use cases: every §4.2 Table 55/56 row is filled with a real result (`Pass`, or `BLOCKED` where a published §9.1 defect leaves no honest passing path). The suite lives in `tests/interop/` (single Cargo target) with fixtures under `tests/fixtures/interop/`.

**Claim boundaries:**

- **Claimed:** SXP + SXC for the 21 CSD01 use cases, evidenced by the generated Tables 55/56, `traceability.csv`, and `summary.json` from each green interop run.
- **Not claimed:** an OASIS-issued / third-party certificate; any of the seven §4.1 product personas (AIM, LIM, MAS, SIEM, TDS, TIP, TMS): `rstix` is a library, not those deployed products; TAXII TXC (separate suite).
- **Scoped degradations:** `REQ-CHK-SXP-3.12` and `REQ-CHK-SXP-3.16` render **BLOCKED** (defects 19 and 16), not `Pass`.

| Component | Path | Role |
| --------- | ---- | ---- |
| Harness | `tests/interop/harness/` | Manifest, fixture loader + provenance, per-use-case overlay on `interop_strict`, bundle closure, containment, self-certification report |
| Cross-cutting | `tests/interop/common/` | Automated checks for 18 §2.3 manifest rows, run suite-wide over **42** walkable normative fixtures |
| Use-case tests | `tests/interop/use_cases/` | All 21 OASIS §3.x use cases (§3.1-§3.21) with Producer/Consumer/example modules: the SXP/SXC self-certification evidence |
| Manifest | `tests/fixtures/interop/manifest.toml` | `req_id` → `test_id` → fixture → §4.2 checklist row |
| Gate expectations | `tests/fixtures/interop/gate-expectations.json` | Manifest-derived golden rows for Tables 55/56 and traceability CSV (regenerate with `scripts/generate-interop-gate-expectations.py` when the manifest changes) |
| Normative fixtures | `tests/fixtures/interop/testcases/` | Gating OASIS test-case data + `.provenance.toml` sidecars (**44/44** inventory: **42** suite-walkable + **2** `BLOCKED` on §9.1 defects 16 and 19; synthetic helpers remain for intentional negatives) |
| Examples | `tests/fixtures/interop/examples/` | Non-normative; must never fail the build |
| Report artifacts | `target/interop-report/` | Self-certification package: `summary.json` (incl. `generated_at`), Tables 55/56 markdown, traceability CSV, risks (never committed; CI uploads as `interop-report`) |

**Report semantics (`summary.json`):**

| Field | Meaning |
| ----- | ------- |
| `document` / `document_stage` | CSD01 authority string: must appear on any published self-certification claim. |
| `generated_at` | UTC RFC 3339 timestamp written when the harness finalized the report (CI stale gate). |
| `oasis_use_cases_in_spec` | The CSD01 document defines 21 use cases (all covered by this suite). |
| `manifest_rows_total` | Rows in `manifest.toml`. |
| `manifest_rows_by_disposition` | Breakdown by `TESTED`, `HARNESS_SMOKE`, `REPORT_ONLY`, `BLOCKED`. |
| `tested_rows_passed` | Executable manifest rows with `disposition = TESTED` that recorded `Pass` (**506** today: 9 harness + 18 §2.3 + **479** §3.1-§3.21 use-case rows) |
| `harness_smoke_executed` | Rows with `disposition = HARNESS_SMOKE` (0 today; reserved for partial checks if reintroduced) |
| `report_only_rows` | §4.2 framework / scoping placeholders outside the 46 Table 55/56 checklist cells (**5** today) |
| `blocked_rows` | Checklist rows blocked on unrepairable published test-case data (**2** today: §3.12 / §3.16 SXP) |

`TESTED` / `Pass` means the harness recorded a passing assertion for that manifest row. It is the operational definition of self-certification evidence for that requirement, not an OASIS-issued stamp.

**§2.3 manifest rows:** 18 rows use `disposition = TESTED` and run suite-wide over walkable normative fixtures.

**§3.x use-case rows:** Producer/Consumer persona support, Table 55/56 checklist rows, and non-gating examples where CSD01 defines them. SXP checklist rows for §3.12 and §3.16 stay **BLOCKED** on defects 19 and 16.

**Run locally (required features explicit):**

```bash
cargo test -p rstix --test interop --features validate,marking,graph --locked
```

The interop target uses a custom runner (`harness = false`): registered tests run in stable order, then the self-certification report is written. No `--test-threads=1` flag is required, parallel `cargo test --workspace --all-features` is safe because finalize no longer races other tests.

**Silent-skip guard:** `tests/interop_sentinel.rs` is an ungated target that **must fail** when `validate`, `marking`, and `graph` are not enabled, that failure is correct, not a regression. It **passes** only when those three features are on (same as CI’s `cargo test --workspace --all-features`):

```bash
# Expected FAIL: proves the interop suite cannot be skipped silently
cargo test -p rstix --test interop_sentinel --locked

# Expected PASS: features match the interop target
cargo test -p rstix --test interop_sentinel --features validate,marking,graph --locked
```

**CI:** the `Test` matrix in `.github/workflows/ci.yml` runs the full interop suite (every `TESTED` row) under `--all-features` on every OS. Its Linux leg then runs `scripts/interop-report-gate.py` (report present, `generated_at` not older than `INTEROP_RUN_START`, Tables 55/56 cell content and traceability CSV rows match `gate-expectations.json`, every `TESTED` row passed, required features on) and uploads `target/interop-report/` as the `interop-report` artifact. It does the same for the TAXII suite with `scripts/taxii-interop-report-gate.py` and the `taxii-interop-report` artifact.

**Three-layer gate** (run order):

| Layer | Where | What it catches |
| ----- | ----- | ---------------- |
| 1: export invariants | `tests/interop/harness/certification.rs` | Empty/wrong checklist `Result`, incomplete CSV, export before coverage passes |
| 2: manifest sync | `tests/interop/harness/gate_expectations.rs` + committed `gate-expectations.json` | Stale golden expectations after `manifest.toml` changes |
| 3: CI artifact gate | `scripts/interop-report-gate.py` | Stale/missing report, wrong table cells, CSV row/order/outcome drift, summary count mismatch |

Regenerate expectations after manifest edits:

```bash
python3 scripts/generate-interop-gate-expectations.py
```

Local gate (same script CI uses):

```bash
export INTEROP_RUN_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cargo test -p rstix --test interop --features validate,marking,graph --locked
python3 scripts/interop-report-gate.py
```

`validate_conformance.rs` and `tests/fixtures/conformance/` remain unchanged, they guard the validator; the interop suite consumes `Validator::interop_strict()` as a dependency.

<a id="model-invariant-decisions"></a>
<a id="model-invariant-decisions-modelcommon"></a>

### Model invariant decisions

The **Data Model + Serialization** phase validates STIX invariants at deserialize time (and via `new` / `validate` for programmatic construction). MUST rules enforced at T0 are listed here; SHOULD-level checks are in [Validation tiers](#validation-tiers).

| Area | Enforced behavior | Tier |
| ---- | ----------------- | ---- |
| `confidence` on SDO/SRO common props | `Option<Confidence>`: omitted in JSON → `None`; present values use typed `Confidence` (range + scale). | T0 |
| `external-reference` (STIX §2.5.2) | Non-empty `source_name` **and** at least one of `description`, `url`, or `external_id`. | T0 |
| `granular-marking` selectors | Field is **required** on deserialize (no `#[serde(default)]`); must be non-empty in `validate()`. | T0 |
| `ExtensionDefinition.created_by_ref` | Required on deserialize (`ExtensionDefinitionMissingCreatedByRef`). | T0 |
| `Relationship.relationship_type` | ASCII `[a-z0-9-]` only; `stop_time` must be later than `start_time` when both set. Per-type source/target matrix is checked by `Bundle::validate()` (T1). | T0 + T1 |
| `Sighting.summary` | Wire bool or string; stored as `Option<String>` (`true`/`false` normalized); serializes bool for `"true"`/`"false"`. | T0 |
| SDO/SRO common props | `SdoSroCommonProps::validate`: id prefix matches `type`, `modified >= created`, marking refs not self, ref kind checks for `created_by_ref` / marking refs, `ExtensionMap::validate`. | T0 |
| Bundle container | Rejects bundle `spec_version`; requires bundle id prefix; `validate_refs` checks existence + ref kinds; serialize writes every captured property from `extra_properties` back at the object's top level, so a parsed bundle writes back the objects it read. | T0 |
| Semantic validation (`Bundle::validate()`) | Returns `ValidationReport` with SHOULD-level warnings (STIX-W0031, SCO deterministic id, ISO 3166 country, CAPEC/CVE, relationship matrix). Granular selector semantics and language-content §7.1.1 rules are enforced at parse; `Bundle::validate()` still emits matching warnings for bundles assembled without wire re-parse. | T1 |
| SDO type-specific MUST (partial list) | Observed-data XOR + ordering + count range; indicator time window; malware family name when `is_family: true`; malware-analysis `result` or `analysis_sco_refs` + SCO kind on `analysis_sco_refs` + time ordering; location geo rules; kill-chain phase empties; `OpinionValue` closed vocab; non-empty SDO `name`; non-empty grouping `context`; non-empty report/grouping `object_refs`. | T0 |
| Report / Grouping / Note / Opinion `object_refs` | Each ref must exist in bundle; ref kind is any STIX Object (`validate_stix_object_ref`); all four types require non-empty lists. | T0 |
| Grouping `context` / malware-analysis `result` / `windows-pebinary-ext.pe_type` / `user-account.account_type` / other `*-ov` properties | Suggested-vocabulary membership reported as `STIX-I0001` (Info); parse accepts any string (STIX §2.14 open-vocab MAY). Non-empty grouping `context` remains MUST at parse. | T2 |
| Hash maps on artifact/file/external-reference/x509/PE/NTFS | §2.7 key syntax; keys must be `hash-algorithm-ov` entries or `x_` extensions; known algorithm values match §10.7 formats. | T0 |
| `Relationship` per-type matrix | Advisory via `Bundle::validate()` (`ValidationCode::RelationshipEndpointMatrixInvalid`). | T1 |
| `language-content` | `object_modified` is `Option<StixTimestamp>`; `lang` rejected on common props; bundle requires STIX Object `object_ref` to exist; `object_modified` mismatch and translation type/list-length/object-shape mirroring for existing target fields rejected at parse (§7.1.1); keys for properties that do not exist on the target MUST be ignored (no error, no warning). | T0 |
| SCO `*_enc` (§3.1 / §3.9.1) | Typed `file.name_enc`, `directory.path_enc`, `email-message.subject_enc` / `body_enc`; all SCO types validate vendor `_enc` keys in `common.extra` via `validate_vendor_enc_pairings`. | T0 |
| `email-message` headers (§6.6) | RFC 2047 encoded-words decoded once on wire ingest for `subject`, `message_id`, `received_lines`, and `additional_header_fields` (`ParseOptions::decode_email_encoded_words`); serde round trips and `FsStore` reloads do not decode again. | T0 |
| `marking-definition` | `spec_version` required; legacy `definition_type` + `definition` required when `extensions` empty. | T0 |
| `extension-definition` | Rejects `extensions`, `confidence`, and `lang` on common props. | T0 |
| SCO ref/format checks | `file.contains_refs` SCO kind; domain-name/email-addr/url RFC MUST format validation at parse; ipv4/ipv6/mac address format at parse; hash map key syntax and known-algorithm value formats (§2.7 / §10.7); observed-data `object_refs` SCO or SRO kind; artifact `encryption_algorithm` closed vocab at parse. | T0 |
| Standalone unknown top-level keys | `serde_json::from_str::<T>()` captures unmodeled keys in `common.extra` / meta `extra` via flatten; [`parse_object_with_extras`](crate::parse_object_with_extras) matches bundle peel/hoist/capture. Bundle parse drains into `Bundle::extra_properties()`. | T0 capture |
| Observed-data deprecated `objects` | Embedded map accepts SCO and SRO members; refs between embedded members resolve at bundle parse (not required as top-level bundle objects). | T0 |
| Extension map | Predefined extension keys (`*-ext`, TLP definition id) must not carry `extension_type`; a toplevel-property-extension entry stays in `extensions`, its properties at the object's top level land in `extra_properties` with the other unmodeled top-level keys, and a property nested in the entry that the top level lacks is copied there. | T0 |
| `Sighting.count` | `0..=999_999_999` when present. | T0 |
| `Sighting` time window | `last_seen >= first_seen` when both set. | T0 |
| `Sighting.where_sighted_refs` | Each entry must be `identity` or `location` (`WhereSightedRef`). | T0 |
| `Relationship` / `Sighting` ref kind | `source_ref` / `target_ref` must be SDO or SCO kinds; `sighting_of_ref` must be SDO kind (checked via `StixObjectKind` on the id prefix). | T0 |
| Bundle reference existence | After parse, every collected internal ref must resolve to an object id present in the same bundle (`BundleReferenceMissing`). | T0 |
| `x_*` top-level properties | Keys prefixed `x_` are peeled before typed deserialize and stored in `Bundle::extra_properties()` keyed by object id; written back at the top level on bundle serialize. | T0 |
| SDO `type` field | Each SDO struct rejects wrong/missing `"type"` at deserialize. | T0 |
| SDO typed refs | `Malware.operating_system_refs` and `MalwareAnalysis` VM/OS/software refs use `SoftwareId`; sample refs use typed unions. | T0 |
| `Indicator.pattern` | Stored as `IndicatorPattern` enum (`Stix` vs `Other`); wire JSON remains flat `pattern` / `pattern_type` / `pattern_version`. | T0 |
| `ObservedData` content | `ObservedDataForm` enum: `ObjectRefs` XOR `DeprecatedObjects` (embedded `ObservedDataEmbeddedObject` map: SCO or SRO). | T0 |
| `SdoObject` / `StixObject` | `#[non_exhaustive]`; `created()` / `modified()` populated for SDO/SRO/Meta arms, `None` for SCO. | T0 |
| SCO `type` field | Each SCO struct rejects wrong/missing `"type"` at deserialize (`UnexpectedObjectType`). | T0 |
| SCO invariants (artifact, file, email-message, network-traffic, process, user-account, …) | Enforced in `validate()` called from custom `Deserialize`; see `ModelError` variants. | T0 |
| SCO typed ref unions | `DomainNameResolvesToRef`, `DirectoryContainsRef`, `NetworkTrafficEndpointRef`, `EmailMimeBodyRawRef` reject wrong target types at deserialize. | T0 |
| SCO extensions | Parent types call `validate_in_map` for known extension keys during `validate()`. Negative unit fixtures: shared `extensions/no-properties.json` for empty-body `*NoProperties` cases, plus per-extension invalid payloads where the failure mode differs. Parent `*-with-invalid-*-ext.json` fixtures in `spec.rs` prove dispatch. `ExtensionDeserializeFailed { key, detail }` preserves serde context. | T0 |
| `Process` at-least-one-property | §6.13 type-specific fields **or** `windows-process-ext` / `windows-service-ext` key present; extension body validated separately. | T0 |
| `UserAccount` at-least-one-property | §6.16.1 specific fields **or** `unix-account-ext` key present; extension body validated separately (`windows-registry-key` checks §6.17.1 fields only: no predefined extension). | T0 |
| `ScoObject` / `QueryValue` | `#[non_exhaustive]`; `created()` / `modified()` always `None` for SCO arms. | T0 |
| `ExtensionMap` | Public `insert()` mirrors `BTreeMap` semantics; inner map is `BTreeMap` for stable JSON key order. | T0 |
| JSON map key order | Wire-facing property bags use `BTreeMap`; internal id indexes use `HashMap`. | T0 |
| Round-trip helpers (`tests/support/roundtrip.rs`) | `roundtrip_strict`: re-serialized JSON must equal the fixture (complete types: meta, SDO, SRO, SCO, common leaf types). `roundtrip`: subset compare for `SdoSroCommonProps` / `ScoCommonProps` fixtures only. | Tests |
| Granular-marking selectors | Syntax validated at deserialize; selectors must resolve on the object wire JSON at bundle parse (§7.2.3.1). | T0 |
| Language-content unknown fields | Keys not on the target object MUST be ignored (§7.1.1); no parse error and no advisory warning. | Ignore |
| Granular selectors on custom objects | Selector resolution runs on custom object wire JSON when `allow_custom` is enabled. | T0 |

## License

MIT License.

[rsigma]: https://github.com/timescale/rsigma
