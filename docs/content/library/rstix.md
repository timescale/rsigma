---
description: "rstix Rust crate for STIX 2.1: typed objects for all built-in STIX types, streaming bundle ingestion, validation, patterns, and TAXII 2.1 support."
---

# rstix

{{ added "0.15.0" }}

`rstix` is the RSigma workspace crate for [STIX 2.1](https://oasis-open.github.io/cti-documentation/stix/intro). It provides typed Rust objects for all 42 built-in STIX types (3 meta, 19 SDO, 2 SRO, 18 SCO), bundle ingestion with streaming, extension round-trip, T1 advisory validation via `Bundle::validate()` (default `serde`), and an optional T2 Validation Pipeline (`validate` feature).

API reference: [docs.rs/rstix](https://docs.rs/rstix), the [crate README](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md), and the [crate source](https://github.com/timescale/rsigma/tree/main/crates/rstix).

```toml
# Cargo.toml
[dependencies]
rstix = "{{ rsigma.version }}"
# For Pattern Engine + Validation Pipeline:
# rstix = { version = "{{ rsigma.version }}", features = ["pattern", "validate"] }
# Graph, marking, store (combine as needed):
# rstix = { version = "{{ rsigma.version }}", features = ["graph", "marking", "store"] }
```

## Feature status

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

Solid arrows are feature dependencies (`validate` → `pattern` → `serde`; `store-fs` → `store`; `taxii-store` → `taxii` + `store`). `graph`, `marking`, `store`, and `taxii` each require `serde` only.

| Area | Cargo feature(s) | Status |
| ----- | ---------------- | ------ |
| **Core Foundation** | *(always on)* | Complete |
| **Data Model + Serialization** | `serde` (default) | Complete: see [Validation tiers](#rstix-validation-tiers) and [Wire conformance](#rstix-wire-conformance-stix-21) |
| **Pattern Engine** | `pattern` | Complete |
| **Validation Pipeline** | `validate` | Complete |
| **Graph + Marking + Store** | `graph`, `marking`, `store`, `store-fs` | Complete |
| **TAXII Client** | `taxii`, `taxii-store` | Complete (collection ingest via `taxii-store`) |

## Quick start

```rust
use std::fs::File;
use std::io::BufReader;

use rstix::model::{Bundle, ValidationCode};
use rstix::parse_bundle;

// String parse (small bundles)
let bundle = parse_bundle(json_str)?;

// Streaming parse (large bundles, e.g. MITRE ATT&CK ~50 MiB)
let file = File::open("enterprise-attack-19.2.json")?;
let bundle = Bundle::parse_reader(BufReader::new(file))?;

// T0 MUST rules at parse; T1 SHOULD via bundle.validate()
let report = bundle.validate();
for warning in report.warnings_with_code(ValidationCode::StixW0031TlpV1Encoding) {
    eprintln!("{}: {}", warning.object_id.as_deref().unwrap_or("?"), warning.message);
}

// Round-trip
let out = serde_json::to_string(&bundle)?;
```

## Pattern Engine (STIX §9)

The optional `pattern` feature adds the full STIX patterning engine.

```mermaid
flowchart LR
    subgraph PE ["Pattern Engine (`pattern`) feature"]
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
| Parser | Recursive-descent parser; 64-level depth (parentheses, `NOT`, `IN` lists, and qualifiers), 256 observations, and 256 comparisons per observation, all enforced while parsing {{ added "0.29.0" }} | Done |
| SCO type checker | SCO schema + extension paths | Done |
| Evaluator | Level 1-3 evaluation; each observation expression is matched against each observation once, within a step limit {{ added "0.29.0" }} | Done |
| Observation context | `ObservationContext`, observed-data builder | Done |
| Regex safety | Regex compile size limit + PCRE DOTALL for `MATCHES`; regexes compiled once and shared by every pattern, within a 64 MiB cache {{ added "0.29.0" }} | Done |
| Path resolver | Object-path resolution, CIDR, `_ref` via bundle; each dereference step keeps every object once and is capped {{ added "0.29.0" }} | Done |
| Canonical printer | `Pattern::canonical` | Done |

```rust
use rstix::Pattern;
use rstix::pattern::{ObservationContext, TimestampedObservation};

let pattern = Pattern::parse("[ipv4-addr:value = '198.51.100.1/32']")?;
assert_eq!(pattern.canonical(), "[ipv4-addr:value = '198.51.100.1/32']");

let ctx = ObservationContext::from_scos(&observations);
assert!(pattern.evaluate(&ctx)?);
```

Build with `cargo build -p rstix --features pattern`.

### In scope (Pattern Engine (complete))

Lexer, Level 1-3 parser, SCO schema type-checker (18 built-in + custom types), `Pattern::parse`, `Pattern::evaluate`, `matches_single`, `matches_single_with_bundle`, `evaluate_observed_data`, `Pattern::canonical`, `Pattern::simple_observables`, `IndicatorPattern` STIX AST wiring at deserialize, `IndicatorPattern::evaluate`, `IndicatorBuilder`, `ObservationContext`, full §9 comparison and temporal semantics, manifest-driven SCO field tests (`tests/pattern_eval_sco_fields.rs`, 276 cases), spec §9.8 parse/print round-trip tests, `fuzz_stix_pattern`.

`Pattern::simple_observables` returns the string and integer values of non-negated `=` and `IN` comparisons when the pattern is one observation or observations joined only by `OR`. `WITHIN`, `REPEATS`, `START`/`STOP`, `AND`, `FOLLOWEDBY`, and `NOT` return [`UnsupportedReason`](https://docs.rs/rstix/latest/rstix/enum.UnsupportedReason.html). Known paths such as `ipv4-addr:value` and `file:hashes.'SHA-256'` set [`ObservableKind`](https://docs.rs/rstix/latest/rstix/enum.ObservableKind.html). Other paths stay in the result with no kind. Domain names, the four hash kinds, and MAC addresses are lowercased. {{ added "0.28.0" }}

Grammar authority: STIX Specification §9. Internal storage uses `PatternAst` after type-check.

Evaluation notes (STIX §9):

- **`TimestampedObservation::at`**: `Option<StixTimestamp>`; patterns with `WITHIN`, `FOLLOWEDBY`, `REPEATS`, or `START`/`STOP` return `MissingTimestamp` when any observation lacks a timestamp. Plain observation expressions accept `at: None`.
- **`matches_single_with_bundle`**: pass a bundle when Level 1 patterns dereference `_ref` paths. Absent optional `_ref` properties yield no match for comparisons and `false` for `EXISTS`; present refs that cannot be resolved in the bundle still return `RefResolution`.
- **`LIKE`/`MATCHES` (§9.6.1)**: pattern constants and string property values are NFC-normalized before comparison; `MATCHES` compiles with PCRE DOTALL (`.` matches newlines) and a 1 MiB compile-size cap.
- **Custom SCO types** (`x-usb-device`, …): vendor types deserialize as `CustomSco`; parsed and type-checked permissively (leaf properties as string).
- **`process:name`**: resolved from `image_ref` → file name when a bundle is present, otherwise from the executable token in `command_line`.
- **`file:created`**: alias for `ctime`.
- **`network-traffic:dst_ref.type`**: `_ref` dereference then `type` on the target SCO.
- **`file:hashes.MD5`**: dictionary dot-key syntax per §9.7.3.
- **`extensions.'…'`**: predefined SCO extension paths (e.g. `windows-pebinary-ext.sections[*].entropy`).
- **`ISSUBSET`/`ISSUPERSET` on string**: IP/CIDR subset checks per §9.6.

### Evaluation limits

{{ added "0.29.0" }}

| Limit | Value | When exceeded |
| ----- | ----- | ------------- |
| `MAX_REF_DEREFERENCES` | 8 `_ref` or `_refs` dereferences in one object path | `Pattern::parse` fails with `PatternError::TypeError`. |
| `MAX_PATH_TARGETS` | 10,000 distinct objects reached by one dereference step | Evaluation fails with `PatternMatchError::PathTooWide`. |
| `MAX_EVAL_STEPS` | 10,000,000 steps in one evaluation | Evaluation fails with `PatternMatchError::StepLimitExceeded`. |
| `MATCHES_REGEX_CACHE_BYTES_GLOBAL` | 64 MiB of compiled `MATCHES` regexes kept for every pattern in the process | The least recently used regexes are dropped and compiled again when next used. |

Each dereference step keeps every object it reaches once, so a chain of `_refs[*]` over objects that reference each other visits each object once per step instead of once per path. Evaluation records whether each observation expression matches each observation, so nested `AND`, `OR`, `FOLLOWEDBY`, `WITHIN`, `REPEATS`, and `START`/`STOP` do not re-evaluate their operands. A step is one object visited on a path, one observation expression checked against one observation, one `IN` list item, or 64 bytes of a string scanned by `LIKE`. A `MATCHES` search walks the regex's lazy DFA with a fresh cache and costs one step per 64 bytes of the string it reads (at least one) and one per 16 bytes of DFA states it builds, charged every 4 KiB, so a long search stops at the limit as it goes and the same search always costs the same steps. When the lazy DFA quits (on a non-ASCII byte next to a Unicode word boundary) or gives up (when it keeps rebuilding its states), the search falls back to the full regex engine, whose work per byte grows with the regex's NFA states active at once: it costs one step per 64 bytes of the string for every 16 NFA states of the regex (at least one), charged before it starts, so it does not start when that does not fit in the steps left. Over 107 distinct `MATCHES` regexes from published STIX content (the OASIS elevator and slider idioms, the STIX 2.1 specification examples, the OASIS pattern validator tests, and the spuc examples) and common detection shapes (Unicode `\w`, `\d`, and `\b`, large repetitions, alternations), each evaluated against 1, 16, and 256 observations of 1 KiB to 64 KiB strings, ASCII or not, none reaches `MAX_EVAL_STEPS`. In a release build, regexes built to defeat the lazy DFA stop at it after 0.6 to 1.3 s when the lazy DFA gives up on them, and after 1.2 to 4 s when a Unicode `\b` sends non-ASCII strings to the full engine, the longest for the largest such regex a pattern can hold (`[ab]*a[ab]{14000}\b`, which keeps up to 14,000 NFA states active at once). Compiling a `MATCHES` regex costs one step per 8 bytes of the size limit it compiles under: 64 KiB, or 1 MiB for larger regexes. `MATCHES` regexes are compiled on first use and kept in one cache shared by every pattern, measured by the heap bytes of each compiled regex and its lazy DFA, and each fallback search reuses a search cache that no other search is using. `LIKE` places each `%`-separated segment at its leftmost match in one pass.

Tests: `tests/fixtures/pattern/` (STIX §9.8), `tests/fixtures/pattern/sco-fields/` (SCO field manifest, 276 cases), `tests/pattern_parse.rs`, `tests/pattern_spec_eval.rs`, `tests/pattern_eval_operators.rs`, `tests/pattern_eval_sco_fields.rs`, `tests/pattern_eval_errors.rs`, `tests/pattern_eval_security.rs`, `tests/pattern_indicator.rs` (requires `pattern` feature).

Downstream tooling may index indicators by `Pattern::observed_types()` without reimplementing pattern grammar.

## TAXII Client

Optional `taxii` feature: a TAXII 2.1 HTTP client for all normative endpoint groups (Discovery, API Root, Collections, Objects, Manifests, and Status; Channels in spec §6 are RESERVED):

| Feature | Key API | Highlights |
| ------- | ------- | ---------- |
| `taxii` | `TaxiiClient`, `TaxiiEnvelope` | TAXII 2.1 HTTP client (rustls on aws-lc-rs with hybrid ML-KEM on TLS 1.3, PEM and PKCS#12 mTLS, SPKI pin/DANE, auth, pagination, SRV + `dns_nameserver()`). `ServerTrustPolicy::SystemRoots` trusts the operating system's certificate store; `SSL_CERT_FILE` and `SSL_CERT_DIR` select the files. `build_rustls_config` takes the process-default crypto provider and falls back to aws-lc-rs. {{ added "unreleased" }} `address_filter` drops rejected destination addresses and checks IP literals on every request. {{ added "0.29.0" }} Under a filter the client still goes through the proxy the environment or `TaxiiClientConfig::proxies` names, checking each destination before the proxy sees it, and follows redirects one hop at a time with a check per hop; a redirect it cannot follow is `TaxiiError::Redirect`. With no filter, resolution, redirects, and proxies stay at their defaults. Envelope parsing applies `ParseOptions` depth, string, and object-count limits. `PollBudget` is non-exhaustive (`new` or `for_indicators`). `poll_object_pages` delivers each page and returns when the budget is reached, with that page's `X-TAXII-Date-Added-Last` so the caller can resume. `poll_objects` collects those pages and fails at that stop, when the cursor does not advance, or when HTTP 416 recovery would repeat the same filter. {{ added "0.28.0" }} Covers Discovery, API Root, Collections, Objects, Manifests, and Status. |

```rust
use rstix::taxii::{BearerAuth, TaxiiClient, TaxiiClientConfig, TaxiiFilter};
use futures::StreamExt;

let client = TaxiiClient::new(
    TaxiiClientConfig::new("https://taxii.example.com").auth(BearerAuth::new(token)),
)?;
let discovery = client.discover().await?;
let mut stream = client.objects_stream(api_root_url, "col1", TaxiiFilter::new());
while let Some(obj) = stream.next().await {
    let _obj = obj?;
}
```

### Server trust, retries, and timestamps

{{ added "0.29.0" }}

- With `ServerTrustPolicy::Dane` and `dane_require_dnssec(true)` (the default), only TLSA and SRV records the resolver proves DNSSEC Secure are used; an answer with none is `TaxiiError::InvalidServerTrust` before any connection.
- A TLSA usage 0 (PKIX-TA) record must match an intermediate or the trust anchor of the PKIX-validated path. A matching certificate the server sends outside that path does not count.
- `discover_via_srv` checks the certificate against the queried domain unless the SRV record is DNSSEC-validated. `TaxiiClientConfig::server_identity(name)` sets the name explicitly; the connection, SNI, and `Host` header keep the URL host.
- A `Retry-After` longer than `RetryPolicy::max_delay` ends the retries with the server's error, and no backoff wait exceeds `max_delay`.
- `TaxiiClientConfig::clock_skew_correction(b)` (default `true`) shifts only a caller-supplied `added_after` by the server's `Date` offset; cursors from `X-TAXII-Date-Added-Last` are sent unchanged, and an offset over 24 hours is ignored.
- `TaxiiTimestamp::adjust_seconds` and `adjust_micros` saturate at the RFC 3339 range; `checked_adjust_*` return `None` instead. Digits past the microsecond are dropped at parse.
- Every paginated call, including the streams and `ingest_collection`, ends with `RepeatedPaginationCursor` when a page does not advance the filter.
- Envelope pages are parsed on the Tokio blocking pool, and paging reads `X-TAXII-Date-Added-Last` without copying the page. {{ added "0.29.0" }}
- Each objects page must parse within the client's `timeout`, or within `ParseOptions::deadline` when that is earlier; a page past it fails with `TaxiiError::StixParseError(ParseError::DeadlineExceeded)`. Other JSON responses over 64 KiB (discovery, collections, manifests, versions, status) are parsed on the blocking pool too. {{ added "0.29.0" }}

```bash
cargo test -p rstix --features taxii --test taxii_client
```

Optional live harness: see [`tests/taxii-live/README.md`](https://github.com/timescale/rsigma/blob/main/crates/rstix/tests/taxii-live/README.md).

Full API surface tables and invariant decisions: [crate README: TAXII Client](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#taxii-client).

### Collection ingest (`taxii-store`)

Optional `taxii-store` feature (`taxii` + `store`): paginated collection fetch into [`StixStore`](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#collection-ingest-taxii-store) with bounded memory.

**Public API (breaking vs 0.22.0):** `ingest_collection` and `ingest_collection_with_bundle_id` return `IngestReport` (not `ImportReport`); `ingest_collection_with_bundle_id` takes `IngestOptions`.

```rust
use rstix::store::{MemoryStore, StixStore};
use rstix::taxii::{ingest_collection, IngestOptions, TaxiiClient, TaxiiClientConfig, TaxiiFilter};

let client = TaxiiClient::new(TaxiiClientConfig::new("https://taxii.example.com"))?;
let store = MemoryStore::new();
let report = ingest_collection(&client, &store, api_root_url, "col1", TaxiiFilter::new()).await?;
println!("added {}", report.import.objects_added);

// Optional validate-on-ingest (`validate` feature):
use rstix::taxii::ingest_collection_with_bundle_id;
let report = ingest_collection_with_bundle_id(
    &client, &store, api_root_url, "col1", TaxiiFilter::new(), bundle_id,
    IngestOptions::producer_strict(),
).await?;
```

Default ingest does not validate. With `validate`, each object is checked as a one-object synthetic bundle; use `IngestOptions::producer_strict()` (skips References). `interop_strict` has zero leniency and still checks refs as a closed bundle, so it does not suit paginated ingest. Invalid objects are rejected by default when a validator is attached. Unresolved refs are audited after all pages against the store.

{{ added "0.29.0" }} Ingest limits:

| Limit | Default | When exceeded |
| ----- | ------- | ------------- |
| `IngestOptions::max_pages_per_sync` | 10,000 objects pages (`DEFAULT_MAX_PAGES_PER_SYNC`) | The ingest fails with `TaxiiError::SyncLimitExceeded`; the pages already imported stay in the store. |
| `IngestOptions::max_objects_per_sync` | 1,000,000 objects (`DEFAULT_MAX_OBJECTS_PER_SYNC`) | The ingest fails with `TaxiiError::SyncLimitExceeded` before importing the page that would pass it. |
| Page size | Twice the filter's `limit` objects on one page | The ingest fails with `TaxiiError::OversizedPage` before the page's objects are parsed. |

Set the two options with `IngestOptions::max_pages_per_sync(n)` and `max_objects_per_sync(n)`.

```bash
cargo test -p rstix --features taxii-store --test taxii_store --locked
cargo test -p rstix --features taxii-store,validate --test taxii_store --locked
```

## Graph + Marking + Store

Four optional feature flags (each implies `serde`; `store-fs` also implies `store`):

| Feature | Key API | Highlights |
| ------- | ------- | ---------- |
| `graph` | `StixGraph`, `RelationshipExpander` | `StixGraph::from_bundle`, sighting + relationship SRO edges, `in_refs`/incoming traversal, `EdgeTraversal` chain, `expand_from`, `unresolved_references` |
| `marking` | `MarkingResolver`, `TlpV2Level` | Effective TLP (incl. AMBER+STRICT), granular selector resolution, `permits_disclosure`, `EffectiveMarking::language_tags`. Disclosure fails closed: see [Marking resolution](#marking-resolution). `permits_property_disclosure`, `EffectiveMarking::permits_disclosure`, `is_resolved`, `unrecognized_tlp_refs`, and `invalid_marking_refs`. {{ added "0.29.0" }} |
| `store` | `StixStore`, `MemoryStore` | Type-indexed queries, full-text search, pagination, export/delete, SCO fingerprint conflicts in `ImportReport`. `StixQuery::text_match` compares `text_search` as a substring (the default), a token bounded by characters other than letters, digits, `_`, `-`, and non-ASCII, or an exact indexed value. A query filters borrowed objects and clones only the returned page. `StixStore::contains` checks for an id without cloning. `import_objects` and `import_bundle` report the fingerprint conflicts of the SCOs they import, so paginated ingest lists each conflict once. {{ added "0.29.0" }} Versions of an SDO, SRO, or custom object are kept in `modified` order: storing a version whose `modified` time is already stored deduplicates or replaces it, and an older version joins the history without becoming the latest, so importing a collection's history again cannot bring back a revoked object. {{ added "0.29.0" }} Every match mode reads an object's indexed text in one pass, and a token search finds overlapping occurrences without rescanning. A query fails with `StoreError::Budget` past `MAX_QUERY_STEPS` (10,000,000) steps, one per object checked and one per 64 bytes of indexed text compared, or past `StixQuery::step_limit`. At most `MAX_VERSIONS_PER_ID` (1,000) versions are kept per id: storing another drops the oldest, a version older than all of them is not stored, and `ImportReport::versions_dropped` counts both. A marking definition is never versioned (STIX §7.2.1): one arriving under a stored definition's id with different content is not stored and is listed in `ImportReport::marking_conflicts`, so a permissive definition cannot replace a restrictive one. {{ added "0.29.0" }} Each stored object keeps the properties its parse captured beside the typed fields (`x_*`, top-level extension, and other unknown top-level properties), as `Bundle::objects_with_extra_properties` gives them, and `export_bundle` hands them back to the bundle, so an export serializes and resolves markings as the bundle it came from. A replacing version brings its own properties. {{ added "0.29.0" }} |
| `store-fs` | `FsStore` | Filesystem-backed durable store (implies `store`). Each file holds an object's versions as written, custom and extension properties included. {{ added "0.29.0" }} Open and `reload_from_disk` skip a file they cannot read or parse and list it in `LoadReport` (`load_report()`); the other files still load. `LoadReport::versions_loaded` counts the versions kept: entries of one file that share a `modified` time are one version, and the last of them is kept. {{ added "0.29.0" }} A write whose stored form would not parse back under the store's `ParseOptions` is refused with `StoreError::NotReloadable`. {{ added "0.29.0" }} `import_objects` and `import_bundle` write each id's file once per call. A file with more than `MAX_VERSIONS_PER_ID` versions loads the newest and counts the rest in `LoadReport::versions_dropped`; a file with differing entries for one marking definition loads the first and lists the id in `LoadReport::marking_conflicts`. {{ added "0.29.0" }} |

```rust
use rstix::graph::{EdgePredicate, StixGraph};
use rstix::marking::MarkingResolver;
use rstix::store::{MemoryStore, StixStore};
use rstix::parse_bundle;

let bundle = parse_bundle(json)?;
let graph = StixGraph::from_bundle(&bundle)?;
let resolver = MarkingResolver::new(&bundle);
let store = MemoryStore::new();
store.import_bundle(&bundle)?;
```

Acceptance: `cargo test -p rstix --features graph --test graph`; `--features marking --test marking`; `--features store --test store`; `--features store-fs --test store_fs`.

### Marking resolution

{{ added "0.29.0" }}

`MarkingResolver` reads the TLP level of every marking an object carries and refuses disclosure whenever it cannot tell what a marking allows:

- The nine predefined TLP 1.x and 2.0 marking-definition ids resolve to their levels from a built-in table, whether or not the bundle holds their definitions, so a bundle parsed with `ParseOptions::interop_bundle()` or built with `Bundle::from_objects` still gets TLP:RED and TLP:AMBER+STRICT right. A definition stored under one of those ids cannot change its level.
- A custom marking definition claims a TLP level through the TLP 2.0 extension, a legacy `tlp` definition, or a name starting with `TLP:`. When the claimed level is not one of CLEAR (or WHITE), GREEN, AMBER, AMBER+STRICT, or RED, the ref is listed in `EffectiveMarking::unrecognized_tlp_refs`.
- A ref that neither the bundle nor the predefined table resolves is listed in `EffectiveMarking::unresolved_marking_refs`. Markings on a marking definition apply to the objects that use it, transitively, and their refs must resolve too.
- On a custom object, an `object_marking_refs` entry that is not a marking-definition id, or a `granular_markings` entry that does not parse, is listed as written in `EffectiveMarking::invalid_marking_refs`. Parsing rejects both on typed objects.
- `EffectiveMarking::is_resolved` is false while any of those lists is non-empty, and `EffectiveMarking::permits_disclosure` then returns false whatever the level.
- `MarkingResolver::permits_disclosure` counts the object-level markings and every granular marking, since disclosing an object discloses each marked property. `permits_property_disclosure` checks only the content a selector picks out.
- `effective_for_selector` (and `effective_for_property`) combines the object-level markings with the granular markings whose selectors cover the selector; the most restrictive level wins, so a granular marking cannot lower an object-level one. Selectors resolve against the object together with the custom (`x_*`) and extension properties the bundle captured for it, the view parse-time validation checks them against.

Full API and invariant tables: [crate README](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md).

### Pattern Engine design decisions

Formal record of engineering choices for the Pattern Engine. Full text: [crate README: Pattern Engine design decisions](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#pattern-engine-design-decisions).

#### DD-PE-001: `IndicatorBuilder` validates at `build()`, not in setters

| | |
| --- | --- |
| **Status** | Accepted |
| **Applies to** | `IndicatorBuilder`, `IndicatorBuilderError` |

**Context.** Indicators need STIX pattern parse/type-check (when `pattern` is enabled) plus `Indicator::validate()`. Construction paths are JSON deserialize and `IndicatorBuilder`.

**Decision.** Setters store configuration only. `build()` is the materialization boundary: required fields, `Pattern::parse` for STIX patterns, then `Indicator::validate()`. `stix_pattern()` does not parse.

**Rationale.**

1. **Parity with deserialize**: wire JSON parses the pattern when the `Indicator` is materialized, not per-field during tokenization.
2. **One error surface**: missing `valid_from`, bad pattern, and model invariants all return from `build()` as `IndicatorBuilderError`.
3. **Fluent API**: setters return `Self`; callers use a single `?` at the end of the chain.

**Alternatives not chosen:** parse in `stix_pattern() -> Result<Self, _>` (fail-fast but breaks fluent chain); error accumulation in the builder (same outcome, more state); type-state builder (compile-time safety, out of scope for the current Pattern Engine API).

**Consequences.** Pattern errors appear at `build()`. With `pattern` off, only the raw string is stored. Callers who want eager parse can use `IndicatorPattern::stix(...)?` and `.pattern(...)`.

## Public API surface

Grouped by Cargo feature (phase name). Rust module paths are an implementation detail: enable features in `Cargo.toml`, not module names.

### Always on: Core Foundation

| Symbol | Role |
| ------ | ---- |
| `StixId`, typed ID wrappers, `StixObjectKind` | ID parse, generate, typed conversions. `StixId::parse` rejects type names outside the STIX 2.1 rules and non-hyphenated UUIDs. {{ added "0.28.0" }} |
| `StixTimestamp`, `TaxiiTimestamp`, `Confidence`, `SpecVersion`, `LanguageTag` | Core wire types |
| `generate_sco_id`, `select_id_contributing_properties`, `jcs_canonicalize` | Deterministic SCO UUIDv5 |
| Vocabulary tables (`HASH_ALGORITHM_ENUM`, `REGION_OV`, …) | Closed and open STIX §10 tables |
| Typed SDO/SRO/SCO/meta structs, `ModelError` | Programmatic model (no bundle I/O without `serde`) |

### `serde`: Data Model + Serialization

| Symbol | Role |
| ------ | ---- |
| `parse_bundle(&str)` | Parse a bundle JSON string with default `ParseOptions`. |
| `Bundle` | Typed container; navigation, serialize, T1 `validate()`. `into_objects()` takes the parsed objects without cloning them. {{ added "0.29.0" }} |
| `StixObject` | Top-level enum: SDO, SCO, SRO, Meta, or Custom. |
| `ParseOptions`, `TypeRegistry` | Limits, custom type registration. |
| `ValidationReport`, `ValidationCode`, `ValidationFinding` | T1 advisory validation output. |
| `ParseError`, `ModelError` | Parse-time failures for rules enforced at T0 (see [Validation tiers](#rstix-validation-tiers)). |

SDO/SRO/SCO families (19 SDOs, 2 SROs, 18 SCOs + 12 extensions), `IndicatorPattern`, `IndicatorBuilder`, common props, external references, granular markings, extension maps.

### `pattern`: Pattern Engine

| Symbol | Role |
| ------ | ---- |
| `Pattern`, `PatternAst`, `PatternScoType` | STIX §9 parse and type-check at crate root. |
| `Pattern::evaluate`, `matches_single`, `matches_single_with_bundle`, `evaluate_observed_data` | Level 1-3 evaluation. |
| `pattern::ObservationContext`, `pattern::TimestampedObservation` | Evaluation context. |
| `PatternError`, `PatternMatchError` | Lex/parse/type-check/match errors. |
| `pattern::MAX_REF_DEREFERENCES`, `MAX_PATH_TARGETS`, `MAX_EVAL_STEPS`, `MATCHES_REGEX_CACHE_BYTES_GLOBAL` | Evaluation limits (see [Evaluation limits](#rstix-pattern-engine-stix-9-evaluation-limits)). `PatternMatchError::PathTooWide` and `StepLimitExceeded` report the two evaluation-time limits. {{ added "0.29.0" }} |

### `validate`: Validation Pipeline

`Validator`, profiles (`consumer_strict`, `interop_strict`, …), `ValidationPhase`, structured `STIX-E/W/I/H` diagnostics: see [Validation Pipeline](#rstix-validation-pipeline).

### `graph` · `marking` · `store` · `store-fs` · `taxii` · `taxii-store`

See [Graph + Marking + Store](#rstix-graph-marking-store) and [TAXII Client](#rstix-taxii-client).

## Bundle parsing

### Methods

| Method | Use when |
| ------ | -------- |
| `Bundle::parse(&str)` | Entire JSON is in memory. |
| `Bundle::parse_with_options(&str, &ParseOptions)` | Custom types or stricter limits. |
| `Bundle::parse_reader(R: Read)` | Large files; uses `serde_json` streaming reader with byte cap. |
| `Bundle::parse_reader_with_options(R, &ParseOptions)` | Streaming + options. |

### Default `ParseOptions`

| Field | Default | Purpose |
| ----- | ------- | ------- |
| `max_nesting_depth` | 64 | Reject deeply nested JSON (DoS guard). |
| `max_string_length` | 1_048_576 (1 MiB) | Max length of any JSON string value. |
| `max_bundle_bytes` | 256 MiB | Max bytes read from a stream or checked for a string parse. |
| `max_object_count` | `usize::MAX` | Max objects in one bundle. |
| `allow_custom` | `false` | Unknown `type` → error unless registered or allowed. |
| `decode_email_encoded_words` | `true` | Decode RFC 2047 encoded-words in `email-message` headers while parsing. Turn off for STIX JSON whose values are already decoded. Decoding takes time linear in the header's length. {{ added "0.29.0" }} |
| `deadline` | `None` | Stop the parse with `ParseError::DeadlineExceeded` once this `Instant` has passed. Checked before each object and before reference validation. `FsStore` drops it, since every later reload would pass it. Set it with `ParseOptions::deadline(instant)`. {{ added "0.29.0" }} |

### Navigation

| Method | Description |
| ------ | ----------- |
| `bundle.objects()` | All objects in document order. |
| `bundle.get(&StixId)` | Untyped lookup by id. |
| `bundle.get_typed::<T>(&StixId)` | Typed lookup (`Malware`, custom types, …). |
| `bundle.objects_of_type::<T>()` | Iterator over all objects of type `T`. |
| `bundle.extra_properties(&StixId)` | Properties captured beside the typed fields at parse: top-level `x_*` keys, top-level extension properties, and other unknown top-level keys. |
| `bundle.objects_with_extra_properties()` | Every object with its captured properties carried on the object itself, the form stores keep. {{ added "0.29.0" }} |
| `Bundle::from_objects(id, objects)` | Build a bundle without reference validation. A typed object's captured properties move to `extra_properties`; a custom object keeps all of its properties. {{ added "0.29.0" }} |
| `bundle.validate_refs()` | Re-run in-bundle ref existence and ref-kind checks (normally called during parse). |
| `bundle.validate()` | Collect T1 SHOULD-level semantic warnings. |

The typed lookup API is `get_typed::<T>()` (not `get::<T>()`) to avoid clashing with untyped `get`.

## Custom STIX types

Register extension SDOs per `ParseOptions` instance (not global):

```rust
use rstix::model::{Bundle, BundleObjectCast, ParseOptions, StixObject};

#[derive(serde::Deserialize, serde::Serialize)]
struct XMySdo { /* ... */ }

impl BundleObjectCast for XMySdo {
    fn cast_from(object: &StixObject) -> Option<&Self> {
        match object {
            StixObject::Custom(c) => c.downcast_typed(),
            _ => None,
        }
    }
}

let opts = ParseOptions::new().register_custom_type::<XMySdo>("x-my-sdo");
let bundle = Bundle::parse_with_options(json, &opts)?;
```

## Semantic validation (`Bundle::validate`)

The default `serde` parse enforces MUST rules wired at the deserialize boundary (see [Validation tiers](#rstix-validation-tiers)). `Bundle::validate()` collects SHOULD-level and advisory findings without rejecting the bundle. For stricter checks, use the optional `validate` feature (`Validator` profiles).

| `ValidationCode` | Meaning |
| ---------------- | ------- |
| `StixW0031TlpV1Encoding` | Legacy TLP 1.x marking encoding or TLP1 marking ref (STIX-W0031). |
| `ScoDeterministicIdMismatch` | SCO `id` does not match UUIDv5 from id-contributing properties. |
| `GranularSelectorSemanticInvalid` | Granular-marking selector does not resolve on the object (also rejected at parse). |
| `LanguageContentValueMismatch` | Translation type, list length, or nested object shape does not mirror the target (§7.1.1; also rejected at parse). |
| `LanguageContentObjectModifiedMismatch` | `object_modified` does not match target `modified` (also rejected at parse). |
| `LocationCountryNotIso3166` | `country` is not ISO 3166-1 alpha-2. |
| `LocationRegionNotInOpenVocab` | `region` is not in STIX `region-ov`. |
| `InvalidCapecExternalReference` | CAPEC `external_id` shape (attack-pattern). |
| `InvalidCveExternalReference` | CVE `external_id` shape (vulnerability). |
| `RelationshipEndpointMatrixInvalid` | Relationship source/target types outside STIX 2.1 matrix (also `STIX-I0002` under `interop_strict`). |

`GranularSelectorSemanticInvalid`, `LanguageContentValueMismatch`, and `LanguageContentObjectModifiedMismatch` are enforced at parse (`ModelError`) and mirrored as T1 warnings when validating bundles built via `Bundle::from_objects()` without re-parsing wire JSON. Language-content keys for properties that do not exist on the target object are silently ignored (§7.1.1 MUST be ignored).

There is no `strict` parse flag on `Bundle::parse`. Use `Validator` profiles when structured diagnostics or profile-driven pass/fail is required.

### Data Model + Serialization design decisions

Formal record of wire-parse engineering choices. Full text: [crate README: Data Model + Serialization design decisions](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#data-model--serialization-design-decisions).

#### DD-DM-001: Wire MUST at parse (`domain-name`, `email-addr`, `url`)

| | |
| --- | --- |
| **Status** | Accepted |
| **Applies to** | `serde` feature (default), `domain-name`, `email-addr`, `url` SCO types |
| **Spec** | STIX 2.1 §6.4, §6.5, §6.15 |

**Context.** STIX 2.1 makes the IDNA, RFC 5322, and URL constraints wire-format requirements. The default parser must reject values that violate those requirements. `Bundle::validate()` remains the surface for advisory checks and structured diagnostics.

**Decision.** Malformed `domain-name`, `email-addr`, and `url` values are rejected at the default `serde` parse. URL validation uses full RFC 3986 parse via the `url` crate (any valid absolute URL), not a scheme whitelist. Other wire-format checks use T1 (`Bundle::validate()`) or T2 (Validation Pipeline) as documented in [Validation tiers](#rstix-validation-tiers).

## Wire-format validation (DD-DM-001)

STIX MUST rules for `domain-name.value` (RFC 1034 and RFC 5890), `email-addr.value` (RFC 5322 addr-spec), and `url.value` (RFC 3986) are enforced at the default `serde` parse boundary per DD-DM-001 above, via optional deps (`idna`, `email_address`, `url`, `base64`, `encoding_rs`) enabled by the `serde` feature. `--no-default-features` builds omit those crates.

| Field | Spec reference | Parse boundary (`serde`) |
| ----- | -------------- | ------------------------ |
| `domain-name.value` | RFC 1034/5890 | IDNA (UTS #46) + label rules |
| `email-addr.value` | RFC 5322 | RFC 5322 addr-spec (`email_address`) |
| `url.value` | RFC 3986 | RFC 3986 URL parse (`url` crate) |

The Validation Pipeline re-runs the same checks on typed objects during the schema phase.

SCO `*_enc` properties (§3.1, §3.9.1) MUST be IANA character-set names and MUST NOT appear without their base property. Spec-defined properties are `file.name_enc` and `directory.path_enc`; other `_enc` keys in `common.extra` follow the same rules. `email-message` RFC 2047 encoded-words in `subject`, `message_id`, `received_lines`, and `additional_header_fields` are decoded once, on wire ingest (§6.6); `body` is not decoded, serde deserialization never decodes, and `FsStore` loads with decoding off, so a saved message reloads unchanged. {{ added "0.29.0" }} Pattern evaluation can address vendor `_enc` siblings via `common.extra` when present on the wire object.

## Extensions and round-trip

- Top-level `x_*` keys are peeled into `Bundle::extra_properties()` before typed deserialize and merged back on serialize.
- A `toplevel-property-extension` entry stays in `extensions`, and its properties at the top level land in `extra_properties` with the other unknown top-level keys. A property nested in the entry that the top level lacks is copied there. Serializing writes every captured property back at the top level, so a parsed bundle writes back the objects it read; before, properties other than `x_*` moved into an `extension-definition--unknown` entry. {{ added "0.29.0" }}
- Stores, `FsStore` files, and TAXII envelope objects keep each object with its captured properties; see the store row above. {{ added "0.29.0" }}
- Standalone leaf deserialize stores unknown keys in `common.extra` (SDO/SRO/SCO) or `MarkingDefinition.extra`, drained into `extra_properties` during bundle parse.
- Deprecated observed-data `objects` maps accept embedded SCO or SRO members (`ObservedDataEmbeddedObject`).

### Serialization map conventions

When adding wire-facing maps, match existing `model/` types (review lessons from PRs #213 and #201):

| Use | Map type | Examples |
| --- | -------- | -------- |
| JSON object properties where **stable key order** matters (strict round-trip, JCS, bundle re-serialize) | **`BTreeMap`** | `ExtensionMap`, `ExternalReference.hashes`, `LanguageContent.contents`, `common.extra`, SCO `hashes`, values in `Bundle.extra_properties()` |
| Internal **indexes** keyed by STIX id where order is irrelevant | **`HashMap`** | `Bundle.id_index`, graph adjacency, store buckets, marking resolver index |

Do not use `HashMap` for a new property bag that participates in `roundtrip_strict`.

## Testing

| Layer | Location |
| ----- | -------- |
| Wire round-trip | `tests/spec.rs`, `tests/fixtures/spec/` |
| Bundle integration | `tests/bundle.rs` |
| Semantic validation | `tests/validation.rs`, `tests/fixtures/validation/` |
| Validation Pipeline | `tests/validate_conformance.rs`, `tests/validate_diagnostic_coverage.rs`, `tests/validate_pipeline.rs`, `tests/fixtures/conformance/` (`validate` feature) |
| Graph / Marking / Store | `tests/graph.rs`, `tests/marking.rs`, `tests/store.rs`, `tests/store_fs.rs` |
| Streaming + custom types + ATT&CK | `tests/integration.rs` |
| Pattern parse + type-check + evaluation | `tests/pattern_parse.rs`, `tests/pattern_eval.rs`, `tests/pattern_spec_eval.rs`, `tests/pattern_eval_operators.rs`, `tests/pattern_eval_sco_fields.rs`, `tests/pattern_eval_errors.rs`, `tests/pattern_eval_security.rs`, `tests/pattern_indicator.rs`, `tests/fixtures/pattern/`, `tests/fixtures/pattern/sco-fields/` (requires `pattern` feature) |
| Fuzz | `fuzz/fuzz_targets/fuzz_rstix_parse_bundle.rs`, `fuzz/fuzz_targets/fuzz_rstix_validate_json.rs` (`validate` feature) |

Run crate tests:

```bash
cargo test -p rstix --features serde
cargo test -p rstix --features pattern   # Pattern Engine
```

### Local MITRE ATT&CK corpus

The full MITRE ATT&CK STIX bundle (~51 MiB) is available for download and parsing. The pinned local/CI corpus is `enterprise-attack-19.2.json`. CI uses a synthetic 5000-object streaming test. For local verification, download that release from [MITRE attack-stix-data](https://github.com/mitre-attack/attack-stix-data) and point the integration test at it:

```bash
RSTIX_ATTCK_BUNDLE=/path/to/enterprise-attack-19.2.json \
  cargo test -p rstix --features serde attck_corpus_roundtrip_when_present -- --nocapture
```

Or copy the file to `crates/rstix/tests/fixtures/corpus/enterprise-attack-19.2.json` (see that directory's README).

This runs `parse_reader` → serialize → reparse and asserts object count stability. Verified against `enterprise-attack-19.2.json` (~51 MiB) locally.

Paginated TAXII ingest at ATT&CK scale: CI runs a synthetic 5 000-object test; with a local bundle, run `ingest_attck_corpus_paginated_when_present` (`taxii-store` + `validate`, `IngestOptions::producer_strict()`). See [crate README: ATT&CK-scale paginated TAXII ingest](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#attack-scale-paginated-taxii-ingest).

## STIX version vs TLP marking encoding

These are three independent ideas; do not mix them:

| | STIX object model | TLP v1 encoding (legacy) | TLP v2 encoding (current) |
| --- | --- | --- | --- |
| **JSON** | `"spec_version": "2.1"` | `"definition_type":"tlp"`, `"definition":{"tlp":"white"}` | `"extensions":{…,"tlp_2_0":"clear"}` |
| **Meaning** | Object follows STIX 2.1 rules | Old TLP label wire format (deprecated for **new** markings) | Current TLP label wire format |
| **rstix constants** | `SpecVersion::V2_1` | `TLP1_WHITE_ID` … `TLP1_RED_ID` | `TLP2_CLEAR_ID` … `TLP2_RED_ID` |

A STIX 2.1 bundle can contain `marking-definition` objects that still use the legacy TLP v1 encoding. This is normal (ATT&CK references the predefined v1 UUIDs).

Full developer guide: [crate README: STIX version vs TLP marking encoding](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#stix-version-vs-tlp-marking-encoding).

## Validation tiers

| Tier | API | Severity | Examples |
| ---- | --- | -------- | -------- |
| **T0: parse** | `Bundle::parse`, `parse_reader`, leaf `Deserialize` | Hard error | Type discriminants, bundle container rules, in-bundle ref existence and ref kinds, DD-DM-001 domain/email/url format, ipv4/ipv6/mac address format, hash-algorithm-ov keys, closed enumerations at parse, granular selector semantics, language-content §7.1.1 mirroring for existing target fields, SCO MUST in `validate()` at deserialize |
| **T1: advisory** | `Bundle::validate()` | Warnings only | CAPEC/CVE external refs, TLP v1 (STIX-W0031), location ISO 3166, SCO deterministic id; parse-enforced rules still warn on `Bundle::from_objects()` bundles |
| **T2: pipeline** | `Validator` profiles (`validate` feature) | Structured diagnostics | All twelve validation phases; open-vocabulary extensions (`STIX-I0001`, Info: does not fail `interop_strict` per STIX §2.14); relationship matrix (`STIX-I0002`, Warning: fails `interop_strict`) |

Full detail: [crate README: Validation tiers](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#validation-tiers).

## Wire conformance (STIX 2.1)

Normative MUST rules wired at T0 parse are listed in [Model invariants](#rstix-model-invariants-summary). Negative fixtures live under `tests/fixtures/spec/`, `tests/fixtures/validation/`, and `tests/fixtures/conformance/`; wire-negative cases in `tests/spec.rs` fail parse and `Validator::interop_strict()`.

Full invariant table: [crate README: Model invariant decisions](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#model-invariant-decisions).

## Model invariants (summary)

Full table: [crate README: Model invariant decisions](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md#model-invariant-decisions).

- **T0 (parse):** id/type match, in-bundle ref resolution, extension routing, SCO forbidden common props, SDO/SRO time ordering, DD-DM-001 domain/email/url format (full RFC 3986 for URLs), ipv4/ipv6/mac address format, hash-algorithm-ov key policy (`HASH_ALGORITHM_ENUM` or `x_` extension), open-vocab checks on grouping `context` and malware-analysis `result`, non-empty SDO `name`, non-empty report/grouping/note/opinion `object_refs`, artifact `encryption_algorithm` closed enum, granular selector resolution, language-content §7.1.1 mirroring for existing target fields (unknown target fields ignored), `_enc` IANA charset + pairing, and type-specific MUST rules in `ModelError`.
- **T1 (`Bundle::validate()`):** relationship matrix advisory on the bundle path, CAPEC/CVE, TLP v1 warnings (STIX-W0031), location country ISO 3166, SCO deterministic id; parse-enforced semantics still warn on bundles assembled with `Bundle::from_objects()`.
- **T2 (`interop_strict`):** `STIX-I0001` (open-vocab extension values such as unknown `location.region`) and `STIX-I0002` (relationship matrix) emit **Warning** severity and fail validation under zero leniency.
- **Map types:** wire-facing property bags use `BTreeMap` for deterministic JSON key order; internal id indexes use `HashMap`.

Pattern Engine engineering choices (separate from STIX spec invariants): [Pattern Engine design decisions](#rstix-graph-marking-store-pattern-engine-design-decisions).

## Validation Pipeline

The optional `validate` feature (implies `serde` + `pattern`) adds the profile-based `Validator` with structured `STIX-E/W/I/H` diagnostics (T2). Advisory `Bundle::validate()` (T1) is available with `serde` alone. With `validate` enabled, both paths share the same semantic check implementations; see DD-VP-001 in the crate README.

| Profile | Phases | Use case |
| ------- | ------ | -------- |
| `consumer_permissive` | JSON, type, schema, references (4 of 12) | Mixed-trust ingest |
| `consumer_strict` | all 12 | Untrusted external input |
| `producer_strict` | all except references (11 of 12) | Publishing/export |
| `interop_strict` | all 12, zero leniency | OASIS interop tests |

```rust
use rstix::validate::{Validator, ValidationPhase};

let report = Validator::consumer_strict().validate_json_str(untrusted_json);
assert!(report.is_valid());

let partial = Validator::builder()
    .with_phase(ValidationPhase::Schema)
    .build()
    .validate_bundle(&bundle);
```

All twelve pipeline checks are implemented. The conformance harness (`tests/fixtures/conformance/`) and `validate_diagnostic_coverage` assert one case per `DiagnosticCode::ALL` entry (39 codes).

## Feature flags

| Feature | Purpose |
| ------- | ------- |
| `serde` (default) | Bundle parsing, serialization, advisory validation. |
| `pattern` | STIX pattern lexer, Level 1-3 parser, type-checker, and evaluator. |
| `validate` | Profile-based Validation Pipeline (`Validator`, structured diagnostics, conformance corpus). |
| `graph` | Property graph over parsed bundles (`StixGraph`, `RelationshipExpander`). |
| `marking` | TLP and statement marking resolution (`MarkingResolver`, granular selectors). |
| `store` | In-memory STIX store (`MemoryStore`, `StixQuery`, `ImportReport`). |
| `store-fs` | Filesystem-backed durable store (`FsStore`; implies `store`). |
| `taxii` | TAXII 2.1 HTTP client (`TaxiiClient`, `TaxiiEnvelope`, auth, pagination, retry, rustls TLS on aws-lc-rs with hybrid ML-KEM, DANE, DNS SRV, and the operating system's trust store for `SystemRoots`). |
| `taxii-store` | TAXII collection ingest into `StixStore` (`ingest_collection`; implies `taxii` + `store`). |

## Related docs

- [Architecture: crate map](../reference/architecture.md#architecture-rstix)
- [Feature flags: rstix](../reference/feature-flags.md#feature-flags-rstix)
- [Fuzzing: `fuzz_rstix_parse_bundle`](../developers/fuzzing.md)
- [Fuzzing: `fuzz_rstix_validate_json`](../developers/fuzzing.md)
- [Crate README](https://github.com/timescale/rsigma/blob/main/crates/rstix/README.md)
