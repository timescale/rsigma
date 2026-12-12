# rsigma-eval

[![CI](https://github.com/timescale/rsigma/actions/workflows/ci.yml/badge.svg)](https://github.com/timescale/rsigma/actions/workflows/ci.yml)

`rsigma-eval` is an evaluator for [Sigma](https://github.com/SigmaHQ/sigma) detection rules. It compiles Sigma rules into optimized in-memory matchers and evaluates them against JSON events. Rules are compiled once; evaluation is zero-allocation on the hot path.

This library is part of [rsigma].

## Public API

### Engine

| Method | Description |
|--------|-------------|
| `Engine::new()` | Create an empty engine |
| `Engine::new_with_pipeline(pipeline)` | Create engine with an initial pipeline |
| `Engine::with_logsource_extractor(extractor)` | Create an empty engine that prunes with a custom `ExtractLogSource` implementation |
| `set_include_event(include: bool)` | Global override: include full event JSON in all match results |
| `add_pipeline(pipeline)` | Add a pipeline (sorted by `priority` after add) |
| `add_rule(rule: &SigmaRule)` | Apply pipelines, compile, and incrementally fold into engine indexes (amortized O(1) per rule) |
| `add_rules(rules)` | Batched add of many rules; returns per-rule compile errors as `(index, error)` pairs and rebuilds engine indexes once |
| `add_collection(collection: &SigmaCollection)` | Apply the pipelines to each rule and compile it, and compile each filter once and attach it to the rules it targets (`CompiledRule::filters`), at most `MAX_FILTERS_PER_RULE` (64) per rule; the pipelines rewrite a filter in the context of each rule it targets, so they transform filter fields too |
| `add_collection_with_pipelines(collection, pipelines)` | Temporarily replace pipelines, add collection, restore |
| `add_compiled_rule(rule: CompiledRule)` | Add a pre-compiled rule directly; folds into engine indexes incrementally (amortized O(1) per rule) |
| `extend_compiled_rules(rules)` | Batched add of pre-compiled rules; rebuilds engine indexes once |
| `apply_filter(filter: &FilterRule)` | Compile a filter once and attach it to the already loaded rules it targets, with its detections as written (the engine's pipelines ran when the rules loaded); `EvalError::TooManyFilters` when a targeted rule already has 64 |
| `set_reject_runtime_placeholders(reject: bool)` | Refuse rules with `expand` placeholders left for match time with `EvalError::RuntimePlaceholder`, naming the rule (or the filter that added them); `add_rules` reports it per rule (off by default) |
| `rules_with_runtime_placeholders()` | The loaded rules that fill `expand` placeholders from event fields at match time, as `RuntimePlaceholderRule` (title, id, names); also on `CorrelationEngine`, `SchemaRouter`, and `UnitEngine` |

The free function `apply_filters(collection: &SigmaCollection) -> Vec<SigmaRule>` merges each filter into the detection rules it targets at the AST level, as pySigma does when a collection loads, so processing pipelines applied afterwards transform the filter's fields too. `rsigma-convert` uses it before converting. The engine does not merge: each rule shares one compiled copy of each filter.
| `evaluate(event: &Event)` | Evaluate all rules against an event |
| `evaluate_with_logsource(event, logsource)` | Evaluate with subset logsource pre-filtering |
| `evaluate_pruned(event, logsource)` | Evaluate with a caller-resolved logsource for conflict-based pruning (used by `SchemaRouter`) |
| `evaluate_batch(events: &[&Event])` | Evaluate all rules against multiple events (parallel with `parallel` feature) |
| `set_bloom_prefilter(enabled: bool)` | Enable opt-in bloom-filter pre-filtering of positive substring matchers (off by default; see [Bloom Pre-Filter](#bloom-pre-filter-opt-in)) |
| `bloom_prefilter_enabled()` | Whether bloom pre-filtering is currently enabled |
| `set_bloom_max_bytes(max_bytes: usize)` | Override the bloom memory budget (default: 1 MB) |
| `bloom_max_bytes()` | Configured bloom memory budget, or `None` if using the default |
| `set_cross_rule_ac(enabled: bool)` | Enable opt-in cross-rule Aho-Corasick pre-filter (requires `daachorse-index` feature; see [Cross-Rule AC Index](#cross-rule-aho-corasick-index-opt-in-feature-gated)) |
| `cross_rule_ac_enabled()` | Whether the cross-rule AC pre-filter is currently enabled (`daachorse-index` only) |
| `cross_rule_ac_unindexed_fields()` | Fields the cross-rule AC index left without an automaton in its last build (over the 100K pattern cap, or a failed build); rules on them are always evaluated (`daachorse-index` only) |
| `set_retain_hir(enabled: bool)` | Keep each loaded rule's HIR for `save_hir` (off by default; enable before loading rules) |
| `retain_hir_enabled()` | Whether loaded rules keep their HIR |
| `save_hir()` / `load_hir(bytes)` | Write the retained HIR as a versioned restart cache, and load rules from one; `save_hir` errors unless retention was on for every rule loaded from parsed Sigma |
| `rule_count()` | Number of loaded rules |
| `rules()` | Access the compiled rules slice |
| `transform_rule(rule: &SigmaRule)` | Apply the engine's pipelines and return the rewritten rule as a `TransformedRule`, without compiling or loading (inspection only) |
| `transform_collection(collection: &SigmaCollection)` | Per-rule `transform_rule` over a collection, in collection order |

### Parallel detection and routing

With the `parallel` feature, call `rsigma_eval::init_detection_pool(threads: usize) -> Result<(), String>` before any code uses the global Rayon pool. It returns an error if the pool already exists. Without an explicit count, Rayon uses `RAYON_NUM_THREADS` or its default.

`SchemaRouter::process_batch_with_outcomes(events) -> Vec<(ProcessResult, RouteOutcome)>` returns one pair per event in input order, including events with no matches. Use `process_batch` for results alone.

### Ruleset fan-out

`RulesetEngines` evaluates several independent rulesets over the same events. Each `RulesetUnit` owns its compiled engine, pipelines, and correlation state; `process_event` and `process_batch` stamp the ruleset name on every result, apply optional `when` schema bindings, and count skipped events (`skipped_totals` reads the running totals, `take_skipped` drains the counts since its last call); `process_event` also counts routing outcomes for a routed unit. Classification runs once per event, and only when a unit has a `when` binding. `export_state` and `import_state` carry per-ruleset correlation state, a single-engine snapshot imports into a fan-out with one unit, and `rule_field_set` unions the units' field sets. A unit can also list `tenants`; a bound unit accepts only events carrying one of them. `RulesetEngines::set_include_event`, `UnitEngine::set_include_event`, and `SchemaRouter::set_include_event` change event retention on a built engine for the next event evaluated.

`RulesetEngines::process_batch_counted(events) -> Vec<ProcessResult>` returns the same ordered results as `process_batch` and also updates `route_counts()` for each routed unit, as `process_event` does. `process_batch` leaves the unknown, dropped, and errored counts unchanged.

### Tenants

`TenantId` validates a tenant identifier (1 to 64 ASCII letters, digits, `_`, and `-`, starting with a letter or digit, so an id is one NATS subject token and one path component) and `tenant_at` reads a parallel tenant slice. `RuleHeader.tenant_id` carries a result's tenant. The `_for_tenant` and `_for_tenants` variants of `process_event`, `process_event_at`, `process_with_detections`, `process_batch`, and `correlate_detections` take the tenant; the existing methods delegate with no tenant. Correlation state keys include the tenant, `CorrelationConfig.require_tenant` skips untenanted events, and `max_state_entries_per_tenant` caps each tenant's state. Version 2 snapshots nest state under `tenants`; `import_state_detailed` returns restored and discarded counts.

### Correlation Engine

| Method | Description |
|--------|-------------|
| `CorrelationEngine::new(config)` | Create with a `CorrelationConfig` |
| `CorrelationEngine::with_logsource_extractor(config, extractor)` | Create with a `CorrelationConfig` and a custom `ExtractLogSource` implementation |
| `set_include_event(include: bool)` | Global override for event inclusion |
| `add_collection(collection)` | Add rules and correlations |
| `add_rule(rule: &SigmaRule)` | Add a single detection rule |
| `add_correlation(corr: &CorrelationRule)` | Add a single correlation rule |
| `process_event(event: &Event)` | Evaluate + update correlation state (wall-clock time) |
| `process_event_at(event, timestamp_secs)` | Evaluate + update state with explicit timestamp |
| `evaluate(event: &Event)` | Run detection only (no correlation state update) |
| `process_with_detections(event, detections, ts)` | Feed pre-computed detections into correlation state. Rules without an `id` are matched by title, so name-only rules need unique titles here; `process_event_at` and `process_batch` keep the compiled identity |
| `process_batch(events: &[&Event])` | Parallel detection + sequential correlation for a batch of events |
| `process_batch_at(events: &[&Event], timestamps: &[i64])` | The same at caller timestamps (epoch seconds, one per event) |
| `evict_expired(now)` | Manually evict expired state entries |
| `has_absence_correlations()` | Whether any loaded correlation uses deferred absence semantics |
| `absence_pending()` / `take_absence_counters()` | Count absence groups with a pending deadline, and drain the absence outcome counters |
| `clock(tenant)` / `clocks()` / `absence_tenants()` | Read the per-tenant event-time clocks and the tenants with a pending absence deadline |
| `follows_wall_clock(tenant)` | Whether the tenant's latest event took the wall-clock timestamp fallback, which does not move its clock |
| `advance_clock(tenant, to_secs)` | Advance a tenant's event-time clock and fire every deadline that passes (monotonic) |
| `finalize()` | Fire every pending absence obligation for every tenant, regardless of the clock; armed deadmen stay armed. Held reorder events are released first |
| `source_clocks(tenant)` / `watermark(tenant)` / `reorder_held()` | Read each tracked log source's clock, the tenant's reorder watermark, and the events held for reordering |
| `take_correlation_counters()` | Drain `CorrelationCounters` (`maintenance_suppressed`, `reorder_late`, `reorder_forced`) |
| `set_maintenance_windows(origin, windows)` / `add_maintenance_window(window)` / `remove_maintenance_window(tenant, id)` | Replace every window of one origin (invalid windows are skipped with a warning), add one validated window (`MaintenanceError::DuplicateId` for an id its tenant already uses), or remove one |
| `maintenance_windows()` / `maintenance_window_counts()` | List the loaded windows and count them as `(static, api)` |
| `future_skipped()` / `take_future_skipped()` | Events skipped for correlation because their timestamp was more than `max_future_skew` ahead of the wall clock |
| `introspect()` / `introspect_filtered(id, group)` | Read-only `CorrelationStateSnapshot`: per correlation and group, the current aggregate vs threshold, window contents, last alert and remaining suppression, and seconds to eviction |
| `state_count()` | Number of active correlation state entries |
| `event_buffer_count()` | Total events stored across all buffers |
| `event_buffer_bytes()` | Total bytes of compressed event data |
| `set_bloom_prefilter(enabled: bool)` | Forward to the inner detection engine (off by default) |
| `set_bloom_max_bytes(max_bytes: usize)` | Forward to the inner detection engine |
| `set_cross_rule_ac(enabled: bool)` | Forward to the inner detection engine (requires `daachorse-index` feature) |

### Compilation

| Function | Description |
|----------|-------------|
| `compile_rule(rule: &SigmaRule)` | Compile a parsed rule into a `CompiledRule` |
| `CompiledRule::runtime_placeholders()` | Sorted placeholder names the rule fills from event fields at match time |
| `compile_detection(detection: &Detection)` | Compile a detection tree |
| `evaluate_rule(rule: &CompiledRule, event: &Event)` | Evaluate one compiled rule and the filters attached to it, under the default runtime placeholder budget |
| `eval_condition(expr, detections, event, matched)` | Evaluate a condition expression tree |

### Explain (`explain` module)

A non-short-circuiting, bloom-free recording evaluator that backs `rsigma engine explain`. It visits every condition branch and field so a non-match can be explained, recording per-node and per-leaf outcomes and reasons. The verdict is the one `evaluate_rule` reaches, so it can never disagree with it, and `evaluation` carries its `undecided_budget` marker. Each attached filter appears as an extra `and` operand of every condition.

| Function / type | Description |
|-----------------|-------------|
| `explain_rule(rule: &CompiledRule, event: &Event)` | Return a `RuleExplanation` (verdict + condition tree) for one rule and one event |
| `RuleExplanation` / `ConditionTrace` / `DetectionTrace` / `ItemTrace` / `ArrayMemberTrace` | The serializable trace model (mirrors `ConditionExpr` / `CompiledDetection` / `CompiledDetectionItem`). `DetectionTrace` includes `AllOf`, `AnyOf`, `And`, `Keywords`, `ArrayMatch` (per-member traces, optional truncation), `Conditional` (extended array-body or top-level condition tree), and `Other` as a last-resort fallback |
| `ArrayEmptyReason` | Why an `ArrayMatch` node had zero members: `missing_or_null` or `empty_array` |
| `MatchReason` | Per-leaf reason: `Matched`, `FieldAbsent`, `ValueMismatch`, `CaseMismatch`, `Existence`, `NoKeywordMatch`, `BudgetExhausted` (the comparison ran out of the runtime placeholder budget) |

### Pipeline

| Function | Description |
|----------|-------------|
| `parse_pipeline(yaml: &str)` | Parse a pipeline from a YAML string |
| `parse_pipeline_file(path: &Path)` | Parse a pipeline from a YAML file: a regular file of at most `MAX_PIPELINE_FILE_BYTES` (1 MiB); a FIFO, device, or directory is refused without being read |
| `parse_sources_file(path: &Path)` | Parse a standalone source YAML file (top-level `sources:` list). Unknown keys, keys that do not apply to a source's type, and unknown `format`, `on_error`, and `refresh` values are errors |
| `parse_sources_dir(dir: &Path)` | Parse all `*.yml`/`*.yaml` source files in a directory, each real file once, refusing links out of it |
| `parse_sources_dir_with(dir: &Path, follow_external_links: bool)` | The same, optionally following links out of the directory |
| `validate_source_refs(pipeline, external_ids)` | Validate that `${source.*}` references resolve against declared and/or external source IDs |
| `sources::scan_source_templates(text)` | Find every `${source.<id>}` or `${source.<id>.<path>}` template in a string, with its id, path, and byte offset; the one reference grammar used by pipeline parsing and runtime expansion |
| `sources::push_sigma_text(out, fragment)` | Append Sigma value text so a backslash ending `out` stays literal instead of escaping the first character of `fragment`; template expansion and `value_placeholders` join every piece with it |
| `sources::is_valid_source_id(id)` | Whether an id is declarable: ASCII letters, digits, `_`, and `-` |
| `apply_pipelines(pipelines, rule)` | Apply all pipelines to a rule, in slice order |
| `apply_pipelines_with_state(pipelines, rule)` | Same ordering, and returns the merged `PipelineState` (for backends) |
| `apply_pipelines_with_state_from(pipelines, rule, seed)` / `apply_pipelines_to_correlation_from(pipelines, corr, seed)` | Same over a pre-seeded `PipelineState`; seed keys are kept unless a pipeline sets them |
| `builtin_yaml(name)` | The YAML text of a builtin pipeline, or `None` for an unknown name |
| `lower_document(collection, pipelines, producer, skip_unsupported)` | Merge filters, apply pipelines, and lower the collection into an rsigma IR document (`LowerOutput { document, skipped }`), as `rsigma rule lower` does |
| `merge_pipelines(pipelines)` | Sort a pipeline slice by `priority` in place, lower first. Despite the name it does not combine or apply them; call it before the `apply_*` / `transform_*` functions, which walk the slice as given |
| `transform_rule(pipelines, rule)` | Apply pipelines to a clone and return a `TransformedRule` (rewritten rule + sorted applied ids + merged state); the input rule is untouched. Slice order, like `apply_pipelines`: sort with `merge_pipelines` to match engine behavior |
| `transform_collection(pipelines, collection)` | Per-rule `transform_rule` over a collection's detection rules, in collection order |

`TransformedRule { rule, applied_items, state }` is for callers that need the rewritten Sigma AST rather than an evaluation: deriving which log channels to collect from a `change_logsource`-rewritten `logsource`, reporting the conditions a pipeline injected, or asserting in a test that a mapping applied. Loading rules into an `Engine` keeps only the compiled form, so this is how the rewritten rule is read. It is inspection-only and belongs on the rule-set load path, not the per-event path; when only the rewritten logsource matters, `Engine::rules()` already carries it after loading and costs nothing extra.

### Rule field extraction (`fields` module)

Shared between `rsigma rule fields` and the field-observability surfaces in both `engine eval` and `engine daemon`, so the offline view matches what the engine references at runtime.

| Type / function | Description |
|-----------------|-------------|
| `RuleFieldSet::collect(collection, pipelines, include_filters)` | Walk a `SigmaCollection` (after optional pipeline transformations) and return every field name referenced by detection items, correlation `group-by`/threshold/alias fields, filter detections, and rule-level `fields:` metadata |
| `RuleFieldSet::contains(name)` / `origin(name)` / `iter()` / `names()` / `len()` | Query the resulting set; entries are sorted lexicographically |
| `FieldOrigin { rule_titles, sources }` | Per-field provenance: which rules touched it and from which kind |
| `FieldSource::{Detection, Correlation, Filter, Metadata}` | Tagged source kind, with `as_str()` for stable JSON serialization |

### Field observability (`field_observer` module)

Opt-in counter that records every observed field name and surfaces gap and broken-coverage signals. Consumed by both `engine eval` (one-shot report at end-of-run) and `engine daemon` (live `/api/v1/fields*` endpoints).

| Type / function | Description |
|-----------------|-------------|
| `FieldObserver::new(max_keys)` | Construct an observer with a hard cap on distinct keys (overflow drops are counted, existing keys keep updating) |
| `FieldObserver::observe(event: &impl Event)` | Walk `event.visit_field_keys()` within the default `FieldKeyBudget` and bump per-field counters, counting skipped paths in `oversized_keys` and cut-short events in `truncated_events`; `&self` so callers can share an `Arc` |
| `FieldObserver::snapshot()` | `FieldObservation { entries, events_observed, unique_keys, overflow_dropped, lifetime_events_observed, lifetime_overflow_dropped, max_keys, uptime_seconds }`. Entries sorted by descending count then name. Keys held as `Arc<str>` so the snapshot is refcount-cheap |
| `FieldObservation::coverage(&RuleFieldSet)` | Partition a snapshot into `FieldCoverage { unknown, intersection_count, missing }` against a rule field set in one pass. Both the daemon HTTP handlers and the eval report consume this, so the partition semantics cannot drift |
| `FieldObserver::reset()` | Clear counters; lifetime totals survive so Prometheus counter bridges stay monotonic |

### Rule drafting (`rule_draft` module)

Turns exemplar events into complete draft Sigma detection and temporal correlation rules, verified end-to-end through the real parse/compile/evaluate path. Backs `rsigma rule draft`.

| Type / function | Description |
|-----------------|-------------|
| `draft_rule(exemplars, baseline, &DraftConfig)` | Profile the exemplars, drop volatile fields (timestamps, GUIDs, counters, high-entropy uniques), score by stability times baseline rarity, infer value forms and modifiers (equals, OR list, `endswith`/`startswith`/`contains` with Sigma wildcard escaping), infer the logsource via `SchemaClassifier`, and emit + verify the rule (every exemplar must match; bounded relaxation with a minimum-field floor) |
| `draft_rule_from_values(&ValueDraftSpec)` | Emit and compile one rule from explicit selections (`ValueSelection`: a `selection_*` name, a field, modifiers, and values). Selections are OR-ed with `1 of selection_*`. A blank description, and the author and false-positive lines, use the same TODO placeholders as `draft_rule`. Empty title, no selections, and a bad selection are `EmptyTitle`, `NoSelections`, and `BadSelection`. This function does not parse STIX, and this crate does not depend on `rstix` |
| `DraftConfig` | Tunables: `max_fields`, `min_fields`, `min_prevalence`, `max_value_cardinality`, `min_token_len`, `max_baseline_token_prevalence`, include/exclude fields, title/logsource overrides, `rule_id` (caller-supplied; the core is deterministic and never generates one), `date`, `evaluate_baseline` |
| `DraftReport` | `rule_yaml` (parse- and lint-checked), ranked `fields` (`DraftFieldReport` with score, `Stability` class, chosen modifier, values, baseline prevalence), `exemplar_matched`, `baseline_hits`/`baseline_hit_rate`, warnings |
| `rule_draft::correlation::draft_correlation(groups, negatives, baseline, &CorrelationDraftConfig)` | Validate grouped timed events, infer recurring slots, grouping entity, order, and window, emit named detection documents plus a temporal correlation, and verify every group in an isolated `CorrelationEngine` |
| `CorrelationDraftReport` | Multi-document YAML, correlation type, group-by fields, chosen timespan, observed spans/gaps, per-slot support and selected forms, isolated verification rows, warnings |
| `DraftError` | `NoExemplars`, `NoCandidateFields`, `CannotMatchExemplars` (the floor error: an over-broad draft is refused, not emitted), `ForcedFieldMismatch` (a forced include-field absent from some exemplars is named, never silently dropped), `NoSelections`, `BadSelection`, `EmptyTitle` |

### Rule exemplars (`exemplar` module)

Replays embedded `rsigma.exemplars` through the production `Engine` / `CorrelationEngine` collection-loading APIs. Backs `rsigma rule test` and the MCP `test_exemplars` tool.

| Type / function | Description |
|-----------------|-------------|
| `run_exemplars(collection, pipelines)` | Fresh engine state per exemplar; detection targets isolate to the host rule plus filters; correlations load the full collection and replay `process_event_at` from a fixed base timestamp |
| `ExemplarReport` | Per-exemplar pass/fail plus rules with no exemplars (for `--fail-on-missing`) |
| `ExemplarRunError` | Shape, ambiguous title, missing correlation reference, or compile failure |

### Rule tuning (`rule_tune` module)

Contrasts false-positive events with required true-positive exemplars and emits a standard Sigma filter rule only after closed before/after verification through the real engine.

| Type / function | Description |
|-----------------|-------------|
| `tune_rule(rule, false_positives, true_positives, &TuneConfig)` | Profile FP-stable fields, reject forms that match protected TPs, derive supported clusters when needed, emit a filter targeting the rule id, and verify the result through `Engine::add_collection` |
| `TuneConfig` | Bounds minimum and maximum fields, exact-value cardinality, token length, minimum cluster support, maximum clusters, partial coverage, and caller-supplied metadata |
| `TuneReport` | Paste-ready filter YAML, ranked field rationale, emitted selections, FP coverage, warnings, and before/after verification |
| `TuneError` | Empty corpora, non-firing labels, no candidate fields, no clean separator, or an internal emitted-artifact failure |

## Detection Engine

- **Witness-based candidate index**: every rule is analyzed into witnesses, necessary conditions of which at least one holds on any event the rule can match, drawn from exact values, substring needles, keywords, mandatory regex literals, and field presence. The index inverts that relation over a per-field presence list and exact-value map, one Aho-Corasick automaton per field for substring needles, and one keyword automaton scanned against every string value. Rules with no sound witness, chiefly those whose only required branch is negated, are evaluated against every event. Candidates come back in ascending rule order.
- **Compiled matchers**: optimized matching for all 30 modifier combinations: exact, contains, startswith, endswith, regex, CIDR, numeric comparison, base64 offset (3 alignment variants), windash (one regex with a class of the 5 dash characters at each dash position), field references, placeholder expansion, timestamp part extraction
- **Logsource-aware evaluation**: opt-in `LogSourceExtractor` plus conflict-based pruning (`set_logsource_extractor`) skips rules whose `product`/`service`/`category` (and custom dimensions) conflict with the event's logsource, backed by a product-partitioned rule index; off by default and fail-open. Implement the `ExtractLogSource` trait to read the logsource from your own event type, such as metadata beside the payload; `Engine`, `CorrelationEngine`, and `SchemaRouter` are generic over the extractor and default to `LogSourceExtractor`
- **Schema classification and routing**: `SchemaClassifier` recognizes an event's schema from declarative field predicates (`explain`/`classify_with_ambiguity` for tuning), and `SchemaRouter` routes each event to its schema's pipeline engine, derives the event's logsource from the recognized schema for pruning, and feeds one shared correlation store. When the winning schema ties with a schema implying a different logsource, the router drops the schema-derived logsource for that event and counts it in `logsource_ambiguous_total`. `set_bloom_prefilter`, `set_bloom_max_bytes`, and `set_cross_rule_ac` apply the substring prefilters to every per-schema engine
- **Condition tree evaluation**: short-circuit boolean logic, selector patterns with quantifiers (`1 of selection_*`, `all of them`)
- **Filter application**: each filter rule is compiled once and shared by the rules it targets; a rule fires only when every attached filter's condition holds, and a filter shared by several rules is evaluated once per event

### Compilation Pipeline

1. **Rule compilation** (`compile_rule`): For each named detection, call `compile_detection`. Reads `rsigma.include_event` from `custom_attributes`.
2. **Detection compilation** (`compile_detection`):
   - `AllOf` → compile each item, reject empty.
   - `AnyOf` → recursively compile each sub-detection, reject empty.
   - `Keywords` → compile each value as case-insensitive contains, combine with `AnyOf`. A number matches its decimal text.
   - A field-less item such as `'|all': [a, b]` matches like a keyword: a value without a string operator is a substring, `|all` requires each value somewhere in the event, and `|neq` holds when no value matches. Inside an array body it matches the member itself. The [keywords and conditions reference](https://rsigma.io/reference/conditions/) describes the semantics.
3. **Value compilation** (`compile_value`): `|neq` wraps the combined item in `Not`, so `Field|neq: [a, b]` matches when the field is neither `a` nor `b`, including when it is missing or null. The other modifiers are handled in this order: `|expand` → timestamp part → `|fieldref` → `|re` → `|cidr` → numeric comparison → string modifiers. Encoding modifiers transform the value in a fixed order: `|windash` variants first, then `|wide`/`|utf16le`, `|utf16be`, or `|utf16`, then `|base64` or `|base64offset`, then the string match. `|fieldref` may be followed by one of `|contains`, `|startswith`, or `|endswith`; that modifier must come after `|fieldref`. An empty value list (`Field: []`) compiles to a null check. The [value modifiers reference](https://rsigma.io/reference/modifiers/) describes the matching semantics.

### Compiled Matcher Types

| Matcher | Modifier | Notes |
|---------|----------|-------|
| `Exact` | (default) | Case-insensitive by default; `\|cased` makes it sensitive |
| `Contains` | `\|contains` | Substring match |
| `StartsWith` | `\|startswith` | Prefix match |
| `EndsWith` | `\|endswith` | Suffix match |
| `Regex` | `\|re` | `\|i` adds `(?i)`, `\|m` adds multiline, `\|s` adds dotall |
| `Cidr` | `\|cidr` | IP network matching via `IpNet` |
| `NumericEq/Gt/Gte/Lt/Lte` | `\|gt`, `\|gte`, etc. | Holds a `NumericLiteral`: integer literals compare exactly, including above 2^53; float literals compare as f64 |
| `Exists` | `\|exists` | Field presence; a field set to null is present. Accepts `true`/`yes`/`false`/`no` as values |
| `FieldRef` | `\|fieldref` | Compares any value of the field against any value of the other field: each side's strings, numbers, and booleans at any array depth, as text (nulls and objects are skipped; a side with none never matches). Optional `\|contains`, `\|startswith`, or `\|endswith` after `\|fieldref`. Case-insensitive unless `\|cased`. |
| `Null` | - | Matches null or missing values |
| `BoolEq` | - | Boolean equality |
| `Expand` | `\|expand` | Placeholders left unresolved by the pipeline, filled from event fields at match time with the same value rules as `FieldRef` (an array field tries every value and every combination across placeholders); a placeholder whose field is missing, null, or an object never matches; honors `\|contains`, `\|startswith`, and `\|endswith`, and searches every event value without a field name |
| `TimestampPart` | `\|minute`, `\|hour`, `\|day`, `\|week`, `\|month`, `\|year` | Extract timestamp component, match inner value |
| `Not` | `\|neq` | Wraps inner matcher with negation; matches a missing field unless the inner matcher does |
| `AnyOf` / `AllOf` | - | Multiple values combined (OR / AND with `\|all`) |

### Value Coercion

- **Arrays**: string matchers use OR semantics (`any element matches`).
- **Numbers**: coerced to string for string matchers. An integer prints its digits and any other number its shortest decimal form (`1.0` is `1`). `-0.0` reads as `0`, and `event::parse_json` reads an exponent-form integer above 2^53 (`9.007199254740993e15`) as the exact `i64`, as PostgreSQL `jsonb` stores it.
- **Booleans**: a boolean rule value matches the event booleans, the strings `"true"`, `"1"`, `"yes"` (for true) and `"false"`, `"0"`, `"no"` (for false), and the numbers `1` and `0`.

### Filter Rule Behavior

- Filters match `filter.rules` references by rule `id` or `name`. Matching by title remains as a deprecated compatibility fallback.
- Selector patterns in filter conditions, including `1 of selection_*` and `all of them`, are scoped to the filter's own detection items after injection. As in a detection rule, `them` and patterns that do not start with `_` skip the filter's `_`-prefixed items.
- If the filter has a `logsource`, each of `category`, `product`, and `service` that it specifies must match the target rule (case-insensitively); omitted fields act as wildcards, and custom logsource keys are not compared.
- Empty `filter.rules` applies the filter to all rules.
- Filter detections are named `__filter_{counter}_v_{name}`, or `__filter_{counter}_h_{name}` for `_`-prefixed names (the counter prevents key collisions when multiple filters share detection names); the rule fires when `original AND filter condition` holds, so suppression filters must write the negation explicitly.
- A rule takes at most `MAX_FILTERS_PER_RULE` (64) filters; loading a 65th fails with `EvalError::TooManyFilters` naming the rule and the filter. The `|windash` limit of 16,384 variants counts the rule's items and its filters' together.
- A filter whose condition the runtime placeholder budget leaves undecided does not exclude the detection, which carries `evaluation: undecided_budget`.

### Selector Pattern Matching

- `*`: matches any detection name.
- `selection_*`: prefix match.
- `*_filter`: suffix match.
- `exact`: exact match.
- `them`: matches all names except those starting with `_`.
- A pattern that does not start with `_` also skips names starting with `_`.
- A selector that matches no name is a compile error.

## Event Model

The `Event` wrapper provides flexible field access over `serde_json::Value`:

- **Flat-key precedence**: `"actor.user.name"` as a literal top-level key takes priority over nested traversal.
- **Dot-notation**: if no flat key matches and the path contains `.`, split and traverse nested objects.
- **Array traversal**: arrays are searched with OR semantics (first matching element wins).
- **Keyword detection**: `matches_keyword` searches all string values across all fields recursively, and numbers as their JSON text.
- **Field enumeration**: `visit_field_keys(budget, visit)` walks the leaf field paths in dot-notation (e.g. `actor.id`; intermediate object names are not emitted) in one reused buffer, within a `FieldKeyBudget` (default 4,096 paths, 512 bytes per path, 256 KiB in total), and returns a `FieldKeyOverflow` describing what it skipped, so a hostile event cannot make the walk cost key length times leaf count. `field_keys()` collects it with the default budget, and `has_any_field()` stops at the first leaf without building paths. Used by the daemon's opt-in field and schema observers; not on the detection hot path. The default impls walk `to_json()`; `JsonEvent` overrides them to walk its value directly.
- **Max nesting depth**: recursive traversal stops at depth **64** (`MAX_NESTING_DEPTH`).
- **Unwrapping**: `JsonEvent::into_value` returns the wrapped `serde_json::Value`, cloning only when the event borrows it.
- **Event ids**: `Event::event_id()` supplies the id that refs-mode correlations record in `event_refs`. The default reads `id`, `_id`, `event_id`, `EventRecordID`, or a literal `event.id` key, and `JsonEvent` reads them without serializing the event. A host overrides it to report its own handles.

## Correlation Engine

Stateful processing with sliding time windows, group-by aggregation, and all 8 correlation types.

### CorrelationConfig

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `timestamp_fields` | `Vec<String>` | `["@timestamp", "timestamp", "syslog.timestamp", "EventTime", "TimeCreated", "eventTime"]` | Field names to try for timestamp extraction, in priority order |
| `timestamp_fallback` | `TimestampFallback` | `WallClock` | `WallClock` (use `Utc::now()`) or `Skip` (skip event from correlation) |
| `max_state_entries` | `usize` | `100,000` | Hard cap across all correlations and group keys. Absence groups with a pending obligation or an armed deadman do not count; `max_absence_entries` bounds them |
| `max_group_entries` | `Option<usize>` | `None` | Cap on retained entries within a single group's window state. `None` applies `DEFAULT_MAX_GROUP_ENTRIES` (10,000), raised to one more than the largest threshold of an `event_count` or `value_count` condition. Oldest entries dropped on overflow (session windows keep their span anchor). A `value_count` entry is a distinct value; dropped in-window entries are drained by `take_window_truncations` |
| `max_absence_entries` | `usize` | `100,000` | Cap on absence groups with a pending obligation or an armed deadman. At the cap a newcomer replaces only a pending group that fires later, and is otherwise refused. `CorrelationConfig::validate` rejects a value larger than `max_state_entries` |
| `max_future_skew` | `u64` | `300` | Seconds an event timestamp may be ahead of the wall clock. An event further ahead is skipped for correlation and counted in `future_skipped()`; a smaller lead is clamped to the wall clock. Restored state gets the same bound |
| `suppress` | `Option<u64>` | `None` | Default suppression window in seconds |
| `action_on_match` | `CorrelationAction` | `Alert` | `Alert` (keep state) or `Reset` (clear window state) |
| `emit_detections` | `bool` | `false` | Whether to emit matches for correlation-only rules, including correlations referenced by another correlation |
| `correlation_event_mode` | `CorrelationEventMode` | `None` | `None`, `Full` (deflate-compressed), or `Refs` (timestamp + ID) |
| `max_correlation_events` | `usize` | `10` | Max events stored per `(correlation, group_key)` window |
| `absence_max_lag` | `u64` | `0` | Seconds a due absence deadline may be held while its negated source lags behind the tenant clock. `0` fires without waiting. Overridden per correlation by `rsigma.absence_max_lag` |
| `absence_retract` | `Option<u64>` | `None` | Seconds after its deadline that a late negated hit can retract a fired absence alert. `None` never retracts. Overridden per correlation by `rsigma.absence_retract` |
| `reorder_window` | `u64` | `0` | Seconds of event-time reordering for correlation input: events are held until the tenant watermark passes them, while detections are emitted at once. `0` applies input as it arrives |
| `max_reorder_events` | `usize` | `100,000` | Cap on events held for reordering across every tenant. At the cap the incoming event's tenant releases its oldest held event early and moves its watermark to it, or applies the event at once when it holds none |
| `clamp_future_timestamps` | `bool` | `true` | Bound event timestamps by the wall clock. `false` keeps every caller timestamp as given (no `max_future_skew` skip or clamp, here or on restored state), for hosts with their own clock |

`CorrelationConfig` implements `Serialize` and `Deserialize` with `#[serde(default, deny_unknown_fields)]`, so it can be read from a mapping that names only the keys it changes.

### Core Features

- **Group-by partitioning**: composite keys with field aliasing across referenced rules
- **Correlation chaining**: correlation results propagate to higher-level correlations and those parent firings are emitted (max depth: **10**, `MAX_CHAIN_DEPTH`). A correlation referenced by another correlation follows the generate flag below, so by default only the top of a chain is output. A child passes on only its group key: a value-aggregating parent reads its `field` from it, and `add_collection` rejects a parent that needs a group-by or condition field the child does not group by
- **Empty windows**: a window nothing has contributed a value to never fires, so an upper-bound condition such as `lt: 3` does not fire on events that lack the condition field
- **Temporal counting**: `temporal` and `temporal_ordered` thresholds count distinct referenced rules, so a rule listed twice in `rules` counts once
- **Extended temporal conditions**: boolean expressions over rule references (e.g. `rule_a and rule_b and not rule_c`)
- **Absence correlations**: a negated rule reference means the correlation fires at a deadline when that rule did not match; a condition with only one negated rule is a deadman alert. The engine keeps a per-tenant event-time clock, fires pending obligations from it or from `finalize()`, and reports an `AbsenceDetail` on the result. Pending obligations and armed deadmen keep their deadlines through `export_state` and `import_state`, and `WindowState::next_fire_at` gives a group's earliest one. See `WindowState::Absence`, `Obligation`, `Deadman`, and `AbsenceCounters`
- **Late events**: the engine keeps a clock per log source (`SourceKey`, `LogSourceKey`) and can hold a due deadline while a negated source lags (`absence_max_lag`). Within `absence_retract`, a late negated hit retracts a fired alert with a result whose `AbsenceDetail::status` is `AbsenceStatus::Retracted` and that repeats the alert's rule, group key, `window_start`, and `deadline`; `FiredRecord` and `CancelledRecord` keep what a retraction needs, including obligations a retracted chained child had cancelled. With `reorder_window`, correlation input is applied in event-time order up to the watermark
- **Maintenance windows**: a `MaintenanceWindow` names correlation rules, exact group-key pairs, or both, for a time span or a recurring `MaintenanceSchedule` (cron and IANA time zone, behind the `maintenance-schedules` feature). It drops absence obligations it overlaps, re-arms deadmen past it, and suppresses other correlation alerts it covers, counted in `AbsenceCounters` and `CorrelationCounters`. API windows (`MaintenanceOrigin::Api`) persist in version 4 snapshots, which also carry source clocks and reorder state
- **Numeric aggregation**: `value_sum`, `value_avg`, `value_percentile`, and `value_median` skip NaN and infinity (`EventValue::as_f64` returns only finite numbers), and a snapshot entry whose value is `null` is dropped on import while the rest of the snapshot restores
- **Cycle detection**: DFS-based validation of the correlation reference graph at load time

### Alert Management

- **Suppression**: per-correlation or global suppression windows to prevent alert floods. After a `(correlation, group_key)` fires, suppress re-alerts for the configured duration
- **Action-on-fire**: `Alert` (keep state, re-fire on next match) or `Reset` (clear window state, require fresh threshold)
- **Generate flag**: output of referenced detections and referenced correlations is suppressed by default; top-level `generate: true` on a correlation emits its referenced rules, and `emit_detections: true` emits every detection and correlation match

### Event Inclusion

- **Full mode**: contributing events stored as individually deflate-compressed blobs (compression level 1, 3-5x memory savings on typical JSON)
- **Refs mode**: lightweight references (timestamp + optional event ID) at ~40 bytes per event
- **Event ID extraction** (Refs mode): tries fields in order: `id`, `_id`, `event_id`, `EventRecordID`, `event.id`
- **Configurable cap**: `max_correlation_events` bounds memory per window
- **Zero cost when disabled**: buffers are not allocated unless mode is `Full` or `Refs`
- **Per-correlation override**: set `rsigma.correlation_event_mode` via `custom_attributes` in YAML
- **Chained correlations**: a parent in `Full` or `Refs` mode carries the events its child correlations retained when they fired and fed it. Each event appears once, oldest first, capped and windowed by the parent's own settings
- **Retention down the chain**: a parent's mode and cap make its children buffer events even when their own mode is `None`; the children's own results stay without events
- **Event sources**: every result with `events` or `event_refs` also carries `event_sources`, one `EventSource` per event naming the referenced `rule` it matched and, for a chained parent, the child correlation it came `via`

### Memory Management

- **Max state entries**: configurable hard cap (default: 100,000) across all correlations and group keys
- **Time-based eviction**: entries outside their correlation window are evicted automatically
- **Hard-cap eviction**: when over the limit, entries are evicted until 90% of the cap is reached (the stalest 10% are dropped in bulk to avoid evicting on every event)
- **Stale alert cleanup**: expired suppression entries are garbage-collected

### Timestamp Extraction

- **Field priority list**: configurable ordered list of fields to try (default: `@timestamp`, `timestamp`, `syslog.timestamp`, `EventTime`, `TimeCreated`, `eventTime`)
- **Format support**: RFC 3339, `%Y-%m-%dT%H:%M:%S` and `%Y-%m-%d %H:%M:%S` with an optional fractional second (read as UTC), epoch seconds, epoch milliseconds (auto-detected if value > 10^12). The time-part modifiers (`|hour`, `|day`, and the others) accept the same formats. For correlation, a value before 1970, a non-finite number, or a date past the representable range does not count as a timestamp, so the next timestamp field and then `timestamp_fallback` apply.
- **Fallback policy**: `WallClock` (use `Utc::now()`, good for real-time streaming) or `Skip` (skip event from correlation, recommended for batch/replay)

### Value Percentile

`value_percentile` uses linear interpolation (C=1 method). The `percentile` field on the condition (0-100, clamped) selects *which* percentile to compute from the window's values; the predicate threshold (`gte`, `lte`, etc.) is then compared against that computed value. For example, `percentile: 95` with `lte: 100` fires when the 95th-percentile latency in the window is at most 100ms. An empty window has no percentile and the condition is not evaluated.

`value_median` is the 50th percentile under the same semantics. As with `value_percentile`, an empty window returns no value rather than `0.0`, so predicates like `lte: 0` cannot fire spuriously.

`value_sum`, `value_avg`, `value_percentile`, and `value_median` operate on a single numeric field. Declaring multiple fields under `condition.field` for these correlation types is rejected at compile time, since the Sigma specification does not define how to combine several numeric fields under one of these aggregations. `value_count` supports a list of fields and counts distinct tuples.

## Output Types

`EvaluationResult` is the single output type produced by both detection and correlation. It composes a `RuleHeader` (shared rule metadata) and a `ResultBody` (kind-specific payload), both serialized into one flat JSON object via `#[serde(flatten)]`. Downstream consumers distinguish detection from correlation by presence of `correlation_type` (correlation-only) or `matched_fields` (detection-only). `ProcessResult` is an alias for `Vec<EvaluationResult>`.

### EvaluationResult

| Field | Type | Description |
|-------|------|-------------|
| `header` | `RuleHeader` | Shared rule metadata, flattened on serialize |
| `body` | `ResultBody` | `Detection(DetectionBody)` or `Correlation(CorrelationBody)`, flattened on serialize |
| `enrichment_status` | `BTreeMap<String, &'static str>` | Enrichers that were not called, by enricher id, each `skipped` (circuit breaker open) or `shed` (no capacity in time); skipped when empty |
| `identity_digest` | `Option<[u8; 32]>` | SHA-256 of the header and body, event included, taken once enrichment has finished and before the event is stripped, when `enrichment_status` is not empty; never serialized |

Accessors: `is_detection()` / `is_correlation()`, `as_detection() -> Option<&DetectionBody>`, `as_correlation() -> Option<&CorrelationBody>` (plus mutable variants).

### RuleHeader

| Field | Type | Description |
|-------|------|-------------|
| `rule_title` | `String` | Rule title |
| `rule_id` | `Option<String>` | Rule UUID |
| `level` | `Option<Level>` | Severity level |
| `tags` | `Vec<String>` | Tags |
| `custom_attributes` | `Arc<HashMap<String, Value>>` | Custom attributes from the rule; skipped when empty |
| `enrichments` | `Option<Map<String, Value>>` | Optional enrichment map; skipped when `None` |

### DetectionBody

| Field | Type | Description |
|-------|------|-------------|
| `matched_selections` | `Vec<String>` | Matched detection names that decide the condition, each once (`(a and b) or c` firing on `c` reports only `c`) |
| `matched_fields` | `Vec<FieldMatch>` | Field/value pairs that contributed to the match. Array object-scope matches record binding members with indexed paths (`connections[0].protocol`), capped at 32 members; `[none]` and vacuous `[all_or_empty]` keep the container. |
| `event` | `Option<Value>` | Full event JSON when `include_event` is enabled |
| `evaluation` | `Option<Evaluation>` | `undecided_budget` when the runtime placeholder budget left the rule's condition, or a filter's, undecided and the rule fired anyway; skipped when `None` |

### CorrelationBody

| Field | Type | Description |
|-------|------|-------------|
| `correlation_type` | `CorrelationType` | e.g. `event_count`, `temporal` |
| `group_key` | `Vec<(String, String)>` | Group-by field/value pairs |
| `aggregated_value` | `f64` | Computed aggregate (count, sum, avg, percentile, median) |
| `timespan_secs` | `u64` | Correlation window duration |
| `events` | `Option<Vec<Value>>` | Contributing events (Full mode) |
| `event_refs` | `Option<Vec<EventRef>>` | Event references (Refs mode) |
| `absence` | `Option<AbsenceDetail>` | On an absence result: the negated rules that did not match (`missing`), `window_start`, `deadline`, and an optional `status` (`retracted`, `stalled`, or `resumed`) that is left out on a fired alert |

### FieldMatch

| Field | Type | Description |
|-------|------|-------------|
| `field` | `String` | Field name that matched (`"keyword"` for keyword matches) |
| `value` | `serde_json::Value` | Event value that triggered the match (`null` for absence matches) |
| `selection` | `Option<String>` | Originating selection; populated above `MatchDetailLevel::Off` |
| `matcher` | `Option<MatcherKind>` | Matcher kind that fired (e.g. `contains`, `regex`, `one_of`) |
| `pattern` | `Option<String>` | Pattern the matcher tested against; `Full` level only, truncated |
| `case_sensitive` | `Option<bool>` | Whether matching was case-sensitive, when meaningful |
| `negated` | `bool` | `true` when the matcher was negated; omitted otherwise |

The last five fields are populated by [`Engine::set_match_detail`]. The default
`MatchDetailLevel::Off` records only `{field, value}` and skips the rest on
serialization, so the wire shape is unchanged unless detail is enabled.
`Summary` adds the descriptor fields and reports keyword and absence matches
that `Off` omits; `Full` additionally records `pattern`.

### EventRef

| Field | Type |
|-------|------|
| `timestamp` | `i64` |
| `id` | `Option<String>` |

### ProcessResultExt

Extension trait on `[EvaluationResult]` that exposes by-kind views without forcing pattern matching:

| Method | Returns |
|--------|---------|
| `detections()` | `impl Iterator<Item = &EvaluationResult>` filtering to Detection-bodied results |
| `correlations()` | `impl Iterator<Item = &EvaluationResult>` filtering to Correlation-bodied results |
| `detection_count()` | `usize` |
| `correlation_count()` | `usize` |

Bring `rsigma_eval::ProcessResultExt` into scope to use these methods.

## Processing Pipelines

pySigma-compatible pipeline system for field mapping, logsource transformation, and backend-specific configuration. Supports multi-pipeline chaining with priority ordering.

Builtin pipelines: `ecs_windows`, `ecs_linux`, `fibratus_windows`, and `sysmon` (resolve with `-p <name>`). Shipped path-only YAML also lives under [`pipelines/`](pipelines/): [`gcp_audit.yml`](pipelines/gcp_audit.yml) (strip `data.` for GCP audit rules), [`cim_events.yml`](pipelines/cim_events.yml) (Splunk CIM portable categories), [`ocsf_events.yml`](pipelines/ocsf_events.yml) (OCSF live JSON for eval; not sink `?format=ocsf` or convert pipelines), [`falcon_windows.yml`](pipelines/falcon_windows.yml) (CrowdStrike Falcon Windows sensor JSON), [`udm_events.yml`](pipelines/udm_events.yml) (Google SecOps UDM nested JSON). See [Canonicalizing Pipelines](https://rsigma.io/reference/canonicalizing-pipelines/) and [Builtin Pipelines](https://rsigma.io/reference/builtin-pipelines/) for field maps.

### Pipeline Chaining

- **Priority**: `Pipeline.priority` (default `0`); lower runs first.
- **Sorting**: pipelines are sorted by `priority` on add.
- **State isolation**: each pipeline gets its own `PipelineState`; state is not shared across pipelines. Use `apply_pipelines_with_state()` to collect merged state for backends.

### When Modifiers Apply

`Pipeline.apply_modifiers` (`apply_modifiers:` in YAML) controls what value transformations see. The default, `ApplyModifiers::Last`, keeps modifiers on the detection item until the rule compiles, so `replace_string` on `F|contains: foo` sees `foo`. `ApplyModifiers::First` (`apply_modifiers: first`) rewrites the values before the pipeline's transformations run, as pySigma does when it parses a rule: `contains`, `startswith`, and `endswith` become `*` wildcards, and the encoding modifiers encode the value. Items without a field, and items with other modifiers such as `re`, `cidr`, or `fieldref`, are left as they are. See [When modifiers apply](https://rsigma.io/guide/processing-pipelines/#when-modifiers-apply).

### Transformation Item Fields

Each transformation item in a pipeline can have:

| Field | Description |
|-------|-------------|
| `id` | Identifier for `processing_item_applied` conditions |
| `rule_conditions` | Rule conditions as a list or identifier-keyed mapping |
| `rule_cond_op` / `rule_cond_not` / `rule_cond_expr` | Link with `and`/`or`, negate the result, or evaluate an identifier expression; `rule_cond_expression` is an alias |
| `detection_item_conditions` | Conditions on individual detection items |
| `detection_item_cond_op` / `detection_item_cond_not` / `detection_item_cond_expr` | Detection-item condition linking, negation, and expressions |
| `field_name_conditions` | Conditions on field names |
| `field_name_cond_op` / `field_name_cond_not` / `field_name_cond_expr` | Field-name condition linking, negation, and expressions |

List conditions have one-based identifiers (`1`, `2`, ...). Condition expressions require every identifier to be defined and referenced. An expression and the corresponding `_cond_op` cannot be used together. Unknown transformation-item keys are rejected.

Condition semantics follow pySigma:

- `match_string` and field-name regexes match from the start of the text, like Python's `re.match`. `match_string` sees a value as pySigma renders it after modifiers: `contains`, `startswith`, and `endswith` add their `*` wildcards and literal `*` and `?` are escaped. Field references, regular expressions, CIDR values, numbers, comparisons, and encoded values never match; `negate` inverts each value's result before `cond` combines them.
- Field-name conditions select a detection item when its field name or the target of one of its field references matches, and the negation applies to that combined result.
- `processing_item_applied` at field-name scope is true for a `fields` entry or field reference target that the transformation with that `id` renamed, and the mark follows later renames. At detection-item scope it is true for a detection item that the transformation changed, and an item keeps the marks of the item it replaced.
- `processing_state` `eq` and `ne` compare numbers by value, so `1` equals `1.0`.

### Transformations (27 types)

| Type | Fields | Description |
|------|--------|-------------|
| `field_name_mapping` | `mapping: {k: v \| [v1, v2, ...]}` | Rename fields, `fieldref` targets, and the rule's `fields` list via a mapping dict; list values expand the matched detection item into an OR over the alternatives (one-to-many, pySigma-compatible) |
| `field_name_prefix_mapping` | `mapping: {prefix: replacement}` | Rename fields matching a prefix |
| `field_name_prefix` | `prefix` | Add a prefix to all field names |
| `field_name_suffix` | `suffix` | Add a suffix to all field names |
| `field_name_transform` | `transform_func`, `mapping`, `apply_keyword` (only `false`) | Case transformation (see below) |
| `drop_detection_item` | none | Remove matching detection items |
| `add_condition` | `conditions: {k: v \| [v1, v2, ...]}`, `negated` (default: `false`), `name`, `template` (default: `false`) | Inject additional detection conditions; list values are OR-linked, and keys take modifiers like rule detection keys (`IpAddress\|cidr`). `name` names the added detection and must not collide with an existing one; `template: true` substitutes `$category`, `$product`, and `$service` in string values |
| `change_logsource` | `category`, `product`, `service` | Modify logsource fields |
| `replace_string` | `regex`, `replacement`, `skip_special` (default: `false`), `interpret_special` (default: `false`) | Regex-based string replacement (`skip_special` preserves wildcards; `interpret_special` parses wildcards in the replaced text) |
| `map_string` | `mapping: {k: v \| [v1, v2]}` | Map string values to replacements (supports one-to-many) |
| `map_cidr` | `mapping: {network: network \| [networks]}` | Replace or expand networks in `cidr` items, matched as networks; one-to-many, without duplicating listed networks; a one-to-many entry on a `cidr\|all` item is an error |
| `set_value` | `value`, `force_type` (`str`/`num`) | Replace detection item values |
| `convert_type` | `target_type` (`str`/`num`/`int`/`float`/`bool`, default: `str`) | Convert values between types; `num` parses an integer or float as pySigma does. A value that can't be converted is an error, and `re`, `cidr`, `fieldref`, and `exists` values are left as they are |
| `value_placeholders` | `allow_unresolved` (default: `false`), `include`/`exclude` | Expand `%placeholder%` in `\|expand` values; multi-value variables produce a Cartesian product and unresolved variables fail unless runtime substitution is explicitly allowed |
| `wildcard_placeholders` | `include`/`exclude` | Replace handled placeholders with wildcards in `\|expand` values |
| `query_expression_placeholders` | `expression` (default: `""`) | Backend query placeholders (no-op in eval); `mapping`, `include`, and `exclude` are rejected |
| `set_state` | `key`, `val` (`value` alias) | Store typed key-value pairs in pipeline state |
| `rule_failure` | `message` (default: `"rule failure"`) | Raise an error for matching rules |
| `detection_item_failure` | `message` (default: `"detection item failure"`) | Raise an error for matching detection items |
| `hashes_fields` | `valid_hash_algos` (required), `field_prefix` (default: `""`), `drop_algo_prefix` (default: `false`), `field_to_parse` (default: `[Hashes, Hash]`) | Replace hash items with an OR over per-algorithm fields; values are `ALGO=hash`, `ALGO\|hash`, or a bare hash whose algorithm comes from its length. `neq`, `all`, and `cased` carry over to the new items, so a negated item excludes every listed hash |
| `add_field` | `field` | Add a new detection item with a fixed value |
| `remove_field` | `field` | Remove a field from detection items |
| `set_field` | `fields: [...]` | Rename the field of a detection item |
| `set_custom_attribute` | `attribute`, `value` | Set key-value attributes on rules |
| `case_transformation` | `case_type` / `case` (`lower`/`upper`/`snake_case`) | Transform case of field values |
| `nest` | `items` or `transformations` | Apply a group of transformations conditionally |
| `regex` | `method` (`ignore_case_brackets`/`ignore_case_flag`; `plain` is rejected) | Regex transformation (no-op in eval, where string matching is already case-insensitive) |

**Aliases**: `case` is accepted as an alias for `case_transformation`.

`replace_string`, `map_string`, and `case_transformation` leave the values of `re`, `cidr`, and `fieldref` items unchanged, as pySigma does. Use `map_cidr` to rewrite the networks in `cidr` items.

#### `field_name_transform` Functions

| Value | Behavior |
|-------|----------|
| `lower` / `lowercase` | `to_lowercase` |
| `upper` / `uppercase` | `to_uppercase` |
| `title` | Capitalize each word, join with `_` (e.g. `hello_world` → `Hello_World`) |
| `snake_case` | camelCase → snake_case |

### Conditions (3 levels)

#### Rule Conditions

| Type | Fields |
|------|--------|
| `logsource` | `category`, `product`, `service` |
| `contains_detection_item` | `field`, `value` (optional) |
| `processing_item_applied` | `processing_item_id` |
| `processing_state` | `key`, `val`, `op` (`eq`/`ne`/`gte`/`gt`/`lte`/`lt`) |
| `is_sigma_rule` | none |
| `is_sigma_correlation_rule` | none |
| `rule_attribute` | `attribute` (`level`/`status`/`author`/`title`/`id`/`date`/`description`), `value` |
| `tag` | `tag` |

#### Detection Item Conditions

| Type | Fields |
|------|--------|
| `match_string` | `pattern` (default: `".*"`), `negate` (default: `false`), `cond` (`any`/`all`, default: `any`) |
| `is_null` | `negate`, `cond` (`any`/`all`, default: `any`) |
| `processing_item_applied` | `processing_item_id` |
| `processing_state` | `key`, `val`, `op` (`eq`/`ne`/`gte`/`gt`/`lte`/`lt`) |

#### Field Name Conditions

| Type | Fields |
|------|--------|
| `include_fields` | `fields`, `mode` (`plain` or `re`, default: `plain`; `match_type` is an alias) |
| `exclude_fields` | `fields`, `mode` |
| `processing_item_applied` | `processing_item_id` |
| `processing_state` | `key`, `val`, `op` (`eq`/`ne`/`gte`/`gt`/`lte`/`lt`) |

### Finalizers (3 types)

| Type | Fields | Defaults |
|------|--------|----------|
| `concat` | `separator`, `prefix`, `suffix` | `" "`, `""`, `""` |
| `json` | `indent` | none |
| `template` | `template` | `""` |

Finalizers are stored in the pipeline and not executed in eval mode. Each finalizer has an `apply()` method used by `rsigma-convert` backends to transform a `Vec<String>` of queries into a single output string.

## Custom Attributes (`rsigma.*`)

Pipeline transformations can configure engine behavior via `SetCustomAttribute`, following the same pattern as pySigma backends (e.g. [pySigma-backend-loki](https://github.com/grafana/pySigma-backend-loki)):

| Attribute | Effect | CLI equivalent | Scope |
|-----------|--------|----------------|-------|
| `rsigma.timestamp_field` | Prepends a field name to the timestamp extraction priority list | `--timestamp-field` | Engine |
| `rsigma.suppress` | Sets the suppression window (e.g. `5m`) | `--suppress` | Engine + per-correlation |
| `rsigma.action` | Sets the post-fire action (`alert` or `reset`) | `--action` | Engine + per-correlation |
| `rsigma.include_event` | Embeds the full event JSON in detection output | `--include-event` | Per-rule |
| `rsigma.correlation_event_mode` | Sets event inclusion mode (`full` or `refs`) | `--correlation-event-mode` | Per-correlation |
| `rsigma.max_correlation_events` | Caps stored events per correlation window (integer) | `--max-correlation-events` | Per-correlation |
| `rsigma.max_group_entries` | Caps retained entries within a single group's window state (integer, quoted) | `--max-group-entries` | Per-correlation |
| `rsigma.absence_max_lag` | How long an absence deadline may be held while its negated source lags (e.g. `10m`) | `--absence-max-lag` | Engine + per-correlation |
| `rsigma.absence_retract` | How long after its deadline a fired absence alert can be retracted by a late negated hit (e.g. `1h`) | `--absence-retract` | Engine + per-correlation |

CLI flags and the library API always take precedence over pipeline attributes. Engine-level attributes (`timestamp_field`, `suppress`, `action`) are only applied when the CLI did not already set the corresponding flag. Per-correlation attributes override engine defaults for individual correlation rules.

```yaml
# Example pipeline with custom attributes
transformations:
  - type: set_custom_attribute
    attribute: rsigma.timestamp_field
    value: time
  - type: set_custom_attribute
    attribute: rsigma.suppress
    value: 5m
```

## Bloom Pre-Filter (Opt-In)

The engine can build a per-field bloom filter at rule-load time over every positive substring needle (`Contains` / `StartsWith` / `EndsWith` / `AhoCorasickSet`). When enabled, `Engine::evaluate` short-circuits any positive substring detection item whose field value cannot possibly contain a needle trigram, skipping the matcher entirely.

**Off by default.** The per-event probe (trigram extraction and hashing) costs ~1 µs on a typical CommandLine field. On rule sets where most events overlap with at least one needle, the probe is pure overhead. The bloom only pays off on substring-heavy rule sets paired with mostly-non-matching events (e.g. high-volume telemetry against an active threat-intel ruleset).

```rust
let mut engine = Engine::new();
engine.set_bloom_prefilter(true);
// Optional: tighten or relax the 1 MB default budget.
engine.set_bloom_max_bytes(2 * 1024 * 1024);
engine.add_collection(&collection)?;
```

CLI equivalents on `rsigma engine eval` and `rsigma engine daemon`:

```
--bloom-prefilter              # enable
--bloom-max-bytes <BYTES>      # override 1 MB default
```

A field the filter cannot cover soundly (a needle shorter than three bytes, a non-ASCII `|cased` needle, or a field evicted by the memory budget) is left unfiltered, and rules added one at a time with `add_rule` keep it unfiltered until the next full rebuild.

Always benchmark against representative events before flipping it on; the `eval_bloom_rejection` Criterion group in `crates/rsigma-eval/benches/eval.rs` reports throughput with both default-off and bloom-on engines so you can size the win on your corpus.

## Cross-Rule Aho-Corasick Index (Opt-In, Feature-Gated)

For deployments with very large rule sets (> ~5K rules) and many shared substring patterns (threat-intel feeds, IOC packs), the engine can build a single per-field [`DoubleArrayAhoCorasick`](https://crates.io/crates/daachorse) automaton over every rule's positive substring needles. At eval time, the engine scans each indexed field once with the per-field automaton and drops AC-prunable rules from the candidate set when none of their patterns hit the event.

A rule is AC-prunable when:

- It has at least one positive substring detection item, AND
- Every detection consists exclusively of positive substring matchers (`Contains` / `StartsWith` / `EndsWith` / `AhoCorasickSet`, possibly nested under `AnyOf`/`AllOf`/`CaseInsensitiveGroup`) with non-empty needles, AND
- No condition expression contains `Not`, AND
- Every field its needles sit on got an automaton in the last build.

These rules can be safely pruned because their firing requires at least one substring to match. Rules with `Exact`, `Regex`, `Numeric`, `Cidr`, etc. matchers, or with `not` selectors in their conditions, are kept in the candidate set unfiltered.

**Off by default.** For smaller rule sets the per-rule [`AhoCorasickSet`] matcher is already optimal; the cross-rule index only adds build time and lookup overhead. Pattern count per field is capped at 100K: a field above the cap (or whose automaton fails to build) gets no automaton, rules with a needle on it are kept unfiltered, the build logs a warning, and `cross_rule_ac_unindexed_fields()` reports the count. Build time scales linearly with total pattern count.

Enable via the `daachorse-index` Cargo feature:

```toml
rsigma-eval = { version = "0.10", features = ["daachorse-index"] }
```

```rust
let mut engine = Engine::new();
engine.set_cross_rule_ac(true);
engine.add_collection(&collection)?;
```

CLI equivalents on `rsigma engine eval` and `rsigma engine daemon` (when the CLI is compiled with the feature):

```
--cross-rule-ac
```

Always benchmark against representative rule sets and event streams before flipping it on; the `eval_cross_rule_ac` Criterion group reports throughput at 1K / 5K / 10K rules with the index on and off.

## Constants and Limits

| Constant | Value | Purpose |
|----------|-------|---------|
| `MAX_NESTING_DEPTH` | 64 | Recursive JSON traversal depth for keyword search |
| `MAX_WINDASH_VARIANTS_PER_ITEM`, `MAX_WINDASH_VARIANTS_PER_RULE` | 4,096, 16,384 | Most `\|windash` variants of one detection item and of one rule; defined in `rsigma_parser::validate` and checked by the parser, IR lowering (so evaluation and conversion), and lint |
| `MAX_WINDASH_DASHES` | 8 | Maximum dash characters `rsigma_ir::encoding::windash_variants` expands in one value |
| `MAX_PLACEHOLDER_VALUES_PER_RULE` | 65,536 | Most values placeholder expansion may produce across one rule |
| Windash characters | 5 | `-`, `/`, `–` (en-dash), `—` (em-dash), `―` (horizontal bar) |
| `MAX_CHAIN_DEPTH` | 10 | Maximum correlation chaining depth |
| `max_state_entries` | 100,000 | Default hard cap for correlation state |
| Eviction target | 90% | Hard-cap eviction drops the stalest 10% |
| `max_correlation_events` | 10 | Default per-window event cap |
| Epoch threshold | 10^12 | Numeric timestamps above this are treated as milliseconds |

## Error Types

`EvalError` is `#[non_exhaustive]`, so a `match` on it needs a wildcard arm.

| Error | When |
|-------|------|
| `InvalidRegex` | Regex compilation failure |
| `InvalidCidr` | CIDR parse failure in IR that did not come from lowering a rule |
| `IncompatibleValue` | A value the modifier cannot use, such as null for a string modifier, a `cidr` with host bits set, or a wildcard in a field reference |
| `Base64` | Base64 encoding error |
| `UnknownDetection` | Condition references missing detection (caught at compile time) |
| `InvalidModifiers` | Invalid modifier combo, empty AllOf/AnyOf, a rule over the windash budget (named in the message) |
| `ExpectedNumeric` | Numeric modifier with non-numeric value |
| `Pipeline` | Processing pipeline YAML that fails to parse or validate, or a pipeline that fails while being applied (including `rule_failure` and `detection_item_failure`) |
| `Parser` | Parser error (from rsigma-parser) |
| `CorrelationError` | Correlation compile/runtime error |
| `UnknownRuleRef` | Correlation references unknown rule (caught at `add_collection` time) |
| `CorrelationCycle` | Cycle in correlation references |
| `Ir` | IR lowering error with no more specific variant |
| `HirCache` | HIR cache encode or decode failure |
| `TooManyFilters` | More than `MAX_FILTERS_PER_RULE` (64) filter rules target one rule (names the rule and the 65th filter) |

## Usage

**Detection only:**

```rust
use rsigma_parser::parse_sigma_yaml;
use rsigma_eval::{Engine, parse_pipeline};
use rsigma_eval::event::JsonEvent;
use serde_json::json;

let yaml = r#"
title: Detect Whoami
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

let pipeline = parse_pipeline(r#"
name: ECS Mapping
transformations:
  - type: field_name_mapping
    mapping:
      CommandLine: process.command_line
    rule_conditions:
      - type: logsource
        product: windows
"#).unwrap();

let mut engine = Engine::new_with_pipeline(pipeline);
engine.add_collection(&collection).unwrap();

// Rule now expects ECS field names
let event = JsonEvent::borrow(&json!({"process.command_line": "whoami"}));
let matches = engine.evaluate(&event);
```

`field_name_mapping` also accepts a list of alternatives, matching pySigma's
`FieldMappingTransformation`. The matched detection item is expanded into an
OR over the alternatives, when the surrounding `AllOf` selection has other
items, they're preserved across each branch via a Cartesian expansion so the
`AND` / `OR` semantics stay correct:

```yaml
name: Hashes mapping
transformations:
  - type: field_name_mapping
    mapping:
      Hashes:
        - file.hash.md5
        - file.hash.sha1
        - file.hash.sha256
```

After applying this pipeline, a rule selecting `Hashes: 'abc123'` matches an
event populating *any* of `file.hash.md5`, `file.hash.sha1`, or
`file.hash.sha256`. Correlation rules (`group_by`, `aliases`, threshold
`field`) consume only the first listed alternative since those positions are
inherently scalar.

**With correlations:**

```rust
use rsigma_eval::{CorrelationEngine, CorrelationConfig, CorrelationAction, CorrelationEventMode};

let config = CorrelationConfig {
    suppress: Some(300),                         // 5-minute suppression window
    action_on_match: CorrelationAction::Reset,   // clear state after firing
    emit_detections: false,                      // only emit correlation alerts
    correlation_event_mode: CorrelationEventMode::Full, // include full events
    max_correlation_events: 20,                        // keep last 20 events per window
    ..Default::default()
};

let mut engine = CorrelationEngine::new(config);
engine.set_include_event(true);                  // embed event JSON in all match results
engine.add_collection(&collection).unwrap();
let result = engine.process_event_at(&event, timestamp_secs);
// result: Vec<EvaluationResult>, detections-then-correlations in evaluation order
// result.detections() / result.correlations(): filtered iterators (ProcessResultExt)
// result.correlations().next().unwrap().as_correlation().unwrap().events:     (Full mode)
// result.correlations().next().unwrap().as_correlation().unwrap().event_refs: (Refs mode)
```

## Benchmarks

Criterion.rs benchmarks with synthetic rules and events (Apple M-series, single-threaded unless noted).
Rules are pre-filtered at evaluation time by the witness-based candidate index. The tables below were captured against the earlier exact-value-only index, so the `Indexed` column understates current throughput on the wildcard-heavy and regex-heavy scenarios, which the witness index prunes and its predecessor did not. For measured numbers on a real corpus see the [SigmaHQ corpus baseline](../../BENCHMARKS.md#sigmahq-corpus-baseline-representative), which records single-core and daemon throughput before and after witness indexing on four event shapes.

### Detection Evaluation

| Scenario | Baseline | Indexed | Speedup |
|----------|----------|---------|---------|
| Compile 1,000 rules | 740 µs | 946 µs | 0.8x (index build) |
| Compile 5,000 rules | 3.8 ms | 4.7 ms | 0.8x (index build) |
| 1 event vs 100 rules | 5.6 µs | 2.3 µs | **2.4x** |
| 1 event vs 1,000 rules | 81 µs | 30 µs | **2.7x** |
| 1 event vs 5,000 rules | 415 µs | 164 µs | **2.5x** |
| 100K events vs 100 rules | 613 ms (163K/s) | 253 ms (396K/s) | **2.4x** |
| Wildcard-heavy (1,000 rules, 100 events) | 16 µs | 18 µs | ~1x (unindexable) |
| Regex-heavy (1,000 rules, 100 events) | 3.3 µs | 5.1 µs | ~1x (unindexable) |

### Batch Evaluation (sequential vs `parallel` feature)

| Rules | Events | Sequential | Batch |
|-------|--------|------------|-------|
| 100 | 1,000 | 2.5 ms | 2.5 ms |
| 1,000 | 1,000 | 30.5 ms | 31.0 ms |
| 5,000 | 1,000 | 162 ms | 164 ms |

### Correlation Engine

| Scenario | Baseline | Indexed | Speedup |
|----------|----------|---------|---------|
| 1K events, 20 event_count correlations | 1.08 ms (926K/s) | 988 µs (1.01M/s) | 1.1x |
| 1K events, 10 temporal correlations | 489 µs (2.04M/s) | 502 µs (1.99M/s) | ~1x |
| 100K events, 50 detection + 10 correlation rules | 293 ms (342K/s) | 176 ms (568K/s) | **1.7x** |
| Batch 10K events (sequential) | -- | 18.1 ms (552K/s) | -- |
| Batch 10K events (process_batch) | -- | 19.2 ms (521K/s) | -- |
| 50K unique group keys (state pressure) | 32.9 ms (1.52M/s) | 38.4 ms (1.30M/s) | ~1x |

```bash
cargo bench --bench eval
cargo bench --bench correlation
```

## License

MIT License.

[rsigma]: https://github.com/timescale/rsigma
