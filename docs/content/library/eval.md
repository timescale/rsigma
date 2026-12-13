---
description: "rsigma-eval Rust crate: compile Sigma rules into matchers, evaluate events, run correlation windows, and apply processing pipelines in your own program."
---

# `rsigma-eval`

The detection and correlation engine. Compiles parsed Sigma rules into a matcher tree (via the [`rsigma-ir`](ir.md) HIR), evaluates events against them, runs correlation windows, and applies processing pipelines.

- [docs.rs/rsigma-eval](https://docs.rs/rsigma-eval)
- [README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/README.md)
- [crates.io/crates/rsigma-eval](https://crates.io/crates/rsigma-eval)

## When to use

- Run rules against events in an in-process embedding (no daemon, no I/O).
- Build a custom front-end on top of the engine (different input format, different sink shape).
- Reuse the matcher optimizer, pipeline machinery, or correlation engine in another tool.

For streaming I/O (stdin, HTTP, NATS, OTLP), source resolution, and hot-reload, layer [`rsigma-runtime`](runtime.md) on top.

## Install

```toml
[dependencies]
rsigma-parser = "{{ rsigma.version }}"
rsigma-eval = "{{ rsigma.version }}"
serde_json = "1"   # only if you use the JsonEvent shim
```

| Feature | Default | Effect |
|---------|---------|--------|
| `parallel` | off (rsigma-cli turns it on) | `rayon`-based parallel batch evaluation inside `Engine::evaluate_batch`. |
| `daachorse-index` | off | Cross-rule Aho-Corasick pre-filter. See [Performance Tuning](../guide/performance-tuning.md#cross-rule-aho-corasick-pre-filter). |
| `maintenance-schedules` | off (the `rsigma` CLI turns it on by default) | Recurring maintenance windows: `MaintenanceSchedule` cron expressions (`croner`) in IANA time zones (`chrono-tz`). Without it, a window with a schedule fails validation with `MaintenanceError::SchedulesDisabled`. {{ added "0.30.0" }} |

## Public surface

| Type | Purpose |
|------|---------|
| `Engine` | Stateless detection engine. Holds compiled rules and (optionally) the pre-filter indexes. |
| `rsigma_eval::init_detection_pool(threads: usize) -> Result<(), String>` (feature `parallel`) | Set the global Rayon worker count once, before any code uses the pool. Returns an error if the pool already exists. `rsigma_runtime::init_detection_pool` configures the same pool, so call only one of them. {{ added "unreleased" }} |
| `SchemaRouter::process_batch_with_outcomes(events) -> Vec<(ProcessResult, RouteOutcome)>` | Return a result and its routing outcome for each input event, in order, even when no rule matches. Use `process_batch` if you only need results. {{ added "unreleased" }} |
| `RulesetEngines::process_batch_counted(events) -> Vec<ProcessResult>` | Return results in input order and update `route_counts()` for each routed unit, as `process_event` does. The totals count unknown, dropped, and errored events. `process_batch` leaves these totals unchanged. {{ added "unreleased" }} |
| `CorrelationEngine` | Stateful engine that wraps `Engine` and adds the sliding-window correlation state. Use this when any rule in the collection is a correlation rule. |
| `CorrelationConfig` | Correlation engine settings: state limits (`max_state_entries`, default `100_000`; `max_group_entries`; `max_absence_entries`, default `100_000`), timestamp extraction, suppression, post-fire action, event inclusion (`correlation_event_mode`, `max_correlation_events`, default `10`), and output. `emit_detections` defaults to `false`, so a rule referenced only by correlations without `generate: true` produces no standalone result; set it to `true` to emit every detection and correlation match. {{ added "0.24.0" }} `max_group_entries: None` applies `DEFAULT_MAX_GROUP_ENTRIES` (10,000), raised to one more than the largest threshold of an `event_count` or `value_count` condition. `max_future_skew` (seconds, default `DEFAULT_MAX_FUTURE_SKEW_SECS`, 300) bounds event timestamps by the wall clock: an event further ahead is skipped for correlation and counted in `CorrelationEngine::future_skipped` (drained by `take_future_skipped`), and a smaller lead is clamped to the wall clock. {{ added "0.29.0" }} `max_absence_entries` bounds absence groups with a pending obligation or an armed deadman; a hit that would make a group pending at the cap is refused instead of evicting a pending deadline. {{ added "0.29.0" }} Windows dropped by the `max_state_entries` hard cap are counted and drained by `CorrelationEngine::take_cap_evictions` (also on `SchemaRouter` and `RulesetEngines`). {{ added "0.29.0" }} Pending absence groups do not count toward `max_state_entries`, and `CorrelationConfig::validate` returns `EvalError::CorrelationError` when `max_absence_entries` is larger than it; the CLI calls it when it builds the engine. {{ added "0.29.0" }} Late input: `absence_max_lag` (seconds, default `0`) holds a due absence deadline while its negated source lags, up to that long; `absence_retract` (seconds, default `None`, which never retracts) lets a late negated hit retract a fired absence alert for that long after its deadline; both are defaults that `rsigma.absence_max_lag` and `rsigma.absence_retract` override per correlation. `reorder_window` (seconds, default `0`) holds correlation input until the tenant watermark passes it so out-of-order events apply in event-time order, while detections are emitted at once. `max_reorder_events` (default `100_000`) bounds held events across every tenant: at the cap, the incoming event's tenant releases its oldest held event early and moves its watermark to it, or applies the event at once when it holds none. `validate` refuses `max_reorder_events: 0` with a reorder window. {{ added "0.30.0" }} |
| `Pipeline` | Parsed processing pipeline. Applied to rules at `add_collection` time, in priority order. |
| `MAX_PLACEHOLDER_VALUES_PER_RULE` | Placeholder expansion may produce at most 65,536 values across one rule, on top of `MAX_PLACEHOLDER_COMBINATIONS` (4,096) for one value. {{ added "0.29.0" }} |
| `pipeline::ApplyModifiers` | `Pipeline::apply_modifiers`, set by the `apply_modifiers:` pipeline key. `Last`, the default, keeps modifiers on detection items until compilation. `First` applies `contains`, `startswith`, `endswith`, and the encoding modifiers to the values before the pipeline's transformations run, as pySigma does. See [When modifiers apply](../guide/processing-pipelines.md#when-modifiers-apply). {{ added "0.29.0" }} |
| `ConditionSet<T>` | One pipeline condition scope: identifier-keyed conditions, `and`/`or` linking, optional negation, and an optional expression. `TransformationItem` has one set each for rule, detection-item, and field-name conditions. {{ added "0.24.0" }} |
| `pipeline::parse_pipeline(&str) -> Result<Pipeline>` | Parse a pipeline YAML string. |
| `builtin_yaml(name) -> Option<&'static str>` | The YAML text of a builtin pipeline (`ecs_windows`, `ecs_linux`, `fibratus_windows`, `sysmon`), or `None` for an unknown name, so a host can hand it to another tool. Also at `pipeline::builtin::builtin_yaml`. {{ added "0.30.0" }} |
| `apply_pipelines_with_state_from(&[Pipeline], &mut SigmaRule, PipelineState)`, `apply_pipelines_to_correlation_from(&[Pipeline], &mut CorrelationRule, PipelineState)` | Apply pipelines over a pre-seeded `PipelineState` and return the merged state. Seed keys are kept unless a pipeline sets them. `rsigma-convert` uses them to seed state from `rsigma.pipeline_state`. {{ added "0.30.0" }} |
| `parse_sources_dir_with(&Path, follow_external_links)` | `parse_sources_dir` reads each real file of the directory once and refuses a link that resolves outside it; this variant can follow such links. {{ added "0.29.0" }} |
| `parse_sources`, `parse_sources_file`, `parse_sources_dir` -> `Vec<DynamicSource>` | Parse dynamic source declarations. Keys that are unknown or do not apply to a source's `type:`, unknown nested keys, and unknown `format`, `on_error`, and `refresh` values are errors. `SourceType::Http` carries `max_body_size` and `SourceType::Command` carries `max_stdout`, each an optional byte cap. `DynamicSource::wildcards` (the `wildcards:` key, default `false`) says whether values spliced from the source keep Sigma wildcard meaning, and `DynamicSource::escapes_values` whether the source escapes its own values (TAXII and `format: stix`), which rejects `wildcards: true`. {{ added "0.29.0" }} {{ added "0.28.0" }} |
| `pipeline::sources::scan_source_templates(&str)` | Find every `${source.<id>}` and `${source.<id>.<path>}` template in a string, with its id, path, and byte offset. It is the single reference grammar shared by pipeline parsing and `rsigma-runtime`'s expansion. `is_valid_source_id` checks the id character set (ASCII letters, digits, `_`, `-`) that source declarations must use. {{ added "0.25.0" }} `push_sigma_text(&mut out, fragment)` appends Sigma value text so that a backslash ending `out` stays literal instead of escaping the first character of `fragment`; template expansion and `value_placeholders` join every piece with it. {{ added "0.29.0" }} |
| `TransformedRule` + `transform_rule` / `transform_collection` | Apply pipelines and hand back the rewritten rule, the transformation ids that fired, and the merged `PipelineState`, without compiling or loading. `Engine::transform_rule` and `Engine::transform_collection` do the same over an engine's configured pipelines. |
| `apply_filters(&SigmaCollection) -> Vec<SigmaRule>` | Merge each filter into the detection rules it targets, as pySigma does when a collection loads, and return the rules for pipelines to transform. Filters target rules the same way `Engine::apply_filter` does. Conversion uses it. {{ added "0.24.0" }} Both add each filter condition as one more operand of the rule's top-level `And` rather than nesting the condition one level per filter. {{ added "0.29.0" }} `Engine::add_collection` and `CorrelationEngine::add_collection` do not merge: they compile each filter once and attach it to every rule it targets (`CompiledRule::filters`, a `Vec<Arc<CompiledFilter>>`), rewriting it with the pipelines in the context of each rule so pipelines transform filter fields too, and rules the pipelines treat alike share one compiled filter. `Engine::apply_filter` attaches a filter to rules already loaded, with its detections as written. A rule takes at most `MAX_FILTERS_PER_RULE` (64) filters; a 65th fails the load with `EvalError::TooManyFilters { rule, filter }`. A rule fires only when every attached filter's condition holds, and a filter shared by several rules is evaluated once per event. {{ added "0.29.0" }} |
| `lower_document(&SigmaCollection, &[Pipeline], producer, skip_unsupported) -> Result<LowerOutput, Vec<LowerFailure>>` | Build an [IR document](ir.md#ir-documents) the way `rsigma rule lower` does: merge filters with `apply_filters`, apply the pipelines to each rule and correlation, and lower them with placeholders kept for match time. `LowerOutput` holds the `IrDocument` and the entries skipped under `skip_unsupported`; each `LowerFailure` has a `kind` (`LowerFailureKind::Rule` or `Correlation`), `title`, and `message`. Without `skip_unsupported`, every failure is returned. A correlation that references a skipped rule is skipped too. {{ added "0.30.0" }} |
| `event::parse_json(&str) -> serde_json::Result<Value>` | Parse JSON event text the way PostgreSQL `jsonb` stores numbers: a number written with an exponent that leaves no fractional digits, above 2^53, and within `i64` (`9.007199254740993e15`) is read as the exact integer, where serde_json rounds it to a float. Accepts and rejects exactly what `serde_json::from_str` does. `EventValue::from(&Value)` also reads `-0.0` as `0`, and the crate parses floats correctly rounded (serde_json's `float_roundtrip`). `engine eval`, the daemon, and the MCP `events_path` input use it; a `Value` parsed some other way keeps serde_json's reading. {{ added "0.29.0" }} |
| `CompiledRule::runtime_placeholders()`, `RuntimePlaceholderRule` | The `expand` placeholder names a compiled rule still fills from event fields at match time, including keyword items, array blocks, and the detections of attached filters. `CompiledRule::runtime_placeholder_rule` returns a `RuntimePlaceholderRule` (title, id, names), and `rules_with_runtime_placeholders()` on `Engine`, `CorrelationEngine`, `SchemaRouter`, and `UnitEngine` lists them for a loaded engine. {{ added "0.29.0" }} |
| `Engine::set_reject_runtime_placeholders(bool)` | Refuse rules with runtime placeholders: `add_rule`, `add_collection`, and `load_hir` return `EvalError::RuntimePlaceholder { rule, placeholders }`, and `add_rules` reports it for the rule and loads the others. A placeholder that a filter rule adds names the filter. Rules handed over already compiled with `add_compiled_rule` are not checked. Also on `CorrelationEngine`. Off by default. {{ added "0.29.0" }} |
| `Engine::set_runtime_placeholder_budget(u64)`, `runtime_placeholder_budget_exceeded_total()`, `runtime_placeholder_budget_exceeded_rules()`, `BudgetRunOut`, `matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET`, `matcher::DEFAULT_STEPS_PER_VALUE`, `Evaluation` | The steps one rule evaluation may spend on `expand` and `fieldref` comparisons (default 1,000,000), shared by every item, array member, and searched value, with at most 4,096 per value a field-less item searches; each attached filter has a budget of its own. A comparison that runs out is undecided, and so are the negations over it: a rule left undecided fires with `DetectionBody::evaluation` set to `Evaluation::UndecidedBudget` (`"evaluation": "undecided_budget"`), and a filter left undecided does not exclude the detection. See [Runtime placeholder budget](../reference/modifiers.md#runtime-placeholder-budget). The engine counts each rule evaluation that ran out, lists the rules with their counts, and logs a warning naming the rule on the 1st, 2nd, 4th, 8th, and later powers of two. Also on `CorrelationEngine`, `SchemaRouter`, `RulesetEngines` and `UnitEngine`. Direct calls such as `rsigma_eval::evaluate_rule` use the default budget, and `CompiledMatcher::matches` treats an undecided comparison as no match. {{ added "0.29.0" }} |
| `lint::unresolved_placeholders(&str, &[Pipeline]) -> Vec<LintWarning>` | The pipeline-aware `unresolved_placeholder` lint check: one warning per `expand` item in the documents of a YAML text whose placeholders the pipelines leave for match time. Pass the result through `rsigma_parser::finalize_external_warnings` for source spans and suppressions. {{ added "0.29.0" }} |
| `LogSourceExtractor` | Derives an event's `LogSource` from configurable fields plus optional static defaults, for conflict-based logsource pruning. Pass to `Engine::set_logsource_extractor`. |
| `ExtractLogSource<E: Event>` | Trait behind logsource pruning, with one method, `extract(&self, &E) -> LogSource`. `LogSourceExtractor` implements it for every event type. Implement it for your own event type to prune by logsource carried outside the matchable fields, such as metadata beside the payload. See [Custom logsource extractors](#custom-logsource-extractors). {{ added "0.25.0" }} |
| `Event` trait + `JsonEvent`, `KvEvent`, `MapEvent`, `PlainEvent` | The event shapes the engine consumes. `JsonEvent::into_value` unwraps the JSON value, cloning only when the event borrows it. {{ added "0.25.0" }} `KvEvent::new` keeps the first value of a repeated key in every view, and `KvEvent::new_counted` also returns how many repeats it dropped. `PlainEvent` resolves the field `_raw` to its line. {{ added "0.29.0" }} |
| `EventValue::as_f64` | Coerce an event value to a number: integers, floats, and numeric strings. NaN and infinity, including text such as `"NaN"`, `"inf"`, and `"1e999"`, return `None`, so numeric correlations skip them. {{ added "0.29.0" }} |
| `json_field(&Value, &str) -> Option<EventValue>` | Look up a field in a JSON value the way the matcher does: a literal dotted key first, then the nested path, following arrays and `name[N]` indices. Selectors and templates in `rsigma-runtime` use it, so they resolve the value a rule matched. {{ added "0.29.0" }} |
| `DistinctValues`, `WindowState::ValueCount` | A `value_count` window keeps each distinct value once with the newest time it was seen, ordered for expiry, so the per-group cap bounds distinct values. It serializes as the `{"entries": [[ts, value], ...]}` layout snapshots already used, plus `start`, and reads snapshots with one entry per event. `WindowState::truncate_oldest` returns the number of entries it dropped, `push_value_count` takes any `AsRef<str>`, and temporal and absence windows store hits in the same second once. `CorrelationEngine::take_window_truncations` (also on `SchemaRouter` and `RulesetEngines`) drains the in-window entries dropped by a per-group cap. {{ added "0.29.0" }} |
| `Event::visit_field_keys`, `Event::has_any_field`, `FieldKeyBudget`, `FieldKeyOverflow` | Bounded field-key enumeration for untrusted events. `visit_field_keys` walks the leaf paths in one reused buffer within a `FieldKeyBudget` (default 4,096 paths, 512 bytes per path, 256 KiB in total) and returns a `FieldKeyOverflow` with the paths skipped for length and whether the walk stopped early; `field_keys` collects it with the default budget. `has_any_field` stops at the first leaf and builds no paths; the `has_any_field` schema predicate uses it. `event::visit_flat_field_keys` applies the same budget to the keys of a flat event, for `Event` implementations outside the crate. `FieldObserver` reads keys within the default budget and reports `oversized_keys` and `truncated_events` (with lifetime totals) in its `FieldObservation`. {{ added "0.29.0" }} |
| `EvaluationResult` | One detection match or correlation firing. Composes a `RuleHeader` (rule metadata, custom attributes, optional enrichments) and a `ResultBody::Detection(DetectionBody)` or `ResultBody::Correlation(CorrelationBody)` payload. Serializes to one flat JSON object per result. Its `enrichment_status` map names each enricher that was not called for the result, by id, with `skipped` (its circuit breaker was open) or `shed` (it got no capacity in time), and is left out of the JSON when empty. {{ added "0.29.0" }} Its `identity_digest` holds the SHA-256 of the header and body, event included, taken once enrichment has finished and before anything strips the event, for a result whose `enrichment_status` is not empty; it is `None` for engine-emitted results and never serialized. {{ added "0.29.0" }} |
| `RuleHeader`, `DetectionBody`, `CorrelationBody` | The three composable structs behind `EvaluationResult`. `RuleHeader` carries the fields shared between kinds (`rule_title`, `rule_id`, `level`, `tags`, `custom_attributes`, and an optional `enrichments` map); the body variants carry the kind-specific fields. `RuleHeader` also carries an optional `ruleset` name. {{ added "0.28.0" }} |
| `EventSource` | One entry of `CorrelationBody::event_sources`, which is `Some` exactly when `events` or `event_refs` is, with one entry per event at the same index. `rule` is the reference from the correlation's `rules:` list that the event matched, and `via` is the stable identifier (id, else name, else title) of the child correlation that delivered the event to a chained parent. Both are `None` for an event restored from a snapshot written by an earlier version. {{ added "0.28.0" }} |
| `AbsenceDetail` | The `absence` field of a `CorrelationBody`, present only on an absence result: `missing` lists the negated rule references, `window_start` is the interval start, and `deadline` is the last second a missing rule could arrive. {{ added "0.29.0" }} Its optional `status` is an `AbsenceStatus` (`Retracted`, `Stalled`, or `Resumed`, serialized in snake case) and is left out of the JSON on a fired alert. A retraction repeats the fired alert's rule, group key, `window_start`, and `deadline`, with `aggregated_value` `0`. {{ added "0.30.0" }} |
| `AbsenceCounters`, `Obligation`, `Deadman` | Absence outcome counters drained by `CorrelationEngine::take_absence_counters` (`fired`, `cancelled`, `refused_global_cap`, `refused_tenant_quota`, `refused_group_cap`, `evicted_global_cap`, `late_negatives`), and the two state records a pending deadline is made of. `WindowState::Absence` holds them with the retained positive hits and latest negated hits. {{ added "0.29.0" }} `WindowState::next_fire_at` returns a group's earliest deadline before grace, and restored obligations and deadmen keep their deadlines. {{ added "0.29.0" }} `AbsenceCounters` also counts `held` (overdue obligations held for a lagging source), `retracted` (retractions emitted), `restored` (obligations restored after a chained child retracted), `maintenance_dropped` (obligations a maintenance window dropped), and `maintenance_extended` (deadmen re-armed past a window). {{ added "0.30.0" }} |
| `CorrelationCounters` | Correlation outcome counters drained by `CorrelationEngine::take_correlation_counters`: `maintenance_suppressed` (alerts a maintenance window suppressed), `reorder_late` (events applied at once because they were behind the reorder watermark), and `reorder_forced` (held events released early at the reorder cap). `#[non_exhaustive]`. {{ added "0.30.0" }} |
| `FiredRecord`, `CancelledRecord` | Retraction state kept in `WindowState::Absence`: a `FiredRecord` is a fired absence alert that a late negated hit can still retract, and a `CancelledRecord` is an obligation a chained child hit cancelled, kept so the cancellation can be undone when the child alert is retracted. {{ added "0.30.0" }} |
| `SourceKey`, `LogSourceKey` | Per-source event clocks. `SourceKey::of(&LogSource)` is a stable hash of the lowercased `product`, `category`, and `service`, independent of declaration order, and `LogSourceKey` holds the same three lowercased parts readably (`Display` renders `product/category/service`). `CorrelationEngine::source_clocks(tenant)` lists each tracked source's `LogSourceKey` with its clock. {{ added "0.30.0" }} |
| `MaintenanceWindow`, `MaintenanceSchedule`, `MaintenanceOrigin`, `MaintenanceError` | A maintenance window: `id`, optional `tenant`, `rules` (ids, names, or titles), exact `group` pairs, `starts_at` and `ends_at` in epoch seconds, an optional `schedule`, `comment`, `created_by`, and its `origin` (`Static` or `Api`). `validate` enforces the bounds (at most 32 rules and 32 group pairs, 256 bytes per string, and 4,096 bytes of comment), and `matches(tenant, identity, group)`, `occurrence`, and `overlap` decide what a window covers. A `MaintenanceSchedule` (`cron`, `duration_secs`, `timezone`) needs the `maintenance-schedules` feature. `MaintenanceError` names each refusal, including `DuplicateId` and `NoCorrelations`. {{ added "0.30.0" }} |
| `MaintenanceFile`, `parse_maintenance_file`, `MaintenanceRequest`, `MaintenanceRequestError`, `DEFAULT_MAX_MAINTENANCE_DURATION`, `DEFAULT_MAX_MAINTENANCE_WINDOWS`, `MAX_MAINTENANCE_REQUEST_BYTES` | The maintenance file and the API request body, shared by `engine eval` and the daemon. `parse_maintenance_file` returns a `MaintenanceFile` with its static `windows`, the `max_duration` for API windows (`None` lifts it; default 720 hours), and `max_windows` (default 1,000). A bare number other than `0` for `max_maintenance_duration` is refused with a hint to give a unit. `MaintenanceRequest::parse` reads a body of at most 64 KiB, `take_tenant` hands the body's tenant to the caller to authorize, and `into_window` builds the API window with a generated id when the body has none. `MaintenanceRequestError` is `TooLarge` or `Invalid { error, hint }`. {{ added "0.30.0" }} |
| `TenantId`, `TenantIdError`, `tenant_at` | Validated tenant identifiers (1 to 64 ASCII letters, digits, `_`, and `-`, starting with a letter or digit, so an id is one NATS subject token and one path component). `RuleHeader.tenant_id` carries the tenant of a result. The `_for_tenant` and `_for_tenants` variants of `process_event`, `process_event_at`, `process_with_detections`, `process_batch`, and `correlate_detections` take the tenant as a parallel slice; the existing methods delegate with no tenant. `CorrelationConfig.require_tenant` skips untenanted events, and `CorrelationConfig.max_state_entries_per_tenant` caps each tenant's state. {{ added "0.28.0" }} |
| `CorrelationSnapshot`, `TenantStateSnapshot`, `ImportStats` | Version 3 snapshots carry absence state and tenant clocks; version 2 snapshots nest state under `tenants`, and version 1 snapshots stay readable as the untenanted bucket. `import_state_detailed` returns the restored and discarded counts and applies the tenant attribution rule. A correlation that switched between absence and non-absence state drops its imported window and buffers with an `info` log. {{ added "0.29.0" }} {{ added "0.28.0" }} Restored timestamps get the `max_future_skew` bound, and `ImportStats::discarded_future` counts windows it emptied. {{ added "0.29.0" }} Version 4 snapshots add per-tenant source clocks (`SourceClockSnapshot`), reorder state (`ReorderSnapshot` with `HeldEventSnapshot` and `IdentitySnapshot` entries), the retraction records, and the API maintenance windows in `CorrelationSnapshot::maintenance`; earlier versions import with that state empty. {{ added "0.30.0" }} |
| `RulesetEngines`, `RulesetUnit`, `UnitEngine`, `RulesetEnginesError`, `RulesetStats`, `RouteCounts` | Fan-out over independent named rulesets. Each unit owns its engine, pipelines, and correlation state. `RulesetEngines` stamps the ruleset name on results, applies `when` schema bindings, counts skipped events (`skipped_totals` reads the running totals, `take_skipped` drains the counts since its last call), counts routing outcomes for `process_event`, and exports or imports per-ruleset correlation state. A single-engine snapshot imports into a fan-out with one unit, and a one-ruleset snapshot imports into a `CorrelationEngine`. {{ added "0.28.0" }} `RulesetEngines::set_include_event` and `UnitEngine::set_include_event` change event retention on every unit's engine for the next event evaluated. {{ added "0.28.0" }} `ruleset_admits_tenant(bound, tenant)` decides which events a ruleset bound to `bound` evaluates, and `ruleset_visible_to(bound, reader)` which rulesets a reader scoped to a tenant sees; `RulesetEngines::rule_metadata_for_tenant` resolves a rule key only against the rulesets that admit a tenant, and `introspect_filtered_for_tenant` leaves out the rulesets a scoped reader may not see. {{ added "0.29.0" }} |
| `ResultBody` | `#[serde(untagged)]` enum that picks the kind-specific payload. Use `EvaluationResult::as_detection() / as_correlation()` accessors or pattern match on `result.body` to read its fields. |
| `ProcessResult` | Alias for `Vec<EvaluationResult>`. The `CorrelationEngine::process_event` return: every result for an event, detections first then correlations, in evaluation order. |
| `ProcessResultExt` | Extension trait on `[EvaluationResult]` exposing the `detections()` and `correlations()` iterators plus `detection_count()` and `correlation_count()`. Bring this into scope when you want kind-filtered iteration without pattern matching. |
| `CompiledMatcher`, `CompiledRule` | Internal matcher tree types; consume via the AST conversion or build them yourself for an alternative front-end. |
| `draft_rule`, `DraftConfig`, `DraftReport` | Profile positive exemplars against an optional baseline and emit a verified detection-rule draft. |
| `draft_rule_from_values`, `ValueDraftSpec`, `ValueSelection` | Emit one verified rule from explicit field values. Selections are combined with `1 of selection_*`. The crate does not parse STIX; the CLI does that before it builds a `ValueDraftSpec`. {{ added "0.28.0" }} |
| `rule_draft::correlation::{draft_correlation, GroupedExemplar, TimedEvent, CorrelationDraftConfig, CorrelationDraftReport}` | Infer recurring slots, entity, order, and window from grouped timed exemplars, then emit and verify a multi-document temporal correlation. |
| `explain_rule`, `RuleExplanation`, `ConditionTrace`, `DetectionTrace`, `ArrayMemberTrace`, `ArrayEmptyReason`, `ItemTrace`, `MatchReason` | Non-short-circuiting recording evaluator behind `engine explain`. `DetectionTrace::ArrayMatch` records per-member traces; `Conditional` covers extended array bodies. The verdict is `evaluate_rule`'s, with its `evaluation` marker; attached filters appear as extra `and` operands, and a leaf whose comparison ran out of budget reports `MatchReason::BudgetExhausted`. {{ added "0.29.0" }} |

The full enum of modifiers, the matcher-optimizer constants, the `rsigma.*` custom-attribute table, and the bloom/cross-rule prefilters live in [the crate README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/README.md).

`Transformation::SetState.value` is a `serde_json::Value`, preserving numeric and boolean pipeline state for typed `processing_state` comparisons. Code that previously constructed it with a `String` should use `serde_json::Value::String`. {{ added "0.24.0" }}

`Transformation::MapCidr { mapping: HashMap<IpNet, Vec<IpNet>> }` maps networks in `cidr` items, and code that matches `Transformation` exhaustively needs an arm for it. {{ added "0.30.0" }}

## Minimum example: detection only

```rust
use rsigma_eval::{Engine, JsonEvent};
use rsigma_parser::parse_sigma_yaml;
use serde_json::json;

let yaml = r#"
title: Whoami
id: 8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a
logsource: { product: windows, category: process_creation }
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
level: medium
"#;

let collection = parse_sigma_yaml(yaml)?;
let mut engine = Engine::new();
engine.add_collection(&collection)?;

let event = json!({ "CommandLine": "cmd /c whoami" });
let matches = engine.evaluate(&JsonEvent::borrow(&event));

assert_eq!(matches.len(), 1);
assert_eq!(matches[0].header.rule_title, "Whoami");
```

## With a pipeline

`Pipeline` applies before compilation. The CLI's `-p` flag wires this up; in code:

```rust
use rsigma_eval::Engine;
use rsigma_eval::pipeline::parse_pipeline;
use rsigma_parser::parse_sigma_yaml;

let pipeline = parse_pipeline(r#"
name: ecs_windows
priority: 20
transformations:
  - id: ecs_fields
    type: field_name_mapping
    mapping:
      CommandLine: process.command_line
    rule_conditions:
      - type: logsource
        product: windows
"#)?;

let collection = parse_sigma_yaml(rule_yaml)?;

let mut engine = Engine::new();
engine.add_pipeline(pipeline);   // priority sorted; multiple allowed
engine.add_collection(&collection)?;
```

After this, the rule sees ECS field names; an event with `process.command_line` matches.

## Reading the rule a pipeline produced

`add_collection` discards the rewritten Sigma AST and keeps only the compiled rules, so a caller that needs to act on what a pipeline decided asks for the rewrite explicitly. The common case is a collector that subscribes to log channels: rather than hardcoding a second copy of the pipeline's category-to-channel mapping, read the `logsource` the pipeline rewrote.

```rust
use rsigma_eval::{Engine, transform_collection};
use rsigma_eval::pipeline::parse_pipeline;
use rsigma_parser::parse_sigma_yaml;

let pipelines = vec![parse_pipeline(&pipeline_yaml)?];
let collection = parse_sigma_yaml(&rule_yaml)?;

let mut channels = std::collections::BTreeSet::new();
for transformed in transform_collection(&pipelines, &collection)? {
    if let Some(service) = &transformed.rule.logsource.service {
        channels.insert(service.clone());
    }
    // `transformed.applied_items` lists the ids of the transformations that
    // fired, so you can tell "nothing matched" from "matched and rewrote".
}

// The originals are unchanged, so load them normally.
let mut engine = Engine::new();
for pipeline in pipelines {
    engine.add_pipeline(pipeline);
}
engine.add_collection(&collection)?;
```

`TransformedRule` also carries `state`, the merged `PipelineState`, which is where `set_state` and `query_expression_placeholders` values land.

Both functions clone and re-run the pipelines, the same work `add_collection` does, so they belong on the load or reload path and not on the per-event path. If only the logsource matters, `Engine::rules()` after loading is cheaper: each `CompiledRule` retains its post-pipeline `logsource`.

They also apply pipelines in slice order rather than by `priority`, matching `apply_pipelines`. Pass the slice through `merge_pipelines` when chaining several, or use `Engine::transform_collection`, which uses the engine's already-sorted pipelines.

## Rule tuning

`tune_rule(rule, false_positives, true_positives, config)` accepts one parsed, optionally pipeline-transformed `SigmaRule` plus JSON event values. It verifies that every label fires before filtering, profiles reusable value forms from the FP set, rejects candidates that match a TP, emits a standard filter rule, and verifies the final artifact through `Engine::add_collection`.

`TuneConfig` bounds minimum and maximum field count, OR-list cardinality, inferred token length, cluster support, and cluster count. `TuneReport` contains the paste-ready YAML, ranked field rationale, emitted selections, FP coverage, warnings, and closed before/after counts. `TuneError::NoCleanSeparator` is returned instead of an unsafe filter when the corpora cannot be separated.

## Correlation

For stateful detections, use `CorrelationEngine` instead of the bare `Engine`. It owns both the rule set and the sliding-window state:

```rust
use rsigma_eval::{CorrelationConfig, CorrelationEngine, JsonEvent, ProcessResultExt};
use rsigma_parser::parse_sigma_yaml;

let collection = parse_sigma_yaml(yaml)?;

let mut correlator = CorrelationEngine::new(CorrelationConfig::default());
correlator.add_collection(&collection)?;

for raw in events {
    let evt = JsonEvent::borrow(&raw);
    let result = correlator.process_event(&evt);
    for m in result.detections() { /* detection match */ }
    for c in result.correlations() { /* correlation firing */ }
}
```

`process_with_detections(event, Vec<EvaluationResult>, timestamp_secs)` is the lower-overhead variant for hot loops (pre-compute detections in parallel, feed sequentially to correlation). `CorrelationConfig` enforces `max_state_entries` (default 100,000) and the 10-deep correlation-chain limit; see [Security Hardening](../reference/security.md#input-size-and-depth-caps). A correlation whose `rules:` list other correlations (for example a `temporal` of two `event_count` rules) emits the parent result when the chain condition is met, the same way a temporal of detections does. The referenced child correlations update the parent's state but are output only when a referencing correlation has `generate: true` or `emit_detections` is on. {{ added "0.24.0" }} A chained parent in `Full` or `Refs` event mode carries the events its children retained when they fired, deduplicated and ordered oldest first, under its own cap and window, and its mode makes its children retain events without changing their own output. {{ added "0.28.0" }} A value-aggregating parent over a child correlation takes its `field` value from each child firing's group key, and `add_collection` returns `EvalError::CorrelationError` when a parent needs a group-by or condition field the child does not group by. `GroupKey::from_child_pairs` builds a parent's group key from a child's group-key pairs, resolving the parent's aliases for that child. A window nothing has contributed to never satisfies `WindowState::check_condition`. {{ added "0.29.0" }}

Absence correlations expose a clock API for finite inputs and idle streaming. `has_absence_correlations` reports whether any loaded correlation uses deferred absence semantics, `absence_pending` counts groups with a pending deadline, and `take_absence_counters` drains the outcome counters. `clock`, `clocks`, and `absence_tenants` read the per-tenant event-time clocks and deadline-index tenants, and `follows_wall_clock` reports whether a tenant's latest event took the wall-clock timestamp fallback; `advance_clock(tenant, to_secs)` is monotonic and fires every deadline that passes; `finalize()` fires every pending obligation for every tenant regardless of the clock and leaves armed deadmen armed. `process_event_at*` and `process_with_detections*` advance the clock, while wall-clock fallback timestamps do not. {{ added "0.29.0" }}

Late input has its own readers. `source_clocks(tenant)` returns the clock of each tracked log source, `watermark(tenant)` the reorder watermark, and `reorder_held()` the events held across tenants; `take_correlation_counters` drains `CorrelationCounters`. With a reorder window, `finalize()` first releases every held event, then repeats until no pass finds an obligation it has not seen, since a fired child can open obligations in its parents. Maintenance windows load with `set_maintenance_windows(origin, windows)`, which replaces every window of that origin and skips an invalid one with a warning, and with `add_maintenance_window`, which validates and returns `MaintenanceError::DuplicateId` for an id the window's tenant already uses. `remove_maintenance_window(tenant, id)`, `maintenance_windows()`, and `maintenance_window_counts()` (static and API) complete the set. All of these are also on `SchemaRouter` and `RulesetEngines`. {{ added "0.30.0" }}

An `EvaluationResult` carries the rule `id` but not its `name`, so `process_with_detections` and `correlate_detections` match a detection from a rule without an `id` to its rule by title. When two such rules share a title, neither feeds the correlations that reference it by `name`. Give those rules unique titles, or use `process_event`, `process_event_at`, or `process_batch`, which evaluate detections themselves and keep each compiled rule's `id` and `name`. {{ added "0.24.0" }}

`draft_rule_from_values` emits one rule from a `ValueDraftSpec` and compiles it before returning. The spec carries a title, an optional description, references, tags, an optional id, an optional date, logsource category, product, and service, an optional level, and one or more `ValueSelection`s. Each selection has a name that starts with `selection_`, a field, modifiers, and at least one value. The condition is `1 of selection_*`. A blank description uses the same `TODO` placeholder as `draft_rule`. `author` and `falsepositives` are the same placeholders. An empty title is `EmptyTitle`, no selections is `NoSelections`, and a selection that cannot be emitted is `BadSelection`. This function does not parse STIX. `rsigma-eval` does not depend on `rstix`. The CLI does the parse, under the `stix-draft` feature, and then calls this function. {{ added "0.28.0" }}

`rule_draft::correlation::draft_correlation` accepts positive and negative `GroupedExemplar` collections, an optional flat baseline, and `CorrelationDraftConfig`. Each `TimedEvent` carries exactly one RFC3339 timestamp or Sigma offset plus a JSON event. The result contains paste-ready YAML, inferred grouping/order/window evidence, per-slot support, gap distributions, warnings, and the isolated verification matrix. Caller-supplied ids keep the library deterministic; command-line callers generate UUIDs.

Every draft, value draft, correlation draft, and tuning filter is parsed back after it is emitted and must be exactly one document of the expected kind (a correlation draft: its slot rules plus one correlation) whose title, id, selections, field names, modifiers, values, and condition are the planned ones; a correlation draft must also carry its exemplar events unchanged. A mismatch is a `DraftError::Internal`, `CorrelationDraftError::Internal`, or `TuneError::Internal` with stage `round-trip`. `draft_rule` and `tune_rule` skip a field whose name cannot be a Sigma field (a line break, a control character, `|`, an escaped bracket, a bare `.`, or over 256 bytes), and `draft_rule` reports each skipped field in `warnings`. `DiscoveryReport::to_signatures_yaml` quotes every key and value that is not an identifier-like token, and discovery skips keys with line breaks or control characters, or over 256 bytes. {{ added "0.29.0" }}

## Custom attributes

Pipeline transformations can write `rsigma.*` attributes that the engine consumes (`include_event`, `correlation_event_mode`, `max_correlation_events`, …). Full table in [Custom Attributes](../reference/custom-attributes.md).

## Performance knobs

| Method | Effect |
|--------|--------|
| `Engine::set_bloom_prefilter(bool)` | Toggle the per-field bloom trigram filter over positive substring needles. Pays off only when most events do not match any pattern. |
| `Engine::set_bloom_max_bytes(usize)` | Per-engine bloom budget. Default 1 MiB. |
| `Engine::set_cross_rule_ac(bool)` | Toggle the cross-rule Aho-Corasick pre-filter. Requires the `daachorse-index` feature. Pays off only on very large pure-substring rule sets. |
| `Engine::cross_rule_ac_unindexed_fields()` | Fields the cross-rule AC index left without an automaton in its last build (more than 100,000 patterns, or a failed build). Rules with a needle on such a field are always evaluated. Requires the `daachorse-index` feature. {{ added "0.29.0" }} |
| `Engine::set_logsource_extractor(Option<LogSourceExtractor>)` | Opt into conflict-based logsource pruning: skip rules whose `product`/`service`/`category` (and custom dimensions) conflict with the event's. Off by default, fail-open. Pays off on large mixed-product rule sets. |
| `Engine::with_logsource_extractor(extractor)` | Create an empty engine that prunes with a custom `ExtractLogSource` implementation. {{ added "0.25.0" }} |
| `Engine::evaluate_pruned(&event, &LogSource)` | Evaluate with a caller-resolved event logsource for conflict-based pruning, bypassing the engine's own extractor. Used by `SchemaRouter` to feed a per-event logsource resolved from explicit fields plus the recognized schema's implied logsource. |
| `Engine::evaluate_batch(&[events])` (with `parallel`) | Batch evaluation. With the `parallel` feature, rayon parallelizes across events internally. |
| `Engine::set_retain_hir(bool)` | Keep each loaded rule's HIR so `save_hir` can write it. Off by default, since nothing on the evaluation path reads it; enable it before loading rules. {{ added "0.25.0" }} |
| `Engine::save_hir()` / `load_hir(&[u8])` | Serialize the engine's lowered rules to a versioned HIR cache blob and rebuild from one, a restart cache that skips parse, pipeline, and lowering. Captures rules added via the parsed-rule paths in post-pipeline, pre-filter form; re-apply filters after `load_hir`. `save_hir` returns `EvalError::HirCache` unless `set_retain_hir(true)` was on for every such rule. Backed by [`rsigma-ir`](ir.md)'s `cache`. |

Schema classification and routing live alongside the engine: `SchemaClassifier::classify` and `classify_with_ambiguity` recognize an event's schema from declarative `SchemaSignature` predicates, `explain` reports why, and `validate_schema_config` statically checks a config, alias cycles included. `SchemaAliases` holds the schema alias relation (the built-in `ecs_windows`/`ecs_linux` to `ecs` plus `routing.aliases`) and follows alias chains; `SchemaClassifier::with_aliases` merges `routing.aliases` into a classifier and `satisfies` tells whether a classified schema meets a binding, which `RulesetEngines` uses for `when` and `RoutingPlan` for routing. {{ added "0.29.0" }} `SchemaRouter` builds one engine per pipeline-set, routes each event to its schema's engine (deriving the event's logsource from the schema for pruning), feeds one shared correlation store, and reports a per-schema pruning summary via `schema_pruning_summary`. When an event's winning schema ties at its specificity with a different-name schema that implies a different logsource, the router evaluates it without the schema-derived logsource and counts it in `SchemaRouter::logsource_ambiguous_total`. {{ added "0.29.0" }} `SchemaRouter::set_bloom_prefilter`, `set_bloom_max_bytes`, and `set_cross_rule_ac` apply the substring prefilters to every per-schema engine, and `cross_rule_ac_unindexed_fields` sums their unindexed fields. {{ added "0.29.0" }} `SchemaRouter::set_include_event` changes event retention on every per-schema engine and the correlation store. {{ added "0.28.0" }} See the [Schema Signatures reference](../reference/schema-signatures.md) and the [Schema Routing](../guide/schema-routing.md) guide.

`Engine::add_rule` and `add_compiled_rule` are amortized O(1) per call (v0.12.0+), so a control-plane that ingests rules one at a time no longer pays an O(N) cost on every push. The bulk loaders (`add_rules`, `extend_compiled_rules`, `add_collection`) rebuild indexes exactly once per batch. If you enable `set_cross_rule_ac(true)`, prefer the bulk loaders since the daachorse automaton has no incremental update.

Decision matrix in [Performance Tuning](../guide/performance-tuning.md). Verified Criterion numbers in [Benchmarks](../benchmarks.md).

### Custom logsource extractors

{{ added "0.25.0" }}

`LogSourceExtractor` reads the event's logsource from its fields. When your event type carries the logsource somewhere else, such as metadata from a transport envelope, implement `ExtractLogSource` for that type. `Engine`, `CorrelationEngine`, and `SchemaRouter` are generic over the extractor type, which defaults to `LogSourceExtractor`, so existing code keeps compiling. The extractor runs once per event with static dispatch.

```rust
use rsigma_eval::{CorrelationConfig, CorrelationEngine, Engine, ExtractLogSource};
use rsigma_parser::LogSource;

struct MetadataExtractor;

impl ExtractLogSource<MyEvent> for MetadataExtractor {
    fn extract(&self, event: &MyEvent) -> LogSource {
        LogSource {
            product: event.metadata.product.clone(),
            ..LogSource::default()
        }
    }
}

let engine = Engine::with_logsource_extractor(MetadataExtractor);
let correlation =
    CorrelationEngine::with_logsource_extractor(CorrelationConfig::default(), MetadataExtractor);
```

Leave a dimension `None` when the extractor cannot determine it. An unset dimension is a wildcard, so pruning stays fail-open. Build a router with `SchemaRouter::build_with_logsource_extractor`, which takes the same arguments as `SchemaRouter::build` except the extractor. The recognized schema's implied logsource still fills any dimension the extractor leaves unset.

Prefer an extractor over computing the logsource yourself and calling `evaluate_pruned`. `process_event`, `process_event_at`, and `process_batch` keep each compiled rule's `id` and `name`. When detections are precomputed and fed to `process_with_detections` or `correlate_detections`, a detection from a rule without an `id` is matched to its rule by title, as described above.

## Error handling

`EvalError` from `thiserror`. Variants include `Parser` (re-exports the parser errors), `InvalidRegex`, `InvalidCidr`, `IncompatibleValue` (a value the modifier cannot use, such as a `cidr` with host bits set), `InvalidModifiers`, `UnknownRuleRef` (correlation references a rule that wasn't added), `CorrelationCycle`, and `Base64`. Each carries enough context to point operators at the offending rule.

Processing pipelines that fail to parse or validate, or that fail while being applied to a rule (including a deliberate `rule_failure` or `detection_item_failure`), return `EvalError::Pipeline`. The enum is `#[non_exhaustive]`, so a `match` on it needs a wildcard arm. {{ added "0.25.0" }}

`EvalError::RuntimePlaceholder { rule, placeholders }` refuses a rule, or a filter rule, whose `expand` placeholders are filled from event fields at match time while `set_reject_runtime_placeholders(true)` is on. `error::format_placeholders` renders the names as they appear in a rule (`%a%, %b%`). {{ added "0.29.0" }}

`EvalError::TooManyFilters { rule, filter }` refuses a 65th filter rule on one rule, naming each by id, or by title when it has none: `rule '<rule>' has more than 64 filters: filter '<filter>' is one too many`. {{ added "0.29.0" }}

## Embedding in a host

{{ added "0.30.0" }}

These APIs serve hosts that run the engine in process with their own clock and event handles, such as the [Python bindings](python.md):

- `CorrelationConfig` derives `Serialize` and `Deserialize` with `#[serde(default, deny_unknown_fields)]`, so a host can build it from a JSON or YAML mapping that names only the keys it changes, and a misspelled key is an error. `CorrelationAction`, `CorrelationEventMode`, and `TimestampFallback` deserialize from the same names they serialize to.
- `CorrelationConfig::clamp_future_timestamps` (default `true`) bounds event timestamps by the wall clock, as a live stream needs. Set it to `false` to keep every caller timestamp as given, for replaying events from any time: `max_future_skew` then has no effect, nothing is skipped as future, and restored state is not clamped either. A struct literal that names every field must now set it, or end with `..Default::default()`.
- `CorrelationEngine::process_batch_at(&[&E], &[i64]) -> Vec<ProcessResult>` evaluates detections for a batch in parallel, then runs correlation sequentially at the caller's timestamps (epoch seconds, one per event).
- `Event::event_id(&self) -> Option<String>` is a provided trait method. Its default reads `id`, `_id`, `event_id`, `EventRecordID`, or a literal `event.id` key; `JsonEvent` reads those keys without serializing the event. Override it to put your own handles into correlation `event_refs[].id` in `CorrelationEventMode::Refs`:

```rust
use std::borrow::Cow;
use rsigma_eval::{Event, EventValue, JsonEvent};
use serde_json::Value;

struct HostEvent<'a> {
    inner: JsonEvent<'a>,
    handle: String,
}

impl Event for HostEvent<'_> {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        self.inner.get_field(path)
    }
    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.inner.any_string_value(pred)
    }
    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.inner.all_string_values()
    }
    fn to_json(&self) -> Value {
        self.inner.to_json()
    }
    fn event_id(&self) -> Option<String> {
        Some(self.handle.clone())
    }
}
```

A refs-mode correlation over `HostEvent`s reports the handles, so the host can map each `event_refs[].id` back to the object it pushed.

## See also

- [Architecture](../reference/architecture.md) for how `Engine` and `CorrelationEngine` fit into the broader runtime.
- [Performance Tuning](../guide/performance-tuning.md) for the bloom and cross-rule AC knobs.
- [`rsigma-runtime`](runtime.md) for the streaming-runtime layer that wraps this crate.
- [Custom Attributes](../reference/custom-attributes.md) for the `rsigma.*` namespace this crate consumes.
- [`rsigma-eval` README](https://github.com/timescale/rsigma/blob/main/crates/rsigma-eval/README.md) for the full API surface.
- [docs.rs/rsigma-eval](https://docs.rs/rsigma-eval).
