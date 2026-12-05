//! Rule evaluation engine with logsource routing.
//!
//! The `Engine` manages a set of compiled Sigma rules and evaluates events
//! against them. It supports optional logsource-based pre-filtering to
//! reduce the number of rules evaluated per event.

pub(crate) mod bloom_index;
#[cfg(feature = "daachorse-index")]
pub(crate) mod cross_rule_ac;
#[cfg(test)]
mod diff_tests;
mod filters;
#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicU64, Ordering};

use rsigma_parser::{FilterRule, LogSource, SigmaCollection, SigmaRule};

use rsigma_ir::{IrRule, LowerOptions, lower_rule};

use crate::candidate_index::CandidateIndex;
use crate::compiler::{
    CompiledRule, FilterVerdicts, RuntimePlaceholderRule, compile_to_compiled,
    evaluate_rule_with_bloom,
};
use crate::error::{EvalError, Result};
use crate::event::Event;
use crate::logsource::{ExtractLogSource, LogSourceExtractor};
use crate::pipeline::{Pipeline, TransformedRule, apply_pipelines, transform_collection};
use crate::result::{EvaluationResult, MatchDetailLevel};
use crate::rule_metadata::{RuleBundleMetadata, RuleMetadataLookup};
use crate::source_key::SourceKey;

use bloom_index::{BloomCache, BloomLookup, FieldBloomIndex};

pub(crate) use filters::FilterSet;
use filters::{
    FilterTarget, check_filtered_windash, compile_filter, filter_targets, logsource_compatible,
    logsource_matches, namespaced_detections, stable_references, too_many_filters,
};
pub use filters::{MAX_FILTERS_PER_RULE, apply_filters};

#[derive(Debug)]
pub(crate) struct IdentifiedEvaluation {
    pub result: EvaluationResult,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub source: SourceKey,
}

/// The main rule evaluation engine.
///
/// Holds a set of compiled rules and provides methods to evaluate events
/// against them. Supports optional logsource routing for performance.
///
/// The engine is generic over its logsource extractor `L`, which defaults to
/// the field-reading [`LogSourceExtractor`]. Build an engine around a custom
/// [`ExtractLogSource`] implementation with
/// [`Engine::with_logsource_extractor`].
///
/// # Example
///
/// ```rust
/// use rsigma_parser::parse_sigma_yaml;
/// use rsigma_eval::{Engine, Event};
/// use rsigma_eval::event::JsonEvent;
/// use serde_json::json;
///
/// let yaml = r#"
/// title: Detect Whoami
/// logsource:
///     product: windows
///     category: process_creation
/// detection:
///     selection:
///         CommandLine|contains: 'whoami'
///     condition: selection
/// level: medium
/// "#;
///
/// let collection = parse_sigma_yaml(yaml).unwrap();
/// let mut engine = Engine::new();
/// engine.add_collection(&collection).unwrap();
///
/// let event_val = json!({"CommandLine": "cmd /c whoami"});
/// let event = JsonEvent::borrow(&event_val);
/// let matches = engine.evaluate(&event);
/// assert_eq!(matches.len(), 1);
/// assert_eq!(matches[0].header.rule_title, "Detect Whoami");
/// ```
pub struct Engine<L = LogSourceExtractor> {
    rules: Vec<CompiledRule>,
    /// [`SourceKey`] of each rule in `rules`, index-aligned, so a detection
    /// hit can carry the log source of the rule that matched.
    rule_sources: Vec<SourceKey>,
    /// Post-pipeline, pre-filter HIR for rules added via the parsed-rule paths,
    /// retained so [`Engine::save_hir`] can serialize a restart cache. Empty
    /// unless [`Engine::set_retain_hir`] enabled retention; rules added via
    /// `add_compiled_rule` have no HIR and are not represented here.
    ir_rules: Vec<IrRule>,
    /// Whether the parsed-rule paths keep each rule's HIR in `ir_rules`.
    retain_hir: bool,
    /// Rules added via the parsed-rule paths while retention was off. A
    /// non-zero count makes `save_hir` fail instead of writing a cache that
    /// silently misses them.
    unretained_hir: usize,
    pipelines: Vec<Pipeline>,
    /// Global override: include the full event JSON in all match results.
    /// When `true`, overrides per-rule `rsigma.include_event` custom attributes.
    include_event: bool,
    /// Verbosity of the match detail recorded on detection results.
    /// `Off` by default, which preserves the historical `{ field, value }`
    /// wire shape. See [`Engine::set_match_detail`].
    match_detail: MatchDetailLevel,
    /// Monotonic counter used to namespace injected filter detections,
    /// preventing key collisions when multiple filters share detection names.
    filter_counter: usize,
    /// Refuse rules and filters that fill `expand` placeholders from event
    /// fields. See [`Engine::set_reject_runtime_placeholders`].
    reject_runtime_placeholders: bool,
    /// Steps one runtime placeholder match may take. See
    /// [`Engine::set_runtime_placeholder_budget`].
    runtime_placeholder_budget: u64,
    /// Runtime placeholder matches that ran out of budget, surfaced via
    /// [`Engine::runtime_placeholder_budget_exceeded_total`].
    runtime_placeholder_budget_exceeded: AtomicU64,
    /// The rules behind `runtime_placeholder_budget_exceeded`, keyed by title
    /// and id, with their counts.
    budget_exceeded_rules:
        std::sync::Mutex<std::collections::BTreeMap<(String, Option<String>), u64>>,
    /// Witness-based inverted index from event shape to candidate rule
    /// indices. Rebuilt after every rule mutation (add, filter).
    rule_index: CandidateIndex,
    /// Per-field bloom filter over positive substring needles. Rebuilt
    /// alongside `rule_index`. Consulted only when `bloom_prefilter` is
    /// enabled.
    bloom_index: FieldBloomIndex,
    /// Toggle for bloom pre-filtering. Off by default: the per-event probe
    /// overhead exceeds the savings on rule sets where most events overlap
    /// with at least one needle's trigrams. Workloads with many substring
    /// rules and mostly-non-matching events (e.g. high-volume telemetry
    /// streams against an active threat-intel ruleset) opt in via
    /// [`Engine::set_bloom_prefilter`].
    bloom_prefilter: bool,
    /// Memory budget the bloom builder is allowed to consume across all
    /// per-field filters. `None` means use the crate default
    /// (`bloom_index::DEFAULT_MAX_TOTAL_BYTES`, 1 MB).
    bloom_max_bytes: Option<usize>,
    /// Opt-in event-logsource extractor for conflict-based rule pruning.
    /// `None` (default) leaves the hot path unchanged; when `Some`, the
    /// engine extracts each event's logsource once and skips rules whose
    /// logsource conflicts (see [`Engine::set_logsource_extractor`]).
    logsource_extractor: Option<L>,
    /// Monotonic count of rules skipped because their logsource conflicts
    /// with the event's, whether pruned by the index's product partitioning
    /// or by the residual check in the evaluation loop. Incremented only when
    /// an extractor is set; surfaced via [`Engine::logsource_pruned_total`].
    logsource_pruned: AtomicU64,
    /// Monotonic count of `evaluate` calls where the extractor produced no
    /// logsource at all (fail-open: every rule was evaluated). Surfaced via
    /// [`Engine::logsource_absent_total`].
    logsource_absent: AtomicU64,
    /// Cross-rule Aho-Corasick index for substring patterns, gated on the
    /// `daachorse-index` feature. Built only when [`cross_rule_ac_enabled`]
    /// is `true`. The index carries the conservative per-rule prunability
    /// flag computed by the same build, so the `evaluate` hot path can drop
    /// rules safely.
    ///
    /// [`cross_rule_ac_enabled`]: Self::cross_rule_ac_enabled
    #[cfg(feature = "daachorse-index")]
    cross_rule_ac_index: cross_rule_ac::CrossRuleAcIndex,
    /// Toggle for the cross-rule AC pre-filter. Off by default; the index
    /// only pays off on rule sets > 5K rules with many shared substring
    /// patterns. See [`Engine::set_cross_rule_ac`].
    #[cfg(feature = "daachorse-index")]
    cross_rule_ac_enabled: bool,
}

impl Engine {
    /// Create a new empty engine.
    pub fn new() -> Self {
        Self::from_parts(Vec::new(), None)
    }

    /// Create a new engine with a pipeline.
    pub fn new_with_pipeline(pipeline: Pipeline) -> Self {
        Self::from_parts(vec![pipeline], None)
    }
}

impl<L> Engine<L> {
    /// Create a new empty engine that prunes with `extractor`.
    ///
    /// This is the constructor for a custom [`ExtractLogSource`]
    /// implementation: it fixes the engine's extractor type to `L`. Add
    /// pipelines and rules afterwards as with [`Engine::new`].
    pub fn with_logsource_extractor(extractor: L) -> Self {
        Self::from_parts(Vec::new(), Some(extractor))
    }

    fn from_parts(pipelines: Vec<Pipeline>, logsource_extractor: Option<L>) -> Self {
        Engine {
            rules: Vec::new(),
            rule_sources: Vec::new(),
            ir_rules: Vec::new(),
            retain_hir: false,
            unretained_hir: 0,
            pipelines,
            include_event: false,
            match_detail: MatchDetailLevel::Off,
            filter_counter: 0,
            reject_runtime_placeholders: false,
            runtime_placeholder_budget: crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET,
            runtime_placeholder_budget_exceeded: AtomicU64::new(0),
            budget_exceeded_rules: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            rule_index: CandidateIndex::empty(),
            bloom_index: FieldBloomIndex::empty(),
            bloom_prefilter: false,
            bloom_max_bytes: None,
            logsource_extractor,
            logsource_pruned: AtomicU64::new(0),
            logsource_absent: AtomicU64::new(0),
            #[cfg(feature = "daachorse-index")]
            cross_rule_ac_index: cross_rule_ac::CrossRuleAcIndex::empty(),
            #[cfg(feature = "daachorse-index")]
            cross_rule_ac_enabled: false,
        }
    }

    /// Enable or disable bloom-filter pre-filtering of positive substring
    /// detection items.
    ///
    /// When enabled, `evaluate*` short-circuits any positive substring
    /// matcher (`Contains` / `StartsWith` / `EndsWith` / `AhoCorasickSet`,
    /// alone or wrapped in `CaseInsensitiveGroup`) whose field cannot
    /// possibly contain a needle trigram.
    ///
    /// Disabled by default. The per-event probe (trigram extraction and
    /// hashing) costs ~1 µs on a typical CommandLine field, which
    /// outweighs the savings on rule sets where most events overlap with
    /// at least one needle. Enable for workloads that pair many substring
    /// rules with mostly-non-matching events; benchmark with
    /// `eval_bloom_rejection` before flipping it on in production.
    pub fn set_bloom_prefilter(&mut self, enabled: bool) {
        self.bloom_prefilter = enabled;
    }

    /// Returns whether bloom pre-filtering is currently enabled.
    pub fn bloom_prefilter_enabled(&self) -> bool {
        self.bloom_prefilter
    }

    /// Set the memory budget for the per-field bloom index.
    ///
    /// Must be called **before** `add_collection` / `add_rule` for the new
    /// budget to take effect on the existing rule set; otherwise it is
    /// applied at the next index rebuild. The default budget is 1 MB,
    /// shared across all per-field filters. Lower the cap on memory-
    /// constrained deployments; raise it for large rule sets where the
    /// default starts evicting useful filters.
    pub fn set_bloom_max_bytes(&mut self, max_bytes: usize) {
        self.bloom_max_bytes = Some(max_bytes);
        if !self.rules.is_empty() {
            self.rebuild_index();
        }
    }

    /// Returns the configured bloom memory budget, if one has been set
    /// explicitly. `None` means the crate default (1 MB) is in use.
    pub fn bloom_max_bytes(&self) -> Option<usize> {
        self.bloom_max_bytes
    }

    /// Enable or disable opt-in, conflict-based logsource pruning.
    ///
    /// When set to `Some`, `evaluate` extracts each event's logsource once via
    /// the extractor and skips any candidate rule whose logsource
    /// conflicts with the event's (a dimension set on both sides that
    /// disagrees). A dimension unset on either side is a wildcard, so an event
    /// tagged only `product: windows` skips `product: linux` rules while still
    /// evaluating Windows-category and logsource-less rules.
    ///
    /// Disabled by default (`None`), leaving the hot path unchanged. Pruning
    /// fails open: an event with no extractable logsource evaluates every
    /// rule. The extractor is read on every `evaluate` call, so it can be
    /// swapped at runtime (e.g. carried across a hot-reload).
    pub fn set_logsource_extractor(&mut self, extractor: Option<L>) {
        self.logsource_extractor = extractor;
    }

    /// Returns the configured logsource extractor, if any. `None` means
    /// logsource pruning is disabled.
    pub fn logsource_extractor(&self) -> Option<&L> {
        self.logsource_extractor.as_ref()
    }

    /// Total rules skipped because their logsource conflicted with an event's,
    /// since engine creation. Zero unless an extractor is set.
    ///
    /// Counts both sources of conflict pruning: always-evaluated rules the
    /// candidate index never returns because their `product` bucket conflicts,
    /// and candidate rules the residual `logsource_compatible` check drops in
    /// the evaluation loop.
    pub fn logsource_pruned_total(&self) -> u64 {
        self.logsource_pruned.load(Ordering::Relaxed)
    }

    /// Total `evaluate` calls where the extractor produced no logsource and
    /// pruning failed open (every rule evaluated). Zero unless an extractor
    /// is set.
    pub fn logsource_absent_total(&self) -> u64 {
        self.logsource_absent.load(Ordering::Relaxed)
    }

    /// Static view of how many loaded rules are eligible (logsource-compatible)
    /// versus pruned (conflicting) for `event_logsource`, returned as
    /// `(eligible, pruned)`. Used to report how much of a ruleset a given
    /// logsource (for example a schema's implied logsource) actually evaluates,
    /// independent of any specific event's field values.
    pub fn logsource_eligibility(&self, event_logsource: &LogSource) -> (usize, usize) {
        let mut eligible = 0;
        let mut pruned = 0;
        for rule in &self.rules {
            if logsource_compatible(&rule.logsource, event_logsource) {
                eligible += 1;
            } else {
                pruned += 1;
            }
        }
        (eligible, pruned)
    }

    /// Enable or disable the cross-rule Aho-Corasick pre-filter.
    ///
    /// When enabled, the engine builds a single per-field
    /// `DoubleArrayAhoCorasick` automaton over every positive substring
    /// needle from every rule and drops AC-prunable rules from the
    /// candidate set when none of their patterns hit the event.
    ///
    /// Off by default. Pays off on large rule sets (> ~5K rules) with many
    /// shared substring patterns (threat-intel feeds, IOC packs). For
    /// smaller rule sets the per-rule [`AhoCorasickSet`] matcher already
    /// handles the workload optimally; the cross-rule index only adds
    /// build-time and lookup overhead. Benchmark with `eval_cross_rule_ac`
    /// against representative rule sets before enabling in production.
    ///
    /// Available behind the `daachorse-index` Cargo feature.
    ///
    /// [`AhoCorasickSet`]: crate::matcher::CompiledMatcher::AhoCorasickSet
    #[cfg(feature = "daachorse-index")]
    pub fn set_cross_rule_ac(&mut self, enabled: bool) {
        self.cross_rule_ac_enabled = enabled;
        if enabled && !self.rules.is_empty() {
            self.rebuild_index();
        }
    }

    /// Returns whether the cross-rule AC pre-filter is currently enabled.
    /// Available behind the `daachorse-index` Cargo feature.
    #[cfg(feature = "daachorse-index")]
    pub fn cross_rule_ac_enabled(&self) -> bool {
        self.cross_rule_ac_enabled
    }

    /// Number of fields the cross-rule AC index could not cover in its most
    /// recent build: the field had more than 100,000 distinct substring
    /// patterns, or its automaton failed to build. Rules matching on such a
    /// field are always evaluated, so a non-zero value means the pre-filter
    /// is doing less work than it could, never that it drops matches. Zero
    /// while the pre-filter is disabled. Available behind the
    /// `daachorse-index` Cargo feature.
    #[cfg(feature = "daachorse-index")]
    pub fn cross_rule_ac_unindexed_fields(&self) -> usize {
        self.cross_rule_ac_index.unindexed_field_count()
    }

    /// Enable or disable retention of each loaded rule's HIR for
    /// [`Engine::save_hir`].
    ///
    /// Off by default: nothing on the evaluation path reads the HIR, so
    /// keeping it only costs memory. Enable it before loading rules when the
    /// engine's rules will be saved as a restart cache. Disabling it drops
    /// any HIR already retained.
    pub fn set_retain_hir(&mut self, enabled: bool) {
        if !enabled {
            self.unretained_hir += self.ir_rules.len();
            self.ir_rules = Vec::new();
        }
        self.retain_hir = enabled;
    }

    /// Returns whether loaded rules keep their HIR for [`Engine::save_hir`].
    pub fn retain_hir_enabled(&self) -> bool {
        self.retain_hir
    }

    /// Set global `include_event` — when `true`, all match results include
    /// the full event JSON regardless of per-rule custom attributes.
    pub fn set_include_event(&mut self, include: bool) {
        self.include_event = include;
    }

    /// Set the match-detail verbosity for detection results.
    ///
    /// `Off` (default) records each match as `{ field, value }`, identical to
    /// pre-enrichment releases. `Summary` adds the originating selection, the
    /// matcher kind, and case sensitivity, and reports keyword and absence
    /// matches that `Off` omits. `Full` additionally records the pattern that
    /// fired. The extra work runs only when a rule matches and only above
    /// `Off`, so the default hot path is unchanged.
    pub fn set_match_detail(&mut self, level: MatchDetailLevel) {
        self.match_detail = level;
    }

    /// Returns the configured match-detail verbosity.
    pub fn match_detail(&self) -> MatchDetailLevel {
        self.match_detail
    }

    /// Refuse rules that fill `expand` placeholders from event fields at match
    /// time.
    ///
    /// When on, a rule whose compiled form still holds a placeholder after
    /// the pipelines ran fails to load with [`EvalError::RuntimePlaceholder`]
    /// naming the rule and its placeholders: [`Engine::add_rule`] and
    /// [`Engine::add_collection`] return the error, and [`Engine::add_rules`]
    /// reports it for that rule and loads the others. The check also covers
    /// rules loaded from a HIR cache ([`Engine::load_hir`]) and placeholders
    /// a filter rule injects ([`Engine::apply_filter`]), naming the filter.
    /// Rules handed over already compiled ([`Engine::add_compiled_rule`])
    /// are not checked; [`CompiledRule::runtime_placeholders`] lists theirs.
    ///
    /// Off by default. Only affects rules and filters added after the call.
    pub fn set_reject_runtime_placeholders(&mut self, reject: bool) {
        self.reject_runtime_placeholders = reject;
    }

    /// Returns whether rules with runtime placeholders are refused.
    pub fn reject_runtime_placeholders(&self) -> bool {
        self.reject_runtime_placeholders
    }

    /// Set the steps one rule evaluation may spend on runtime placeholder
    /// and `fieldref` comparisons (default
    /// [`DEFAULT_RUNTIME_PLACEHOLDER_BUDGET`](crate::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET)).
    ///
    /// The comparisons count the candidates they read, the comparisons they
    /// make, and the bytes and matches their automata scan, against one
    /// budget for the whole evaluation of a rule against an event: every
    /// item, array member, and searched event value draws on it, and a
    /// field-less item spends at most
    /// [`DEFAULT_STEPS_PER_VALUE`](crate::matcher::DEFAULT_STEPS_PER_VALUE)
    /// on each value. A comparison that runs out is undecided, and so is
    /// what it decides, negations included. A rule whose condition is
    /// undecided fires with
    /// [`Evaluation::UndecidedBudget`](crate::Evaluation::UndecidedBudget),
    /// and a filter whose condition is undecided does not exclude the
    /// detection, which then carries the same marker: an inflated event can
    /// neither hide a detection nor make a filter suppress one. Each filter
    /// applied to the rule has a budget of the same size. Each evaluation
    /// that runs out is counted in
    /// [`runtime_placeholder_budget_exceeded_total`](Self::runtime_placeholder_budget_exceeded_total)
    /// and logged, naming the rule, on the 1st, 2nd, 4th, 8th, and so on.
    pub fn set_runtime_placeholder_budget(&mut self, steps: u64) {
        self.runtime_placeholder_budget = steps;
    }

    /// The steps one rule evaluation may spend on runtime placeholder and
    /// `fieldref` comparisons.
    pub fn runtime_placeholder_budget(&self) -> u64 {
        self.runtime_placeholder_budget
    }

    /// The rules whose runtime placeholder matches ran out of budget, with
    /// the evaluations in which they did, ordered by title.
    pub fn runtime_placeholder_budget_exceeded_rules(&self) -> Vec<crate::BudgetRunOut> {
        let rules = self
            .budget_exceeded_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rules
            .iter()
            .map(|((title, id), evaluations)| crate::BudgetRunOut {
                title: title.clone(),
                id: id.clone(),
                evaluations: *evaluations,
            })
            .collect()
    }

    /// Rule evaluations, one per rule and event, in which a runtime
    /// placeholder or `fieldref` comparison of the rule or of one of its
    /// filters ran out of budget, since the engine was created.
    pub fn runtime_placeholder_budget_exceeded_total(&self) -> u64 {
        self.runtime_placeholder_budget_exceeded
            .load(Ordering::Relaxed)
    }

    /// Fail with [`EvalError::RuntimePlaceholder`] when runtime placeholders
    /// are rejected and `rule` has some. When every placeholder comes from
    /// one filter applied to the rule, the error names that filter.
    pub(crate) fn check_runtime_placeholders(&self, rule: &CompiledRule) -> Result<()> {
        if !self.reject_runtime_placeholders {
            return Ok(());
        }
        let placeholders = rule.runtime_placeholders();
        if placeholders.is_empty() {
            return Ok(());
        }
        let mut sources = rule
            .detections
            .values()
            .filter(|detection| detection.reads_runtime_placeholders())
            .map(|_| None)
            .chain(
                rule.filters
                    .iter()
                    .filter(|filter| filter.reads_runtime_placeholders())
                    .map(|filter| Some(&filter.title)),
            );
        let first = sources.next().flatten();
        let named = match first {
            Some(title) if sources.all(|other| other == Some(title)) => title.clone(),
            _ => rule.title.clone(),
        };
        Err(EvalError::RuntimePlaceholder {
            rule: named,
            placeholders: placeholders.into_iter().map(str::to_string).collect(),
        })
    }

    /// Add a pipeline to the engine.
    ///
    /// Pipelines are applied to rules during `add_rule` / `add_collection`.
    /// Only affects rules added **after** this call.
    pub fn add_pipeline(&mut self, pipeline: Pipeline) {
        self.pipelines.push(pipeline);
        self.pipelines.sort_by_key(|p| p.priority);
    }

    /// Add a single parsed Sigma rule.
    ///
    /// If pipelines are set, the rule is cloned and transformed before
    /// compilation. The rule index folds the new rule incrementally; the
    /// bloom index also folds it incrementally and only triggers a full
    /// rebuild when its doubling watermark is reached, so this call is
    /// amortized O(1) per rule. With the `daachorse-index` feature
    /// enabled **and** the cross-rule AC index turned on at runtime, the
    /// call falls back to a full rebuild because the daachorse automaton
    /// has no incremental update path.
    pub fn add_rule(&mut self, rule: &SigmaRule) -> Result<()> {
        self.compile_and_store(rule)?;
        self.index_append_last_rule();
        Ok(())
    }

    /// Add many parsed Sigma rules in a single batch.
    ///
    /// Each rule is compiled (with the engine's pipelines applied, if any)
    /// and pushed onto the rule set. Compilation errors are collected and
    /// returned as `(rule_index_in_input, error)` pairs without aborting the
    /// batch; rules that did compile remain loaded. The inverted index and
    /// per-field bloom filter are rebuilt **once** at the end of the batch.
    ///
    /// Prefer this over a loop of [`Engine::add_rule`] when loading large
    /// rule sets: the per-call rebuild is O(N) in the total rule count, so
    /// per-rule adds turn a 3K-rule corpus into O(N²) work.
    pub fn add_rules<'a, I>(&mut self, rules: I) -> Vec<(usize, EvalError)>
    where
        I: IntoIterator<Item = &'a SigmaRule>,
    {
        let mut errors = Vec::new();
        for (idx, rule) in rules.into_iter().enumerate() {
            if let Err(e) = self.compile_and_store(rule) {
                errors.push((idx, e));
            }
        }
        self.rebuild_index();
        errors
    }

    /// Add all detection rules from a parsed collection, with its filters.
    ///
    /// Each filter rule is compiled once and shared by the detection rules it
    /// targets, at most [`MAX_FILTERS_PER_RULE`] per rule. The pipelines
    /// reach the filters' fields too: a filter is rewritten in the context
    /// of each rule it applies to, as conversion and pySigma do when they
    /// merge it into the rule. Correlation rules are handled by
    /// `CorrelationEngine`. The inverted index is rebuilt once after all
    /// rules are loaded.
    pub fn add_collection(&mut self, collection: &SigmaCollection) -> Result<()> {
        let mut filters = self.filter_set(collection);
        for rule in &collection.rules {
            let (ir, compiled) = self.compile_filtered(rule, &mut filters)?;
            self.store(ir, compiled);
        }
        filters.warn_unapplied();
        self.rebuild_index();
        Ok(())
    }

    /// Add the detection rules of `collection` that `keep` selects, with the
    /// collection's filters, returning `(rule_index_in_collection, error)`
    /// for each rule that failed to load instead of stopping at it.
    pub(crate) fn add_collection_rules_where(
        &mut self,
        collection: &SigmaCollection,
        keep: impl Fn(&SigmaRule) -> bool,
    ) -> Vec<(usize, EvalError)> {
        let mut filters = self.filter_set(collection);
        let mut errors = Vec::new();
        for (index, rule) in collection.rules.iter().enumerate() {
            if !keep(rule) {
                continue;
            }
            match self.compile_filtered(rule, &mut filters) {
                Ok((ir, compiled)) => self.store(ir, compiled),
                Err(error) => errors.push((index, error)),
            }
        }
        self.rebuild_index();
        errors
    }

    /// Lower and compile `rule` with the filters of its collection that
    /// apply to it attached, and check it for loading.
    fn compile_filtered(
        &self,
        rule: &SigmaRule,
        filters: &mut FilterSet<'_>,
    ) -> Result<(IrRule, CompiledRule)> {
        let ir = self.lower_with_pipelines(rule)?;
        let mut compiled = compile_to_compiled(&ir)?;
        compiled.filters = filters.for_rule(rule, &self.pipelines)?;
        self.check_loaded_rule(&compiled)?;
        Ok((ir, compiled))
    }

    /// The filters of `collection`, numbered after any filters this engine
    /// loaded before.
    pub(crate) fn filter_set<'c>(&mut self, collection: &'c SigmaCollection) -> FilterSet<'c> {
        let filters = FilterSet::new(collection, self.filter_counter);
        self.filter_counter += collection.filters.len();
        filters
    }

    /// The checks a compiled rule passes before it loads, filters attached:
    /// the `|windash` limit over the rule and its filters together, and the
    /// runtime placeholder policy.
    pub(crate) fn check_loaded_rule(&self, rule: &CompiledRule) -> Result<()> {
        check_filtered_windash(rule, 0)?;
        self.check_runtime_placeholders(rule)
    }

    /// Lower a rule to HIR (applying any configured pipelines first), compile
    /// it, and store the compiled rule, plus its HIR when retention is on.
    /// Shared by the single- and batched-add paths so they stay behaviourally
    /// identical, and so the retained HIR (`ir_rules`) tracks `rules` for
    /// [`Engine::save_hir`].
    ///
    /// Both pushes happen only after lowering and compilation succeed, so a
    /// failing rule leaves neither vector mutated.
    fn compile_and_store(&mut self, rule: &SigmaRule) -> Result<()> {
        let ir = self.lower_with_pipelines(rule)?;
        let compiled = compile_to_compiled(&ir)?;
        self.check_runtime_placeholders(&compiled)?;
        self.store(ir, compiled);
        Ok(())
    }

    fn store(&mut self, ir: IrRule, compiled: CompiledRule) {
        if self.retain_hir {
            self.ir_rules.push(ir);
        } else {
            self.unretained_hir += 1;
        }
        self.rule_sources.push(SourceKey::of(&compiled.logsource));
        self.rules.push(compiled);
    }

    /// Lower a rule to HIR, applying any configured pipelines first.
    fn lower_with_pipelines(&self, rule: &SigmaRule) -> Result<IrRule> {
        if self.pipelines.is_empty() {
            Ok(lower_rule(rule, &LowerOptions::default())?)
        } else {
            let mut transformed = rule.clone();
            apply_pipelines(&self.pipelines, &mut transformed)?;
            Ok(lower_rule(&transformed, &LowerOptions::default())?)
        }
    }

    /// Serialize the retained rule HIR to a versioned cache blob (see
    /// [`rsigma_ir::encode_rules`]).
    ///
    /// The blob captures rules added via the parsed-rule paths (`add_rule`,
    /// `add_rules`, `add_collection`, and the pipeline variants) in
    /// post-pipeline, pre-filter form. It does **not** capture filter
    /// injections (applied to the compiled rules) or rules added via
    /// [`Engine::add_compiled_rule`] / [`Engine::extend_compiled_rules`].
    /// Re-apply any filters after [`Engine::load_hir`] if the engine used them.
    ///
    /// Requires HIR retention ([`Engine::set_retain_hir`]) to have been on
    /// for every rule loaded through those paths; otherwise this returns
    /// [`EvalError::HirCache`] rather than a cache that misses rules.
    pub fn save_hir(&self) -> Result<Vec<u8>> {
        if !self.retain_hir {
            return Err(EvalError::HirCache(
                "HIR retention is off; call Engine::set_retain_hir(true) before loading rules"
                    .to_string(),
            ));
        }
        if self.unretained_hir > 0 {
            return Err(EvalError::HirCache(format!(
                "{} rules were loaded while HIR retention was off and cannot be saved",
                self.unretained_hir
            )));
        }
        Ok(rsigma_ir::encode_rules(&self.ir_rules)?)
    }

    /// Load rules from a HIR cache blob produced by [`Engine::save_hir`],
    /// compiling each into the engine and rebuilding the indexes once.
    ///
    /// Rules are appended to any already loaded, so a warm start loads into a
    /// fresh [`Engine::new`]. A blob whose schema version differs from this
    /// build's is rejected (see [`rsigma_ir::decode_rules`]). The loaded HIR
    /// is retained only when [`Engine::set_retain_hir`] is on.
    pub fn load_hir(&mut self, bytes: &[u8]) -> Result<()> {
        let rules = rsigma_ir::decode_rules(bytes)?;
        for ir in rules {
            let compiled = compile_to_compiled(&ir)?;
            self.check_runtime_placeholders(&compiled)?;
            self.store(ir, compiled);
        }
        self.rebuild_index();
        Ok(())
    }

    /// Apply this engine's pipelines to `rule` and return the rewritten rule,
    /// without compiling or loading anything.
    ///
    /// Use this to read what the configured pipelines do to a rule: the
    /// rewritten `logsource`, the conditions a pipeline injected, or which
    /// transformation ids fired. Loading a rule discards the rewritten Sigma AST
    /// and keeps only the compiled form, so this is the way to see it.
    ///
    /// The engine is not modified and no rule is added. Cost is one clone plus
    /// one pipeline pass, the same as the load path pays, so call it once per
    /// rule set load rather than per event. If only the rewritten logsource
    /// matters, read it from [`Engine::rules`] after loading instead: the
    /// compiled rules already carry it.
    pub fn transform_rule(&self, rule: &SigmaRule) -> Result<TransformedRule> {
        crate::pipeline::transform_rule(&self.pipelines, rule)
    }

    /// Apply this engine's pipelines to every detection rule in `collection`.
    ///
    /// Per-rule equivalent of [`Engine::transform_rule`], in collection order.
    pub fn transform_collection(
        &self,
        collection: &SigmaCollection,
    ) -> Result<Vec<TransformedRule>> {
        transform_collection(&self.pipelines, collection)
    }

    /// Add all detection rules from a collection, applying the given pipelines.
    ///
    /// This is a convenience method that temporarily sets pipelines, adds the
    /// collection, then clears them. The inverted index is rebuilt once after
    /// all rules and filters are loaded.
    pub fn add_collection_with_pipelines(
        &mut self,
        collection: &SigmaCollection,
        pipelines: &[Pipeline],
    ) -> Result<()> {
        let prev = std::mem::take(&mut self.pipelines);
        self.pipelines = pipelines.to_vec();
        self.pipelines.sort_by_key(|p| p.priority);
        let result = self.add_collection(collection);
        self.pipelines = prev;
        result
    }

    /// Apply a filter rule to all referenced detection rules and rebuild the index.
    ///
    /// The filter is compiled once and shared by the rules it targets. Its
    /// detections are compiled as written: the engine's pipelines
    /// transform rules when they load, and a filter applied to loaded rules
    /// comes after that. Load filters with [`Engine::add_collection`] to have
    /// the pipelines reach them. Fails with [`EvalError::TooManyFilters`],
    /// applying the filter to no rule, when a targeted rule already has
    /// [`MAX_FILTERS_PER_RULE`] filters.
    pub fn apply_filter(&mut self, filter: &FilterRule) -> Result<()> {
        self.apply_filter_no_rebuild(filter)?;
        self.rebuild_index();
        Ok(())
    }

    /// Apply a filter rule without rebuilding the index.
    /// Used internally when multiple mutations are batched.
    fn apply_filter_no_rebuild(&mut self, filter: &FilterRule) -> Result<()> {
        if filter.detection.named.is_empty() {
            return Ok(());
        }
        let fc = self.filter_counter;
        let compiled = compile_filter(
            filter,
            fc,
            namespaced_detections(filter, fc),
            &LowerOptions {
                permissive_placeholders: true,
            },
        )?;
        if self.reject_runtime_placeholders {
            let mut names = Vec::new();
            compiled.collect_placeholders(&mut names);
            if !names.is_empty() {
                names.sort_unstable();
                names.dedup();
                return Err(EvalError::RuntimePlaceholder {
                    rule: filter.title.clone(),
                    placeholders: names.into_iter().map(str::to_string).collect(),
                });
            }
        }
        self.filter_counter += 1;

        let identities: Vec<_> = self
            .rules
            .iter()
            .map(|rule| (rule.id.as_deref(), rule.name.as_deref()))
            .collect();
        let stable = stable_references(filter, &identities);
        let targets: Vec<usize> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                filter_targets(
                    filter,
                    &stable,
                    &FilterTarget {
                        id: rule.id.as_deref(),
                        name: rule.name.as_deref(),
                        title: &rule.title,
                        logsource: &rule.logsource,
                    },
                )
            })
            .map(|(index, _)| index)
            .collect();
        for &index in &targets {
            let rule = &self.rules[index];
            if rule.filters.len() >= MAX_FILTERS_PER_RULE {
                return Err(too_many_filters(rule.label(), filter));
            }
            check_filtered_windash(rule, compiled.windash_variants)?;
        }

        if targets.is_empty() {
            filters::warn_unapplied_filter(filter);
        }
        let compiled = std::sync::Arc::new(compiled);
        for index in targets {
            self.rules[index]
                .filters
                .push(std::sync::Arc::clone(&compiled));
        }
        Ok(())
    }

    /// Add a pre-compiled rule directly. The rule index folds the new
    /// rule incrementally; the bloom index also folds it incrementally
    /// and only triggers a full rebuild when its doubling watermark is
    /// reached, so this call is amortized O(1) per rule. With the
    /// cross-rule AC index enabled (`daachorse-index` feature, runtime
    /// toggle), this falls back to a full rebuild because daachorse has
    /// no incremental update path.
    pub fn add_compiled_rule(&mut self, rule: CompiledRule) {
        self.rule_sources.push(SourceKey::of(&rule.logsource));
        self.rules.push(rule);
        self.index_append_last_rule();
    }

    /// Add many pre-compiled rules in a single batch. The inverted index
    /// and bloom filter are rebuilt exactly once at the end, regardless of
    /// how many rules are appended.
    pub fn extend_compiled_rules<I>(&mut self, rules: I)
    where
        I: IntoIterator<Item = CompiledRule>,
    {
        for rule in rules {
            self.rule_sources.push(SourceKey::of(&rule.logsource));
            self.rules.push(rule);
        }
        self.rebuild_index();
    }

    /// Rebuild every per-engine index from the current rule set.
    ///
    /// Used by batched rule loads (`add_rules`, `extend_compiled_rules`,
    /// `add_collection`) and by mutations that rewrite existing rules
    /// (`apply_filter`), where rebuilding once over the final shape is
    /// cheaper than maintaining incremental state across mutations. The
    /// single-rule paths use [`Engine::index_append_last_rule`] instead.
    fn rebuild_index(&mut self) {
        self.rule_index = CandidateIndex::build(&self.rules);
        self.bloom_index = match self.bloom_max_bytes {
            Some(budget) => FieldBloomIndex::build_with_budget(&self.rules, budget),
            None => FieldBloomIndex::build(&self.rules),
        };
        #[cfg(feature = "daachorse-index")]
        {
            self.cross_rule_ac_index = if self.cross_rule_ac_enabled {
                cross_rule_ac::CrossRuleAcIndex::build(&self.rules)
            } else {
                cross_rule_ac::CrossRuleAcIndex::empty()
            };
        }
    }

    /// Fold the rule most recently pushed onto `self.rules` into the
    /// inverted and bloom indexes incrementally. Cost is bounded by the
    /// new rule's detection tree size, not by the total rule count.
    ///
    /// The bloom index periodically forces a full rebuild via its
    /// doubling watermark to re-enforce the memory budget and reset the
    /// FPR drift that incremental inserts accumulate. Cross-rule AC
    /// (daachorse) has no incremental story, so when it is enabled this
    /// call falls back to [`Engine::rebuild_index`].
    fn index_append_last_rule(&mut self) {
        #[cfg(feature = "daachorse-index")]
        {
            if self.cross_rule_ac_enabled {
                self.rebuild_index();
                return;
            }
        }

        let new_idx = self.rules.len() - 1;
        let rule = &self.rules[new_idx];
        self.rule_index.append_rule(new_idx, rule);
        self.bloom_index.append_rule(rule);

        // Both indexes carry an automaton that cannot absorb a single rule in
        // place, so each parks the affected rules in a conservative fallback
        // and clears it at its own doubling watermark.
        if self.rule_index.should_rebuild(self.rules.len()) {
            self.rule_index = CandidateIndex::build(&self.rules);
        }
        if self.bloom_index.should_rebuild(self.rules.len()) {
            self.bloom_index = match self.bloom_max_bytes {
                Some(budget) => FieldBloomIndex::build_with_budget(&self.rules, budget),
                None => FieldBloomIndex::build(&self.rules),
            };
        }
    }

    /// Evaluate an event against candidate rules using the inverted index.
    ///
    /// When a logsource extractor is configured (see
    /// [`Engine::set_logsource_extractor`]) the event's logsource is derived
    /// from it and used for conflict-based pruning.
    pub fn evaluate<E: Event>(&self, event: &E) -> Vec<EvaluationResult>
    where
        L: ExtractLogSource<E>,
    {
        self.evaluate_identified(event)
            .0
            .into_iter()
            .map(|identified| identified.result)
            .collect()
    }

    pub(crate) fn evaluate_identified<E: Event>(
        &self,
        event: &E,
    ) -> (Vec<IdentifiedEvaluation>, Option<LogSource>)
    where
        L: ExtractLogSource<E>,
    {
        let event_logsource = self
            .logsource_extractor
            .as_ref()
            .map(|ex| ex.extract(event));
        let detections = self.evaluate_identified_inner(event, event_logsource.as_ref());
        (detections, event_logsource)
    }

    /// Evaluate an event with a caller-resolved event logsource for
    /// conflict-based pruning, bypassing the engine's own extractor.
    ///
    /// The schema router uses this to feed a per-event logsource resolved from
    /// the event's explicit fields plus the recognized schema's implied
    /// logsource, so cross-product rules are pruned even when the event carries
    /// no explicit `product`/`service`/`category` field. Pruning is
    /// conflict-based: a rule is skipped only when a dimension is set on both
    /// the rule and `event_logsource` and the values differ.
    pub fn evaluate_pruned<E: Event>(
        &self,
        event: &E,
        event_logsource: &LogSource,
    ) -> Vec<EvaluationResult> {
        self.evaluate_pruned_identified(event, event_logsource)
            .0
            .into_iter()
            .map(|identified| identified.result)
            .collect()
    }

    pub(crate) fn evaluate_pruned_identified<E: Event>(
        &self,
        event: &E,
        event_logsource: &LogSource,
    ) -> (Vec<IdentifiedEvaluation>, Option<LogSource>) {
        (
            self.evaluate_identified_inner(event, Some(event_logsource)),
            Some(event_logsource.clone()),
        )
    }

    fn evaluate_identified_inner<E: Event>(
        &self,
        event: &E,
        event_logsource: Option<&LogSource>,
    ) -> Vec<IdentifiedEvaluation> {
        if self.bloom_prefilter {
            let bloom = BloomCache::new(&self.bloom_index, event);
            self.evaluate_candidates(event, event_logsource, &bloom)
        } else {
            // `NoBloom` is zero-sized, so this instantiation compiles to the
            // same straight-line code as an engine without a bloom filter.
            self.evaluate_candidates(event, event_logsource, &bloom_index::NoBloom)
        }
    }

    /// Build the cross-rule AC keep-mask for `event`, or `None` when the
    /// cross-rule index is disabled or empty (no filtering needed).
    ///
    /// `Some(mask)` answers "should this rule survive the cross-rule AC
    /// filter": `mask[idx] = true` means keep, `false` means drop.
    /// Non-AC-prunable rules are always kept.
    #[cfg(feature = "daachorse-index")]
    fn cross_rule_ac_keep_mask<E: Event>(&self, event: &E) -> Option<Vec<bool>> {
        if !self.cross_rule_ac_enabled || self.cross_rule_ac_index.is_empty() {
            return None;
        }
        let mut hits = vec![false; self.rules.len()];
        self.cross_rule_ac_index.mark_hits(event, &mut hits);
        // Compose: keep = !ac_prunable OR ac_hit. The index and the rule
        // slice are kept aligned by `rebuild_index`.
        for (idx, slot) in hits.iter_mut().enumerate() {
            if !self.cross_rule_ac_index.is_prunable(idx) {
                *slot = true;
            }
        }
        Some(hits)
    }

    #[cfg(not(feature = "daachorse-index"))]
    #[inline(always)]
    fn cross_rule_ac_keep_mask<E: Event>(&self, _event: &E) -> Option<Vec<bool>> {
        None
    }

    /// Pick the candidate rule set for `event`. When a logsource extractor
    /// produced an event logsource, the product-partitioned index drops
    /// always-evaluated rules of a conflicting product; otherwise the full
    /// candidate set is returned (zero behaviour change when pruning is off).
    fn logsource_candidates<E: Event>(
        &self,
        event: &E,
        event_logsource: Option<&LogSource>,
    ) -> Vec<usize> {
        match event_logsource {
            Some(ls) => {
                // Observability: count the fail-open case (no logsource at all)
                // and the always-evaluated rules pruned by product conflict.
                if ls.product.is_none() && ls.service.is_none() && ls.category.is_none() {
                    self.logsource_absent.fetch_add(1, Ordering::Relaxed);
                }
                let pruned = self
                    .rule_index
                    .conflicting_unindexable_count(ls.product.as_deref());
                if pruned > 0 {
                    self.logsource_pruned
                        .fetch_add(pruned as u64, Ordering::Relaxed);
                }
                self.rule_index
                    .candidates_with_logsource(event, ls.product.as_deref())
            }
            None => self.rule_index.candidates(event),
        }
    }

    fn evaluate_candidates<E: Event, B: BloomLookup>(
        &self,
        event: &E,
        event_logsource: Option<&LogSource>,
        bloom: &B,
    ) -> Vec<IdentifiedEvaluation> {
        let keep = self.cross_rule_ac_keep_mask(event);
        // `event_logsource` is `None` (the default) unless pruning is enabled,
        // leaving the loop's behaviour unchanged.
        let candidates = self.logsource_candidates(event, event_logsource);
        let mut results = Vec::new();
        let mut pruned = 0u64;
        let mut filters = FilterVerdicts::default();
        for idx in candidates {
            if let Some(ref mask) = keep
                && !mask[idx]
            {
                continue;
            }
            let rule = &self.rules[idx];
            if let Some(event_ls) = event_logsource
                && !logsource_compatible(&rule.logsource, event_ls)
            {
                pruned += 1;
                continue;
            }
            if let Some(m) = self.evaluate_one(rule, event, bloom, &mut filters) {
                results.push(IdentifiedEvaluation {
                    result: m,
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    source: self.rule_sources[idx],
                });
            }
        }
        self.record_logsource_pruned(pruned);
        results
    }

    /// Evaluate one rule, attaching the event when `include_event` is set.
    /// `filters` keeps the verdicts of the filters evaluated against `event`
    /// for the other rules they apply to.
    fn evaluate_one<E: Event, B: BloomLookup>(
        &self,
        rule: &CompiledRule,
        event: &E,
        bloom: &B,
        filters: &mut FilterVerdicts,
    ) -> Option<EvaluationResult> {
        let evaluation = evaluate_rule_with_bloom(
            rule,
            event,
            bloom,
            self.match_detail,
            self.runtime_placeholder_budget,
            filters,
        );
        if evaluation.ran_out {
            self.record_budget_exceeded(rule);
        }
        let mut m = evaluation.result?;
        if self.include_event
            && let Some(d) = m.as_detection_mut()
            && d.event.is_none()
        {
            d.event = Some(event.to_json());
        }
        Some(m)
    }

    /// Count one evaluation of `rule` in which a runtime placeholder or
    /// `fieldref` comparison ran out of budget, logging when the total
    /// reaches a power of two.
    fn record_budget_exceeded(&self, rule: &CompiledRule) {
        let after = self
            .runtime_placeholder_budget_exceeded
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        *self
            .budget_exceeded_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((rule.title.clone(), rule.id.clone()))
            .or_insert(0) += 1;
        if after.is_power_of_two() {
            let id = rule
                .id
                .as_deref()
                .map(|id| format!(" ({id})"))
                .unwrap_or_default();
            log::warn!(
                "rule '{}'{id} ran out of its runtime placeholder budget of {} steps; a rule left \
                 undecided fires with evaluation undecided_budget and a filter left undecided does \
                 not exclude ({} run-outs so far)",
                rule.title,
                self.runtime_placeholder_budget,
                after
            );
        }
    }

    /// Fold one event's residual logsource-conflict tally into the counter.
    ///
    /// Kept out of the loop so a conflicting rule costs an increment on a
    /// local rather than an atomic.
    fn record_logsource_pruned(&self, pruned: u64) {
        if pruned > 0 {
            self.logsource_pruned.fetch_add(pruned, Ordering::Relaxed);
        }
    }

    /// Evaluate an event against candidate rules matching the given logsource.
    ///
    /// Uses the inverted index for candidate pre-filtering, then applies the
    /// logsource constraint. Only rules whose logsource is compatible with
    /// `event_logsource` are evaluated.
    pub fn evaluate_with_logsource<E: Event>(
        &self,
        event: &E,
        event_logsource: &LogSource,
    ) -> Vec<EvaluationResult> {
        if self.bloom_prefilter {
            let bloom = BloomCache::new(&self.bloom_index, event);
            self.evaluate_matching_logsource(event, event_logsource, &bloom)
        } else {
            self.evaluate_matching_logsource(event, event_logsource, &bloom_index::NoBloom)
        }
    }

    fn evaluate_matching_logsource<E: Event, B: BloomLookup>(
        &self,
        event: &E,
        event_logsource: &LogSource,
        bloom: &B,
    ) -> Vec<EvaluationResult> {
        let keep = self.cross_rule_ac_keep_mask(event);
        let mut results = Vec::new();
        let mut filters = FilterVerdicts::default();
        for idx in self.rule_index.candidates(event) {
            if let Some(ref mask) = keep
                && !mask[idx]
            {
                continue;
            }
            let rule = &self.rules[idx];
            if logsource_matches(&rule.logsource, event_logsource)
                && let Some(m) = self.evaluate_one(rule, event, bloom, &mut filters)
            {
                results.push(m);
            }
        }
        results
    }

    /// Reference evaluator: evaluate every loaded rule, bypassing the
    /// candidate index, the cross-rule AC keep-mask, and the bloom
    /// pre-filter.
    ///
    /// This is the differential oracle for every pre-filter layer. It is
    /// authoritative by construction, because it applies nothing but
    /// [`evaluate_rule_with_bloom`] and the same logsource-conflict rule the
    /// production path applies to a surviving candidate. Any disagreement
    /// with [`Engine::evaluate`] is therefore a pre-filter bug: a pre-filter
    /// may only ever over-approximate the candidate set.
    ///
    /// Results come back in ascending rule order. Callers comparing against
    /// [`Engine::evaluate`] must compare order-insensitively, since candidate
    /// iteration order is not part of the engine's contract.
    #[cfg(test)]
    pub(crate) fn evaluate_full_scan<E: Event>(&self, event: &E) -> Vec<EvaluationResult>
    where
        L: ExtractLogSource<E>,
    {
        let event_logsource = self
            .logsource_extractor
            .as_ref()
            .map(|ex| ex.extract(event));
        self.full_scan_filtered(event, |rule| match event_logsource.as_ref() {
            Some(event_ls) => logsource_compatible(&rule.logsource, event_ls),
            None => true,
        })
    }

    /// [`Engine::evaluate_full_scan`] for the caller-resolved-logsource path,
    /// mirroring [`Engine::evaluate_pruned`]'s conflict-based filtering.
    #[cfg(test)]
    pub(crate) fn evaluate_pruned_full_scan<E: Event>(
        &self,
        event: &E,
        event_logsource: &LogSource,
    ) -> Vec<EvaluationResult> {
        self.full_scan_filtered(event, |rule| {
            logsource_compatible(&rule.logsource, event_logsource)
        })
    }

    /// [`Engine::evaluate_full_scan`] for the strict-routing path, mirroring
    /// [`Engine::evaluate_with_logsource`]'s use of `logsource_matches`.
    #[cfg(test)]
    pub(crate) fn evaluate_with_logsource_full_scan<E: Event>(
        &self,
        event: &E,
        event_logsource: &LogSource,
    ) -> Vec<EvaluationResult> {
        self.full_scan_filtered(event, |rule| {
            logsource_matches(&rule.logsource, event_logsource)
        })
    }

    #[cfg(test)]
    fn full_scan_filtered<E: Event>(
        &self,
        event: &E,
        keep: impl Fn(&CompiledRule) -> bool,
    ) -> Vec<EvaluationResult> {
        let mut results = Vec::new();
        let mut filters = FilterVerdicts::default();
        for rule in &self.rules {
            if !keep(rule) {
                continue;
            }
            if let Some(m) = self.evaluate_one(rule, event, &bloom_index::NoBloom, &mut filters) {
                results.push(m);
            }
        }
        results
    }

    /// Evaluate a batch of events, returning per-event match results.
    ///
    /// When the `parallel` feature is enabled, events are evaluated concurrently
    /// using rayon's work-stealing thread pool. Otherwise, falls back to
    /// sequential evaluation.
    pub fn evaluate_batch<E: Event + Sync>(&self, events: &[&E]) -> Vec<Vec<EvaluationResult>>
    where
        L: ExtractLogSource<E> + Sync,
    {
        crate::parallel::map_ordered(events, |e| self.evaluate(e))
    }

    /// Number of rules loaded in the engine.
    /// Access the [`SourceKey`] of every loaded rule, index-aligned with
    /// [`Engine::rules`].
    pub(crate) fn rule_sources(&self) -> &[SourceKey] {
        &self.rule_sources
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Access the compiled rules.
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// The loaded rules that fill `expand` placeholders from event fields at
    /// match time, in load order. See [`CompiledRule::runtime_placeholders`].
    pub fn rules_with_runtime_placeholders(&self) -> Vec<RuntimePlaceholderRule> {
        self.rules
            .iter()
            .filter_map(CompiledRule::runtime_placeholder_rule)
            .collect()
    }

    /// Resolve a rule key (an id, or a title for a rule without one) to the
    /// documentation of every loaded rule that carries it.
    pub fn rule_metadata(&self, key: &str) -> RuleMetadataLookup {
        let mut variants = Vec::new();
        self.collect_rule_metadata(key, &mut variants);
        RuleMetadataLookup::from_variants(variants)
    }

    pub(crate) fn collect_rule_metadata(&self, key: &str, out: &mut Vec<RuleBundleMetadata>) {
        crate::rule_metadata::matching_detections(&self.rules, key, out);
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}
