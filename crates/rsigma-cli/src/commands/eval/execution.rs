//! Group adjacent files by effective engine settings, keeping one output
//! stream and one set of counters for the invocation.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use rsigma_eval::{
    BudgetRunOut, EvaluationResult, FieldObserver, JsonEvent, SchemaPruning, UnitEngine,
};

use super::{EngineSetup, Engines, MatchRenderer, dump_correlation_snapshot, print_schema_pruning};
use crate::EventFilter;
use crate::commands::corpus::{CorpusFile, CorpusKind};
use crate::commands::eval_input::EventSource;
use crate::commands::eval_stream::{
    CorrelationProcessor, DetectionProcessor, EventProcessor, LineInput, RoutingProcessor,
    RulesetsProcessor, stream_events, stream_files,
};
use crate::commands::evtx::EvtxShape;

pub(super) struct Stream<'a> {
    pub event_filter: EventFilter,
    pub input_format: String,
    pub syslog_tz: String,
    pub syslog_strip_bom: bool,
    pub observer: Option<&'a FieldObserver>,
}

impl Stream<'_> {
    pub(super) fn run(
        &self,
        source: EventSource,
        setup: &EngineSetup,
        renderer: &mut MatchRenderer,
    ) -> bool {
        let stateful = setup
            .rules
            .iter()
            .any(|unit| setup.uses_correlation_engine(unit));
        let files: &[CorpusFile] = match &source {
            EventSource::Files(files, _) => files,
            _ => &[],
        };
        let corpus_shape = input_shape(&source);
        let mut totals = Totals::default();
        if setup.named {
            for unit in &setup.rules {
                totals.by_name.insert(unit.label.clone(), Counts::default());
            }
        }

        // A mixed corpus needs a second detection engine only when EVTX
        // supplies a Windows fallback that other inputs must not inherit.
        let mut ordinary = None;
        let mut windows = None;
        let mut first = true;
        let mut run_group = |group: &[CorpusFile]| {
            // Only stateless engines without a format-specific extractor
            // can span both kinds, so the first file determines settings.
            let shape = corpus_shape.filter(|_| {
                group
                    .first()
                    .is_some_and(|file| file.kind == CorpusKind::Evtx)
            });
            let slot = if shape.is_some() && setup.evtx_extractor.is_some() {
                &mut windows
            } else {
                &mut ordinary
            };
            let engines = slot.get_or_insert_with(|| setup.compile(shape));
            if first {
                engines.report_loaded(setup, renderer.ctx(), corpus_shape);
                if renderer.ctx().show_stats() {
                    totals.pruning = match &*engines {
                        Engines::Direct(UnitEngine::Routed(router)) => {
                            router.schema_pruning_summary()
                        }
                        Engines::Named(engines) => engines.schema_pruning_summary(),
                        _ => Vec::new(),
                    };
                }
                first = false;
            }
            if !matches!(source, EventSource::Files(..)) || !group.is_empty() {
                self.evaluate(&source, group, engines, renderer, &mut totals);
            }
            // Finalization drains pending events but does not clear windows,
            // suppression, or clocks. Drop the old store before compiling again.
            if stateful && files.len() > 1 {
                if setup.dump_correlation_state && (setup.named || setup.routing.is_none()) {
                    eprintln!("Input file: {}", group[0].path.display());
                }
                totals.collect(engines, setup);
                *slot = None;
            }
        };

        if files.is_empty() {
            // Stdin, inline JSON, or an empty directory (still validate rules).
            run_group(&[]);
        } else {
            for group in files.chunk_by(|a, b| {
                !stateful
                    && (setup.evtx_extractor.is_none()
                        || (a.kind == CorpusKind::Evtx) == (b.kind == CorpusKind::Evtx))
            }) {
                run_group(group);
            }
        }
        // Direct eval historically prints its stats before the state dump.
        if !setup.named && renderer.ctx().show_stats() {
            totals.report(&source, setup, stateful);
        }
        for engines in [ordinary, windows].into_iter().flatten() {
            totals.collect(&engines, setup);
        }
        if setup.named && renderer.ctx().show_stats() {
            totals.report(&source, setup, stateful);
        }
        setup.options.report_budget_run_outs(&totals.budget);
        totals.matches.detections > 0 || totals.matches.correlations > 0
    }

    fn evaluate(
        &self,
        source: &EventSource,
        files: &[CorpusFile],
        engines: &mut Engines,
        renderer: &mut MatchRenderer,
        totals: &mut Totals,
    ) {
        let progress = renderer.ctx().show_progress();
        let mut emit = |result: &EvaluationResult| {
            totals.matches.record(result);
            if let Some(name) = &result.header.ruleset
                && let Some(counts) = totals.by_name.get_mut(name)
            {
                counts.record(result);
            }
            renderer.emit(result);
        };
        totals.events += match engines {
            Engines::Direct(UnitEngine::Detection(engine)) => self.process(
                source,
                files,
                &mut DetectionProcessor { engine },
                &mut emit,
                progress,
                true,
            ),
            Engines::Direct(UnitEngine::Correlation(engine)) => self.process(
                source,
                files,
                &mut CorrelationProcessor { engine },
                &mut emit,
                progress,
                false,
            ),
            Engines::Direct(UnitEngine::Routed(router)) => {
                let mut processor = RoutingProcessor::new(router);
                let events = self.process(source, files, &mut processor, &mut emit, false, false);
                totals.unknown += processor.unknown;
                totals.dropped += processor.dropped + processor.errored;
                if matches!(source, EventSource::SingleJson(_)) {
                    1
                } else {
                    events
                }
            }
            Engines::Named(engines) => self.process(
                source,
                files,
                &mut RulesetsProcessor { engines },
                &mut emit,
                progress,
                false,
            ),
            Engines::Direct(_) => unreachable!("unexpected engine built by eval"),
        };
    }

    fn process(
        &self,
        source: &EventSource,
        files: &[CorpusFile],
        processor: &mut impl EventProcessor,
        emit: &mut dyn FnMut(&EvaluationResult),
        progress: bool,
        report_empty_filter: bool,
    ) -> u64 {
        match source {
            EventSource::Files(_, evtx) => stream_files(
                files,
                *evtx,
                &self.event_filter,
                &self.input_format,
                &self.syslog_tz,
                self.syslog_strip_bom,
                self.observer,
                processor,
                emit,
            ),
            EventSource::Stdin => stream_events(
                LineInput::stream(io::stdin().lock()),
                &self.event_filter,
                &self.input_format,
                &self.syslog_tz,
                self.syslog_strip_bom,
                self.observer,
                processor,
                emit,
            ),
            EventSource::SingleJson(json) => {
                let value = rsigma_eval::event::parse_json(json).expect("preflighted JSON event");
                let payloads = crate::apply_event_filter(value, &self.event_filter);
                if progress && report_empty_filter && payloads.is_empty() {
                    eprintln!("No matches.");
                }
                for payload in &payloads {
                    let event = JsonEvent::borrow(payload);
                    if let Some(observer) = self.observer {
                        observer.observe(&event);
                    }
                    let mut matched = false;
                    processor.process(&event, &mut |result| {
                        matched = true;
                        emit(result);
                    });
                    if progress && !matched {
                        eprintln!("No matches.");
                    }
                }
                processor.finish(emit);
                payloads.len() as u64
            }
        }
    }
}

fn input_shape(source: &EventSource) -> Option<EvtxShape> {
    #[cfg(feature = "evtx")]
    if let EventSource::Files(files, evtx) = source
        && files.iter().any(|file| file.kind == CorpusKind::Evtx)
    {
        return Some(evtx.evtx_shape);
    }
    #[cfg(not(feature = "evtx"))]
    let _ = source;
    None
}

#[derive(Default)]
struct Counts {
    detections: u64,
    correlations: u64,
    skipped: u64,
}

impl Counts {
    fn record(&mut self, result: &EvaluationResult) {
        if result.is_correlation() {
            self.correlations += 1;
        } else {
            self.detections += 1;
        }
    }
}

#[derive(Default)]
struct Totals {
    events: u64,
    matches: Counts,
    unknown: u64,
    dropped: u64,
    by_name: HashMap<Arc<str>, Counts>,
    budget: Vec<BudgetRunOut>,
    pruning: Vec<SchemaPruning>,
}

impl Totals {
    /// Read cumulative counters exactly once, just before discarding an engine.
    fn collect(&mut self, engines: &Engines, setup: &EngineSetup) {
        let budget = match engines {
            Engines::Direct(engine) => {
                if setup.dump_correlation_state
                    && let UnitEngine::Correlation(engine) = engine
                {
                    dump_correlation_snapshot(engine);
                }
                engine.runtime_placeholder_budget_exceeded_rules()
            }
            Engines::Named(engines) => {
                if setup.dump_correlation_state {
                    match serde_json::to_string_pretty(&engines.introspect()) {
                        Ok(json) => eprintln!("--- correlation state snapshot ---\n{json}"),
                        Err(e) => eprintln!("failed to serialize correlation state snapshot: {e}"),
                    }
                }
                let routes = engines.route_counts();
                self.unknown += routes.unknown;
                self.dropped += routes.dropped + routes.errored;
                for (name, skipped) in engines.skipped_totals() {
                    if let Some(counts) = self.by_name.get_mut(&name) {
                        counts.skipped += skipped;
                    }
                }
                BudgetRunOut::merge(
                    engines
                        .units()
                        .iter()
                        .map(|unit| unit.engine.runtime_placeholder_budget_exceeded_rules()),
                )
            }
        };
        if !budget.is_empty() {
            self.budget = BudgetRunOut::merge([std::mem::take(&mut self.budget), budget]);
        }
    }

    fn report(&self, source: &EventSource, setup: &EngineSetup, stateful: bool) {
        let events = self.events;
        let det = self.matches.detections;
        let corr = self.matches.correlations;
        if setup.named || setup.routing.is_some() {
            eprintln!(
                "Processed {events} events, {det} detection matches, {corr} correlation matches, {} unknown schema, {} dropped.",
                self.unknown, self.dropped
            );
            if setup.named {
                for unit in &setup.rules {
                    let name = &unit.label;
                    let counts = &self.by_name[name];
                    let det = counts.detections;
                    let corr = counts.correlations;
                    if unit.when_schemas.is_empty() {
                        eprintln!(
                            "ruleset {name}: {det} detection matches, {corr} correlation matches"
                        );
                    } else {
                        eprintln!(
                            "ruleset {name}: {det} detection matches, {corr} correlation matches, {} events skipped by when",
                            counts.skipped
                        );
                    }
                }
            }
            print_schema_pruning(&self.pruning);
        } else if !matches!(source, EventSource::SingleJson(_)) {
            let label = match source {
                EventSource::Files(files, _)
                    if !files.is_empty() && files.iter().all(|f| f.kind == CorpusKind::Evtx) =>
                {
                    "EVTX records"
                }
                _ => "events",
            };
            if stateful {
                eprintln!(
                    "Processed {events} {label}, {det} detection matches, {corr} correlation matches."
                );
            } else {
                eprintln!("Processed {events} {label}, {det} matches.");
            }
        }
    }
}
