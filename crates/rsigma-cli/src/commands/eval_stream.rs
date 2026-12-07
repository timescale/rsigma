//! Shared, format-aware event stream loop.
//!
//! Both `engine eval` and `rule backtest` read a corpus (NDJSON, syslog,
//! plain, logfmt, CEF, or EVTX), parse each record into an [`Event`], apply
//! the optional jq/JSONPath filter, optionally feed the field observer, and
//! evaluate the result through an engine. The only thing that differs between
//! the two commands is what happens with each [`EvaluationResult`]: eval
//! renders it, backtest accumulates per-rule counters.
//!
//! This module owns the parsing/filtering/observation half so the two
//! commands cannot drift on input handling. The per-result half is supplied
//! by the caller as a `FnMut(&EvaluationResult)` callback, and the choice of
//! engine is abstracted behind [`EventProcessor`].

use std::borrow::Cow;
use std::io::{BufRead, ErrorKind, Read};

use rsigma_eval::{
    CorrelationEngine, Engine, EvaluationResult, Event, FieldObserver, JsonEvent, RouteOutcome,
    RulesetEngines, SchemaRouter,
};

use crate::EventFilter;

/// Drives a single decoded event through one of the two engine kinds.
///
/// The stateful [`CorrelationEngine`] and the stateless [`Engine`] expose
/// different evaluation methods (`process_event` vs `evaluate`); this trait
/// hides that difference so the stream loop is engine-agnostic. Each produced
/// [`EvaluationResult`] is forwarded to `on_result` in evaluation order.
pub(crate) trait EventProcessor {
    fn process<E: Event>(&mut self, event: &E, on_result: &mut dyn FnMut(&EvaluationResult));

    /// Finish a finite input: fire anything the engine holds until the end of
    /// the observation. Detection-only processors have nothing to finish.
    fn finish(&mut self, _on_result: &mut dyn FnMut(&EvaluationResult)) {}
}

/// [`EventProcessor`] backed by a stateful correlation engine.
pub(crate) struct CorrelationProcessor<'a> {
    pub engine: &'a mut CorrelationEngine,
}

impl EventProcessor for CorrelationProcessor<'_> {
    fn process<E: Event>(&mut self, event: &E, on_result: &mut dyn FnMut(&EvaluationResult)) {
        for m in &self.engine.process_event(event) {
            on_result(m);
        }
    }

    fn finish(&mut self, on_result: &mut dyn FnMut(&EvaluationResult)) {
        for m in &self.engine.finalize() {
            on_result(m);
        }
    }
}

/// [`EventProcessor`] backed by a stateless detection engine.
pub(crate) struct DetectionProcessor<'a> {
    pub engine: &'a Engine,
}

impl EventProcessor for DetectionProcessor<'_> {
    fn process<E: Event>(&mut self, event: &E, on_result: &mut dyn FnMut(&EvaluationResult)) {
        for m in &self.engine.evaluate(event) {
            on_result(m);
        }
    }
}

/// [`EventProcessor`] backed by a [`SchemaRouter`]: classifies each event and
/// dispatches it to the per-schema engine plus shared correlation. Tracks the
/// unknown / dropped / errored outcome counts for the end-of-run summary.
pub(crate) struct RoutingProcessor<'a> {
    router: &'a mut SchemaRouter,
    pub unknown: u64,
    pub dropped: u64,
    pub errored: u64,
}

impl<'a> RoutingProcessor<'a> {
    pub fn new(router: &'a mut SchemaRouter) -> Self {
        Self {
            router,
            unknown: 0,
            dropped: 0,
            errored: 0,
        }
    }
}

impl EventProcessor for RoutingProcessor<'_> {
    fn process<E: Event>(&mut self, event: &E, on_result: &mut dyn FnMut(&EvaluationResult)) {
        let routed = self.router.route(event);
        match routed.outcome {
            RouteOutcome::Evaluated => {}
            RouteOutcome::EvaluatedUnknown => self.unknown += 1,
            RouteOutcome::Dropped => {
                self.dropped += 1;
                return;
            }
            RouteOutcome::Errored => {
                self.errored += 1;
                return;
            }
        }
        for m in &routed.results {
            on_result(m);
        }
    }

    fn finish(&mut self, on_result: &mut dyn FnMut(&EvaluationResult)) {
        for m in &self.router.finalize() {
            on_result(m);
        }
    }
}

/// [`EventProcessor`] backed by several named rulesets. Each unit stamps its
/// name on the results it produces.
pub(crate) struct RulesetsProcessor<'a> {
    pub engines: &'a mut RulesetEngines,
}

impl EventProcessor for RulesetsProcessor<'_> {
    fn process<E: Event>(&mut self, event: &E, on_result: &mut dyn FnMut(&EvaluationResult)) {
        for m in &self.engines.process_event(event) {
            on_result(m);
        }
    }

    fn finish(&mut self, on_result: &mut dyn FnMut(&EvaluationResult)) {
        for m in &self.engines.finalize() {
            on_result(m);
        }
    }
}

/// Feed one event to the observer if one is configured; no-op otherwise.
/// Inlined to keep the disabled path a single null-pointer check.
#[inline]
fn observe_event<E: Event + ?Sized>(observer: Option<&FieldObserver>, event: &E) {
    if let Some(observer) = observer {
        observer.observe(event);
    }
}

/// Longest line the stream loop evaluates, not counting the terminator. The
/// same cap the daemon applies to stdin, Unix socket, and HTTP lines.
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Stream lines from `reader` through `processor` with format-aware parsing,
/// invoking `on_result` for each evaluation result.
///
/// Returns the number of lines read (events), matching the historical eval
/// "Processed N events" semantics: blank and over-long lines are counted but
/// skipped before evaluation. A line that is not valid UTF-8 is evaluated
/// with the invalid bytes replaced, as the daemon does. A read error ends the
/// stream after the lines before it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_events<P: EventProcessor>(
    mut reader: impl BufRead,
    event_filter: &EventFilter,
    input_format_str: &str,
    syslog_tz_str: &str,
    syslog_strip_bom: bool,
    observe: Option<&FieldObserver>,
    processor: &mut P,
    on_result: &mut dyn FnMut(&EvaluationResult),
) -> u64 {
    let mut line_num = 0u64;

    #[cfg(feature = "daemon")]
    let format =
        crate::commands::parse_input_format(input_format_str, syslog_tz_str, syslog_strip_bom)
            .unwrap_or_else(|message| {
                eprintln!("{message}");
                std::process::exit(crate::exit_code::CONFIG_ERROR);
            });
    #[cfg(not(feature = "daemon"))]
    let _ = (input_format_str, syslog_tz_str, syslog_strip_bom);

    let mut buf = Vec::new();
    loop {
        buf.clear();
        // Room for the longest line plus its `\r\n`, so a longer one is seen
        // as unterminated.
        let limit = MAX_LINE_BYTES as u64 + 2;
        let read = match (&mut reader).take(limit).read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("Error reading input after line {line_num}: {e}");
                break;
            }
        };
        line_num += 1;
        let terminated = buf.last() == Some(&b'\n');
        if !terminated && read as u64 == limit {
            eprintln!("Skipping line {line_num}: longer than {MAX_LINE_BYTES} bytes");
            if let Err(e) = reader.skip_until(b'\n') {
                eprintln!("Error reading input after line {line_num}: {e}");
                break;
            }
            continue;
        }
        if terminated {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
        }
        if buf.len() > MAX_LINE_BYTES {
            eprintln!("Skipping line {line_num}: longer than {MAX_LINE_BYTES} bytes");
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        if let Cow::Owned(_) = line {
            eprintln!("Line {line_num} is not valid UTF-8; invalid bytes were replaced");
        }

        if line.trim().is_empty() {
            continue;
        }

        // Format-aware parsing: use rsigma-runtime's input adapters when
        // available (the `daemon` feature), JSON-only otherwise.
        #[cfg(feature = "daemon")]
        process_line(processor, &line, &format, event_filter, observe, on_result);
        #[cfg(not(feature = "daemon"))]
        process_line_json(processor, &line, event_filter, observe, on_result);
    }

    processor.finish(on_result);
    line_num
}

/// Parse one line with the configured format adapter and evaluate it.
#[cfg(feature = "daemon")]
fn process_line<P: EventProcessor>(
    processor: &mut P,
    line: &str,
    format: &rsigma_runtime::InputFormat,
    event_filter: &EventFilter,
    observe: Option<&FieldObserver>,
    on_result: &mut dyn FnMut(&EvaluationResult),
) {
    let Some(decoded) = rsigma_runtime::parse_line(line, format) else {
        return;
    };
    // For JSON events, apply the event filter (which may produce multiple
    // payloads). Non-JSON events evaluate directly (no event filter).
    match decoded {
        rsigma_runtime::EventInputDecoded::Json(json_event) => {
            for payload in crate::apply_event_filter(json_event.into_value(), event_filter) {
                let event = JsonEvent::borrow(&payload);
                observe_event(observe, &event);
                processor.process(&event, on_result);
            }
        }
        decoded => {
            observe_event(observe, &decoded);
            processor.process(&decoded, on_result);
        }
    }
}

/// Parse one line as JSON and evaluate it (the no-`daemon` fallback).
#[cfg(not(feature = "daemon"))]
fn process_line_json<P: EventProcessor>(
    processor: &mut P,
    line: &str,
    event_filter: &EventFilter,
    observe: Option<&FieldObserver>,
    on_result: &mut dyn FnMut(&EvaluationResult),
) {
    let value: serde_json::Value = match rsigma_eval::event::parse_json(line) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Invalid JSON: {e}");
            return;
        }
    };

    for payload in crate::apply_event_filter(value, event_filter) {
        let event = JsonEvent::borrow(&payload);
        observe_event(observe, &event);
        processor.process(&event, on_result);
    }
}

/// Stream every record from an EVTX file through `processor`, invoking
/// `on_result` for each evaluation result. Returns the number of records read.
///
/// Exits with [`crate::exit_code::RULE_ERROR`] if the file cannot be opened,
/// matching the historical eval behavior.
#[cfg(feature = "evtx")]
pub(crate) fn stream_evtx_events<P: EventProcessor>(
    path: &std::path::Path,
    event_filter: &EventFilter,
    observe: Option<&FieldObserver>,
    processor: &mut P,
    on_result: &mut dyn FnMut(&EvaluationResult),
) -> u64 {
    let mut reader = rsigma_runtime::EvtxFileReader::open(path).unwrap_or_else(|e| {
        eprintln!("Error opening EVTX file '{}': {e}", path.display());
        std::process::exit(crate::exit_code::RULE_ERROR);
    });

    let mut rec_count = 0u64;
    for record in reader.records() {
        rec_count += 1;
        let value = match record {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Error reading EVTX record {rec_count}: {e}");
                continue;
            }
        };

        for payload in crate::apply_event_filter(value, event_filter) {
            let event = JsonEvent::borrow(&payload);
            observe_event(observe, &event);
            processor.process(&event, on_result);
        }
    }

    processor.finish(on_result);
    rec_count
}
