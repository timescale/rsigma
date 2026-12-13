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
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::num::NonZeroUsize;

use rsigma_eval::{
    CorrelationEngine, Engine, EvaluationResult, Event, FieldObserver, JsonEvent, ProcessResult,
    RouteOutcome, RulesetEngines, SchemaRouter,
};
use serde_json::Value;

use crate::EventFilter;

/// Set the shared pool size before rule loading or EVTX decoding can start
/// Rayon. Without a flag, leave initialization and RAYON_NUM_THREADS to Rayon.
pub(super) fn configure_detection_pool(threads: Option<NonZeroUsize>) {
    if let Some(threads) = threads
        && let Err(e) = rsigma_eval::init_detection_pool(threads.get())
    {
        eprintln!("Failed to build the detection thread pool: {e}");
        std::process::exit(crate::exit_code::CONFIG_ERROR);
    }
}

/// Drives live events individually and finite JSON inputs in ordered batches.
pub(crate) trait EventProcessor {
    fn process<E: Event>(&mut self, event: &E, on_result: &mut dyn FnMut(&EvaluationResult));

    /// One result list per payload, in input order, including empty lists.
    fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult>;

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

    fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
        self.engine.process_batch(events)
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

    fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
        self.engine.evaluate_batch(events)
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

    fn count(&mut self, outcome: RouteOutcome) {
        match outcome {
            RouteOutcome::Evaluated => {}
            RouteOutcome::EvaluatedUnknown => self.unknown += 1,
            RouteOutcome::Dropped => self.dropped += 1,
            RouteOutcome::Errored => self.errored += 1,
        }
    }
}

impl EventProcessor for RoutingProcessor<'_> {
    fn process<E: Event>(&mut self, event: &E, on_result: &mut dyn FnMut(&EvaluationResult)) {
        let routed = self.router.route(event);
        self.count(routed.outcome);
        for m in &routed.results {
            on_result(m);
        }
    }

    fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
        self.router
            .process_batch_with_outcomes(events)
            .into_iter()
            .map(|(results, outcome)| {
                self.count(outcome);
                results
            })
            .collect()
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

    fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
        self.engines.process_batch_counted(events)
    }

    fn finish(&mut self, on_result: &mut dyn FnMut(&EvaluationResult)) {
        for m in &self.engines.finalize() {
            on_result(m);
        }
    }
}

/// Only regular file handles allow read-ahead. In particular, `@/dev/fd/N`
/// can refer to a pipe, and stdin stays live even when redirected from disk.
pub(crate) struct LineInput<R> {
    reader: R,
    batch_json: bool,
}

impl LineInput<BufReader<File>> {
    pub(super) fn file(file: File) -> Self {
        Self {
            batch_json: file.metadata().is_ok_and(|m| m.is_file()),
            reader: BufReader::new(file),
        }
    }
}

impl<R: BufRead> LineInput<R> {
    pub(super) fn stream(reader: R) -> Self {
        Self {
            reader,
            batch_json: false,
        }
    }
}

// At most one batch of results is live. Its size also depends on the number
// of matching rules and whether findings include event bodies.
const MAX_BATCH_EVENTS: usize = 256;
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Charge decoded values, keys and string buffers without reserializing JSON.
/// This is a payload budget, not an estimate of allocator or map overhead.
/// Stop early for large or deeply nested values and process them individually.
fn payload_bytes(value: &Value, depth: usize) -> usize {
    if depth >= 128 {
        return MAX_BATCH_BYTES;
    }
    let mut bytes = size_of::<Value>();
    match value {
        Value::String(s) => bytes += s.capacity(),
        Value::Array(items) => {
            bytes += (items.capacity() - items.len()) * size_of::<Value>();
            for item in items {
                bytes += payload_bytes(item, depth + 1);
                if bytes >= MAX_BATCH_BYTES {
                    break;
                }
            }
        }
        Value::Object(fields) => {
            for (key, item) in fields {
                bytes += size_of::<String>() + key.capacity() + payload_bytes(item, depth + 1);
                if bytes >= MAX_BATCH_BYTES {
                    break;
                }
            }
        }
        _ => {}
    }
    bytes
}

struct EventStream<'a, P> {
    processor: &'a mut P,
    on_result: &'a mut dyn FnMut(&EvaluationResult),
    observe: Option<&'a FieldObserver>,
    pending: Vec<JsonEvent<'static>>,
    bytes: usize,
}

impl<'a, P: EventProcessor> EventStream<'a, P> {
    fn new(
        processor: &'a mut P,
        on_result: &'a mut dyn FnMut(&EvaluationResult),
        observe: Option<&'a FieldObserver>,
    ) -> Self {
        Self {
            processor,
            on_result,
            observe,
            pending: Vec::new(),
            bytes: 0,
        }
    }

    fn json(&mut self, value: Value, filter: &EventFilter, batch: bool) {
        if matches!(filter, EventFilter::None) {
            self.payload(value, batch);
            return;
        }
        crate::visit_event_filter(value, filter, |result| match result {
            Ok(payload) => self.payload(payload, batch),
            Err(message) => {
                self.flush();
                eprintln!("{message}");
            }
        });
    }

    fn payload(&mut self, payload: Value, batch: bool) {
        if !batch {
            self.immediate(&JsonEvent::borrow(&payload));
            return;
        }
        let bytes = payload_bytes(&payload, 0);
        if bytes >= MAX_BATCH_BYTES {
            self.immediate(&JsonEvent::borrow(&payload));
            return;
        }
        if self.bytes + bytes > MAX_BATCH_BYTES {
            self.flush();
        }
        let event = JsonEvent::owned(payload);
        if let Some(observer) = self.observe {
            observer.observe(&event);
        }
        self.pending.push(event);
        self.bytes += bytes;
        if self.pending.len() == MAX_BATCH_EVENTS {
            self.flush();
        }
    }

    fn immediate<E: Event>(&mut self, event: &E) {
        // Auto-detection can interleave JSON and non-JSON records.
        self.flush();
        if let Some(observer) = self.observe {
            observer.observe(event);
        }
        self.processor.process(event, self.on_result);
    }

    fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let events: Vec<_> = self.pending.iter().collect();
        let results = self.processor.process_batch(&events);
        self.pending.clear();
        self.bytes = 0;
        for matches in results {
            for m in &matches {
                (self.on_result)(m);
            }
        }
    }

    fn finish(mut self) {
        self.flush();
        self.processor.finish(self.on_result);
    }
}

/// Longest line the stream loop evaluates, not counting the terminator. The
/// same cap the daemon applies to stdin, Unix socket, and HTTP lines.
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Stream lines from `input` through `processor` with format-aware parsing,
/// invoking `on_result` for each evaluation result.
///
/// Returns the number of lines read (events), matching the historical eval
/// "Processed N events" semantics: blank and over-long lines are counted but
/// skipped before evaluation. A line that is not valid UTF-8 is evaluated
/// with the invalid bytes replaced, as the daemon does. A read error ends the
/// stream after the lines before it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_events<P: EventProcessor>(
    input: LineInput<impl BufRead>,
    event_filter: &EventFilter,
    input_format_str: &str,
    syslog_tz_str: &str,
    syslog_strip_bom: bool,
    observe: Option<&FieldObserver>,
    processor: &mut P,
    on_result: &mut dyn FnMut(&EvaluationResult),
) -> u64 {
    let mut line_num = 0u64;
    let mut reader = input.reader;
    let batch_json = input.batch_json && matches!(input_format_str, "auto" | "json");
    let mut stream = EventStream::new(processor, on_result, observe);

    #[cfg(feature = "daemon")]
    let format =
        crate::commands::parse_input_format(input_format_str, syslog_tz_str, syslog_strip_bom)
            .unwrap_or_else(|message| {
                eprintln!("{message}");
                std::process::exit(crate::exit_code::CONFIG_ERROR);
            });
    #[cfg(not(feature = "daemon"))]
    let _ = (syslog_tz_str, syslog_strip_bom);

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
                stream.flush();
                eprintln!("Error reading input after line {line_num}: {e}");
                break;
            }
        };
        line_num += 1;
        let terminated = buf.last() == Some(&b'\n');
        if !terminated && read as u64 == limit {
            stream.flush();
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
            stream.flush();
            eprintln!("Skipping line {line_num}: longer than {MAX_LINE_BYTES} bytes");
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        if let Cow::Owned(_) = line {
            stream.flush();
            eprintln!("Line {line_num} is not valid UTF-8; invalid bytes were replaced");
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Format-aware parsing: use rsigma-runtime's input adapters when
        // available (the `daemon` feature), JSON-only otherwise.
        #[cfg(feature = "daemon")]
        match rsigma_runtime::parse_line(&line, &format) {
            Some(rsigma_runtime::EventInputDecoded::Json(event)) => {
                // Auto-detected syslog with a JSON body also decodes as Json.
                let batch = batch_json && !trimmed.starts_with('<');
                stream.json(event.into_value(), event_filter, batch);
            }
            Some(decoded) => stream.immediate(&decoded),
            None => {}
        }
        #[cfg(not(feature = "daemon"))]
        match rsigma_eval::event::parse_json(&line) {
            Ok(value) => stream.json(value, event_filter, batch_json),
            Err(e) => {
                stream.flush();
                eprintln!("Invalid JSON: {e}");
            }
        }
    }

    stream.finish();
    line_num
}

/// Stream every record from an EVTX file through `processor`, invoking
/// `on_result` for each evaluation result. Returns the number of records read.
///
/// Exits with [`crate::exit_code::RULE_ERROR`] if the file cannot be opened,
/// matching the historical eval behavior.
#[cfg(feature = "evtx")]
pub(crate) fn stream_evtx_events<P: EventProcessor>(
    path: &std::path::Path,
    shape: super::evtx::EvtxShape,
    event_filter: &EventFilter,
    observe: Option<&FieldObserver>,
    processor: &mut P,
    on_result: &mut dyn FnMut(&EvaluationResult),
) -> u64 {
    let mut reader = rsigma_runtime::EvtxFileReader::open_with_shape(path, shape.into())
        .unwrap_or_else(|e| {
            eprintln!("Error opening EVTX file '{}': {e}", path.display());
            std::process::exit(crate::exit_code::RULE_ERROR);
        });

    let batch = path.is_file();
    let mut stream = EventStream::new(processor, on_result, observe);
    let mut rec_count = 0u64;
    for record in reader.records() {
        rec_count += 1;
        let value = match record {
            Ok(v) => v,
            Err(e) => {
                stream.flush();
                eprintln!("Error reading EVTX record {rec_count}: {e}");
                continue;
            }
        };

        stream.json(value, event_filter, batch);
    }

    stream.finish();
    rec_count
}
