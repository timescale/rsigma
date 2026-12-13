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

use super::corpus::{CorpusFile, CorpusKind};
use super::evtx::EvtxArgs;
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

/// File index within the caller's group and one-based input record. All
/// payloads expanded from one record share its origin, even across flushes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Origin {
    file: usize,
    record: u64,
}

struct EventStream<'a, P> {
    files: &'a [CorpusFile],
    file: usize,
    processor: &'a mut P,
    on_result: &'a mut dyn FnMut(&EvaluationResult),
    observe: Option<&'a FieldObserver>,
    pending: Vec<(JsonEvent<'static>, Origin)>,
    bytes: usize,
}

impl<'a, P: EventProcessor> EventStream<'a, P> {
    fn new(
        files: &'a [CorpusFile],
        processor: &'a mut P,
        on_result: &'a mut dyn FnMut(&EvaluationResult),
        observe: Option<&'a FieldObserver>,
    ) -> Self {
        Self {
            files,
            file: 0,
            processor,
            on_result,
            observe,
            pending: Vec::new(),
            bytes: 0,
        }
    }

    fn diagnostic(&mut self, record: u64, message: impl std::fmt::Display) {
        self.flush();
        // Stateful eval groups contain just one file even for a directory.
        // Keep the diagnostic itself on its own line, as for stdin.
        if let Some(file) = self.files.get(self.file) {
            eprintln!("{}:{record}:", file.path.display());
        }
        eprintln!("{message}");
    }

    fn json(&mut self, value: Value, filter: &EventFilter, batch: bool, record: u64) {
        if matches!(filter, EventFilter::None) {
            self.payload(value, batch, record);
            return;
        }
        crate::visit_event_filter(value, filter, |result| match result {
            Ok(payload) => self.payload(payload, batch, record),
            Err(message) => self.diagnostic(record, message),
        });
    }

    fn payload(&mut self, payload: Value, batch: bool, record: u64) {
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
        let origin = Origin {
            file: self.file,
            record,
        };
        self.pending.push((event, origin));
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
        let events: Vec<_> = self.pending.iter().map(|(event, _)| event).collect();
        let results = self.processor.process_batch(&events);
        if let Some((_, origin)) = self.pending.get(results.len()) {
            panic!(
                "missing batch result for file {} record {}",
                origin.file, origin.record
            );
        }
        assert_eq!(results.len(), self.pending.len(), "extra batch results");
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

/// Evaluate one group with compatible engine settings in the supplied order.
/// The caller gives stateful processors just one file per group. Only the
/// group boundary drains the last partial batch and finalizes the processor.
#[allow(clippy::too_many_arguments)]
pub(super) fn stream_files<P: EventProcessor>(
    files: &[CorpusFile],
    evtx: EvtxArgs,
    event_filter: &EventFilter,
    input_format_str: &str,
    syslog_tz_str: &str,
    syslog_strip_bom: bool,
    observe: Option<&FieldObserver>,
    processor: &mut P,
    on_result: &mut dyn FnMut(&EvaluationResult),
) -> u64 {
    #[cfg(not(feature = "evtx"))]
    let _ = evtx;
    let mut stream = EventStream::new(files, processor, on_result, observe);
    let mut count = 0;
    for (index, file) in files.iter().enumerate() {
        stream.file = index;
        // Opening a pipe can block before the first record arrives.
        if !stream.pending.is_empty() && !file.path.is_file() {
            stream.flush();
        }
        count += match file.kind {
            #[cfg(feature = "evtx")]
            CorpusKind::Evtx => read_evtx(&file.path, evtx.evtx_shape, event_filter, &mut stream),
            #[cfg(not(feature = "evtx"))]
            CorpusKind::Evtx => {
                stream.flush();
                eprintln!(
                    "Cannot read EVTX file '{}' (built without the evtx feature)",
                    file.path.display()
                );
                std::process::exit(crate::exit_code::RULE_ERROR);
            }
            CorpusKind::Ndjson | CorpusKind::Other => {
                let format = if file.kind == CorpusKind::Ndjson {
                    "json"
                } else {
                    input_format_str
                };
                let input = File::open(&file.path).unwrap_or_else(|e| {
                    stream.flush();
                    eprintln!("Error opening event file '{}': {e}", file.path.display());
                    std::process::exit(crate::exit_code::RULE_ERROR);
                });
                read_lines(
                    LineInput::file(input),
                    event_filter,
                    format,
                    syslog_tz_str,
                    syslog_strip_bom,
                    &mut stream,
                )
            }
        };
    }
    stream.finish();
    count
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
    let mut stream = EventStream::new(&[], processor, on_result, observe);
    let count = read_lines(
        input,
        event_filter,
        input_format_str,
        syslog_tz_str,
        syslog_strip_bom,
        &mut stream,
    );
    stream.finish();
    count
}

fn read_lines<P: EventProcessor>(
    input: LineInput<impl BufRead>,
    event_filter: &EventFilter,
    input_format_str: &str,
    syslog_tz_str: &str,
    syslog_strip_bom: bool,
    stream: &mut EventStream<'_, P>,
) -> u64 {
    let mut line_num = 0u64;
    let mut reader = input.reader;
    let batch_json = input.batch_json && matches!(input_format_str, "auto" | "json");

    #[cfg(feature = "daemon")]
    let format =
        crate::commands::parse_input_format(input_format_str, syslog_tz_str, syslog_strip_bom)
            .unwrap_or_else(|message| {
                stream.diagnostic(0, message);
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
                stream.diagnostic(
                    line_num,
                    format_args!("Error reading input after line {line_num}: {e}"),
                );
                break;
            }
        };
        line_num += 1;
        let terminated = buf.last() == Some(&b'\n');
        if terminated {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
        }
        if buf.len() > MAX_LINE_BYTES {
            stream.diagnostic(
                line_num,
                format_args!("Skipping line {line_num}: longer than {MAX_LINE_BYTES} bytes"),
            );
            if !terminated
                && read as u64 == limit
                && let Err(e) = reader.skip_until(b'\n')
            {
                stream.diagnostic(
                    line_num,
                    format_args!("Error reading input after line {line_num}: {e}"),
                );
                break;
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        if let Cow::Owned(_) = line {
            stream.diagnostic(
                line_num,
                format_args!("Line {line_num} is not valid UTF-8; invalid bytes were replaced"),
            );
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
                stream.json(event.into_value(), event_filter, batch, line_num);
            }
            Some(decoded) => stream.immediate(&decoded),
            None if !stream.files.is_empty() => {
                stream.diagnostic(line_num, format_args!("Invalid {input_format_str} input"));
            }
            None => {}
        }
        #[cfg(not(feature = "daemon"))]
        match rsigma_eval::event::parse_json(&line) {
            Ok(value) => stream.json(value, event_filter, batch_json, line_num),
            Err(e) => stream.diagnostic(line_num, format_args!("Invalid JSON: {e}")),
        }
    }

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
    let mut stream = EventStream::new(&[], processor, on_result, observe);
    let count = read_evtx(path, shape, event_filter, &mut stream);
    stream.finish();
    count
}

#[cfg(feature = "evtx")]
fn read_evtx<P: EventProcessor>(
    path: &std::path::Path,
    shape: super::evtx::EvtxShape,
    event_filter: &EventFilter,
    stream: &mut EventStream<'_, P>,
) -> u64 {
    let mut reader = rsigma_runtime::EvtxFileReader::open_with_shape(path, shape.into())
        .unwrap_or_else(|e| {
            stream.flush();
            eprintln!("Error opening EVTX file '{}': {e}", path.display());
            std::process::exit(crate::exit_code::RULE_ERROR);
        });

    let batch = path.is_file();
    let mut rec_count = 0u64;
    for record in reader.records() {
        rec_count += 1;
        let value = match record {
            Ok(v) => v,
            Err(e) => {
                stream.diagnostic(
                    rec_count,
                    format_args!("Error reading EVTX record {rec_count}: {e}"),
                );
                continue;
            }
        };

        stream.json(value, event_filter, batch, rec_count);
    }

    rec_count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder {
        batches: Vec<Vec<String>>,
        finishes: usize,
    }

    impl EventProcessor for Recorder {
        fn process<E: Event>(&mut self, _: &E, _: &mut dyn FnMut(&EvaluationResult)) {
            panic!("expected batched JSON");
        }

        fn process_batch<E: Event + Sync>(&mut self, events: &[&E]) -> Vec<ProcessResult> {
            assert_eq!(self.finishes, 0);
            self.batches
                .push(events.iter().map(|e| e.event_id().unwrap()).collect());
            vec![Vec::new(); events.len()]
        }

        fn finish(&mut self, _: &mut dyn FnMut(&EvaluationResult)) {
            self.finishes += 1;
        }
    }

    #[test]
    fn partial_batch_crosses_files_and_finishes_once() {
        let dir = tempfile::tempdir().unwrap();
        let files = [
            ("z.jsonl", "\n{\"id\":\"first\"}"),
            ("empty.ndjson", ""),
            ("a.ndjson", "{\"id\":\"second\"}\n{\"id\":\"third\"}\n"),
        ]
        .map(|(name, contents)| {
            let path = dir.path().join(name);
            std::fs::write(&path, contents).unwrap();
            CorpusFile::single(&path)
        });
        let mut recorder = Recorder::default();
        let count = stream_files(
            &files,
            EvtxArgs::default(),
            &EventFilter::None,
            "plain",
            "+00:00",
            false,
            None,
            &mut recorder,
            &mut |_| {},
        );
        assert_eq!(count, 4);
        assert_eq!(recorder.batches, [["first", "second", "third"]]);
        assert_eq!(recorder.finishes, 1);
    }

    #[test]
    fn filter_expansion_keeps_file_and_physical_record_ordinals() {
        let filter = crate::build_event_filter(None, Some("$[*]".into()));
        let mut recorder = Recorder::default();
        let mut on_result = |_: &EvaluationResult| {};
        let mut stream = EventStream::new(&[], &mut recorder, &mut on_result, None);
        let input = serde_json::json!([{"id":"a"}, {"id":"b"}]);
        stream.json(input, &filter, true, 3);
        stream.file = 1;
        stream.json(serde_json::json!([{"id":"c"}]), &filter, true, 1);
        let origins: Vec<_> = stream.pending.iter().map(|(_, origin)| *origin).collect();
        assert_eq!(
            origins,
            [
                Origin { file: 0, record: 3 },
                Origin { file: 0, record: 3 },
                Origin { file: 1, record: 1 },
            ]
        );
        stream.finish();
    }
}
