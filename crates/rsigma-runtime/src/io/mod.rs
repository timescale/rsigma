mod delivery;
pub mod embedded;
mod file;
mod line_framer;
mod lines;
#[cfg(feature = "nats")]
pub mod nats_config;
#[cfg(feature = "nats")]
mod nats_sink;
#[cfg(feature = "nats")]
mod nats_source;
#[cfg(feature = "otlp")]
pub mod otlp;
mod stdin;
mod stdout;
#[cfg(all(unix, feature = "uds"))]
mod unix;
#[cfg(all(unix, feature = "uds"))]
mod unix_sink;
#[cfg(all(unix, feature = "uds"))]
mod unix_source;
pub mod webhook;

pub use delivery::{
    DeadLetters, DeliveryConfig, DeliveryContext, DeliveryFailure, DeliveryScope, DeliverySink,
    Dispatcher, OnFull,
};
pub use embedded::{EmbeddedEvent, EmbeddedSink, EmbeddedSource};
pub use file::FileSink;
pub use line_framer::{FramedLine, LineFramer, MAX_LINE_BYTES};
#[cfg(feature = "nats")]
pub use nats_config::NatsConnectConfig;
#[cfg(feature = "nats")]
pub use nats_sink::NatsSink;
#[cfg(feature = "nats")]
pub use nats_source::{NatsSource, ReplayPolicy, nats_stream_name};
pub use stdin::{StdinReadStatus, StdinSource};
pub use stdout::StdoutSink;
#[cfg(all(unix, feature = "uds"))]
pub use unix::{UnixSocketGuard, bind_unix_listener, parse_unix_scheme};
#[cfg(all(unix, feature = "uds"))]
pub use unix_sink::UnixSocketSink;
#[cfg(all(unix, feature = "uds"))]
pub use unix_source::UnixSocketSource;

use std::cell::Cell;
use std::sync::Arc;
use std::time::{Instant, UNIX_EPOCH};

use rsigma_eval::{EvaluationResult, ProcessResult, TenantId};

use crate::error::RuntimeError;
use crate::log_throttle::WarnThrottle;
use crate::metrics::MetricsHook;

/// Check a NATS subject rsigma publishes to: every dot-separated token is
/// non-empty and free of whitespace, no token is the `*` or `>` wildcard
/// (publishing needs a literal subject, and a stream created over a wildcard
/// would capture other subjects), and `{tenant}` appears at most once, as a
/// whole token, so a rendered subject never splices a tenant into a
/// neighbouring token.
pub fn validate_nats_subject_template(subject: &str) -> Result<(), String> {
    for token in subject.split('.') {
        if token.is_empty() || token.chars().any(char::is_whitespace) {
            return Err(format!(
                "NATS subject '{subject}' has an empty token or whitespace"
            ));
        }
        if token == "*" || token == ">" {
            return Err(format!(
                "NATS subject '{subject}' uses the wildcard '{token}'; publish subjects must be literal"
            ));
        }
    }
    let whole = subject
        .split('.')
        .filter(|token| *token == "{tenant}")
        .count();
    if subject.matches("{tenant}").count() != whole || whole > 1 {
        return Err(format!(
            "NATS subject '{subject}' must use '{{tenant}}' at most once, as a whole dot-separated token"
        ));
    }
    Ok(())
}

/// Wire format a line-oriented sink serializes findings into.
///
/// Selected per sink with the `format` query parameter on an output spec
/// (`file:///findings.ndjson?format=ocsf`). Transport-independent: every
/// line sink (stdout, file, NATS, unix socket) accepts every format. An OTLP
/// sink uses it to choose its log-record body, and webhooks render from templates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SinkFormat {
    /// rsigma-native NDJSON, one result object per line.
    #[default]
    Ndjson,
    /// OCSF Detection Finding (class 2004) JSON, one finding per line.
    Ocsf,
}

impl SinkFormat {
    /// Lowercase wire name, as written in a sink spec and in logs.
    pub fn as_str(self) -> &'static str {
        match self {
            SinkFormat::Ndjson => "ndjson",
            SinkFormat::Ocsf => "ocsf",
        }
    }
}

/// Serialize one result in the sink's format.
///
/// `pretty` applies to both formats; only stdout sets it today.
pub(crate) fn serialize_result(
    result: &EvaluationResult,
    format: SinkFormat,
    pretty: bool,
    delivery: Option<(&DeliveryContext, usize)>,
    ocsf: &crate::ocsf::OcsfOptions,
) -> Result<String, RuntimeError> {
    match format {
        SinkFormat::Ndjson => Ok(if pretty {
            serde_json::to_string_pretty(result)?
        } else {
            serde_json::to_string(result)?
        }),
        SinkFormat::Ocsf => {
            let finding = ocsf_finding(result, delivery, ocsf);
            Ok(if pretty {
                serde_json::to_string_pretty(&finding)?
            } else {
                serde_json::to_string(&finding)?
            })
        }
    }
}

/// The OCSF finding for one result, with identity and time drawn from its
/// delivery context when there is one.
pub(crate) fn ocsf_finding(
    result: &EvaluationResult,
    delivery: Option<(&DeliveryContext, usize)>,
    ocsf: &crate::ocsf::OcsfOptions,
) -> serde_json::Value {
    match delivery {
        Some((ctx, index)) => {
            let source = DeliveryFindingSource::new(ctx, index);
            crate::ocsf::detection_finding_with_opts(result, &source, ocsf.clone())
        }
        None => crate::ocsf::detection_finding_opts(result, ocsf.clone()),
    }
}

/// Stable finding identity and timestamp derived from one dispatched result.
///
/// A fresh instance is created for each result and sink, but every instance
/// starts from the same delivery context and result index. That makes the two
/// generated OCSF identifiers and the timestamp identical across fan-out and
/// across retries of the same queued item.
struct DeliveryFindingSource<'a> {
    ctx: &'a DeliveryContext,
    index: usize,
    minted: Cell<u8>,
}

impl<'a> DeliveryFindingSource<'a> {
    fn new(ctx: &'a DeliveryContext, index: usize) -> Self {
        Self {
            ctx,
            index,
            minted: Cell::new(0),
        }
    }
}

impl crate::ocsf::FindingSource for DeliveryFindingSource<'_> {
    fn now_ms(&self) -> i64 {
        self.ctx
            .first_attempt()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .try_into()
            .unwrap_or(i64::MAX)
    }

    fn uid(&self) -> String {
        let sequence = self.minted.get();
        self.minted.set(sequence.saturating_add(1));
        // The first uid a serializer asks for is `finding_info.uid`.
        if sequence == 0 {
            return self.ctx.finding_uid(self.index);
        }
        format!("{}_{:04}_{sequence}", self.ctx.id_base(), self.index)
    }
}

/// Opaque acknowledgment handle returned alongside each event.
///
/// For NATS JetStream sources, calling `ack()` confirms message delivery to the
/// server. For stdin/HTTP sources, ack is a no-op. This enum avoids dynamic
/// dispatch and mirrors the `Sink` enum pattern.
pub enum AckToken {
    /// No acknowledgment needed (stdin, HTTP).
    Noop,
    /// NATS JetStream message that must be acked after processing.
    #[cfg(feature = "nats")]
    Nats(Box<async_nats::jetstream::Message>),
}

impl AckToken {
    /// Acknowledge the event. For NATS, this confirms delivery to the server.
    pub async fn ack(self) {
        match self {
            AckToken::Noop => {}
            #[cfg(feature = "nats")]
            AckToken::Nats(msg) => {
                if let Err(e) = msg.ack().await {
                    tracing::warn!(error = %e, "Failed to ack NATS message");
                }
            }
        }
    }

    /// Extract the NATS JetStream stream name, stream sequence, and published
    /// timestamp, as `(stream, stream_sequence, published_unix_timestamp_secs)`.
    /// A stream's sequence is numbered on its own, so a position read from
    /// several streams is kept per stream.
    ///
    /// Returns `None` for non-NATS tokens or if message info parsing fails.
    #[cfg(feature = "nats")]
    pub fn nats_stream_source(&self) -> Option<(&str, u64, i64)> {
        match self {
            AckToken::Noop => None,
            AckToken::Nats(msg) => msg.info().ok().map(|info| {
                (
                    info.stream,
                    info.stream_sequence,
                    info.published.unix_timestamp(),
                )
            }),
        }
    }

    /// Extract the NATS JetStream stream sequence and published timestamp.
    ///
    /// Returns `None` for non-NATS tokens or if message info parsing fails.
    /// The tuple is `(stream_sequence, published_unix_timestamp_secs)`.
    #[cfg(feature = "nats")]
    pub fn nats_stream_position(&self) -> Option<(u64, i64)> {
        match self {
            AckToken::Noop => None,
            AckToken::Nats(msg) => msg
                .info()
                .ok()
                .map(|info| (info.stream_sequence, info.published.unix_timestamp())),
        }
    }
}

/// A pre-serialized native incident line plus an optional NATS subject override.
///
/// The alert pipeline produces structured `IncidentResult`s; the sink task
/// pairs its NDJSON representation with the configured subject override so the
/// delivery layer can route it without depending on alert-pipeline types.
pub struct IncidentEnvelope {
    /// The serialized incident NDJSON line.
    pub json: String,
    /// Optional NATS subject override for incident consumers.
    pub nats_subject: Option<String>,
    /// Tenant that owns the incident, when tenancy is enabled.
    pub tenant: Option<TenantId>,
}

impl IncidentEnvelope {
    /// Build an envelope from the native NDJSON line.
    pub fn new(json: String, nats_subject: Option<String>) -> Self {
        IncidentEnvelope {
            json,
            nats_subject,
            tenant: None,
        }
    }

    /// Attach the incident's tenant for tenant-routed sinks.
    #[must_use]
    pub fn with_tenant(mut self, tenant: Option<TenantId>) -> Self {
        self.tenant = tenant;
        self
    }
}

/// Pre-serialized incident lines keyed by sink format.
///
/// This wrapper leaves [`IncidentEnvelope`] source-compatible for downstream
/// callers while allowing the daemon to provide additional wire formats.
pub struct FormattedIncidentEnvelope {
    native: IncidentEnvelope,
    lines: Vec<(SinkFormat, String)>,
    ocsf_lines: Vec<(crate::ocsf::OcsfOptions, String)>,
}

/// Resolve the wire line for an incident envelope and one sink's format/options.
///
/// An OCSF sink receives only a line the producer attached for those exact
/// options. A missing line is a permanent error: the native NDJSON is not a
/// finding, and it is not re-parsed here.
pub(crate) fn formatted_incident_line(
    env: &FormattedIncidentEnvelope,
    format: SinkFormat,
    ocsf: &crate::ocsf::OcsfOptions,
) -> Result<String, RuntimeError> {
    match format {
        SinkFormat::Ndjson => Ok(env.native().json.clone()),
        SinkFormat::Ocsf => env.ocsf_line(ocsf).map(str::to_string).ok_or_else(|| {
            let group = ocsf
                .assignee_group()
                .map(|name| format!(" assignee_group={name}"))
                .unwrap_or_default();
            RuntimeError::Permanent(format!(
                "no pre-serialized OCSF incident line for version {} class {}{group}",
                ocsf.version(),
                ocsf.incident_class(),
            ))
        }),
    }
}

impl FormattedIncidentEnvelope {
    /// Wrap a native incident before adding alternate serializations.
    pub fn new(native: IncidentEnvelope) -> Self {
        Self {
            lines: vec![(SinkFormat::Ndjson, native.json.clone())],
            ocsf_lines: Vec::new(),
            native,
        }
    }

    /// Add the OCSF line serialized with `options`, replacing any line already
    /// held for them. Sinks whose options match get this line verbatim.
    #[must_use]
    pub fn with_ocsf_line(mut self, options: crate::ocsf::OcsfOptions, json: String) -> Self {
        match self.ocsf_lines.iter_mut().find(|(o, _)| *o == options) {
            Some((_, existing)) => *existing = json,
            None => self.ocsf_lines.push((options, json)),
        }
        self
    }

    /// The OCSF line serialized with `options`, if one was added. The
    /// default options also match a line added with
    /// [`with_line`](Self::with_line)`(SinkFormat::Ocsf, ..)`.
    pub fn ocsf_line(&self, options: &crate::ocsf::OcsfOptions) -> Option<&str> {
        self.ocsf_lines
            .iter()
            .find(|(o, _)| o == options)
            .map(|(_, json)| json.as_str())
            .or_else(|| {
                (options == &crate::ocsf::OcsfOptions::default())
                    .then(|| {
                        self.lines
                            .iter()
                            .find(|(f, _)| *f == SinkFormat::Ocsf)
                            .map(|(_, json)| json.as_str())
                    })
                    .flatten()
            })
    }

    /// Add the line for another format, replacing any line already held for it.
    #[must_use]
    pub fn with_line(mut self, format: SinkFormat, json: String) -> Self {
        if format == SinkFormat::Ndjson {
            self.native.json = json.clone();
        }
        match self.lines.iter_mut().find(|(f, _)| *f == format) {
            Some((_, existing)) => *existing = json,
            None => self.lines.push((format, json)),
        }
        self
    }

    /// The line for `format`, falling back to the always-present NDJSON line
    /// when the sink task did not serialize that format.
    pub fn line(&self, format: SinkFormat) -> &str {
        self.lines
            .iter()
            .find(|(f, _)| *f == format)
            .map_or(self.native.json.as_str(), |(_, json)| json.as_str())
    }

    /// The native envelope, including its optional NATS subject override.
    pub fn native(&self) -> &IncidentEnvelope {
        &self.native
    }
}

/// An event payload bundled with its acknowledgment token.
///
/// Sources produce `RawEvent`s; the engine extracts `payload` for processing
/// and forwards `ack_token` through the pipeline so it can be acked after the
/// sink successfully delivers.
pub struct RawEvent {
    pub payload: String,
    pub ack_token: AckToken,
    /// Tenant bound to this event by its source or ingest principal. `None`
    /// when tenancy is off.
    pub tenant: Option<TenantId>,
    /// Format the payload is known to be in, set by sources that produce
    /// their own encoding (the OTLP receiver emits JSON). `None` decodes the
    /// payload with the configured input format.
    pub format: Option<crate::input::InputFormat>,
    /// Id the producer assigned to this event, which correlation event
    /// references report instead of an id read from the payload. `None`
    /// reads the id from the payload.
    pub event_id: Option<String>,
}

/// Contract for event input adapters.
///
/// Each source reads events from a specific input (stdin, HTTP, NATS) and
/// yields `RawEvent`s containing the raw payload and an acknowledgment token.
/// Sources are used as concrete types (not `dyn`), so `async fn` is valid
/// without object-safety concerns.
pub trait EventSource: Send + 'static {
    /// Receive the next event with its ack token.
    /// Returns `None` when the source is exhausted or shutting down.
    fn recv(&mut self) -> impl std::future::Future<Output = Option<RawEvent>> + Send;
}

/// Stamps every event from `inner` with one tenant.
pub struct WithTenant<S> {
    inner: S,
    tenant: TenantId,
}

impl<S> WithTenant<S> {
    /// Wrap `inner` so every event it yields carries `tenant`.
    pub fn new(inner: S, tenant: TenantId) -> Self {
        WithTenant { inner, tenant }
    }
}

impl<S: EventSource> EventSource for WithTenant<S> {
    fn recv(&mut self) -> impl std::future::Future<Output = Option<RawEvent>> + Send {
        let tenant = self.tenant.clone();
        async move {
            let mut raw = self.inner.recv().await?;
            raw.tenant = Some(tenant);
            Some(raw)
        }
    }
}

/// Run a synchronous sink write from async code.
///
/// On a multi-threaded Tokio runtime this goes through `block_in_place`, so
/// the worker's other tasks move to another thread while the write blocks.
/// `block_in_place` panics on a current-thread runtime, which has no other
/// worker to hand tasks to, so there (and outside any runtime) the write runs
/// inline.
fn blocking_write<R>(write: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(write)
        }
        _ => write(),
    }
}

/// Enum dispatch for output adapters.
///
/// Uses enum dispatch instead of `dyn Trait` because:
/// - Async trait methods are not object-safe
/// - `FanOut(Vec<Sink>)` requires a sized, concrete type
pub enum Sink {
    /// Write NDJSON to stdout.
    Stdout(StdoutSink),
    /// Append NDJSON to a file.
    File(FileSink),
    /// Publish NDJSON to a NATS JetStream subject.
    #[cfg(feature = "nats")]
    Nats(Box<NatsSink>),
    /// Export results to an OpenTelemetry collector via OTLP.
    #[cfg(feature = "otlp")]
    Otlp(Box<otlp::OtlpSink>),
    /// Render and POST a templated HTTP request per result.
    Webhook(Box<webhook::WebhookSink>),
    /// Write NDJSON to a Unix domain socket (client connection).
    #[cfg(all(unix, feature = "uds"))]
    Unix(Box<UnixSocketSink>),
    /// Send each result to an embedded host.
    Embedded(EmbeddedSink),
    /// Fan out to multiple sinks.
    FanOut(Vec<Sink>),
}

impl Sink {
    /// Serialize and deliver a ProcessResult to this sink.
    ///
    /// Synchronous sinks (Stdout, File) write through `blocking_write` to
    /// avoid stalling a multi-threaded Tokio runtime. Uses `Box::pin` for the
    /// FanOut case to handle recursive async.
    pub fn send<'a>(
        &'a mut self,
        result: &'a ProcessResult,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async move {
            match self {
                Sink::Stdout(s) => {
                    let s = &*s;
                    let result = result;
                    blocking_write(|| s.send(result))
                }
                Sink::File(s) => {
                    let s = &mut *s;
                    let result = result;
                    blocking_write(|| s.send(result))
                }
                #[cfg(feature = "nats")]
                Sink::Nats(s) => s.send(result).await,
                #[cfg(feature = "otlp")]
                Sink::Otlp(s) => s.send(result).await,
                // The delivery layer drives webhooks through `DeliverySink`
                // with a per-item context; this direct path is a completeness
                // fallback, so it mints a one-shot context.
                Sink::Webhook(s) => s.send(result, &DeliveryContext::new()).await,
                #[cfg(all(unix, feature = "uds"))]
                Sink::Unix(s) => s.send(result).await,
                Sink::Embedded(s) => s.send_result(result, None).await,
                Sink::FanOut(sinks) => {
                    for (idx, sink) in sinks.iter_mut().enumerate() {
                        if let Err(e) = sink.send(result).await {
                            tracing::warn!(
                                sink_index = idx,
                                sink_type = sink.kind_label(),
                                error = %e,
                                "Fan-out child sink failed",
                            );
                            return Err(e);
                        }
                    }
                    Ok(())
                }
            }
        })
    }

    pub(crate) fn send_with_context<'a>(
        &'a mut self,
        result: &'a ProcessResult,
        ctx: &'a DeliveryContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async move {
            match self {
                Sink::Stdout(s) => blocking_write(|| s.send_with_context(result, ctx)),
                Sink::File(s) => blocking_write(|| s.send_with_context(result, ctx)),
                #[cfg(feature = "nats")]
                Sink::Nats(s) => s.send_with_context(result, ctx).await,
                #[cfg(feature = "otlp")]
                Sink::Otlp(s) => s.send_with_context(result, ctx).await,
                Sink::Webhook(s) => s.send(result, ctx).await,
                #[cfg(all(unix, feature = "uds"))]
                Sink::Unix(s) => s.send_with_context(result, ctx).await,
                Sink::Embedded(s) => s.send_result(result, Some(ctx)).await,
                Sink::FanOut(sinks) => {
                    for (idx, sink) in sinks.iter_mut().enumerate() {
                        if let Err(e) = sink.send_with_context(result, ctx).await {
                            tracing::warn!(
                                sink_index = idx,
                                sink_type = sink.kind_label(),
                                error = %e,
                                "Fan-out child sink failed",
                            );
                            return Err(e);
                        }
                    }
                    Ok(())
                }
            }
        })
    }

    /// Make the first delivery attempt for a batch of results, one outcome
    /// per attempted item (see [`DeliverySink::deliver_batch`]).
    pub(crate) fn send_batch_with_context<'a>(
        &'a mut self,
        items: &'a [(&'a ProcessResult, &'a DeliveryContext)],
        backlog: bool,
    ) -> delivery::BatchFuture<'a> {
        Box::pin(async move {
            match self {
                Sink::Stdout(s) => s.send_batch(items, backlog).await,
                Sink::File(s) => blocking_write(|| s.send_batch(items)),
                #[cfg(feature = "nats")]
                Sink::Nats(s) => s.send_batch(items).await,
                #[cfg(feature = "otlp")]
                Sink::Otlp(s) => s.send_batch(items).await,
                Sink::Webhook(s) => s.send_batch(items).await,
                #[cfg(all(unix, feature = "uds"))]
                Sink::Unix(s) => s.send_batch(items).await,
                Sink::Embedded(s) => s.send_batch(items).await,
                _ => {
                    let mut outcomes = Vec::with_capacity(items.len());
                    for (result, ctx) in items {
                        let outcome = self.send_with_context(result, ctx).await;
                        let failed = outcome.is_err();
                        outcomes.push(outcome);
                        if failed {
                            break;
                        }
                    }
                    outcomes
                }
            }
        })
    }

    /// Write a pre-serialized JSON string directly to this sink.
    pub fn send_raw<'a>(
        &'a mut self,
        json: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async move {
            match self {
                Sink::Stdout(s) => blocking_write(|| s.send_raw(json)),
                Sink::File(s) => blocking_write(|| s.send_raw(json)),
                #[cfg(feature = "nats")]
                Sink::Nats(s) => s.send_raw(json).await,
                #[cfg(feature = "otlp")]
                Sink::Otlp(s) => s.send_raw(json).await,
                // A webhook renders from structured results, not a
                // pre-serialized JSON line, so a raw send is a no-op. The
                // delivery path always uses `send`, so this is never hit on
                // the webhook hot path.
                Sink::Webhook(_) => Ok(()),
                #[cfg(all(unix, feature = "uds"))]
                Sink::Unix(s) => s.send_raw(json).await,
                Sink::Embedded(s) => s.send_raw(json).await,
                Sink::FanOut(sinks) => {
                    for (idx, sink) in sinks.iter_mut().enumerate() {
                        if let Err(e) = sink.send_raw(json).await {
                            tracing::warn!(
                                sink_index = idx,
                                sink_type = sink.kind_label(),
                                error = %e,
                                "Fan-out child sink failed (raw)",
                            );
                            return Err(e);
                        }
                    }
                    Ok(())
                }
            }
        })
    }

    /// Deliver a pre-serialized incident line to this sink.
    ///
    /// Stdout/file write the line inline; NATS publishes to the per-incident
    /// subject override when set, else the sink's configured subject. OTLP and
    /// webhook sinks no-op, since incidents are not OTLP log records and the
    /// webhook renderer templates from structured results, not incidents.
    pub fn send_incident<'a>(
        &'a mut self,
        env: &'a IncidentEnvelope,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async move {
            match self {
                Sink::Stdout(s) => {
                    blocking_write(|| s.send_raw_for_tenant(&env.json, env.tenant.as_ref()))
                }
                Sink::File(s) => {
                    blocking_write(|| s.send_raw_for_tenant(&env.json, env.tenant.as_ref()))
                }
                #[cfg(feature = "nats")]
                Sink::Nats(s) => {
                    s.send_incident(&env.json, env.nats_subject.as_deref(), env.tenant.as_ref())
                        .await
                }
                #[cfg(feature = "otlp")]
                Sink::Otlp(_) => Ok(()),
                Sink::Webhook(_) => Ok(()),
                #[cfg(all(unix, feature = "uds"))]
                Sink::Unix(s) => s.send_raw_for_tenant(&env.json, env.tenant.as_ref()).await,
                Sink::Embedded(s) => s.send_raw_for_tenant(&env.json, env.tenant.as_ref()).await,
                Sink::FanOut(sinks) => {
                    for (idx, sink) in sinks.iter_mut().enumerate() {
                        if let Err(e) = sink.send_incident(env).await {
                            tracing::warn!(
                                sink_index = idx,
                                sink_type = sink.kind_label(),
                                error = %e,
                                "Fan-out child sink failed (incident)",
                            );
                            return Err(e);
                        }
                    }
                    Ok(())
                }
            }
        })
    }

    /// Deliver an incident using the serialization selected by each sink.
    pub fn send_formatted_incident<'a>(
        &'a mut self,
        env: &'a FormattedIncidentEnvelope,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async move {
            match self {
                Sink::Stdout(s) => {
                    let line = formatted_incident_line(env, s.format(), s.ocsf_options())?;
                    blocking_write(|| s.send_raw_for_tenant(&line, env.native().tenant.as_ref()))
                }
                Sink::File(s) => {
                    let line = formatted_incident_line(env, s.format(), s.ocsf_options())?;
                    blocking_write(|| s.send_raw_for_tenant(&line, env.native().tenant.as_ref()))
                }
                #[cfg(feature = "nats")]
                Sink::Nats(s) => {
                    let line = formatted_incident_line(env, s.format(), s.ocsf_options())?;
                    s.send_incident(
                        &line,
                        env.native().nats_subject.as_deref(),
                        env.native().tenant.as_ref(),
                    )
                    .await
                }
                #[cfg(feature = "otlp")]
                Sink::Otlp(_) => Ok(()),
                Sink::Webhook(_) => Ok(()),
                #[cfg(all(unix, feature = "uds"))]
                Sink::Unix(s) => {
                    let line = formatted_incident_line(env, s.format(), s.ocsf_options())?;
                    s.send_raw_for_tenant(&line, env.native().tenant.as_ref())
                        .await
                }
                Sink::Embedded(s) => {
                    let line = formatted_incident_line(env, s.format(), s.ocsf_options())?;
                    s.send_raw_for_tenant(&line, env.native().tenant.as_ref())
                        .await
                }
                Sink::FanOut(sinks) => {
                    for (idx, sink) in sinks.iter_mut().enumerate() {
                        if let Err(e) = sink.send_formatted_incident(env).await {
                            tracing::warn!(
                                sink_index = idx,
                                sink_type = sink.kind_label(),
                                error = %e,
                                "Fan-out child sink failed (incident)",
                            );
                            return Err(e);
                        }
                    }
                    Ok(())
                }
            }
        })
    }

    /// The wire format this sink serializes results into: the line format of a
    /// line-oriented sink, or the log-record body encoding of an OTLP sink.
    ///
    /// `None` for webhooks, which render templated bodies, and for a `FanOut`,
    /// whose leaves each carry their own.
    pub fn format(&self) -> Option<SinkFormat> {
        match self {
            Sink::Stdout(s) => Some(s.format()),
            Sink::File(s) => Some(s.format()),
            #[cfg(feature = "nats")]
            Sink::Nats(s) => Some(s.format()),
            #[cfg(feature = "otlp")]
            Sink::Otlp(s) => Some(s.format()),
            Sink::Webhook(_) => None,
            #[cfg(all(unix, feature = "uds"))]
            Sink::Unix(s) => Some(s.format()),
            Sink::Embedded(s) => Some(s.format()),
            Sink::FanOut(_) => None,
        }
    }

    /// The OCSF serializer options of a line-oriented sink in OCSF format, which
    /// is what incident lines are serialized against.
    ///
    /// `None` for NDJSON line sinks, for OTLP and webhook sinks (which carry no
    /// incidents), and for a `FanOut`.
    pub fn ocsf_options(&self) -> Option<crate::ocsf::OcsfOptions> {
        let options = match self {
            Sink::Stdout(s) => s.ocsf_options(),
            Sink::File(s) => s.ocsf_options(),
            #[cfg(feature = "nats")]
            Sink::Nats(s) => s.ocsf_options(),
            #[cfg(all(unix, feature = "uds"))]
            Sink::Unix(s) => s.ocsf_options(),
            Sink::Embedded(s) => s.ocsf_options(),
            _ => return None,
        };
        (self.format() == Some(SinkFormat::Ocsf)).then(|| options.clone())
    }

    /// Short label for the sink variant, used in structured logs and per-sink
    /// delivery metrics.
    pub(crate) fn kind_label(&self) -> &'static str {
        match self {
            Sink::Stdout(_) => "stdout",
            Sink::File(_) => "file",
            #[cfg(feature = "nats")]
            Sink::Nats(_) => "nats",
            #[cfg(feature = "otlp")]
            Sink::Otlp(_) => "otlp",
            Sink::Embedded(_) => "embedded",
            // The webhook id (leaked to `&'static`) so its shared per-sink
            // series maps one-to-one to the `rsigma_webhook_*` series.
            Sink::Webhook(s) => s.label(),
            #[cfg(all(unix, feature = "uds"))]
            Sink::Unix(_) => "unix",
            Sink::FanOut(_) => "fanout",
        }
    }

    /// The results and incidents this sink acts on (see
    /// [`DeliverySink::scope`]). A `FanOut` reports none, since its leaves
    /// each carry their own.
    pub(crate) fn delivery_scope(&self) -> Option<Arc<dyn DeliveryScope>> {
        match self {
            Sink::Stdout(s) => s.delivery_scope(),
            Sink::File(s) => s.delivery_scope(),
            #[cfg(feature = "nats")]
            Sink::Nats(s) => s.delivery_scope(),
            #[cfg(feature = "otlp")]
            Sink::Otlp(s) => s.delivery_scope(),
            Sink::Webhook(s) => Some(s.delivery_scope()),
            #[cfg(all(unix, feature = "uds"))]
            Sink::Unix(s) => s.delivery_scope(),
            Sink::Embedded(s) => s.delivery_scope(),
            Sink::FanOut(_) => None,
        }
    }

    /// The results of a delivery the worker gave up on that this sink did
    /// not deliver (see [`DeliverySink::abandon`]).
    pub(crate) fn abandon_delivery<'r>(
        &mut self,
        result: &'r ProcessResult,
        ctx: &DeliveryContext,
    ) -> Vec<&'r EvaluationResult> {
        match self {
            Sink::Stdout(s) => s.abandon(result, ctx),
            Sink::File(s) => s.abandon(result, ctx),
            #[cfg(feature = "nats")]
            Sink::Nats(s) => s.abandon(result, ctx),
            #[cfg(feature = "otlp")]
            Sink::Otlp(s) => s.abandon(result),
            Sink::Webhook(s) => s.abandon(result, ctx),
            #[cfg(all(unix, feature = "uds"))]
            Sink::Unix(s) => s.abandon(result, ctx),
            Sink::Embedded(s) => s.abandon(result),
            Sink::FanOut(_) => result.iter().collect(),
        }
    }

    /// Flatten a (possibly nested) `FanOut` into its leaf sinks.
    ///
    /// The delivery layer runs one worker per leaf, so fan-out is realized by
    /// the dispatcher rather than by a `FanOut` variant on the hot path.
    pub fn into_leaves(self) -> Vec<Sink> {
        match self {
            Sink::FanOut(sinks) => sinks.into_iter().flat_map(Sink::into_leaves).collect(),
            leaf => vec![leaf],
        }
    }
}

/// Spawn an EventSource as a tokio task wired to a shared event channel.
///
/// The source reads events in a loop via `recv()` and forwards `RawEvent`s to
/// `event_tx`. When the source is exhausted or the channel is closed,
/// the task completes. Tracks input queue depth and back-pressure metrics
/// via the provided `MetricsHook`. The back-pressure warning is logged at
/// most once every 10 seconds with the number of occurrences it folds in;
/// the metric counts every occurrence.
pub fn spawn_source<S: EventSource>(
    mut source: S,
    event_tx: tokio::sync::mpsc::Sender<RawEvent>,
    metrics: Option<Arc<dyn MetricsHook>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backpressure_log = WarnThrottle::default();
        while let Some(raw_event) = source.recv().await {
            if let Some(ref m) = metrics {
                match event_tx.try_send(raw_event) {
                    Ok(()) => {
                        m.on_input_queue_depth_change(1);
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(raw_event)) => {
                        m.on_back_pressure();
                        if let Some(n) = backpressure_log.record(Instant::now()) {
                            tracing::warn!(
                                suppressed = n - 1,
                                "Input channel full, backpressure applied"
                            );
                        }
                        if event_tx.send(raw_event).await.is_err() {
                            tracing::debug!("Event channel closed, source shutting down");
                            break;
                        }
                        m.on_input_queue_depth_change(1);
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        tracing::debug!("Event channel closed, source shutting down");
                        break;
                    }
                }
            } else if event_tx.send(raw_event).await.is_err() {
                tracing::debug!("Event channel closed, source shutting down");
                break;
            }
        }
        let suppressed = backpressure_log.take_pending();
        if suppressed > 0 {
            tracing::warn!(suppressed, "Input channel full, backpressure applied");
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocsf::FindingSource;

    #[test]
    fn envelope_falls_back_to_the_native_line() {
        let env = FormattedIncidentEnvelope::new(IncidentEnvelope::new(
            "{\"incident_id\":\"i-1\"}".to_string(),
            None,
        ));
        assert_eq!(env.line(SinkFormat::Ndjson), "{\"incident_id\":\"i-1\"}");
        assert_eq!(
            env.line(SinkFormat::Ocsf),
            "{\"incident_id\":\"i-1\"}",
            "a sink whose format was not serialized still gets the native line",
        );
    }

    #[test]
    fn envelope_serves_each_format_its_own_line() {
        let env = FormattedIncidentEnvelope::new(IncidentEnvelope::new(
            "native".to_string(),
            Some("incidents".to_string()),
        ))
        .with_line(SinkFormat::Ocsf, "finding".to_string());
        assert_eq!(env.line(SinkFormat::Ndjson), "native");
        assert_eq!(env.line(SinkFormat::Ocsf), "finding");
        assert_eq!(env.native().nats_subject.as_deref(), Some("incidents"));
    }

    #[test]
    fn with_line_replaces_an_existing_format() {
        let env = FormattedIncidentEnvelope::new(IncidentEnvelope::new("native".to_string(), None))
            .with_line(SinkFormat::Ocsf, "first".to_string())
            .with_line(SinkFormat::Ocsf, "second".to_string());
        assert_eq!(env.line(SinkFormat::Ocsf), "second");
        assert_eq!(env.line(SinkFormat::Ndjson), "native");

        let native =
            FormattedIncidentEnvelope::new(IncidentEnvelope::new("first".to_string(), None))
                .with_line(SinkFormat::Ndjson, "second".to_string());
        assert_eq!(native.line(SinkFormat::Ndjson), "second");
        assert_eq!(native.native().json, "second");
    }

    #[test]
    fn envelope_serves_each_ocsf_option_set_its_own_line() {
        use crate::ocsf::{OcsfOptions, OcsfVersion};

        let incident_2005 = OcsfOptions::default().with_incident_finding("soc").unwrap();
        let v13 = OcsfOptions::new(OcsfVersion::V1_3_0);
        let env = FormattedIncidentEnvelope::new(IncidentEnvelope::new("native".to_string(), None))
            .with_ocsf_line(OcsfOptions::default(), "2004".to_string())
            .with_ocsf_line(incident_2005.clone(), "first".to_string())
            .with_ocsf_line(incident_2005.clone(), "2005".to_string());

        assert_eq!(env.ocsf_line(&OcsfOptions::default()), Some("2004"));
        assert_eq!(env.ocsf_line(&incident_2005), Some("2005"));
        assert_eq!(env.ocsf_line(&v13), None);
        assert_eq!(
            formatted_incident_line(&env, SinkFormat::Ocsf, &incident_2005).unwrap(),
            "2005",
        );
        assert_eq!(
            formatted_incident_line(&env, SinkFormat::Ndjson, &incident_2005).unwrap(),
            "native",
        );

        let legacy =
            FormattedIncidentEnvelope::new(IncidentEnvelope::new("native".to_string(), None))
                .with_line(SinkFormat::Ocsf, "finding".to_string());
        assert_eq!(
            legacy.ocsf_line(&OcsfOptions::default()),
            Some("finding"),
            "a line added by format still serves the default options",
        );
        assert_eq!(legacy.ocsf_line(&incident_2005), None);
        let missing = formatted_incident_line(&env, SinkFormat::Ocsf, &v13).unwrap_err();
        assert!(
            missing
                .to_string()
                .contains("no pre-serialized OCSF incident line"),
            "{missing}",
        );
    }

    #[test]
    fn an_ocsf_sink_does_not_receive_the_native_incident_line() {
        use crate::ocsf::OcsfOptions;

        let env = FormattedIncidentEnvelope::new(IncidentEnvelope::new(
            "{\"incident_id\":\"i-1\"}".to_string(),
            None,
        ));
        let err = formatted_incident_line(&env, SinkFormat::Ocsf, &OcsfOptions::default())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("no pre-serialized OCSF incident line"),
            "{err}"
        );
        assert!(!err.contains("incident_id"), "{err}");
    }

    #[test]
    fn native_envelope_keeps_its_public_struct_literal() {
        let env = IncidentEnvelope {
            json: "native".to_string(),
            nats_subject: None,
            tenant: None,
        };
        assert_eq!(env.json, "native");
    }

    #[test]
    fn delivery_finding_source_is_stable_for_the_same_result() {
        let ctx = DeliveryContext::new();
        let first = DeliveryFindingSource::new(&ctx, 2);
        let second = DeliveryFindingSource::new(&ctx, 2);

        assert_eq!(first.now_ms(), second.now_ms());
        assert_eq!(first.uid(), second.uid());
        assert_eq!(first.uid(), second.uid());
    }

    #[test]
    fn the_first_minted_uid_is_the_contexts_finding_uid() {
        let ctx = DeliveryContext::new();
        assert_eq!(
            DeliveryFindingSource::new(&ctx, 3).uid(),
            ctx.finding_uid(3),
            "an unpinned context derives the uid from its base and the index",
        );

        let mut pinned = DeliveryContext::new();
        let minted = pinned.finding_uid(2);
        pinned.set_finding_uids(vec![minted.clone(), String::new()]);
        let source = DeliveryFindingSource::new(&pinned, 0);
        assert_eq!(source.uid(), minted, "a pinned uid survives a reindex");
        assert_ne!(source.uid(), minted, "later uids stay distinct");
        assert_eq!(
            DeliveryFindingSource::new(&pinned, 1).uid(),
            pinned.finding_uid(1),
            "an empty pin falls back to the derived uid",
        );
        assert!(pinned.finding_uid(1).ends_with("_0001_0"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn file_sink_writes_on_a_current_thread_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.ndjson");
        let mut sink = Sink::File(file::FileSink::open(&path).unwrap());

        sink.send(&Vec::new()).await.unwrap();
        sink.send_with_context(&Vec::new(), &DeliveryContext::new())
            .await
            .unwrap();
        sink.send_raw("{\"a\":1}").await.unwrap();
        sink.send_incident(&IncidentEnvelope::new("{\"b\":2}".to_string(), None))
            .await
            .unwrap();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"a\":1}\n{\"b\":2}\n"
        );
    }

    struct OneShot {
        events: Vec<RawEvent>,
    }

    impl EventSource for OneShot {
        async fn recv(&mut self) -> Option<RawEvent> {
            self.events.pop()
        }
    }

    fn raw(payload: impl Into<String>) -> RawEvent {
        RawEvent {
            payload: payload.into(),
            ack_token: AckToken::Noop,
            tenant: None,
            format: None,
            event_id: None,
        }
    }

    struct Queued(std::collections::VecDeque<RawEvent>);

    impl EventSource for Queued {
        async fn recv(&mut self) -> Option<RawEvent> {
            self.0.pop_front()
        }
    }

    #[derive(Default)]
    struct QueueMetrics {
        back_pressure: std::sync::atomic::AtomicU64,
        input_depth: std::sync::atomic::AtomicI64,
    }

    impl MetricsHook for QueueMetrics {
        fn on_parse_error(&self) {}
        fn on_events_processed(&self, _count: u64) {}
        fn on_detection_matches(&self, _count: u64) {}
        fn on_correlation_matches(&self, _count: u64) {}
        fn observe_processing_latency(&self, _seconds: f64) {}
        fn on_input_queue_depth_change(&self, delta: i64) {
            self.input_depth
                .fetch_add(delta, std::sync::atomic::Ordering::Relaxed);
        }
        fn on_back_pressure(&self) {
            self.back_pressure
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        fn observe_batch_size(&self, _size: u64) {}
        fn on_output_queue_depth_change(&self, _delta: i64) {}
        fn observe_pipeline_latency(&self, _seconds: f64) {}
        fn set_correlation_state_entries(&self, _count: u64) {}
    }

    #[tokio::test]
    async fn back_pressure_counts_every_full_send() {
        let metrics = Arc::new(QueueMetrics::default());
        let source = Queued((0..50).map(|i| raw(i.to_string())).collect());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let handle = spawn_source(source, tx, Some(metrics.clone() as Arc<dyn MetricsHook>));
        let mut received = Vec::new();
        while let Some(event) = rx.recv().await {
            received.push(event.payload);
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        handle.await.unwrap();
        assert_eq!(received, (0..50).map(|i| i.to_string()).collect::<Vec<_>>());
        let blocked = metrics
            .back_pressure
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            blocked >= 10,
            "a slow consumer must count each blocked send, counted {blocked}"
        );
    }

    #[tokio::test]
    async fn a_send_that_never_lands_is_not_counted_in_the_input_queue() {
        let metrics = Arc::new(QueueMetrics::default());
        let source = Queued((0..3).map(|i| raw(i.to_string())).collect());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let handle = spawn_source(source, tx, Some(metrics.clone() as Arc<dyn MetricsHook>));
        while metrics
            .back_pressure
            .load(std::sync::atomic::Ordering::Relaxed)
            == 0
        {
            tokio::task::yield_now().await;
        }
        drop(rx);
        handle.await.unwrap();
        assert_eq!(
            metrics
                .input_depth
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "only the event that entered the channel counts toward its depth"
        );
    }

    #[tokio::test]
    async fn with_tenant_stamps_every_event() {
        let tenant = TenantId::new("tenant-a").unwrap();
        let source = OneShot {
            events: vec![RawEvent {
                payload: "{}".to_string(),
                ack_token: AckToken::Noop,
                tenant: None,
                format: None,
                event_id: None,
            }],
        };
        let mut source = WithTenant::new(source, tenant.clone());
        let raw = source.recv().await.expect("one event");
        assert_eq!(raw.tenant.as_ref(), Some(&tenant));
        assert!(source.recv().await.is_none());
    }
}
