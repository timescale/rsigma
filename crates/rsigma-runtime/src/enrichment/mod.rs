//! Post-evaluation enrichment for the rsigma daemon.
//!
//! Enrichment runs in the daemon's sink task, after `Engine::evaluate()` has
//! produced a [`ProcessResult`](rsigma_eval::ProcessResult) (a flat
//! `Vec<EvaluationResult>`) and before that result is serialized to a sink.
//! Each enricher inspects an [`EvaluationResult`], optionally fetches
//! context (HTTP, command, source cache, pure template), and writes the
//! result into `result.header.enrichments` under a configured
//! `inject_field`.
//!
//! # Architecture
//!
//! A single [`Enricher`] trait covers every primitive (`template`, `lookup`,
//! `http`, `command`, `stix` when `stix-enrich` is enabled, `mmdb` when
//! `mmdb-enrich` is enabled, and `dns` when `dns-enrich` is enabled) and any
//! bespoke Rust-coded enrichers. Each enricher
//! declares an [`EnricherKind`] at config time; the [`EnrichmentPipeline`]
//! filters results by that declared kind against the
//! [`EvaluationResult::body`] variant before invoking `enrich()`. There are no
//! parallel `DetectionEnricher` / `CorrelationEnricher` traits and no separate
//! context types; enrichers consume `&mut EvaluationResult` directly and
//! match on `result.body` for kind-specific fields.
//!
//! # Concurrency
//!
//! Results are enriched concurrently, within a batch and across concurrent
//! [`EnrichmentPipeline::run`] calls. Calls to enrichers that wait on
//! something outside the process ([`Enricher::calls_out`]: HTTP, DNS, a child
//! process) are bounded twice: by one [`tokio::sync::Semaphore`] owned by the
//! pipeline (`max_concurrent_enrichments` permits, one per call in flight),
//! and by a per-enricher share of those permits (`max_concurrent_per_enricher`,
//! by default `max_concurrent_enrichments` divided among such enrichers), so
//! one slow enricher cannot take every permit. A call waits for its permits
//! at most the pipeline's queue timeout (by default the enricher's own
//! timeout); a call still waiting then is shed: the result is delivered
//! without that enricher and records status `shed`. A batch shed whole by
//! [`EnrichmentPipeline::shed`] still runs the enrichers that only read
//! memory, and one shed by [`EnrichmentPipeline::shed_all`] runs none. Once
//! it has its permits
//! the call has the enricher's full timeout. Within a single result the
//! enricher chain runs in order. Output order is preserved.
//!
//! # Circuit breaker
//!
//! Each enricher that calls out has a circuit breaker that does not depend
//! on the request. It sorts each finished call into a health class: a
//! timeout or an [`EnrichErrorKind::Fetch`] failure (a connection error, an
//! HTTP 5xx, 408, or 429, a resolver that cannot be reached, a command that
//! cannot be found or started) is an upstream failure, a success that took
//! more than half the enricher's timeout is slow, and everything else, a
//! refused request ([`EnrichErrorKind::Rejected`]: an HTTP 4xx, a request
//! over the size limits, a DNS error response, a command's non-zero exit), a
//! miss, or a parse error included, is healthy, because it says nothing
//! about the upstream. For an enricher whose
//! [`request_controls_latency`](Enricher::request_controls_latency) is true
//! (`dns`, `command`), a timeout and a slow success are healthy too. The
//! breaker opens when, among the last 100 calls within
//! [`CircuitBreakerConfig::window`], there are at least 20 calls, at least
//! [`CircuitBreakerConfig::failures`] of them unhealthy, and at least half
//! of them unhealthy. For
//! [`CircuitBreakerConfig::cooldown`] it then skips every call of that
//! enricher that [`Enricher::cached`] cannot answer: the result records
//! status `skipped` and is delivered, or
//! dropped under [`OnBreakerOpen::Drop`], without the enricher's `on_error`
//! policy. Then the enricher's [`probe`](Enricher::probe) checks the
//! upstream, or, for an enricher without one, one call goes through as a
//! probe: if it is healthy the breaker closes, otherwise it stays open for
//! another cooldown. A stream of distinct requests to a dead upstream
//! therefore costs a few timeouts, not one per request, while requests that
//! fail on their own merits cannot open it. The pipeline asks
//! [`Enricher::cached`] before the breaker, and injects a value it returns
//! as a success without a permit or a breaker record, so an open breaker
//! still serves the `http` and `dns` response caches.
//!
//! # Skipped and shed results
//!
//! A result whose enricher was not called, because its breaker was open or
//! no permit came free in time, records `skipped` or `shed` for that
//! enricher's id in [`EvaluationResult::enrichment_status`], leaves its
//! `inject_field` absent, and the rest of the chain still runs.
//!
//! # Shared requests and the failure cache
//!
//! An enricher that names a [`request_key`](Enricher::request_key) for a
//! result makes each distinct request once at a time: results whose request
//! is already in flight wait for it and take its outcome. When the request
//! times out or fails to fetch, the pipeline also remembers the failure for
//! that enricher and key for the failure cache TTL (60 seconds by default)
//! and applies it to later results with the same key without calling the
//! enricher, so a dead upstream costs one timeout per key instead of one per
//! detection.
//!
//! # Errors
//!
//! Failures are scoped per enricher and do not abort the chain by default;
//! the per-enricher `on_error` policy ([`OnError`]) decides whether to
//! `skip` the field, inject a JSON `null` for it, or `drop` the entire
//! result before serialization. Timeouts are enforced via
//! [`tokio::time::timeout`] using each enricher's [`Enricher::timeout`].
//!
//! A miss ([`EnrichErrorKind::Miss`]) applies the separate `on_miss` policy
//! ([`Enricher::on_miss`]), which falls back to `on_error`, and reports
//! `status="miss"` unless it drops the result.
//!
//! A miss logs at debug level. Every other failure logs a warning at most
//! once per 10 seconds per enricher id; the next warning carries a
//! `suppressed` count of the failures in between.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use rsigma_eval::{EvaluationResult, ResultBody};
use tokio::sync::Semaphore;

use crate::log_throttle::WarnThrottle;
use crate::metrics::{MetricsHook, NoopMetrics};

mod command;
mod command_rules;
pub mod config;
#[cfg(feature = "dns-enrich")]
mod dns;
mod extract;
mod http;
pub mod http_cache;
mod lookup;
#[cfg(feature = "mmdb-enrich")]
mod mmdb;
#[cfg(feature = "stix-enrich")]
mod stix;
mod template;
#[cfg(test)]
mod tests;

pub use crate::scope::Scope;
pub use command::{CommandEnricher, OutputFormat};
#[cfg(feature = "dns-enrich")]
pub use dns::{DnsEnricher, DnsRecordType, DnsResolverConfig, SUPPORTED_DNS_RECORD_TYPES};
pub(crate) use http::validate_header_names;
pub use http::{
    DEFAULT_ENRICHER_MAX_RESPONSE_BYTES, HttpEnricher, HttpEnricherClient,
    build_default_http_client,
};
pub use http_cache::{
    CacheKey, CacheOutcome, DEFAULT_HTTP_CACHE_MAX_BYTES, DEFAULT_HTTP_CACHE_MAX_ENTRIES,
    HttpResponseCache,
};
pub use lookup::LookupEnricher;
#[cfg(feature = "mmdb-enrich")]
pub use mmdb::{MmdbDatabase, MmdbEnricher, MmdbFields, MmdbLookupError};
#[cfg(feature = "stix-enrich")]
pub use stix::{MIN_TEXT_SEARCH_CHARS, StixEnricher, StixEnricherQuery};
#[cfg(any(feature = "mmdb-enrich", feature = "dns-enrich", test))]
pub(crate) use template::empty_key_message;
pub use template::{
    TemplateEnricher, TemplateError, env_references, render_template, render_template_json,
    render_template_url, render_webhook_body, validate_template_namespace,
    validate_url_tenant_position,
};
pub(crate) use template::{
    references_detection_payload, render_enricher_template, render_enricher_template_json,
    render_enricher_template_url, render_template_json_with_ocsf, sanitize_header_value,
    validate_webhook_body_template,
};

/// The kind of [`EvaluationResult`] an [`Enricher`] applies to.
///
/// Fixed at config load. Used for two things:
/// 1. **Template-namespace validation at config load**: a `Detection` enricher
///    may only reference `${detection.*}`; a `Correlation` enricher may only
///    reference `${correlation.*}`. Cross-namespace references fail fast at
///    startup.
/// 2. **Runtime gating in [`EnrichmentPipeline::run`]**: enrichers whose
///    declared kind does not match `result.body`'s variant are skipped before
///    [`Enricher::enrich`] is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnricherKind {
    /// Applies to detection results ([`ResultBody::Detection`]).
    Detection,
    /// Applies to correlation results ([`ResultBody::Correlation`]).
    Correlation,
}

impl EnricherKind {
    /// String label used in metrics, logs, and config errors.
    pub fn as_str(&self) -> &'static str {
        match self {
            EnricherKind::Detection => "detection",
            EnricherKind::Correlation => "correlation",
        }
    }

    /// Returns true if this kind matches the given result body variant.
    pub fn matches(&self, body: &ResultBody) -> bool {
        matches!(
            (self, body),
            (EnricherKind::Detection, ResultBody::Detection(_))
                | (EnricherKind::Correlation, ResultBody::Correlation(_))
        )
    }
}

/// Behavior when an enricher fails (timeout, fetch error, parse error, …).
///
/// Applied per enricher. Defaults to [`OnError::Skip`] so a single failed
/// enrichment never breaks the result stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnError {
    /// Deliver the result unenriched for this field. Default.
    #[default]
    Skip,
    /// Inject `null` under `inject_field` so downstream consumers see a
    /// "we tried" marker rather than missing-field ambiguity.
    Null,
    /// Suppress the result entirely before serialization. Useful for
    /// dedup / pre-filter style enrichers that intentionally drop matches
    /// based on external context.
    Drop,
}

/// A typed enrichment failure attributed to a specific enricher.
#[derive(Debug, Clone)]
pub struct EnrichError {
    /// Stable ID of the enricher that produced the error.
    pub enricher_id: String,
    /// Categorized failure kind.
    pub kind: EnrichErrorKind,
}

impl std::fmt::Display for EnrichError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "enricher '{}': {}", self.enricher_id, self.kind)
    }
}

impl std::error::Error for EnrichError {}

/// Categorized enrichment failure.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum EnrichErrorKind {
    /// The lookup ran and found no data for this key (no MMDB record, no DNS
    /// records, a source cache miss, an extract that matched nothing, …).
    /// Returned only when no `default` is configured.
    Miss(String),
    /// The per-enricher timeout elapsed before [`Enricher::enrich`] returned.
    Timeout,
    /// The upstream did not answer properly: a connection or transport
    /// error, an HTTP 5xx, 408, or 429, a DNS resolver that cannot be
    /// reached, a command that could not run or was killed by a signal.
    /// Counts against the circuit breaker.
    Fetch(String),
    /// The request itself was refused or could not be made: an HTTP 4xx or
    /// other unlisted status, a DNS error response, a command's non-zero
    /// exit, a key or header that renders empty or invalid, a rendered
    /// request over the size limits, a destination the egress policy
    /// denies. Says nothing about the upstream, so the circuit breaker
    /// counts it as a healthy call.
    Rejected(String),
    /// External response could not be parsed (e.g. invalid JSON).
    Parse(String),
    /// Extract expression (jq / jsonpath / cel) failed during evaluation.
    Extract(String),
    /// Template rendering failed at runtime (missing variable in a strict
    /// resolver, invalid expansion, …). The config-load-time validator
    /// catches namespace violations earlier.
    TemplateRender(String),
}

impl std::fmt::Display for EnrichErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrichErrorKind::Miss(m) => write!(f, "no match: {m}"),
            EnrichErrorKind::Timeout => write!(f, "timeout"),
            EnrichErrorKind::Fetch(m) => write!(f, "fetch failed: {m}"),
            EnrichErrorKind::Rejected(m) => write!(f, "request rejected: {m}"),
            EnrichErrorKind::Parse(m) => write!(f, "parse failed: {m}"),
            EnrichErrorKind::Extract(m) => write!(f, "extract failed: {m}"),
            EnrichErrorKind::TemplateRender(m) => write!(f, "template render failed: {m}"),
        }
    }
}

/// Trait implemented by every enrichment primitive (`template`, `lookup`,
/// `http`, `command`, `stix`, `mmdb`, `dns`) and by any bespoke Rust-coded named
/// enricher registered via [`register_builtin`].
///
/// Implementations read shared rule metadata from [`EvaluationResult::header`]
/// and dispatch on `result.body` for kind-specific fields. The pipeline
/// guarantees that `result.body` matches `self.kind()` before calling
/// `enrich()`, so implementations may rely on the matching variant
/// (e.g. via [`EvaluationResult::as_detection`] /
/// [`EvaluationResult::as_correlation`]).
///
/// `enrich` is async to accommodate I/O-bound primitives (HTTP, command).
/// Pure transformations (`template`) still implement `enrich` as `async fn`
/// even though they perform no I/O.
#[async_trait]
pub trait Enricher: Send + Sync {
    /// The kind of result this enricher applies to. Fixed at config load.
    fn kind(&self) -> EnricherKind;

    /// Stable identifier for this enricher instance. Used as a metric label
    /// and in structured log fields. Conventionally something like
    /// `asset_lookup_det` or `enrich_hash_virustotal`.
    fn id(&self) -> &str;

    /// Field name under [`RuleHeader::enrichments`](rsigma_eval::RuleHeader::enrichments)
    /// that this enricher writes to.
    fn inject_field(&self) -> &str;

    /// Per-enricher timeout. The pipeline wraps each `enrich()` call in
    /// [`tokio::time::timeout`] using this value. Defaults to 5 seconds.
    fn timeout(&self) -> Duration {
        Duration::from_secs(5)
    }

    /// Optional scope filter. Applied after the kind-vs-body filter and
    /// before `enrich()` runs. Default is [`Scope::default`] (always fires).
    fn scope(&self) -> &Scope;

    /// Behavior when this enricher fails (timeout, fetch error, …).
    /// Defaults to [`OnError::Skip`].
    fn on_error(&self) -> OnError {
        OnError::Skip
    }

    /// Behavior when this enricher finds no data for a result (it returned
    /// [`EnrichErrorKind::Miss`]). Defaults to [`Self::on_error`].
    fn on_miss(&self) -> OnError {
        self.on_error()
    }

    /// The identity of the external call this enricher would make for
    /// `result` (for example the rendered URL, DNS name, or command line), or
    /// `None` when the enricher does no external I/O.
    ///
    /// Two results with the same key must get the same outcome: the same
    /// value under [`Self::inject_field`] or the same error. When this returns
    /// `Some`, a result whose request is already in flight takes that call's
    /// outcome instead of making it again, and a timeout or fetch failure is
    /// remembered for the pipeline's failure cache TTL so later results with
    /// the same key fail the same way without a call. Defaults to `None`.
    fn request_key(&self, _result: &EvaluationResult) -> Option<String> {
        None
    }

    /// Whether [`Self::enrich`] waits on something outside the process: a
    /// network call, a child process. Such calls take one of the pipeline's
    /// permits and one of this enricher's own; an enricher that only reads
    /// memory runs without either. Defaults to `true`.
    fn calls_out(&self) -> bool {
        true
    }

    /// Whether how long a call takes is up to the request rather than the
    /// upstream: a DNS name whose zone the event picks, a command whose run
    /// time follows its input. When true, a timeout or a slow success is a
    /// request failure for the circuit breaker, so only
    /// [`EnrichErrorKind::Fetch`] failures count against it. Defaults to
    /// `false`.
    fn request_controls_latency(&self) -> bool {
        false
    }

    /// Check the upstream with a fixed request that no result shapes. When
    /// this returns `Some`, a half-open circuit breaker runs it instead of
    /// letting a result's call through as the probe: `Some(true)` closes the
    /// breaker and the result's call goes ahead, `Some(false)` keeps it open
    /// for another cooldown and the result is skipped. It runs under
    /// [`Self::timeout`], and running past it counts as `Some(false)`.
    /// Defaults to `None`, which makes the next call the probe.
    async fn probe(&self) -> Option<bool> {
        None
    }

    /// The value [`Self::enrich`] would inject for `result`, when this
    /// enricher already holds a fresh, unexpired success for its request,
    /// such as an entry in its response cache. The pipeline asks an
    /// enricher that [calls out](Self::calls_out) before it consults the
    /// circuit breaker, so an open breaker still serves cached values. A
    /// value returned here is injected as a success without taking a permit
    /// or counting toward the breaker; `None` lets the call go ahead as
    /// usual. Defaults to `None`.
    async fn cached(&self, _result: &EvaluationResult) -> Option<serde_json::Value> {
        None
    }

    /// Run the enrichment.
    ///
    /// Implementations write into [`RuleHeader::enrichments`](rsigma_eval::RuleHeader::enrichments)
    /// under the configured [`Self::inject_field`]. The pipeline initializes
    /// the map (`None` → `Some(empty)`) before invoking the first enricher
    /// for a given result, so implementations can `unwrap` the map safely.
    async fn enrich(&self, result: &mut EvaluationResult) -> Result<(), EnrichError>;
}

/// Outcome of running a single enricher against a single result.
///
/// Returned internally by [`EnrichmentPipeline::run_one`] so the pipeline
/// driver can decide whether to drop the entire result, log, or continue.
enum EnrichOutcome {
    /// Enricher ran and (possibly) wrote into `enrichments`.
    Ok,
    /// Enricher missed, errored, or timed out and a `skip` policy applied,
    /// or it was skipped or shed without a call.
    Skip,
    /// Enricher missed, errored, or timed out and a `null` policy applied;
    /// the pipeline injected `null` under `inject_field`.
    Null,
    /// Enricher missed, errored, or timed out and a `drop` policy applied;
    /// the pipeline must remove this result from the output vec.
    Drop,
    /// Enricher was filtered out (kind or scope mismatch) before running.
    Filtered,
}

/// Execution surface for a configured set of enrichers.
///
/// One pipeline owns one `Vec<Box<dyn Enricher>>` plus a shared
/// [`Semaphore`] that bounds the number of in-flight enrichments across
/// all results in a batch.
///
/// The pipeline is constructed by the daemon config layer
/// (`crates/rsigma-cli/src/daemon/enrichment/config.rs`) and held inside
/// the daemon's sink task. Each [`ProcessResult`](rsigma_eval::ProcessResult)
/// (a `Vec<EvaluationResult>`) flows through [`EnrichmentPipeline::run`]
/// before it is serialized.
pub struct EnrichmentPipeline {
    enrichers: Vec<Box<dyn Enricher>>,
    semaphore: Arc<Semaphore>,
    max_concurrent: usize,
    /// Permits per enricher that calls out, by enricher index.
    shares: Vec<Option<Arc<Semaphore>>>,
    max_per_enricher: usize,
    /// Circuit breakers by enricher index for enrichers that call out, or
    /// none when turned off.
    breakers: Vec<Option<Arc<CircuitBreaker>>>,
    /// How long a call waits for its permits, or `None` for the enricher's
    /// own timeout.
    queue_timeout: Option<Duration>,
    ordered_delivery: bool,
    metrics: Arc<dyn MetricsHook>,
    needs_event: bool,
    failure_logs: Arc<FailureLogs>,
    failure_cache: Option<Arc<FailureCache>>,
    in_flight: Arc<InFlight>,
    enrichment_fields: Arc<HashMap<Vec<String>, Vec<String>>>,
}

/// When an enricher's circuit breaker opens, and what it does to the
/// results it skips. See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Unhealthy calls (upstream failures and slow successes) among the
    /// recent calls that open the breaker, which also needs at least 20
    /// recent calls and half of them unhealthy. Zero turns the breaker off.
    pub failures: u32,
    /// How far back calls count.
    pub window: Duration,
    /// How long an open breaker skips calls before it lets one probe call
    /// through.
    pub cooldown: Duration,
    /// What happens to a result whose enricher the open breaker skipped.
    pub on_open: OnBreakerOpen,
}

impl Default for CircuitBreakerConfig {
    /// With 20 or more calls within 30 seconds, 10 or more of them and at
    /// least half unhealthy open the breaker for 30 seconds; skipped
    /// results are delivered.
    fn default() -> Self {
        Self {
            failures: 10,
            window: Duration::from_secs(30),
            cooldown: Duration::from_secs(30),
            on_open: OnBreakerOpen::Deliver,
        }
    }
}

/// What the pipeline does with a result whose enricher an open circuit
/// breaker skipped. The enricher's `on_error` policy does not apply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnBreakerOpen {
    /// Deliver the result with status `skipped` for the enricher in its
    /// `enrichment_status`. Default.
    #[default]
    Deliver,
    /// Drop the result.
    Drop,
}

/// Calls a circuit breaker remembers.
const BREAKER_WINDOW_CALLS: usize = 100;

/// Calls a circuit breaker needs to have seen before it can open.
const BREAKER_MIN_CALLS: usize = 20;

/// How a finished call bears on its upstream's health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallHealth {
    Ok,
    /// Succeeded, but took more than half the enricher's timeout.
    Slow,
    /// Timed out or failed to fetch.
    UpstreamFailure,
    /// Failed for a reason that belongs to the request.
    RequestFailure,
}

impl CallHealth {
    /// `request_latency` is [`Enricher::request_controls_latency`].
    fn of(
        outcome: &Result<(), EnrichError>,
        elapsed: Duration,
        timeout: Duration,
        request_latency: bool,
    ) -> Self {
        match outcome {
            Ok(()) if elapsed > timeout / 2 && request_latency => CallHealth::RequestFailure,
            Ok(()) if elapsed > timeout / 2 => CallHealth::Slow,
            Ok(()) => CallHealth::Ok,
            Err(EnrichError {
                kind: EnrichErrorKind::Fetch(_),
                ..
            }) => CallHealth::UpstreamFailure,
            Err(EnrichError {
                kind: EnrichErrorKind::Timeout,
                ..
            }) if !request_latency => CallHealth::UpstreamFailure,
            Err(_) => CallHealth::RequestFailure,
        }
    }

    fn unhealthy(self) -> bool {
        matches!(self, CallHealth::Slow | CallHealth::UpstreamFailure)
    }
}

/// What a circuit breaker lets a call do.
enum Admission {
    Call,
    /// The breaker is half-open and this call is the probe.
    Probe,
    Reject,
}

/// One enricher's circuit breaker, keyed on nothing but the enricher.
struct CircuitBreaker {
    config: CircuitBreakerConfig,
    state: Mutex<BreakerState>,
}

#[derive(Default)]
struct BreakerState {
    /// When each recent call finished and whether it was unhealthy, oldest
    /// first.
    calls: std::collections::VecDeque<(tokio::time::Instant, bool)>,
    /// Unhealthy calls in `calls`.
    unhealthy: usize,
    open_until: Option<tokio::time::Instant>,
    probing: bool,
}

impl BreakerState {
    fn forget(&mut self) {
        self.calls.clear();
        self.unhealthy = 0;
    }
}

impl CircuitBreaker {
    fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            state: Mutex::new(BreakerState::default()),
        }
    }

    fn admit(&self, now: tokio::time::Instant) -> Admission {
        let mut state = self.state.lock();
        match state.open_until {
            None => Admission::Call,
            Some(until) if now < until || state.probing => Admission::Reject,
            Some(_) => {
                state.probing = true;
                Admission::Probe
            }
        }
    }

    /// Record a call's health. Returns `Some(open)` when the breaker opened
    /// (or a probe failed and kept it open) or closed.
    fn record(&self, health: CallHealth, probe: bool, now: tokio::time::Instant) -> Option<bool> {
        let unhealthy = health.unhealthy();
        let mut state = self.state.lock();
        if probe {
            state.probing = false;
            if unhealthy {
                state.open_until = Some(now + self.config.cooldown);
                return Some(true);
            }
            state.open_until = None;
            state.forget();
            return Some(false);
        }
        if state.open_until.is_some() {
            return None;
        }
        state.calls.push_back((now, unhealthy));
        state.unhealthy += usize::from(unhealthy);
        while let Some(&(at, was_unhealthy)) = state.calls.front() {
            if state.calls.len() <= BREAKER_WINDOW_CALLS
                && now.duration_since(at) <= self.config.window
            {
                break;
            }
            state.calls.pop_front();
            state.unhealthy -= usize::from(was_unhealthy);
        }
        let calls = state.calls.len();
        if calls < BREAKER_MIN_CALLS
            || state.unhealthy < self.config.failures as usize
            || state.unhealthy * 2 < calls
        {
            return None;
        }
        state.forget();
        state.open_until = Some(now + self.config.cooldown);
        Some(true)
    }

    fn is_open(&self, now: tokio::time::Instant) -> bool {
        self.state
            .lock()
            .open_until
            .is_some_and(|until| now < until)
    }

    /// A probe that ended without an outcome frees the probe slot.
    fn abandon_probe(&self) {
        self.state.lock().probing = false;
    }
}

/// The permits one call holds while it runs.
struct Permits<'a> {
    _share: Option<tokio::sync::SemaphorePermit<'a>>,
    _pool: Option<tokio::sync::SemaphorePermit<'a>>,
}

/// Frees a probe slot if the probing call is dropped before it records an
/// outcome.
struct ProbeGuard<'a> {
    breaker: &'a CircuitBreaker,
    recorded: bool,
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if !self.recorded {
            self.breaker.abandon_probe();
        }
    }
}

/// Why an enricher was not called for a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unenriched {
    /// Its circuit breaker was open.
    Skipped,
    /// No permit came free within the queue timeout.
    Shed,
}

impl Unenriched {
    fn status(self) -> &'static str {
        match self {
            Unenriched::Skipped => "skipped",
            Unenriched::Shed => "shed",
        }
    }
}

/// What a finished call produced for its request.
#[derive(Debug, Clone)]
enum SharedOutcome {
    /// The value written under `inject_field`, if any.
    Done(Option<serde_json::Value>),
    Failed(EnrichErrorKind),
    /// The call was not made.
    Unenriched(Unenriched),
}

/// Calls in progress, keyed like [`FailureCache`]. A result whose request is
/// already being made waits for that call and takes its outcome instead of
/// making the same call again.
#[derive(Default)]
struct InFlight {
    calls: Mutex<HashMap<[u8; 32], tokio::sync::watch::Receiver<Option<SharedOutcome>>>>,
}

enum Flight {
    /// This result makes the call and publishes the outcome.
    Leader(FlightGuard),
    /// Another result is making the call.
    Follower(tokio::sync::watch::Receiver<Option<SharedOutcome>>),
}

impl InFlight {
    fn join(self: &Arc<Self>, key: [u8; 32]) -> Flight {
        let mut calls = self.calls.lock();
        if let Some(rx) = calls.get(&key) {
            return Flight::Follower(rx.clone());
        }
        let (tx, rx) = tokio::sync::watch::channel(None);
        calls.insert(key, rx);
        Flight::Leader(FlightGuard {
            in_flight: Arc::clone(self),
            key,
            tx,
        })
    }
}

/// Removes the in-flight entry when the leading call ends, whether it
/// published an outcome or was cancelled.
struct FlightGuard {
    in_flight: Arc<InFlight>,
    key: [u8; 32],
    tx: tokio::sync::watch::Sender<Option<SharedOutcome>>,
}

impl FlightGuard {
    fn publish(self, outcome: SharedOutcome) {
        self.tx.send_replace(Some(outcome));
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut calls = self.in_flight.calls.lock();
        if calls
            .get(&self.key)
            .is_some_and(|rx| rx.same_channel(&self.tx.subscribe()))
        {
            calls.remove(&self.key);
        }
    }
}

/// Wait for the leading call's outcome. `None` when the leader went away
/// without one, in which case the caller makes the call itself.
async fn wait_for_leader(
    mut rx: tokio::sync::watch::Receiver<Option<SharedOutcome>>,
) -> Option<SharedOutcome> {
    loop {
        if let Some(outcome) = rx.borrow_and_update().clone() {
            return Some(outcome);
        }
        if rx.changed().await.is_err() {
            return rx.borrow().clone();
        }
    }
}

/// Default for [`EnrichmentPipeline::with_failure_cache_ttl`].
pub const DEFAULT_FAILURE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Most failures the cache remembers at once. Past this, new failures are
/// not cached until old ones expire.
const MAX_FAILURE_CACHE_ENTRIES: usize = 10_000;

/// Recent timeouts and fetch failures, keyed by a digest of the enricher id
/// and its [`Enricher::request_key`].
struct FailureCache {
    ttl: Duration,
    entries: Mutex<HashMap<[u8; 32], (Instant, EnrichErrorKind)>>,
}

impl FailureCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn digest(enricher_id: &str, key: &str) -> [u8; 32] {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(enricher_id.as_bytes());
        hasher.update([0]);
        hasher.update(key.as_bytes());
        hasher.finalize().into()
    }

    /// The cached failure for `key`, if it has not expired.
    fn get(&self, key: &[u8; 32], now: Instant) -> Option<EnrichErrorKind> {
        let mut entries = self.entries.lock();
        match entries.get(key) {
            Some((expires, kind)) if *expires > now => Some(kind.clone()),
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    fn insert(&self, key: [u8; 32], kind: EnrichErrorKind, now: Instant) {
        let mut entries = self.entries.lock();
        if entries.len() >= MAX_FAILURE_CACHE_ENTRIES {
            entries.retain(|_, (expires, _)| *expires > now);
            if entries.len() >= MAX_FAILURE_CACHE_ENTRIES {
                return;
            }
        }
        entries.insert(key, (now + self.ttl, kind));
    }
}

/// Rate limits the failure warnings of each enricher id.
#[derive(Default)]
struct FailureLogs {
    throttles: Mutex<HashMap<String, WarnThrottle>>,
}

impl FailureLogs {
    /// Count one failure of `enricher_id`. Returns the failures the warning
    /// should cover, or `None` when the warning is deferred.
    fn record(&self, enricher_id: &str, now: Instant) -> Option<u64> {
        let mut throttles = self.throttles.lock();
        match throttles.get_mut(enricher_id) {
            Some(throttle) => throttle.record(now),
            None => throttles
                .entry(enricher_id.to_string())
                .or_default()
                .record(now),
        }
    }
}

impl Drop for FailureLogs {
    fn drop(&mut self) {
        for (enricher_id, throttle) in self.throttles.get_mut().iter_mut() {
            let suppressed = throttle.take_pending();
            if suppressed > 0 {
                tracing::warn!(
                    enricher_id = %enricher_id,
                    suppressed,
                    "Enricher failures suppressed since the last warning"
                );
            }
        }
    }
}

impl std::fmt::Debug for EnrichmentPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrichmentPipeline")
            .field("enrichers", &self.enrichers.len())
            .field("permits", &self.semaphore.available_permits())
            .field("max_concurrent", &self.max_concurrent)
            .field("needs_event", &self.needs_event)
            .field(
                "failure_cache_ttl",
                &self.failure_cache.as_ref().map(|c| c.ttl),
            )
            .finish()
    }
}

impl EnrichmentPipeline {
    /// Build a pipeline from a list of configured enrichers.
    ///
    /// `max_concurrent_enrichments` bounds the number of results that can
    /// be enriched in parallel; defaults to 16 if zero is passed. The
    /// failure cache starts at [`DEFAULT_FAILURE_CACHE_TTL`].
    /// Metrics default to a no-op sink; call [`Self::with_metrics`] to
    /// route counters and latency histograms into a real
    /// [`MetricsHook`] implementation.
    ///
    /// A pipeline built here reports [`needs_event`](Self::needs_event) as
    /// `false`, because the boxed enrichers do not expose their templates.
    pub fn new(enrichers: Vec<Box<dyn Enricher>>, max_concurrent_enrichments: usize) -> Self {
        let permits = if max_concurrent_enrichments == 0 {
            16
        } else {
            max_concurrent_enrichments
        };
        let mut enrichment_fields: HashMap<Vec<String>, Vec<String>> = HashMap::new();
        for enricher in &enrichers {
            enrichment_fields
                .entry(crate::selector::split_path(enricher.inject_field()))
                .or_default()
                .push(enricher.id().to_string());
        }
        let mut pipeline = Self {
            enrichers,
            semaphore: Arc::new(Semaphore::new(permits)),
            max_concurrent: permits,
            shares: Vec::new(),
            max_per_enricher: 0,
            breakers: Vec::new(),
            queue_timeout: None,
            ordered_delivery: false,
            metrics: Arc::new(NoopMetrics),
            needs_event: false,
            failure_logs: Arc::default(),
            failure_cache: Some(Arc::new(FailureCache::new(DEFAULT_FAILURE_CACHE_TTL))),
            in_flight: Arc::default(),
            enrichment_fields: Arc::new(enrichment_fields),
        };
        pipeline = pipeline
            .with_max_concurrent_per_enricher(0)
            .with_circuit_breaker(CircuitBreakerConfig::default());
        pipeline
    }

    /// How many calls one enricher that calls out may have in flight. Zero
    /// picks the default: `max_concurrent_enrichments` divided by the number
    /// of such enrichers, at least one. Capped at
    /// `max_concurrent_enrichments`.
    pub fn with_max_concurrent_per_enricher(mut self, per_enricher: usize) -> Self {
        let calling = self.enrichers.iter().filter(|e| e.calls_out()).count();
        let share = if per_enricher == 0 {
            self.max_concurrent / calling.max(1)
        } else {
            per_enricher
        }
        .clamp(1, self.max_concurrent);
        self.max_per_enricher = share;
        self.shares = self
            .enrichers
            .iter()
            .map(|e| e.calls_out().then(|| Arc::new(Semaphore::new(share))))
            .collect();
        self
    }

    /// The calls one enricher that calls out may have in flight.
    pub fn max_concurrent_per_enricher(&self) -> usize {
        self.max_per_enricher
    }

    /// How long a call to an enricher that calls out may wait for a free
    /// permit before it fails with a timeout; `None` waits up to the
    /// enricher's own timeout. Once it has its permits, the call has the
    /// enricher's full timeout.
    pub fn with_queue_timeout(mut self, queue_timeout: Option<Duration>) -> Self {
        self.queue_timeout = queue_timeout;
        self
    }

    /// The configured wait for a free permit, if any.
    pub fn queue_timeout(&self) -> Option<Duration> {
        self.queue_timeout
    }

    /// Ask a caller that runs batches concurrently, like the daemon's sink,
    /// to deliver them in arrival order rather than as each finishes.
    pub fn with_ordered_delivery(mut self, ordered: bool) -> Self {
        self.ordered_delivery = ordered;
        self
    }

    /// Whether batches should be delivered in arrival order.
    pub fn ordered_delivery(&self) -> bool {
        self.ordered_delivery
    }

    /// Set when each enricher's circuit breaker opens and what it does to
    /// the results it skips. A `failures` of zero turns the breakers off.
    pub fn with_circuit_breaker(mut self, config: CircuitBreakerConfig) -> Self {
        self.breakers = if config.failures == 0 {
            Vec::new()
        } else {
            self.enrichers
                .iter()
                .map(|e| e.calls_out().then(|| Arc::new(CircuitBreaker::new(config))))
                .collect()
        };
        self
    }

    /// How long a timeout or fetch failure is remembered per enricher and
    /// [`request_key`](Enricher::request_key). Zero turns the
    /// failure cache off.
    pub fn with_failure_cache_ttl(mut self, ttl: Duration) -> Self {
        self.failure_cache = (!ttl.is_zero()).then(|| Arc::new(FailureCache::new(ttl)));
        self
    }

    /// The number of enricher calls that wait on something outside the
    /// process this pipeline has in flight at once.
    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// Whether any configured enricher reads a detection payload that the
    /// engine must retain on the result.
    ///
    /// True when a rendered template references `${detection.fields.*}`,
    /// `${detection.event.*}`, or bare `${detection.event}`. Those references
    /// resolve only when the engine retains the event on the result.
    ///
    /// A caller that builds its own engine passes this to
    /// [`RuntimeEngine::set_include_event`](crate::RuntimeEngine::set_include_event)
    /// (or [`LogProcessor::set_include_event`](crate::LogProcessor::set_include_event)),
    /// and, unless it wants events delivered, removes them after
    /// [`run`](Self::run) with
    /// [`strip_auto_retained_event`](crate::strip_auto_retained_event).
    ///
    /// Only [`build_enrichers`](crate::build_enrichers) and
    /// [`build_enrichers_full`](crate::build_enrichers_full) compute this
    /// flag, from each entry's
    /// [`rendered_fields`](crate::EnricherConfig::rendered_fields). A pipeline
    /// assembled with [`new`](Self::new) always reports `false`, so a caller
    /// whose hand-built enrichers render those references turns retention on
    /// itself with `set_include_event(true)`.
    pub fn needs_event(&self) -> bool {
        self.needs_event
    }

    pub(crate) fn set_needs_event(&mut self, needs_event: bool) {
        self.needs_event = needs_event;
    }

    /// Replace the metrics hook this pipeline reports into. The daemon
    /// passes its Prometheus-backed `Metrics` here; library consumers
    /// can pass any [`MetricsHook`] implementation.
    ///
    /// Pre-registers `(enricher_id, kind)` for every configured
    /// enricher so `rsigma_enrichment_total{...}` and
    /// `rsigma_enrichment_duration_seconds{...}` are emitted on
    /// `/metrics` from the first scrape, even before any enricher has
    /// fired.
    pub fn with_metrics(mut self, metrics: Arc<dyn MetricsHook>) -> Self {
        for enricher in &self.enrichers {
            metrics.register_enricher(enricher.id(), enricher.kind().as_str());
        }
        self.metrics = metrics;
        self
    }

    /// Returns true if no enrichers are configured.
    ///
    /// The daemon sink task uses this to skip enrichment work entirely
    /// (no permit acquisition, no per-result loop) when no enrichers are
    /// configured.
    pub fn is_empty(&self) -> bool {
        self.enrichers.is_empty()
    }

    /// Number of configured enrichers (across both kinds).
    pub fn len(&self) -> usize {
        self.enrichers.len()
    }

    /// The ids of the enrichers that write each `inject_field` path, as the
    /// `enrichment.<path>` selectors split it, in configured order. Pass it to
    /// [`build_alert_pipeline`](crate::build_alert_pipeline) and
    /// [`build_risk_layer`](crate::build_risk_layer).
    pub fn enrichment_fields(&self) -> Arc<HashMap<Vec<String>, Vec<String>>> {
        Arc::clone(&self.enrichment_fields)
    }

    /// Iterate over the configured enrichers (read-only view, used for
    /// reload-diff logging and tests).
    pub fn enrichers(&self) -> impl Iterator<Item = &dyn Enricher> {
        self.enrichers.iter().map(|e| &**e)
    }

    /// Whether some enricher applies to `result`: its kind matches the
    /// result's body and its scope admits the result.
    pub fn applies_to(&self, result: &EvaluationResult) -> bool {
        self.enrichers
            .iter()
            .any(|e| e.kind().matches(&result.body) && e.scope().matches(result))
    }

    /// Deliver `results` without the calls that wait on something outside
    /// the process: every enricher that [calls out](Enricher::calls_out)
    /// and applies to a result records status `shed` in the result's
    /// `enrichment_status`, and `waited` as its duration. Every other
    /// enricher that applies still runs, under its `on_miss` and `on_error`
    /// policies, so a result no calling enricher applies to is enriched in
    /// full and not shed. For a caller, like the daemon's sink, that cannot
    /// start enriching a batch in time. A caller flooded with more shed
    /// batches than it can run uses [`Self::shed_all`] instead.
    pub async fn shed(&self, results: &mut Vec<EvaluationResult>, waited: Duration) {
        let mut dropped = Vec::new();
        for (idx, result) in results.iter_mut().enumerate() {
            for (index, enricher) in self.enrichers.iter().enumerate() {
                if !enricher.kind().matches(&result.body) || !enricher.scope().matches(result) {
                    continue;
                }
                if !enricher.calls_out() {
                    if let EnrichOutcome::Drop =
                        self.run_one(index, enricher.as_ref(), result).await
                    {
                        dropped.push(idx);
                        break;
                    }
                    continue;
                }
                self.metrics.on_enrichment_shed(enricher.id());
                mark_unenriched(result, enricher.id(), Unenriched::Shed);
                self.metrics.on_enrichment_completed(
                    enricher.id(),
                    enricher.kind().as_str(),
                    Unenriched::Shed.status(),
                    waited.as_secs_f64(),
                );
            }
        }
        if !dropped.is_empty() {
            let mut idx = 0;
            results.retain(|_| {
                let keep = dropped.binary_search(&idx).is_err();
                idx += 1;
                keep
            });
        }
    }

    /// Deliver `results` without running any enricher: every enricher that
    /// applies to a result, whether it calls out or only reads memory,
    /// records status `shed` in the result's `enrichment_status`, and
    /// `waited` as its duration. For a caller, like the daemon's sink, that
    /// already runs as many [`Self::shed`] batches as it allows.
    pub fn shed_all(&self, results: &mut [EvaluationResult], waited: Duration) {
        for result in results.iter_mut() {
            for enricher in &self.enrichers {
                if !enricher.kind().matches(&result.body) || !enricher.scope().matches(result) {
                    continue;
                }
                self.metrics.on_enrichment_shed(enricher.id());
                mark_unenriched(result, enricher.id(), Unenriched::Shed);
                self.metrics.on_enrichment_completed(
                    enricher.id(),
                    enricher.kind().as_str(),
                    Unenriched::Shed.status(),
                    waited.as_secs_f64(),
                );
            }
        }
    }

    /// How long a batch may wait for a caller that bounds the batches it
    /// enriches at once before the caller sheds it: the queue timeout, or
    /// without one the longest timeout among the enrichers.
    pub fn intake_timeout(&self) -> Duration {
        self.queue_timeout.unwrap_or_else(|| {
            self.enrichers
                .iter()
                .map(|e| e.timeout())
                .max()
                .unwrap_or(Duration::from_secs(5))
        })
    }

    /// Run every applicable enricher against each result in `results`.
    ///
    /// Results are enriched concurrently. For each result the pipeline:
    /// 1. Iterates the configured enricher list in order.
    /// 2. Skips enrichers whose [`EnricherKind`] does not match the
    ///    result's body variant.
    /// 3. Skips enrichers whose [`Scope`] excludes this result.
    /// 4. Applies a cached failure for the enricher's
    ///    [`request_key`](Enricher::request_key) without calling it, injects
    ///    the value [`Enricher::cached`] returns for an enricher that calls
    ///    out, skips the enricher while its circuit breaker is open, or, for an
    ///    enricher that calls out, waits up to the queue timeout for its
    ///    permits (shedding the call when none comes free) and then wraps
    ///    the `enrich()` call in [`tokio::time::timeout`] using the
    ///    enricher's timeout.
    /// 5. On a miss, applies the enricher's [`Enricher::on_miss`] policy, and
    ///    on any other error its [`Enricher::on_error`] policy.
    /// 6. If any enricher in the chain returns the internal `Drop`
    ///    outcome (via an enricher whose [`OnError`] policy is set
    ///    to [`OnError::Drop`], or a breaker set to
    ///    [`OnBreakerOpen::Drop`] that skipped it), the result is removed
    ///    from the output.
    ///
    /// The surviving results keep their order. The pipeline initializes
    /// `result.header.enrichments` to `Some(empty)` lazily on first
    /// successful injection, so the `skip_serializing_if = "Option::is_none"`
    /// contract on `RuleHeader::enrichments` is preserved when no enricher
    /// writes.
    pub async fn run(&self, results: &mut Vec<EvaluationResult>) {
        if self.enrichers.is_empty() || results.is_empty() {
            return;
        }

        // A fixed set of workers pulls results from a shared queue, so a slow
        // result holds up only its own worker and the batch costs no
        // allocation per result.
        let workers = self.max_concurrent.min(results.len());
        let queue = Mutex::new(results.iter_mut().enumerate());
        let dropped = futures_util::future::join_all((0..workers).map(|_| async {
            let mut dropped = Vec::new();
            loop {
                let Some((idx, result)) = queue.lock().next() else {
                    break;
                };
                if self.enrich_one(result).await {
                    dropped.push(idx);
                }
            }
            dropped
        }))
        .await;
        let mut dropped: Vec<usize> = dropped.into_iter().flatten().collect();
        if !dropped.is_empty() {
            dropped.sort_unstable();
            let mut next = dropped.into_iter().peekable();
            let mut idx = 0;
            results.retain(|_| {
                let keep = next.peek() != Some(&idx);
                if !keep {
                    next.next();
                }
                idx += 1;
                keep
            });
        }
    }

    /// Run the enricher chain on one result. Returns true when the result
    /// must be dropped.
    async fn enrich_one(&self, result: &mut EvaluationResult) -> bool {
        for (index, enricher) in self.enrichers.iter().enumerate() {
            if let EnrichOutcome::Drop = self.run_one(index, enricher.as_ref(), result).await {
                return true;
            }
        }
        false
    }

    /// Wait for the permits a call to `enricher` needs, until `deadline`.
    /// `None` when the deadline passed first.
    async fn permits(
        &self,
        index: usize,
        enricher: &dyn Enricher,
        deadline: tokio::time::Instant,
    ) -> Option<Permits<'_>> {
        let share = self.shares.get(index).and_then(Option::as_ref);
        let calls_out = enricher.calls_out();
        let permits = tokio::time::timeout_at(deadline, async move {
            let share = match share {
                Some(share) => share.acquire().await.ok(),
                None => None,
            };
            let pool = if calls_out {
                self.semaphore.acquire().await.ok()
            } else {
                None
            };
            Permits {
                _share: share,
                _pool: pool,
            }
        })
        .await
        .ok()?;
        // Permits freed at the deadline leave no time for the call.
        (tokio::time::Instant::now() < deadline).then_some(permits)
    }

    /// Run a single enricher against a single result, applying the
    /// kind-vs-body filter, scope filter, circuit breaker, timeout, and
    /// on_miss or on_error policy.
    /// Records `rsigma_enrichment_total{enricher_id, kind, status}` and
    /// `rsigma_enrichment_duration_seconds{enricher_id, kind}` via the
    /// configured `MetricsHook` for every non-filtered call.
    async fn run_one(
        &self,
        index: usize,
        enricher: &dyn Enricher,
        result: &mut EvaluationResult,
    ) -> EnrichOutcome {
        let metrics = self.metrics.as_ref();
        if !enricher.kind().matches(&result.body) {
            return EnrichOutcome::Filtered;
        }
        if !enricher.scope().matches(result) {
            return EnrichOutcome::Filtered;
        }

        let inject_field = enricher.inject_field().to_string();
        let id = enricher.id().to_string();
        let kind_label = enricher.kind().as_str();

        let request = enricher
            .request_key(result)
            .map(|key| FailureCache::digest(&id, &key));
        let started = Instant::now();
        let mut leader = None;
        let mut answered = None;
        if let Some(key) = request {
            answered = self
                .failure_cache
                .as_ref()
                .and_then(|cache| cache.get(&key, started))
                .map(SharedOutcome::Failed);
            if answered.is_none() {
                match self.in_flight.join(key) {
                    Flight::Leader(guard) => leader = Some(guard),
                    Flight::Follower(rx) => answered = wait_for_leader(rx).await,
                }
            }
        }

        let (err, elapsed) = match answered {
            Some(SharedOutcome::Done(value)) => {
                metrics.on_enrichment_short_circuit(&id);
                if let Some(value) = value {
                    inject_enrichment(result, &inject_field, value);
                }
                let elapsed = started.elapsed().as_secs_f64();
                metrics.on_enrichment_completed(&id, kind_label, "success", elapsed);
                return EnrichOutcome::Ok;
            }
            Some(SharedOutcome::Failed(kind)) => {
                metrics.on_enrichment_short_circuit(&id);
                let err = EnrichError {
                    enricher_id: id.clone(),
                    kind,
                };
                (err, started.elapsed().as_secs_f64())
            }
            Some(SharedOutcome::Unenriched(how)) => {
                metrics.on_enrichment_short_circuit(&id);
                let elapsed = started.elapsed().as_secs_f64();
                return self.unenriched(index, enricher, result, how, elapsed);
            }
            None => {
                if enricher.calls_out()
                    && let Some(value) = enricher.cached(result).await
                {
                    if let Some(leader) = leader {
                        leader.publish(SharedOutcome::Done(Some(value.clone())));
                    }
                    inject_enrichment(result, &inject_field, value);
                    let elapsed = started.elapsed().as_secs_f64();
                    metrics.on_enrichment_completed(&id, kind_label, "success", elapsed);
                    return EnrichOutcome::Ok;
                }
                let breaker = self.breakers.get(index).and_then(Option::as_deref);
                let mut probe = None;
                match breaker.map(|b| b.admit(tokio::time::Instant::now())) {
                    Some(Admission::Reject) => {
                        metrics.on_enrichment_short_circuit(&id);
                        if let Some(leader) = leader {
                            leader.publish(SharedOutcome::Unenriched(Unenriched::Skipped));
                        }
                        let elapsed = started.elapsed().as_secs_f64();
                        return self.unenriched(
                            index,
                            enricher,
                            result,
                            Unenriched::Skipped,
                            elapsed,
                        );
                    }
                    Some(Admission::Probe) => {
                        if let Some(breaker) = breaker {
                            let mut guard = ProbeGuard {
                                breaker,
                                recorded: false,
                            };
                            let checked =
                                tokio::time::timeout(enricher.timeout(), enricher.probe())
                                    .await
                                    .unwrap_or(Some(false));
                            match checked {
                                None => probe = Some(guard),
                                Some(healthy) => {
                                    guard.recorded = true;
                                    let health = if healthy {
                                        CallHealth::Ok
                                    } else {
                                        CallHealth::UpstreamFailure
                                    };
                                    let open =
                                        breaker.record(health, true, tokio::time::Instant::now())
                                            == Some(true);
                                    self.circuit_changed(&id, breaker, open);
                                    if open {
                                        metrics.on_enrichment_short_circuit(&id);
                                        if let Some(leader) = leader {
                                            leader.publish(SharedOutcome::Unenriched(
                                                Unenriched::Skipped,
                                            ));
                                        }
                                        let elapsed = started.elapsed().as_secs_f64();
                                        return self.unenriched(
                                            index,
                                            enricher,
                                            result,
                                            Unenriched::Skipped,
                                            elapsed,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Some(Admission::Call) | None => {}
                }

                metrics.on_enrichment_queue_depth_change(1);
                let queue_deadline = tokio::time::Instant::now()
                    + self.queue_timeout.unwrap_or_else(|| enricher.timeout());
                let permits = if enricher.calls_out() {
                    self.permits(index, enricher, queue_deadline).await
                } else {
                    Some(Permits {
                        _share: None,
                        _pool: None,
                    })
                };
                // The breaker may have opened while this call waited.
                let opened = probe.is_none()
                    && breaker.is_some_and(|b| b.is_open(tokio::time::Instant::now()));
                let call = match permits {
                    Some(_) if opened => Err(Unenriched::Skipped),
                    Some(_permits) => {
                        let call_started = tokio::time::Instant::now();
                        let outcome =
                            match tokio::time::timeout(enricher.timeout(), enricher.enrich(result))
                                .await
                            {
                                Ok(outcome) => outcome,
                                Err(_) => Err(EnrichError {
                                    enricher_id: id.clone(),
                                    kind: EnrichErrorKind::Timeout,
                                }),
                            };
                        Ok((outcome, call_started.elapsed()))
                    }
                    None => Err(Unenriched::Shed),
                };
                let elapsed = started.elapsed().as_secs_f64();
                metrics.on_enrichment_queue_depth_change(-1);

                let (outcome, call_elapsed) = match call {
                    Ok(call) => call,
                    Err(how) => {
                        // No call was made: the breaker opened while this one
                        // waited, or no permit came free in time. Neither says
                        // anything about this request or the upstream, so the
                        // failure cache and the breaker leave it out.
                        if opened {
                            metrics.on_enrichment_short_circuit(&id);
                        }
                        drop(probe);
                        if let Some(leader) = leader {
                            leader.publish(SharedOutcome::Unenriched(how));
                        }
                        return self.unenriched(index, enricher, result, how, elapsed);
                    }
                };

                if let Some(breaker) = breaker {
                    let probing = probe.is_some();
                    if let Some(guard) = probe.as_mut() {
                        guard.recorded = true;
                    }
                    let health = CallHealth::of(
                        &outcome,
                        call_elapsed,
                        enricher.timeout(),
                        enricher.request_controls_latency(),
                    );
                    if let Some(open) = breaker.record(health, probing, tokio::time::Instant::now())
                    {
                        self.circuit_changed(&id, breaker, open);
                    }
                }

                let err = match outcome {
                    Ok(()) => {
                        if let Some(leader) = leader {
                            let injected = result
                                .header
                                .enrichments
                                .as_ref()
                                .and_then(|map| map.get(&inject_field))
                                .cloned();
                            leader.publish(SharedOutcome::Done(injected));
                        }
                        metrics.on_enrichment_completed(&id, kind_label, "success", elapsed);
                        return EnrichOutcome::Ok;
                    }
                    Err(e) => e,
                };
                if let (Some(key), Some(cache)) = (request, &self.failure_cache)
                    && matches!(
                        err.kind,
                        EnrichErrorKind::Timeout
                            | EnrichErrorKind::Fetch(_)
                            | EnrichErrorKind::Rejected(_)
                    )
                {
                    cache.insert(key, err.kind.clone(), Instant::now());
                }
                if let Some(leader) = leader {
                    leader.publish(SharedOutcome::Failed(err.kind.clone()));
                }
                (err, elapsed)
            }
        };
        self.apply_policy(enricher, result, err, elapsed)
    }

    /// Report that an enricher's circuit breaker opened, or a failed probe
    /// kept it open, or that it closed.
    fn circuit_changed(&self, id: &str, breaker: &CircuitBreaker, open: bool) {
        self.metrics.on_enrichment_circuit(id, open);
        if open {
            tracing::warn!(
                enricher_id = %id,
                cooldown_secs = breaker.config.cooldown.as_secs_f64(),
                "Enricher circuit opened after repeated upstream failures or slow calls; skipping its calls"
            );
        } else {
            tracing::info!(enricher_id = %id, "Enricher circuit closed");
        }
    }

    /// Finish a result whose enricher was not called: record the status in
    /// `enrichment_status` and deliver it, or drop it when the breaker was
    /// open and its policy says so.
    fn unenriched(
        &self,
        index: usize,
        enricher: &dyn Enricher,
        result: &mut EvaluationResult,
        how: Unenriched,
        elapsed: f64,
    ) -> EnrichOutcome {
        let metrics = self.metrics.as_ref();
        let id = enricher.id();
        let kind_label = enricher.kind().as_str();
        match how {
            Unenriched::Skipped => {
                let on_open = self
                    .breakers
                    .get(index)
                    .and_then(Option::as_deref)
                    .map_or(OnBreakerOpen::Deliver, |b| b.config.on_open);
                if on_open == OnBreakerOpen::Drop {
                    metrics.on_enrichment_completed(id, kind_label, "drop", elapsed);
                    return EnrichOutcome::Drop;
                }
            }
            Unenriched::Shed => {
                metrics.on_enrichment_shed(id);
                if let Some(shed) = self.failure_logs.record(id, Instant::now()) {
                    tracing::warn!(
                        enricher_id = %id,
                        kind = %kind_label,
                        suppressed = shed - 1,
                        "Enricher call shed: no free call within the queue timeout; delivering the result without it"
                    );
                }
            }
        }
        mark_unenriched(result, id, how);
        metrics.on_enrichment_completed(id, kind_label, how.status(), elapsed);
        EnrichOutcome::Skip
    }

    /// Apply the enricher's `on_miss` or `on_error` policy to a failed call,
    /// logging and counting it.
    fn apply_policy(
        &self,
        enricher: &dyn Enricher,
        result: &mut EvaluationResult,
        err: EnrichError,
        elapsed: f64,
    ) -> EnrichOutcome {
        let metrics = self.metrics.as_ref();
        let id = enricher.id().to_string();
        let kind_label = enricher.kind().as_str();
        let inject_field = enricher.inject_field().to_string();
        let is_timeout = matches!(err.kind, EnrichErrorKind::Timeout);
        let is_miss = matches!(err.kind, EnrichErrorKind::Miss(_));
        let policy = if is_miss {
            enricher.on_miss()
        } else {
            enricher.on_error()
        };
        let status = |fallback: &'static str| {
            if is_miss {
                "miss"
            } else if is_timeout {
                "timeout"
            } else {
                fallback
            }
        };
        let warn = if is_miss {
            tracing::debug!(
                enricher_id = %id,
                kind = %kind_label,
                error = %err,
                "Enricher found no data"
            );
            None
        } else {
            self.failure_logs.record(&id, Instant::now())
        };
        match policy {
            OnError::Skip => {
                if let Some(failures) = warn {
                    tracing::warn!(
                        enricher_id = %id,
                        kind = %kind_label,
                        error = %err,
                        suppressed = failures - 1,
                        "Enricher failed, skipping"
                    );
                }
                metrics.on_enrichment_completed(&id, kind_label, status("skip"), elapsed);
                EnrichOutcome::Skip
            }
            OnError::Null => {
                if let Some(failures) = warn {
                    tracing::warn!(
                        enricher_id = %id,
                        kind = %kind_label,
                        error = %err,
                        suppressed = failures - 1,
                        "Enricher failed, injecting null"
                    );
                }
                let map = result
                    .header
                    .enrichments
                    .get_or_insert_with(serde_json::Map::new);
                map.insert(inject_field, serde_json::Value::Null);
                metrics.on_enrichment_completed(&id, kind_label, status("error"), elapsed);
                EnrichOutcome::Null
            }
            OnError::Drop => {
                if let Some(failures) = warn {
                    tracing::warn!(
                        enricher_id = %id,
                        kind = %kind_label,
                        error = %err,
                        suppressed = failures - 1,
                        "Enricher failed, dropping result"
                    );
                }
                metrics.on_enrichment_completed(&id, kind_label, "drop", elapsed);
                EnrichOutcome::Drop
            }
        }
    }
}

impl Default for EnrichmentPipeline {
    fn default() -> Self {
        Self::new(Vec::new(), 16)
    }
}

impl Clone for EnrichmentPipeline {
    fn clone(&self) -> Self {
        // Boxes of `dyn Enricher` are not `Clone`, so a true deep clone
        // is not possible here. The hot-reload path always rebuilds the
        // pipeline from config rather than cloning, but `Clone` is
        // useful for tests and for `ArcSwap` adapter code that wants a
        // throwaway snapshot. Returning an empty pipeline that shares
        // the metrics hook is the safest behaviour: a misuse degrades
        // to "no enrichment" rather than panicking or silently
        // double-counting.
        Self {
            enrichers: Vec::new(),
            semaphore: Arc::clone(&self.semaphore),
            max_concurrent: self.max_concurrent,
            shares: Vec::new(),
            max_per_enricher: self.max_per_enricher,
            breakers: Vec::new(),
            queue_timeout: self.queue_timeout,
            ordered_delivery: self.ordered_delivery,
            metrics: Arc::clone(&self.metrics),
            needs_event: self.needs_event,
            failure_logs: Arc::clone(&self.failure_logs),
            failure_cache: self.failure_cache.clone(),
            in_flight: Arc::default(),
            enrichment_fields: Arc::default(),
        }
    }
}

/// Record in `enrichment_status` that the enricher was not called. Its
/// `inject_field` stays absent, so no selector reads the status as a value.
fn mark_unenriched(result: &mut EvaluationResult, enricher_id: &str, how: Unenriched) {
    result
        .enrichment_status
        .insert(enricher_id.to_string(), how.status());
}

/// Helper for [`Enricher::enrich`] implementations: write `value` into
/// `result.header.enrichments` under `inject_field`, allocating the map
/// if it was previously `None`.
pub fn inject_enrichment(
    result: &mut EvaluationResult,
    inject_field: &str,
    value: serde_json::Value,
) {
    let map = result
        .header
        .enrichments
        .get_or_insert_with(serde_json::Map::new);
    map.insert(inject_field.to_string(), value);
}

// ---------------------------------------------------------------------------
// Bespoke enricher registration
// ---------------------------------------------------------------------------

/// Factory function signature used by [`register_builtin`].
///
/// External crates that ship a bespoke enricher type register a
/// `Box<dyn Fn(&serde_json::Value) -> Result<Box<dyn Enricher>, String>>`
/// so the daemon config layer can construct the enricher from its YAML
/// config block at startup. The `serde_json::Value` argument is the raw
/// enricher-config block (after `kind` / `id` / `type` fields are
/// extracted by the loader).
pub type EnricherFactory =
    Arc<dyn Fn(&serde_json::Value) -> Result<Box<dyn Enricher>, String> + Send + Sync>;

/// Process-wide registry of bespoke enricher factories keyed by `type`.
///
/// External crates call [`register_builtin`] once at startup (typically
/// in their `lib.rs` via `ctor` or an explicit init function) to wire a
/// new `type: <name>` value into the daemon's config loader. Generic
/// primitives (`template`, `lookup`, `http`, `command`) are not in this
/// registry; they are constructed directly by the loader.
///
/// The registry is global and append-only — registering the same name
/// twice is an error. Concurrent reads are lock-free via [`std::sync::OnceLock`]
/// at the outer level and a [`std::sync::RwLock`] at the inner level for the
/// (rare) `register_builtin` writes.
fn registry() -> &'static std::sync::RwLock<std::collections::HashMap<String, EnricherFactory>> {
    use std::sync::OnceLock;
    static REGISTRY: OnceLock<
        std::sync::RwLock<std::collections::HashMap<String, EnricherFactory>>,
    > = OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

/// Register a bespoke enricher factory under `type: <name>`.
///
/// Returns an error if `name` is already registered (registration is
/// process-global and append-only) or if `name` collides with a built-in
/// primitive type (`template`, `lookup`, `http`, `command`).
///
/// External crates call this once at startup before the daemon loads its
/// config. After config load, the registry is read-only in practice.
pub fn register_builtin(name: &str, factory: EnricherFactory) -> Result<(), String> {
    if matches!(
        name,
        "template" | "lookup" | "http" | "command" | "stix" | "mmdb" | "dns"
    ) {
        return Err(format!(
            "cannot register '{name}': name is reserved for a built-in primitive"
        ));
    }
    let reg = registry();
    let mut guard = reg
        .write()
        .map_err(|_| "enricher registry poisoned".to_string())?;
    if guard.contains_key(name) {
        return Err(format!("enricher type '{name}' is already registered"));
    }
    guard.insert(name.to_string(), factory);
    Ok(())
}

/// Look up a registered bespoke enricher factory by `type` name.
///
/// Returns `None` if `name` is not registered. The daemon config loader
/// uses this to construct bespoke enrichers; missing names are surfaced
/// to the operator as a clear startup error.
pub fn lookup_builtin(name: &str) -> Option<EnricherFactory> {
    let reg = registry();
    let guard = reg.read().ok()?;
    guard.get(name).cloned()
}

/// Clear the bespoke enricher registry. **Test-only**: used by unit tests
/// that need to register / re-register the same name. Not exposed to
/// downstream crates.
#[cfg(test)]
pub(crate) fn clear_builtin_registry() {
    if let Ok(mut guard) = registry().write() {
        guard.clear();
    }
}
