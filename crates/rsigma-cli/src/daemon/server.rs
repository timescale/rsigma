use std::collections::{BTreeMap, HashMap};

use super::DaemonExit;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::Router;
use axum::extract::{Extension, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use rsigma_eval::{
    CorrelationConfig, MatchDetailLevel, OnUnknown, Pipeline, ProcessResult, RoutingPlan, TenantId,
    load_schema_config,
};
use rsigma_runtime::{
    AckToken, AlertPipeline, AlertPipelineState, BatchProcessOutcome, CaptureRing, CaptureRingSink,
    DeliveryConfig, DeliveryContext, DeliveryFailure, Dispatcher, EnrichmentPipeline,
    FieldObserver, FileSink, FormattedIncidentEnvelope, IncidentEnvelope, IncidentResult,
    IncludeMode, InputFormat, LogProcessor, MetricsHook, OnFull, RawEvent, RiskLayer, RiskState,
    RoutingSpec, RuntimeEngine, SchemaClassifier, SchemaObserver, Silence, SilenceError,
    SilenceRejection, SilenceRemoval, SilenceSpec, Sink, SinkFormat, StdinReadStatus, StdinSource,
    StdoutSink, build_alert_pipeline, build_risk_layer, load_alert_pipeline_file, load_risk_file,
    load_schema_signatures, record_identity_digest, spawn_source, strip_auto_retained_event,
};

use super::auth::AuthIdentity;
use super::batch;
use super::bundle::BundleFormat;
use super::enrichment::intake::EnrichmentIntake;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tower_http::trace::TraceLayer;
#[cfg(feature = "daemon-otlp")]
use tracing::Instrument;

/// A dead-letter queue entry for events that fail processing.
#[derive(Serialize)]
struct DlqEntry {
    original_event: String,
    error: String,
    timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant: Option<String>,
}

/// Minimum gap between two warnings about delivery failures dropped for lack
/// of a DLQ sink.
const DROPPED_FAILURE_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Warns about delivery failures dropped because no `--dlq` sink is set. The
/// first drop warns at once; later drops fold into at most one warning per
/// [`DROPPED_FAILURE_WARN_INTERVAL`] that carries their count.
#[derive(Default)]
struct DroppedFailureLog {
    last_warn: Option<Instant>,
    pending: u64,
}

impl DroppedFailureLog {
    /// Record one dropped failure. Returns the count it warned about, or
    /// `None` when the warning is deferred to a later drop or [`Self::flush`].
    fn record(&mut self, error: &str, now: Instant) -> Option<u64> {
        self.pending += 1;
        if self
            .last_warn
            .is_some_and(|last| now.duration_since(last) < DROPPED_FAILURE_WARN_INTERVAL)
        {
            return None;
        }
        let dropped = std::mem::take(&mut self.pending);
        self.last_warn = Some(now);
        tracing::warn!(
            dropped,
            error,
            "Delivery failures dropped: no DLQ sink is configured (use --dlq to persist them)"
        );
        Some(dropped)
    }

    /// Warn about any drops still waiting for the next interval.
    fn flush(&mut self) -> Option<u64> {
        let dropped = std::mem::take(&mut self.pending);
        if dropped == 0 {
            return None;
        }
        tracing::warn!(
            dropped,
            "Delivery failures dropped: no DLQ sink is configured (use --dlq to persist them)"
        );
        Some(dropped)
    }
}

/// One evaluated batch waiting for ordered sink/ack dispatch.
struct EvaluatedBatch {
    outcome: BatchProcessOutcome,
    payloads: Vec<String>,
    tokens: Vec<AckToken>,
    /// Tenant per payload, parallel to `payloads`.
    tenants: Vec<Option<TenantId>>,
    pipeline_start: Instant,
}

/// Shared event filter for concurrent detection workers (`spawn_blocking`).
type SharedEventFilter = Arc<dyn Fn(serde_json::Value) -> Vec<serde_json::Value> + Send + Sync>;

use super::health::HealthState;
use super::json::Json;
use super::listen::ListenAddr;
use super::metrics::Metrics;
use super::reload;
use super::store::{SourcePosition, SqliteStateStore, StateCut};
use crate::EventFilter;

/// The bound API listener: a TCP socket, or a Unix domain socket on Unix.
enum BoundListener {
    Tcp(tokio::net::TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

/// Effective API listener protections, resolved from `daemon.api.*` and the
/// matching flags.
#[derive(Debug, Clone)]
pub struct ApiListenerSettings {
    /// `Host` and `Origin` validation for a TCP listener. `None` on a
    /// `unix://` listener, which filesystem permissions guard instead.
    pub host_guard: Option<rsigma_runtime::HostGuard>,
    /// Connection cap and read timeouts.
    pub limits: rsigma_runtime::http_server::ServeLimits,
    /// How long a client may take to finish the TLS handshake.
    #[cfg(feature = "daemon-tls")]
    pub tls_handshake_timeout: std::time::Duration,
}

/// Effective live event-tap limits, resolved from `daemon.tap.*` plus the
/// `--enable-tap` flag.
#[derive(Debug, Clone, Copy)]
pub struct TapSettings {
    /// Whether the tap accepts sessions. `false` makes `GET /api/v1/tap`
    /// return `503`.
    pub enabled: bool,
    /// Per-session bounded channel capacity.
    pub buffer_events: usize,
    /// Maximum concurrent capture sessions.
    pub max_sessions: usize,
    /// Largest accepted capture window.
    pub max_duration: std::time::Duration,
}

/// Effective live detection-tail limits, resolved from `daemon.tail.*` plus the
/// `--enable-tail` flag.
#[derive(Debug, Clone, Copy)]
pub struct TailSettings {
    /// Whether the tail accepts sessions. `false` makes
    /// `GET /api/v1/detections/stream` return `503`.
    pub enabled: bool,
    /// Per-session bounded channel capacity.
    pub buffer_events: usize,
    /// Maximum concurrent tail sessions.
    pub max_sessions: usize,
}

/// Effective triage-feedback settings, resolved from `daemon.dispositions.*`
/// plus the `--enable-dispositions` flag.
#[derive(Debug, Clone)]
pub struct DispositionSettings {
    /// Whether the disposition endpoints and the per-rule ratio are active.
    pub enabled: bool,
    /// Optional pull source spec (a `--source`-style file). `None` is
    /// endpoint-only ingest.
    pub source: Option<PathBuf>,
    /// The rolling-store configuration (window, numerator, min sample).
    pub config: rsigma_runtime::DispositionConfig,
}

/// Effective verdict-driven capture settings, resolved from `daemon.capture.*`
/// plus `--enable-capture`. Startup-only: the daemon never reloads this block.
#[derive(Debug, Clone)]
pub struct CaptureSettings {
    /// Whether the capture ring and disposition spool are active.
    pub enabled: bool,
    /// Directory that receives completed bundles. Required when enabled.
    pub spool_dir: Option<PathBuf>,
    /// In-memory ring bounds.
    pub ring: rsigma_runtime::CaptureConfig,
    /// Disk budget for completed bundles.
    pub max_spool_bytes: u64,
    /// Bounded spool-job queue capacity.
    pub spool_queue_capacity: usize,
    /// Whether the operator independently requested `--include-event`.
    pub operator_include_event: bool,
}

/// Controls whether correlation state is restored from SQLite on startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateRestoreMode {
    /// Decide automatically. For NATS replay, compare the replay start point
    /// against the stored source position: restore when replaying forward,
    /// skip when replaying backward. For non-NATS and Resume, always restore.
    Auto,
    /// Unconditionally clear state (`--clear-state`).
    ForceClear,
    /// Unconditionally restore state (`--keep-state`).
    ForceKeep,
}

/// How a daemon reading stdin treats the end of its input (`--stdin-mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdinMode {
    /// Exit at end of input and report the batch result in the exit code.
    Batch,
    /// Keep running after end of input until a shutdown signal, with the
    /// same restore and exit behavior as the other inputs.
    Stream,
}

#[derive(Clone)]
struct AppState {
    processor: Arc<LogProcessor>,
    metrics: Arc<Metrics>,
    health: HealthState,
    reload_tx: mpsc::Sender<()>,
    start_time: Instant,
    /// Channel for HTTP event ingestion. Set when --input is http.
    event_tx: Option<mpsc::Sender<RawEvent>>,
    /// On-demand source resolution requests.
    source_requests: Option<rsigma_runtime::RefreshRequests>,
    /// The instrumented source resolver (provides cache access for invalidation API).
    source_resolver: Option<Arc<super::instrumented_resolver::InstrumentedResolver>>,
    /// Channel for OTLP event ingestion. Always set when daemon-otlp is compiled in.
    #[cfg(feature = "daemon-otlp")]
    otlp_event_tx: mpsc::Sender<RawEvent>,
    /// Limits on how far one OTLP request may expand.
    #[cfg(feature = "daemon-otlp")]
    otlp_limits: rsigma_runtime::OtlpLimits,
    /// Request slots and receive and decode budgets shared by both OTLP
    /// transports.
    #[cfg(feature = "daemon-otlp")]
    otlp_budgets: super::otlp::OtlpBudgets,
    /// The daemon-wide source registry for API endpoints.
    source_registry: Arc<ArcSwap<rsigma_runtime::sources::registry::DaemonSourceRegistry>>,
    /// Opt-in field observer. `Some` when the daemon was started with
    /// `--observe-fields`; the engine task records observed field keys
    /// and the `/api/v1/fields/*` handlers (Phase 4) consume snapshots.
    field_observer: Option<Arc<FieldObserver>>,
    /// Opt-in schema observer. `Some` when the daemon was started with
    /// `--observe-schemas`; the engine task classifies each event and the
    /// `GET /api/v1/schemas` handler serves snapshots.
    schema_observer: Option<Arc<SchemaObserver>>,
    /// Live event-tap state. `Some` when the tap is enabled; the
    /// `GET /api/v1/tap` handler registers capture sessions on it.
    tap: Option<super::tap::TapState>,
    /// Live detection-tail state. `Some` when the tail is enabled; the
    /// `GET /api/v1/detections/stream` handler registers sessions on it.
    tail: Option<super::tail::TailState>,
    /// Whether tenancy is enabled, so ingest binds every event to a token's
    /// tenant.
    tenancy_enabled: bool,
    /// The alert-pipeline config swap, read by `GET /api/v1/incidents` to
    /// resolve the incident include mode.
    alert_pipeline_swap: Arc<ArcSwap<Option<Arc<AlertPipeline>>>>,
    /// Mutable alert-pipeline state (incidents + silences), shared with the
    /// sink task. Read by `/api/v1/incidents` and read/written by
    /// `/api/v1/silences`.
    alert_state: Arc<std::sync::RwLock<AlertPipelineState>>,
    /// The risk-layer config swap, read by `GET /api/v1/risk` to resolve the
    /// accumulation window for the open-entity view.
    risk_swap: Arc<ArcSwap<Option<Arc<RiskLayer>>>>,
    /// Mutable per-entity risk-accumulator state, shared with the sink task.
    /// Read by `GET /api/v1/risk`.
    risk_state: Arc<std::sync::RwLock<RiskState>>,
    /// Triage feedback loop. `Some` when `--enable-dispositions` (or
    /// `daemon.dispositions.enabled`) is set; the `/api/v1/dispositions`
    /// handlers ingest verdicts and serve the per-rule ratio view.
    disposition_state: Option<super::dispositions::DispositionState>,
    /// Control-plane API audit trail. `Some` when `--state-db` is configured
    /// and audit is not disabled; the `/api/v1/audit` handler reads from it.
    audit: Option<Arc<super::audit::AuditLog>>,
    /// Indicator push API for `type: watchlist` sources.
    watchlists: super::watchlist_api::WatchlistApi,
    /// Limits for API maintenance windows.
    maintenance_limits: Arc<ArcSwap<MaintenanceLimits>>,
}

#[derive(Debug, Clone, Copy)]
struct MaintenanceLimits {
    max_duration: Option<Duration>,
    max_windows: usize,
    max_per_tenant: Option<usize>,
}

impl MaintenanceLimits {
    fn new(file: Option<&crate::maintenance_file::MaintenanceFile>, quota: Option<usize>) -> Self {
        Self {
            max_duration: file.map_or(Some(rsigma_eval::DEFAULT_MAX_MAINTENANCE_DURATION), |f| {
                f.max_duration
            }),
            max_windows: file.map_or(rsigma_eval::DEFAULT_MAX_MAINTENANCE_WINDOWS, |f| {
                f.max_windows
            }),
            max_per_tenant: quota,
        }
    }
}

impl axum::extract::FromRef<AppState> for super::watchlist_api::WatchlistApi {
    fn from_ref(state: &AppState) -> Self {
        state.watchlists.clone()
    }
}

/// How the daemon learns to shut down.
pub enum ShutdownSource {
    /// Install SIGINT/SIGTERM handlers.
    Signals,
    /// Wait for the host to signal shutdown.
    External(tokio::sync::oneshot::Receiver<()>),
}

/// The running daemon's reload handle and bound API address, sent once it is
/// ready.
pub struct DaemonReady {
    pub reload: tokio::sync::mpsc::Sender<()>,
    pub api_addr: Option<std::net::SocketAddr>,
}

/// In-process channels an embedded daemon uses for `embedded://` input and
/// output.
pub struct EmbeddedChannels {
    pub input: Option<tokio::sync::mpsc::Receiver<rsigma_runtime::io::embedded::RawEvent>>,
    pub output: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
}

pub struct DaemonConfig {
    pub rules_path: PathBuf,
    pub rulesets: Vec<rsigma_runtime::RulesetBinding>,
    pub ruleset_classifier: Option<Arc<rsigma_eval::SchemaClassifier>>,
    pub pipelines: Vec<Pipeline>,
    pub pipeline_paths: Vec<PathBuf>,
    pub corr_config: CorrelationConfig,
    /// Input stall limit, when configured.
    pub stall_after: Option<Duration>,
    /// Static maintenance window file, when configured.
    pub maintenance: Option<PathBuf>,
    /// Logical multi-tenancy settings.
    pub tenancy: super::tenancy::TenancySettings,
    /// Tenant bound to the single selected pull source.
    pub input_tenant: Option<rsigma_eval::TenantId>,
    /// Tenant-bound NATS subscriptions.
    pub nats_tenants: Vec<super::tenancy::NatsTenantBinding>,
    /// Retain detection events engine-wide: `--include-event` or capture.
    /// Enrichers that read the event also turn retention on.
    pub include_event: bool,
    pub pretty: bool,
    /// `None` serves no API, which only an embedded daemon does.
    pub api_addr: Option<super::listen::ListenAddr>,
    /// Host validation, connection limits, and timeouts for the API listener.
    pub api_listener: ApiListenerSettings,
    /// Spawned tasks report a fatal failure on the sender, and `run_daemon`
    /// stops and returns the first one it receives. `None` creates the
    /// channel.
    pub fatal: Option<(
        tokio::sync::mpsc::Sender<DaemonExit>,
        tokio::sync::mpsc::Receiver<DaemonExit>,
    )>,
    /// How the daemon learns to shut down.
    pub shutdown: ShutdownSource,
    /// Sent once the engine has loaded, the API listener is bound, and the
    /// event source and output sinks are running.
    pub ready: Option<tokio::sync::oneshot::Sender<DaemonReady>>,
    /// In-process channels for `embedded://` input and output.
    pub embedded: Option<EmbeddedChannels>,
    pub event_filter: Arc<EventFilter>,
    pub state_db: Option<PathBuf>,
    pub state_save_interval: u64,
    /// How long saved indicators of a removed watchlist stay archived.
    pub watchlist_archive_max_age: Duration,
    pub input: String,
    pub stdin_mode: StdinMode,
    /// Limits on how far one OTLP logs request may expand into events.
    #[cfg(feature = "daemon-otlp")]
    pub otlp_limits: rsigma_runtime::OtlpLimits,
    pub output: Vec<String>,
    pub buffer_size: usize,
    pub batch_size: usize,
    /// Thread pool sizing from flags or the config file.
    pub threads: ThreadSizing,
    /// Shared async delivery tuning applied to every sink worker.
    pub delivery_config: DeliveryConfig,
    pub dlq: Option<String>,
    #[cfg(feature = "daemon-nats")]
    pub nats_config: rsigma_runtime::NatsConnectConfig,
    #[cfg(feature = "daemon-nats")]
    pub replay_policy: rsigma_runtime::ReplayPolicy,
    #[cfg(feature = "daemon-nats")]
    pub consumer_group: Option<String>,
    pub state_restore_mode: StateRestoreMode,
    pub drain_timeout: u64,
    pub input_format: InputFormat,
    pub allow_remote_include: bool,
    /// Refuse a rule load in which any rule fails to parse.
    pub strict_rules: bool,
    /// What a rule load does with rules that have runtime placeholders.
    pub runtime_placeholders: rsigma_runtime::RuntimePlaceholderPolicy,
    /// Steps one runtime placeholder match may take.
    pub runtime_placeholder_budget: u64,
    /// Enable opt-in bloom-filter pre-filtering of positive substring
    /// matchers. Off by default; benefit is workload-dependent.
    pub bloom_prefilter: bool,
    /// Match-detail verbosity forwarded to the inner detection engine.
    /// `Off` by default (historical wire shape).
    pub match_detail: MatchDetailLevel,
    /// Optional override for the bloom memory budget (bytes). `None` means
    /// the crate default (1 MB).
    pub bloom_max_bytes: Option<usize>,
    /// Enable the opt-in field observer that counts every event's field
    /// keys so the `/api/v1/fields/*` endpoints can surface gap and
    /// broken-coverage signals. Off by default; when off the engine
    /// task does not iterate `Event::field_keys` at all.
    pub observe_fields: bool,
    /// Hard ceiling on the number of distinct field names tracked by
    /// the field observer. Once the ceiling is reached, new keys are
    /// dropped (and counted via
    /// `rsigma_fields_observer_overflow_dropped_total`); existing keys
    /// keep incrementing.
    pub observe_fields_max_keys: usize,
    /// Enable the opt-in schema observer that classifies every event so the
    /// `GET /api/v1/schemas` endpoint and the
    /// `rsigma_events_by_schema_total` / `rsigma_events_unknown_schema_total`
    /// counters can surface the schema mix and unknown rate. Off by default.
    pub observe_schemas: bool,
    /// Enable the discovery sampler: record redacted shapes of unrecognized
    /// (no-match or `generic_json`) events so `GET /api/v1/schemas/suggestions`
    /// can mine them into candidate signatures. Implies `observe_schemas`.
    pub discover_schemas: bool,
    /// Optional path to a YAML file of user-defined schema signatures (and,
    /// with `schema_routing`, the routing bindings), merged over the built-ins.
    pub schema_config: Option<PathBuf>,
    /// Enable schema routing: classify each event and route it to the
    /// pipeline-set bound to its schema, feeding a single shared correlation
    /// store. Bindings come from the `routing:` section of `schema_config`.
    pub schema_routing: bool,
    /// Opt-in, gated per-schema rule partitioning: compile each platform-locked
    /// per-schema engine with only the rules whose product can apply, cutting
    /// the N-copies memory cost. Off by default.
    pub schema_partition_rules: bool,
    /// Override for the `on_unknown` policy (`warn`/`drop`/`passthrough`/`error`).
    pub on_unknown: Option<String>,
    /// Enable conflict-based logsource pruning on the detection engine(s).
    pub logsource_routing: bool,
    /// Event field-name map for logsource extraction, as
    /// `product=...,service=...,category=...`. `None` uses the literal names.
    pub logsource_field_map: Option<String>,
    /// Static event logsource applied when the field is absent, as
    /// `product=windows,...`, for a single-source pipeline.
    pub event_logsource: Option<String>,
    /// Enable the cross-rule Aho-Corasick pre-filter. Off by default;
    /// benefit is workload-dependent (large rule sets with shared
    /// substring patterns). Available behind the `daachorse-index`
    /// Cargo feature.
    #[cfg(feature = "daachorse-index")]
    pub cross_rule_ac: bool,
    /// Optional path to the enrichers config (from `--enrichers`). Read
    /// at daemon startup and again on hot-reload (SIGHUP / file watcher
    /// / `POST /api/v1/reload`); failures during reload are logged and
    /// the previous pipeline stays active.
    pub enrichers_path: Option<PathBuf>,
    /// Local STIX store root for `type: stix` enrichers (`stix-enrich` feature).
    #[cfg(feature = "stix-enrich")]
    pub stix_store_path: Option<PathBuf>,
    /// Parse custom STIX types when opening [`stix_store_path`](Self::stix_store_path).
    #[cfg(feature = "stix-enrich")]
    pub stix_store_allow_custom: bool,
    /// Optional path to the alert-pipeline config (from `--alert-pipeline`).
    /// Read at daemon startup and again on hot-reload; failures during
    /// reload are logged and the previous pipeline stays active.
    pub alert_pipeline_path: Option<PathBuf>,
    /// Optional path to the risk-based alerting config (from `--risk`). Read at
    /// daemon startup and again on hot-reload; failures during reload are
    /// logged and the previous config stays active.
    pub risk_path: Option<PathBuf>,
    /// Webhook config file/dir paths (from `--webhook`). Loaded and validated
    /// once at daemon startup, then built into lossy (`on_full=drop`) delivery
    /// leaves. Hot reload is not supported in v1.
    pub webhook_paths: Vec<PathBuf>,
    /// Daemon-scoped source registry built from `--source` flags and
    /// pipeline-embedded `sources:` blocks. Collision-checked at
    /// construction time.
    pub source_registry: rsigma_runtime::sources::registry::DaemonSourceRegistry,
    /// The `--source` files and directories a reload re-reads.
    pub source_paths: Vec<PathBuf>,
    /// Effective live event-tap limits (`daemon.tap.*` + `--enable-tap`).
    pub tap: TapSettings,
    /// Effective live detection-tail limits (`daemon.tail.*` + `--enable-tail`).
    pub tail: TailSettings,
    /// Effective triage-feedback settings (`daemon.dispositions.*` +
    /// `--enable-dispositions`).
    pub dispositions: DispositionSettings,
    /// Effective verdict-driven capture settings (`daemon.capture.*` +
    /// `--enable-capture`). Startup-only.
    pub capture: CaptureSettings,
    /// Optional API authentication table (`daemon.api.auth` +
    /// `--api-token-env`). `None` mounts the routes without auth, as before.
    pub api_auth: Option<super::auth::ApiAuth>,
    /// Control-plane API audit trail settings (`daemon.api.audit` +
    /// `--state-db`). Auto-enabled when a state database is configured.
    pub audit: super::audit::AuditSettings,
    /// Optional server-side TLS state. `Some` when the operator passed
    /// `--tls-cert`/`--tls-key`; the daemon then terminates TLS on the
    /// API listener for HTTP REST, OTLP/HTTP, and OTLP/gRPC.
    #[cfg(feature = "daemon-tls")]
    pub tls_state: Option<super::tls::TlsState>,
}

struct AppliedSources {
    last_applied: std::collections::HashMap<String, serde_json::Value>,
    referenced: std::collections::HashSet<String>,
}

fn collect_source_ids(
    pipelines: &[Pipeline],
    rulesets: &[rsigma_runtime::RulesetBinding],
) -> std::collections::HashSet<String> {
    let mut ids = std::collections::HashSet::new();
    for pipeline in pipelines {
        for source_ref in &pipeline.source_refs {
            ids.insert(source_ref.source_id.clone());
        }
    }
    for binding in rulesets {
        for pipeline in &binding.pipelines {
            match pipeline {
                rsigma_runtime::PipelineRef::Builtin(pipeline) => {
                    for source_ref in &pipeline.source_refs {
                        ids.insert(source_ref.source_id.clone());
                    }
                }
                rsigma_runtime::PipelineRef::File(path) => {
                    if let Ok(pipeline) = rsigma_eval::parse_pipeline_file(path) {
                        for source_ref in &pipeline.source_refs {
                            ids.insert(source_ref.source_id.clone());
                        }
                    }
                }
            }
        }
    }
    ids
}

fn referenced_source_ids(processor: &LogProcessor) -> std::collections::HashSet<String> {
    let snapshot = processor.engine_snapshot();
    let engine = snapshot.read();
    let mut ids = collect_source_ids(engine.pipelines(), &[]);
    if let rsigma_runtime::RuleSource::Rulesets(bindings) = engine.rule_source() {
        ids.extend(collect_source_ids(&[], bindings));
    }
    ids
}

/// A referenced cache value differs from the value the running rules compiled.
///
/// The scheduler publishes on a watch channel, which keeps only the newest
/// result, so this compares every referenced id rather than the ids in that
/// one result.
fn referenced_cache_differs(applied: &AppliedSources, cache: &rsigma_runtime::SourceCache) -> bool {
    applied
        .referenced
        .iter()
        .any(|id| applied.last_applied.get(id) != cache.get(id).as_ref())
}

fn seed_applied(
    processor: &LogProcessor,
    cache: Option<&rsigma_runtime::SourceCache>,
) -> AppliedSources {
    let referenced = referenced_source_ids(processor);
    let mut last_applied = std::collections::HashMap::new();
    if let Some(cache) = cache {
        for id in &referenced {
            if let Some(value) = cache.get(id) {
                last_applied.insert(id.clone(), value);
            }
        }
    }
    AppliedSources {
        last_applied,
        referenced,
    }
}

/// Referenced ids from the engine that just loaded, with values captured
/// before that load. A value stored while the load was running is then not
/// recorded as applied, so the next result rebuilds instead of being missed.
fn applied_from_capture(processor: &LogProcessor, captured: &AppliedSources) -> AppliedSources {
    let referenced = referenced_source_ids(processor);
    let mut last_applied = std::collections::HashMap::new();
    for id in &referenced {
        if let Some(value) = captured.last_applied.get(id) {
            last_applied.insert(id.clone(), value.clone());
        }
    }
    AppliedSources {
        last_applied,
        referenced,
    }
}

pub(crate) fn refresh_watchlist_caps(
    registry: &rsigma_runtime::WatchlistRegistry,
    processor: &LogProcessor,
) {
    let over = registry.apply_reference_limits(
        &referenced_source_ids(processor),
        rsigma_eval::MAX_PLACEHOLDER_COMBINATIONS,
    );
    if over > 0 {
        tracing::warn!(
            indicators = over,
            "referenced watchlists hold more indicators than placeholder expansion allows"
        );
    }
}

/// Thread pool sizing from flags or the config file. `None` leaves the
/// environment variable or built-in default in charge.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThreadSizing {
    pub worker_threads: Option<usize>,
    pub detect_threads: Option<usize>,
    pub detect_inflight: Option<usize>,
}

/// The requested in-flight depth: the flag or config value, else a valid
/// `RSIGMA_DETECT_INFLIGHT`.
fn requested_detect_inflight(configured: Option<usize>, env: Option<&str>) -> Option<usize> {
    configured.or_else(|| {
        env.and_then(|v| v.parse::<usize>().ok())
            .filter(|n| *n >= 1)
    })
}

/// Detection batches kept in flight: the requested depth, else a default that
/// scales with the detection threads, capped at 8. Correlation engines advance
/// state in batch order, so they always get 1.
fn resolve_detect_inflight(
    requested: Option<usize>,
    detection_threads: usize,
    concurrent: bool,
) -> usize {
    if !concurrent {
        return 1;
    }
    requested
        .unwrap_or_else(|| default_detect_inflight(detection_threads))
        .min(8)
}

fn default_detect_inflight(workers: usize) -> usize {
    match workers {
        0 | 1 => 1,
        2..=3 => 2,
        4..=7 => 3,
        _ => 5,
    }
}

/// The directory to watch for a config file. Watching the parent instead of
/// the file keeps the watch alive when an editor replaces the file on save.
fn watch_dir_for_file(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => PathBuf::from("."),
        Some(parent) => parent.to_path_buf(),
        None => path.to_path_buf(),
    }
}

/// Load and build the alert pipeline at `path`, refusing a subject override
/// that overlaps the daemon's input.
fn checked_alert_pipeline(
    path: &Path,
    input: &super::tenancy::InputSubjects,
    enrichment_fields: Arc<HashMap<Vec<String>, Vec<String>>>,
) -> Result<AlertPipeline, String> {
    let pipeline = load_alert_pipeline_file(path)
        .and_then(|file| build_alert_pipeline(file, enrichment_fields))
        .map_err(|e| e.to_string())?;
    if let Some(subject) = pipeline.incident_nats_subject() {
        input.check("group.nats_subject", subject)?;
    }
    Ok(pipeline)
}

/// Load and build the risk layer at `path`, refusing a subject override that
/// overlaps the daemon's input.
fn checked_risk_layer(
    path: &Path,
    input: &super::tenancy::InputSubjects,
    enrichment_fields: Arc<HashMap<Vec<String>, Vec<String>>>,
) -> Result<RiskLayer, String> {
    let layer = load_risk_file(path)
        .and_then(|file| build_risk_layer(file, enrichment_fields))
        .map_err(|e| e.to_string())?;
    if let Some(subject) = layer.risk_event_nats_subject() {
        input.check("nats_subject", subject)?;
    }
    if let Some(subject) = layer.incident_nats_subject() {
        input.check("incident.nats_subject", subject)?;
    }
    Ok(layer)
}

/// The enricher id behind each `inject_field` path of the current
/// enrichment pipeline, empty without one.
fn enrichment_fields_of(
    swap: &ArcSwap<Option<Arc<EnrichmentPipeline>>>,
) -> Arc<HashMap<Vec<String>, Vec<String>>> {
    swap.load()
        .as_ref()
        .as_ref()
        .map(|pipeline| pipeline.enrichment_fields())
        .unwrap_or_default()
}

pub async fn run_daemon(mut config: DaemonConfig) -> Result<(), DaemonExit> {
    if config.embedded.is_none() {
        if config.input == "embedded://" {
            return Err(DaemonExit::new(
                crate::exit_code::CONFIG_ERROR,
                "--input embedded:// is only available to embedded daemons",
            ));
        }
        if config.output.iter().any(|output| output == "embedded://") {
            return Err(DaemonExit::new(
                crate::exit_code::CONFIG_ERROR,
                "--output embedded:// is only available to embedded daemons",
            ));
        }
    }
    let batch = config.runs_batch();
    let metrics = Arc::new(Metrics::new());
    let health = HealthState::new();

    // The enrichment pipeline is constructed below, after the dynamic
    // source resolver exists, so `lookup` enrichers can share the
    // resolver's `Arc<SourceCache>`. We hoist the `ArcSwap` here so
    // the sink task closure can capture it directly.
    let enrichment_metrics = metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>;
    let enrichment_swap: Arc<ArcSwap<Option<Arc<EnrichmentPipeline>>>> =
        Arc::new(ArcSwap::new(Arc::new(None)));

    // The alert pipeline (dedup and, in later stages, grouping / silencing /
    // inhibition) runs in the sink task after enrichment. Hoisted here so the
    // sink task and the reload task can both capture the `ArcSwap`.
    let alert_pipeline_swap: Arc<ArcSwap<Option<Arc<AlertPipeline>>>> =
        Arc::new(ArcSwap::new(Arc::new(None)));

    // Mutable alert-pipeline state (dedup, incidents, silences). Owned by the
    // sink task but shared behind an `RwLock` so the `/api/v1/incidents` and
    // `/api/v1/silences` handlers can read and mutate it.
    let alert_state: Arc<std::sync::RwLock<AlertPipelineState>> =
        Arc::new(std::sync::RwLock::new(AlertPipelineState::default()));

    // The risk layer (annotation and, in the incident layer, the per-entity
    // accumulator) runs in the sink task after enrichment and before the alert
    // pipeline. Hoisted here so the sink task and the reload task can both
    // capture the `ArcSwap`.
    let risk_swap: Arc<ArcSwap<Option<Arc<RiskLayer>>>> = Arc::new(ArcSwap::new(Arc::new(None)));

    // Mutable per-entity risk-accumulator state. Owned by the sink task but
    // shared behind an `RwLock` so the `GET /api/v1/risk` handler can read the
    // open entities.
    let risk_state: Arc<std::sync::RwLock<RiskState>> =
        Arc::new(std::sync::RwLock::new(RiskState::default()));

    // Open SQLite state store if configured
    let state_store = match config.state_db.as_ref() {
        Some(path) => {
            let store = SqliteStateStore::open(path).map_err(|e| {
                tracing::error!(error = %e, path = %path.display(), "Failed to open state database");
                DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to open state database: {e}"),
                )
            })?;
            tracing::info!(path = %path.display(), "State database opened");
            Some(Arc::new(store))
        }
        None => None,
    };

    let mut engine = if config.rulesets.is_empty() {
        RuntimeEngine::new(
            config.rules_path.clone(),
            config.pipelines.clone(),
            config.corr_config.clone(),
            config.include_event,
        )
    } else {
        RuntimeEngine::with_rulesets(
            config.rulesets.clone(),
            config.corr_config.clone(),
            config.include_event,
        )
    };
    engine.set_ruleset_classifier(config.ruleset_classifier.clone());
    engine.set_pipeline_paths(config.pipeline_paths.clone());
    engine.set_allow_remote_include(config.allow_remote_include);
    engine.set_strict_rules(config.strict_rules);
    engine.set_runtime_placeholder_policy(config.runtime_placeholders);
    engine.set_runtime_placeholder_budget(config.runtime_placeholder_budget);
    engine.set_follow_external_links(crate::follow_external_links());
    engine.set_match_detail(config.match_detail);
    engine.set_require_tenant(config.tenancy.enabled);
    engine.set_max_state_entries_per_tenant(config.tenancy.quotas.correlation_state);
    engine.set_bloom_prefilter(config.bloom_prefilter);
    if let Some(budget) = config.bloom_max_bytes {
        engine.set_bloom_max_bytes(budget);
    }
    #[cfg(feature = "daachorse-index")]
    engine.set_cross_rule_ac(config.cross_rule_ac);

    if config.schema_routing {
        engine.set_routing(Some(build_routing_spec(
            config.schema_config.as_deref(),
            config.on_unknown.as_deref(),
            config.schema_partition_rules,
        )?));
        tracing::info!("Schema routing enabled");
    }

    if config.logsource_routing {
        // The daemon ingests streams (no per-input EVTX detection), so the
        // format-derived default never applies here; it is an eval-only path.
        match crate::logsource_opts::build_logsource_extractor(
            true,
            config.logsource_field_map.as_deref(),
            config.event_logsource.as_deref(),
            false,
        ) {
            Ok(extractor) => {
                engine.set_logsource_extractor(extractor);
                tracing::info!("Logsource routing enabled");
            }
            Err(e) => {
                return Err(DaemonExit::new(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Error in logsource routing options: {e}"),
                ));
            }
        }
    }

    // Set up dynamic source resolver if the registry has sources or any
    // pipeline references external sources.
    let has_dynamic = !config.source_registry.is_empty()
        || config.pipelines.iter().any(|p| p.is_dynamic())
        || !config.source_paths.is_empty();
    let mut source_requests: Option<rsigma_runtime::RefreshRequests> = None;
    let mut source_results: Option<
        tokio::sync::watch::Receiver<Option<rsigma_runtime::RefreshResult>>,
    > = None;

    let mut source_resolver_val: Option<Arc<super::instrumented_resolver::InstrumentedResolver>> =
        None;
    let mut source_control: Option<rsigma_runtime::RefreshControl> = None;

    let declared_sources: Vec<_> = config
        .source_registry
        .sources()
        .into_iter()
        .cloned()
        .collect();
    let watchlist_ids: Vec<String> = declared_sources
        .iter()
        .filter(|source| {
            matches!(
                source.source_type,
                rsigma_eval::pipeline::sources::SourceType::Watchlist { .. }
            )
        })
        .map(|source| source.id.clone())
        .collect();
    let watchlist_registry = Arc::new(rsigma_runtime::WatchlistRegistry::from_sources(
        &declared_sources,
    ));
    watchlist_registry.apply_reference_limits(
        &collect_source_ids(&config.pipelines, &config.rulesets),
        rsigma_eval::MAX_PLACEHOLDER_COMBINATIONS,
    );
    super::watchlist_api::preregister_metrics(&metrics, &watchlist_ids);
    for source in &declared_sources {
        if super::source_reload::declares_stix(source) {
            metrics.register_stix_source(&source.id);
        }
    }
    if let Some(store) = state_store.as_ref() {
        super::watchlist_api::restore_from_store(
            store,
            &watchlist_registry,
            &watchlist_ids,
            &metrics,
            config.state_restore_mode == StateRestoreMode::ForceClear,
            config.watchlist_archive_max_age,
        )
        .await;
    }

    if has_dynamic {
        let mut instrumented =
            super::instrumented_resolver::InstrumentedResolver::new(metrics.clone());
        instrumented.set_watchlists(watchlist_registry.clone());
        #[cfg(feature = "daemon-nats")]
        instrumented.set_nats_config(config.nats_config.clone());
        if let Err(err) = instrumented.prepare_taxii(&declared_sources) {
            tracing::error!(error = %err, "Failed to prepare TAXII sources");
            return Err(DaemonExit::new(
                crate::exit_code::CONFIG_ERROR,
                format!("Error preparing TAXII sources: {err}"),
            ));
        }
        let instrumented = Arc::new(instrumented);
        source_resolver_val = Some(instrumented.clone());
        let resolver: Arc<dyn rsigma_runtime::sources::SourceResolver> = instrumented;
        engine.set_source_resolver(resolver.clone());

        // Feed the engine the external source declarations so it can resolve
        // and expand `${source.*}` references in the pipelines.
        engine.set_external_sources(
            config
                .source_registry
                .sources()
                .into_iter()
                .cloned()
                .collect(),
        );

        // Resolve dynamic sources at startup (blocks on required sources)
        if let Err(e) = engine.resolve_dynamic_pipelines().await {
            tracing::error!(error = %e, "Failed to resolve required dynamic sources at startup");
            return Err(DaemonExit::logged(
                crate::exit_code::CONFIG_ERROR,
                format!("Failed to resolve required dynamic sources at startup: {e}"),
            ));
        }

        // Resolve external (registry-only) sources at startup
        let registry_only_sources: Vec<_> = config
            .source_registry
            .entries()
            .iter()
            .filter(|e| {
                matches!(
                    e.origin,
                    rsigma_runtime::sources::registry::SourceOrigin::External(_)
                )
            })
            .map(|e| e.source.clone())
            .collect();
        if !registry_only_sources.is_empty() {
            match rsigma_runtime::sources::resolve_all(&*resolver, &registry_only_sources).await {
                Ok(_) => {
                    tracing::info!(
                        count = registry_only_sources.len(),
                        "External sources resolved at startup"
                    );
                }
                Err(e) => {
                    tracing::error!(error = %e, "Failed to resolve required external sources at startup");
                    return Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to resolve required external sources at startup: {e}"),
                    ));
                }
            }
        }

        // Collect all dynamic sources for the refresh scheduler: unified
        // registry instead of iterating pipelines.
        let all_sources: Vec<_> = config
            .source_registry
            .sources()
            .into_iter()
            .cloned()
            .collect();

        if !all_sources.is_empty() || !config.source_paths.is_empty() {
            let scheduler = rsigma_runtime::sources::refresh::RefreshScheduler::new();
            source_control = Some(scheduler.control());
            source_results = Some(scheduler.result_receiver());
            source_requests = Some(scheduler.requests());
            super::watchlist_api::spawn_sweeper(
                watchlist_registry.clone(),
                source_requests.clone(),
                metrics.clone(),
                state_store.clone(),
                config.watchlist_archive_max_age,
            );

            // Spawn NATS control subject listener for remote re-resolution triggers
            #[cfg(feature = "daemon-nats")]
            match control_connect_config(&config.input, &config.nats_config) {
                Some(control) => {
                    let trigger_tx = scheduler.trigger_sender();
                    tokio::spawn(async move {
                        let subject = rsigma_runtime::sources::refresh::NATS_CONTROL_SUBJECT;
                        if let Err(e) = rsigma_runtime::sources::refresh::nats_control_loop(
                            &control, subject, trigger_tx,
                        )
                        .await
                        {
                            tracing::warn!(
                                error = %e,
                                "NATS control subject listener failed"
                            );
                        }
                    });
                }
                None => tracing::debug!(
                    "NATS control subject not started: the event input is not a nats:// URL"
                ),
            }

            // Collect optional source IDs for background retry
            let optional_source_ids: Vec<String> = all_sources
                .iter()
                .filter(|s| !s.required)
                .map(|s| s.id.clone())
                .collect();

            let bg_trigger_tx = scheduler.trigger_sender();
            scheduler.run(all_sources, resolver);

            // Spawn background retry for optional sources that may have failed at startup
            if !optional_source_ids.is_empty() {
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    for id in optional_source_ids {
                        let _ = bg_trigger_tx
                            .send(rsigma_runtime::sources::refresh::RefreshTrigger::Single(id))
                            .await;
                    }
                });
            }
        }
    }

    let processor = Arc::new(LogProcessor::new(engine, metrics.clone()));
    processor.set_tenant_allowlist(config.tenancy.metrics_tenant_allowlist.clone());
    let maintenance_file = match config.maintenance.as_deref() {
        Some(path) => Some(
            crate::maintenance_file::load_maintenance_file(path)
                .map_err(|e| DaemonExit::new(crate::exit_code::CONFIG_ERROR, e))?,
        ),
        None => None,
    };
    if let Some(file) = &maintenance_file {
        processor.set_static_maintenance_windows(file.windows.clone());
    }
    let maintenance_limits = Arc::new(ArcSwap::from_pointee(MaintenanceLimits::new(
        maintenance_file.as_ref(),
        config.tenancy.quotas.maintenance,
    )));
    if let Some(limit) = config.stall_after {
        processor.set_stall_after(Some(limit));
        let mut watched = Vec::new();
        if !config.tenancy.enabled {
            watched.push(None);
        }
        if let Some(tenant) = &config.input_tenant {
            watched.push(Some(tenant.clone()));
        }
        watched.extend(
            config
                .nats_tenants
                .iter()
                .map(|binding| Some(binding.tenant.clone())),
        );
        if let Some(auth) = &config.api_auth {
            watched.extend(auth.bound_tenants().into_iter().map(Some));
        }
        watched.sort();
        watched.dedup();
        processor.set_watched_tenants(watched);
    }
    if config.state_restore_mode != StateRestoreMode::ForceClear
        && let Some(store) = state_store.as_ref()
        && let Ok(Some(json)) = store.load_input_stalls().await
        && let Ok(records) = serde_json::from_str::<Vec<rsigma_runtime::StallRecord>>(&json)
    {
        processor.restore_stalls(records);
    }
    for tenant in &config.tenancy.metrics_tenant_allowlist {
        metrics.register_tenant(tenant.as_str());
    }

    // Initial rule load
    match processor.reload_rules() {
        Ok(stats) => {
            tracing::info!(
                detection_rules = stats.detection_rules,
                correlation_rules = stats.correlation_rules,
                path = %config.rules_path.display(),
                "Rules loaded"
            );
            metrics
                .detection_rules_loaded
                .set(stats.detection_rules as i64);
            for ruleset in processor.ruleset_stats() {
                metrics
                    .ruleset_rules_loaded
                    .with_label_values(&[&ruleset.name, "detection"])
                    .set(ruleset.detection_rules as i64);
                metrics
                    .ruleset_rules_loaded
                    .with_label_values(&[&ruleset.name, "correlation"])
                    .set(ruleset.correlation_rules as i64);
            }
            metrics
                .correlation_rules_loaded
                .set(stats.correlation_rules as i64);
            metrics.rule_parse_errors.set(stats.parse_errors as i64);
            metrics
                .runtime_placeholder_rules
                .set(stats.runtime_placeholder_rules as i64);
            health.set_ready(true);
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to load initial rules");
            let code = if config.rulesets.is_empty() {
                crate::exit_code::RULE_ERROR
            } else {
                crate::exit_code::CONFIG_ERROR
            };
            return Err(DaemonExit::logged(
                code,
                format!("Failed to load initial rules: {e}"),
            ));
        }
    }

    // Restore correlation state from SQLite (after rules are loaded).
    //
    // The decision depends on `state_restore_mode`:
    // - ForceClear: always skip (--clear-state).
    // - ForceKeep: always restore (--keep-state).
    // - Auto: for NATS replay, compare the replay start point against the
    //   stored source position to avoid double-counting when replaying
    //   backward, while preserving cross-boundary correlations when
    //   replaying forward. For non-NATS and Resume, always restore.
    // Whether to restore persisted state on boot. `--clear-state` never
    // restores; the correlation block below refines this for the NATS
    // backward-replay case. The alert-pipeline restore reuses the decision.
    let mut restore_state = config.state_restore_mode != StateRestoreMode::ForceClear;
    // The stored positions the restored correlation state covers. The acked
    // positions start from them, so a stream that acks nothing before the next
    // save keeps its position instead of losing it.
    let mut seed_position: Option<SourcePosition> = None;
    let mut seed_stream_positions: BTreeMap<String, SourcePosition> = BTreeMap::new();
    if let Some(ref store) = state_store {
        match store.load().await {
            Ok(Some((snapshot, stored_position))) => {
                // With one stream per tenant (`nats_tenants`), each tenant is
                // decided against its own stream's stored position and its own
                // replay start: the streams number their messages apart.
                #[cfg(feature = "daemon-nats")]
                let (should_restore, cleared, streams) = if config.nats_tenants.is_empty() {
                    let restore = decide_state_restore(
                        config.state_restore_mode,
                        stored_position,
                        &config.replay_policy,
                    );
                    (restore, Vec::new(), BTreeMap::new())
                } else {
                    let mut stored = store.load_stream_positions().await.unwrap_or_else(|e| {
                        tracing::warn!(
                            error = %e,
                            "Stored stream positions could not be read; deciding each tenant without one"
                        );
                        BTreeMap::new()
                    });
                    single_stream_fallback(&config.nats_tenants, &mut stored, stored_position);
                    let cleared = tenants_not_restored(
                        config.state_restore_mode,
                        &config.nats_tenants,
                        &stored,
                        &config.replay_policy,
                    );
                    let streams =
                        restored_stream_positions(&config.nats_tenants, &cleared, &stored);
                    (cleared.len() < config.nats_tenants.len(), cleared, streams)
                };
                #[cfg(not(feature = "daemon-nats"))]
                let (should_restore, cleared, streams) = (
                    decide_state_restore(config.state_restore_mode, stored_position),
                    Vec::<TenantId>::new(),
                    BTreeMap::new(),
                );
                #[cfg(feature = "daemon-nats")]
                let snapshot = if should_restore && !cleared.is_empty() {
                    let mut snapshot = snapshot;
                    without_tenants(&mut snapshot, &cleared);
                    let names: Vec<&str> = cleared.iter().map(TenantId::as_str).collect();
                    tracing::info!(
                        tenants = %names.join(","),
                        "Correlation state of these tenants cleared, the other tenants' restored; alert-pipeline, risk, and disposition state start fresh"
                    );
                    snapshot
                } else {
                    snapshot
                };
                // Alert-pipeline, risk, and disposition state are restored only
                // when every tenant's correlation state is.
                restore_state = should_restore && cleared.is_empty();
                if should_restore {
                    let stats = processor.import_state_detailed(&snapshot);
                    if let Some(stats) = &stats {
                        // The acked positions start from the stored ones this
                        // state covers: the global one only when every
                        // tenant's state was restored, as a cleared tenant's
                        // no longer covers its stream's old position.
                        seed_stream_positions = streams;
                        if cleared.is_empty() {
                            seed_position = stored_position;
                        }
                        if stats.discarded_untenanted > 0 || stats.discarded_tenanted > 0 {
                            tracing::warn!(
                                untenanted = stats.discarded_untenanted,
                                tenanted = stats.discarded_tenanted,
                                "Discarded correlation entries that do not match the tenancy mode"
                            );
                        }
                        if stats.discarded_future > 0 {
                            tracing::warn!(
                                discarded = stats.discarded_future,
                                "Discarded correlation entries whose timestamps are past max_future_skew"
                            );
                        }
                        tracing::info!(
                            state_entries = snapshot.window_entries(),
                            "Correlation state restored from database"
                        );
                    } else {
                        if batch {
                            return Err(batch::unrestorable(
                                "correlation",
                                &format!(
                                    "snapshot version {} is not supported, or its ruleset layout does not match the loaded rules",
                                    snapshot.version
                                ),
                            ));
                        }
                        tracing::warn!(
                            snapshot_version = snapshot.version,
                            snapshot_rulesets = snapshot.rulesets.len(),
                            "Snapshot version or ruleset layout does not match the loaded rules, starting with fresh state"
                        );
                    }
                } else {
                    tracing::info!("Correlation state cleared (not restoring)");
                }
            }
            Ok(None) => {
                tracing::info!("No previous correlation state found in database");
            }
            Err(e) => {
                // A --clear-state run never attempts a restore, so an
                // unreadable snapshot is not a failure there.
                if batch && restore_state {
                    return Err(batch::unrestorable("correlation", &e));
                }
                tracing::warn!(error = %e, "Failed to load state from database, starting fresh");
            }
        }
    }

    // Build the post-evaluation enrichment pipeline now that the
    // dynamic source resolver (if any) has been constructed; `lookup`
    // enrichers share the resolver's `Arc<SourceCache>` so they read
    // from the same cache the resolver writes into. Failures here exit
    // cleanly because no I/O has started yet.
    let initial_source_cache = source_resolver_val.as_ref().map(|r| r.arc_cache());
    #[cfg(feature = "stix-enrich")]
    let stix_fs_store: Option<std::sync::Arc<rstix::store::FsStore>> = match config
        .stix_store_path
        .as_ref()
    {
        Some(path) => {
            let parse_options =
                rstix::model::ParseOptions::default().allow_custom(config.stix_store_allow_custom);
            match rstix::store::FsStore::open_with_parse_options(path, parse_options) {
                Ok(store) => {
                    let report = store.load_report();
                    warn_skipped_stix_files(&report);
                    tracing::info!(
                        path = %path.display(),
                        versions = report.versions_loaded,
                        skipped = report.skipped.len(),
                        "STIX store opened for enrichment"
                    );
                    Some(std::sync::Arc::new(store))
                }
                Err(e) => {
                    tracing::error!(error = %e, path = %path.display(), "Failed to open STIX store");
                    return Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to open STIX store: {e}"),
                    ));
                }
            }
        }
        None => None,
    };
    let mut startup_enricher_lookups = std::collections::BTreeMap::new();
    if let Some(path) = config.enrichers_path.as_ref() {
        match super::enrichment::load_enrichers_file(path).and_then(|file| {
            let lookups = file.lookup_sources();
            super::enrichment::build_enrichers_full(
                file,
                super::enrichment::EnricherResources {
                    source_cache: initial_source_cache.clone(),
                    #[cfg(feature = "stix-enrich")]
                    stix_store: stix_fs_store
                        .clone()
                        .map(|store| store as std::sync::Arc<dyn rstix::store::StixStore>),
                },
                enrichment_metrics.clone(),
            )
            .map(|pipeline| (lookups, pipeline))
        }) {
            Ok((lookups, p)) => {
                for (source_id, enrichers) in &lookups {
                    if config.source_registry.get(source_id).is_none() {
                        tracing::warn!(
                            source_id,
                            enrichers = ?enrichers,
                            "lookup enricher names a source that is not declared; it misses until the source is declared"
                        );
                    }
                }
                startup_enricher_lookups = lookups;
                tracing::info!(
                    enrichers = p.len(),
                    path = %path.display(),
                    "Enrichment pipeline loaded"
                );
                apply_event_retention(&processor, config.include_event || p.needs_event());
                enrichment_swap.store(Arc::new(Some(Arc::new(p))));
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to build enrichment pipeline");
                return Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to build enrichment pipeline: {e}"),
                ));
            }
        }
    }

    let input_subjects =
        super::tenancy::InputSubjects::new(&config.input, &config.nats_tenants, &config.output);
    let enrichment_fields = enrichment_fields_of(&enrichment_swap);

    // Build the alert pipeline. Failures exit cleanly because no I/O has
    // started yet.
    if let Some(path) = config.alert_pipeline_path.as_ref() {
        match checked_alert_pipeline(path, &input_subjects, enrichment_fields.clone()) {
            Ok(mut pipeline) => {
                pipeline.set_tenant_quotas(config.tenancy.quotas.alert_pipeline());
                tracing::info!(path = %path.display(), "Alert pipeline loaded");
                if let Ok(mut state) = alert_state.write() {
                    state
                        .silences
                        .set_static(pipeline.static_silences().to_vec());
                    state.set_enrichment_fields(enrichment_fields.clone());
                }
                // Restore persisted alert-pipeline state (unless --clear-state),
                // pruning entries past their window at boot.
                if restore_state && let Some(ref store) = state_store {
                    match store.load_alert_pipeline().await {
                        Ok(Some((snap, skips))) => {
                            let version = snap.version;
                            let now = chrono::Utc::now().timestamp();
                            metrics.record_alert_pipeline_restore_skips(&skips);
                            if skips.total() > 0 {
                                tracing::warn!(
                                    dedup = skips.dedup,
                                    incidents = skips.incidents,
                                    silences = skips.silences,
                                    inhibit_sources = skips.inhibit_sources,
                                    "Left out unreadable alert-pipeline snapshot entries"
                                );
                            }
                            let restored = alert_state
                                .write()
                                .map(|mut state| {
                                    let report = pipeline.restore_report(
                                        &mut state,
                                        snap,
                                        now,
                                        config.tenancy.enabled,
                                    );
                                    if let Some(report) = &report {
                                        let stats = &report.stats;
                                        if stats.discarded_untenanted > 0
                                            || stats.discarded_tenanted > 0
                                        {
                                            tracing::warn!(
                                                untenanted = stats.discarded_untenanted,
                                                tenanted = stats.discarded_tenanted,
                                                "Discarded alert-pipeline entries that do not match the tenancy mode"
                                            );
                                        }
                                        metrics
                                            .alert_pipeline_restore_skipped_total
                                            .with_label_values(&["silence", "over_limit"])
                                            .inc_by(report.silences_skipped as u64);
                                    }
                                    report.is_some()
                                })
                                .unwrap_or(false);
                            if restored {
                                tracing::info!("Alert-pipeline state restored from database");
                            } else {
                                if batch {
                                    return Err(batch::unrestorable(
                                        "alert_pipeline",
                                        &format!("snapshot version {version} is not supported"),
                                    ));
                                }
                                tracing::warn!(
                                    "Incompatible alert-pipeline snapshot version, starting fresh"
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            if batch {
                                return Err(batch::unrestorable("alert_pipeline", &e));
                            }
                            tracing::warn!(error = %e, "Failed to load alert-pipeline state");
                        }
                    }
                }
                if config.capture.enabled
                    && let Some(err) = pipeline.capture_incompatibility()
                {
                    tracing::error!(error = %err, "Capture requires a compatible group_by alert pipeline");
                    return Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Capture requires a compatible group_by alert pipeline: {err}"),
                    ));
                }
                alert_pipeline_swap.store(Arc::new(Some(Arc::new(pipeline))));
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to build alert pipeline");
                return Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to build alert pipeline: {e}"),
                ));
            }
        }
    } else if config.capture.enabled {
        tracing::error!("Capture requires --alert-pipeline with group.mode: group_by");
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            "Capture requires --alert-pipeline with group.mode: group_by",
        ));
    }

    let capture_ring: Option<Arc<std::sync::Mutex<CaptureRing>>> =
        config.capture.enabled.then(|| {
            Arc::new(std::sync::Mutex::new(CaptureRing::new(
                config.capture.ring.clone(),
            )))
        });
    let capture_spool = match (
        config.capture.enabled,
        config.capture.spool_dir.clone(),
        capture_ring.clone(),
    ) {
        (true, Some(dir), Some(ring)) => {
            match super::capture::CaptureSpool::start(
                dir,
                super::capture::SpoolBudget {
                    max_spool_bytes: config.capture.max_spool_bytes,
                    max_tenant_bytes: config
                        .tenancy
                        .enabled
                        .then_some(config.tenancy.quotas.capture_spool_bytes)
                        .flatten()
                        .map(|bytes| bytes as u64),
                },
                config.capture.spool_queue_capacity,
                ring,
                metrics.clone(),
            ) {
                Ok(spool) => Some(spool),
                Err(e) => {
                    tracing::error!(error = %e, "Failed to initialize capture spool");
                    return Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to initialize capture spool: {e}"),
                    ));
                }
            }
        }
        _ => None,
    };

    // Build the risk layer. Failures exit cleanly because no I/O has started yet.
    if let Some(path) = config.risk_path.as_ref() {
        match checked_risk_layer(path, &input_subjects, enrichment_fields.clone()) {
            Ok(mut layer) => {
                layer.set_max_open_entities_per_tenant(config.tenancy.quotas.risk_entities);
                tracing::info!(path = %path.display(), "Risk layer loaded");
                // Restore persisted risk state (unless --clear-state), pruning
                // entries past their window at boot.
                if restore_state && let Some(ref store) = state_store {
                    match store.load_risk().await {
                        Ok(Some((snap, skips))) => {
                            let version = snap.version;
                            let now = chrono::Utc::now().timestamp();
                            metrics.record_risk_restore_skips(&skips);
                            if skips.entities > 0 || skips.contributions > 0 {
                                tracing::warn!(
                                    entities = skips.entities,
                                    samples = skips.contributions,
                                    "Left out unreadable risk snapshot entries"
                                );
                            }
                            let restored = risk_state
                                .write()
                                .map(|mut state| {
                                    let stats = layer.restore_detailed(
                                        &mut state,
                                        snap,
                                        now,
                                        config.tenancy.enabled,
                                    );
                                    if let Some(stats) = &stats
                                        && (stats.discarded_untenanted > 0
                                            || stats.discarded_tenanted > 0)
                                    {
                                        tracing::warn!(
                                            untenanted = stats.discarded_untenanted,
                                            tenanted = stats.discarded_tenanted,
                                            "Discarded risk entries that do not match the tenancy mode"
                                        );
                                    }
                                    stats.is_some()
                                })
                                .unwrap_or(false);
                            if restored {
                                tracing::info!("Risk state restored from database");
                            } else {
                                if batch {
                                    return Err(batch::unrestorable(
                                        "risk",
                                        &format!("snapshot version {version} is not supported"),
                                    ));
                                }
                                tracing::warn!(
                                    "Incompatible risk snapshot version, starting fresh"
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            if batch {
                                return Err(batch::unrestorable("risk", &e));
                            }
                            tracing::warn!(error = %e, "Failed to load risk state");
                        }
                    }
                }
                risk_swap.store(Arc::new(Some(Arc::new(layer))));
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to build risk layer");
                return Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to build risk layer: {e}"),
                ));
            }
        }
    }

    // Bounded channel acts as backpressure for reload requests. Capacity 4
    // allows the file watcher, SIGHUP handler, and HTTP endpoint to queue
    // reloads without blocking, while the consumer debounces with a 500ms
    // sleep + try_recv drain, collapsing bursts into a single reload.
    let (reload_tx, mut reload_rx) = mpsc::channel::<()>(4);
    // A source-value change asks for a cache-first rebuild. A full reload
    // already pending supersedes it.
    let (rebuild_tx, mut rebuild_rx) = mpsc::channel::<()>(4);
    let applied_sources = Arc::new(std::sync::Mutex::new(seed_applied(
        &processor,
        initial_source_cache.as_deref(),
    )));
    if let Some(mut source_results) = source_results {
        let applied = applied_sources.clone();
        let rebuild_tx = rebuild_tx.clone();
        let cache = initial_source_cache.clone();
        tokio::spawn(async move {
            loop {
                if source_results.changed().await.is_err() {
                    break;
                }
                if source_results.borrow().is_none() {
                    continue;
                }
                let Some(cache) = cache.as_ref() else {
                    continue;
                };
                let differs = {
                    let guard = applied.lock().unwrap();
                    referenced_cache_differs(&guard, cache)
                };
                if differs {
                    let _ = rebuild_tx.try_send(());
                }
            }
        });
    }

    // File watcher for hot-reload (rules, overlays, pipeline files, and the
    // enrichers, alert-pipeline, and risk files a reload re-reads)
    let rule_source = if config.rulesets.is_empty() {
        rsigma_runtime::RuleSource::Path(config.rules_path.clone())
    } else {
        rsigma_runtime::RuleSource::Rulesets(config.rulesets.clone())
    };
    let mut watched = rsigma_runtime::watch_paths(&rule_source, &config.pipeline_paths);
    for path in [
        &config.enrichers_path,
        &config.alert_pipeline_path,
        &config.risk_path,
    ]
    .into_iter()
    .flatten()
    {
        watched.push((watch_dir_for_file(path), false));
    }
    for path in &config.source_paths {
        if path.is_dir() {
            watched.push((path.clone(), false));
        } else {
            watched.push((watch_dir_for_file(path), false));
        }
    }
    if let Some(path) = &config.dispositions.source {
        watched.push((watch_dir_for_file(path), false));
    }
    watched.sort();
    watched.dedup();
    let _watcher = reload::spawn_file_watcher(
        &watched,
        rsigma_runtime::rule_document_targets(&rule_source),
        reload_tx.clone(),
    );

    let start_time = Instant::now();

    // Create event channel early so both source and HTTP handler can use it
    let buffer_size = config.buffer_size;
    let (event_tx, mut event_rx) = mpsc::channel::<RawEvent>(buffer_size);

    let http_event_tx = if config.input == "http" {
        Some(event_tx.clone())
    } else {
        None
    };

    #[cfg(feature = "daemon-otlp")]
    let otlp_event_tx = event_tx.clone();

    let field_observer = if config.observe_fields {
        let observer = Arc::new(FieldObserver::new(config.observe_fields_max_keys));
        processor.set_field_observer(Some(observer.clone()));
        tracing::info!(
            max_keys = config.observe_fields_max_keys,
            "Field observer enabled"
        );
        Some(observer)
    } else {
        None
    };

    // `--discover-schemas` implies `--observe-schemas`: the discovery sampler
    // rides on the same observer.
    let schema_observer = if config.observe_schemas || config.discover_schemas {
        let classifier = match &config.schema_config {
            Some(path) => match load_schema_signatures(path) {
                Ok(sigs) => SchemaClassifier::with_user_signatures(sigs),
                Err(e) => {
                    tracing::error!(error = %e, "Failed to load schema signatures; using built-ins only");
                    SchemaClassifier::builtin()
                }
            },
            None => SchemaClassifier::builtin(),
        };
        let observer = Arc::new(SchemaObserver::new_with_discovery(
            classifier,
            config.discover_schemas,
        ));
        processor.set_schema_observer(Some(observer.clone()));
        if config.discover_schemas {
            tracing::info!(
                "Schema observer + discovery sampler enabled (GET /api/v1/schemas, \
                 GET /api/v1/schemas/suggestions)"
            );
        } else {
            tracing::info!("Schema observer enabled (GET /api/v1/schemas)");
        }
        Some(observer)
    } else {
        None
    };

    let tap = if config.tap.enabled {
        let registry = rsigma_runtime::TapRegistry::with_tenant_cap(
            config.tap.buffer_events,
            config.tap.max_sessions,
            config.tenancy.quotas.stream_sessions,
            config.tap.max_duration,
        );
        processor.set_event_tap(Some(registry.clone()));
        tracing::info!(
            buffer_events = config.tap.buffer_events,
            max_sessions = config.tap.max_sessions,
            max_duration_secs = config.tap.max_duration.as_secs(),
            "Live event tap enabled (GET /api/v1/tap)"
        );
        Some(super::tap::TapState::new(registry, metrics.clone()))
    } else {
        None
    };

    let (tail, tail_registry) = if config.tail.enabled {
        let registry = super::tail::TailRegistry::new(
            config.tail.buffer_events,
            config.tail.max_sessions,
            config.tenancy.quotas.stream_sessions,
        );
        tracing::info!(
            buffer_events = config.tail.buffer_events,
            max_sessions = config.tail.max_sessions,
            "Live detection tail enabled (GET /api/v1/detections/stream)"
        );
        (
            Some(super::tail::TailState::new(
                registry.clone(),
                metrics.clone(),
            )),
            Some(registry),
        )
    } else {
        (None, None)
    };

    // Triage feedback loop: build the shared disposition store when enabled.
    // Shares the alert-pipeline state so `scope: incident` verdicts resolve to
    // their contributing rules through the live incident map.
    let disposition_state = if config.dispositions.enabled {
        tracing::info!("Triage feedback loop enabled (POST/GET /api/v1/dispositions)");
        let mut state = super::dispositions::DispositionState::with_capture(
            config.dispositions.config.clone(),
            metrics.clone(),
            alert_state.clone(),
            capture_spool,
        );
        let rules = processor.clone();
        state.set_rule_catalog(Arc::new(move |tenant, rule_id: &str| {
            rules.knows_rule(tenant, rule_id)
        }));
        // Roll the window forward for idle rules on a timer.
        state.spawn_pruner();
        // Restore persisted disposition state (unless --clear-state), pruning
        // buckets past the window at boot.
        if restore_state && let Some(ref store) = state_store {
            match store.load_dispositions().await {
                Ok(Some(snap)) => {
                    let version = snap.version;
                    let now = chrono::Utc::now().timestamp();
                    if state.restore(snap, now, config.tenancy.enabled) {
                        tracing::info!("Disposition state restored from database");
                    } else {
                        if batch {
                            return Err(batch::unrestorable(
                                "dispositions",
                                &format!("snapshot version {version} is not supported"),
                            ));
                        }
                        tracing::warn!("Incompatible disposition snapshot version, starting fresh");
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    if batch {
                        return Err(batch::unrestorable("dispositions", &e));
                    }
                    tracing::warn!(error = %e, "Failed to load disposition state");
                }
            }
        }
        // Optional pull source: load the declared dynamic source(s) and ingest
        // each refreshed payload as dispositions over the Phase 0 seam.
        if let Some(src_path) = config.dispositions.source.as_ref() {
            match rsigma_runtime::sources::registry::load_external_sources_with(
                std::slice::from_ref(src_path),
                crate::follow_external_links(),
            ) {
                Ok(loaded) => {
                    let sources: Vec<_> = loaded.into_iter().map(|(s, _)| s).collect();
                    if sources.is_empty() {
                        tracing::warn!(
                            path = %src_path.display(),
                            "Disposition source declared no sources"
                        );
                    } else {
                        tracing::info!(
                            path = %src_path.display(),
                            count = sources.len(),
                            "Disposition pull source loaded"
                        );
                        #[cfg_attr(not(feature = "daemon-nats"), allow(unused_mut))]
                        let mut resolver = rsigma_runtime::DefaultSourceResolver::new();
                        #[cfg(feature = "daemon-nats")]
                        resolver.set_nats_config(config.nats_config.clone());
                        state.spawn_source(sources, resolver);
                    }
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        path = %src_path.display(),
                        "Failed to load disposition source"
                    );
                    return Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to load disposition source: {e}"),
                    ));
                }
            }
        }
        Some(state)
    } else {
        None
    };
    // A handle for the periodic and shutdown state savers (the field itself is
    // moved into `AppState` below).
    let disposition_state_for_save = disposition_state.clone();

    let audit_log: Option<Arc<super::audit::AuditLog>> = if config.audit.enabled {
        let store = state_store
            .as_ref()
            .expect("audit enabled without state db");
        let sink = if let Some(ref spec) = config.audit.sink {
            let spec = super::audit::audit_sink_spec(spec);
            let (sink, _on_full) =
                build_sink(&spec, config.pretty, SinkRole::Audit, &config).await?;
            Some(sink)
        } else {
            None
        };
        let log = Arc::new(super::audit::AuditLog::new(
            store.clone(),
            super::audit::AuditConfig {
                max_entries: config.audit.max_entries,
                max_age: config.audit.max_age,
                max_body_bytes: config.audit.max_body_bytes,
                rate_limit: config.audit.rate_limit,
                known_tenants: Arc::new(configured_tenants(&config)),
            },
            metrics.clone(),
            sink,
        ));
        log.prune().await;
        tracing::info!("API audit trail enabled");
        Some(log)
    } else {
        None
    };
    let audit_for_save = audit_log.clone();

    let source_registry = Arc::new(ArcSwap::from_pointee(config.source_registry.clone()));
    let reload_watchlists = watchlist_registry.clone();
    let source_reloader = match (source_control, source_resolver_val.clone()) {
        (Some(control), Some(resolver)) if !config.source_paths.is_empty() => {
            Some(Arc::new(super::source_reload::SourceReloader::new(
                config.source_paths.clone(),
                crate::follow_external_links(),
                source_registry.clone(),
                resolver,
                control,
                source_requests.clone().unwrap_or_default(),
                reload_watchlists.clone(),
                metrics.clone(),
                state_store.clone(),
            )))
        }
        _ => None,
    };
    let mut watchlists = super::watchlist_api::WatchlistApi::new(
        watchlist_registry,
        source_registry.clone(),
        source_requests.clone(),
        metrics.clone(),
    );
    if let Some(store) = state_store.clone() {
        watchlists.set_persist(Arc::new(move |source_id, rows| {
            let store = store.clone();
            Box::pin(async move { store.replace_watchlist_rows(&source_id, &rows).await })
        }));
    }

    // One set of request slots and budgets for both OTLP transports.
    #[cfg(feature = "daemon-otlp")]
    let otlp_budgets = super::otlp::OtlpBudgets::new();

    let app_state = AppState {
        processor: processor.clone(),
        metrics: metrics.clone(),
        health: health.clone(),
        reload_tx: reload_tx.clone(),
        start_time,
        event_tx: http_event_tx,
        source_requests: source_requests.clone(),
        source_resolver: source_resolver_val,
        #[cfg(feature = "daemon-otlp")]
        otlp_event_tx,
        #[cfg(feature = "daemon-otlp")]
        otlp_limits: config.otlp_limits,
        #[cfg(feature = "daemon-otlp")]
        otlp_budgets: otlp_budgets.clone(),
        source_registry: source_registry.clone(),
        field_observer: field_observer.clone(),
        schema_observer: schema_observer.clone(),
        tap: tap.clone(),
        tail: tail.clone(),
        tenancy_enabled: config.tenancy.enabled,
        alert_pipeline_swap: alert_pipeline_swap.clone(),
        alert_state: alert_state.clone(),
        risk_swap: risk_swap.clone(),
        risk_state: risk_state.clone(),
        disposition_state,
        audit: audit_log,
        watchlists: watchlists.clone(),
        maintenance_limits: maintenance_limits.clone(),
    };

    let silence_routes =
        get(list_silences)
            .post(create_silence)
            .layer(axum::extract::DefaultBodyLimit::max(
                rsigma_runtime::MAX_SILENCE_REQUEST_BYTES,
            ));
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .route("/api/v1/rules", get(list_rules))
        .route("/api/v1/status", get(status))
        .route("/api/v1/correlations", get(list_correlations))
        .route("/api/v1/correlations/state", get(correlations_state))
        .route("/api/v1/incidents", get(list_incidents))
        .route("/api/v1/incidents/{id}", get(get_incident))
        .route("/api/v1/incidents/{id}/bundle", get(get_incident_bundle))
        .route("/api/v1/risk", get(list_risk_entities))
        .route(
            "/api/v1/maintenance",
            get(list_maintenance).post(create_maintenance).layer(
                axum::extract::DefaultBodyLimit::max(rsigma_eval::MAX_MAINTENANCE_REQUEST_BYTES),
            ),
        )
        .route("/api/v1/maintenance/{id}", delete(delete_maintenance))
        .route("/api/v1/silences", silence_routes)
        .route("/api/v1/silences/{id}", delete(delete_silence))
        .route(
            "/api/v1/dispositions",
            get(list_dispositions).post(ingest_dispositions),
        )
        .route("/api/v1/reload", post(trigger_reload))
        .route("/api/v1/events", post(ingest_events))
        .route("/api/v1/sources", get(list_sources))
        .route("/api/v1/sources/resolve", post(resolve_sources))
        .route(
            "/api/v1/sources/resolve/{source_id}",
            post(resolve_source_by_id),
        )
        .route(
            "/api/v1/sources/cache/{source_id}",
            delete(invalidate_source_cache),
        )
        .route("/api/v1/fields", get(fields_full))
        .route("/api/v1/fields/unknown", get(fields_unknown))
        .route("/api/v1/fields/missing", get(fields_missing))
        .route("/api/v1/fields/observer", delete(fields_observer_reset))
        .route("/api/v1/schemas", get(schemas_full).delete(schemas_reset))
        .route("/api/v1/schemas/suggestions", get(schema_suggestions))
        .route("/api/v1/tap", get(tap_stream))
        .route("/api/v1/detections/stream", get(detections_stream))
        .route("/api/v1/audit", get(list_audit))
        .merge(super::watchlist_api::routes());

    #[cfg(feature = "daemon-otlp")]
    let app = app.route("/v1/logs", post(otlp_http_logs));

    // Control-plane audit trail (opt-in via `--state-db`). Mounted before auth
    // so auth stays outermost and can reject before body buffering.
    let app = match audit_for_save.as_ref() {
        Some(audit) => app.route_layer(axum::middleware::from_fn_with_state(
            audit.clone(),
            super::audit::audit_middleware,
        )),
        None => app,
    };

    // Bearer-token auth (opt-in). Mounted with `Router::route_layer` so it
    // runs only for matched routes (a 404 needs no credentials) and after
    // routing, where `MatchedPath` carries the route pattern into the
    // permission lookup. The TraceLayer added below wraps it, so rejected
    // requests are traced too. OTLP/gRPC does not pass through this layer;
    // its server checks the same credentials from the request headers before
    // reading the body (see `otlp::OtlpGrpcServer`).
    let app = match config.api_auth.as_ref() {
        Some(auth) => {
            tracing::info!("API authentication enabled");
            let extra_disposition_perm = config
                .capture
                .enabled
                .then_some(super::auth::Permission::required("capture", "write"));
            let state = Arc::new(super::auth::AuthLayerState {
                auth: auth.clone(),
                metrics: metrics.clone(),
                extra_disposition_perm,
                tenancy: config.tenancy.enabled,
            });
            app.route_layer(axum::middleware::from_fn_with_state(
                state,
                super::auth::api_auth_middleware,
            ))
        }
        None => app,
    };

    let app = app.layer(TraceLayer::new_for_http()).with_state(app_state);

    // The UDS guard unlinks the socket file when `run_daemon` returns (after
    // the drain), so a clean shutdown leaves no stale socket behind.
    #[cfg(unix)]
    let mut _uds_guard: Option<rsigma_runtime::UnixSocketGuard> = None;
    let (bound, actual_addr) = match &config.api_addr {
        None => (None, None),
        Some(ListenAddr::Tcp(addr)) => {
            let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
                tracing::error!(addr = %addr, error = %e, "Failed to bind API server");
                DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to bind API server at {addr}: {e}"),
                )
            })?;
            let actual = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| addr.to_string());
            (Some(BoundListener::Tcp(listener)), Some(actual))
        }
        #[cfg(unix)]
        Some(ListenAddr::Unix(path)) => {
            let (listener, guard) = rsigma_runtime::bind_unix_listener(path)
                .await
                .map_err(|e| {
                    tracing::error!(path = %path.display(), error = %e, "Failed to bind API server unix socket");
                    DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to bind API server unix socket '{}': {e}", path.display()),
                    )
                })?;
            _uds_guard = Some(guard);
            (
                Some(BoundListener::Unix(listener)),
                Some(format!("unix://{}", path.display())),
            )
        }
    };

    // Install the OS signal handlers eagerly, before the listener is
    // announced and reachable. The kernel completes the TCP handshake for
    // an incoming connection from the listen backlog the moment the socket
    // is bound, well before the serve task first polls its graceful-shutdown
    // future, so a SIGINT/SIGTERM arriving in that window would otherwise
    // hit the default disposition and kill the process. `signal()` registers
    // the handler at creation time (not on first poll like `ctrl_c()`), so
    // building the shutdown future here guarantees the handler is in place
    // before any client can observe the daemon as ready. The same streams
    // are moved into the serve task below, so a signal delivered during the
    // remaining setup is coalesced and still triggers a clean drain.
    let external_shutdown = matches!(config.shutdown, ShutdownSource::External(_));
    let shutdown_fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
        match std::mem::replace(&mut config.shutdown, ShutdownSource::Signals) {
            ShutdownSource::External(receiver) => Box::pin(async move {
                let _ = receiver.await;
            }),
            ShutdownSource::Signals => {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{SignalKind, signal};
                    let sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
                    let sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
                    Box::pin(shutdown_signal(sigint, sigterm))
                }
                #[cfg(not(unix))]
                {
                    Box::pin(shutdown_signal())
                }
            }
        };

    #[cfg(feature = "daemon-otlp")]
    let otlp_routes = {
        let grpc_service = super::otlp::OtlpGrpcServer::new(
            super::otlp::OtlpLogsGrpcService {
                event_tx: event_tx.clone(),
                metrics: metrics.clone(),
                limits: config.otlp_limits,
                tenancy: config.tenancy.enabled,
            },
            config.api_auth.clone(),
            otlp_budgets,
        );
        tonic::service::Routes::from(app).add_service(grpc_service)
    };

    // TLS state is consumed below to build either a plaintext or TLS-wrapped
    // listener; pull it out of `config` here so the borrow ends before the
    // serve task captures the rest of the config by move.
    #[cfg(feature = "daemon-tls")]
    let tls_state = config.tls_state.clone();
    #[cfg(feature = "daemon-tls")]
    let tls_enabled = tls_state.is_some();
    #[cfg(not(feature = "daemon-tls"))]
    let tls_enabled = false;

    #[cfg(feature = "daemon-tls")]
    if let Some(ref state) = tls_state {
        update_tls_metrics(&metrics, state.expiry_unix.load(Ordering::Relaxed));
        warn_if_cert_expiring_soon(state.expiry_unix.load(Ordering::Relaxed));
    }

    if let Some(actual_addr) = &actual_addr {
        #[cfg(feature = "daemon-otlp")]
        if tls_enabled {
            tracing::info!(addr = %actual_addr, "API server listening (HTTPS, HTTP/2 + gRPC)");
        } else {
            tracing::info!(addr = %actual_addr, "API server listening (HTTP/2 + gRPC)");
        }
        #[cfg(not(feature = "daemon-otlp"))]
        if tls_enabled {
            tracing::info!(addr = %actual_addr, "API server listening (HTTPS)");
        } else {
            tracing::info!(addr = %actual_addr, "API server listening");
        }
    }

    // Spawn SIGHUP listener (Unix-only; routes the signal into the
    // same `reload_tx` channel the file watcher and HTTP endpoint
    // use, so every reload trigger funnels through one task). An embedded
    // daemon leaves signal handling to its host.
    if !external_shutdown {
        let sighup_reload_tx = reload_tx.clone();
        let sighup_sources = source_requests.clone();
        tokio::spawn(async move {
            reload::sighup_listener(sighup_reload_tx, sighup_sources).await;
        });
    }

    // Spawn reload handler — uses LogProcessor::reload_rules for atomic hot-reload.
    // Also re-reads enricher config and (when `daemon-tls` is built in) the TLS
    // certificate / key so a single `POST /api/v1/reload`, SIGHUP, or file-watcher
    // event rotates every hot-reloadable component in one debounced pass.
    let reload_processor = processor.clone();
    let reload_maintenance_path = config.maintenance.clone();
    let reload_maintenance_limits = maintenance_limits.clone();
    let reload_maintenance_quota = config.tenancy.quotas.maintenance;
    let reload_metrics = metrics.clone();
    let reload_health = health.clone();
    let reload_enrichment_swap = enrichment_swap.clone();
    let reload_enrichers_path = config.enrichers_path.clone();
    let mut reload_enricher_lookups = startup_enricher_lookups;
    let reload_source_registry = source_registry.clone();
    let reload_base_include_event = config.include_event;
    let reload_enrichment_metrics = enrichment_metrics.clone();
    let reload_source_cache = initial_source_cache.clone();
    let reload_applied = applied_sources.clone();
    let reload_source_requests = source_requests.clone();
    let reload_source_reloader = source_reloader.clone();
    let reload_dispositions = disposition_state_for_save.clone();
    let reload_dispositions_source = config.dispositions.source.clone();
    #[cfg(feature = "daemon-nats")]
    let reload_nats_config = config.nats_config.clone();
    #[cfg(feature = "stix-enrich")]
    let reload_stix_fs_store = stix_fs_store.clone();
    let reload_alert_pipeline_swap = alert_pipeline_swap.clone();
    let reload_alert_pipeline_path = config.alert_pipeline_path.clone();
    let reload_alert_state = alert_state.clone();
    let reload_risk_swap = risk_swap.clone();
    let reload_risk_state = risk_state.clone();
    let reload_risk_path = config.risk_path.clone();
    let reload_input_subjects = input_subjects.clone();
    let reload_tenant_quotas = config.tenancy.quotas;
    #[cfg(feature = "daemon-tls")]
    let reload_tls_state = tls_state.clone();
    #[cfg(feature = "daemon-tls")]
    let reload_tls_metrics = metrics.clone();
    tokio::spawn(async move {
        loop {
            let mut full_reload = tokio::select! {
                reload = reload_rx.recv() => match reload {
                    Some(()) => true,
                    None => break,
                },
                rebuild = rebuild_rx.recv() => match rebuild {
                    Some(()) => false,
                    None => break,
                },
            };
            // Debounce: batch rapid file changes and source updates. A full
            // reload supersedes a rebuild that landed in the same burst.
            tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
            if reload_rx.try_recv().is_ok() {
                full_reload = true;
            }
            while reload_rx.try_recv().is_ok() {}
            while rebuild_rx.try_recv().is_ok() {}

            if !full_reload {
                let captured = seed_applied(&reload_processor, reload_source_cache.as_deref());
                match reload_processor.rebuild_from_sources() {
                    Ok(stats) => {
                        tracing::info!(
                            detection_rules = stats.detection_rules,
                            correlation_rules = stats.correlation_rules,
                            "Rules rebuilt from cached source values"
                        );
                        reload_metrics
                            .source_rebuilds_total
                            .with_label_values(&["success"])
                            .inc();
                        reload_metrics
                            .detection_rules_loaded
                            .set(stats.detection_rules as i64);
                        reload_metrics
                            .correlation_rules_loaded
                            .set(stats.correlation_rules as i64);
                        reload_metrics
                            .rule_parse_errors
                            .set(stats.parse_errors as i64);
                        reload_metrics
                            .runtime_placeholder_rules
                            .set(stats.runtime_placeholder_rules as i64);
                        *reload_applied.lock().unwrap() =
                            applied_from_capture(&reload_processor, &captured);
                        refresh_watchlist_caps(&reload_watchlists, &reload_processor);
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "Failed to rebuild rules from cached source values"
                        );
                        reload_metrics
                            .source_rebuilds_total
                            .with_label_values(&["error"])
                            .inc();
                    }
                }
                continue;
            }

            reload_metrics.reloads_total.inc();
            tracing::info!("Reloading rules and pipelines...");
            let captured = seed_applied(&reload_processor, reload_source_cache.as_deref());

            // Load and build the candidate enrichers pipeline before the
            // source change, so its lookup enrichers can decide whether a
            // source may be removed. The swap happens after the rules step.
            let mut candidate_enrichers: Option<EnrichmentPipeline> = None;
            let mut candidate_lookups = reload_enricher_lookups.clone();
            if let Some(path) = reload_enrichers_path.as_deref() {
                #[cfg(feature = "stix-enrich")]
                if let Some(store) = reload_stix_fs_store.clone() {
                    let reloaded =
                        match tokio::task::spawn_blocking(move || store.reload_from_disk()).await {
                            Ok(reloaded) => reloaded,
                            Err(err) if err.is_panic() => {
                                std::panic::resume_unwind(err.into_panic())
                            }
                            Err(_) => continue,
                        };
                    match reloaded {
                        Ok(report) => warn_skipped_stix_files(&report),
                        Err(e) => {
                            tracing::error!(
                                error = %e,
                                "Failed to reload STIX store from disk; keeping previous enrichment index"
                            );
                            reload_metrics.reloads_failed.inc();
                        }
                    }
                }
                match super::enrichment::load_enrichers_file(path) {
                    Ok(file) => {
                        let lookups = file.lookup_sources();
                        match super::enrichment::build_enrichers_full(
                            file,
                            super::enrichment::EnricherResources {
                                source_cache: reload_source_cache.clone(),
                                #[cfg(feature = "stix-enrich")]
                                stix_store: reload_stix_fs_store.clone().map(|store| {
                                    store as std::sync::Arc<dyn rstix::store::StixStore>
                                }),
                            },
                            reload_enrichment_metrics.clone(),
                        ) {
                            Ok(pipeline) => {
                                candidate_lookups = lookups;
                                candidate_enrichers = Some(pipeline);
                            }
                            Err(e) => {
                                tracing::error!(
                                    error = %e,
                                    path = %path.display(),
                                    "Failed to reload enrichers config; keeping previous pipeline"
                                );
                                reload_metrics.reloads_failed.inc();
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            path = %path.display(),
                            "Failed to reload enrichers config; keeping previous pipeline"
                        );
                        reload_metrics.reloads_failed.inc();
                    }
                }
            }

            // Stage the maintenance file for whichever rebuild follows; a
            // failed rebuild leaves the running engine's windows unchanged.
            if let Some(path) = reload_maintenance_path.as_deref() {
                match crate::maintenance_file::load_maintenance_file(path) {
                    Ok(file) => {
                        reload_maintenance_limits.store(Arc::new(MaintenanceLimits::new(
                            Some(&file),
                            reload_maintenance_quota,
                        )));
                        reload_processor.stage_static_maintenance_windows(file.windows);
                    }
                    Err(error) => tracing::warn!(
                        error = %error,
                        "Maintenance file reload failed; keeping the previous windows"
                    ),
                }
            }
            // Apply a changed source declaration first. A rejected change
            // keeps the running sources, and the rules-only path below still
            // applies rule edits against them.
            let source_outcome = match &reload_source_reloader {
                Some(reloader) => {
                    Some(reloader.reload(&reload_processor, &candidate_lookups).await)
                }
                None => None,
            };
            // With a refresh scheduler, sources are re-fetched in the
            // background and their new values trigger a rebuild, so a source
            // that does not answer cannot hold the reload.
            let reloaded = match source_outcome {
                Some(super::source_reload::SourceReloadOutcome::Applied { stats, diff }) => {
                    tracing::debug!(
                        added = diff.added.len(),
                        removed = diff.removed.len(),
                        changed = diff.changed.len(),
                        "Applied source change"
                    );
                    if let Some(requests) = &reload_source_requests {
                        requests.request_all();
                    }
                    Ok(stats)
                }
                _ => match &reload_source_requests {
                    Some(requests) => {
                        let reloaded = reload_processor.rebuild_from_sources();
                        requests.request_all();
                        reloaded
                    }
                    None => reload_processor.reload_rules(),
                },
            };
            match reloaded {
                Ok(stats) => {
                    tracing::info!(
                        detection_rules = stats.detection_rules,
                        correlation_rules = stats.correlation_rules,
                        path = %reload_processor.rules_path().display(),
                        "Rules and pipelines reloaded"
                    );
                    reload_metrics
                        .detection_rules_loaded
                        .set(stats.detection_rules as i64);
                    for ruleset in reload_processor.ruleset_stats() {
                        reload_metrics
                            .ruleset_rules_loaded
                            .with_label_values(&[&ruleset.name, "detection"])
                            .set(ruleset.detection_rules as i64);
                        reload_metrics
                            .ruleset_rules_loaded
                            .with_label_values(&[&ruleset.name, "correlation"])
                            .set(ruleset.correlation_rules as i64);
                    }
                    reload_metrics
                        .correlation_rules_loaded
                        .set(stats.correlation_rules as i64);
                    reload_metrics
                        .rule_parse_errors
                        .set(stats.parse_errors as i64);
                    reload_metrics
                        .runtime_placeholder_rules
                        .set(stats.runtime_placeholder_rules as i64);
                    reload_health.set_ready(true);
                    *reload_applied.lock().unwrap() =
                        applied_from_capture(&reload_processor, &captured);
                    refresh_watchlist_caps(&reload_watchlists, &reload_processor);
                }
                Err(e) => {
                    tracing::error!(error = %e, "Failed to reload rules");
                    reload_metrics.reloads_failed.inc();
                }
            }

            // Re-read the dispositions pull source. A load or prepare error
            // keeps the running subscription, so a broken file does not stop
            // disposition ingestion.
            if let Some(state) = &reload_dispositions
                && let Some(path) = reload_dispositions_source.as_deref()
            {
                match rsigma_runtime::sources::registry::load_external_sources_with(
                    std::slice::from_ref(&path.to_path_buf()),
                    crate::follow_external_links(),
                ) {
                    Ok(loaded) => {
                        let sources: Vec<_> =
                            loaded.into_iter().map(|(source, _)| source).collect();
                        #[cfg_attr(not(feature = "daemon-nats"), allow(unused_mut))]
                        let mut resolver = rsigma_runtime::DefaultSourceResolver::new();
                        #[cfg(feature = "daemon-nats")]
                        resolver.set_nats_config(reload_nats_config.clone());
                        match state.reload_source(sources, resolver).await {
                            Ok(true) => tracing::info!("Disposition pull source reloaded"),
                            Ok(false) => {}
                            Err(e) => {
                                tracing::error!(
                                    error = %e,
                                    path = %path.display(),
                                    "Failed to reload disposition pull source; keeping the running one"
                                );
                                reload_metrics.reloads_failed.inc();
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            path = %path.display(),
                            "Failed to load disposition pull source; keeping the running one"
                        );
                        reload_metrics.reloads_failed.inc();
                    }
                }
            }

            // Swap the candidate enrichers only when every lookup names a
            // declared source. An undeclared ID the running pipeline already
            // named (warned at startup) only warns again, so a config that
            // was allowed to start does not fail every later reload.
            if let Some(new_pipeline) = candidate_enrichers {
                let registry = reload_source_registry.load();
                let mut undeclared = Vec::new();
                for (source_id, enrichers) in &candidate_lookups {
                    if registry.get(source_id).is_some() {
                        continue;
                    }
                    if reload_enricher_lookups.contains_key(source_id) {
                        tracing::warn!(
                            source_id,
                            enrichers = ?enrichers,
                            "lookup enricher names a source that is not declared; it misses until the source is declared"
                        );
                    } else {
                        undeclared.push((source_id.clone(), enrichers.clone()));
                    }
                }
                if let Some((source_id, enrichers)) = undeclared.first() {
                    tracing::error!(
                        source_id,
                        enrichers = ?enrichers,
                        "Failed to reload enrichers config: lookup enricher names an undeclared source; keeping previous pipeline"
                    );
                    reload_metrics.reloads_failed.inc();
                } else {
                    let prev_count = reload_enrichment_swap
                        .load()
                        .as_ref()
                        .as_ref()
                        .map(|p| p.len())
                        .unwrap_or(0);
                    let new_count = new_pipeline.len();
                    // Retain before the new enrichers can read the event,
                    // and stop only once the old ones are gone.
                    let retain = reload_base_include_event || new_pipeline.needs_event();
                    if retain {
                        apply_event_retention(&reload_processor, true);
                    }
                    reload_enrichment_swap.store(Arc::new(Some(Arc::new(new_pipeline))));
                    if !retain {
                        apply_event_retention(&reload_processor, false);
                    }
                    reload_enricher_lookups = candidate_lookups.clone();
                    if let Some(path) = reload_enrichers_path.as_deref() {
                        tracing::info!(
                            previous = prev_count,
                            current = new_count,
                            path = %path.display(),
                            "Enrichment pipeline reloaded"
                        );
                    }
                }
            }

            let reload_enrichment_fields = enrichment_fields_of(&reload_enrichment_swap);

            // Reload the alert pipeline. Failures keep the previous pipeline
            // in place so a typo cannot take down dedup in production. The
            // in-flight active-alert and incident stores survive a config
            // swap; stale entries age out via the new pipeline's
            // resolve_timeout, and anything above its caps is trimmed now.
            if let Some(path) = reload_alert_pipeline_path.as_deref() {
                match checked_alert_pipeline(
                    path,
                    &reload_input_subjects,
                    reload_enrichment_fields.clone(),
                ) {
                    Ok(mut new_pipeline) => {
                        new_pipeline.set_tenant_quotas(reload_tenant_quotas.alert_pipeline());
                        // Re-seed static silences (replacing the previous static
                        // set; API-created silences are preserved), trim to the
                        // new caps, and swap under the state lock the sink task
                        // processes under, so no batch refills the stores under
                        // the old caps.
                        let mut state = reload_alert_state
                            .write()
                            .unwrap_or_else(|e| e.into_inner());
                        state
                            .silences
                            .set_static(new_pipeline.static_silences().to_vec());
                        state.set_enrichment_fields(reload_enrichment_fields.clone());
                        new_pipeline.enforce_caps(&mut state);
                        reload_alert_pipeline_swap.store(Arc::new(Some(Arc::new(new_pipeline))));
                        drop(state);
                        tracing::info!(path = %path.display(), "Alert pipeline reloaded");
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            path = %path.display(),
                            "Failed to reload alert pipeline; keeping previous pipeline"
                        );
                        reload_metrics.reloads_failed.inc();
                    }
                }
            }

            // Reload the risk layer. Failures keep the previous config in place
            // so a typo cannot take down risk scoring in production. In-flight
            // per-entity accumulators are owned by the sink task and survive a
            // config swap; stale entries age out via the new window.
            if let Some(path) = reload_risk_path.as_deref() {
                match checked_risk_layer(
                    path,
                    &reload_input_subjects,
                    reload_enrichment_fields.clone(),
                ) {
                    Ok(mut new_layer) => {
                        new_layer
                            .set_max_open_entities_per_tenant(reload_tenant_quotas.risk_entities);
                        if new_layer.incident_config().is_some()
                            && let Ok(mut st) = reload_risk_state.write()
                        {
                            let trim = new_layer.enforce_caps(&mut st, reload_metrics.as_ref());
                            if trim.tenant > 0 || trim.global > 0 {
                                tracing::warn!(
                                    tenant = trim.tenant,
                                    global = trim.global,
                                    "Reclaimed the lowest-scoring risk entities to fit the configured caps"
                                );
                            }
                        }
                        // If the reloaded config drops the accumulator, clear
                        // in-flight entities: with no `incident` block the tick
                        // no longer prunes them, so they would otherwise linger
                        // forever and keep being snapshotted.
                        if new_layer.incident_config().is_none()
                            && let Ok(mut st) = reload_risk_state.write()
                        {
                            *st = RiskState::default();
                        }
                        reload_risk_swap.store(Arc::new(Some(Arc::new(new_layer))));
                        tracing::info!(path = %path.display(), "Risk layer reloaded");
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            path = %path.display(),
                            "Failed to reload risk layer; keeping previous config"
                        );
                        reload_metrics.reloads_failed.inc();
                    }
                }
            }

            // Reload TLS certificate / key from disk when daemon-tls is
            // built in and configured. Failures keep the previous
            // certificate active so a typo in the cert path cannot
            // black-hole the listener; the operator sees the error in
            // the daemon log and via `rsigma_reloads_failed_total`.
            #[cfg(feature = "daemon-tls")]
            if let Some(ref state) = reload_tls_state {
                match state.reload() {
                    Ok(new_expiry) => {
                        update_tls_metrics(&reload_tls_metrics, new_expiry);
                        warn_if_cert_expiring_soon(new_expiry);
                        tracing::info!(not_after = new_expiry, "TLS certificate hot-reloaded");
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            "Failed to reload TLS certificate; keeping previous one active"
                        );
                        reload_metrics.reloads_failed.inc();
                    }
                }
            }
        }
    });

    // High-water mark for the last acked NATS stream position.
    // Updated by the ack task, read by the periodic/shutdown state saver.
    // Both start from the positions the restored state covers.
    let high_water_seq = Arc::new(AtomicU64::new(seed_position.map_or(0, |p| p.sequence)));
    let high_water_ts = Arc::new(AtomicI64::new(seed_position.map_or(0, |p| p.timestamp)));
    // The same position per stream, when the daemon reads one stream per
    // tenant (`nats_tenants`): each stream numbers its messages on its own.
    let stream_positions: StreamPositions = Arc::new(std::sync::Mutex::new(seed_stream_positions));

    let state_sources = StateSources {
        processor: processor.clone(),
        high_water_seq: high_water_seq.clone(),
        high_water_ts: high_water_ts.clone(),
        stream_positions: stream_positions.clone(),
        alert_pipeline: alert_pipeline_swap.clone(),
        alert_state: alert_state.clone(),
        risk_layer: risk_swap.clone(),
        risk_state: risk_state.clone(),
        dispositions: disposition_state_for_save.clone(),
    };

    // Spawn periodic state saver
    if let Some(ref store) = state_store {
        let save_store = store.clone();
        let save_sources = state_sources.clone();
        let save_processor = processor.clone();
        let save_interval_secs = config.state_save_interval;
        let save_audit = audit_for_save.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(tokio::time::Duration::from_secs(save_interval_secs));
            interval.tick().await; // skip first immediate tick
            loop {
                interval.tick().await;
                let cut = save_sources.capture();
                if let Ok(json) = serde_json::to_string(&save_processor.stalls()) {
                    let _ = save_store.save_input_stalls(&json).await;
                }
                let window_count = cut.correlation.as_ref().map_or(0, |s| s.windows.len());
                let save_start = std::time::Instant::now();
                match save_store.save_all(&cut).await {
                    Ok(size_bytes) => tracing::debug!(
                        duration_ms = save_start.elapsed().as_millis() as u64,
                        size_bytes,
                        windows = window_count,
                        "Periodic state snapshot saved",
                    ),
                    Err(e) => tracing::warn!(
                        error = %e,
                        windows = window_count,
                        "Failed to save periodic state snapshot",
                    ),
                }
                if let Some(audit) = save_audit.as_ref() {
                    audit.prune().await;
                }
            }
        });
    }

    // --- Streaming pipeline: source -> engine -> sink -> ack ---
    let (sink_tx, mut sink_rx) = mpsc::channel::<(ProcessResult, Vec<AckToken>)>(buffer_size);
    let (ack_tx, mut ack_rx) = mpsc::unbounded_channel::<AckToken>();

    // Select source based on --input flag
    let mut stdin_status: Option<StdinReadStatus> = None;
    let mut embedded_input = config
        .embedded
        .as_mut()
        .and_then(|channels| channels.input.take());
    let mut source_handle: Option<tokio::task::JoinHandle<()>> = match config.input.as_str() {
        "embedded://" => {
            let Some(receiver) = embedded_input.take() else {
                return Err(DaemonExit::new(
                    crate::exit_code::CONFIG_ERROR,
                    "--input embedded:// is only available to embedded daemons",
                ));
            };
            let hook = Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>);
            let source = rsigma_runtime::EmbeddedSource::new(receiver).with_metrics(hook.clone());
            let h = spawn_input_source(source, config.input_tenant.clone(), event_tx, hook);
            tracing::info!(input = "embedded://", "Event source started");
            Some(h)
        }
        "stdin" | "stdin://" => {
            let hook = Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>);
            let source = StdinSource::with_metrics(hook.clone());
            let status = source.read_status();
            stdin_status = Some(status.clone());
            let tenant = config.input_tenant.clone();
            let source = batch::StdinInput::new(source, status, config.stdin_mode, health.clone());
            let h = spawn_input_source(source, tenant, event_tx, hook);
            tracing::info!(input = "stdin", mode = ?config.stdin_mode, "Event source started");
            Some(h)
        }
        "http" => {
            drop(event_tx);
            tracing::info!(input = "http", "Event source started (POST /api/v1/events)");
            None
        }
        #[cfg(feature = "daemon-nats")]
        input if input.starts_with("nats://") && !config.nats_tenants.is_empty() => {
            let (url, _) = parse_nats_url(input);
            let mut handles = Vec::new();
            for binding in &config.nats_tenants {
                let mut nats_cfg = config.nats_config.clone();
                nats_cfg.url = url.clone();
                if let Some(credentials_file) = &binding.credentials_file {
                    nats_cfg.credentials_file = Some(credentials_file.clone());
                }
                let durable = config
                    .consumer_group
                    .as_ref()
                    .map(|group| format!("{group}-{}", binding.tenant.as_str()));
                match rsigma_runtime::NatsSource::connect(
                    &nats_cfg,
                    &binding.subject,
                    &binding_replay_policy(binding, &config.replay_policy),
                    durable.as_deref(),
                )
                .await
                {
                    Ok(source) => {
                        let source = source.with_metrics(Some(
                            metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>
                        ));
                        let h = spawn_source(
                            rsigma_runtime::WithTenant::new(source, binding.tenant.clone()),
                            event_tx.clone(),
                            Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>),
                        );
                        handles.push(h);
                        tracing::info!(
                            url = url,
                            subject = binding.subject,
                            tenant = binding.tenant.as_str(),
                            "Tenant-bound NATS source started"
                        );
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            url = url,
                            tenant = binding.tenant.as_str(),
                            "Failed to connect tenant-bound NATS source"
                        );
                        return Err(DaemonExit::logged(
                            crate::exit_code::CONFIG_ERROR,
                            format!("Failed to connect tenant-bound NATS source: {e}"),
                        ));
                    }
                }
            }
            let h = tokio::spawn(async move {
                for handle in handles {
                    let _ = handle.await;
                }
            });
            Some(h)
        }
        #[cfg(feature = "daemon-nats")]
        input if input.starts_with("nats://") => {
            let (url, subject) = parse_nats_url(input);
            let mut nats_cfg = config.nats_config.clone();
            nats_cfg.url = url.clone();
            match rsigma_runtime::NatsSource::connect(
                &nats_cfg,
                &subject,
                &config.replay_policy,
                config.consumer_group.as_deref(),
            )
            .await
            {
                Ok(source) => {
                    let source = source.with_metrics(Some(
                        metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>
                    ));
                    let h = match config.input_tenant.clone() {
                        Some(tenant) => spawn_source(
                            rsigma_runtime::WithTenant::new(source, tenant),
                            event_tx,
                            Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>),
                        ),
                        None => spawn_source(
                            source,
                            event_tx,
                            Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>),
                        ),
                    };
                    tracing::info!(
                        url = %rsigma_runtime::egress::display_url(&url),
                        subject = subject,
                        "NATS source started"
                    );
                    Some(h)
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        url = %rsigma_runtime::egress::display_url(&url),
                        "Failed to connect NATS source"
                    );
                    return Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to connect NATS source: {e}"),
                    ));
                }
            }
        }
        #[cfg(unix)]
        input if input.starts_with("unix://") => {
            let path = input.strip_prefix("unix://").unwrap_or(input);
            match rsigma_runtime::UnixSocketSource::bind_with_metrics(
                std::path::Path::new(path),
                Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>),
            )
            .await
            {
                Ok(source) => {
                    let h = match config.input_tenant.clone() {
                        Some(tenant) => spawn_source(
                            rsigma_runtime::WithTenant::new(source, tenant),
                            event_tx,
                            Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>),
                        ),
                        None => spawn_source(
                            source,
                            event_tx,
                            Some(metrics.clone() as Arc<dyn rsigma_runtime::MetricsHook>),
                        ),
                    };
                    tracing::info!(path = path, "Unix socket source started");
                    Some(h)
                }
                Err(e) => {
                    tracing::error!(error = %e, path = path, "Failed to bind unix socket source");
                    return Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to bind unix socket source: {e}"),
                    ));
                }
            }
        }
        other => {
            tracing::error!(
                input = other,
                "Unsupported input source (supported: stdin, http, nats://, unix://)"
            );
            return Err(DaemonExit::logged(
                crate::exit_code::CONFIG_ERROR,
                format!(
                    "Unsupported input source '{other}' (supported: stdin, http, nats://, unix://)"
                ),
            ));
        }
    };
    // A host pushing into a daemon that reads another input gets an error
    // instead of filling a queue nobody drains.
    drop(embedded_input);
    let (fatal_tx, mut fatal_rx) = config.fatal.take().unwrap_or_else(|| mpsc::channel(4));
    source_handle =
        source_handle.map(|handle| watch_task("event source", handle, fatal_tx.clone()));

    // Build optional DLQ sink from --dlq flag
    let (dlq_tx, mut dlq_rx) = mpsc::channel::<DlqEntry>(buffer_size);
    let dlq_sink = if let Some(ref dlq_spec) = config.dlq {
        let (sink, _) = build_sink(dlq_spec, false, SinkRole::Dlq, &config).await?;
        tracing::info!(dlq = dlq_spec, "Dead-letter queue enabled");
        Some(sink)
    } else {
        None
    };

    // When a finite source (stdin/NATS) completes but OTLP handlers still hold
    // event_tx clones, event_rx.recv() would block forever. This notify signals
    // the engine to close its receiver so it drains remaining events and exits.
    #[cfg(feature = "daemon-otlp")]
    let source_done_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    #[cfg(feature = "daemon-otlp")]
    if let Some(h) = source_handle.take() {
        let done = source_done_notify.clone();
        tokio::spawn(async move {
            let _ = h.await;
            done.notify_one();
        });
    }

    // Set at the start of the shutdown branch so the engine task can tell a
    // natural end of input from an operator shutdown.
    let shutdown_requested = Arc::new(AtomicBool::new(false));

    // Overlap detection-only batches so one batch's serial merge can run while
    // another occupies rayon. Correlation engines stay at 1 (ordered windows).
    let concurrent = processor.allows_concurrent_detection();
    let requested_inflight = requested_detect_inflight(
        config.threads.detect_inflight,
        std::env::var("RSIGMA_DETECT_INFLIGHT").ok().as_deref(),
    );
    let detection_threads = rsigma_runtime::detection_threads();
    let detect_inflight =
        resolve_detect_inflight(requested_inflight, detection_threads, concurrent);
    if !concurrent && requested_inflight.is_some_and(|n| n > 1) {
        tracing::info!(
            requested = requested_inflight,
            "Detection in-flight depth is 1 because correlation rules evaluate batches in order"
        );
    }
    tracing::info!(
        worker_threads = tokio::runtime::Handle::current().metrics().num_workers(),
        detection_threads,
        detect_inflight,
        "Thread pools sized"
    );

    // Engine task evaluates batches; a separate dispatch task drains results so
    // sink/ack work can overlap the next evaluate. When the engine has no
    // correlation rules, multiple detection batches may run concurrently and a
    // sequence-numbered reducer restores output order before dispatch.
    // Channel depth matches in-flight detection so a quiet input queue cannot
    // stall completed workers behind a capacity-1 handoff.
    let (eval_tx, mut eval_rx) = mpsc::channel::<EvaluatedBatch>(detect_inflight);

    // Idle absence clock: a 1s tick advances each tenant with absence state by
    // real elapsed time. The task holds only a weak sender, so it never keeps
    // the sink channel alive at shutdown.
    let tick_sink = sink_tx.downgrade();
    let tick_processor = processor.clone();
    let tick_metrics = metrics.clone();
    let _tick_handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let Some(sink_tx) = tick_sink.upgrade() else {
                break;
            };
            let processor = tick_processor.clone();
            let Ok(results) = tokio::task::spawn_blocking(move || {
                if processor.advances_when_idle() || processor.has_stall_watch() {
                    processor.advance_idle()
                } else {
                    Vec::new()
                }
            })
            .await
            else {
                continue;
            };
            if results.is_empty() {
                continue;
            }
            tick_metrics.on_output_queue_depth_change(1);
            if sink_tx.send((results, Vec::new())).await.is_err() {
                break;
            }
        }
    });

    let dispatch_metrics = metrics.clone();
    let dispatch_ack_tx = ack_tx.clone();
    let dispatch_dlq_tx = dlq_tx.clone();
    let dispatch_dlq_enabled = config.dlq.is_some();
    let dispatch_handle = tokio::spawn(async move {
        while let Some(batch) = eval_rx.recv().await {
            let dispatch_start = Instant::now();
            let mut parse_errors = batch.outcome.parse_error_indices.into_iter().peekable();
            let mut shutdown = false;
            for (index, ((result, ack_token), payload)) in batch
                .outcome
                .results
                .into_iter()
                .zip(batch.tokens)
                .zip(batch.payloads)
                .enumerate()
            {
                if parse_errors.peek().copied() == Some(index) {
                    parse_errors.next();
                    if dispatch_dlq_enabled {
                        tracing::debug!("Event routed to DLQ: parse error");
                        if dispatch_dlq_tx
                            .send(DlqEntry {
                                original_event: payload,
                                error: "parse error".to_string(),
                                timestamp: chrono::Utc::now().to_rfc3339(),
                                tenant: batch
                                    .tenants
                                    .get(index)
                                    .and_then(|tenant| tenant.clone())
                                    .map(|tenant| tenant.as_str().to_string()),
                            })
                            .await
                            .is_err()
                        {
                            tracing::warn!("DLQ channel closed, parse-error event dropped");
                        }
                    }
                    if dispatch_ack_tx.send(ack_token).is_err() {
                        shutdown = true;
                        break;
                    }
                    continue;
                }
                if result.is_empty() {
                    if dispatch_ack_tx.send(ack_token).is_err() {
                        tracing::debug!("Ack channel closed, engine shutting down");
                        shutdown = true;
                        break;
                    }
                    continue;
                }
                dispatch_metrics.on_output_queue_depth_change(1);
                if sink_tx.send((result, vec![ack_token])).await.is_err() {
                    tracing::debug!("Sink channel closed, engine shutting down");
                    shutdown = true;
                    break;
                }
            }
            dispatch_metrics
                .observe_batch_phase_duration("dispatch", dispatch_start.elapsed().as_secs_f64());
            dispatch_metrics.observe_pipeline_latency(batch.pipeline_start.elapsed().as_secs_f64());
            if shutdown {
                break;
            }
        }
    });

    // Engine task: reads RawEvents, evaluates rules, hands outcomes to dispatch.
    let engine_processor = processor.clone();
    let engine_metrics = metrics.clone();
    let engine_shutdown_requested = shutdown_requested.clone();
    let engine_state_db_none = config.state_db.is_none();
    let engine_stdin_batch = stdin_status
        .clone()
        .filter(|_| matches!(config.stdin_mode, StdinMode::Batch));
    let event_filter = config.event_filter.clone();
    let event_filter_enabled = !matches!(event_filter.as_ref(), EventFilter::None);
    let batch_size = config.batch_size;
    let input_format = config.input_format.clone();
    #[cfg(feature = "daemon-otlp")]
    let engine_source_done = source_done_notify.clone();
    let engine_handle = tokio::spawn(async move {
        #[cfg(feature = "daemon-otlp")]
        let source_done = engine_source_done;
        #[cfg(feature = "daemon-otlp")]
        let mut source_finished = false;

        // Arc so spawn_blocking workers can share a 'static event filter.
        let runtime_filter: Option<SharedEventFilter> = if event_filter_enabled {
            let filter = event_filter.clone();
            Some(Arc::new(move |v: serde_json::Value| {
                crate::apply_event_filter(v, filter.as_ref())
            }))
        } else {
            None
        };

        // Ordered reducer restores batch sequence when detection runs ahead.
        let (seq_tx, mut seq_rx) = mpsc::channel::<(u64, EvaluatedBatch)>(detect_inflight.max(1));
        let reducer_eval_tx = eval_tx;
        let reducer_handle = tokio::spawn(async move {
            let mut next = 0u64;
            let mut pending: BTreeMap<u64, EvaluatedBatch> = BTreeMap::new();
            while let Some((seq, batch)) = seq_rx.recv().await {
                pending.insert(seq, batch);
                while let Some(batch) = pending.remove(&next) {
                    if reducer_eval_tx.send(batch).await.is_err() {
                        return;
                    }
                    next = next.saturating_add(1);
                }
            }
        });

        let mut join_set = tokio::task::JoinSet::new();
        let mut next_seq = 0u64;
        let mut shutdown = false;

        // Forward a finished detection worker to the ordered reducer.
        async fn forward_joined(
            seq_tx: &mpsc::Sender<(u64, EvaluatedBatch)>,
            res: Result<(u64, EvaluatedBatch), tokio::task::JoinError>,
        ) -> bool {
            match res {
                Ok(item) => {
                    if seq_tx.send(item).await.is_err() {
                        tracing::debug!("Dispatch channel closed, engine shutting down");
                        return false;
                    }
                    true
                }
                Err(e) => {
                    tracing::error!(error = %e, "Detection worker panicked");
                    false
                }
            }
        }

        loop {
            let pipeline_start = Instant::now();

            // Wait for the next input event, but always drain completed detection
            // workers while idle. Otherwise a quiet queue leaves finished
            // spawn_blocking tasks stranded until another event arrives.
            let first = loop {
                if detect_inflight > 1 && join_set.len() >= detect_inflight {
                    if let Some(res) = join_set.join_next().await
                        && !forward_joined(&seq_tx, res).await
                    {
                        shutdown = true;
                    }
                    if shutdown {
                        break None;
                    }
                    continue;
                }

                if detect_inflight > 1 && !join_set.is_empty() {
                    #[cfg(feature = "daemon-otlp")]
                    {
                        if source_finished {
                            tokio::select! {
                                biased;
                                res = join_set.join_next() => {
                                    if let Some(res) = res
                                        && !forward_joined(&seq_tx, res).await
                                    {
                                        shutdown = true;
                                        break None;
                                    }
                                    continue;
                                }
                                event = event_rx.recv() => break event,
                            }
                        } else {
                            tokio::select! {
                                biased;
                                res = join_set.join_next() => {
                                    if let Some(res) = res
                                        && !forward_joined(&seq_tx, res).await
                                    {
                                        shutdown = true;
                                        break None;
                                    }
                                    continue;
                                }
                                event = event_rx.recv() => break event,
                                _ = source_done.notified() => {
                                    source_finished = true;
                                    event_rx.close();
                                    continue;
                                }
                            }
                        }
                    }
                    #[cfg(not(feature = "daemon-otlp"))]
                    {
                        tokio::select! {
                            biased;
                            res = join_set.join_next() => {
                                if let Some(res) = res
                                    && !forward_joined(&seq_tx, res).await
                                {
                                    shutdown = true;
                                    break None;
                                }
                                continue;
                            }
                            event = event_rx.recv() => break event,
                        }
                    }
                } else {
                    #[cfg(feature = "daemon-otlp")]
                    {
                        if source_finished {
                            break event_rx.recv().await;
                        }
                        tokio::select! {
                            event = event_rx.recv() => break event,
                            _ = source_done.notified() => {
                                source_finished = true;
                                event_rx.close();
                                break event_rx.recv().await;
                            }
                        }
                    }
                    #[cfg(not(feature = "daemon-otlp"))]
                    {
                        break event_rx.recv().await;
                    }
                }
            };

            if shutdown {
                break;
            }
            let Some(first) = first else {
                break;
            };
            engine_metrics.on_input_queue_depth_change(-1);

            let mut batch = Vec::with_capacity(batch_size.min(64));
            batch.push(first);
            while batch.len() < batch_size {
                match event_rx.try_recv() {
                    Ok(raw_event) => {
                        engine_metrics.on_input_queue_depth_change(-1);
                        batch.push(raw_event);
                    }
                    Err(_) => break,
                }
            }
            let initial_batch_size = batch.len();
            engine_metrics.observe_batch_size(initial_batch_size as u64);

            let mut payloads = Vec::with_capacity(batch.len());
            let mut tokens = Vec::with_capacity(batch.len());
            let mut tenants = Vec::with_capacity(batch.len());
            let mut formats = Vec::with_capacity(batch.len());
            let mut event_ids = Vec::with_capacity(batch.len());
            for raw_event in batch {
                formats.push(raw_event.format);
                payloads.push(raw_event.payload);
                tokens.push(raw_event.ack_token);
                tenants.push(raw_event.tenant);
                event_ids.push(raw_event.event_id);
            }
            if event_ids.iter().all(Option::is_none) {
                event_ids.clear();
            }

            if payloads.is_empty() {
                continue;
            }

            let seq = next_seq;
            next_seq = next_seq.saturating_add(1);
            let processor = engine_processor.clone();
            let format = input_format.clone();
            let filter = runtime_filter.clone();

            if detect_inflight == 1 {
                // Keep the single-batch path on the engine task: no extra thread
                // hop, same ordering as before concurrent detection.
                let process_start = Instant::now();
                let outcome = processor.process_identified_batch_for_tenants(
                    &payloads,
                    &tenants,
                    &formats,
                    &event_ids,
                    &format,
                    filter.as_deref().map(|f| f as &rsigma_runtime::EventFilter),
                );
                let process_elapsed_ms = process_start.elapsed().as_millis() as u64;
                let match_count = outcome.results.iter().filter(|r| !r.is_empty()).count();
                tracing::debug!(
                    batch_size = payloads.len(),
                    matches = match_count,
                    elapsed_ms = process_elapsed_ms,
                    "Batch processed",
                );
                if seq_tx
                    .send((
                        seq,
                        EvaluatedBatch {
                            outcome,
                            payloads,
                            tokens,
                            tenants,
                            pipeline_start,
                        },
                    ))
                    .await
                    .is_err()
                {
                    tracing::debug!("Dispatch channel closed, engine shutting down");
                    break;
                }
            } else {
                join_set.spawn_blocking(move || {
                    let process_start = Instant::now();
                    let outcome = processor.process_identified_batch_for_tenants(
                        &payloads,
                        &tenants,
                        &formats,
                        &event_ids,
                        &format,
                        filter.as_deref().map(|f| f as &rsigma_runtime::EventFilter),
                    );
                    let process_elapsed_ms = process_start.elapsed().as_millis() as u64;
                    let match_count = outcome.results.iter().filter(|r| !r.is_empty()).count();
                    tracing::debug!(
                        batch_size = payloads.len(),
                        matches = match_count,
                        elapsed_ms = process_elapsed_ms,
                        "Batch processed",
                    );
                    (
                        seq,
                        EvaluatedBatch {
                            outcome,
                            payloads,
                            tokens,
                            tenants,
                            pipeline_start,
                        },
                    )
                });
            }
        }

        while let Some(res) = join_set.join_next().await {
            if !forward_joined(&seq_tx, res).await {
                break;
            }
        }

        // A stdin batch run that read to end of input without a state database
        // is the whole observation, so fire the absence obligations still
        // pending before the pipeline ends. Any other end of input, such as a
        // lost connection or a failed read, leaves them pending.
        let finished_input = engine_stdin_batch
            .as_ref()
            .is_some_and(|status| !status.failed());
        if finished_input
            && !shutdown
            && !engine_shutdown_requested.load(Ordering::Relaxed)
            && engine_state_db_none
        {
            let processor = engine_processor.clone();
            match tokio::task::spawn_blocking(move || processor.finalize()).await {
                Ok(results) if !results.is_empty() => {
                    let seq = next_seq;
                    let batch = EvaluatedBatch {
                        outcome: BatchProcessOutcome {
                            results: vec![results],
                            parse_error_indices: Vec::new(),
                        },
                        payloads: vec![String::new()],
                        tokens: vec![AckToken::Noop],
                        tenants: vec![None],
                        pipeline_start: Instant::now(),
                    };
                    if seq_tx.send((seq, batch)).await.is_err() {
                        tracing::debug!("Dispatch channel closed, finalize results dropped");
                    }
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "Absence finalize task panicked"),
            }
        }

        drop(seq_tx);
        let _ = reducer_handle.await;
        tracing::info!("Event source exhausted, engine shutting down");
    });
    // A startup failure below returns before the pipeline runs; the engine
    // must not go on to drain and report on its own.
    let mut engine_abort = AbortOnDrop(Some(engine_handle.abort_handle()));

    // Build leaf sinks from --output flags. The dispatcher runs one worker per
    // leaf, so fan-out is realized by the dispatcher rather than a FanOut sink.
    let pretty = config.pretty;
    let output_specs = if config.output.is_empty() {
        vec!["stdout".to_string()]
    } else {
        config.output.clone()
    };
    let mut leaves: Vec<(Sink, OnFull, DeliveryConfig)> = Vec::new();
    for spec in &output_specs {
        let (sink, on_full) = build_sink(spec, pretty, SinkRole::Findings, &config).await?;
        for leaf in sink.into_leaves() {
            let leaf = match leaf {
                #[cfg(feature = "daemon-otlp")]
                Sink::Otlp(otlp) => Sink::Otlp(Box::new(
                    (*otlp).with_metrics(metrics.clone() as Arc<dyn MetricsHook>),
                )),
                leaf => leaf,
            };
            leaves.push((leaf, on_full, config.delivery_config));
        }
    }

    // Webhook sinks are built once at startup and run as lossy (on_full=drop)
    // leaves so a third-party HTTP endpoint never blocks the at-least-once
    // token release for the durable sinks; anything undeliverable lands in the
    // DLQ via the shared worker.
    if !config.webhook_paths.is_empty() {
        let webhook_metrics = metrics.clone() as Arc<dyn MetricsHook>;
        match super::webhook::load_and_build_webhooks(&config.webhook_paths, webhook_metrics) {
            Ok(built) => {
                for bw in built {
                    leaves.push((Sink::Webhook(Box::new(bw.sink)), OnFull::Drop, bw.delivery));
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to load webhooks");
                return Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to load webhooks: {e}"),
                ));
            }
        }
    }
    // Incidents are serialized centrally, once per distinct set of OCSF options
    // the leaf sinks ask for, so an all-NDJSON daemon never pays for an OCSF
    // line.
    let mut ocsf_options: Vec<rsigma_runtime::ocsf::OcsfOptions> = Vec::new();
    for options in leaves.iter().filter_map(|(sink, _, _)| sink.ocsf_options()) {
        if !ocsf_options.contains(&options) {
            ocsf_options.push(options);
        }
    }
    // Finding uids are minted before the risk layer and alert pipeline so an
    // incident can reference the Detection Finding each contributor emitted.
    let link_findings = !ocsf_options.is_empty();
    tracing::info!(output = ?output_specs, sinks = leaves.len(), "Sink started");

    // Bridge the delivery layer's terminal failures into the existing DLQ
    // writer so failed deliveries land alongside parse errors.
    let (df_tx, mut df_rx) = mpsc::channel::<DeliveryFailure>(buffer_size);
    let df_handle = tokio::spawn(async move {
        while let Some(failure) = df_rx.recv().await {
            let entry = DlqEntry {
                original_event: failure.serialized,
                error: failure.error,
                timestamp: chrono::Utc::now().to_rfc3339(),
                tenant: failure.tenant.map(|tenant| tenant.as_str().to_string()),
            };
            if let Err(mpsc::error::SendError(entry)) = dlq_tx.send(entry).await {
                tracing::warn!(
                    error = %entry.error,
                    "DLQ writer closed, delivery failure dropped"
                );
            }
        }
    });

    // Sink task: drains the engine->sink channel, runs post-evaluation
    // enrichment, then dispatches each result to the per-sink workers. The
    // dispatcher's ack-join releases ack tokens only once every sink has
    // committed the result (delivered or DLQ-parked), preserving at-least-once
    // across fan-out. On shutdown it drains the worker queues.
    if config.capture.enabled {
        tracing::info!(
            spool_dir = %config.capture.spool_dir.as_ref().expect("validated at startup").display(),
            max_spool_bytes = config.capture.max_spool_bytes,
            spool_queue_capacity = config.capture.spool_queue_capacity,
            "Capture ring enabled"
        );
    }
    let operator_include_event = config.capture.operator_include_event;
    // Without `--include-event` or capture, any retained detection event is
    // there only for enrichers that read it.
    let strip_retained_for_enrichment = !config.include_event && config.enrichers_path.is_some();

    let sink_metrics = metrics.clone();
    let enrichment_swap_for_sink = enrichment_swap.clone();
    let alert_pipeline_swap_for_sink = alert_pipeline_swap.clone();
    let alert_state_for_sink = alert_state.clone();
    let capture_ring_for_sink = capture_ring.clone();
    let capture_metrics = metrics.clone();
    let alert_pipeline_metrics = metrics.clone() as Arc<dyn MetricsHook>;
    let risk_swap_for_sink = risk_swap.clone();
    let risk_state_for_sink = risk_state.clone();
    let risk_metrics = metrics.clone() as Arc<dyn MetricsHook>;
    let delivery_metrics = metrics.clone() as Arc<dyn MetricsHook>;
    let dispatch_ack_tx = ack_tx.clone();
    let empty_ack_tx = ack_tx.clone();
    let tail_for_sink = tail_registry.clone();
    drop(ack_tx);
    let sink_handle = tokio::spawn(async move {
        let dispatcher = Dispatcher::spawn(leaves, Some(df_tx), dispatch_ack_tx, delivery_metrics);
        // 1s tick drives the alert pipeline's repeat re-emits, resolved
        // records, incident emissions, and silence GC. A no-op when no alert
        // pipeline is configured.
        let mut alert_tick = tokio::time::interval(tokio::time::Duration::from_secs(1));
        alert_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Enrichment runs in its own tasks, so a slow enricher holds up
        // neither the tick below nor, unless the enrichers ask for ordered
        // delivery, the batches behind it: each batch is delivered, and its
        // events acknowledged, as soon as its own enrichment finishes. A
        // batch no enricher applies to skips enrichment, and one that waits
        // too long for an enrichment slot is shed. The results of one batch
        // keep their order.
        let mut enriching = EnrichmentIntake::new(false);
        let mut input_open = true;
        loop {
            if !input_open && enriching.is_empty() {
                break;
            }
            let current = enrichment_swap_for_sink.load_full();
            let current = current.as_ref().as_ref();
            let max_enriching =
                current.map_or(1, |p| pending_enrichment_batches(p.max_concurrent()));
            let ordered = current.is_some_and(|p| p.ordered_delivery());
            if enriching.is_empty() && enriching.ordered() != ordered {
                enriching = EnrichmentIntake::new(ordered);
            }
            let ready = tokio::select! {
                // The tick first, so it is never starved, then finished
                // batches before new ones, so a fast pipeline drains its
                // slots before the intake fills them again.
                biased;
                _ = alert_tick.tick() => {
                    // Emit any due dedup repeat/resolved records and incident
                    // emissions. These are synthetic (no input event): dedup
                    // records dispatch with no ack tokens, incidents via the
                    // incident path (optionally to a dedicated NATS subject).
                    let alert_snapshot = alert_pipeline_swap_for_sink.load_full();
                    if let Some(alert_pipeline) = alert_snapshot.as_ref() {
                        let now = chrono::Utc::now().timestamp();
                        let out = {
                            let mut st = alert_state_for_sink
                                .write()
                                .unwrap_or_else(|e| e.into_inner());
                            if let Some(ring) = capture_ring_for_sink.as_ref() {
                                let mut ring = ring.lock().unwrap_or_else(|e| e.into_inner());
                                ring.expire(now, capture_metrics.as_ref());
                            }
                            alert_pipeline.tick(&mut st, now, alert_pipeline_metrics.as_ref())
                        };
                        for line in &out.dedup_lines {
                            let json = match serde_json::to_string(line) {
                                Ok(json) => json,
                                Err(e) => {
                                    tracing::warn!(error = %e, "Failed to serialize dedup summary");
                                    continue;
                                }
                            };
                            let env = with_ocsf_lines(
                                FormattedIncidentEnvelope::new(
                                    IncidentEnvelope::new(json, None)
                                        .with_tenant(tenant_from_json(line)),
                                ),
                                &ocsf_options,
                                "dedup summary",
                                |opts| Ok(rsigma_runtime::ocsf::dedup_summary_finding_opts(line, opts)),
                            );
                            dispatcher.dispatch_formatted_incident(env).await;
                        }
                        let subject =
                            alert_pipeline.incident_nats_subject().map(|s| s.to_string());
                        for (incident, links) in out.incidents.into_iter().zip(out.finding_links) {
                            match serde_json::to_string(&incident) {
                                Ok(json) => {
                                    let env = with_ocsf_lines(
                                        FormattedIncidentEnvelope::new(
                                            IncidentEnvelope::new(json, subject.clone())
                                                .with_tenant(incident.tenant_id.clone()),
                                        ),
                                        &ocsf_options,
                                        "incident",
                                        |opts| {
                                            rsigma_runtime::ocsf::incident_finding_in_class(
                                                &incident, &links, opts,
                                            )
                                        },
                                    );
                                    dispatcher.dispatch_formatted_incident(env).await;
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "Failed to serialize incident");
                                }
                            }
                        }
                    }

                    // Age out risk entities whose windows have fully elapsed and
                    // refresh the risk gauges. A no-op when no accumulator is
                    // configured.
                    let risk_snapshot = risk_swap_for_sink.load_full();
                    if let Some(risk_layer) = risk_snapshot.as_ref() {
                        let now = chrono::Utc::now().timestamp();
                        let mut st = risk_state_for_sink
                            .write()
                            .unwrap_or_else(|e| e.into_inner());
                        risk_layer.tick(&mut st, now, risk_metrics.as_ref());
                    }
                    None
                }
                done = enriching.next() => match done {
                    Ok(ready) => Some((ready.results, ready.token, ready.enriched)),
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            "Enrichment task failed; its results were not delivered or acknowledged"
                        );
                        None
                    }
                },
                maybe = sink_rx.recv(), if input_open && enriching.accepts(max_enriching) => {
                    match maybe {
                        None => {
                            input_open = false;
                            None
                        }
                        Some((result, ack_tokens)) => {
                            sink_metrics.on_output_queue_depth_change(-1);
                            let pipeline = enrichment_swap_for_sink
                                .load_full()
                                .as_ref()
                                .clone()
                                .filter(|p| !p.is_empty());
                            enriching
                                .push(pipeline, result, ack_tokens, max_enriching)
                                .map(|ready| (ready.results, ready.token, ready.enriched))
                        }
                    }
                }
            };
            let Some((mut result, ack_tokens, enriched)) = ready else {
                continue;
            };

            // Post-evaluation enrichment may suppress every entry; if so, ack
            // the events and skip sink delivery.
            if enriched && result.is_empty() {
                for token in ack_tokens {
                    let _ = empty_ack_tx.send(token);
                }
                continue;
            }
            for r in &mut result {
                record_identity_digest(r);
            }
            if strip_retained_for_enrichment {
                for r in &mut result {
                    strip_auto_retained_event(r);
                }
            }

            let mut delivery = DeliveryContext::new();
            let mut finding_uids: Option<Vec<String>> =
                link_findings.then(|| (0..result.len()).map(|i| delivery.finding_uid(i)).collect());

            // Risk layer: annotate each in-scope firing with a risk
            // score and risk objects, then (opt-in) emit a compact risk
            // event per (detection, risk object) pair. Runs before the
            // alert pipeline so risk accrues on every firing, before
            // dedup, silencing, or inhibition can fold or drop it.
            let risk_snapshot = risk_swap_for_sink.load_full();
            if let Some(risk_layer) = risk_snapshot.as_ref() {
                let now = chrono::Utc::now().timestamp();
                let out = {
                    let mut st = risk_state_for_sink
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    risk_layer.process_with_finding_uids(
                        result,
                        finding_uids.as_deref().unwrap_or_default(),
                        &mut st,
                        now,
                        risk_metrics.as_ref(),
                    )
                };
                result = out.kept;
                if !out.risk_events.is_empty() {
                    let subject = risk_layer.risk_event_nats_subject().map(|s| s.to_string());
                    for event in out.risk_events {
                        let Ok(json) = serde_json::to_string(&event) else {
                            tracing::warn!("Failed to serialize risk event");
                            continue;
                        };
                        let typed =
                            serde_json::from_value::<rsigma_runtime::RiskEvent>(event.clone());
                        if typed.is_err() && !ocsf_options.is_empty() {
                            tracing::warn!("risk event JSON is not a risk event");
                        }
                        let ocsf = if typed.is_ok() {
                            ocsf_options.as_slice()
                        } else {
                            &[]
                        };
                        let env = with_ocsf_lines(
                            FormattedIncidentEnvelope::new(
                                IncidentEnvelope::new(json, subject.clone())
                                    .with_tenant(tenant_from_json(&event)),
                            ),
                            ocsf,
                            "risk event",
                            |opts| {
                                Ok(rsigma_runtime::ocsf::risk_event_finding_opts(
                                    typed.as_ref().expect("risk event"),
                                    opts,
                                ))
                            },
                        );
                        dispatcher.dispatch_formatted_incident(env).await;
                    }
                }
                if !out.incidents.is_empty() {
                    let subject = risk_layer.incident_nats_subject().map(|s| s.to_string());
                    for (incident, links) in out.incidents.into_iter().zip(out.finding_links) {
                        match serde_json::to_string(&incident) {
                            Ok(json) => {
                                let env = with_ocsf_lines(
                                    FormattedIncidentEnvelope::new(
                                        IncidentEnvelope::new(json, subject.clone())
                                            .with_tenant(incident.tenant_id.clone()),
                                    ),
                                    &ocsf_options,
                                    "risk incident",
                                    |opts| {
                                        rsigma_runtime::ocsf::risk_incident_finding_in_class(
                                            &incident, &links, opts,
                                        )
                                    },
                                );
                                dispatcher.dispatch_formatted_incident(env).await;
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "Failed to serialize risk incident");
                            }
                        }
                    }
                }
            }

            // Alert pipeline: dedup folds duplicates and grouping
            // assigns survivors to incidents (annotating `incident_id`).
            // If the whole batch folds away, ack and skip dispatch,
            // mirroring the enrichment empty-result path. The incident
            // store is locked only for the synchronous process call.
            let alert_snapshot = alert_pipeline_swap_for_sink.load_full();
            if let Some(alert_pipeline) = alert_snapshot.as_ref() {
                let now = chrono::Utc::now().timestamp();
                let (kept, resolved) = {
                    let mut st = alert_state_for_sink
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    // A reload trims the stores and swaps the pipeline
                    // under this lock; re-read it so this batch cannot
                    // refill them under the retired pipeline's caps.
                    let current = alert_pipeline_swap_for_sink.load_full();
                    let alert_pipeline = current.as_ref().as_ref().unwrap_or(alert_pipeline);
                    let mut ring = capture_ring_for_sink
                        .as_ref()
                        .map(|ring| ring.lock().unwrap_or_else(|e| e.into_inner()));
                    let mut capture_sink = ring.as_mut().map(|ring| CaptureRingSink {
                        ring,
                        metrics: capture_metrics.as_ref(),
                    });
                    let capture = capture_sink
                        .as_mut()
                        .map(|sink| sink as &mut dyn rsigma_runtime::CaptureSink);
                    let mut kept = match finding_uids.take() {
                        Some(uids) => {
                            let (kept, kept_uids) = alert_pipeline.process_with_finding_uids(
                                result,
                                uids,
                                &mut st,
                                now,
                                alert_pipeline_metrics.as_ref(),
                                capture,
                            );
                            finding_uids = Some(kept_uids);
                            kept
                        }
                        None => alert_pipeline.process_with_capture(
                            result,
                            &mut st,
                            now,
                            alert_pipeline_metrics.as_ref(),
                            capture,
                        ),
                    };
                    if ring.is_some() && !operator_include_event {
                        for result in &mut kept {
                            strip_auto_retained_event(result);
                        }
                    }
                    (kept, st.take_resolved())
                };
                for line in &resolved.dedup_lines {
                    let json = match serde_json::to_string(line) {
                        Ok(json) => json,
                        Err(e) => {
                            tracing::warn!(error = %e, "Failed to serialize dedup summary");
                            continue;
                        }
                    };
                    let env = with_ocsf_lines(
                        FormattedIncidentEnvelope::new(
                            IncidentEnvelope::new(json, None).with_tenant(tenant_from_json(line)),
                        ),
                        &ocsf_options,
                        "dedup summary",
                        |opts| Ok(rsigma_runtime::ocsf::dedup_summary_finding_opts(line, opts)),
                    );
                    dispatcher.dispatch_formatted_incident(env).await;
                }
                let subject = alert_pipeline
                    .incident_nats_subject()
                    .map(|s| s.to_string());
                for (incident, links) in resolved.incidents.into_iter().zip(resolved.finding_links)
                {
                    match serde_json::to_string(&incident) {
                        Ok(json) => {
                            let env = with_ocsf_lines(
                                FormattedIncidentEnvelope::new(
                                    IncidentEnvelope::new(json, subject.clone())
                                        .with_tenant(incident.tenant_id.clone()),
                                ),
                                &ocsf_options,
                                "incident",
                                |opts| {
                                    rsigma_runtime::ocsf::incident_finding_in_class(
                                        &incident, &links, opts,
                                    )
                                },
                            );
                            dispatcher.dispatch_formatted_incident(env).await;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "Failed to serialize incident");
                        }
                    }
                }
                if kept.is_empty() {
                    for token in ack_tokens {
                        let _ = empty_ack_tx.send(token);
                    }
                    continue;
                }
                result = kept;
            }

            // Live detection tail: fan the post-enrichment result out to
            // any active tail sessions before dispatch. Lossy and
            // non-blocking, so it can never stall the sink task or the
            // ack-join.
            if let Some(tail) = &tail_for_sink {
                tail.capture(&result);
            }

            if let Some(uids) = finding_uids {
                delivery.set_finding_uids(uids);
            }
            dispatcher
                .dispatch_with_context(result, ack_tokens, delivery)
                .await;
        }
        dispatcher.shutdown().await;
    });

    // DLQ writer task: writes DLQ entries to the configured DLQ sink. Without
    // one, only delivery failures arrive here (parse errors are not routed),
    // and they are dropped with a rate-limited warning.
    let undelivered = Arc::new(AtomicU64::new(0));
    let dlq_metrics = metrics.clone();
    let undelivered_for_dlq = undelivered.clone();
    let dlq_handle = tokio::spawn(async move {
        tracing::debug!("DLQ task started");
        let mut dlq_sink = dlq_sink;
        let mut dropped = DroppedFailureLog::default();
        while let Some(entry) = dlq_rx.recv().await {
            dlq_metrics.dlq_events.inc();
            if let Some(ref mut sink) = dlq_sink {
                let json = serde_json::to_string(&entry).unwrap_or_default();
                if let Err(e) = sink.send_raw(&json).await {
                    dlq_metrics.dlq_write_failures.inc();
                    undelivered_for_dlq.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %e, "Failed to write to DLQ sink, entry dropped");
                }
            } else {
                undelivered_for_dlq.fetch_add(1, Ordering::Relaxed);
                dropped.record(&entry.error, Instant::now());
            }
        }
        dropped.flush();
        tracing::debug!("DLQ task finished");
    });

    // Ack task: resolves ack tokens after the sink confirms delivery.
    // For NATS tokens, extracts the stream sequence before acking to maintain
    // the high-water mark used by the state saver.
    #[cfg(feature = "daemon-nats")]
    let (ack_hw_seq, ack_hw_ts) = (high_water_seq.clone(), high_water_ts.clone());
    // One stream per tenant: keep each stream's position as well.
    #[cfg(feature = "daemon-nats")]
    let ack_stream_positions = (!config.nats_tenants.is_empty()).then(|| stream_positions.clone());
    let ack_handle = tokio::spawn(async move {
        while let Some(token) = ack_rx.recv().await {
            #[cfg(feature = "daemon-nats")]
            if let Some((stream, seq, ts)) = token.nats_stream_source() {
                // Like the high-water mark, moved only after the event was
                // evaluated, and read before the snapshots are taken.
                if let Some(positions) = &ack_stream_positions {
                    advance_stream_position(positions, stream, seq, ts);
                }
                // Release pairs with the saver's acquire load of the sequence,
                // so a saver that sees this position also sees the evaluation
                // that preceded the ack.
                ack_hw_ts.fetch_max(ts, Ordering::Relaxed);
                ack_hw_seq.fetch_max(seq, Ordering::Release);
            }
            token.ack().await;
        }
    });

    let drain_duration = std::time::Duration::from_secs(config.drain_timeout);

    // Build the unified axum router: with `daemon-otlp`, the OTLP/gRPC
    // service is folded into the same axum::Router via Tonic's
    // `Routes::into_axum_router`. The serve loop handles HTTP/1 and HTTP/2
    // (including h2c for plaintext gRPC) via hyper-util's auto::Builder.
    #[cfg(feature = "daemon-otlp")]
    let mut unified_app: axum::Router = otlp_routes.into_axum_router();
    #[cfg(not(feature = "daemon-otlp"))]
    let mut unified_app: axum::Router = app;

    if let Some(guard) = config.api_listener.host_guard.clone() {
        unified_app = unified_app.layer(axum::middleware::from_fn_with_state(
            Arc::new(guard),
            super::host_guard::check_host,
        ));
    }
    let limits = config.api_listener.limits;
    let mut serve_handle =
        match bound {
            // Without an API the serve task only waits for the shutdown signal.
            None => tokio::spawn(shutdown_fut),
            Some(BoundListener::Tcp(listener)) => {
                #[cfg(feature = "daemon-tls")]
                {
                    if let Some(state) = tls_state {
                        let tls_listener = super::tls::RustlsListener::new(
                            listener,
                            state.config.clone(),
                            super::tls::TlsListenerMetrics {
                                active_connections: metrics.tls_active_connections.clone(),
                                handshake_failures: metrics.tls_handshake_failures_total.clone(),
                                handshakes: metrics.tls_handshakes_total.clone(),
                            },
                            config.api_listener.tls_handshake_timeout,
                        )
                        .map_err(|e| {
                            tracing::error!(error = %e, "Failed to start the TLS listener");
                            DaemonExit::logged(
                                crate::exit_code::CONFIG_ERROR,
                                format!("Failed to start the TLS listener: {e}"),
                            )
                        })?;
                        tokio::spawn(rsigma_runtime::http_server::serve(
                            tls_listener,
                            unified_app,
                            limits,
                            shutdown_fut,
                        ))
                    } else {
                        tokio::spawn(rsigma_runtime::http_server::serve(
                            listener,
                            unified_app,
                            limits,
                            shutdown_fut,
                        ))
                    }
                }
                #[cfg(not(feature = "daemon-tls"))]
                {
                    tokio::spawn(rsigma_runtime::http_server::serve(
                        listener,
                        unified_app,
                        limits,
                        shutdown_fut,
                    ))
                }
            }
            // A unix:// listener never terminates TLS (rejected at config time), so
            // it always serves plaintext over the socket.
            #[cfg(unix)]
            Some(BoundListener::Unix(listener)) => tokio::spawn(
                rsigma_runtime::http_server::serve(listener, unified_app, limits, shutdown_fut),
            ),
        };

    engine_abort.disarm();
    if let Some(ready) = config.ready.take() {
        let _ = ready.send(DaemonReady {
            reload: reload_tx.clone(),
            api_addr: actual_addr.as_deref().and_then(|addr| addr.parse().ok()),
        });
    }

    let mut task_failed = false;
    let mut fatal: Option<DaemonExit> = None;
    let shutdown_triggered = tokio::select! {
        Some(exit) = fatal_rx.recv() => {
            fatal = Some(exit);
            true
        }
        served = &mut serve_handle => {
            if let Err(error) = served
                && error.is_panic()
            {
                tracing::error!("The API server task panicked");
                fatal = Some(DaemonExit::logged(
                    crate::exit_code::RUNTIME_ERROR,
                    "the API server task panicked",
                ));
            }
            true
        }
        failed = async {
            let engine = batch::task_failed("engine", engine_handle.await);
            let dispatch = batch::task_failed("dispatch", dispatch_handle.await);
            engine | dispatch
        } => {
            tracing::info!("Streaming pipeline complete");
            serve_handle.abort();
            task_failed |= failed;
            false
        }
    };

    if shutdown_triggered {
        tracing::info!("Shutdown signal received, draining pipeline...");
        shutdown_requested.store(true, Ordering::Relaxed);

        if let Some(h) = source_handle {
            h.abort();
            tracing::info!("Source task aborted");
        }

        // Tell the engine to stop pulling new events and drain what is already
        // buffered. The stdin reader cannot be cancelled mid-read, so without
        // this the engine would block on `event_rx.recv()` (keeping the
        // evaluate→dispatch handoff open) until the drain timeout elapses,
        // falsely warning that events were lost. The engine closes its
        // receiver on this signal, drains the buffered events, then exits,
        // which lets the dispatch/sink/ack tasks finish.
        #[cfg(feature = "daemon-otlp")]
        source_done_notify.notify_one();

        let drain = async {
            let mut failed = batch::task_failed("sink", sink_handle.await);
            tracing::debug!("Sink task finished");
            failed |= batch::task_failed("dlq_bridge", df_handle.await);
            tracing::debug!("DLQ bridge finished");
            failed |= batch::task_failed("dlq", dlq_handle.await);
            tracing::debug!("DLQ task finished");
            failed |= batch::task_failed("ack", ack_handle.await);
            tracing::debug!("Ack task finished");
            failed
        };
        match tokio::time::timeout(drain_duration, drain).await {
            Ok(failed) => task_failed |= failed,
            Err(_) => tracing::warn!(
                timeout_secs = config.drain_timeout,
                "Drain timeout exceeded, some events may be lost"
            ),
        }
    } else {
        task_failed |= batch::task_failed("sink", sink_handle.await);
        tracing::debug!("Sink task finished");
        task_failed |= batch::task_failed("dlq_bridge", df_handle.await);
        tracing::debug!("DLQ bridge finished");
        task_failed |= batch::task_failed("dlq", dlq_handle.await);
        tracing::debug!("DLQ task finished");
        task_failed |= batch::task_failed("ack", ack_handle.await);
        tracing::debug!("Ack task finished");
    }

    if let Some(audit) = audit_for_save.as_ref() {
        audit.finish().await;
    }

    // Save state on shutdown. After a drain timeout the ack task may still be
    // advancing the position; `capture` reads it before exporting, so the
    // saved position never runs ahead of the snapshots.
    let state_save_failed = match &state_store {
        Some(store) => {
            let cut = state_sources.capture();
            if let Ok(json) = serde_json::to_string(&processor.stalls()) {
                let _ = store.save_input_stalls(&json).await;
            }
            match store.save_all(&cut).await {
                Ok(_) => {
                    match cut.position {
                        Some(pos) => tracing::info!(
                            source_sequence = pos.sequence,
                            "State saved to database on shutdown"
                        ),
                        None => tracing::info!("State saved to database on shutdown"),
                    }
                    false
                }
                Err(e) => {
                    tracing::error!(error = %e, "Failed to save state on shutdown");
                    true
                }
            }
        }
        None => false,
    };

    if let Some(exit) = fatal.or_else(|| fatal_rx.try_recv().ok()) {
        return Err(exit);
    }
    drop(fatal_tx);

    let input_read_error = stdin_status.as_ref().is_some_and(StdinReadStatus::failed);
    if !batch {
        if input_read_error {
            return Err(DaemonExit::logged(
                crate::exit_code::RUNTIME_ERROR,
                "the input read failed",
            ));
        }
        return Ok(());
    }

    let failures = batch::BatchFailures {
        interrupted: shutdown_triggered,
        input_read_error,
        undelivered: undelivered.load(Ordering::Relaxed),
        state_save_failed,
        task_failed,
    };
    if !failures.is_clean() {
        tracing::error!(
            interrupted = failures.interrupted,
            input_read_error = failures.input_read_error,
            undelivered = failures.undelivered,
            state_save_failed = failures.state_save_failed,
            task_failed = failures.task_failed,
            "Batch run did not complete cleanly"
        );
    }
    let code = failures.exit_code();
    if code == crate::exit_code::SUCCESS {
        Ok(())
    } else {
        Err(DaemonExit::logged(
            code,
            "batch run did not complete cleanly",
        ))
    }
}

/// The live state the periodic and shutdown savers persist.
#[derive(Clone)]
struct StateSources {
    processor: Arc<LogProcessor>,
    high_water_seq: Arc<AtomicU64>,
    high_water_ts: Arc<AtomicI64>,
    stream_positions: StreamPositions,
    alert_pipeline: Arc<ArcSwap<Option<Arc<AlertPipeline>>>>,
    alert_state: Arc<std::sync::RwLock<AlertPipelineState>>,
    risk_layer: Arc<ArcSwap<Option<Arc<RiskLayer>>>>,
    risk_state: Arc<std::sync::RwLock<RiskState>>,
    dispositions: Option<super::dispositions::DispositionState>,
}

impl StateSources {
    /// Capture one cut of every persisted state, for
    /// [`SqliteStateStore::save_all`].
    fn capture(&self) -> StateCut {
        capture_cut(
            || {
                let positions = self
                    .stream_positions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                (
                    source_position_from_atomics(&self.high_water_seq, &self.high_water_ts),
                    positions.clone(),
                )
            },
            || StateCut {
                correlation: self.processor.export_state(),
                position: None,
                stream_positions: BTreeMap::new(),
                alert_pipeline: self.alert_pipeline.load_full().as_ref().as_ref().map(|p| {
                    let st = self.alert_state.read().unwrap_or_else(|e| e.into_inner());
                    p.snapshot(&st)
                }),
                risk: self.risk_layer.load_full().as_ref().as_ref().map(|layer| {
                    let st = self.risk_state.read().unwrap_or_else(|e| e.into_inner());
                    layer.snapshot(&st)
                }),
                dispositions: self.dispositions.as_ref().and_then(|d| d.snapshot()),
            },
        )
    }
}

/// Aborts a spawned task when dropped, unless disarmed first.
struct AbortOnDrop(Option<tokio::task::AbortHandle>);

impl AbortOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Watch a spawned task and report a panic in it on `fatal`, so the daemon
/// stops and returns the failure. Aborting the returned handle aborts the
/// task.
pub(crate) fn watch_task(
    label: &'static str,
    handle: tokio::task::JoinHandle<()>,
    fatal: mpsc::Sender<DaemonExit>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _abort = AbortOnDrop(Some(handle.abort_handle()));
        let Err(error) = handle.await else {
            return;
        };
        if !error.is_panic() {
            return;
        }
        let payload = error.into_panic();
        let reason = payload
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned());
        let message = match reason {
            Some(reason) => format!("the {label} task panicked: {reason}"),
            None => format!("the {label} task panicked"),
        };
        tracing::error!("{message}");
        let _ = fatal
            .send(DaemonExit::logged(crate::exit_code::RUNTIME_ERROR, message))
            .await;
    })
}

fn spawn_input_source<S: rsigma_runtime::EventSource>(
    source: S,
    tenant: Option<rsigma_eval::TenantId>,
    event_tx: mpsc::Sender<RawEvent>,
    hook: Option<Arc<dyn MetricsHook>>,
) -> tokio::task::JoinHandle<()> {
    match tenant {
        Some(tenant) => spawn_source(
            rsigma_runtime::WithTenant::new(source, tenant),
            event_tx,
            hook,
        ),
        None => spawn_source(source, event_tx, hook),
    }
}

/// Read the source position, then take the snapshots. Every event acked up to
/// the position was evaluated before its ack, so snapshots taken afterwards
/// cover at least that much; reading the position last could let it run
/// ahead of them, and a replay from it would skip those events' state. The
/// snapshots are synchronous, so they are taken back to back with no `.await`
/// in between.
fn capture_cut(
    position: impl FnOnce() -> (Option<SourcePosition>, BTreeMap<String, SourcePosition>),
    snapshots: impl FnOnce() -> StateCut,
) -> StateCut {
    let (position, stream_positions) = position();
    StateCut {
        position,
        stream_positions,
        ..snapshots()
    }
}

/// The acked position in each stream the daemon reads, by stream name.
type StreamPositions = Arc<std::sync::Mutex<BTreeMap<String, SourcePosition>>>;

/// Move `stream`'s position forward to an acked message.
#[cfg(feature = "daemon-nats")]
fn advance_stream_position(
    positions: &std::sync::Mutex<BTreeMap<String, SourcePosition>>,
    stream: &str,
    sequence: u64,
    timestamp: i64,
) {
    let mut positions = positions.lock().unwrap_or_else(|e| e.into_inner());
    match positions.get_mut(stream) {
        Some(position) => {
            position.sequence = position.sequence.max(sequence);
            position.timestamp = position.timestamp.max(timestamp);
        }
        None => {
            positions.insert(
                stream.to_string(),
                SourcePosition {
                    sequence,
                    timestamp,
                },
            );
        }
    }
}

/// Wait for either SIGINT (Ctrl+C) or SIGTERM, then log and return.
///
/// The signal streams are created by the caller (before the API listener is
/// announced) and moved in here, so the OS handlers are installed eagerly and
/// a signal that races daemon startup is caught rather than killing the
/// process under the default disposition.
#[cfg(unix)]
async fn shutdown_signal(
    mut sigint: tokio::signal::unix::Signal,
    mut sigterm: tokio::signal::unix::Signal,
) {
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
    tracing::info!("Shutdown signal received");
}

/// Wait for Ctrl+C, then log and return (non-Unix platforms).
#[cfg(not(unix))]
async fn shutdown_signal() {
    tokio::signal::ctrl_c().await.ok();
    tracing::info!("Shutdown signal received");
}

/// Extract a tenant id from a serialized result or incident.
fn tenant_from_json(value: &serde_json::Value) -> Option<TenantId> {
    value
        .get("tenant_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|raw| TenantId::new(raw).ok())
}

/// Attach one OCSF line per distinct sink option set to an incident-path
/// envelope. A serialization failure is logged and that option set is left
/// unset; delivery then rejects the incident instead of rebuilding it from
/// the native line.
fn with_ocsf_lines(
    mut env: FormattedIncidentEnvelope,
    ocsf_options: &[rsigma_runtime::ocsf::OcsfOptions],
    what: &str,
    build: impl Fn(
        rsigma_runtime::ocsf::OcsfOptions,
    ) -> Result<serde_json::Value, rsigma_runtime::ocsf::OcsfOptionsError>,
) -> FormattedIncidentEnvelope {
    for opts in ocsf_options {
        let opts = opts.clone();
        match build(opts.clone()) {
            Ok(finding) => match serde_json::to_string(&finding) {
                Ok(line) => env = env.with_ocsf_line(opts, line),
                Err(e) => tracing::warn!(error = %e, what, "Failed to serialize OCSF line"),
            },
            Err(e) => {
                tracing::warn!(error = %e, what, "OCSF options cannot build this finding")
            }
        }
    }
    env
}

/// Split an output spec into its base (scheme + target) and `key=value` query
/// parameters: `file:///p?on_full=drop`, `otlp://host:4317?compression=gzip`.
pub(super) fn split_query(spec: &str) -> (&str, Vec<(&str, &str)>) {
    match spec.split_once('?') {
        Some((base, query)) => {
            let params = query
                .split('&')
                // Preserve a bare key with an empty value so validators can
                // reject `?format` instead of silently defaulting it.
                .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
                .collect();
            (base, params)
        }
        None => (spec, Vec::new()),
    }
}

/// Which daemon channel a sink spec was declared for.
///
/// Only the findings channel carries serialized results, so only it accepts a
/// `format` parameter: the DLQ writes `DlqEntry` records and the audit sink
/// writes API audit records, neither of which is a finding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SinkRole {
    /// `--output` / `daemon.output.sinks`: detections, correlations, incidents.
    Findings,
    /// `--dlq` / `daemon.dlq`.
    Dlq,
    /// `daemon.audit.sink`.
    Audit,
}

impl SinkRole {
    /// The flag or config key that declared the spec, for error messages.
    fn label(self) -> &'static str {
        match self {
            SinkRole::Findings => "--output",
            SinkRole::Dlq => "--dlq",
            SinkRole::Audit => "audit.sink",
        }
    }
}

/// Resolved findings sink wire format and OCSF options.
struct ResolvedSinkFormat {
    format: SinkFormat,
    ocsf: rsigma_runtime::ocsf::OcsfOptions,
}

/// Resolve the wire format and OCSF options from query params, exiting on any
/// spec that cannot honor them.
///
/// `format` is accepted only on a findings sink: the DLQ and audit channels do
/// not carry findings at all. `ocsf_incident_class` is rejected on OTLP sinks,
/// which carry no incidents. Unlike the `on_full` warn-and-default path, an
/// unusable parameter is a startup config error, so a daemon never silently
/// emits a format the operator did not ask for.
fn resolve_sink_format(
    params: &[(&str, &str)],
    base: &str,
    role: SinkRole,
) -> Result<ResolvedSinkFormat, DaemonExit> {
    let format = format_from_params(params, base, role)?;
    if base.starts_with("otlp")
        && params
            .iter()
            .any(|(k, _)| *k == "ocsf_incident_class" || *k == "ocsf_assignee_group")
    {
        tracing::error!(
            spec = base,
            "ocsf_incident_class= and ocsf_assignee_group= are not supported on OTLP sinks"
        );
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            "ocsf_incident_class= and ocsf_assignee_group= are not supported on OTLP sinks",
        ));
    }
    let ocsf = ocsf_options_from_params(params, base, role, format)?;
    Ok(ResolvedSinkFormat { format, ocsf })
}

fn ocsf_options_from_params(
    params: &[(&str, &str)],
    base: &str,
    role: SinkRole,
    format: SinkFormat,
) -> Result<rsigma_runtime::ocsf::OcsfOptions, DaemonExit> {
    use rsigma_runtime::ocsf::{OcsfIncidentClass, OcsfOptions, OcsfVersion};
    let version: Option<OcsfVersion> = ocsf_param(params, "ocsf_version", base, role, format)?;
    let incident_class: Option<OcsfIncidentClass> =
        ocsf_param(params, "ocsf_incident_class", base, role, format)?;
    let version = version.unwrap_or_default();
    let class = incident_class.unwrap_or_default();
    let group = ocsf_raw_param(params, "ocsf_assignee_group", base, role, format)?;
    match class {
        OcsfIncidentClass::IncidentFinding => {
            let Some(group) = group else {
                tracing::error!(
                    spec = base,
                    "ocsf_incident_class=2005 requires ocsf_assignee_group=<name>"
                );
                return Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    "ocsf_incident_class=2005 requires ocsf_assignee_group=<name>",
                ));
            };
            match OcsfOptions::new(version).with_incident_finding(group) {
                Ok(opts) => Ok(opts),
                Err(_) => {
                    tracing::error!(spec = base, "ocsf_assignee_group= must not be empty");
                    Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        "ocsf_assignee_group= must not be empty",
                    ))
                }
            }
        }
        OcsfIncidentClass::DetectionFinding => {
            if group.is_some() {
                tracing::error!(
                    spec = base,
                    "ocsf_assignee_group= is only valid with ocsf_incident_class=2005"
                );
                return Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    "ocsf_assignee_group= is only valid with ocsf_incident_class=2005",
                ));
            }
            Ok(OcsfOptions::new(version))
        }
        _ => {
            tracing::error!(spec = base, "unsupported OCSF incident class");
            Err(DaemonExit::logged(
                crate::exit_code::CONFIG_ERROR,
                "unsupported OCSF incident class",
            ))
        }
    }
}

/// Parse one optional free-form OCSF sink parameter.
fn ocsf_raw_param<'a>(
    params: &'a [(&str, &str)],
    key: &str,
    base: &str,
    role: SinkRole,
    format: SinkFormat,
) -> Result<Option<&'a str>, DaemonExit> {
    let mut values = params
        .iter()
        .filter(|(k, _)| *k == key)
        .map(|(_, value)| *value);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        tracing::error!(spec = base, "{key}= may be specified only once");
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            format!("{key}= may be specified only once"),
        ));
    }
    if format != SinkFormat::Ocsf {
        tracing::error!(
            spec = base,
            channel = role.label(),
            "{key}= is only valid with format=ocsf"
        );
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            format!("{key}= is only valid with format=ocsf"),
        ));
    }
    Ok(Some(value))
}

/// Parse one optional OCSF sink parameter, exiting when it repeats, appears
/// without `format=ocsf`, or names a value outside its closed set.
fn ocsf_param<T: std::str::FromStr<Err = String>>(
    params: &[(&str, &str)],
    key: &str,
    base: &str,
    role: SinkRole,
    format: SinkFormat,
) -> Result<Option<T>, DaemonExit> {
    let mut values = params
        .iter()
        .filter(|(k, _)| *k == key)
        .map(|(_, value)| *value);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        tracing::error!(spec = base, "{key}= may be specified only once");
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            format!("{key}= may be specified only once"),
        ));
    }
    if format != SinkFormat::Ocsf {
        tracing::error!(
            spec = base,
            channel = role.label(),
            "{key}= is only valid with format=ocsf"
        );
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            format!("{key}= is only valid with format=ocsf"),
        ));
    }
    value.parse().map(Some).map_err(|e: String| {
        tracing::error!(spec = base, value, error = %e, "Invalid {key}");
        DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            format!("Invalid {key}: {e}"),
        )
    })
}

fn format_from_params(
    params: &[(&str, &str)],
    base: &str,
    role: SinkRole,
) -> Result<SinkFormat, DaemonExit> {
    let mut formats = params
        .iter()
        .filter(|(key, _)| *key == "format")
        .map(|(_, value)| *value);
    let Some(value) = formats.next() else {
        return Ok(SinkFormat::default());
    };
    if formats.next().is_some() {
        tracing::error!(spec = base, "format= may be specified only once");
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            "format= may be specified only once",
        ));
    }

    if role != SinkRole::Findings {
        tracing::error!(
            spec = base,
            channel = role.label(),
            "format= is only supported on findings sinks"
        );
        return Err(DaemonExit::logged(
            crate::exit_code::CONFIG_ERROR,
            "format= is only supported on findings sinks",
        ));
    }

    match value {
        "ndjson" => Ok(SinkFormat::Ndjson),
        "ocsf" => Ok(SinkFormat::Ocsf),
        other => {
            tracing::error!(
                value = other,
                "Unknown sink format (supported: ndjson, ocsf)"
            );
            Err(DaemonExit::logged(
                crate::exit_code::CONFIG_ERROR,
                format!("Unknown sink format '{other}' (supported: ndjson, ocsf)"),
            ))
        }
    }
}

/// Resolve the full-queue policy from query params. Defaults to `Block`
/// (at-least-once); `on_full=drop` opts into best-effort delivery.
fn on_full_from_params(params: &[(&str, &str)]) -> OnFull {
    match params
        .iter()
        .find(|(k, _)| *k == "on_full")
        .map(|(_, v)| *v)
    {
        Some("drop") => OnFull::Drop,
        Some("block") | None => OnFull::Block,
        Some(other) => {
            tracing::warn!(value = other, "Unknown on_full value, using block");
            OnFull::Block
        }
    }
}

/// Read OTLP client TLS material referenced by `ca`, `client_cert`,
/// `client_key`, and `tls_domain` query parameters on an `otlps`/`otlphttps`
/// sink URL. A read failure is a fatal config error.
#[cfg(feature = "daemon-otlp")]
fn build_otlp_tls(params: &[(&str, &str)]) -> Result<rsigma_runtime::OtlpClientTls, DaemonExit> {
    let read_pem = |key: &str| -> Result<Option<Vec<u8>>, DaemonExit> {
        let Some(path) = params
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, path)| *path)
        else {
            return Ok(None);
        };
        std::fs::read(path).map(Some).map_err(|e| {
            tracing::error!(key, path, error = %e, "Failed to read OTLP TLS material");
            DaemonExit::logged(
                crate::exit_code::CONFIG_ERROR,
                format!("Failed to read OTLP TLS material '{path}': {e}"),
            )
        })
    };
    Ok(rsigma_runtime::OtlpClientTls {
        ca_pem: read_pem("ca")?,
        client_cert_pem: read_pem("client_cert")?,
        client_key_pem: read_pem("client_key")?,
        domain: params
            .iter()
            .find(|(k, _)| *k == "tls_domain")
            .map(|(_, v)| v.to_string()),
    })
}

/// Parse the per-attempt export deadline from a `timeout` query parameter on
/// an OTLP sink URL (`otlp://host:4317?timeout=5s`). `None` means the sink
/// default. Zero, unparsable, and repeated values are rejected.
#[cfg(feature = "daemon-otlp")]
fn otlp_timeout_from_params(
    params: &[(&str, &str)],
) -> Result<Option<std::time::Duration>, String> {
    let mut values = params
        .iter()
        .filter(|(k, _)| *k == "timeout")
        .map(|(_, v)| *v);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("timeout= may be specified only once".to_string());
    }
    let timeout = humantime::parse_duration(value)
        .map_err(|e| format!("invalid OTLP sink timeout '{value}': {e}"))?;
    if timeout.is_zero() {
        return Err("OTLP sink timeout must be greater than zero".to_string());
    }
    Ok(Some(timeout))
}

/// Build a single Sink from an output spec string, plus its full-queue policy.
/// Parse the `tenant=` query parameter on a sink spec.
fn tenant_filter_from_params(params: &[(&str, &str)]) -> Result<Option<TenantId>, DaemonExit> {
    let Some(value) = params
        .iter()
        .find(|(key, _)| *key == "tenant")
        .map(|(_, value)| *value)
    else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(DaemonExit::new(
            crate::exit_code::CONFIG_ERROR,
            "error: sink 'tenant=' needs a tenant id",
        ));
    }
    match TenantId::new(value) {
        Ok(tenant) => Ok(Some(tenant)),
        Err(error) => Err(DaemonExit::new(
            crate::exit_code::CONFIG_ERROR,
            format!("error: sink tenant=: {error}"),
        )),
    }
}

/// Check where a sink spec may route per tenant. Only findings sinks carry a
/// result tenant, `{tenant}` is understood only in a file path or a NATS
/// subject (once), and `max_open=` only applies to a `{tenant}` file path.
fn check_tenant_routing(base: &str, params: &[(&str, &str)], role: SinkRole) -> Result<(), String> {
    let templated = base.contains("{tenant}");
    let has_param = |name: &str| params.iter().any(|(key, _)| *key == name);
    if role != SinkRole::Findings && (templated || has_param("tenant") || has_param("max_open")) {
        return Err(format!(
            "{} sink '{base}' cannot use '{{tenant}}', 'tenant=', or 'max_open='; only findings sinks route per tenant",
            role.label()
        ));
    }
    if templated {
        if !(base.starts_with("file://") || base.starts_with("nats://")) {
            return Err(format!(
                "sink '{base}' uses '{{tenant}}', which only file paths and NATS subjects support"
            ));
        }
        if base.matches("{tenant}").count() > 1 {
            return Err(format!("sink '{base}' may use '{{tenant}}' only once"));
        }
    }
    if has_param("max_open") && !(templated && base.starts_with("file://")) {
        return Err(format!(
            "sink '{base}' sets 'max_open=', which only applies to a file path with '{{tenant}}'"
        ));
    }
    Ok(())
}

/// Split a file path around a whole-component `{tenant}` token.
fn tenant_file_template(path: &str) -> Result<Option<(String, String)>, DaemonExit> {
    let Some(start) = path.find("{tenant}") else {
        return Ok(None);
    };
    let end = start + "{tenant}".len();
    let before_ok = start == 0 || path.as_bytes().get(start - 1) == Some(&b'/');
    let after_ok = end == path.len() || path.as_bytes().get(end) == Some(&b'/');
    if !before_ok || !after_ok {
        return Err(DaemonExit::new(
            crate::exit_code::CONFIG_ERROR,
            format!(
                "error: file sink path '{path}' must use '{{tenant}}' as a whole path component"
            ),
        ));
    }
    Ok(Some((path[..start].to_string(), path[end..].to_string())))
}

/// Parse `?max_open=` for a per-tenant file sink (default 64).
fn max_open_from_params(params: &[(&str, &str)]) -> Result<usize, DaemonExit> {
    match params
        .iter()
        .find(|(key, _)| *key == "max_open")
        .map(|(_, value)| *value)
    {
        None => Ok(64),
        Some(value) => match value.parse::<usize>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(DaemonExit::new(
                crate::exit_code::CONFIG_ERROR,
                "error: sink 'max_open=' must be a positive integer",
            )),
        },
    }
}

async fn build_sink(
    spec: &str,
    pretty: bool,
    role: SinkRole,
    #[cfg_attr(not(feature = "daemon-nats"), allow(unused))] config: &DaemonConfig,
) -> Result<(Sink, OnFull), DaemonExit> {
    let (base, params) = split_query(spec);
    if let Err(message) = check_tenant_routing(base, &params, role) {
        return Err(DaemonExit::new(
            crate::exit_code::CONFIG_ERROR,
            format!("error: {message}"),
        ));
    }
    let on_full = on_full_from_params(&params);
    let resolved = resolve_sink_format(&params, base, role)?;
    let format = resolved.format;
    let ocsf = resolved.ocsf;
    let tenant_filter = tenant_filter_from_params(&params)?;

    if base == "embedded://" {
        let sender = config
            .embedded
            .as_ref()
            .and_then(|channels| channels.output.clone())
            .ok_or_else(|| {
                DaemonExit::new(
                    crate::exit_code::CONFIG_ERROR,
                    "--output embedded:// is only available to embedded daemons",
                )
            })?;
        return Ok((
            Sink::Embedded(
                rsigma_runtime::EmbeddedSink::new(sender, format, pretty)
                    .with_ocsf_options(ocsf)
                    .with_tenant_filter(tenant_filter),
            ),
            on_full,
        ));
    }

    if base == "stdout" || base == "stdout://" {
        return Ok((
            Sink::Stdout(
                StdoutSink::new(pretty)
                    .with_format(format)
                    .with_ocsf_options(ocsf)
                    .with_tenant_filter(tenant_filter),
            ),
            on_full,
        ));
    }

    if let Some(path) = base.strip_prefix("file://") {
        if let Some((before, after)) = tenant_file_template(path)? {
            let max_open = max_open_from_params(&params)?;
            return match FileSink::open_template(before, after, max_open) {
                Ok(file_sink) => {
                    tracing::info!(path = %path, max_open, "Per-tenant file sink opened");
                    Ok((
                        Sink::File(
                            file_sink
                                .with_format(format)
                                .with_ocsf_options(ocsf)
                                .with_tenant_filter(tenant_filter),
                        ),
                        on_full,
                    ))
                }
                Err(e) => {
                    tracing::error!(path, error = %e, "Failed to build per-tenant file sink");
                    Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to build per-tenant file sink: {e}"),
                    ))
                }
            };
        }
        let path = std::path::Path::new(path);
        return match FileSink::open(path) {
            Ok(file_sink) => {
                tracing::info!(path = %path.display(), "File sink opened");
                Ok((
                    Sink::File(
                        file_sink
                            .with_format(format)
                            .with_ocsf_options(ocsf)
                            .with_tenant_filter(tenant_filter),
                    ),
                    on_full,
                ))
            }
            Err(e) => {
                tracing::error!(path = %path.display(), error = %e, "Failed to open file sink");
                Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to open file sink: {e}"),
                ))
            }
        };
    }

    #[cfg(feature = "daemon-nats")]
    if base.starts_with("nats://") {
        let (url, subject) = parse_nats_url(base);
        let mut nats_cfg = config.nats_config.clone();
        nats_cfg.url = url.clone();
        return match rsigma_runtime::NatsSink::connect(&nats_cfg, &subject).await {
            Ok(nats_sink) => {
                tracing::info!(
                    url = %rsigma_runtime::egress::display_url(&url),
                    subject = subject,
                    "NATS sink started"
                );
                Ok((
                    Sink::Nats(Box::new(
                        nats_sink
                            .with_format(format)
                            .with_ocsf_options(ocsf)
                            .with_tenant_filter(tenant_filter),
                    )),
                    on_full,
                ))
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    url = %rsigma_runtime::egress::display_url(&url),
                    "Failed to connect NATS sink"
                );
                Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to connect NATS sink: {e}"),
                ))
            }
        };
    }

    #[cfg(feature = "daemon-otlp")]
    {
        use rsigma_runtime::OtlpProtocol;
        // `otlps`/`otlphttps` select TLS; the plaintext forms do not. Order so
        // the longer TLS prefixes win (they are not prefixes of each other, so
        // this is just for clarity).
        let otlp = base
            .strip_prefix("otlphttps://")
            .map(|e| (OtlpProtocol::Http, e, true))
            .or_else(|| {
                base.strip_prefix("otlphttp://")
                    .map(|e| (OtlpProtocol::Http, e, false))
            })
            .or_else(|| {
                base.strip_prefix("otlps://")
                    .map(|e| (OtlpProtocol::Grpc, e, true))
            })
            .or_else(|| {
                base.strip_prefix("otlp://")
                    .map(|e| (OtlpProtocol::Grpc, e, false))
            });
        if let Some((protocol, endpoint, tls_enabled)) = otlp {
            let gzip = params
                .iter()
                .any(|(k, v)| *k == "compression" && *v == "gzip");
            let tls = if tls_enabled {
                Some(build_otlp_tls(&params)?)
            } else {
                None
            };
            let timeout = otlp_timeout_from_params(&params).map_err(|e| {
                tracing::error!(spec = base, error = %e, "Invalid OTLP sink timeout");
                DaemonExit::logged(crate::exit_code::CONFIG_ERROR, e)
            })?;
            return match rsigma_runtime::OtlpSink::new(protocol, endpoint, gzip, tls) {
                Ok(sink) => {
                    let sink = sink
                        .with_format(format)
                        .with_ocsf_options(ocsf)
                        .with_tenant_filter(tenant_filter);
                    let sink = match timeout {
                        Some(t) => sink.with_timeout(t),
                        None => sink,
                    };
                    tracing::info!(
                        endpoint,
                        ?protocol,
                        gzip,
                        tls = tls_enabled,
                        timeout = %humantime::format_duration(sink.timeout()),
                        format = format.as_str(),
                        "OTLP sink started"
                    );
                    Ok((Sink::Otlp(Box::new(sink)), on_full))
                }
                Err(e) => {
                    tracing::error!(endpoint, error = %e, "Failed to build OTLP sink");
                    Err(DaemonExit::logged(
                        crate::exit_code::CONFIG_ERROR,
                        format!("Failed to build OTLP sink: {e}"),
                    ))
                }
            };
        }
    }

    #[cfg(unix)]
    if let Some(path) = base.strip_prefix("unix://") {
        return match rsigma_runtime::UnixSocketSink::connect(std::path::Path::new(path)).await {
            Ok(unix_sink) => {
                tracing::info!(path, "Unix socket sink started");
                Ok((
                    Sink::Unix(Box::new(
                        unix_sink
                            .with_format(format)
                            .with_ocsf_options(ocsf)
                            .with_tenant_filter(tenant_filter),
                    )),
                    on_full,
                ))
            }
            Err(e) => {
                tracing::error!(path, error = %e, "Failed to connect unix socket sink");
                Err(DaemonExit::logged(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Failed to connect unix socket sink: {e}"),
                ))
            }
        };
    }

    tracing::error!(
        output = base,
        "Unsupported output sink (supported: stdout, file://<path>, nats://, otlp://, otlphttp://, unix://)"
    );
    Err(DaemonExit::logged(
        crate::exit_code::CONFIG_ERROR,
        format!(
            "Unsupported output sink '{base}' (supported: stdout, file://<path>, nats://, otlp://, otlphttp://, unix://)"
        ),
    ))
}

/// The connection the source control subject listens on: the server of a
/// `nats://` event input, with the daemon's NATS authentication and TLS
/// settings. `None` when the input is not NATS.
#[cfg(feature = "daemon-nats")]
fn control_connect_config(
    input: &str,
    base: &rsigma_runtime::NatsConnectConfig,
) -> Option<rsigma_runtime::NatsConnectConfig> {
    input
        .starts_with("nats://")
        .then(|| rsigma_runtime::NatsConnectConfig {
            url: parse_nats_url(input).0,
            ..base.clone()
        })
}

/// Parse a nats:// URL into (server_url, subject).
///
/// Input: "nats://host:port/subject.path.>"
/// Output: ("nats://host:port", "subject.path.>")
#[cfg(feature = "daemon-nats")]
fn parse_nats_url(url: &str) -> (String, String) {
    let without_scheme = url.strip_prefix("nats://").unwrap_or(url);
    match without_scheme.find('/') {
        Some(pos) => {
            let server = format!("nats://{}", &without_scheme[..pos]);
            let subject = without_scheme[pos + 1..].to_string();
            (server, subject)
        }
        None => (format!("nats://{without_scheme}"), ">".to_string()),
    }
}

/// Every tenant the operator configured: in a token binding, a source
/// binding, or a ruleset binding.
fn configured_tenants(config: &DaemonConfig) -> std::collections::HashSet<rsigma_eval::TenantId> {
    let tokens = config.api_auth.iter().flat_map(|auth| auth.tenants());
    let sources = config
        .input_tenant
        .iter()
        .chain(config.nats_tenants.iter().map(|binding| &binding.tenant));
    let rulesets = config.rulesets.iter().flat_map(|binding| &binding.tenants);
    tokens.chain(sources).chain(rulesets).cloned().collect()
}

// ---------------------------------------------------------------------------
// State restore decision
// ---------------------------------------------------------------------------

/// The replay policy of one tenant's stream: its own
/// `--tenant-replay-from-sequence`, or else the daemon's.
#[cfg(feature = "daemon-nats")]
fn binding_replay_policy(
    binding: &super::tenancy::NatsTenantBinding,
    replay_policy: &rsigma_runtime::ReplayPolicy,
) -> rsigma_runtime::ReplayPolicy {
    match binding.replay_from_sequence {
        Some(sequence) => rsigma_runtime::ReplayPolicy::FromSequence(sequence),
        None => replay_policy.clone(),
    }
}

/// With one stream per tenant, decide each tenant's restore against its own
/// stream's stored position and its own replay start. Returns the tenants
/// whose correlation state is not restored.
#[cfg(feature = "daemon-nats")]
fn tenants_not_restored(
    mode: StateRestoreMode,
    bindings: &[super::tenancy::NatsTenantBinding],
    stored: &BTreeMap<String, SourcePosition>,
    replay_policy: &rsigma_runtime::ReplayPolicy,
) -> Vec<TenantId> {
    bindings
        .iter()
        .filter(|binding| {
            let stream = rsigma_runtime::nats_stream_name(&binding.subject);
            let policy = binding_replay_policy(binding, replay_policy);
            !decide_state_restore(mode, stored.get(&stream).copied(), &policy)
        })
        .map(|binding| binding.tenant.clone())
        .collect()
}

/// With a single `nats_tenants` entry, the global position is that entry's
/// stream's position. A database saved before stream positions were stored
/// holds only the global one, so it stands for the stream's.
#[cfg(feature = "daemon-nats")]
fn single_stream_fallback(
    bindings: &[super::tenancy::NatsTenantBinding],
    stored: &mut BTreeMap<String, SourcePosition>,
    stored_position: Option<SourcePosition>,
) {
    if let ([binding], Some(position)) = (bindings, stored_position) {
        stored
            .entry(rsigma_runtime::nats_stream_name(&binding.subject))
            .or_insert(position);
    }
}

/// The stored positions of the streams whose tenants' correlation state is
/// restored. A cleared tenant's stream is left out: its state no longer covers
/// the old position.
#[cfg(feature = "daemon-nats")]
fn restored_stream_positions(
    bindings: &[super::tenancy::NatsTenantBinding],
    cleared: &[TenantId],
    stored: &BTreeMap<String, SourcePosition>,
) -> BTreeMap<String, SourcePosition> {
    bindings
        .iter()
        .filter(|binding| !cleared.contains(&binding.tenant))
        .filter_map(|binding| {
            let stream = rsigma_runtime::nats_stream_name(&binding.subject);
            stored.get(&stream).map(|position| (stream, *position))
        })
        .collect()
}

/// Drop `tenants`' entries from a correlation snapshot, in every ruleset.
#[cfg(feature = "daemon-nats")]
fn without_tenants(snapshot: &mut rsigma_eval::CorrelationSnapshot, tenants: &[TenantId]) {
    snapshot.tenants.retain(|entry| {
        entry
            .tenant
            .as_ref()
            .is_none_or(|tenant| !tenants.contains(tenant))
    });
    for nested in snapshot.rulesets.values_mut() {
        without_tenants(nested, tenants);
    }
}

/// Decide whether to restore correlation state from SQLite.
fn decide_state_restore(
    mode: StateRestoreMode,
    stored_position: Option<SourcePosition>,
    #[cfg(feature = "daemon-nats")] replay_policy: &rsigma_runtime::ReplayPolicy,
) -> bool {
    match mode {
        StateRestoreMode::ForceClear => {
            tracing::info!("State restore skipped (--clear-state)");
            false
        }
        StateRestoreMode::ForceKeep => {
            tracing::info!("State restore forced (--keep-state)");
            true
        }
        StateRestoreMode::Auto => {
            #[cfg(feature = "daemon-nats")]
            {
                use rsigma_runtime::ReplayPolicy;
                match replay_policy {
                    ReplayPolicy::Resume => true,
                    ReplayPolicy::Latest => {
                        tracing::info!("State restore skipped (--replay-from-latest starts fresh)");
                        false
                    }
                    ReplayPolicy::FromSequence(replay_seq) => match stored_position {
                        Some(pos) if *replay_seq > pos.sequence => {
                            tracing::info!(
                                replay_from = replay_seq,
                                stored_sequence = pos.sequence,
                                "Restoring state (replay starts after stored position)"
                            );
                            true
                        }
                        Some(pos) => {
                            tracing::info!(
                                replay_from = replay_seq,
                                stored_sequence = pos.sequence,
                                "State restore skipped (replay starts at or before stored position, would double-count)"
                            );
                            false
                        }
                        None => {
                            tracing::info!(
                                "State restore skipped (no stored position to compare against replay)"
                            );
                            false
                        }
                    },
                    ReplayPolicy::FromTime(replay_time) => {
                        let replay_ts = replay_time.unix_timestamp();
                        match stored_position {
                            Some(pos) if replay_ts > pos.timestamp => {
                                tracing::info!(
                                    replay_from_ts = replay_ts,
                                    stored_ts = pos.timestamp,
                                    "Restoring state (replay starts after stored timestamp)"
                                );
                                true
                            }
                            Some(pos) => {
                                tracing::info!(
                                    replay_from_ts = replay_ts,
                                    stored_ts = pos.timestamp,
                                    "State restore skipped (replay starts at or before stored timestamp, would double-count)"
                                );
                                false
                            }
                            None => {
                                tracing::info!(
                                    "State restore skipped (no stored position to compare against replay)"
                                );
                                false
                            }
                        }
                    }
                }
            }
            #[cfg(not(feature = "daemon-nats"))]
            {
                let _ = stored_position;
                true
            }
        }
    }
}

/// Refresh the `rsigma_tls_certificate_expiry_seconds` gauge to the
/// number of seconds between now and `expiry_unix`. Called at startup
/// and after every SIGHUP-triggered cert reload.
#[cfg(feature = "daemon-tls")]
pub(crate) fn update_tls_metrics(metrics: &Metrics, expiry_unix: i64) {
    let now = chrono::Utc::now().timestamp();
    let delta = (expiry_unix - now) as f64;
    metrics.tls_certificate_expiry_seconds.set(delta);
}

/// Emit a single WARN if the active certificate expires within 30 days.
/// Operators wire this into existing log-based alerting; the Prometheus
/// gauge handles the longer-horizon dashboards.
#[cfg(feature = "daemon-tls")]
pub(crate) fn warn_if_cert_expiring_soon(expiry_unix: i64) {
    const WARN_WINDOW_SECS: i64 = 30 * 24 * 3600;
    let now = chrono::Utc::now().timestamp();
    let remaining = expiry_unix - now;
    if remaining < 0 {
        tracing::warn!(
            expiry_unix,
            "TLS server certificate has already expired; clients will reject the handshake"
        );
    } else if remaining < WARN_WINDOW_SECS {
        let days = remaining / 86400;
        tracing::warn!(
            expiry_unix,
            days_remaining = days,
            "TLS server certificate expires in less than 30 days; rotate it soon"
        );
    }
}

/// Build a `SourcePosition` from the high-water mark atomics.
/// Returns `None` if no NATS messages have been acked yet (sequence == 0).
fn source_position_from_atomics(seq: &AtomicU64, ts: &AtomicI64) -> Option<SourcePosition> {
    let s = seq.load(Ordering::Acquire);
    if s == 0 {
        return None;
    }
    Some(SourcePosition {
        sequence: s,
        timestamp: ts.load(Ordering::Relaxed),
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn readyz(State(state): State<AppState>) -> Response {
    if state.health.is_ready() {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ready", "rules_loaded": true })),
        )
            .into_response()
    } else if state.health.input_failed() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "not_ready",
                "rules_loaded": state.health.rules_loaded(),
                "input_failed": true,
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "not_ready", "rules_loaded": false })),
        )
            .into_response()
    }
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    state
        .metrics
        .uptime_seconds
        .set(state.start_time.elapsed().as_secs_f64());

    if let Some(observer) = state.field_observer.as_ref() {
        let snapshot = observer.snapshot();
        state.metrics.update_field_observer_metrics(&snapshot);
    }

    if let Some(observer) = state.schema_observer.as_ref() {
        let snapshot = observer.snapshot();
        state.metrics.update_schema_observer_metrics(&snapshot);
    }

    state.metrics.update_logsource_metrics(
        state.processor.logsource_pruned_total(),
        state.processor.logsource_absent_total(),
        state.processor.logsource_ambiguous_total(),
    );
    state.metrics.update_runtime_placeholder_budget_metrics(
        state.processor.runtime_placeholder_budget_exceeded_total(),
    );
    state
        .metrics
        .update_cross_rule_ac_metrics(state.processor.cross_rule_ac_unindexed_fields());
    state
        .metrics
        .update_schema_pruning_metrics(&state.processor.schema_pruning_summary());

    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.encode(),
    )
}

/// Resolve the tenant an API read should be scoped to. `Ok(None)` means every
/// tenant, `Ok(Some)` means exactly one.
#[allow(clippy::result_large_err)]
fn read_tenant(
    state: &AppState,
    identity: Option<&AuthIdentity>,
    requested: Option<&str>,
) -> Result<Option<TenantId>, Response> {
    match super::tenancy::tenant_filter(state.tenancy_enabled, identity, requested)? {
        super::tenancy::TenantFilter::All => Ok(None),
        super::tenancy::TenantFilter::Only(tenant) => Ok(Some(tenant)),
    }
}

fn incident_visible(incident: &IncidentResult, tenant: Option<&TenantId>) -> bool {
    tenant.is_none_or(|tenant| incident.tenant_id.as_ref() == Some(tenant))
}

/// `GET /api/v1/rules` — loaded rule counts and per-ruleset statistics.
async fn list_rules(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let stats = state.processor.stats();
    let mut rulesets = state.processor.ruleset_stats();
    let ruleset_mode = !rulesets.is_empty();
    let (mut detection_rules, mut correlation_rules) =
        (stats.detection_rules, stats.correlation_rules);
    if let Some(tenant) = &tenant
        && ruleset_mode
    {
        rulesets.retain(|ruleset| rsigma_eval::ruleset_visible_to(&ruleset.tenants, Some(tenant)));
        // Counts and bindings describe only what this tenant can see, so a
        // shared binding does not reveal the other tenants it names.
        for ruleset in &mut rulesets {
            if !ruleset.tenants.is_empty() {
                ruleset.tenants = vec![tenant.clone()];
            }
        }
        detection_rules = rulesets.iter().map(|r| r.detection_rules).sum();
        correlation_rules = rulesets.iter().map(|r| r.correlation_rules).sum();
    }
    let mut value = serde_json::json!({
        "detection_rules": detection_rules,
        "correlation_rules": correlation_rules,
    });
    if !ruleset_mode {
        value["rules_path"] = serde_json::json!(state.processor.rules_path().display().to_string());
    } else {
        value["rulesets"] = serde_json::json!(rulesets);
    }
    Json(value).into_response()
}

#[derive(Serialize)]
struct StatusResponse {
    status: String,
    detection_rules: usize,
    correlation_rules: usize,
    correlation_state_entries: usize,
    events_processed: u64,
    detection_matches: u64,
    correlation_matches: u64,
    uptime_seconds: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rulesets: Vec<rsigma_eval::RulesetStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dynamic_sources: Option<DynamicSourcesSummary>,
}

#[derive(Serialize)]
struct DynamicSourcesSummary {
    total: usize,
    resolves_total: u64,
    errors_total: u64,
    cache_hits: u64,
}

/// `GET /api/v1/incidents` — open incidents from the grouping stage.
async fn list_incidents(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let include = state
        .alert_pipeline_swap
        .load_full()
        .as_ref()
        .as_ref()
        .and_then(|p| p.incident_include())
        .unwrap_or(IncludeMode::Refs);
    let incidents = {
        let st = state.alert_state.read().unwrap_or_else(|e| e.into_inner());
        st.incidents
            .snapshot(include)
            .into_iter()
            .filter(|incident| incident_visible(incident, tenant.as_ref()))
            .collect::<Vec<_>>()
    };
    let count = incidents.len();
    Json(serde_json::json!({ "incidents": incidents, "count": count })).into_response()
}

/// The 503 body returned by the per-incident routes when grouping is off.
///
/// Grouping is an optional stage, so an unconfigured daemon has no incidents to
/// address rather than an incident that is missing. Reserving 404 for the
/// latter keeps "you asked for the wrong id" apart from "this daemon does not
/// do incidents".
fn grouping_disabled() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "incident grouping disabled",
            "hint": "configure an alert pipeline with a `group:` stage to enable the per-incident routes",
        })),
    )
        .into_response()
}

/// The include mode of the configured grouping stage, or `None` when the alert
/// pipeline has no grouping stage.
fn incident_include(state: &AppState) -> Option<IncludeMode> {
    state
        .alert_pipeline_swap
        .load_full()
        .as_ref()
        .as_ref()
        .and_then(|p| p.incident_include())
}

/// `GET /api/v1/incidents/{id}` — one open incident, in the same shape as a
/// list entry.
async fn get_incident(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let Some(include) = incident_include(&state) else {
        return grouping_disabled();
    };
    match snapshot_incident(&state, &id, include) {
        Some(incident) if incident_visible(&incident, tenant.as_ref()) => {
            Json(incident).into_response()
        }
        Some(_) | None => incident_not_found(&id),
    }
}

/// Query parameters for `GET /api/v1/incidents/{id}/bundle`.
#[derive(serde::Deserialize)]
struct BundleQuery {
    /// `json` (default) or `markdown`.
    format: Option<String>,
    /// Narrow the read to one tenant.
    tenant: Option<String>,
}

/// `GET /api/v1/incidents/{id}/bundle` — the incident joined to its rules'
/// documentation and the risk entities it overlaps.
async fn get_incident_bundle(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Query(query): Query<BundleQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let format = match query.format.as_deref() {
        None => BundleFormat::Json,
        Some(requested) => match BundleFormat::parse(requested) {
            Some(format) => format,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("unknown bundle format `{requested}`"),
                        "hint": "supported formats are `json` and `markdown`",
                    })),
                )
                    .into_response();
            }
        },
    };

    let Some(include) = incident_include(&state) else {
        return grouping_disabled();
    };
    let Some(incident) = snapshot_incident(&state, &id, include) else {
        return incident_not_found(&id);
    };
    if !incident_visible(&incident, tenant.as_ref()) {
        return incident_not_found(&id);
    }
    if incident.bundle_ready == Some(false) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "incident is still batching",
                "hint": "the incident has not cleared `group_wait`, so its contents can still \
                         change; retry once it has been reported",
                "incident_id": id,
            })),
        )
            .into_response();
    }

    // Each component is read in turn and released before the next is taken, so
    // assembling a bundle can never hold two of the daemon's locks at once.
    let keys: Vec<&str> = incident.rule_counts.keys().map(String::as_str).collect();
    let metadata = state
        .processor
        .rule_metadata_batch_for_tenant(keys, incident.tenant_id.as_ref());

    let risk_snapshot = state.risk_swap.load_full();
    let risk = risk_snapshot
        .as_ref()
        .as_ref()
        .and_then(|l| l.incident_config())
        .map(|cfg| {
            let now = chrono::Utc::now().timestamp();
            let st = state.risk_state.read().unwrap_or_else(|e| e.into_inner());
            same_tenant_entities(st.views(cfg, now), incident.tenant_id.as_ref())
        });

    let generated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    // Rendering is CPU-bound and grows with the incident's retained samples,
    // so it runs off the async workers that serve every other request.
    let rendered = tokio::task::spawn_blocking(move || {
        let bundle = super::bundle::build(incident, &metadata, risk.as_deref(), generated_at);
        match format {
            BundleFormat::Json => serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string()),
            BundleFormat::Markdown => Ok(super::bundle::render_markdown(&bundle)),
        }
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|rendered| rendered);
    match rendered {
        Ok(body) => ([(header::CONTENT_TYPE, format.content_type())], body).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("failed to render bundle: {e}") })),
        )
            .into_response(),
    }
}

/// Keep only the risk entities of `tenant`, so a bundle never joins an
/// incident to another tenant's entity that shares a value.
fn same_tenant_entities(
    entities: Vec<rsigma_runtime::RiskEntityView>,
    tenant: Option<&TenantId>,
) -> Vec<rsigma_runtime::RiskEntityView> {
    entities
        .into_iter()
        .filter(|entity| entity.tenant_id.as_ref() == tenant)
        .collect()
}

fn snapshot_incident(state: &AppState, id: &str, include: IncludeMode) -> Option<IncidentResult> {
    let st = state.alert_state.read().unwrap_or_else(|e| e.into_inner());
    st.incidents.snapshot_one(id, include)
}

fn incident_not_found(id: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": "no such open incident",
            "hint": "the id is unknown, or the incident has already resolved and been evicted",
            "incident_id": id,
        })),
    )
        .into_response()
}

/// `GET /api/v1/risk` — open entities tracked by the risk accumulator, with
/// their current window score, distinct tactic count, source count, and window
/// bounds. Empty when no risk accumulator is configured.
async fn list_risk_entities(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let snapshot = state.risk_swap.load_full();
    let entities = match snapshot.as_ref().as_ref().and_then(|l| l.incident_config()) {
        Some(cfg) => {
            let now = chrono::Utc::now().timestamp();
            let st = state.risk_state.read().unwrap_or_else(|e| e.into_inner());
            st.views(cfg, now)
                .into_iter()
                .filter(|entity| {
                    tenant
                        .as_ref()
                        .is_none_or(|tenant| entity.tenant_id.as_ref() == Some(tenant))
                })
                .collect::<Vec<_>>()
        }
        None => Vec::new(),
    };
    let count = entities.len();
    Json(serde_json::json!({ "entities": entities, "count": count })).into_response()
}

/// `GET /api/v1/correlations` — the compiled correlation list with per-group
/// counts (no window contents). Empty when the engine has no correlation rules.
async fn list_correlations(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let correlations = state
        .processor
        .introspect_correlations_for_tenant(None, None, tenant.as_ref())
        .map(|s| s.correlations)
        .unwrap_or_default();
    let count = correlations.len();
    Json(serde_json::json!({ "correlations": correlations, "count": count })).into_response()
}

/// Query parameters for `GET /api/v1/correlations/state`.
#[derive(serde::Deserialize)]
struct CorrelationStateQuery {
    /// Keep only the correlation whose id, name, or title equals this value.
    id: Option<String>,
    /// Keep only groups whose rendered key (`field=value, ...`) contains this
    /// substring.
    group: Option<String>,
    /// Narrow the read to one tenant.
    tenant: Option<String>,
}

/// `GET /api/v1/correlations/state` — the live per-group window snapshot
/// (current aggregate vs threshold, window entries, last alert, seconds to
/// eviction), optionally filtered by `?id=` and `?group=`. Empty when the
/// engine has no correlation rules.
async fn correlations_state(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Query(query): axum::extract::Query<CorrelationStateQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let snapshot = state.processor.introspect_correlations_for_tenant(
        query.id.as_deref(),
        query.group.as_deref(),
        tenant.as_ref(),
    );
    match snapshot {
        Some(s) => {
            let count = s.groups.len();
            Json(serde_json::json!({
                "correlations": s.correlations,
                "groups": s.groups,
                "count": count,
            }))
            .into_response()
        }
        None => Json(serde_json::json!({ "correlations": [], "groups": [], "count": 0 }))
            .into_response(),
    }
}

/// Build the `503` body returned by the disposition endpoints when the triage
/// feedback loop is disabled.
fn dispositions_disabled() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "dispositions disabled",
            "hint": "restart the daemon with --enable-dispositions (or daemon.dispositions.enabled: true)"
        })),
    )
        .into_response()
}

/// Build the `503` body returned by `GET /api/v1/audit` when the audit trail
/// is disabled (no `--state-db`, or explicitly turned off in config).
fn audit_disabled() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "audit trail disabled",
            "hint": "restart the daemon with --state-db (audit auto-enables; disable with daemon.api.audit.enabled: false)"
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    limit: Option<u64>,
    offset: Option<u64>,
    since: Option<i64>,
    until: Option<i64>,
    tenant: Option<String>,
}

/// `GET /api/v1/audit` — paginated control-plane mutation audit log.
async fn list_audit(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Query(query): axum::extract::Query<AuditQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let Some(audit) = state.audit.as_ref() else {
        return audit_disabled();
    };
    let limit = query.limit.unwrap_or(100).min(1000);
    let offset = query.offset.unwrap_or(0);
    let tenant = tenant.map(|tenant| tenant.as_str().to_string());
    match audit
        .query(limit, offset, query.since, query.until, tenant)
        .await
    {
        Ok((count, entries)) => Json(serde_json::json!({
            "count": count,
            "entries": entries,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

/// `POST /api/v1/dispositions` — ingest one or more analyst dispositions (a
/// single object, a JSON array, or NDJSON). Returns the ingest summary.
async fn ingest_dispositions(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    body: String,
) -> Response {
    let Some(dispositions) = state.disposition_state.clone() else {
        return dispositions_disabled();
    };
    let raws = match dispositions.parse_request(&body) {
        Ok(raws) => raws,
        Err(e) => {
            let status = match e {
                super::dispositions::IngestError::Parse(_) => StatusCode::BAD_REQUEST,
                super::dispositions::IngestError::TooMany { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            };
            return (status, Json(serde_json::json!({ "error": e.to_string() }))).into_response();
        }
    };
    // Every record's `tenant` is checked against the token by `write_tenant`,
    // which refuses a foreign tenant with 403, so a batch may name at most one.
    let mut body_tenants: Vec<&str> = raws
        .iter()
        .filter_map(|raw| raw.tenant.as_deref())
        .collect();
    body_tenants.sort_unstable();
    body_tenants.dedup();
    if body_tenants.len() > 1 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "a disposition batch may name only one tenant"
            })),
        )
            .into_response();
    }
    let body_tenant = body_tenants.pop().map(str::to_string);
    let tenant = match super::tenancy::write_tenant(
        state.tenancy_enabled,
        identity.as_ref().map(|e| &e.0),
        body_tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let target = tenant.clone();
    let response =
        match tokio::task::spawn_blocking(move || dispositions.ingest_raws(raws, "api", tenant))
            .await
        {
            Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::json!({ "error": format!("disposition ingest task failed: {e}") }),
                ),
            )
                .into_response(),
        };
    super::audit::with_audit_target(response, target.as_ref())
}

/// `GET /api/v1/dispositions` — the per-rule false-positive ratio view.
async fn list_dispositions(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    match state.disposition_state.as_ref() {
        Some(dispositions) => Json(dispositions.view_for_tenant(tenant.as_ref())).into_response(),
        None => dispositions_disabled(),
    }
}

/// `GET /api/v1/maintenance` lists maintenance windows.
async fn list_maintenance(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let windows: Vec<_> = state
        .processor
        .maintenance_windows()
        .into_iter()
        .filter(|window| tenant.is_none() || window.tenant.is_none() || window.tenant == tenant)
        .collect();
    let count = windows.len();
    Json(serde_json::json!({ "windows": windows, "count": count })).into_response()
}

/// Why the processor refused an API maintenance window.
enum MaintenanceRejection {
    Request(rsigma_eval::MaintenanceRequestError),
    Invalid(rsigma_eval::MaintenanceError),
    WindowLimit(usize),
    TenantQuota(usize),
}

impl From<rsigma_eval::MaintenanceError> for MaintenanceRejection {
    fn from(error: rsigma_eval::MaintenanceError) -> Self {
        Self::Invalid(error)
    }
}

impl IntoResponse for MaintenanceRejection {
    fn into_response(self) -> Response {
        use rsigma_eval::MaintenanceError;
        let (status, body) = match self {
            Self::Request(error @ rsigma_eval::MaintenanceRequestError::TooLarge) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "error": error.to_string() }),
            ),
            Self::Request(rsigma_eval::MaintenanceRequestError::Invalid { error, hint }) => {
                let mut body = serde_json::json!({ "error": error });
                if let Some(hint) = hint {
                    body["hint"] = hint.into();
                }
                (StatusCode::BAD_REQUEST, body)
            }
            Self::Invalid(error @ MaintenanceError::DuplicateId(_)) => (
                StatusCode::CONFLICT,
                serde_json::json!({ "error": error.to_string() }),
            ),
            Self::Invalid(error @ MaintenanceError::NoCorrelations) => (
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": error.to_string(),
                    "hint": "maintenance windows apply to correlation rules",
                }),
            ),
            Self::Invalid(error) => (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": error.to_string() }),
            ),
            Self::WindowLimit(max) => (
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({
                    "error": format!("maintenance window limit reached ({max})"),
                    "hint": "raise max_maintenance_windows in the maintenance file",
                }),
            ),
            Self::TenantQuota(quota) => (
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({
                    "error": format!("this tenant's maintenance quota is reached ({quota})"),
                    "hint": "raise daemon.tenancy.quotas.maintenance",
                }),
            ),
        };
        (status, Json(body)).into_response()
    }
}

/// `POST /api/v1/maintenance` creates a window.
async fn create_maintenance(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    body: String,
) -> Response {
    if body.len() > rsigma_eval::MAX_MAINTENANCE_REQUEST_BYTES {
        return MaintenanceRejection::Request(rsigma_eval::MaintenanceRequestError::TooLarge)
            .into_response();
    }
    if state.processor.stats().correlation_rules == 0 {
        return MaintenanceRejection::Invalid(rsigma_eval::MaintenanceError::NoCorrelations)
            .into_response();
    }
    let limits = state.maintenance_limits.load_full();
    let mut request = match rsigma_eval::MaintenanceRequest::parse(&body) {
        Ok(request) => request,
        Err(error) => return MaintenanceRejection::Request(error).into_response(),
    };
    let body_tenant = request.take_tenant();
    let tenant = match super::tenancy::write_tenant(
        state.tenancy_enabled,
        identity.as_ref().map(|e| &e.0),
        body_tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let now = chrono::Utc::now().timestamp();
    let window = match request.into_window(tenant, now, limits.max_duration, || {
        format!(
            "api-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(now)
        )
    }) {
        Ok(window) => window,
        Err(error) => return MaintenanceRejection::Request(error).into_response(),
    };
    let id = window.id.clone();
    let target = window.tenant.clone();
    let admit = |loaded: &[rsigma_eval::MaintenanceWindow]| {
        let api = || {
            loaded
                .iter()
                .filter(|w| w.origin == rsigma_eval::MaintenanceOrigin::Api)
        };
        if api().count() >= limits.max_windows {
            return Err(MaintenanceRejection::WindowLimit(limits.max_windows));
        }
        if let Some(quota) = limits.max_per_tenant
            && api().filter(|w| w.tenant == target).count() >= quota
        {
            return Err(MaintenanceRejection::TenantQuota(quota));
        }
        Ok(())
    };
    let response = match state.processor.add_maintenance_window(window, admit) {
        Ok(()) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "status": "created", "id": id })),
        )
            .into_response(),
        Err(rejection) => rejection.into_response(),
    };
    super::audit::with_audit_target(response, target.as_ref())
}

/// `DELETE /api/v1/maintenance/{id}` removes an API window in the caller's
/// tenant scope. Static windows belong to the maintenance file.
async fn delete_maintenance(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let owners: Vec<Option<rsigma_eval::TenantId>> = state
        .processor
        .maintenance_windows()
        .into_iter()
        .filter(|window| {
            window.id == id
                && window.origin == rsigma_eval::MaintenanceOrigin::Api
                && (tenant.is_none() || window.tenant == tenant)
        })
        .map(|window| window.tenant)
        .collect();
    if owners.len() > 1 {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("several tenants have a maintenance window with id '{id}'"),
                "hint": "name one with ?tenant=<id>",
                "id": id,
            })),
        )
            .into_response();
    }
    match owners.into_iter().next() {
        Some(owner)
            if state
                .processor
                .remove_maintenance_window(owner.as_ref(), &id) =>
        {
            super::audit::with_audit_target(
                Json(serde_json::json!({ "status": "deleted", "id": id })).into_response(),
                owner.as_ref(),
            )
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("no maintenance window with id '{id}'") })),
        )
            .into_response(),
    }
}

/// `GET /api/v1/silences` — operator silences and their state.
async fn list_silences(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let now = chrono::Utc::now().timestamp();
    let silences = {
        let st = state.alert_state.read().unwrap_or_else(|e| e.into_inner());
        st.silences.snapshot_scoped(now, tenant.as_ref())
    };
    let count = silences.len();
    Json(serde_json::json!({ "silences": silences, "count": count })).into_response()
}

/// `POST /api/v1/silences` — create a silence. Returns the assigned id.
async fn create_silence(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    body: String,
) -> Response {
    let mut spec: SilenceSpec = match serde_json::from_str(&body) {
        Ok(spec) => spec,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid silence JSON: {e}") })),
            )
                .into_response();
        }
    };
    let body_tenant = spec.tenant.as_ref().map(|t| t.as_str().to_string());
    let tenant = match super::tenancy::write_tenant(
        state.tenancy_enabled,
        identity.as_ref().map(|e| &e.0),
        body_tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let target = tenant.clone();
    spec.tenant = tenant;
    let response = create_silence_for(&state, spec).await;
    super::audit::with_audit_target(response, target.as_ref())
}

async fn create_silence_for(state: &AppState, spec: SilenceSpec) -> Response {
    let Some((max_silences, max_per_tenant, limits)) = state
        .alert_pipeline_swap
        .load_full()
        .as_ref()
        .as_ref()
        .map(|p| {
            (
                p.max_dynamic_silences(),
                p.max_dynamic_silences_per_tenant(),
                p.silence_limits(),
            )
        })
    else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "no alert pipeline is loaded, so this silence would have no effect",
                "hint": "silences require --alert-pipeline (or daemon.alert_pipeline)",
            })),
        )
            .into_response();
    };
    let now = chrono::Utc::now().timestamp();
    let built = match tokio::task::spawn_blocking(move || Silence::build_api(spec, &limits, now))
        .await
    {
        Ok(built) => built,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("silence compile task failed: {e}") })),
            )
                .into_response();
        }
    };
    match built {
        Ok(silence) => {
            let id = silence.id().to_string();
            let added = {
                let mut st = state.alert_state.write().unwrap_or_else(|e| e.into_inner());
                st.silences
                    .insert_api(silence, max_silences, max_per_tenant)
            };
            match added {
                Ok(()) => (
                    StatusCode::CREATED,
                    Json(serde_json::json!({ "status": "created", "id": id })),
                )
                    .into_response(),
                Err(SilenceRejection::DuplicateId) => (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "error": format!("a silence with id '{id}' already exists"),
                        "id": id,
                    })),
                )
                    .into_response(),
                Err(SilenceRejection::Full) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": format!(
                            "dynamic silence limit reached ({max_silences}); delete silences or raise max_silences"
                        )
                    })),
                )
                    .into_response(),
                Err(SilenceRejection::RegexMemory) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": format!(
                            "the regexes of API silences would hold more than {} MiB; delete silences or use `=` matchers",
                            rsigma_runtime::MAX_SILENCE_REGEX_MEMORY >> 20
                        )
                    })),
                )
                    .into_response(),
                Err(SilenceRejection::TenantsRegexMemory) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": format!(
                            "the regexes of all tenants' API silences would hold more than {} MiB, the share left after the {} MiB kept for operator silences; delete silences or use `=` matchers",
                            rsigma_runtime::MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS >> 20,
                            rsigma_runtime::SILENCE_REGEX_MEMORY_OPERATOR_RESERVE >> 20
                        )
                    })),
                )
                    .into_response(),
                Err(SilenceRejection::TenantRegexMemory) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": format!(
                            "the regexes of this tenant's API silences would hold more than {} MiB; delete silences or use `=` matchers",
                            rsigma_runtime::MAX_SILENCE_REGEX_MEMORY_PER_TENANT >> 20
                        )
                    })),
                )
                    .into_response(),
                Err(SilenceRejection::TenantFull) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": format!(
                            "this tenant's dynamic silence quota is reached ({}); delete silences or raise daemon.tenancy.quotas.silences",
                            max_per_tenant.unwrap_or_default()
                        )
                    })),
                )
                    .into_response(),
            }
        }
        Err(e) => {
            let hint = match e {
                SilenceError::Unbounded { .. } | SilenceError::TooLong { .. } => Some(
                    "set an earlier ends_at, or raise max_silence_duration in the alert pipeline config",
                ),
                SilenceError::TooBroad => Some(
                    "add a `=` matcher on rule, match.<field>, or correlation.group_key.<field>, or set allow_broad_silences: true in the alert pipeline config",
                ),
                SilenceError::TooManyMatchers { .. } => {
                    Some("split the silence into several silences with fewer matchers")
                }
                _ => None,
            };
            let mut body = serde_json::json!({ "error": e.to_string() });
            if let Some(hint) = hint {
                body["hint"] = hint.into();
            }
            (StatusCode::BAD_REQUEST, Json(body)).into_response()
        }
    }
}

/// `DELETE /api/v1/silences/{id}` — expire (remove) a silence.
async fn delete_silence(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Query(query): Query<super::tenancy::TenantQuery>,
) -> Response {
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let removed = {
        let mut st = state.alert_state.write().unwrap_or_else(|e| e.into_inner());
        st.silences.remove_scoped(&id, tenant.as_ref())
    };
    match removed {
        SilenceRemoval::Removed(owner) => super::audit::with_audit_target(
            (
                StatusCode::OK,
                Json(serde_json::json!({ "status": "deleted", "id": id })),
            )
                .into_response(),
            owner.as_ref(),
        ),
        SilenceRemoval::NotFound => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no such silence", "id": id })),
        )
            .into_response(),
        SilenceRemoval::Ambiguous => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("several tenants have a silence with id '{id}'"),
                "hint": "name one with ?tenant=<id>",
                "id": id,
            })),
        )
            .into_response(),
    }
}

async fn status(State(state): State<AppState>) -> impl IntoResponse {
    let stats = state.processor.stats();

    let dynamic_sources = state.source_resolver.as_ref().map(|_| {
        use prometheus::core::Collector;
        let resolves: u64 = state
            .metrics
            .source_resolves_total
            .collect()
            .first()
            .map(|mf| {
                mf.get_metric()
                    .iter()
                    .map(|m| m.get_counter().get_value() as u64)
                    .sum()
            })
            .unwrap_or(0);
        let errors: u64 = state
            .metrics
            .source_resolve_errors
            .collect()
            .first()
            .map(|mf| {
                mf.get_metric()
                    .iter()
                    .map(|m| m.get_counter().get_value() as u64)
                    .sum()
            })
            .unwrap_or(0);
        let cache_hits = state.metrics.source_cache_hits.get();
        let total = state
            .metrics
            .source_last_resolved
            .collect()
            .first()
            .map(|mf| mf.get_metric().len())
            .unwrap_or(0);

        DynamicSourcesSummary {
            total,
            resolves_total: resolves,
            errors_total: errors,
            cache_hits,
        }
    });

    let resp = StatusResponse {
        status: if state.health.is_ready() {
            "running".to_string()
        } else {
            "loading".to_string()
        },
        detection_rules: stats.detection_rules,
        correlation_rules: stats.correlation_rules,
        correlation_state_entries: stats.state_entries,
        events_processed: state.metrics.events_processed.get(),
        detection_matches: state.metrics.detection_matches.get(),
        correlation_matches: state.metrics.correlation_matches.get(),
        uptime_seconds: state.start_time.elapsed().as_secs_f64(),
        rulesets: state.processor.ruleset_stats(),
        dynamic_sources,
    };
    Json(resp)
}

async fn trigger_reload(State(state): State<AppState>) -> impl IntoResponse {
    match state.reload_tx.try_send(()) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "reload_triggered" })),
        ),
        Err(_) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "status": "reload_already_pending" })),
        ),
    }
}

async fn list_sources(State(state): State<AppState>) -> impl IntoResponse {
    let mut sources_info = Vec::new();
    for entry in state.source_registry.load().entries() {
        sources_info.push(serde_json::json!({
            "source_id": entry.source.id,
            "origin": entry.origin.to_string(),
            "type": format!("{:?}", entry.source.source_type).split('{').next().unwrap_or("Unknown").trim(),
            "refresh": format!("{:?}", entry.source.refresh),
            "required": entry.source.required,
        }));
    }

    Json(serde_json::json!({ "sources": sources_info }))
}

async fn resolve_sources(State(state): State<AppState>) -> impl IntoResponse {
    let Some(requests) = &state.source_requests else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no dynamic sources configured" })),
        );
    };
    requests.request_all();
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "resolve_triggered" })),
    )
}

async fn resolve_source_by_id(
    State(state): State<AppState>,
    axum::extract::Path(source_id): axum::extract::Path<String>,
) -> impl IntoResponse {
    let Some(requests) = &state.source_requests else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no dynamic sources configured" })),
        );
    };
    if state.source_registry.load().get(&source_id).is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "unknown source", "source_id": source_id })),
        );
    }
    requests.request_source(&source_id);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "resolve_triggered", "source_id": source_id })),
    )
}

async fn invalidate_source_cache(
    State(state): State<AppState>,
    axum::extract::Path(source_id): axum::extract::Path<String>,
) -> impl IntoResponse {
    let Some(resolver) = &state.source_resolver else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no dynamic sources configured" })),
        );
    };

    resolver.invalidate(&source_id);
    if state
        .source_registry
        .load()
        .get(&source_id)
        .is_some_and(|entry| {
            matches!(
                entry.source.source_type,
                rsigma_eval::pipeline::sources::SourceType::Watchlist { .. }
            )
        })
    {
        state
            .metrics
            .watchlist_refresh_pending
            .with_label_values(&[source_id.as_str()])
            .set(1);
    }
    if let Some(requests) = &state.source_requests {
        requests.request_source(&source_id);
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "invalidated", "source_id": source_id })),
    )
}

// ---------------------------------------------------------------------------
// Field observability handlers
// ---------------------------------------------------------------------------

/// Default `?limit=` value for the paginated `/api/v1/fields/*` endpoints.
const FIELDS_DEFAULT_LIMIT: usize = 100;
/// Hard upper bound on `?limit=` to keep response payloads bounded even
/// when an operator asks for everything.
const FIELDS_MAX_LIMIT: usize = 1000;
/// Maximum number of rule titles surfaced per missing-field entry. The
/// API also reports `truncated: true` when a field carries more.
const MISSING_RULE_TITLES_CAP: usize = 10;

#[derive(serde::Deserialize, Default)]
struct FieldsQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

impl FieldsQuery {
    fn limit(&self) -> usize {
        self.limit
            .unwrap_or(FIELDS_DEFAULT_LIMIT)
            .min(FIELDS_MAX_LIMIT)
    }
    fn offset(&self) -> usize {
        self.offset.unwrap_or(0)
    }
}

/// Parse the `--on-unknown` policy string, exiting on an invalid value.
fn parse_on_unknown_policy(s: &str) -> Result<OnUnknown, DaemonExit> {
    match s.to_ascii_lowercase().as_str() {
        "warn" => Ok(OnUnknown::Warn),
        "drop" => Ok(OnUnknown::Drop),
        "passthrough" => Ok(OnUnknown::Passthrough),
        "error" => Ok(OnUnknown::Error),
        other => Err(DaemonExit::new(
            crate::exit_code::CONFIG_ERROR,
            format!(
                "Invalid --on-unknown policy '{other}' (expected warn, drop, passthrough, or error)"
            ),
        )),
    }
}

/// Set whether the engine retains detection events, logging the new value
/// when it changes.
fn apply_event_retention(processor: &LogProcessor, include: bool) {
    if processor.include_event() == include {
        return;
    }
    processor.set_include_event(include);
    tracing::info!(include_event = include, "Detection event retention changed");
}

/// Build a [`RoutingSpec`] from the schema config (signatures + routing
/// bindings) for the daemon's `RuntimeEngine` to (re)build its router from.
fn build_routing_spec(
    schema_config: Option<&Path>,
    on_unknown_override: Option<&str>,
    partition_rules: bool,
) -> Result<RoutingSpec, DaemonExit> {
    let (signatures, routing) = match schema_config {
        Some(path) => match load_schema_config(path) {
            Ok(v) => v,
            Err(e) => {
                return Err(DaemonExit::new(
                    crate::exit_code::CONFIG_ERROR,
                    format!("Error loading schema config: {e}"),
                ));
            }
        },
        None => (Vec::new(), None),
    };

    let classifier = if signatures.is_empty() {
        SchemaClassifier::builtin()
    } else {
        SchemaClassifier::with_user_signatures(signatures)
    };

    let mut routing = routing.unwrap_or_default();
    if let Some(policy) = on_unknown_override {
        routing.on_unknown = parse_on_unknown_policy(policy)?;
    }
    if routing.bindings.is_empty() {
        tracing::warn!(
            "schema routing is on but no routing bindings are configured; every event routes to the default pipeline-set"
        );
    }

    let plan = RoutingPlan::from_config(&routing);
    let pipeline_sets: Vec<Vec<Pipeline>> = plan
        .pipeline_sets()
        .iter()
        .map(|names| {
            let paths: Vec<PathBuf> = names.iter().map(PathBuf::from).collect();
            crate::try_load_pipelines(&paths)
                .map_err(|message| DaemonExit::new(crate::exit_code::CONFIG_ERROR, message))
        })
        .collect::<Result<_, _>>()?;

    Ok(RoutingSpec {
        classifier,
        plan,
        pipeline_sets,
        partition_rules,
    })
}

fn observation_disabled_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "field observation disabled",
            "hint": "restart the daemon with --observe-fields to enable /api/v1/fields/*",
        })),
    )
        .into_response()
}

/// `GET /api/v1/schemas`: the live per-schema breakdown and unknown rate from
/// the opt-in schema observer. Returns 503 when `--observe-schemas` is off.
async fn schemas_full(State(state): State<AppState>) -> Response {
    let Some(observer) = state.schema_observer.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "schema observation disabled",
                "hint": "restart the daemon with --observe-schemas to enable /api/v1/schemas",
            })),
        )
            .into_response();
    };
    let snapshot = observer.snapshot();
    state.metrics.update_schema_observer_metrics(&snapshot);

    let by_schema: Vec<serde_json::Value> = snapshot
        .by_schema
        .iter()
        .map(|e| serde_json::json!({ "schema": e.schema, "count": e.count }))
        .collect();

    let unknown_shapes: Vec<serde_json::Value> = snapshot
        .unknown_shapes
        .iter()
        .map(|s| serde_json::json!({ "keys": s.keys, "count": s.count }))
        .collect();

    let routing_pruning: Vec<serde_json::Value> = state
        .processor
        .schema_pruning_summary()
        .iter()
        .map(|p| {
            serde_json::json!({
                "schema": p.schema,
                "eligible": p.eligible,
                "pruned": p.pruned,
            })
        })
        .collect();

    let body = serde_json::json!({
        "summary": {
            "events_observed": snapshot.events_observed,
            "classified": snapshot.classified,
            "unknown": snapshot.unknown,
            "ambiguous": snapshot.ambiguous,
            "uptime_seconds": snapshot.uptime_seconds,
        },
        "by_schema": by_schema,
        "unknown_shapes": unknown_shapes,
        "routing_pruning": routing_pruning,
    });

    (StatusCode::OK, Json(body)).into_response()
}

/// `GET /api/v1/schemas/suggestions`: mine the redacted unknown-shape sample
/// into candidate schema signatures for review. The sample is keys-only, so
/// proposals use presence predicates (`source: keys-only`); the offline
/// `engine discover-schemas` command mines a raw corpus for value markers.
/// Returns 503 when `--observe-schemas` is off.
async fn schema_suggestions(State(state): State<AppState>) -> Response {
    let Some(observer) = state.schema_observer.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "schema observation disabled",
                "hint": "restart the daemon with --discover-schemas to enable \
                         /api/v1/schemas/suggestions",
            })),
        )
            .into_response();
    };
    if !observer.discovery_sampling() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "schema discovery sampling disabled",
                "hint": "restart the daemon with --discover-schemas to sample unrecognized \
                         event shapes for /api/v1/schemas/suggestions",
            })),
        )
            .into_response();
    }
    let snapshot = observer.snapshot();
    // Refreshes the per-schema counters and the unknown-cluster gauge.
    state.metrics.update_schema_observer_metrics(&snapshot);

    let report = rsigma_eval::mine_shapes(
        &snapshot.unrecognized_shapes,
        &rsigma_eval::DiscoveryConfig::default(),
    );
    let candidates: Vec<serde_json::Value> = report
        .candidates
        .iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "specificity": c.specificity,
                "source": "keys-only",
                "support": c.support,
                "coverage_of_unknown": c.coverage_of_unknown,
                "predicates": c.predicate_descriptions(),
                "sample_field_sets": c.sample_field_sets,
                "overlap_warnings": c.overlap_warnings,
            })
        })
        .collect();

    let body = serde_json::json!({
        "summary": {
            "events_mined": report.stats.events_mined,
            "shapes": report.stats.shapes,
            "clusters": report.stats.clusters,
            "candidates": report.stats.candidates,
        },
        "candidates": candidates,
        "signatures_yaml": report.to_signatures_yaml(),
    });

    (StatusCode::OK, Json(body)).into_response()
}

/// `DELETE /api/v1/schemas`: reset the schema observer's counters and samples
/// (per-schema counts, unknown shapes, and the discovery sample), so a
/// long-running daemon can refresh a stale discovery sample without a restart.
/// Returns 503 when `--observe-schemas` is off.
async fn schemas_reset(State(state): State<AppState>) -> Response {
    let Some(observer) = state.schema_observer.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "schema observation disabled",
                "hint": "restart the daemon with --observe-schemas to enable /api/v1/schemas",
            })),
        )
            .into_response();
    };
    let (previous_classified, previous_unknown) = observer.reset();
    let snapshot = observer.snapshot();
    state.metrics.update_schema_observer_metrics(&snapshot);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "reset",
            "previous_classified": previous_classified,
            "previous_unknown": previous_unknown,
        })),
    )
        .into_response()
}

fn missing_field_payload(field: &str, origin: &rsigma_eval::FieldOrigin) -> serde_json::Value {
    let mut rule_titles: Vec<&str> = origin.rule_titles.iter().map(String::as_str).collect();
    let total = rule_titles.len();
    let truncated = total > MISSING_RULE_TITLES_CAP;
    rule_titles.truncate(MISSING_RULE_TITLES_CAP);
    let sources: Vec<&str> = origin.sources.iter().map(|s| s.as_str()).collect();
    serde_json::json!({
        "field": field,
        "rule_count": total,
        "sources": sources,
        "rule_titles": rule_titles,
        "truncated": truncated,
    })
}

/// Slice a window out of `items` by moving the page elements out of the
/// source `Vec` rather than cloning. Returns the page, the original
/// total (preserved before the move), and the next offset (if any).
///
/// Consumes `items` because all four field endpoints construct the
/// list fresh from a snapshot and then discard the rest; cloning each
/// `serde_json::Value` just to throw the leftovers away wastes work
/// proportional to `total - limit`.
fn paginate<T>(mut items: Vec<T>, offset: usize, limit: usize) -> (Vec<T>, usize, Option<usize>) {
    let total = items.len();
    if offset >= total {
        return (Vec::new(), total, None);
    }
    let end = offset.saturating_add(limit).min(total);
    items.truncate(end);
    let page: Vec<T> = items.drain(offset..).collect();
    let next_offset = if end < total { Some(end) } else { None };
    (page, total, next_offset)
}

async fn fields_full(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<FieldsQuery>,
) -> Response {
    let Some(observer) = state.field_observer.as_ref() else {
        return observation_disabled_response();
    };
    let snapshot = observer.snapshot();
    state.metrics.update_field_observer_metrics(&snapshot);

    let rule_field_set = state.processor.rule_field_set();
    let coverage = snapshot.coverage(&rule_field_set);

    let unknown_entries: Vec<serde_json::Value> = coverage
        .unknown
        .iter()
        .map(|e| {
            let field: &str = &e.field;
            serde_json::json!({ "field": field, "count": e.count })
        })
        .collect();
    let missing_entries: Vec<serde_json::Value> = coverage
        .missing
        .iter()
        .map(|(name, origin)| missing_field_payload(name, origin))
        .collect();
    let intersection_count = coverage.intersection_count;

    let (unknown_page, unknown_total, unknown_next) =
        paginate(unknown_entries, query.offset(), query.limit());
    let (missing_page, missing_total, missing_next) =
        paginate(missing_entries, query.offset(), query.limit());

    let body = serde_json::json!({
        "summary": {
            "events_observed": snapshot.events_observed,
            "unique_keys_observed": snapshot.unique_keys,
            "rule_fields_loaded": rule_field_set.len(),
            "overflow_dropped": snapshot.overflow_dropped,
            "oversized_keys": snapshot.oversized_keys,
            "truncated_events": snapshot.truncated_events,
            "max_keys": snapshot.max_keys,
            "uptime_seconds": snapshot.uptime_seconds,
            "intersection_count": intersection_count,
            "unknown_count": unknown_total,
            "missing_count": missing_total,
        },
        "unknown": {
            "items": unknown_page,
            "total": unknown_total,
            "offset": query.offset(),
            "limit": query.limit(),
            "next_offset": unknown_next,
        },
        "missing": {
            "items": missing_page,
            "total": missing_total,
            "offset": query.offset(),
            "limit": query.limit(),
            "next_offset": missing_next,
        },
    });

    (StatusCode::OK, Json(body)).into_response()
}

async fn fields_unknown(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<FieldsQuery>,
) -> Response {
    let Some(observer) = state.field_observer.as_ref() else {
        return observation_disabled_response();
    };
    let snapshot = observer.snapshot();
    state.metrics.update_field_observer_metrics(&snapshot);

    let rule_field_set = state.processor.rule_field_set();

    let coverage = snapshot.coverage(&rule_field_set);
    let entries: Vec<serde_json::Value> = coverage
        .unknown
        .iter()
        .map(|e| {
            let field: &str = &e.field;
            serde_json::json!({ "field": field, "count": e.count })
        })
        .collect();
    let (page, total, next_offset) = paginate(entries, query.offset(), query.limit());
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "items": page,
            "total": total,
            "offset": query.offset(),
            "limit": query.limit(),
            "next_offset": next_offset,
        })),
    )
        .into_response()
}

async fn fields_missing(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<FieldsQuery>,
) -> Response {
    let Some(observer) = state.field_observer.as_ref() else {
        return observation_disabled_response();
    };
    let snapshot = observer.snapshot();
    state.metrics.update_field_observer_metrics(&snapshot);

    let rule_field_set = state.processor.rule_field_set();

    let coverage = snapshot.coverage(&rule_field_set);
    let entries: Vec<serde_json::Value> = coverage
        .missing
        .iter()
        .map(|(name, origin)| missing_field_payload(name, origin))
        .collect();
    let (page, total, next_offset) = paginate(entries, query.offset(), query.limit());
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "items": page,
            "total": total,
            "offset": query.offset(),
            "limit": query.limit(),
            "next_offset": next_offset,
        })),
    )
        .into_response()
}

async fn fields_observer_reset(State(state): State<AppState>) -> Response {
    let Some(observer) = state.field_observer.as_ref() else {
        return observation_disabled_response();
    };
    let (previous_keys, previous_events) = observer.reset();
    let snapshot = observer.snapshot();
    state.metrics.update_field_observer_metrics(&snapshot);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "reset",
            "previous_keys": previous_keys,
            "previous_events": previous_events,
        })),
    )
        .into_response()
}

/// Stream a bounded, optionally-redacted window of the live event stream as
/// chunked NDJSON (`GET /api/v1/tap`). The capture ends at `duration` or
/// `limit`, whichever comes first, and a final summary record reports the
/// captured / dropped counts so consumers can detect gaps.
async fn tap_stream(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Query(query): axum::extract::Query<super::tap::TapQuery>,
) -> Response {
    let Some(tap) = state.tap.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "event tap disabled",
                "hint": "restart the daemon with --enable-tap (or daemon.tap.enabled: true) to enable GET /api/v1/tap",
            })),
        )
            .into_response();
    };

    let params = match super::tap::parse_params(&query, tap.registry.max_duration()) {
        Ok(params) => params,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": message })),
            )
                .into_response();
        }
    };
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };

    let Some(handle) = tap.registry.register(params.stage, tenant) else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "tap session capacity reached",
                "hint": "wait for an active tap to finish, or raise daemon.tap.max_sessions (or daemon.tenancy.quotas.stream_sessions)",
            })),
        )
            .into_response();
    };

    super::tap::stream_response(handle, params, tap.metrics.clone())
}

/// Stream live detections as chunked NDJSON (`GET /api/v1/detections/stream`),
/// one result per line, with optional `level` / `rule` filters. Ends at the
/// duration or limit, whichever comes first, and a final summary record
/// reports the streamed / dropped counts.
async fn detections_stream(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    axum::extract::Query(query): axum::extract::Query<super::tail::TailQuery>,
) -> Response {
    let Some(tail) = state.tail.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "detection tail disabled",
                "hint": "restart the daemon with --enable-tail (or daemon.tail.enabled: true) to enable GET /api/v1/detections/stream",
            })),
        )
            .into_response();
    };

    let params = match super::tail::parse_params(&query) {
        Ok(params) => params,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": message })),
            )
                .into_response();
        }
    };
    let tenant = match read_tenant(
        &state,
        identity.as_ref().map(|e| &e.0),
        query.tenant.as_deref(),
    ) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };

    match super::tail::stream_response(&tail.registry, params, tenant, tail.metrics.clone()) {
        Some(response) => response,
        None => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "tail session capacity reached",
                "hint": "wait for an active tail to finish, or raise daemon.tail.max_sessions (or daemon.tenancy.quotas.stream_sessions)",
            })),
        )
            .into_response(),
    }
}

/// Resolve the tenant an ingest request binds to. With tenancy on, the
/// authenticated principal must name exactly one tenant; an `all_tenants`
/// token has none to bind, so it is refused.
#[allow(clippy::result_large_err)]
fn ingest_tenant(
    enabled: bool,
    identity: Option<&AuthIdentity>,
) -> Result<Option<TenantId>, Response> {
    if !enabled {
        return Ok(None);
    }
    let Some(identity) = identity else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "tenancy is enabled but the request has no authenticated tenant"
            })),
        )
            .into_response());
    };
    if identity.all_tenants {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "an all_tenants token cannot ingest; use a tenant-bound token"
            })),
        )
            .into_response());
    }
    identity.tenant.clone().map(Some).ok_or_else(|| {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "the authenticated token has no tenant binding"
            })),
        )
            .into_response()
    })
}

/// Batches the sink enriches at once for a pipeline with
/// `max_concurrent` permits, and batches that may wait for one of those
/// slots. Batches waiting on a slow enricher's share of the permits stay
/// under the timeouts and the circuit breaker, so the headroom over the
/// permit count keeps batches that need other enrichers flowing while they
/// wait.
fn pending_enrichment_batches(max_concurrent: usize) -> usize {
    max_concurrent.saturating_mul(4).max(64)
}

/// Bytes of a `POST /api/v1/events` body framed between two yields.
const EVENTS_FRAME_PIECE_BYTES: usize = 64 * 1024;

/// Accept events via HTTP POST for processing.
/// Each non-empty line in the request body is parsed using the configured
/// `--input-format` and forwarded to the engine. A line that is not valid
/// UTF-8 is forwarded with the invalid bytes replaced. A line over the
/// per-line cap refuses the whole request before any line is forwarded.
async fn ingest_events(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    body: axum::body::Bytes,
) -> Response {
    let tenant = match ingest_tenant(state.tenancy_enabled, identity.as_ref().map(|e| &e.0)) {
        Ok(tenant) => tenant,
        Err(response) => {
            state.metrics.on_tenant_rejected("rest", "no_tenant");
            return response;
        }
    };
    let event_tx = match &state.event_tx {
        Some(tx) => tx,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "error": "event ingestion not enabled (start with --input http)"
                })),
            )
                .into_response();
        }
    };

    if rsigma_runtime::LineFramer::has_too_long_line(&body, rsigma_runtime::MAX_LINE_BYTES) {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "error": "line exceeds maximum size",
                "max_bytes": rsigma_runtime::MAX_LINE_BYTES,
            })),
        )
            .into_response();
    }

    // Frame and forward the body a piece at a time, yielding between
    // pieces, so a body of many short lines neither holds every line in
    // memory at once nor keeps the worker thread from other requests.
    let mut accepted = 0u64;
    let mut framer = rsigma_runtime::LineFramer::default();
    let mut lines = Vec::new();
    let mut pieces = body.chunks(EVENTS_FRAME_PIECE_BYTES);
    let mut finished = false;
    while !finished {
        match pieces.next() {
            Some(piece) => framer.push(piece, &mut |line| lines.push(line)),
            None => {
                framer.finish(&mut |line| lines.push(line));
                finished = true;
            }
        }
        for line in lines.drain(..) {
            let rsigma_runtime::FramedLine::Line { text, invalid_utf8 } = line else {
                continue;
            };
            if invalid_utf8 {
                state.metrics.on_input_invalid_utf8("http");
            }
            if text.trim().is_empty() {
                continue;
            }
            let raw_event = RawEvent {
                payload: text,
                ack_token: AckToken::Noop,
                tenant: tenant.clone(),
                format: None,
                event_id: None,
            };
            // Mirror `spawn_source`'s accounting so the input-queue-depth and
            // back-pressure metrics are accurate for the HTTP push source too,
            // not just the pull sources (stdin/NATS).
            let sent = match event_tx.try_send(raw_event) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(ev)) => {
                    state.metrics.on_back_pressure();
                    event_tx.send(ev).await.is_ok()
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            };
            if !sent {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "error": "event channel closed",
                        "accepted": accepted,
                    })),
                )
                    .into_response();
            }
            state.metrics.on_input_queue_depth_change(1);
            accepted += 1;
        }
        tokio::task::yield_now().await;
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({ "accepted": accepted })),
    )
        .into_response()
}

/// Accept OTLP logs via HTTP POST (protobuf or JSON encoding).
///
/// Decodes `ExportLogsServiceRequest` from the request body, flattens each
/// `LogRecord` into a JSON `RawEvent`, and forwards it to the engine pipeline.
/// Always mounted on `/v1/logs` when the `daemon-otlp` feature is compiled in.
///
/// Per the OTLP/HTTP spec, both `application/x-protobuf` and
/// `application/json` content types are supported, and the response is
/// encoded like the request. When no Content-Type is provided, protobuf is
/// assumed (spec default). Gzip content encoding is supported and
/// transparently decompressed. A request with more log records than
/// `OtlpLimits::max_records` is refused, before it is decoded and again from
/// the decoded request, and records rejected during conversion are reported
/// as a partial success. The body must arrive within
/// `otlp::MAX_RECEIVE_TIME` (else 408) and within its peer's share of the
/// receive budget. Decoding runs on the blocking pool once the whole body has
/// arrived and a decode slot and decoded-bytes budget are free; the request
/// then waits up to `otlp::SLOT_WAIT` for one of the shared OTLP slots and is
/// refused with 503 when none frees up.
#[cfg(feature = "daemon-otlp")]
async fn otlp_http_logs(
    State(state): State<AppState>,
    identity: Option<Extension<AuthIdentity>>,
    connect: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Response {
    let tenant = match ingest_tenant(state.tenancy_enabled, identity.as_ref().map(|e| &e.0)) {
        Ok(tenant) => tenant,
        Err(response) => {
            state.metrics.on_tenant_rejected("otlp_http", "no_tenant");
            return response;
        }
    };
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/x-protobuf")
        .to_string();

    let is_proto = content_type.starts_with("application/x-protobuf")
        || content_type.starts_with("application/protobuf");
    let is_json = content_type.starts_with("application/json");
    let encoding = if is_proto { "protobuf" } else { "json" };

    let span = tracing::debug_span!("otlp_ingest", transport = "http", encoding);
    async move {
        if !is_proto && !is_json {
            state
                .metrics
                .otlp_errors
                .with_label_values(&["http", "unsupported_content_type"])
                .inc();
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(serde_json::json!({
                    "error": format!(
                        "unsupported content-type: {content_type} \
                         (expected application/x-protobuf or application/json)"
                    )
                })),
            )
                .into_response();
        }

        let content_length = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let peer = super::otlp::peer_key(
            identity.as_ref().map(|e| &e.0),
            connect.map(|Extension(info)| info.0),
        );
        let budgets = &state.otlp_budgets;
        let (body, receiving) =
            match super::otlp::read_body(body, content_length, budgets, peer).await {
                Ok(read) => read,
                Err(refusal) => return otlp_body_refusal(&state.metrics, refusal),
            };
        let limits = state.otlp_limits;
        let gzip = headers
            .get(axum::http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            == Some("gzip");
        let decoded = otlp_decode_http(budgets, body, gzip, is_proto, limits, &state.metrics).await;
        drop(receiving);
        let (request, decode) = match decoded {
            Ok(decoded) => decoded,
            Err(response) => return response,
        };

        let Some(_slot) = super::otlp::acquire_slot(&budgets.permits).await else {
            return otlp_busy(&state.metrics);
        };

        state
            .metrics
            .otlp_requests
            .with_label_values(&["http", encoding])
            .inc();

        let Ok(forwarded) = super::otlp::forward_records(
            &request,
            tenant.as_ref(),
            limits,
            &state.otlp_event_tx,
            &state.metrics,
            "http",
        )
        .await
        else {
            state
                .metrics
                .otlp_errors
                .with_label_values(&["http", "channel_closed"])
                .inc();
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "event channel closed"
                })),
            )
                .into_response();
        };
        drop(decode);
        tracing::debug!(record_count = forwarded.accepted, "OTLP logs ingested");

        let partial = super::otlp::partial_success(forwarded.rejected, &limits);
        if is_proto {
            use prost::Message;
            let response = rsigma_runtime::ExportLogsServiceResponse {
                partial_success: partial,
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-protobuf")],
                response.encode_to_vec(),
            )
                .into_response()
        } else {
            let (rejected, message) = partial
                .map(|p| (p.rejected_log_records, p.error_message))
                .unwrap_or_default();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "partialSuccess": {
                        "rejectedLogRecords": rejected,
                        "errorMessage": message,
                    }
                })),
            )
                .into_response()
        }
    }
    .instrument(span)
    .await
}

/// The response to an OTLP/HTTP request refused because a slot or budget
/// stayed busy.
#[cfg(feature = "daemon-otlp")]
fn otlp_busy(metrics: &Metrics) -> Response {
    metrics
        .otlp_errors
        .with_label_values(&["http", "busy"])
        .inc();
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::RETRY_AFTER, "1")],
        Json(serde_json::json!({ "error": super::otlp::busy_message() })),
    )
        .into_response()
}

/// Decode an OTLP/HTTP body on the blocking pool within a decode slot and
/// the decoded-bytes budget, returning the request with the decoded bytes it
/// holds, or the error response that refuses it.
#[cfg(feature = "daemon-otlp")]
async fn otlp_decode_http(
    budgets: &super::otlp::OtlpBudgets,
    body: prost::bytes::Bytes,
    gzip: bool,
    is_proto: bool,
    limits: rsigma_runtime::OtlpLimits,
    metrics: &Arc<Metrics>,
) -> Result<
    (
        rsigma_runtime::ExportLogsServiceRequest,
        super::otlp::DecodePermits,
    ),
    Response,
> {
    let Some(mut decode) = budgets.acquire_decode().await else {
        return Err(otlp_busy(metrics));
    };
    let decode_metrics = metrics.clone();
    let decode_budgets = budgets.clone();
    #[allow(clippy::result_large_err)]
    let decoded = tokio::task::spawn_blocking(move || {
        decode_budgets.decode(|| decode_otlp_http(&body, gzip, is_proto, limits, &decode_metrics))
    })
    .await;
    decode.decoded();
    match decoded {
        Ok(Ok(request)) => Ok((request, decode)),
        Ok(Err(response)) => Err(response),
        Err(e) => {
            tracing::error!(error = %e, "OTLP decode task failed");
            Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

/// The response to an OTLP/HTTP body that was not read.
#[cfg(feature = "daemon-otlp")]
fn otlp_body_refusal(metrics: &Metrics, refusal: super::otlp::BodyRefusal) -> Response {
    use super::otlp::BodyRefusal;
    let (reason, response) = match refusal {
        BodyRefusal::TooLarge => (
            "body_too_large",
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "error": format!(
                        "request body exceeds {} bytes",
                        super::otlp::MAX_HTTP_BODY_BYTES
                    )
                })),
            )
                .into_response(),
        ),
        BodyRefusal::Busy => (
            "busy",
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
                Json(serde_json::json!({ "error": super::otlp::busy_message() })),
            )
                .into_response(),
        ),
        BodyRefusal::Timeout => (
            "receive_timeout",
            (
                StatusCode::REQUEST_TIMEOUT,
                Json(serde_json::json!({ "error": super::otlp::receive_timeout_message() })),
            )
                .into_response(),
        ),
        BodyRefusal::Read(error) => (
            "body_read",
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("reading the request body: {error}") })),
            )
                .into_response(),
        ),
    };
    metrics
        .otlp_errors
        .with_label_values(&["http", reason])
        .inc();
    response
}

/// Decompress, count, and decode an OTLP/HTTP body, or the error response
/// that refuses it. Refuses a request with more than
/// `OtlpLimits::max_records` records or more than
/// `otlp::MAX_ELEMENTS_PER_REQUEST` repeated elements before decoding it,
/// and again after, so an encoding the count reads differently cannot slip
/// past either limit.
#[cfg(feature = "daemon-otlp")]
#[allow(clippy::result_large_err)]
fn decode_otlp_http(
    body: &[u8],
    gzip: bool,
    is_proto: bool,
    limits: rsigma_runtime::OtlpLimits,
    metrics: &Metrics,
) -> Result<rsigma_runtime::ExportLogsServiceRequest, Response> {
    let error = |reason: &str, status: StatusCode, body: serde_json::Value| {
        metrics
            .otlp_errors
            .with_label_values(&["http", reason])
            .inc();
        (status, Json(body)).into_response()
    };
    let too_many = |records: usize| {
        error(
            "too_many_records",
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({
                "error": super::otlp::too_many_records_message(records, limits.max_records),
                "max_records": limits.max_records,
            }),
        )
    };
    let too_many_elements = |elements: usize| {
        error(
            "too_many_elements",
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({
                "error": super::otlp::too_many_elements_message(elements),
                "max_elements": super::otlp::MAX_ELEMENTS_PER_REQUEST,
            }),
        )
    };
    let inflated;
    let body = if gzip {
        inflated = match otlp_gunzip_bounded(body, OTLP_HTTP_MAX_DECOMPRESSED_BYTES) {
            Ok(inflated) => inflated,
            Err(OtlpDecompressError::TooLarge) => {
                return Err(error(
                    "body_too_large",
                    StatusCode::PAYLOAD_TOO_LARGE,
                    serde_json::json!({
                        "error": format!(
                            "decompressed body exceeds {OTLP_HTTP_MAX_DECOMPRESSED_BYTES} bytes"
                        )
                    }),
                ));
            }
            Err(OtlpDecompressError::Io(e)) => {
                return Err(error(
                    "decompression",
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("decompression error: {e}") }),
                ));
            }
        };
        &inflated[..]
    } else {
        body
    };

    let counted = if is_proto {
        rsigma_runtime::count_request(body)
    } else {
        rsigma_runtime::count_request_json(body)
    };
    if let Some(counts) = counted {
        if counts.records > limits.max_records {
            return Err(too_many(counts.records));
        }
        if counts.elements > super::otlp::MAX_ELEMENTS_PER_REQUEST {
            return Err(too_many_elements(counts.elements));
        }
    }

    let request = if is_proto {
        use prost::Message;
        rsigma_runtime::ExportLogsServiceRequest::decode(body).map_err(|e| {
            error(
                "decode",
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("protobuf decode error: {e}") }),
            )
        })?
    } else {
        serde_json::from_slice::<rsigma_runtime::ExportLogsServiceRequest>(body).map_err(|e| {
            error(
                "decode",
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": format!("JSON decode error: {e}") }),
            )
        })?
    };
    let records = rsigma_runtime::log_record_count(&request);
    if records > limits.max_records {
        return Err(too_many(records));
    }
    let elements = rsigma_runtime::element_count(&request);
    if elements > super::otlp::MAX_ELEMENTS_PER_REQUEST {
        return Err(too_many_elements(elements));
    }
    Ok(request)
}

/// Upper bound on a gzip-decoded OTLP/HTTP body, the same as the gRPC
/// decoded-message limit.
#[cfg(feature = "daemon-otlp")]
const OTLP_HTTP_MAX_DECOMPRESSED_BYTES: usize = super::otlp::MAX_DECODED_BYTES;

#[cfg(feature = "daemon-otlp")]
#[derive(Debug)]
enum OtlpDecompressError {
    TooLarge,
    Io(std::io::Error),
}

/// Warn about each STIX store file a load left out, the versions it dropped,
/// and the marking definitions it kept over differing entries.
#[cfg(feature = "stix-enrich")]
fn warn_skipped_stix_files(report: &rstix::store::LoadReport) {
    for skipped in &report.skipped {
        tracing::warn!(
            path = %skipped.path.display(),
            reason = %skipped.reason,
            "Skipped unreadable STIX store file"
        );
    }
    if report.versions_dropped > 0 {
        tracing::warn!(
            dropped = report.versions_dropped,
            max_per_object = rstix::store::MAX_VERSIONS_PER_ID,
            "Left out STIX object versions past the per-object limit"
        );
    }
    for id in &report.marking_conflicts {
        tracing::warn!(
            id = %id,
            "Kept the first STIX marking definition of a store file with differing entries"
        );
    }
}

/// Inflate `body`, failing with [`OtlpDecompressError::TooLarge`] once the
/// output would exceed `max` bytes. Reads one byte past the limit so an
/// over-limit body is rejected instead of silently truncated.
#[cfg(feature = "daemon-otlp")]
fn otlp_gunzip_bounded(body: &[u8], max: usize) -> Result<Vec<u8>, OtlpDecompressError> {
    use std::io::Read;
    let mut decompressed = Vec::new();
    flate2::read::GzDecoder::new(body)
        .take(max as u64 + 1)
        .read_to_end(&mut decompressed)
        .map_err(OtlpDecompressError::Io)?;
    if decompressed.len() > max {
        return Err(OtlpDecompressError::TooLarge);
    }
    Ok(decompressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "daemon-nats")]
    #[test]
    fn the_control_subject_uses_the_nats_input_server_and_settings() {
        let base = rsigma_runtime::NatsConnectConfig {
            token: Some("t".into()),
            require_tls: true,
            ..Default::default()
        };
        let control = control_connect_config("nats://10.0.0.5:4222/events.>", &base).unwrap();
        assert_eq!(control.url, "nats://10.0.0.5:4222");
        assert_eq!(control.token.as_deref(), Some("t"));
        assert!(control.require_tls);
        for input in ["stdin", "http", "unix:///run/rsigma.sock"] {
            assert!(control_connect_config(input, &base).is_none(), "{input}");
        }
    }

    #[test]
    fn a_configured_inflight_depth_beats_the_environment() {
        assert_eq!(requested_detect_inflight(Some(3), Some("6")), Some(3));
        assert_eq!(requested_detect_inflight(None, Some("6")), Some(6));
        assert_eq!(requested_detect_inflight(None, Some("0")), None);
        assert_eq!(requested_detect_inflight(None, Some("many")), None);
        assert_eq!(requested_detect_inflight(None, None), None);
    }

    #[test]
    fn inflight_depth_falls_back_to_the_detection_thread_default() {
        assert_eq!(resolve_detect_inflight(Some(4), 12, true), 4);
        assert_eq!(resolve_detect_inflight(Some(20), 12, true), 8);
        assert_eq!(resolve_detect_inflight(None, 12, true), 5);
        assert_eq!(resolve_detect_inflight(None, 4, true), 3);
        assert_eq!(resolve_detect_inflight(None, 1, true), 1);
    }

    #[test]
    fn correlation_rules_keep_one_batch_in_flight() {
        assert_eq!(resolve_detect_inflight(Some(8), 12, false), 1);
        assert_eq!(resolve_detect_inflight(None, 12, false), 1);
    }

    #[test]
    fn a_bundle_joins_only_its_own_tenants_risk_entities() {
        let entity = |tenant: Option<&str>| rsigma_runtime::RiskEntityView {
            tenant_id: tenant.map(|t| TenantId::new(t).unwrap()),
            entity_type: "user".to_string(),
            entity_value: "alice".to_string(),
            score: 100,
            tactic_count: 1,
            source_count: 1,
            result_count: 1,
            window_start: 0,
            window_end: 60,
            last_fired: None,
        };
        let views = vec![entity(Some("a")), entity(Some("b")), entity(None)];
        let a = TenantId::new("a").unwrap();

        let kept = same_tenant_entities(views.clone(), Some(&a));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].tenant_id.as_ref(), Some(&a));

        let untenanted = same_tenant_entities(views, None);
        assert_eq!(untenanted.len(), 1);
        assert!(untenanted[0].tenant_id.is_none());
    }

    #[test]
    fn tenant_routing_is_limited_to_findings_file_and_nats_sinks() {
        let check = |spec: &str, role| {
            let (base, params) = split_query(spec);
            check_tenant_routing(base, &params, role)
        };
        assert!(check("file:///out/{tenant}.ndjson?max_open=8", SinkRole::Findings).is_ok());
        assert!(check("nats://h:4222/det.{tenant}", SinkRole::Findings).is_ok());
        assert!(check("stdout?tenant=a", SinkRole::Findings).is_ok());

        assert!(check("file:///dlq/{tenant}.ndjson", SinkRole::Dlq).is_err());
        assert!(check("file:///dlq.ndjson?tenant=a", SinkRole::Dlq).is_err());
        assert!(check("file:///audit.ndjson?max_open=2", SinkRole::Audit).is_err());
        assert!(check("otlp://h:4317/{tenant}", SinkRole::Findings).is_err());
        assert!(check("file:///{tenant}/{tenant}.ndjson", SinkRole::Findings).is_err());
        assert!(check("file:///out.ndjson?max_open=8", SinkRole::Findings).is_err());
        assert!(check("nats://h:4222/det.{tenant}?max_open=8", SinkRole::Findings).is_err());
    }

    #[test]
    fn dropped_failure_warnings_are_rate_limited() {
        let mut log = DroppedFailureLog::default();
        let t0 = Instant::now();
        assert_eq!(log.record("boom", t0), Some(1));
        assert_eq!(log.record("boom", t0 + Duration::from_secs(1)), None);
        assert_eq!(log.record("boom", t0 + Duration::from_secs(9)), None);
        assert_eq!(
            log.record("boom", t0 + DROPPED_FAILURE_WARN_INTERVAL),
            Some(3)
        );
        assert_eq!(log.flush(), None);
        assert_eq!(log.record("boom", t0 + Duration::from_secs(11)), None);
        assert_eq!(log.flush(), Some(1));
        assert_eq!(log.flush(), None);
    }

    #[test]
    fn detection_inflight_default_scales_to_five() {
        assert_eq!(default_detect_inflight(1), 1);
        assert_eq!(default_detect_inflight(2), 2);
        assert_eq!(default_detect_inflight(4), 3);
        assert_eq!(default_detect_inflight(8), 5);
        assert_eq!(default_detect_inflight(16), 5);
    }

    #[test]
    fn an_ack_during_the_state_capture_never_moves_the_position_past_the_snapshots() {
        let seq = AtomicU64::new(5);
        let ts = AtomicI64::new(50);
        let cut = capture_cut(
            || (source_position_from_atomics(&seq, &ts), BTreeMap::new()),
            || {
                // An ack lands while the snapshots are being taken; they may
                // include its event, but the position must not claim it.
                ts.fetch_max(60, Ordering::Relaxed);
                seq.fetch_max(6, Ordering::Release);
                StateCut::default()
            },
        );
        let pos = cut.position.expect("an acked position");
        assert_eq!((pos.sequence, pos.timestamp), (5, 50));
    }

    #[cfg(feature = "daemon-otlp")]
    mod otlp_gunzip {
        use super::super::{OtlpDecompressError, otlp_gunzip_bounded};
        use std::io::Write;

        fn gzip(data: &[u8]) -> Vec<u8> {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        }

        #[test]
        fn exactly_at_limit_is_accepted() {
            let out = otlp_gunzip_bounded(&gzip(&[7u8; 1024]), 1024).unwrap();
            assert_eq!(out.len(), 1024);
        }

        #[test]
        fn one_byte_over_limit_is_rejected() {
            let err = otlp_gunzip_bounded(&gzip(&[7u8; 1025]), 1024).unwrap_err();
            assert!(matches!(err, OtlpDecompressError::TooLarge));
        }

        #[test]
        fn high_ratio_bomb_stops_at_limit() {
            let bomb = gzip(&vec![0u8; 64 * 1024 * 1024]);
            assert!(bomb.len() < 128 * 1024);
            let err = otlp_gunzip_bounded(&bomb, 4 * 1024 * 1024).unwrap_err();
            assert!(matches!(err, OtlpDecompressError::TooLarge));
        }

        #[test]
        fn corrupt_stream_is_io_error() {
            let err = otlp_gunzip_bounded(b"not gzip", 1024).unwrap_err();
            assert!(matches!(err, OtlpDecompressError::Io(_)));
        }
    }

    #[cfg(feature = "daemon-otlp")]
    mod otlp_http_decode {
        use std::sync::Arc;

        use axum::http::StatusCode;
        use opentelemetry_proto::tonic::logs::v1::ResourceLogs;
        use prost::Message;

        use super::super::{Metrics, decode_otlp_http, otlp_decode_http};
        use crate::daemon::otlp::{MAX_CONCURRENT_DECODES, MAX_ELEMENTS_PER_REQUEST, OtlpBudgets};

        fn empty_resources(n: usize) -> rsigma_runtime::ExportLogsServiceRequest {
            rsigma_runtime::ExportLogsServiceRequest {
                resource_logs: vec![ResourceLogs::default(); n],
            }
        }

        fn too_many_elements(metrics: &Metrics) -> u64 {
            metrics
                .otlp_errors
                .with_label_values(&["http", "too_many_elements"])
                .get()
        }

        #[test]
        fn rejects_request_with_many_empty_resources() {
            let protobuf = empty_resources(300_000).encode_to_vec();
            let json = format!("{{\"resourceLogs\":[{}{{}}]}}", "{},".repeat(299_999));
            for (body, is_proto) in [(protobuf, true), (json.into_bytes(), false)] {
                assert!(body.len() <= crate::daemon::otlp::MAX_DECODED_BYTES);
                let metrics = Metrics::new();
                let refused = decode_otlp_http(
                    &body,
                    false,
                    is_proto,
                    rsigma_runtime::OtlpLimits::default(),
                    &metrics,
                )
                .unwrap_err();
                assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
                assert_eq!(too_many_elements(&metrics), 1);
                assert_eq!(
                    metrics
                        .otlp_errors
                        .with_label_values(&["http", "decode"])
                        .get(),
                    0,
                    "refused before it is decoded"
                );
            }
        }

        #[test]
        fn a_body_within_the_element_limit_decodes() {
            let body = empty_resources(MAX_ELEMENTS_PER_REQUEST).encode_to_vec();
            let metrics = Metrics::new();
            let request = decode_otlp_http(
                &body,
                false,
                true,
                rsigma_runtime::OtlpLimits::default(),
                &metrics,
            )
            .unwrap();
            assert_eq!(request.resource_logs.len(), MAX_ELEMENTS_PER_REQUEST);
            assert_eq!(too_many_elements(&metrics), 0);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn decodes_are_bounded_by_decoding_semaphore() {
            let budgets = OtlpBudgets::new();
            budgets.stretch_decodes(50);
            let metrics = Arc::new(Metrics::new());
            let body = prost::bytes::Bytes::from(empty_resources(1).encode_to_vec());
            let decodes: Vec<_> = (0..10)
                .map(|_| {
                    let (budgets, metrics, body) = (budgets.clone(), metrics.clone(), body.clone());
                    tokio::spawn(async move {
                        otlp_decode_http(
                            &budgets,
                            body,
                            false,
                            true,
                            rsigma_runtime::OtlpLimits::default(),
                            &metrics,
                        )
                        .await
                        .map(|(request, _)| request.resource_logs.len())
                    })
                })
                .collect();
            for decode in decodes {
                assert_eq!(decode.await.unwrap().ok(), Some(1));
            }
            let peak = budgets.peak_decodes();
            assert!(
                (1..=MAX_CONCURRENT_DECODES).contains(&peak),
                "{peak} decodes ran at once"
            );
        }
    }

    #[cfg(feature = "daemon-otlp")]
    mod otlp_sink_timeout {
        use super::super::{otlp_timeout_from_params, split_query};
        use std::time::Duration;

        fn parse(spec: &str) -> Result<Option<Duration>, String> {
            let (_, params) = split_query(spec);
            otlp_timeout_from_params(&params)
        }

        #[test]
        fn absent_uses_the_sink_default() {
            assert_eq!(parse("otlp://collector:4317").unwrap(), None);
            assert_eq!(
                parse("otlp://collector:4317?compression=gzip").unwrap(),
                None
            );
        }

        #[test]
        fn humantime_values_parse() {
            assert_eq!(
                parse("otlphttp://collector:4318?timeout=500ms").unwrap(),
                Some(Duration::from_millis(500))
            );
            assert_eq!(
                parse("otlp://collector:4317?compression=gzip&timeout=30s").unwrap(),
                Some(Duration::from_secs(30))
            );
        }

        #[test]
        fn zero_invalid_and_repeated_values_are_rejected() {
            assert!(parse("otlp://c:4317?timeout=0s").is_err());
            assert!(parse("otlp://c:4317?timeout=soon").is_err());
            assert!(parse("otlp://c:4317?timeout=").is_err());
            assert!(parse("otlp://c:4317?timeout=1s&timeout=2s").is_err());
        }
    }

    #[test]
    fn force_clear_always_skips() {
        let result = decide_state_restore(
            StateRestoreMode::ForceClear,
            Some(SourcePosition {
                sequence: 100,
                timestamp: 1000,
            }),
            #[cfg(feature = "daemon-nats")]
            &rsigma_runtime::ReplayPolicy::Resume,
        );
        assert!(!result);
    }

    #[test]
    fn force_keep_always_restores() {
        let result = decide_state_restore(
            StateRestoreMode::ForceKeep,
            None,
            #[cfg(feature = "daemon-nats")]
            &rsigma_runtime::ReplayPolicy::Latest,
        );
        assert!(result);
    }

    #[cfg(feature = "daemon-nats")]
    mod nats_auto {
        use super::*;
        use crate::daemon::tenancy::NatsTenantBinding;
        use rsigma_runtime::ReplayPolicy;

        #[test]
        fn resume_restores() {
            assert!(decide_state_restore(
                StateRestoreMode::Auto,
                None,
                &ReplayPolicy::Resume,
            ));
        }

        #[test]
        fn latest_skips() {
            assert!(!decide_state_restore(
                StateRestoreMode::Auto,
                Some(SourcePosition {
                    sequence: 100,
                    timestamp: 1000,
                }),
                &ReplayPolicy::Latest,
            ));
        }

        #[test]
        fn forward_sequence_restores() {
            assert!(decide_state_restore(
                StateRestoreMode::Auto,
                Some(SourcePosition {
                    sequence: 100,
                    timestamp: 1000,
                }),
                &ReplayPolicy::FromSequence(101),
            ));
        }

        #[test]
        fn backward_sequence_skips() {
            assert!(!decide_state_restore(
                StateRestoreMode::Auto,
                Some(SourcePosition {
                    sequence: 100,
                    timestamp: 1000,
                }),
                &ReplayPolicy::FromSequence(50),
            ));
        }

        #[test]
        fn equal_sequence_skips() {
            assert!(!decide_state_restore(
                StateRestoreMode::Auto,
                Some(SourcePosition {
                    sequence: 100,
                    timestamp: 1000,
                }),
                &ReplayPolicy::FromSequence(100),
            ));
        }

        #[test]
        fn forward_time_restores() {
            let future = time::OffsetDateTime::from_unix_timestamp(2000).unwrap();
            assert!(decide_state_restore(
                StateRestoreMode::Auto,
                Some(SourcePosition {
                    sequence: 100,
                    timestamp: 1000,
                }),
                &ReplayPolicy::FromTime(future),
            ));
        }

        #[test]
        fn backward_time_skips() {
            let past = time::OffsetDateTime::from_unix_timestamp(500).unwrap();
            assert!(!decide_state_restore(
                StateRestoreMode::Auto,
                Some(SourcePosition {
                    sequence: 100,
                    timestamp: 1000,
                }),
                &ReplayPolicy::FromTime(past),
            ));
        }

        #[test]
        fn no_stored_position_skips_on_replay() {
            assert!(!decide_state_restore(
                StateRestoreMode::Auto,
                None,
                &ReplayPolicy::FromSequence(42),
            ));
        }

        fn binding(id: &str, replay_from_sequence: Option<u64>) -> NatsTenantBinding {
            NatsTenantBinding {
                subject: format!("tenants.{id}.events"),
                tenant: TenantId::new(id).unwrap(),
                credentials_file: None,
                replay_from_sequence,
            }
        }

        fn at(id: &str, sequence: u64, timestamp: i64) -> (String, SourcePosition) {
            (
                rsigma_runtime::nats_stream_name(&format!("tenants.{id}.events")),
                SourcePosition {
                    sequence,
                    timestamp,
                },
            )
        }

        fn names(tenants: &[TenantId]) -> Vec<&str> {
            tenants.iter().map(TenantId::as_str).collect()
        }

        #[test]
        fn each_tenant_is_decided_against_its_own_stream() {
            // acme's stream was acked up to 50,000, globex's up to 900.
            let stored = BTreeMap::from([at("acme", 50_000, 5000), at("globex", 900, 4000)]);
            let auto = StateRestoreMode::Auto;
            let resume = &ReplayPolicy::Resume;

            // globex replays forward from 901: restored; acme resumes.
            let bindings = [binding("acme", None), binding("globex", Some(901))];
            assert!(tenants_not_restored(auto, &bindings, &stored, resume).is_empty());

            // globex replays its own stream backward: only globex is cleared.
            let bindings = [binding("acme", None), binding("globex", Some(500))];
            let cleared = tenants_not_restored(auto, &bindings, &stored, resume);
            assert_eq!(names(&cleared), ["globex"]);

            // A time between the two streams' last acks: acme's acks reach
            // past it, so acme is cleared; globex's do not.
            let between = time::OffsetDateTime::from_unix_timestamp(4500).unwrap();
            let bindings = [binding("acme", None), binding("globex", None)];
            let cleared =
                tenants_not_restored(auto, &bindings, &stored, &ReplayPolicy::FromTime(between));
            assert_eq!(names(&cleared), ["acme"]);

            // A tenant with no stored position for its stream is not restored
            // under a replay, as with a single stream.
            let bindings = [binding("initech", Some(10))];
            let cleared = tenants_not_restored(auto, &bindings, &stored, resume);
            assert_eq!(names(&cleared), ["initech"]);

            // --keep-state and --clear-state still decide for every tenant.
            let bindings = [binding("acme", None), binding("globex", Some(500))];
            let keep = StateRestoreMode::ForceKeep;
            assert!(tenants_not_restored(keep, &bindings, &stored, resume).is_empty());
            let clear = StateRestoreMode::ForceClear;
            let cleared = tenants_not_restored(clear, &bindings, &stored, resume);
            assert_eq!(names(&cleared), ["acme", "globex"]);
        }

        #[test]
        fn a_restored_stream_keeps_its_stored_position() {
            let stored = BTreeMap::from([at("acme", 50, 5000), at("globex", 9, 4000)]);
            let bindings = [binding("acme", None), binding("globex", None)];

            // Both restored: both streams start from their stored position,
            // so a quiet stream still has one at the next save.
            let seeded = restored_stream_positions(&bindings, &[], &stored);
            assert_eq!(seeded, stored);

            // A cleared tenant's stream starts with no position.
            let cleared = [TenantId::new("globex").unwrap()];
            let seeded = restored_stream_positions(&bindings, &cleared, &stored);
            assert_eq!(seeded, BTreeMap::from([at("acme", 50, 5000)]));
        }

        #[test]
        fn one_stream_stands_for_the_global_position() {
            let global = Some(SourcePosition {
                sequence: 75,
                timestamp: 7000,
            });

            // A database saved before stream positions: one entry decides
            // against the global position, so a forward replay restores.
            let bindings = [binding("acme", None)];
            let mut stored = BTreeMap::new();
            single_stream_fallback(&bindings, &mut stored, global);
            assert_eq!(stored, BTreeMap::from([at("acme", 75, 7000)]));
            let forward = &ReplayPolicy::FromSequence(1000);
            let auto = StateRestoreMode::Auto;
            assert!(tenants_not_restored(auto, &bindings, &stored, forward).is_empty());

            // A stored stream position wins over the global one.
            let mut stored = BTreeMap::from([at("acme", 80, 8000)]);
            single_stream_fallback(&bindings, &mut stored, global);
            assert_eq!(stored, BTreeMap::from([at("acme", 80, 8000)]));

            // Several streams: the global position belongs to none of them.
            let bindings = [binding("acme", None), binding("globex", None)];
            let mut stored = BTreeMap::new();
            single_stream_fallback(&bindings, &mut stored, global);
            assert!(stored.is_empty());
        }

        #[test]
        fn a_cleared_tenant_leaves_the_snapshot_in_every_ruleset() {
            let entry = |id: Option<&str>| {
                rsigma_eval::TenantStateSnapshot::empty(id.map(|id| TenantId::new(id).unwrap()))
            };
            let snapshot_of = |tenants, rulesets| rsigma_eval::CorrelationSnapshot {
                version: 2,
                windows: HashMap::new(),
                last_alert: HashMap::new(),
                event_buffers: HashMap::new(),
                event_ref_buffers: HashMap::new(),
                tenants,
                rulesets,
                maintenance: Vec::new(),
            };
            let nested = snapshot_of(
                vec![entry(Some("acme")), entry(Some("globex"))],
                BTreeMap::new(),
            );
            let mut snapshot = snapshot_of(
                vec![entry(None), entry(Some("acme")), entry(Some("globex"))],
                BTreeMap::from([("windows".to_string(), nested)]),
            );

            without_tenants(&mut snapshot, &[TenantId::new("globex").unwrap()]);

            fn kept(snapshot: &rsigma_eval::CorrelationSnapshot) -> Vec<Option<&str>> {
                snapshot
                    .tenants
                    .iter()
                    .map(|entry| entry.tenant.as_ref().map(TenantId::as_str))
                    .collect()
            }
            assert_eq!(kept(&snapshot), [None, Some("acme")]);
            assert_eq!(kept(&snapshot.rulesets["windows"]), [Some("acme")]);
        }

        #[test]
        fn an_ack_moves_only_its_own_stream_forward() {
            let positions = std::sync::Mutex::new(BTreeMap::new());
            advance_stream_position(&positions, "rsigma-tenants-acme-events", 10, 100);
            advance_stream_position(&positions, "rsigma-tenants-globex-events", 3, 90);
            // An ack that arrives out of order never moves a stream back.
            advance_stream_position(&positions, "rsigma-tenants-acme-events", 7, 80);
            let positions = positions.into_inner().unwrap();
            assert_eq!(
                positions["rsigma-tenants-acme-events"],
                SourcePosition {
                    sequence: 10,
                    timestamp: 100,
                }
            );
            assert_eq!(
                positions["rsigma-tenants-globex-events"],
                SourcePosition {
                    sequence: 3,
                    timestamp: 90,
                }
            );
        }
    }

    #[cfg(not(feature = "daemon-nats"))]
    #[test]
    fn auto_without_nats_restores() {
        assert!(decide_state_restore(StateRestoreMode::Auto, None));
    }
}
