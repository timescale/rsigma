//! Daemon subcommand: long-running detection service.
//!
//! Hosts the `DaemonArgs` clap struct, the `cmd_daemon` entry point, and the
//! input-format / timezone parsing helpers that used to live in `main.rs`.

use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;

use clap::parser::ValueSource;
use clap::{ArgMatches, Args};

use crate::config;
use crate::daemon;
use crate::exit_code;
use rsigma_eval::{SchemaClassifier, load_schema_config, resolve_builtin_pipeline};
use rsigma_runtime::{PipelineRef, RulesetBinding};

/// Arguments for `rsigma engine daemon` (and the deprecated `rsigma daemon`).
#[derive(Args, Debug)]
pub(crate) struct DaemonArgs {
    /// Path to a YAML config file. Overrides config-file discovery
    /// (./rsigma.yaml, ~/.config/rsigma/config.yaml, the system config).
    /// CLI flags still take precedence over config-file values.
    #[arg(long = "config", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Print the effective config (defaults < file < env) and exit without
    /// starting the daemon. CLI flags override these values at runtime.
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Start even when config discovery skipped the system or user config
    /// file because another account could have written it. Without this
    /// flag the daemon refuses to run without the operator's own settings.
    #[arg(long = "allow-skipped-config")]
    pub allow_skipped_config: bool,

    /// Path to a Sigma rule file or directory of rules.
    /// Required unless supplied via `daemon.rules` in the config file.
    #[arg(short, long)]
    pub rules: Option<PathBuf>,

    /// Named rulesets from the configuration to evaluate side by side.
    #[arg(
        long = "ruleset",
        value_name = "NAME",
        conflicts_with = "rules",
        action = clap::ArgAction::Append
    )]
    pub rulesets: Vec<String>,

    /// Effective ruleset entries, including config-file schema bindings.
    #[arg(skip)]
    pub ruleset_entries: Vec<crate::config::RulesetEntryPartial>,

    /// Processing pipeline(s) to apply. Accepts builtin names (ecs_windows, sysmon) or YAML file paths
    #[arg(short = 'p', long = "pipeline")]
    pub pipelines: Vec<PathBuf>,

    /// jq filter to extract the event payload from each JSON object
    #[arg(long = "jq", conflicts_with = "jsonpath")]
    pub jq: Option<String>,

    /// JSONPath (RFC 9535) query to extract the event payload
    #[arg(long = "jsonpath", conflicts_with = "jq")]
    pub jsonpath: Option<String>,

    /// Include the full event JSON in each detection match output
    #[arg(long = "include-event")]
    pub include_event: bool,

    /// Pretty-print JSON output
    #[arg(long)]
    pub pretty: bool,

    /// Address for the health, metrics, and API server. A TCP `host:port`
    /// (default 127.0.0.1:9090), or on Unix `unix:///path/to.sock` for a
    /// permission-gated local socket (TLS is rejected on a unix:// address;
    /// the socket file is the trust boundary).
    #[arg(long = "api-addr", default_value = config::defaults::API_ADDR)]
    pub api_addr: String,

    /// Require bearer-token authentication on the API, with the named
    /// environment variable holding the single accepted token (full admin
    /// permissions). The flag names the variable; the secret itself stays
    /// out of the command line and config files. For per-token roles and
    /// granular permissions use the `daemon.api.auth` config block instead
    /// (the flag and the block are mutually exclusive). `GET /healthz` and
    /// `GET /readyz` always stay open.
    #[arg(long = "api-token-env", value_name = "ENV_VAR")]
    pub api_token_env: Option<String>,

    /// Accept this `Host` header value (a host name or `host:port`) on a TCP
    /// API listener, in addition to `localhost`, `127.0.0.1`, `::1`, and a
    /// specific bind IP. Repeatable. `*` accepts every host and needs every
    /// route except `/healthz` and `/readyz` to require a token or client
    /// certificate. Without it, such a non-loopback listener accepts every
    /// host; one with `anonymous_permissions` accepts only the hosts above.
    /// Requests whose `Origin` names another site are refused either way.
    /// Config key: `daemon.api.allowed_hosts`.
    #[arg(long = "api-allowed-host", value_name = "HOST")]
    pub api_allowed_hosts: Vec<String>,

    /// Open connections the API serves at once. Further clients wait until a
    /// connection closes. Config key: `daemon.api.max_connections`.
    #[arg(
        long = "api-max-connections",
        value_name = "N",
        default_value_t = config::defaults::API_MAX_CONNECTIONS,
        value_parser = at_least_one()
    )]
    pub api_max_connections: usize,

    /// How long the API waits for a client's first bytes, each request head
    /// (including the next request on an idle keep-alive connection), and
    /// each chunk of a request body before closing the connection (e.g.
    /// `30s`). Config key: `daemon.api.read_timeout`.
    #[arg(
        long = "api-read-timeout",
        value_name = "DURATION",
        default_value = config::defaults::API_READ_TIMEOUT
    )]
    pub api_read_timeout: String,

    /// Suppression window for correlation alerts (e.g. 5m, 1h, 30s)
    #[arg(long = "suppress")]
    pub suppress: Option<String>,

    /// Action after correlation fires: 'alert' (default) or 'reset'
    #[arg(long = "action", value_parser = ["alert", "reset"])]
    pub action: Option<String>,

    /// Emit output for rules referenced by correlations, including
    /// correlations that feed another correlation
    #[arg(long = "emit-detections")]
    pub emit_detections: bool,

    /// Deprecated: correlation-only detection output is suppressed by default
    #[arg(long = "no-detections", conflicts_with = "emit_detections")]
    pub no_detections: bool,

    /// Correlation event mode: none, full, or refs
    #[arg(long = "correlation-event-mode", default_value = config::defaults::CORRELATION_EVENT_MODE)]
    pub correlation_event_mode: String,

    /// Max events per correlation window group
    #[arg(long = "max-correlation-events", default_value_t = config::defaults::MAX_CORRELATION_EVENTS)]
    pub max_correlation_events: usize,

    /// Hard cap on correlation state entries across all correlations and
    /// group keys. When reached, the stalest entries are evicted down to
    /// 90% capacity and a warning is logged. Absence groups with a pending
    /// deadline do not count; `--max-absence-entries` bounds them.
    #[arg(long = "max-state-entries", default_value_t = config::defaults::MAX_STATE_ENTRIES)]
    pub max_state_entries: usize,

    /// Hard cap on absence groups with a pending obligation or an armed
    /// deadman. A hit that would make a group pending at the cap is refused
    /// and counted. Must not exceed `--max-state-entries`; left at its
    /// default, it follows a lower `--max-state-entries`.
    #[arg(long = "max-absence-entries", default_value_t = config::defaults::MAX_ABSENCE_ENTRIES)]
    pub max_absence_entries: usize,

    /// How long an absence deadline may be held while its negated source lags
    /// (e.g. 10m). 0s never holds a deadline.
    #[arg(long = "absence-max-lag", default_value = "0s")]
    pub absence_max_lag: String,

    /// How long after its deadline a fired absence alert can be retracted by a
    /// late negated hit (e.g. 1h). Unset disables retraction.
    #[arg(long = "absence-retract")]
    pub absence_retract: Option<String>,

    /// Event-time reorder window for correlation input (e.g. 30s).
    #[arg(long = "reorder-window", default_value = "0s")]
    pub reorder_window: String,

    /// Maximum correlation events held for reordering, across all tenants.
    #[arg(long = "max-reorder-events", default_value_t = 100_000)]
    pub max_reorder_events: usize,

    /// Stall a watched tenant that delivers no input for this long (e.g. 30s).
    #[arg(long = "stall-after")]
    pub stall_after: Option<String>,

    /// Maintenance window file (`windows:` plus API limits).
    #[arg(long = "maintenance")]
    pub maintenance: Option<std::path::PathBuf>,

    /// Cap on retained entries within a single correlation group's window
    /// state. Bounds within-window growth of chatty groups; oldest entries
    /// are dropped (session windows keep their span anchor). Unset = 10000,
    /// raised for count conditions with a larger threshold.
    #[arg(long = "max-group-entries")]
    pub max_group_entries: Option<usize>,

    /// How far an event timestamp may be ahead of the wall clock (e.g. 5m,
    /// 1h). Events further ahead are skipped for correlation and counted in
    /// rsigma_correlation_future_events_skipped_total; a smaller lead is
    /// clamped to the wall clock.
    #[arg(long = "max-future-skew", default_value = config::defaults::MAX_FUTURE_SKEW)]
    pub max_future_skew: String,

    /// Enable logical multi-tenancy. Startup-only; requires bearer-token auth
    /// and a tenant binding on every input source.
    #[arg(long = "tenancy")]
    pub tenancy: bool,

    /// Per-tenant correlation state cap. Requires `--tenancy` or
    /// `daemon.tenancy.enabled`.
    #[arg(long = "max-tenant-state")]
    pub max_tenant_state: Option<usize>,

    /// Event field name(s) for timestamp extraction in correlations
    #[arg(long = "timestamp-field")]
    pub timestamp_fields: Vec<String>,

    /// Path to SQLite database for persisting correlation state across restarts.
    /// When set, state is loaded on startup and saved periodically + on shutdown.
    #[arg(long = "state-db")]
    pub state_db: Option<PathBuf>,

    /// Interval in seconds between periodic state snapshots (default: 30).
    /// Only meaningful when --state-db is set.
    #[arg(long = "state-save-interval", default_value_t = config::defaults::STATE_SAVE_INTERVAL, value_parser = clap::value_parser!(u64).range(1..))]
    pub state_save_interval: u64,

    /// Event input source. Supported schemes: `stdin`, `http`,
    /// `nats://<host>:<port>/<subject>`, and on Unix `unix:///path/to.sock`
    /// (newline-delimited events over a Unix domain socket).
    #[arg(long = "input", default_value = config::defaults::INPUT_SOURCE)]
    pub input: String,

    /// How a stdin input ends. 'batch' (default): exit at end of input with
    /// the batch result as the exit code. 'stream': keep running after end
    /// of input until a shutdown signal, and exit 0 like the other inputs.
    /// Ignored for other inputs.
    #[arg(long = "stdin-mode", default_value = config::defaults::STDIN_MODE,
           value_parser = ["batch", "stream"])]
    pub stdin_mode: String,

    /// Detection output sink (can be repeated for fan-out).
    /// Supported schemes: `stdout`, `file://<path>`,
    /// `nats://<host>:<port>/<subject>`, `otlp(s)://<host>:<port>` (OTLP/gRPC),
    /// `otlphttp(s)://<host>:<port>` (OTLP/HTTP); the `s` variants use TLS.
    /// On Unix, `unix:///path/to.sock` writes NDJSON to a local socket.
    /// Query params: `?on_full=drop` (best-effort), `?format=ndjson|ocsf`
    /// (OCSF Detection Finding JSON; stdout, file, NATS, and unix sinks only),
    /// `?compression=gzip` (OTLP), and for TLS `?ca=`, `?client_cert=`,
    /// `?client_key=` (PEM paths, the last two for mutual TLS) and
    /// `?tls_domain=` (SNI override).
    #[arg(long = "output", default_value = config::defaults::STDOUT_SINK)]
    pub output: Vec<String>,

    /// Bounded channel capacity for source→engine and engine→sink queues.
    /// Higher values absorb bursts; lower values apply back-pressure sooner.
    #[arg(long = "buffer-size", default_value_t = config::defaults::BUFFER_SIZE,
          value_parser = at_least_one())]
    pub buffer_size: usize,

    /// Most log records one OTLP request (`POST /v1/logs` or gRPC) may carry.
    /// A request with more is refused before it is decoded, with HTTP 413 or
    /// gRPC `RESOURCE_EXHAUSTED`.
    #[cfg(feature = "daemon-otlp")]
    #[arg(long = "otlp-max-records", default_value_t = config::defaults::OTLP_MAX_RECORDS,
          value_parser = at_least_one())]
    pub otlp_max_records: usize,

    /// Maximum events to process per engine lock acquisition.
    /// Enables parallel detection and amortizes mutex overhead under load.
    /// Capped at `--buffer-size`.
    #[arg(long = "batch-size", default_value_t = config::defaults::BATCH_SIZE,
          value_parser = at_least_one())]
    pub batch_size: usize,

    /// Tokio worker threads for ingestion, the API, and sink delivery.
    /// Defaults to Tokio's default (`TOKIO_WORKER_THREADS`, else one per
    /// CPU core).
    #[arg(long = "worker-threads", value_parser = at_least_one())]
    pub worker_threads: Option<usize>,

    /// Threads in the pool that runs parallel parsing and detection.
    /// Defaults to `RAYON_NUM_THREADS`, else one per CPU core.
    #[arg(long = "detect-threads", value_parser = at_least_one())]
    pub detect_threads: Option<usize>,

    /// Detection batches evaluated concurrently, 1 to 8. Defaults to
    /// `RSIGMA_DETECT_INFLIGHT`, else a depth that scales with the detection
    /// threads. Always 1 when correlation rules are loaded.
    #[arg(long = "detect-inflight",
          value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=8))]
    pub detect_inflight: Option<usize>,

    /// Seconds to wait for in-flight events to drain on shutdown (default: 5).
    #[arg(long = "drain-timeout", default_value_t = config::defaults::DRAIN_TIMEOUT)]
    pub drain_timeout: u64,

    /// Max delivery retries per sink before a result is routed to the DLQ.
    #[arg(long = "sink-retry-max", default_value_t = config::defaults::SINK_RETRY_MAX)]
    pub retry_max: u32,

    /// Base backoff in milliseconds for the first sink delivery retry.
    #[arg(long = "sink-backoff-base-ms", default_value_t = config::defaults::SINK_BACKOFF_BASE_MS)]
    pub backoff_base_ms: u64,

    /// Backoff ceiling in milliseconds for sink delivery retries.
    #[arg(long = "sink-backoff-max-ms", default_value_t = config::defaults::SINK_BACKOFF_MAX_MS)]
    pub backoff_max_ms: u64,

    /// Max results drained into one sink delivery batch.
    #[arg(long = "sink-batch-max", default_value_t = config::defaults::SINK_BATCH_MAX,
          value_parser = at_least_one())]
    pub batch_max: usize,

    /// Time in milliseconds a partial sink batch waits for more results before
    /// it is delivered. 0 delivers at once.
    #[arg(long = "sink-batch-flush-ms", default_value_t = config::defaults::SINK_BATCH_FLUSH_MS)]
    pub batch_flush_ms: u64,

    /// Dead-letter queue target for events that fail processing.
    /// Accepts the same schemes as `--output` (`stdout`, `file://<path>`,
    /// `nats://<host>:<port>/<subject>`, and on Unix `unix:///path/to.sock`).
    /// When not set, failed events are logged and discarded.
    #[arg(long = "dlq")]
    pub dlq: Option<String>,

    /// Input log format for event parsing.
    /// auto: try JSON → syslog → plain (default).
    /// Explicit: json, syslog, plain, logfmt (requires logfmt feature),
    /// cef (requires cef feature).
    #[arg(long = "input-format", default_value = config::defaults::INPUT_FORMAT)]
    pub input_format: String,

    /// Default timezone offset for RFC 3164 syslog (e.g. +05:00, -08:00).
    /// Only used when --input-format is syslog or auto. Defaults to UTC.
    #[arg(long = "syslog-tz", default_value = config::defaults::SYSLOG_TZ)]
    pub syslog_tz: String,

    /// Strip a leading UTF-8 BOM from RFC 5424 syslog messages. On by
    /// default (RFC 5424 treats the BOM as an encoding marker, not content);
    /// pass `--syslog-strip-bom false` to keep it. Only relevant for
    /// syslog/auto input.
    #[arg(long = "syslog-strip-bom", default_value_t = true, action = clap::ArgAction::Set)]
    pub syslog_strip_bom: bool,

    #[cfg(feature = "daemon-nats")]
    #[command(flatten)]
    pub nats: NatsConnectArgs,

    /// Replay from a specific JetStream sequence number.
    #[cfg(feature = "daemon-nats")]
    #[arg(long = "replay-from-sequence", conflicts_with_all = ["replay_from_time", "replay_from_latest"])]
    pub replay_from_sequence: Option<u64>,

    /// Replay one tenant's stream from a JetStream sequence number of that
    /// stream, as `<TENANT>=<SEQ>`; repeat it for each tenant to replay. Only
    /// with `daemon.input.nats_tenants`, whose tenants each read their own
    /// stream; the other tenants resume.
    #[cfg(feature = "daemon-nats")]
    #[arg(
        long = "tenant-replay-from-sequence",
        value_name = "TENANT=SEQ",
        conflicts_with_all = ["replay_from_sequence", "replay_from_time", "replay_from_latest"]
    )]
    pub tenant_replay_from_sequence: Vec<String>,

    /// Replay from a specific timestamp (ISO 8601, e.g. 2024-01-15T10:00:00Z).
    #[cfg(feature = "daemon-nats")]
    #[arg(long = "replay-from-time", conflicts_with_all = ["replay_from_sequence", "replay_from_latest"])]
    pub replay_from_time: Option<String>,

    /// Start from the latest message, skipping stream history.
    #[cfg(feature = "daemon-nats")]
    #[arg(long = "replay-from-latest", conflicts_with_all = ["replay_from_sequence", "replay_from_time"])]
    pub replay_from_latest: bool,

    /// Clear correlation state on startup. When used with --replay-from-*,
    /// forces a clean slate even if the replay starts after the stored position.
    #[arg(long = "clear-state", conflicts_with = "keep_state")]
    pub clear_state: bool,

    /// Force restore correlation state even during replay. Use when you know
    /// the replay starts after the last processed position (forward catch-up)
    /// and want to preserve cross-boundary correlation windows.
    #[arg(long = "keep-state", conflicts_with = "clear_state")]
    pub keep_state: bool,

    /// Behavior when no timestamp field is found in an event.
    /// 'wallclock' (default): use wall-clock time for correlation windows.
    /// 'skip': run detections but skip correlation state updates for that
    /// event. Recommended for forensic replay of logs without timestamps.
    #[arg(long = "timestamp-fallback", default_value = config::defaults::TIMESTAMP_FALLBACK,
           value_parser = ["wallclock", "skip"])]
    pub timestamp_fallback: String,

    /// Consumer group name for NATS JetStream load balancing.
    /// Multiple daemon instances using the same group name share the
    /// workload via a single durable pull consumer.
    #[cfg(feature = "daemon-nats")]
    #[arg(long = "consumer-group", env = "RSIGMA_CONSUMER_GROUP")]
    pub consumer_group: Option<String>,

    /// Allow include directives to reference remote (HTTP/NATS) sources.
    /// By default, includes are restricted to local sources (file/command)
    /// for security. Use this flag to opt in to remote include resolution.
    #[arg(long = "allow-remote-include")]
    pub allow_remote_include: bool,

    /// Refuse to load a rule set in which any rule fails to parse. At
    /// startup the daemon exits; on reload the current rules stay active.
    /// Without it, rules that fail to parse are logged and skipped, and only
    /// a load in which every rule fails is refused.
    #[arg(long = "strict-rules")]
    pub strict_rules: bool,

    /// What to do with rules that fill `expand` placeholders from event
    /// fields at match time, which an event without those fields never
    /// matches: `allow` loads them silently, `warn` (the default) logs one
    /// warning per rule on every load, and `reject` refuses the load as for a
    /// compile error (at startup the daemon exits; on reload the current
    /// rules stay active).
    #[arg(long = "runtime-placeholders", value_name = "POLICY", value_parser = ["allow", "warn", "reject"], default_value = config::defaults::RUNTIME_PLACEHOLDERS)]
    pub runtime_placeholders: String,

    /// Steps one rule evaluation may spend on runtime placeholder and
    /// `fieldref` comparisons. A comparison that runs out is undecided: a
    /// rule left undecided fires with `evaluation: undecided_budget`
    /// (counted in `rsigma_eval_undecided_total`), and a filter left
    /// undecided does not suppress the detection; each evaluation that ran
    /// out counts in `rsigma_runtime_placeholder_budget_exceeded_total` and
    /// is logged, naming the rule, on the 1st, 2nd, 4th, 8th, and so on.
    #[arg(long = "runtime-placeholder-budget", value_name = "STEPS", default_value_t = rsigma_eval::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET, value_parser = clap::value_parser!(u64).range(1..))]
    pub runtime_placeholder_budget: u64,

    /// HTTP egress policy applied to dynamic-source and enrichment HTTP clients.
    ///
    /// `default` (the default) blocks link-local addresses (which include
    /// `169.254.169.254` and `fe80::/10`) and known cloud-metadata
    /// addresses (`fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200`).
    /// Loopback and RFC1918 private addresses remain reachable so
    /// internal threat-intel APIs keep working. `strict` additionally blocks loopback and private,
    /// recommended for hardened deployments that have no legitimate
    /// internal HTTP target. `permissive` allows every resolved
    /// address; use only in tightly controlled environments where every
    /// source / enricher URL has been vetted.
    ///
    /// The policy is enforced at DNS resolution time inside the
    /// daemon's HTTP clients, so DNS rebinding cannot defeat
    /// host-string checks, and on IP-literal request URLs and every
    /// redirect hop, which skip DNS. Behind an HTTP proxy
    /// (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`) hostnames are resolved
    /// by the proxy, so only IP literals and redirect targets are checked.
    #[arg(long = "egress-policy", value_parser = ["default", "strict", "permissive"], default_value = config::defaults::EGRESS_POLICY)]
    pub egress_policy: String,

    /// Enable bloom-filter pre-filtering of positive substring matchers.
    ///
    /// Off by default. When enabled, the engine builds a per-field bloom
    /// over every rule's `|contains` / `|startswith` / `|endswith`
    /// needles and short-circuits items whose field value cannot
    /// possibly contain a needle trigram. The probe costs ~1 µs per
    /// event, so this only pays off on rule sets where most events do
    /// NOT match any pattern (e.g. high-volume telemetry against
    /// substring-heavy threat-intel rules). Run the
    /// `eval_bloom_rejection` benchmark on representative data before
    /// flipping this on in production.
    #[arg(long = "bloom-prefilter")]
    pub bloom_prefilter: bool,

    /// Match-detail verbosity for detection output: off (default),
    /// summary, or full. `summary` adds the matcher kind, selection, and
    /// case sensitivity (and reports keyword and absence matches); `full`
    /// also records the matched pattern. Higher levels enlarge each
    /// detection line; `off` keeps the historical `{ field, value }` shape.
    #[arg(long = "match-detail", value_parser = ["off", "summary", "full"], default_value = "off")]
    pub match_detail: String,

    /// Memory budget (in bytes) for the bloom index. Defaults to 1 MB
    /// (1048576). Lower the cap on memory-constrained deployments;
    /// raise it for very large rule sets where the default starts
    /// evicting useful filters. Has no effect unless
    /// `--bloom-prefilter` is set.
    #[arg(long = "bloom-max-bytes")]
    pub bloom_max_bytes: Option<usize>,

    /// Enable opt-in observation of every event's field keys so the
    /// daemon can answer two coverage questions over its admin API:
    /// which fields appear in events but are never referenced by any
    /// loaded rule (gap signal), and which fields are referenced by
    /// rules but have never appeared in an event (broken coverage).
    ///
    /// Off by default. When set, an in-memory counter records the field
    /// keys of every event evaluated by the engine task; the counter is
    /// hard-capped by `--observe-fields-max-keys` and surfaced via the
    /// `/api/v1/fields`, `/api/v1/fields/unknown`, and
    /// `/api/v1/fields/missing` endpoints (plus
    /// `DELETE /api/v1/fields/observer` to reset).
    #[arg(long = "observe-fields")]
    pub observe_fields: bool,

    /// Hard ceiling on the number of distinct field names tracked by
    /// the field observer. Once the ceiling is reached, new keys are
    /// dropped (and counted via
    /// `rsigma_fields_observer_overflow_dropped_total`); existing keys
    /// keep incrementing. Default: 10000. Has no effect unless
    /// `--observe-fields` is set.
    #[arg(long = "observe-fields-max-keys", default_value_t = config::defaults::OBSERVE_FIELDS_MAX_KEYS)]
    pub observe_fields_max_keys: usize,

    /// Enable the opt-in schema observer.
    ///
    /// Off by default. When set, the engine task classifies every event by
    /// schema (ECS, Sysmon, Windows Event Log, CEF, OCSF, ...) and surfaces
    /// the per-schema breakdown and unknown rate via `GET /api/v1/schemas`
    /// plus the `rsigma_events_by_schema_total` and
    /// `rsigma_events_unknown_schema_total` metrics.
    #[arg(long = "observe-schemas")]
    pub observe_schemas: bool,

    /// Enable schema signature discovery sampling (implies `--observe-schemas`).
    ///
    /// Off by default. When set, the schema observer also records the redacted
    /// field-key shapes of unrecognized events (no match, or the low-specificity
    /// `generic_json` catch-all) so `GET /api/v1/schemas/suggestions` can mine
    /// them into candidate signatures and the `rsigma_unknown_schema_clusters`
    /// gauge tracks how many distinct schemas discovery would propose.
    #[arg(long = "discover-schemas")]
    pub discover_schemas: bool,

    /// Path to a YAML file of user-defined schema signatures, merged over the
    /// built-ins, and (with `--schema-routing`) the `routing:` bindings. Used
    /// by `--observe-schemas` and `--schema-routing`.
    #[arg(long = "schema-config", value_name = "PATH")]
    pub schema_config: Option<PathBuf>,

    /// Classify each event and route it to the pipeline-set bound to its
    /// schema (instead of applying one pipeline set to every event). Bindings
    /// come from the `routing:` section of `--schema-config`. Detections feed a
    /// single shared correlation store, so the same entity correlates across
    /// schemas.
    #[arg(long = "schema-routing")]
    pub schema_routing: bool,

    /// Opt-in, gated per-schema rule partitioning (with `--schema-routing`):
    /// compile each platform-locked per-schema engine with only the rules whose
    /// product can apply, cutting the N-copies memory cost. Off by default.
    #[arg(long = "schema-partition-rules")]
    pub schema_partition_rules: bool,

    /// Override the `on_unknown` policy for events that match no schema:
    /// `warn`, `drop`, `passthrough`, or `error`. Defaults to the config value
    /// (or `warn`). Used with `--schema-routing`.
    #[arg(long = "on-unknown", value_name = "POLICY")]
    pub on_unknown: Option<String>,

    /// Enable conflict-based logsource pruning: skip rules whose
    /// product/service/category cannot apply to the event's logsource. Opt-in
    /// and fail-open; an event with no logsource is evaluated against every
    /// rule.
    #[arg(long = "logsource-routing")]
    pub logsource_routing: bool,

    /// Event field names each logsource dimension is read from, as
    /// `product=...,service=...,category=...` (defaults to the literal field
    /// names). Used with `--logsource-routing`.
    #[arg(long = "logsource-field-map", value_name = "MAP")]
    pub logsource_field_map: Option<String>,

    /// Static event logsource applied when the field is absent, as
    /// `product=windows,service=...,category=...`, for a single-source
    /// pipeline. Used with `--logsource-routing`.
    #[arg(long = "event-logsource", value_name = "LOGSOURCE")]
    pub event_logsource: Option<String>,

    /// Enable the cross-rule Aho-Corasick pre-filter (daachorse-index).
    ///
    /// Off by default. When enabled, the engine builds a single
    /// per-field `DoubleArrayAhoCorasick` over every rule's positive
    /// substring needles and drops AC-prunable rules (pure positive
    /// substring detections, no negation) from the candidate set when
    /// none of their patterns match the event. Pays off only on rule
    /// sets > ~5K rules with many shared substring patterns
    /// (threat-intel feeds, IOC packs). For smaller rule sets the
    /// per-rule Aho-Corasick matcher is already optimal. Build time
    /// scales linearly with total pattern count; pattern count per
    /// field is capped at 100K. Available when compiled with the
    /// `daachorse-index` Cargo feature.
    #[cfg(feature = "daachorse-index")]
    #[arg(long = "cross-rule-ac")]
    pub cross_rule_ac: bool,

    /// Path to a YAML file declaring post-evaluation enrichers.
    ///
    /// When set, every `EvaluationResult` produced by the engine flows
    /// through the configured enrichment pipeline (one or more of
    /// `template` / `lookup` / `http` / `command` primitives, plus any
    /// bespoke types registered via `register_builtin`) before being
    /// written to the sink. See the `Enrichers` section in the
    /// `rsigma-cli` README for the YAML schema and recipes.
    ///
    /// The validator runs at startup: a config that references the
    /// wrong template namespace (e.g. `${correlation.*}` inside a
    /// `kind: detection` enricher), declares an unknown `type:`, or
    /// has a malformed `scope:` rejects the daemon with a clear error.
    #[arg(long = "enrichers", value_name = "PATH")]
    pub enrichers: Option<PathBuf>,

    /// Local STIX store root for `type: stix` enrichers (`stix-enrich` feature).
    ///
    /// Same on-disk layout as `rsigma taxii sync --store`.
    /// Reloaded from disk on enricher hot-reload (SIGHUP / file watcher /
    /// `POST /api/v1/reload`) so `taxii sync` updates are visible without
    /// restarting the daemon.
    #[cfg(feature = "stix-enrich")]
    #[arg(long = "stix-store", value_name = "DIR")]
    pub stix_store: Option<PathBuf>,

    /// Parse MITRE ATT&CK and other custom SDOs when loading `--stix-store`
    /// (`stix-enrich` feature). Required when the store was populated with
    /// `taxii sync --allow-custom` or `taxii store --allow-custom`.
    #[cfg(feature = "stix-enrich")]
    #[arg(long = "stix-store-allow-custom")]
    pub stix_store_allow_custom: bool,

    /// Path to a YAML file declaring the alert pipeline (dedup, grouping,
    /// silencing, inhibition).
    ///
    /// When set, every `EvaluationResult` flows through the alert pipeline
    /// after enrichment and before the sinks. It deduplicates results by a
    /// configurable fingerprint, collapsing repeats into one active alert
    /// that re-emits on `repeat_interval` and resolves after
    /// `resolve_timeout`. Hot-reloaded on `SIGHUP`, file-watcher changes,
    /// and `POST /api/v1/reload`; a failed reload keeps the previous
    /// pipeline active. Selector and scope errors reject the daemon at
    /// startup with a clear message pointing at the offending field.
    #[arg(long = "alert-pipeline", value_name = "PATH")]
    pub alert_pipeline: Option<PathBuf>,

    /// Risk-based alerting config file.
    ///
    /// When set, every in-scope `EvaluationResult` flows through the risk
    /// layer after enrichment and before the alert pipeline. It annotates
    /// each firing with a risk score and one or more risk objects
    /// (entities), accumulates risk per entity over a sliding window, and
    /// emits a high-fidelity risk incident when an entity crosses a score
    /// or ATT&CK-tactic-count threshold. Hot-reloaded on `SIGHUP`,
    /// file-watcher changes, and `POST /api/v1/reload`; a failed reload
    /// keeps the previous config active. Selector, scope, and score errors
    /// reject the daemon at startup with a message pointing at the
    /// offending field.
    #[arg(long = "risk", value_name = "PATH")]
    pub risk: Option<PathBuf>,

    /// Webhook config file(s) or directory of webhook config files.
    ///
    /// Repeatable. Declares template-driven HTTP output sinks: each
    /// detection / correlation result that matches a webhook's `kind` and
    /// `scope` renders a templated URL, headers, and JSON body and POSTs it.
    /// A file path loads one YAML file with a top-level `webhooks:` block; a
    /// directory loads all `*.yml`/`*.yaml` files in it, alphabetically.
    ///
    /// Webhooks are best-effort (at-most-once): undeliverable results land in
    /// the `--dlq`, never blocking the durable sinks. The validator runs at
    /// startup and rejects an unknown `kind`, a cross-namespace template, a
    /// missing `url`, or a malformed retry/rate-limit setting.
    #[arg(long = "webhook", value_name = "FILE_OR_DIR")]
    pub webhooks: Vec<PathBuf>,

    /// External source file(s) or directory of source files.
    ///
    /// Repeatable. Loads dynamic source declarations independently of
    /// any pipeline file. A file path loads one YAML file with a
    /// top-level `sources:` block; a directory path loads all
    /// `*.yml`/`*.yaml` files in it, alphabetically.
    ///
    /// Source IDs must be unique across all `--source` files and all
    /// pipeline-embedded `sources:` blocks; collisions are a startup
    /// error.
    #[arg(long = "source", value_name = "FILE_OR_DIR")]
    pub sources: Vec<PathBuf>,

    /// Enable the live event tap (`GET /api/v1/tap`).
    ///
    /// The tap is disabled by default because it can exfiltrate live event
    /// traffic. This flag turns it on for this run; it can also be enabled
    /// with `daemon.tap.enabled: true`. Expose the admin API only behind mTLS.
    /// The tuning keys (`buffer_events`, `max_sessions`, `max_duration`) are
    /// config-file-only under `daemon.tap`.
    #[arg(long = "enable-tap")]
    pub enable_tap: bool,

    /// Enable the live detection tail (`GET /api/v1/detections/stream`).
    ///
    /// The tail is disabled by default. This flag turns it on for this run;
    /// it can also be enabled with `daemon.tail.enabled: true`. The tuning
    /// keys (`buffer_events`, `max_sessions`) are config-file-only under
    /// `daemon.tail`.
    #[arg(long = "enable-tail")]
    pub enable_tail: bool,

    /// Enable the triage feedback loop (`POST`/`GET /api/v1/dispositions`).
    ///
    /// Disabled by default. This flag turns it on for this run; it can also be
    /// enabled with `daemon.dispositions.enabled: true`. The tuning keys
    /// (`window`, `numerator`, `min_sample`, `source`) are config-file-only
    /// under `daemon.dispositions`.
    #[arg(long = "enable-dispositions")]
    pub enable_dispositions: bool,

    /// Pull dispositions from a dynamic-source file (file, HTTP, or NATS).
    ///
    /// Points at a sources YAML file (the same format as `--source`) whose
    /// payload is the disposition records (NDJSON or a JSON array). Refreshed
    /// per the source's policy; redelivery is idempotent. Implies the loop is
    /// enabled. Overrides `daemon.dispositions.source`.
    #[arg(long = "disposition-source", value_name = "PATH")]
    pub disposition_source: Option<PathBuf>,

    /// Enable verdict-driven evidence capture.
    ///
    /// Disabled by default and startup-only. This flag turns it on for this
    /// run; it can also be enabled with `daemon.capture.enabled: true`.
    /// Requires dispositions and a `group_by` alert pipeline. The remaining
    /// keys, including `spool_dir`, are config-file-only under `daemon.capture`.
    #[arg(long = "enable-capture")]
    pub enable_capture: bool,

    // ---------------------------------------------------------------
    // TLS (requires the `daemon-tls` build feature)
    // ---------------------------------------------------------------
    /// PEM-encoded TLS certificate (chain) for the API listener.
    ///
    /// When set together with `--tls-key`, the daemon terminates TLS
    /// for the HTTP REST API, the Prometheus `/metrics` endpoint, and
    /// (with `daemon-otlp`) both OTLP/HTTP and OTLP/gRPC on the same
    /// `--api-addr`. The leaf certificate and any intermediates may be
    /// concatenated in a single PEM file.
    ///
    /// Hot-reloaded on SIGHUP without dropping inflight connections.
    #[cfg(feature = "daemon-tls")]
    #[arg(long = "tls-cert", value_name = "PATH", requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,

    /// PEM-encoded TLS private key for the API listener.
    ///
    /// PKCS#8, PKCS#1 (RSA), and SEC1 (EC) formats are accepted.
    /// Encrypted keys are not supported yet; decrypt with
    /// `openssl rsa -in key.pem -out key-decrypted.pem` first.
    #[cfg(feature = "daemon-tls")]
    #[arg(long = "tls-key", value_name = "PATH", requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,

    /// Password for an encrypted `--tls-key`. Currently rejected at
    /// startup; reserved for a future release to keep the flag stable.
    #[cfg(feature = "daemon-tls")]
    #[arg(long = "tls-key-password", env = "RSIGMA_TLS_KEY_PASSWORD")]
    pub tls_key_password: Option<String>,

    /// PEM bundle of trusted CA certificates used to verify inbound
    /// client certificates (mutual TLS).
    ///
    /// When set, clients must present a certificate signed by one of
    /// the listed CAs or the TLS handshake is rejected with
    /// `bad certificate`. Useful for agent-to-daemon pinning.
    #[cfg(feature = "daemon-tls")]
    #[arg(long = "tls-client-ca", value_name = "PATH", requires = "tls_cert")]
    pub tls_client_ca: Option<PathBuf>,

    /// Minimum TLS protocol version accepted by the server.
    ///
    /// Default is `1.3`. Use `1.2` only for compatibility with legacy
    /// agents that cannot negotiate TLS 1.3.
    #[cfg(feature = "daemon-tls")]
    #[arg(
        long = "tls-min-version",
        value_name = "VERSION",
        default_value = config::defaults::TLS_MIN_VERSION
    )]
    pub tls_min_version: String,

    /// Key exchange policy for the API listener: `prefer-pq`, `require-pq`,
    /// or `cnsa2`. Config key: `daemon.api.tls.kx_policy`.
    #[cfg(feature = "daemon-tls")]
    #[arg(
        long = "tls-kx-policy",
        value_name = "POLICY",
        default_value = config::defaults::TLS_KX_POLICY
    )]
    pub tls_kx_policy: String,

    /// How long a client may take to complete the TLS handshake before the
    /// connection is closed (e.g. `10s`). Handshakes run off the accept path,
    /// so a stalled client never delays others. Config key:
    /// `daemon.api.tls.handshake_timeout`.
    #[cfg(feature = "daemon-tls")]
    #[arg(
        long = "tls-handshake-timeout",
        value_name = "DURATION",
        default_value = config::defaults::TLS_HANDSHAKE_TIMEOUT
    )]
    pub tls_handshake_timeout: String,

    /// Allow the daemon to bind a non-loopback `--api-addr` without TLS.
    ///
    /// By default the daemon refuses to start on a public address
    /// (`0.0.0.0`, `::`, or any non-loopback IP) unless either
    /// `--tls-cert`/`--tls-key` is supplied (in a `daemon-tls` build) or this
    /// flag is set. Loopback (`127.0.0.0/8`, `::1`) and `unix://` addresses
    /// are always allowed in plaintext.
    #[arg(long = "allow-plaintext")]
    pub allow_plaintext: bool,

    /// Allow the daemon to serve the API on a non-loopback `--api-addr`
    /// without authentication.
    ///
    /// By default the daemon refuses to start on a public address unless
    /// bearer tokens are configured (`--api-token-env` or `daemon.api.auth`),
    /// the listener requires client certificates (`--tls-client-ca`), or this
    /// flag is set. Use it only when an authenticating proxy or network policy
    /// fronts the daemon. Loopback and `unix://` addresses are always allowed.
    #[arg(long = "allow-unauthenticated")]
    pub allow_unauthenticated: bool,
}

/// NATS authentication and TLS flags, shared by every command that opens a
/// NATS connection: the daemon's input, sinks, dynamic sources, and control
/// subject, and the dynamic sources `pipeline resolve` and
/// `rule validate --resolve-sources` resolve.
#[cfg(feature = "daemon-nats")]
#[derive(clap::Args, Debug, Clone, Default)]
pub(crate) struct NatsConnectArgs {
    /// NATS credentials file (.creds) for JWT + NKey authentication.
    /// Also reads from NATS_CREDS environment variable.
    #[arg(long = "nats-creds", env = "NATS_CREDS")]
    pub nats_creds: Option<PathBuf>,

    /// NATS authentication token. Also reads from NATS_TOKEN.
    #[arg(long = "nats-token", env = "NATS_TOKEN", conflicts_with = "nats_creds")]
    pub nats_token: Option<String>,

    /// NATS username (requires --nats-password). Also reads from NATS_USER.
    #[arg(long = "nats-user", env = "NATS_USER", requires = "nats_password", conflicts_with_all = ["nats_creds", "nats_token"])]
    pub nats_user: Option<String>,

    /// NATS password (requires --nats-user). Also reads from NATS_PASSWORD.
    #[arg(long = "nats-password", env = "NATS_PASSWORD", requires = "nats_user")]
    pub nats_password: Option<String>,

    /// NATS NKey seed for authentication. Also reads from NATS_NKEY.
    #[arg(long = "nats-nkey", env = "NATS_NKEY", conflicts_with_all = ["nats_creds", "nats_token", "nats_user"])]
    pub nats_nkey: Option<String>,

    /// TLS client certificate for mutual TLS with NATS. Also requires TLS.
    #[arg(long = "nats-tls-cert", requires = "nats_tls_key")]
    pub nats_tls_cert: Option<PathBuf>,

    /// TLS client private key for mutual TLS with NATS.
    #[arg(long = "nats-tls-key", requires = "nats_tls_cert")]
    pub nats_tls_key: Option<PathBuf>,

    /// CA certificate (PEM) the NATS server's certificate must chain to,
    /// trusted instead of the system's roots. Also requires TLS.
    #[arg(long = "nats-tls-ca")]
    pub nats_tls_ca: Option<PathBuf>,

    /// Require TLS for NATS connections.
    #[arg(long = "nats-require-tls")]
    pub nats_require_tls: bool,
}

#[cfg(feature = "daemon-nats")]
impl NatsConnectArgs {
    /// The connection settings these flags describe, without a URL.
    pub(crate) fn connect_config(self) -> rsigma_runtime::NatsConnectConfig {
        rsigma_runtime::NatsConnectConfig {
            credentials_file: self.nats_creds,
            token: self.nats_token,
            username: self.nats_user,
            password: self.nats_password,
            nkey: self.nats_nkey,
            tls_client_cert: self.nats_tls_cert,
            tls_client_key: self.nats_tls_key,
            tls_ca: self.nats_tls_ca,
            require_tls: self.nats_require_tls,
            ..Default::default()
        }
    }
}

/// Entry point for `rsigma engine daemon` (and the deprecated `rsigma daemon`).
pub(crate) fn cmd_daemon(args: DaemonArgs, matches: &ArgMatches, ctx: crate::output::OutputCtx) {
    if let Err(exit) = run_daemon_blocking(args, matches, ctx, None, None, None, None) {
        exit.report();
        process::exit(exit.code);
    }
}

/// A daemon configuration error carrying the exact text the CLI prints.
fn config_error(message: impl Into<String>) -> daemon::DaemonExit {
    daemon::DaemonExit::new(exit_code::CONFIG_ERROR, message)
}

/// Apply `global.tls_client_kx_policy` for an embedded daemon, which `run`
/// never sees. The policy is process-wide, so a later daemon in the same
/// process must ask for the policy already installed.
fn install_embedded_tls_client_kx_policy(
    config_path: Option<&Path>,
) -> Result<(), daemon::DaemonExit> {
    use crate::tls_policy::TlsKxPolicy;
    let value = config::discovered_tls_client_kx_policy(config_path)
        .unwrap_or_else(|| TlsKxPolicy::PreferPq.as_str().to_string());
    let policy = TlsKxPolicy::parse("--tls-client-kx-policy", &value).map_err(config_error)?;
    crate::install_tls_client_kx_policy(policy).map_err(|_| {
        config_error(
            "the TLS client key exchange policy is process-wide and is already set to a different value; run daemons with different TLS client key exchange policies in separate processes",
        )
    })
}

/// Build the daemon configuration and run it, returning a failure instead of
/// exiting the process.
///
/// `fatal` is the channel spawned tasks report fatal failures on; `None`
/// creates one.
pub(crate) fn run_daemon_blocking(
    mut args: DaemonArgs,
    matches: &ArgMatches,
    ctx: crate::output::OutputCtx,
    shutdown: Option<daemon::server::ShutdownSource>,
    ready: Option<tokio::sync::oneshot::Sender<daemon::server::DaemonReady>>,
    embedded: Option<daemon::server::EmbeddedChannels>,
    fatal: Option<(
        tokio::sync::mpsc::Sender<daemon::DaemonExit>,
        tokio::sync::mpsc::Receiver<daemon::DaemonExit>,
    )>,
) -> Result<(), daemon::DaemonExit> {
    if ctx.explicit_format {
        ctx.warn_unsupported("engine daemon", "configured sink wire format");
    }
    if embedded.is_none() {
        if args.input == "embedded://" {
            return Err(config_error(
                "--input embedded:// is only available to embedded daemons",
            ));
        }
        if args.output.iter().any(|output| output == "embedded://") {
            return Err(config_error(
                "--output embedded:// is only available to embedded daemons",
            ));
        }
    }
    let base = config::try_load_and_merge(args.config.as_deref()).map_err(config_error)?;
    if args.dry_run {
        config::print_dry_run("daemon", &base);
        return Ok(());
    }
    config::try_refuse_skipped_operator_config(
        args.config.as_deref(),
        args.allow_skipped_config,
        "engine daemon",
    )
    .map_err(config_error)?;
    if embedded.is_some() {
        install_embedded_tls_client_kx_policy(args.config.as_deref())?;
    }
    // Resolve the config-file-only tap / tail tuning keys (and the
    // `--enable-*` flags) before `base` is moved into `apply_daemon_config`.
    let tap = resolve_tap_settings(&base, args.enable_tap)?;
    let tail = resolve_tail_settings(&base, args.enable_tail);
    let dispositions = resolve_disposition_settings(
        &base,
        args.enable_dispositions,
        args.disposition_source.clone(),
    )?;
    let capture = resolve_capture_settings(&base, args.enable_capture, dispositions.enabled)?;
    let api_auth = resolve_auth_settings(&base, args.api_token_env.clone())?;
    let api_token_env_used = args.api_token_env.is_some();
    let (tenancy, input_tenant, nats_tenants) =
        match daemon::tenancy::resolve_tenancy_settings(&base, args.tenancy, args.max_tenant_state)
        {
            Ok(values) => values,
            Err(message) => {
                return Err(config_error(format!("error: {message}")));
            }
        };
    let project_layer_loaded = config::load_layered(args.config.as_deref())
        .map(|loaded| loaded.project_layer_loaded)
        .unwrap_or(false);
    let state_db_from_config = base
        .daemon
        .as_ref()
        .and_then(|d| d.state.as_ref())
        .and_then(|s| s.db.as_ref());
    let has_state_db = args.state_db.is_some() || state_db_from_config.is_some();
    let operator = embedded
        .is_some()
        .then(|| config::operator_partial(args.config.as_deref()))
        .flatten()
        .and_then(|partial| partial.daemon);
    let config_sets_api_addr = operator
        .as_ref()
        .and_then(|d| d.api.as_ref())
        .is_some_and(|api| api.addr.is_some());
    let config_sets_input = operator
        .as_ref()
        .and_then(|d| d.input.as_ref())
        .is_some_and(|input| input.source.is_some());
    let config_sets_output = operator
        .as_ref()
        .and_then(|d| d.output.as_ref())
        .is_some_and(|output| output.sinks.is_some());
    let audit = resolve_audit_settings(&base, has_state_db)?;
    let watchlist_archive_max_age = resolve_watchlist_archive_max_age(&base)?;
    let tenancy_base = base.clone();
    apply_daemon_config(&mut args, matches, base)?;

    let cli_sets = |id: &str| {
        matches!(
            matches.value_source(id),
            Some(ValueSource::CommandLine | ValueSource::EnvVariable)
        )
    };
    // An embedded daemon reads and writes its host's channels unless the
    // flags or the config file choose an input, and writes them next to any
    // configured outputs. It serves the API only when asked to.
    let open_api = embedded.is_none() || cli_sets("api_addr") || config_sets_api_addr;
    if embedded.is_some() {
        if !cli_sets("input") && !config_sets_input {
            args.input = "embedded://".to_string();
        }
        if !cli_sets("output") && !config_sets_output {
            args.output = vec!["embedded://".to_string()];
        } else if !args.output.iter().any(|output| output == "embedded://") {
            args.output.push("embedded://".to_string());
        }
        if !open_api && args.input == "http" {
            return Err(config_error(
                "--input http needs --api-addr (or daemon.api.addr) in an embedded daemon",
            ));
        }
    }

    let ruleset_tenants = config_ruleset_tenants(&args.ruleset_entries)?;
    if let Err(message) = daemon::tenancy::validate_tenancy_from_config(
        &tenancy_base,
        &tenancy,
        input_tenant.as_ref(),
        &nats_tenants,
        &daemon::tenancy::ResolvedDaemonInputs {
            input_source: &args.input,
            sink_specs: &args.output,
            ruleset_tenants: &ruleset_tenants,
            alert_pipeline: args.alert_pipeline.as_deref(),
            risk: args.risk.as_deref(),
            enrichers: args.enrichers.as_deref(),
            webhooks: &args.webhooks,
            disposition_source: dispositions.source.is_some(),
        },
        project_layer_loaded,
        api_token_env_used,
    ) {
        return Err(config_error(format!("error: {message}")));
    }

    let DaemonArgs {
        config,
        dry_run: _,
        allow_skipped_config: _,
        rules: rules_opt,
        rulesets: _,
        ruleset_entries,
        pipelines: pipeline_paths,
        jq,
        jsonpath,
        include_event,
        pretty,
        api_addr,
        api_token_env: _,
        api_allowed_hosts,
        api_max_connections,
        api_read_timeout,
        suppress,
        action,
        emit_detections,
        no_detections,
        correlation_event_mode,
        max_correlation_events,
        max_state_entries,
        max_absence_entries,
        absence_max_lag,
        absence_retract,
        reorder_window,
        max_reorder_events,
        stall_after,
        maintenance,
        max_group_entries,
        max_future_skew,
        tenancy: _cli_tenancy,
        max_tenant_state: _cli_max_tenant_state,
        timestamp_fields,
        state_db,
        state_save_interval,
        input,
        stdin_mode,
        output,
        buffer_size,
        batch_size,
        #[cfg(feature = "daemon-otlp")]
        otlp_max_records,
        worker_threads,
        detect_threads,
        detect_inflight,
        drain_timeout,
        retry_max,
        backoff_base_ms,
        backoff_max_ms,
        batch_max,
        batch_flush_ms,
        dlq,
        input_format,
        syslog_tz,
        syslog_strip_bom,
        #[cfg(feature = "daemon-nats")]
            nats: nats_auth,
        #[cfg(feature = "daemon-nats")]
        replay_from_sequence,
        #[cfg(feature = "daemon-nats")]
        tenant_replay_from_sequence,
        #[cfg(feature = "daemon-nats")]
        replay_from_time,
        #[cfg(feature = "daemon-nats")]
        replay_from_latest,
        clear_state,
        keep_state,
        timestamp_fallback,
        #[cfg(feature = "daemon-nats")]
        consumer_group,
        allow_remote_include,
        strict_rules,
        runtime_placeholders,
        runtime_placeholder_budget,
        egress_policy,
        bloom_prefilter,
        match_detail,
        bloom_max_bytes,
        observe_fields,
        observe_fields_max_keys,
        observe_schemas,
        discover_schemas,
        schema_config,
        schema_routing,
        schema_partition_rules,
        on_unknown,
        logsource_routing,
        logsource_field_map,
        event_logsource,
        #[cfg(feature = "daachorse-index")]
        cross_rule_ac,
        enrichers,
        #[cfg(feature = "stix-enrich")]
        stix_store,
        #[cfg(feature = "stix-enrich")]
        stix_store_allow_custom,
        alert_pipeline,
        risk,
        webhooks,
        sources: source_paths,
        enable_tap: _,
        enable_tail: _,
        enable_dispositions: _,
        disposition_source: _,
        enable_capture: _,
        #[cfg(feature = "daemon-tls")]
        tls_cert,
        #[cfg(feature = "daemon-tls")]
        tls_key,
        #[cfg(feature = "daemon-tls")]
        tls_key_password,
        #[cfg(feature = "daemon-tls")]
        tls_client_ca,
        #[cfg(feature = "daemon-tls")]
        tls_min_version,
        #[cfg(feature = "daemon-tls")]
        tls_kx_policy,
        #[cfg(feature = "daemon-tls")]
        tls_handshake_timeout,
        allow_plaintext,
        allow_unauthenticated,
    } = args;

    let (rulesets, ruleset_classifier) = if ruleset_entries.is_empty() {
        (Vec::new(), None)
    } else {
        build_ruleset_bindings(
            ruleset_entries,
            config.as_deref(),
            &pipeline_paths,
            schema_config.as_deref(),
            schema_routing,
        )?
    };
    let rules_path = if rulesets.is_empty() {
        rules_opt.ok_or_else(|| {
            config_error(
                "error: no rules path; set --rules, --ruleset, daemon.rules, or daemon.rulesets in the config file",
            )
        })?
    } else {
        rules_opt.unwrap_or_default()
    };

    #[cfg(feature = "daemon-nats")]
    let replay_policy = if let Some(seq) = replay_from_sequence {
        rsigma_runtime::ReplayPolicy::FromSequence(seq)
    } else if let Some(ref ts) = replay_from_time {
        let t = time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
            .map_err(|e| config_error(format!("Invalid --replay-from-time '{ts}': {e}")))?;
        rsigma_runtime::ReplayPolicy::FromTime(t)
    } else if replay_from_latest {
        rsigma_runtime::ReplayPolicy::Latest
    } else {
        rsigma_runtime::ReplayPolicy::Resume
    };
    #[cfg(feature = "daemon-nats")]
    let nats_tenants = {
        let mut nats_tenants = nats_tenants;
        if let Err(message) = daemon::tenancy::apply_replay_sequences(
            replay_from_sequence,
            &tenant_replay_from_sequence,
            &mut nats_tenants,
        ) {
            return Err(config_error(format!("error: {message}")));
        }
        nats_tenants
    };

    let stdin_mode = match stdin_mode.as_str() {
        "batch" => daemon::server::StdinMode::Batch,
        "stream" => daemon::server::StdinMode::Stream,
        other => {
            return Err(config_error(format!(
                "Invalid daemon.input.stdin_mode '{other}': expected batch or stream"
            )));
        }
    };

    let state_restore_mode = if clear_state {
        daemon::server::StateRestoreMode::ForceClear
    } else if keep_state {
        daemon::server::StateRestoreMode::ForceKeep
    } else {
        daemon::server::StateRestoreMode::Auto
    };

    #[cfg(feature = "daemon-tls")]
    let tls_args = TlsCliArgs {
        cert: tls_cert,
        key: tls_key,
        key_password: tls_key_password,
        client_ca: tls_client_ca,
        min_version: tls_min_version,
        kx_policy: tls_kx_policy,
        handshake_timeout: tls_handshake_timeout,
    };

    check_queue_sizes(buffer_size, batch_size, batch_max).map_err(config_error)?;
    #[cfg(feature = "daemon-otlp")]
    if otlp_max_records == 0 {
        return Err(config_error(
            "Invalid daemon.input.otlp_max_records 0: must be at least 1",
        ));
    }
    let threads = daemon::server::ThreadSizing {
        worker_threads,
        detect_threads,
        detect_inflight,
    };
    check_thread_sizing(&threads).map_err(config_error)?;
    // A batch cannot contain more events than the source queue can hold.
    let batch_size = effective_batch_size(batch_size, buffer_size);

    // queue_depth follows buffer_size; the rest come from the sink-* flags.
    let delivery_config = rsigma_runtime::DeliveryConfig {
        queue_depth: buffer_size,
        batch_max,
        batch_flush: std::time::Duration::from_millis(batch_flush_ms),
        retry_max,
        backoff_base: std::time::Duration::from_millis(backoff_base_ms),
        backoff_max: std::time::Duration::from_millis(backoff_max_ms),
    };

    run_daemon(
        rules_path,
        rulesets,
        ruleset_classifier,
        pipeline_paths,
        jq,
        jsonpath,
        include_event,
        pretty,
        open_api.then_some(api_addr),
        ApiListenerArgs {
            allowed_hosts: api_allowed_hosts,
            max_connections: api_max_connections,
            read_timeout: api_read_timeout,
        },
        suppress,
        action,
        emit_detections,
        no_detections,
        correlation_event_mode,
        max_correlation_events,
        max_state_entries,
        max_absence_entries,
        absence_max_lag,
        absence_retract,
        reorder_window,
        max_reorder_events,
        stall_after,
        maintenance,
        max_group_entries,
        max_future_skew,
        tenancy,
        input_tenant,
        nats_tenants,
        timestamp_fields,
        timestamp_fallback,
        state_db,
        state_save_interval,
        watchlist_archive_max_age,
        input,
        stdin_mode,
        #[cfg(feature = "daemon-otlp")]
        otlp_max_records,
        output,
        buffer_size,
        batch_size,
        threads,
        drain_timeout,
        delivery_config,
        dlq,
        input_format,
        syslog_tz,
        syslog_strip_bom,
        state_restore_mode,
        #[cfg(feature = "daemon-nats")]
        nats_auth,
        #[cfg(feature = "daemon-nats")]
        replay_policy,
        #[cfg(feature = "daemon-nats")]
        consumer_group,
        allow_remote_include,
        strict_rules,
        runtime_placeholders,
        runtime_placeholder_budget,
        egress_policy,
        bloom_prefilter,
        match_detail,
        bloom_max_bytes,
        observe_fields,
        observe_fields_max_keys,
        observe_schemas,
        discover_schemas,
        schema_config,
        schema_routing,
        schema_partition_rules,
        on_unknown,
        logsource_routing,
        logsource_field_map,
        event_logsource,
        #[cfg(feature = "daachorse-index")]
        cross_rule_ac,
        enrichers,
        #[cfg(feature = "stix-enrich")]
        stix_store,
        #[cfg(feature = "stix-enrich")]
        stix_store_allow_custom,
        alert_pipeline,
        risk,
        webhooks,
        source_paths,
        tap,
        tail,
        dispositions,
        capture,
        api_auth,
        audit,
        allow_plaintext,
        allow_unauthenticated,
        #[cfg(feature = "daemon-tls")]
        tls_args,
        shutdown,
        ready,
        embedded,
        fatal,
    )
}

/// Resolve the effective API audit-trail settings from the merged config.
/// Auto-enabled when a state database is configured; fails startup when
/// audit is explicitly enabled without `--state-db`.
fn resolve_audit_settings(
    base: &config::RsigmaConfigPartial,
    has_state_db: bool,
) -> Result<daemon::audit::AuditSettings, daemon::DaemonExit> {
    use daemon::audit::{
        AuditRateLimit, AuditSettings, DEFAULT_MAX_AGE, DEFAULT_MAX_BODY_BYTES,
        DEFAULT_MAX_ENTRIES, DEFAULT_RATE_LIMIT_PER, DEFAULT_RATE_LIMIT_REQUESTS,
    };

    let partial = base
        .daemon
        .as_ref()
        .and_then(|d| d.api.as_ref())
        .and_then(|a| a.audit.as_ref());

    let explicitly_enabled = partial.and_then(|a| a.enabled).unwrap_or(false);
    if explicitly_enabled && !has_state_db {
        return Err(config_error(
            "daemon.api.audit requires --state-db (or daemon.state.db in the config file)",
        ));
    }

    let enabled = has_state_db && partial.and_then(|a| a.enabled).unwrap_or(true);
    let max_entries = partial
        .and_then(|a| a.max_entries)
        .unwrap_or(DEFAULT_MAX_ENTRIES);
    let max_age_str = partial
        .and_then(|a| a.max_age.clone())
        .unwrap_or_else(|| DEFAULT_MAX_AGE.to_string());
    let max_age = humantime::parse_duration(&max_age_str).map_err(|e| {
        config_error(format!(
            "Invalid daemon.api.audit.max_age '{max_age_str}': {e}"
        ))
    })?;
    let max_body_bytes = partial
        .and_then(|a| a.max_body_bytes)
        .unwrap_or(DEFAULT_MAX_BODY_BYTES as u64) as usize;
    let sink = partial.and_then(|a| a.sink.clone());
    let rate_limit = partial.and_then(|a| a.rate_limit.as_ref());
    let requests = rate_limit
        .and_then(|r| r.requests)
        .unwrap_or(DEFAULT_RATE_LIMIT_REQUESTS);
    let per_str = rate_limit
        .and_then(|r| r.per.clone())
        .unwrap_or_else(|| DEFAULT_RATE_LIMIT_PER.to_string());
    let per = humantime::parse_duration(&per_str).map_err(|e| {
        config_error(format!(
            "Invalid daemon.api.audit.rate_limit.per '{per_str}': {e}"
        ))
    })?;
    if requests > 0 && per.is_zero() {
        return Err(config_error(
            "daemon.api.audit.rate_limit.per must be greater than zero",
        ));
    }
    let rate_limit = (requests > 0).then_some(AuditRateLimit { requests, per });

    Ok(AuditSettings {
        enabled,
        max_entries,
        max_age,
        max_body_bytes,
        rate_limit,
        sink,
    })
}

/// Resolve the effective API authentication table from the merged config
/// plus the `--api-token-env` convenience flag (a single admin token). Env
/// variables named by `token_env` are resolved here, once, so a missing
/// secret fails startup with a clear message. Returns `None` when neither
/// the flag nor a `daemon.api.auth` block is present (no authentication).
fn resolve_auth_settings(
    base: &config::RsigmaConfigPartial,
    api_token_env: Option<String>,
) -> Result<Option<daemon::auth::ApiAuth>, daemon::DaemonExit> {
    use daemon::auth::{ApiAuth, TokenSpec};

    let block = base
        .daemon
        .as_ref()
        .and_then(|d| d.api.as_ref())
        .and_then(|a| a.auth.as_ref());
    if api_token_env.is_some() && block.is_some() {
        return Err(config_error(
            "--api-token-env cannot be combined with a daemon.api.auth config block; \
             configure tokens in one place",
        ));
    }

    let (roles, tokens, anonymous) = if let Some(var) = api_token_env {
        (
            Vec::new(),
            vec![TokenSpec {
                name: "default".into(),
                role: Some("admin".into()),
                permissions: None,
                token_env: var,
                tenant: None,
                all_tenants: false,
            }],
            Vec::new(),
        )
    } else {
        let Some(auth) = block else {
            return Ok(None);
        };
        let roles: Vec<(String, Vec<String>)> =
            auth.roles.clone().unwrap_or_default().into_iter().collect();
        let tokens: Vec<TokenSpec> = auth
            .tokens
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                let name = t
                    .name
                    .ok_or_else(|| config_error("daemon.api.auth: token missing 'name'"))?;
                let token_env = t.token_env.ok_or_else(|| {
                    config_error(format!(
                        "daemon.api.auth: token '{name}' missing 'token_env'"
                    ))
                })?;
                let tenant = t
                    .tenant
                    .as_deref()
                    .map(rsigma_eval::TenantId::new)
                    .transpose()
                    .map_err(|error| {
                        config_error(format!("daemon.api.auth: token '{name}': {error}"))
                    })?;
                Ok(TokenSpec {
                    name,
                    role: t.role,
                    permissions: t.permissions,
                    token_env,
                    tenant,
                    all_tenants: t.all_tenants.unwrap_or(false),
                })
            })
            .collect::<Result<_, daemon::DaemonExit>>()?;
        let anonymous = auth.anonymous_permissions.clone().unwrap_or_default();
        if tokens.is_empty() && anonymous.is_empty() {
            return Err(config_error(
                "daemon.api.auth declares no tokens and no anonymous_permissions; every \
                 endpoint except /healthz and /readyz would be unreachable",
            ));
        }
        (roles, tokens, anonymous)
    };

    ApiAuth::build(&roles, &tokens, &anonymous, |key| std::env::var(key).ok())
        .map(Some)
        .map_err(|e| config_error(format!("daemon.api.auth: {e}")))
}

/// Resolve the effective tail settings from the merged config plus the
/// `--enable-tail` flag. The tuning keys live only in `daemon.tail`; the tail
/// is opt-in, enabled by the flag or `daemon.tail.enabled: true`.
fn resolve_tail_settings(
    base: &config::RsigmaConfigPartial,
    enable_tail: bool,
) -> daemon::server::TailSettings {
    let tail = base.daemon.as_ref().and_then(|d| d.tail.as_ref());
    let enabled = tail
        .and_then(|t| t.enabled)
        .unwrap_or(config::defaults::TAIL_ENABLED)
        || enable_tail;
    let buffer_events = tail
        .and_then(|t| t.buffer_events)
        .unwrap_or(config::defaults::TAIL_BUFFER_EVENTS);
    let max_sessions = tail
        .and_then(|t| t.max_sessions)
        .unwrap_or(config::defaults::TAIL_MAX_SESSIONS);
    daemon::server::TailSettings {
        enabled,
        buffer_events,
        max_sessions,
    }
}

/// Resolve the effective tap settings from the merged config plus the
/// `--enable-tap` flag. The tuning keys live only in `daemon.tap`; the tap is
/// opt-in, enabled by the flag or `daemon.tap.enabled: true`.
fn resolve_tap_settings(
    base: &config::RsigmaConfigPartial,
    enable_tap: bool,
) -> Result<daemon::server::TapSettings, daemon::DaemonExit> {
    let tap = base.daemon.as_ref().and_then(|d| d.tap.as_ref());
    let enabled = tap
        .and_then(|t| t.enabled)
        .unwrap_or(config::defaults::TAP_ENABLED)
        || enable_tap;
    let buffer_events = tap
        .and_then(|t| t.buffer_events)
        .unwrap_or(config::defaults::TAP_BUFFER_EVENTS);
    let max_sessions = tap
        .and_then(|t| t.max_sessions)
        .unwrap_or(config::defaults::TAP_MAX_SESSIONS);
    let max_duration_str = tap
        .and_then(|t| t.max_duration.clone())
        .unwrap_or_else(|| config::defaults::TAP_MAX_DURATION.to_string());
    let max_duration = humantime::parse_duration(&max_duration_str).map_err(|e| {
        config_error(format!(
            "Invalid daemon.tap.max_duration '{max_duration_str}': {e}"
        ))
    })?;
    Ok(daemon::server::TapSettings {
        enabled,
        buffer_events,
        max_sessions,
        max_duration,
    })
}

/// Resolve the effective triage-feedback settings from the merged config plus
/// the `--enable-dispositions` flag and the `--disposition-source` override.
/// The loop is opt-in, enabled by the flag, `daemon.dispositions.enabled: true`,
/// or the presence of a pull source.
fn resolve_disposition_settings(
    base: &config::RsigmaConfigPartial,
    enable_dispositions: bool,
    source_override: Option<PathBuf>,
) -> Result<daemon::server::DispositionSettings, daemon::DaemonExit> {
    let d = base.daemon.as_ref().and_then(|d| d.dispositions.as_ref());
    // A flag wins over the config-file source; a configured source implies the
    // loop is enabled.
    let source = source_override.or_else(|| d.and_then(|d| d.source.clone()));
    let enabled = d
        .and_then(|d| d.enabled)
        .unwrap_or(config::defaults::DISPOSITIONS_ENABLED)
        || enable_dispositions
        || source.is_some();
    let window_str = d
        .and_then(|d| d.window.clone())
        .unwrap_or_else(|| config::defaults::DISPOSITIONS_WINDOW.to_string());
    let window = humantime::parse_duration(&window_str).map_err(|e| {
        config_error(format!(
            "Invalid daemon.dispositions.window '{window_str}': {e}"
        ))
    })?;
    let numerator_str = d
        .and_then(|d| d.numerator.clone())
        .unwrap_or_else(|| config::defaults::DISPOSITIONS_NUMERATOR.to_string());
    let numerator = rsigma_runtime::Numerator::parse(&numerator_str)
        .map_err(|e| config_error(format!("Invalid daemon.dispositions.numerator: {e}")))?;
    let min_sample = d
        .and_then(|d| d.min_sample)
        .unwrap_or(config::defaults::DISPOSITIONS_MIN_SAMPLE);
    let max_rules = d
        .and_then(|d| d.max_rules)
        .unwrap_or(config::defaults::DISPOSITIONS_MAX_RULES);
    if max_rules == 0 {
        return Err(config_error(
            "daemon.dispositions.max_rules must be greater than zero",
        ));
    }
    let max_rules_total = d
        .and_then(|d| d.max_rules_total)
        .unwrap_or(config::defaults::DISPOSITIONS_MAX_RULES_TOTAL);
    if max_rules_total < max_rules {
        return Err(config_error(format!(
            "daemon.dispositions.max_rules_total ({max_rules_total}) must be at least daemon.dispositions.max_rules ({max_rules})"
        )));
    }

    Ok(daemon::server::DispositionSettings {
        enabled,
        source,
        config: rsigma_runtime::DispositionConfig {
            window,
            numerator,
            min_sample,
            max_rules,
            max_rules_total,
            ..Default::default()
        },
    })
}

/// Resolve `daemon.state.watchlist_archive_max_age`, exiting on a value that
/// is not a humantime duration.
fn resolve_watchlist_archive_max_age(
    base: &config::RsigmaConfigPartial,
) -> Result<std::time::Duration, daemon::DaemonExit> {
    let configured = base
        .daemon
        .as_ref()
        .and_then(|d| d.state.as_ref())
        .and_then(|s| s.watchlist_archive_max_age.clone())
        .unwrap_or_else(|| config::defaults::WATCHLIST_ARCHIVE_MAX_AGE.to_string());
    humantime::parse_duration(&configured).map_err(|e| {
        config_error(format!(
            "Invalid daemon.state.watchlist_archive_max_age '{configured}': {e}"
        ))
    })
}

/// Resolve `daemon.capture.*` plus `--enable-capture`. Capture is startup-only
/// and off by default. When enabled it requires dispositions and a spool directory.
fn resolve_capture_settings(
    base: &config::RsigmaConfigPartial,
    enable_capture: bool,
    dispositions_enabled: bool,
) -> Result<daemon::server::CaptureSettings, daemon::DaemonExit> {
    let c = base.daemon.as_ref().and_then(|d| d.capture.as_ref());
    let enabled = c
        .and_then(|c| c.enabled)
        .unwrap_or(config::defaults::CAPTURE_ENABLED)
        || enable_capture;
    let spool_dir = c.and_then(|c| c.spool_dir.clone());
    let ttl_str = c
        .and_then(|c| c.ttl.clone())
        .unwrap_or_else(|| config::defaults::CAPTURE_TTL.to_string());
    let ttl = humantime::parse_duration(&ttl_str)
        .map_err(|e| config_error(format!("Invalid daemon.capture.ttl '{ttl_str}': {e}")))?;
    let ring = rsigma_runtime::CaptureConfig {
        max_captured_incidents: c
            .and_then(|c| c.max_captured_incidents)
            .unwrap_or(config::defaults::CAPTURE_MAX_INCIDENTS),
        max_events_per_incident: c
            .and_then(|c| c.max_events_per_incident)
            .unwrap_or(config::defaults::CAPTURE_MAX_EVENTS_PER_INCIDENT),
        max_event_bytes: c
            .and_then(|c| c.max_event_bytes)
            .unwrap_or(config::defaults::CAPTURE_MAX_EVENT_BYTES),
        max_bytes_per_incident: c
            .and_then(|c| c.max_bytes_per_incident)
            .unwrap_or(config::defaults::CAPTURE_MAX_BYTES_PER_INCIDENT),
        max_capture_bytes: c
            .and_then(|c| c.max_capture_bytes)
            .unwrap_or(config::defaults::CAPTURE_MAX_CAPTURE_BYTES),
        ttl,
    };
    if let Err(e) = ring.validate() {
        return Err(config_error(e.to_string()));
    }
    let max_spool_bytes = c
        .and_then(|c| c.max_spool_bytes)
        .unwrap_or(config::defaults::CAPTURE_MAX_SPOOL_BYTES);
    let spool_queue_capacity = c
        .and_then(|c| c.spool_queue_capacity)
        .unwrap_or(config::defaults::CAPTURE_SPOOL_QUEUE_CAPACITY);
    if enabled && spool_dir.is_none() {
        return Err(config_error(
            "daemon.capture.enabled requires daemon.capture.spool_dir",
        ));
    }
    if enabled && !dispositions_enabled {
        return Err(config_error(
            "daemon.capture.enabled requires daemon.dispositions.enabled",
        ));
    }
    if max_spool_bytes == 0 || spool_queue_capacity == 0 {
        return Err(config_error(
            "daemon.capture.max_spool_bytes and spool_queue_capacity must be greater than zero",
        ));
    }
    Ok(daemon::server::CaptureSettings {
        enabled,
        spool_dir,
        ring,
        max_spool_bytes,
        spool_queue_capacity,
        operator_include_event: false,
    })
}

/// Overlay the resolved config (`base` = defaults < file < env) onto `args`,
/// but only for fields the operator did NOT set explicitly on the command
/// line. This makes the effective precedence CLI flag > env > file > default
/// without disturbing the rest of the daemon plumbing.
fn apply_daemon_config(
    args: &mut DaemonArgs,
    matches: &ArgMatches,
    base: config::RsigmaConfigPartial,
) -> Result<(), daemon::DaemonExit> {
    // A flag counts as explicitly set if it came from the command line or from
    // one of clap's own `env=` bindings (e.g. RSIGMA_CONSUMER_GROUP); in both
    // cases it must win over the config file.
    let explicit = |id: &str| {
        matches!(
            matches.value_source(id),
            Some(ValueSource::CommandLine | ValueSource::EnvVariable)
        )
    };
    let Some(daemon) = base.daemon else {
        return Ok(());
    };

    let cli_rules = explicit("rules");
    let cli_rulesets = explicit("rulesets");
    let config_list = daemon
        .rulesets
        .as_ref()
        .is_some_and(|entries| !entries.is_empty());
    if !cli_rules && !cli_rulesets && daemon.rules.is_some() && config_list {
        return Err(config_error(
            "error: set either daemon.rules or daemon.rulesets, not both",
        ));
    }
    if !cli_rules
        && !cli_rulesets
        && let Some(v) = daemon.rules
    {
        args.rules = Some(v);
    }
    if !cli_rules
        && !cli_rulesets
        && let Some(entries) = daemon.rulesets
    {
        args.ruleset_entries = entries;
    }
    if !explicit("pipelines")
        && let Some(v) = daemon.pipelines
    {
        args.pipelines = v;
    }
    if !explicit("sources")
        && let Some(v) = daemon.sources
    {
        args.sources = v;
    }
    if !explicit("enrichers")
        && let Some(v) = daemon.enrichers
    {
        args.enrichers = Some(v);
    }
    #[cfg(feature = "stix-enrich")]
    if !explicit("stix_store")
        && let Some(v) = daemon.stix_store
    {
        args.stix_store = Some(v);
    }
    #[cfg(feature = "stix-enrich")]
    if !explicit("stix_store_allow_custom") && daemon.stix_store_allow_custom {
        args.stix_store_allow_custom = true;
    }
    if !explicit("alert_pipeline")
        && let Some(v) = daemon.alert_pipeline
    {
        args.alert_pipeline = Some(v);
    }
    if !explicit("risk")
        && let Some(v) = daemon.risk
    {
        args.risk = Some(v);
    }

    if let Some(api) = daemon.api {
        if !explicit("api_addr")
            && let Some(v) = api.addr
        {
            args.api_addr = v;
        }
        if !explicit("allow_plaintext")
            && let Some(v) = api.tls.as_ref().and_then(|t| t.allow_plaintext)
        {
            args.allow_plaintext = v;
        }
        if !explicit("allow_unauthenticated")
            && let Some(v) = api.allow_unauthenticated
        {
            args.allow_unauthenticated = v;
        }
        if !explicit("api_allowed_hosts")
            && let Some(v) = api.allowed_hosts
        {
            args.api_allowed_hosts = v;
        }
        if !explicit("api_max_connections")
            && let Some(v) = api.max_connections
        {
            args.api_max_connections = v;
        }
        if !explicit("api_read_timeout")
            && let Some(v) = api.read_timeout
        {
            args.api_read_timeout = v;
        }
        #[cfg(feature = "daemon-tls")]
        if let Some(tls) = api.tls {
            if !explicit("tls_cert")
                && let Some(v) = tls.cert
            {
                args.tls_cert = Some(v);
            }
            if !explicit("tls_key")
                && let Some(v) = tls.key
            {
                args.tls_key = Some(v);
            }
            if !explicit("tls_client_ca")
                && let Some(v) = tls.client_ca
            {
                args.tls_client_ca = Some(v);
            }
            if !explicit("tls_min_version")
                && let Some(v) = tls.min_version
            {
                args.tls_min_version = v;
            }
            if !explicit("tls_kx_policy")
                && let Some(v) = tls.kx_policy
            {
                args.tls_kx_policy = v;
            }
            if !explicit("tls_handshake_timeout")
                && let Some(v) = tls.handshake_timeout
            {
                args.tls_handshake_timeout = v;
            }
        }
    }

    if let Some(input) = daemon.input {
        if !explicit("input")
            && let Some(v) = input.source
        {
            args.input = v;
        }
        if !explicit("stdin_mode")
            && let Some(v) = input.stdin_mode
        {
            args.stdin_mode = v;
        }
        if !explicit("input_format")
            && let Some(v) = input.format
        {
            args.input_format = v;
        }
        if !explicit("syslog_tz")
            && let Some(v) = input.syslog_tz
        {
            args.syslog_tz = v;
        }
        if !explicit("syslog_strip_bom")
            && let Some(v) = input.syslog_strip_bom
        {
            args.syslog_strip_bom = v;
        }
        if !explicit("buffer_size")
            && let Some(v) = input.buffer_size
        {
            args.buffer_size = v;
        }
        if !explicit("batch_size")
            && let Some(v) = input.batch_size
        {
            args.batch_size = v;
        }
        #[cfg(feature = "daemon-otlp")]
        if !explicit("otlp_max_records")
            && let Some(v) = input.otlp_max_records
        {
            args.otlp_max_records = v;
        }
        if !explicit("jq")
            && let Some(v) = input.jq
        {
            args.jq = Some(v);
        }
        if !explicit("jsonpath")
            && let Some(v) = input.jsonpath
        {
            args.jsonpath = Some(v);
        }
    }

    if let Some(output) = daemon.output {
        if !explicit("output")
            && let Some(v) = output.sinks
        {
            args.output = v;
        }
        if !explicit("dlq")
            && let Some(v) = output.dlq
        {
            args.dlq = Some(v);
        }
        if !explicit("drain_timeout")
            && let Some(v) = output.drain_timeout
        {
            args.drain_timeout = v;
        }
        if !explicit("include_event")
            && let Some(v) = output.include_event
        {
            args.include_event = v;
        }
        if !explicit("retry_max")
            && let Some(v) = output.retry_max
        {
            args.retry_max = v;
        }
        if !explicit("backoff_base_ms")
            && let Some(v) = output.backoff_base_ms
        {
            args.backoff_base_ms = v;
        }
        if !explicit("backoff_max_ms")
            && let Some(v) = output.backoff_max_ms
        {
            args.backoff_max_ms = v;
        }
        if !explicit("batch_max")
            && let Some(v) = output.batch_max
        {
            args.batch_max = v;
        }
        if !explicit("batch_flush_ms")
            && let Some(v) = output.batch_flush_ms
        {
            args.batch_flush_ms = v;
        }
        if !explicit("pretty")
            && let Some(v) = output.pretty
        {
            args.pretty = v;
        }
        if !explicit("webhooks")
            && let Some(v) = output.webhooks
        {
            args.webhooks = v.into_iter().map(PathBuf::from).collect();
        }
    }

    if !explicit("stall_after")
        && let Some(v) = daemon.stall_after.clone()
    {
        args.stall_after = Some(v);
    }
    if let Some(correlation) = daemon.correlation {
        if !explicit("suppress")
            && let Some(v) = correlation.suppress
        {
            args.suppress = Some(v);
        }
        if !explicit("action")
            && let Some(v) = correlation.action
        {
            args.action = Some(v);
        }
        if !explicit("correlation_event_mode")
            && let Some(v) = correlation.event_mode
        {
            args.correlation_event_mode = v;
        }
        if !explicit("max_correlation_events")
            && let Some(v) = correlation.max_events
        {
            args.max_correlation_events = v;
        }
        if !explicit("max_state_entries")
            && let Some(v) = correlation.max_state_entries
        {
            args.max_state_entries = v;
        }
        if !explicit("max_absence_entries")
            && let Some(v) = correlation.max_absence_entries
        {
            args.max_absence_entries = v;
        }
        if !explicit("max_group_entries")
            && let Some(v) = correlation.max_group_entries
        {
            args.max_group_entries = Some(v);
        }
        if !explicit("absence_max_lag")
            && let Some(v) = correlation.absence_max_lag
        {
            args.absence_max_lag = v;
        }
        if !explicit("absence_retract")
            && let Some(v) = correlation.absence_retract
        {
            args.absence_retract = Some(v);
        }
        if !explicit("reorder_window")
            && let Some(v) = correlation.reorder_window
        {
            args.reorder_window = v;
        }
        if !explicit("max_reorder_events")
            && let Some(v) = correlation.max_reorder_events
        {
            args.max_reorder_events = v;
        }
        if !explicit("maintenance")
            && let Some(v) = correlation.maintenance
        {
            args.maintenance = Some(v);
        }
        if !explicit("max_future_skew")
            && let Some(v) = correlation.max_future_skew
        {
            args.max_future_skew = v;
        }
        if !explicit("timestamp_fields")
            && let Some(v) = correlation.timestamp_fields
        {
            args.timestamp_fields = v;
        }
        if !explicit("timestamp_fallback")
            && let Some(v) = correlation.timestamp_fallback
        {
            args.timestamp_fallback = v;
        }
        if correlation.no_detections.is_some() {
            eprintln!(
                "warning: daemon.correlation.no_detections is deprecated; use daemon.correlation.emit_detections"
            );
        }
        if !explicit("emit_detections") && !explicit("no_detections") {
            if let Some(v) = correlation.emit_detections {
                args.emit_detections = v;
            } else if let Some(v) = correlation.no_detections {
                args.emit_detections = !v;
            }
        }
    }

    if let Some(runtime) = daemon.runtime {
        if !explicit("worker_threads")
            && let Some(v) = runtime.worker_threads
        {
            args.worker_threads = Some(v);
        }
        if !explicit("detect_threads")
            && let Some(v) = runtime.detect_threads
        {
            args.detect_threads = Some(v);
        }
        if !explicit("detect_inflight")
            && let Some(v) = runtime.detect_inflight
        {
            args.detect_inflight = Some(v);
        }
    }
    if let Some(state) = daemon.state {
        if !explicit("state_db")
            && let Some(v) = state.db
        {
            args.state_db = Some(v);
        }
        if !explicit("state_save_interval")
            && let Some(v) = state.save_interval
        {
            args.state_save_interval = v;
        }
    }

    if let Some(engine) = daemon.engine {
        if !explicit("bloom_prefilter")
            && let Some(v) = engine.bloom_prefilter
        {
            args.bloom_prefilter = v;
        }
        if !explicit("match_detail")
            && let Some(v) = engine.match_detail
        {
            args.match_detail = v;
        }
        if !explicit("bloom_max_bytes")
            && let Some(v) = engine.bloom_max_bytes
        {
            args.bloom_max_bytes = Some(v);
        }
        if !explicit("observe_fields")
            && let Some(v) = engine.observe_fields
        {
            args.observe_fields = v;
        }
        if !explicit("observe_fields_max_keys")
            && let Some(v) = engine.observe_fields_max_keys
        {
            args.observe_fields_max_keys = v;
        }
        if !explicit("allow_remote_include")
            && let Some(v) = engine.allow_remote_include
        {
            args.allow_remote_include = v;
        }
        if !explicit("strict_rules")
            && let Some(v) = engine.strict_rules
        {
            args.strict_rules = v;
        }
        if !explicit("runtime_placeholders")
            && let Some(v) = engine.runtime_placeholders
        {
            args.runtime_placeholders = v;
        }
        if !explicit("runtime_placeholder_budget")
            && let Some(v) = engine.runtime_placeholder_budget
        {
            if v == 0 {
                return Err(config_error(
                    "runtime_placeholder_budget must be at least 1",
                ));
            }
            args.runtime_placeholder_budget = v;
        }
        if !explicit("egress_policy")
            && let Some(v) = engine.egress_policy
        {
            args.egress_policy = v;
        }
        #[cfg(feature = "daachorse-index")]
        if !explicit("cross_rule_ac")
            && let Some(v) = engine.cross_rule_ac
        {
            args.cross_rule_ac = v;
        }
    }

    if let Some(schema) = daemon.schema {
        if !explicit("observe_schemas")
            && let Some(v) = schema.observe
        {
            args.observe_schemas = v;
        }
        if !explicit("discover_schemas")
            && let Some(v) = schema.discover
        {
            args.discover_schemas = v;
        }
        if !explicit("schema_routing")
            && let Some(v) = schema.routing
        {
            args.schema_routing = v;
        }
        if !explicit("schema_partition_rules")
            && let Some(v) = schema.partition_rules
        {
            args.schema_partition_rules = v;
        }
        if !explicit("schema_config")
            && let Some(v) = schema.config
        {
            args.schema_config = Some(v);
        }
        if !explicit("on_unknown")
            && let Some(v) = schema.on_unknown
        {
            args.on_unknown = Some(v);
        }
    }
    if let Some(ls) = daemon.logsource_routing {
        if !explicit("logsource_routing")
            && let Some(v) = ls.enabled
        {
            args.logsource_routing = v;
        }
        if !explicit("logsource_field_map")
            && let Some(fm) = ls.field_map
            && let Some(s) = crate::logsource_opts::dims_to_kv(
                fm.product.as_deref(),
                fm.service.as_deref(),
                fm.category.as_deref(),
                fm.custom.as_ref(),
            )
        {
            args.logsource_field_map = Some(s);
        }
        if !explicit("event_logsource")
            && let Some(el) = ls.event_logsource
            && let Some(s) = crate::logsource_opts::dims_to_kv(
                el.product.as_deref(),
                el.service.as_deref(),
                el.category.as_deref(),
                el.custom.as_ref(),
            )
        {
            args.event_logsource = Some(s);
        }
    }

    #[cfg(feature = "daemon-nats")]
    if let Some(nats) = daemon.nats
        && !explicit("consumer_group")
        && let Some(v) = nats.consumer_group
    {
        args.consumer_group = Some(v);
    }

    if !args.rulesets.is_empty() {
        args.ruleset_entries = args
            .rulesets
            .iter()
            .cloned()
            .map(crate::config::RulesetEntryPartial::Name)
            .collect();
    }
    Ok(())
}

/// Extract the tenant bindings declared on the resolved ruleset entries,
/// validating each id so a typo fails startup with the ruleset name. A CLI
/// `--ruleset` list replaces the configured entries and carries no bindings.
fn config_ruleset_tenants(
    entries: &[config::RulesetEntryPartial],
) -> Result<Vec<(String, Vec<rsigma_eval::TenantId>)>, daemon::DaemonExit> {
    let mut out = Vec::new();
    for entry in entries {
        let config::RulesetEntryPartial::Bound {
            name,
            tenants: Some(tenants),
            ..
        } = entry
        else {
            continue;
        };
        let mut parsed = Vec::new();
        for raw in tenants {
            match rsigma_eval::TenantId::new(raw) {
                Ok(tenant) => parsed.push(tenant),
                Err(error) => {
                    return Err(config_error(format!("error: ruleset '{name}': {error}")));
                }
            }
        }
        out.push((name.clone(), parsed));
    }
    Ok(out)
}

/// Helper struct grouping TLS flags so `cmd_daemon` stays readable.
#[cfg(feature = "daemon-tls")]
pub(crate) struct TlsCliArgs {
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub key_password: Option<String>,
    pub client_ca: Option<PathBuf>,
    pub min_version: String,
    pub kx_policy: String,
    pub handshake_timeout: String,
}

/// API listener flags after the config overlay: extra allowed hosts, the
/// connection cap, and the read timeout.
pub(crate) struct ApiListenerArgs {
    pub allowed_hosts: Vec<String>,
    pub max_connections: usize,
    pub read_timeout: String,
}

#[allow(clippy::too_many_arguments)]
fn build_ruleset_bindings(
    entries: Vec<crate::config::RulesetEntryPartial>,
    config_path: Option<&Path>,
    pipeline_paths: &[PathBuf],
    schema_config: Option<&Path>,
    schema_routing: bool,
) -> Result<(Vec<RulesetBinding>, Option<Arc<SchemaClassifier>>), daemon::DaemonExit> {
    let specs = config::try_load_and_merge(config_path)
        .map_err(config_error)?
        .rulesets
        .unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    let mut bindings = Vec::new();
    let mut any_when = false;

    for entry in entries {
        let (name, when_schemas, tenants) = match entry {
            crate::config::RulesetEntryPartial::Name(name) => (name, Vec::new(), Vec::new()),
            crate::config::RulesetEntryPartial::Bound {
                name,
                when,
                tenants,
                unknown,
            } => {
                if !unknown.is_empty() {
                    return Err(config_error(format!(
                        "error: ruleset '{name}' has unknown keys: {}",
                        unknown.keys().cloned().collect::<Vec<_>>().join(", ")
                    )));
                }
                let when = when.unwrap_or(crate::config::WhenPartial {
                    schemas: Vec::new(),
                    unknown: Default::default(),
                });
                if !when.unknown.is_empty() {
                    return Err(config_error(format!(
                        "error: ruleset '{name}' has unknown `when` keys: {}",
                        when.unknown.keys().cloned().collect::<Vec<_>>().join(", ")
                    )));
                }
                let tenants = tenants.unwrap_or_default();
                let mut parsed = Vec::with_capacity(tenants.len());
                for tenant in tenants {
                    match rsigma_eval::TenantId::new(&tenant) {
                        Ok(tenant) => parsed.push(tenant),
                        Err(error) => {
                            return Err(config_error(format!("error: ruleset '{name}': {error}")));
                        }
                    }
                }
                (name, when.schemas, parsed)
            }
        };
        if !seen.insert(name.clone()) {
            return Err(config_error(format!(
                "error: duplicate ruleset name '{name}'"
            )));
        }
        let Some(spec) = specs.get(&name) else {
            return Err(config_error(format!(
                "error: unknown ruleset '{name}'; defined rulesets: {}",
                specs.keys().cloned().collect::<Vec<_>>().join(", ")
            )));
        };
        any_when |= !when_schemas.is_empty();

        let declared = if !pipeline_paths.is_empty() {
            pipeline_paths.to_vec()
        } else if !spec.pipelines.is_empty() {
            crate::ruleset::ruleset_pipelines(spec)
        } else {
            Vec::new()
        };
        let mut pipelines = Vec::new();
        for pipeline in declared {
            let name = pipeline.to_string_lossy();
            if let Some(result) = resolve_builtin_pipeline(&name) {
                match result {
                    Ok(pipeline) => pipelines.push(PipelineRef::Builtin(pipeline)),
                    Err(error) => {
                        return Err(config_error(format!(
                            "error: builtin pipeline '{name}': {error}"
                        )));
                    }
                }
            } else {
                pipelines.push(PipelineRef::File(pipeline));
            }
        }

        if schema_routing {
            if when_schemas.is_empty() {
                // allowed
            } else {
                return Err(config_error(format!(
                    "error: ruleset '{name}' cannot use `when` with --schema-routing"
                )));
            }
            if !spec.pipelines.is_empty() {
                return Err(config_error(format!(
                    "error: ruleset '{name}' has pipelines, which conflict with --schema-routing"
                )));
            }
        }

        bindings.push(RulesetBinding {
            name,
            spec: spec.clone(),
            pipelines,
            when_schemas,
            tenants,
        });
    }

    if schema_routing && bindings.len() != 1 {
        return Err(config_error(
            "error: --schema-routing supports exactly one --ruleset",
        ));
    }

    let classifier = if any_when {
        let (signatures, routing) = match schema_config {
            Some(path) => match load_schema_config(path) {
                Ok(value) => value,
                Err(error) => {
                    return Err(config_error(format!(
                        "Error loading schema config: {error}"
                    )));
                }
            },
            None => (Vec::new(), None),
        };
        let classifier = if signatures.is_empty() {
            SchemaClassifier::builtin()
        } else {
            SchemaClassifier::with_user_signatures(signatures)
        };
        let classifier = match routing {
            Some(routing) => classifier.with_aliases(&routing.aliases),
            None => classifier,
        };
        Some(Arc::new(classifier))
    } else {
        None
    };

    Ok((bindings, classifier))
}

#[allow(clippy::too_many_arguments)]
fn run_daemon(
    rules_path: PathBuf,
    rulesets: Vec<RulesetBinding>,
    ruleset_classifier: Option<Arc<SchemaClassifier>>,
    pipeline_paths: Vec<PathBuf>,
    jq: Option<String>,
    jsonpath: Option<String>,
    include_event: bool,
    pretty: bool,
    api_addr: Option<String>,
    api_listener: ApiListenerArgs,
    suppress: Option<String>,
    action: Option<String>,
    emit_detections: bool,
    no_detections: bool,
    correlation_event_mode: String,
    max_correlation_events: usize,
    max_state_entries: usize,
    max_absence_entries: usize,
    absence_max_lag: String,
    absence_retract: Option<String>,
    reorder_window: String,
    max_reorder_events: usize,
    stall_after: Option<String>,
    maintenance: Option<PathBuf>,
    max_group_entries: Option<usize>,
    max_future_skew: String,
    tenancy: daemon::tenancy::TenancySettings,
    input_tenant: Option<rsigma_eval::TenantId>,
    nats_tenants: Vec<daemon::tenancy::NatsTenantBinding>,
    timestamp_fields: Vec<String>,
    timestamp_fallback: String,
    state_db: Option<PathBuf>,
    state_save_interval: u64,
    watchlist_archive_max_age: std::time::Duration,
    input: String,
    stdin_mode: daemon::server::StdinMode,
    #[cfg(feature = "daemon-otlp")] otlp_max_records: usize,
    output: Vec<String>,
    buffer_size: usize,
    batch_size: usize,
    threads: daemon::server::ThreadSizing,
    drain_timeout: u64,
    delivery_config: rsigma_runtime::DeliveryConfig,
    dlq: Option<String>,
    input_format: String,
    syslog_tz: String,
    syslog_strip_bom: bool,
    state_restore_mode: daemon::server::StateRestoreMode,
    #[cfg(feature = "daemon-nats")] nats_auth: NatsConnectArgs,
    #[cfg(feature = "daemon-nats")] replay_policy: rsigma_runtime::ReplayPolicy,
    #[cfg(feature = "daemon-nats")] consumer_group: Option<String>,
    allow_remote_include: bool,
    strict_rules: bool,
    runtime_placeholders: String,
    runtime_placeholder_budget: u64,
    egress_policy: String,
    bloom_prefilter: bool,
    match_detail: String,
    bloom_max_bytes: Option<usize>,
    observe_fields: bool,
    observe_fields_max_keys: usize,
    observe_schemas: bool,
    discover_schemas: bool,
    schema_config: Option<PathBuf>,
    schema_routing: bool,
    schema_partition_rules: bool,
    on_unknown: Option<String>,
    logsource_routing: bool,
    logsource_field_map: Option<String>,
    event_logsource: Option<String>,
    #[cfg(feature = "daachorse-index")] cross_rule_ac: bool,
    enrichers_path: Option<PathBuf>,
    #[cfg(feature = "stix-enrich")] stix_store_path: Option<PathBuf>,
    #[cfg(feature = "stix-enrich")] stix_store_allow_custom: bool,
    alert_pipeline_path: Option<PathBuf>,
    risk_path: Option<PathBuf>,
    webhook_paths: Vec<PathBuf>,
    source_paths: Vec<PathBuf>,
    tap: daemon::server::TapSettings,
    tail: daemon::server::TailSettings,
    dispositions: daemon::server::DispositionSettings,
    capture: daemon::server::CaptureSettings,
    api_auth: Option<daemon::auth::ApiAuth>,
    audit: daemon::audit::AuditSettings,
    allow_plaintext: bool,
    allow_unauthenticated: bool,
    #[cfg(feature = "daemon-tls")] tls_args: TlsCliArgs,
    shutdown: Option<daemon::server::ShutdownSource>,
    ready: Option<tokio::sync::oneshot::Sender<daemon::server::DaemonReady>>,
    embedded: Option<daemon::server::EmbeddedChannels>,
    fatal: Option<(
        tokio::sync::mpsc::Sender<daemon::DaemonExit>,
        tokio::sync::mpsc::Receiver<daemon::DaemonExit>,
    )>,
) -> Result<(), daemon::DaemonExit> {
    use rsigma_eval::resolve_builtin_pipeline;

    // Install the process-wide HTTP egress policy *before* any source
    // resolver or HTTP enricher builds its client. The runtime caches
    // the client lazily, so a late install would silently keep the
    // previous (default) policy in force. The policy is set once per
    // process, so a later daemon in the same process must ask for the same
    // one.
    let egress = match egress_policy.as_str() {
        "default" => rsigma_runtime::EgressPolicy::default(),
        "strict" => rsigma_runtime::EgressPolicy::strict(),
        "permissive" => rsigma_runtime::EgressPolicy::permissive(),
        other => {
            return Err(config_error(format!(
                "Invalid --egress-policy '{other}'; expected default | strict | permissive"
            )));
        }
    };
    if rsigma_runtime::set_default_egress_policy(egress).is_err()
        && rsigma_runtime::default_egress_policy() != egress
    {
        return Err(config_error(
            "the egress policy is process-wide and is already set to a different value; run daemons with different egress policies in separate processes",
        ));
    }
    let runtime_placeholders: rsigma_runtime::RuntimePlaceholderPolicy =
        match runtime_placeholders.parse() {
            Ok(policy) => policy,
            Err(error) => {
                return Err(config_error(error.to_string()));
            }
        };

    // Daemon installs its own JSON subscriber unconditionally so that operators
    // get consistent structured logs regardless of CLI invocation flags.
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        // Reporting a failed log write goes to the same stderr through
        // `eprintln!`, which panics once the reader has closed the pipe.
        .log_internal_errors(false)
        .try_init()
        .ok();

    // Outbound clients route through these, and the proxy resolves each
    // destination again after the local check.
    if egress_policy != "permissive" {
        let proxies: Vec<&str> = [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ]
        .into_iter()
        .filter(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
        .collect();
        if !proxies.is_empty() {
            tracing::warn!(
                proxies = %proxies.join(","),
                egress_policy = %egress_policy,
                "An HTTP proxy is configured: each proxied destination is checked against the egress policy as it resolves here before it is sent, but the proxy resolves it again; enforce the deny list on the proxy too"
            );
        }
    }

    let pipelines = crate::try_load_pipelines(&pipeline_paths).map_err(config_error)?;
    let event_filter =
        std::sync::Arc::new(crate::try_build_event_filter(jq, jsonpath).map_err(config_error)?);
    let parsed_input_format =
        parse_input_format(&input_format, &syslog_tz, syslog_strip_bom).map_err(config_error)?;

    if no_detections {
        eprintln!(
            "warning: --no-detections is deprecated; correlation-only detections are suppressed by default"
        );
    }
    let corr_config = crate::try_build_correlation_config(
        suppress,
        action,
        emit_detections,
        correlation_event_mode,
        max_correlation_events,
        max_state_entries,
        max_absence_entries,
        max_group_entries,
        &max_future_skew,
        timestamp_fields,
        &timestamp_fallback,
        &absence_max_lag,
        absence_retract.as_deref(),
        &reorder_window,
        max_reorder_events,
    )
    .map_err(config_error)?;

    let addr = api_addr
        .as_deref()
        .map(|api_addr| {
            daemon::listen::ListenAddr::parse(api_addr)
                .map_err(|e| config_error(format!("Invalid API address '{api_addr}': {e}")))
        })
        .transpose()?;

    #[cfg(feature = "daemon-tls")]
    let tls_state = match &addr {
        Some(addr) => build_tls_state(&tls_args, addr)?,
        None => None,
    };
    #[cfg(feature = "daemon-tls")]
    let (tls_enabled, client_certs_required) = (
        tls_state.is_some(),
        tls_state.is_some() && tls_args.client_ca.is_some(),
    );
    #[cfg(not(feature = "daemon-tls"))]
    let (tls_enabled, client_certs_required) = (false, false);
    let authenticated = api_auth.is_some() || client_certs_required;
    if let Some(addr) = &addr {
        enforce_listener_policy(
            addr,
            ListenerSecurity {
                tls: tls_enabled,
                authenticated,
            },
            allow_plaintext,
            allow_unauthenticated,
        )?;
    }
    // Anonymous permissions leave routes open, so only a listener where
    // every route but the probes needs credentials may skip Host checks.
    let fully_authenticated = client_certs_required
        || api_auth
            .as_ref()
            .is_some_and(daemon::auth::ApiAuth::requires_token_everywhere);
    let api_listener = resolve_api_listener(
        addr.as_ref(),
        api_listener,
        fully_authenticated,
        api_auth.is_some(),
        #[cfg(feature = "daemon-tls")]
        &tls_args.handshake_timeout,
    )
    .map_err(config_error)?;

    #[cfg(feature = "daemon-nats")]
    let nats_config = nats_auth.connect_config();

    let file_pipeline_paths: Vec<PathBuf> = pipeline_paths
        .into_iter()
        .filter(|p| resolve_builtin_pipeline(p.to_str().unwrap_or("")).is_none())
        .collect();

    // Load external sources and build the daemon-wide registry.
    let external_sources = rsigma_runtime::sources::registry::load_external_sources_with(
        &source_paths,
        crate::follow_external_links(),
    )
    .map_err(|e| config_error(format!("Error loading external sources: {e}")))?;

    // Source declarations come exclusively from external `--source` files;
    // pipelines only reference them. The registry therefore holds only the
    // external sources.
    let source_registry =
        rsigma_runtime::sources::registry::DaemonSourceRegistry::from_external(external_sources)
            .map_err(|e| config_error(format!("Source ID collision: {e}")))?;

    // `value_parser` (and the config schema) restrict this to off/summary/full.
    let match_detail = match_detail
        .parse::<rsigma_eval::MatchDetailLevel>()
        .unwrap_or(rsigma_eval::MatchDetailLevel::Off);

    let operator_include_event = include_event;
    let include_event = include_event || capture.enabled;
    let mut capture = capture;
    capture.operator_include_event = operator_include_event;

    let stall_after = stall_after
        .as_deref()
        .map(|value| match rsigma_parser::Timespan::parse(value) {
            Ok(ts) if ts.seconds > 0 => Ok(std::time::Duration::from_secs(ts.seconds)),
            Ok(_) => Err(config_error(format!(
                "Invalid --stall-after duration '{value}': must be greater than zero"
            ))),
            Err(e) => Err(config_error(format!(
                "Invalid --stall-after duration '{value}': {e}"
            ))),
        })
        .transpose()?;

    let config = daemon::server::DaemonConfig {
        rules_path,
        rulesets,
        ruleset_classifier,
        pipelines,
        pipeline_paths: file_pipeline_paths,
        corr_config,
        stall_after,
        maintenance,
        tenancy,
        input_tenant,
        nats_tenants,
        include_event,
        match_detail,
        pretty,
        api_addr: addr,
        api_listener,
        event_filter,
        state_db,
        state_save_interval,
        watchlist_archive_max_age,
        input,
        stdin_mode,
        #[cfg(feature = "daemon-otlp")]
        otlp_limits: rsigma_runtime::OtlpLimits {
            max_records: otlp_max_records,
            ..rsigma_runtime::OtlpLimits::default()
        },
        output,
        buffer_size,
        batch_size,
        threads,
        drain_timeout,
        delivery_config,
        dlq,
        input_format: parsed_input_format,
        #[cfg(feature = "daemon-nats")]
        nats_config,
        #[cfg(feature = "daemon-nats")]
        replay_policy,
        #[cfg(feature = "daemon-nats")]
        consumer_group,
        state_restore_mode,
        allow_remote_include,
        strict_rules,
        runtime_placeholders,
        runtime_placeholder_budget,
        bloom_prefilter,
        bloom_max_bytes,
        observe_fields,
        observe_fields_max_keys,
        observe_schemas,
        discover_schemas,
        schema_config,
        schema_routing,
        schema_partition_rules,
        on_unknown,
        logsource_routing,
        logsource_field_map,
        event_logsource,
        #[cfg(feature = "daachorse-index")]
        cross_rule_ac,
        enrichers_path,
        #[cfg(feature = "stix-enrich")]
        stix_store_path,
        #[cfg(feature = "stix-enrich")]
        stix_store_allow_custom,
        alert_pipeline_path,
        risk_path,
        webhook_paths,
        source_paths,
        source_registry,
        tap,
        tail,
        dispositions,
        capture,
        api_auth,
        audit,
        fatal,
        shutdown: shutdown.unwrap_or(daemon::server::ShutdownSource::Signals),
        ready,
        embedded,
        #[cfg(feature = "daemon-tls")]
        tls_state,
    };

    // The detection pool is rayon's global pool, built once per process, so a
    // later daemon in the same process must ask for the size it already has.
    if let Some(n) = threads.detect_threads
        && let Err(e) = rsigma_runtime::init_detection_pool(n)
        && rsigma_runtime::detection_threads() != n
    {
        return Err(config_error(format!(
            "Failed to build the detection thread pool: {e}; the detection thread pool is process-wide and is already set to a different size; run daemons with different detection thread counts in separate processes"
        )));
    }
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Some(n) = threads.worker_threads {
        builder.worker_threads(n);
    }
    let rt = builder
        .enable_all()
        .build()
        .map_err(|e| config_error(format!("Failed to create Tokio runtime: {e}")))?;

    let result = rt.block_on(daemon::run_daemon(config));
    // Dropping the runtime closes the state database, which folds its
    // write-ahead log back into the file.
    drop(rt);
    result
}

// ---------------------------------------------------------------------------
// Input format parsing
// ---------------------------------------------------------------------------

/// Parse `--input-format`, returning the error text the CLI prints on an
/// unknown format or timezone offset.
pub(crate) fn parse_input_format(
    format_str: &str,
    syslog_tz: &str,
    strip_bom: bool,
) -> Result<rsigma_runtime::InputFormat, String> {
    use rsigma_runtime::InputFormat;
    use rsigma_runtime::input::SyslogConfig;

    let tz_secs = parse_tz_offset(syslog_tz)?;

    Ok(match format_str {
        "auto" => InputFormat::Auto(SyslogConfig {
            default_tz_offset_secs: tz_secs,
            strip_bom,
        }),
        "json" => InputFormat::Json,
        "syslog" => InputFormat::Syslog(SyslogConfig {
            default_tz_offset_secs: tz_secs,
            strip_bom,
        }),
        "plain" => InputFormat::Plain,
        #[cfg(feature = "logfmt")]
        "logfmt" => InputFormat::Logfmt,
        #[cfg(feature = "cef")]
        "cef" => InputFormat::Cef,
        other => {
            let unknown = format!("Unknown input format: '{other}'");
            let lines = [
                unknown.as_str(),
                "Supported formats: auto, json, syslog, plain",
                #[cfg(feature = "logfmt")]
                "  (with logfmt feature): logfmt",
                #[cfg(feature = "cef")]
                "  (with cef feature): cef",
            ];
            return Err(lines.join("\n"));
        }
    })
}

/// What protects the API listener, as input to [`enforce_listener_policy`].
struct ListenerSecurity {
    /// The listener terminates TLS.
    tls: bool,
    /// Requests must carry a bearer token or a verified client certificate.
    authenticated: bool,
}

/// Refuse to start on a non-loopback TCP address that serves plaintext or
/// accepts unauthenticated requests without the matching opt-in flag, and
/// warn when the operator opts out of authentication. A `unix://` address is
/// gated by filesystem permissions and is exempt. Exits with `CONFIG_ERROR`
/// so the operator sees the problem before the daemon spins up.
fn enforce_listener_policy(
    addr: &daemon::listen::ListenAddr,
    security: ListenerSecurity,
    allow_plaintext: bool,
    allow_unauthenticated: bool,
) -> Result<(), daemon::DaemonExit> {
    use daemon::listen::{enforce_auth_policy, enforce_plaintext_policy};

    let tcp_addr = match addr {
        daemon::listen::ListenAddr::Tcp(sa) => *sa,
        #[cfg(unix)]
        daemon::listen::ListenAddr::Unix(_) => return Ok(()),
    };

    if !security.tls
        && let Err(msg) = enforce_plaintext_policy(tcp_addr, allow_plaintext)
    {
        return Err(config_error(msg.to_string()));
    }
    if let Err(msg) = enforce_auth_policy(tcp_addr, security.authenticated, allow_unauthenticated) {
        return Err(config_error(msg.to_string()));
    }
    if !security.authenticated && !tcp_addr.ip().is_loopback() {
        tracing::warn!(
            addr = %tcp_addr,
            "API authentication is disabled on a non-loopback address; any client \
             that can reach it can reload rules, change silences and dispositions, \
             and read detection state"
        );
    }
    Ok(())
}

/// Resolve the API listener protections: the `Host` guard for a TCP
/// listener, the connection limits, and the TLS handshake timeout.
/// `authenticated` holds when every route except `/healthz` and `/readyz`
/// needs a token or a client certificate; `has_auth_block` when
/// `daemon.api.auth` or `--api-token-env` configures tokens at all.
fn resolve_api_listener(
    addr: Option<&daemon::listen::ListenAddr>,
    args: ApiListenerArgs,
    authenticated: bool,
    has_auth_block: bool,
    #[cfg(feature = "daemon-tls")] tls_handshake_timeout: &str,
) -> Result<daemon::server::ApiListenerSettings, String> {
    let read_timeout = parse_positive_duration("daemon.api.read_timeout", &args.read_timeout)?;
    if args.max_connections == 0 {
        return Err("Invalid daemon.api.max_connections 0: must be at least 1".to_string());
    }
    let host_guard = match addr {
        None => None,
        Some(daemon::listen::ListenAddr::Tcp(bind)) => {
            let any_host = args
                .allowed_hosts
                .iter()
                .any(|h| h.trim() == rsigma_runtime::http_guard::ANY_HOST);
            if any_host && has_auth_block && !authenticated {
                return Err(format!(
                    "Invalid daemon.api.allowed_hosts: allowed host '{}' turns off Host validation and needs every route except /healthz and /readyz to require a token or client certificate, but daemon.api.auth.anonymous_permissions leaves some open",
                    rsigma_runtime::http_guard::ANY_HOST
                ));
            }
            let guard = rsigma_runtime::http_guard::guard_for_listener(
                *bind,
                &args.allowed_hosts,
                authenticated,
            )
            .map_err(|e| format!("Invalid daemon.api.allowed_hosts: {e}"))?;
            if let Some(hosts) = guard.hosts().filter(|_| !bind.ip().is_loopback())
                && args.allowed_hosts.is_empty()
            {
                tracing::warn!(
                    hosts = %hosts.join(","),
                    "Only these Host headers are accepted on a non-loopback API address; \
                     pass --api-allowed-host for the names clients use to reach it"
                );
            }
            Some(guard)
        }
        #[cfg(unix)]
        Some(daemon::listen::ListenAddr::Unix(_)) => {
            if !args.allowed_hosts.is_empty() {
                tracing::warn!("daemon.api.allowed_hosts has no effect on a unix:// API address");
            }
            None
        }
    };
    Ok(daemon::server::ApiListenerSettings {
        host_guard,
        limits: rsigma_runtime::http_server::ServeLimits::new(args.max_connections, read_timeout),
        #[cfg(feature = "daemon-tls")]
        tls_handshake_timeout: parse_positive_duration(
            "daemon.api.tls.handshake_timeout",
            tls_handshake_timeout,
        )?,
    })
}

/// Parse a non-zero duration such as `30s` for the config key `key`.
fn parse_positive_duration(key: &str, value: &str) -> Result<std::time::Duration, String> {
    match humantime::parse_duration(value) {
        Ok(d) if !d.is_zero() => Ok(d),
        Ok(_) => Err(format!(
            "Invalid {key} '{value}': must be greater than zero"
        )),
        Err(e) => Err(format!("Invalid {key} '{value}': {e}")),
    }
}

/// Build the TLS state from CLI flags. Returns `None` when TLS is not
/// requested. Exits with `CONFIG_ERROR` on validation failure so the
/// operator sees the problem before the daemon spins up.
#[cfg(feature = "daemon-tls")]
fn build_tls_state(
    args: &TlsCliArgs,
    addr: &daemon::listen::ListenAddr,
) -> Result<Option<daemon::tls::TlsState>, daemon::DaemonExit> {
    use daemon::tls::{TlsCliConfig, TlsMinVersion, TlsState};

    // TLS terminates on a TCP socket. A unix:// listener is gated by filesystem
    // permissions instead, so cert/key on a UDS address is a configuration
    // error.
    match addr {
        daemon::listen::ListenAddr::Tcp(_) => {}
        #[cfg(unix)]
        daemon::listen::ListenAddr::Unix(_) => {
            if args.cert.is_some() || args.key.is_some() {
                return Err(config_error(
                    "--tls-cert/--tls-key cannot be combined with a unix:// API address; \
                     a unix socket is secured by filesystem permissions, not TLS",
                ));
            }
            return Ok(None);
        }
    };

    match (args.cert.as_ref(), args.key.as_ref()) {
        (Some(cert), Some(key)) => {
            let min_version = args
                .min_version
                .parse::<TlsMinVersion>()
                .map_err(|e| config_error(e.to_string()))?;
            let kx_policy =
                crate::tls_policy::TlsKxPolicy::parse("--tls-kx-policy", &args.kx_policy)
                    .map_err(config_error)?;
            let cli_cfg = TlsCliConfig {
                cert_path: cert.clone(),
                key_path: key.clone(),
                key_password: args.key_password.clone(),
                client_ca_path: args.client_ca.clone(),
                min_version,
                kx_policy,
            };
            TlsState::from_paths(cli_cfg)
                .map(Some)
                .map_err(|e| config_error(format!("Failed to initialize TLS: {e}")))
        }
        (None, None) => Ok(None),
        _ => {
            // clap's `requires` should make this unreachable, but guard
            // anyway in case the validator is bypassed (e.g. tests).
            Err(config_error(
                "--tls-cert and --tls-key must be supplied together",
            ))
        }
    }
}

/// Parser for a count flag that must be at least 1.
fn at_least_one() -> clap::builder::RangedU64ValueParser<usize> {
    clap::builder::RangedU64ValueParser::<usize>::new().range(1..)
}

/// Reject thread sizes from a config file that the flag parsers would refuse.
fn check_thread_sizing(threads: &daemon::server::ThreadSizing) -> Result<(), String> {
    for (key, value) in [
        ("daemon.runtime.worker_threads", threads.worker_threads),
        ("daemon.runtime.detect_threads", threads.detect_threads),
        ("daemon.runtime.detect_inflight", threads.detect_inflight),
    ] {
        if value == Some(0) {
            return Err(format!("Invalid {key} 0: must be at least 1"));
        }
    }
    if let Some(depth) = threads.detect_inflight.filter(|depth| *depth > 8) {
        return Err(format!(
            "Invalid daemon.runtime.detect_inflight {depth}: must be between 1 and 8"
        ));
    }
    Ok(())
}

/// Reject a zero queue or batch size that arrived from a config file, which
/// the flag parser cannot see.
fn check_queue_sizes(
    buffer_size: usize,
    batch_size: usize,
    batch_max: usize,
) -> Result<(), String> {
    for (key, value) in [
        ("daemon.input.buffer_size", buffer_size),
        ("daemon.input.batch_size", batch_size),
        ("daemon.output.batch_max", batch_max),
    ] {
        if value == 0 {
            return Err(format!("Invalid {key} 0: must be at least 1"));
        }
    }
    Ok(())
}

fn effective_batch_size(batch_size: usize, buffer_size: usize) -> usize {
    batch_size.min(buffer_size)
}

/// Parse a timezone offset string like "+05:00" or "-08:00" into seconds east of UTC.
fn parse_tz_offset(s: &str) -> Result<i32, String> {
    let s = s.trim();
    if s == "UTC" || s == "utc" || s == "Z" || s == "+00:00" {
        return Ok(0);
    }

    let (sign, rest) = if let Some(rest) = s.strip_prefix('+') {
        (1i32, rest)
    } else if let Some(rest) = s.strip_prefix('-') {
        (-1i32, rest)
    } else {
        return Err(format!(
            "Invalid timezone offset: '{s}' (expected +HH:MM or -HH:MM)"
        ));
    };

    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 2 {
        return Err(format!(
            "Invalid timezone offset: '{s}' (expected +HH:MM or -HH:MM)"
        ));
    }

    let hours: i32 = parts[0]
        .parse()
        .map_err(|_| format!("Invalid timezone offset hours: '{}'", parts[0]))?;
    let minutes: i32 = parts[1]
        .parse()
        .map_err(|_| format!("Invalid timezone offset minutes: '{}'", parts[1]))?;

    Ok(sign * (hours * 3600 + minutes * 60))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Command, FromArgMatches};
    use std::path::Path;

    fn parse(argv: &[&str]) -> (DaemonArgs, ArgMatches) {
        let cmd = DaemonArgs::augment_args(Command::new("daemon"));
        let matches = cmd.get_matches_from(argv);
        let args = DaemonArgs::from_arg_matches(&matches).expect("valid args");
        (args, matches)
    }

    fn partial(yaml: &str) -> config::RsigmaConfigPartial {
        yaml_serde::from_str(yaml).expect("valid partial")
    }

    #[test]
    fn cli_flag_beats_config_file() {
        let (mut args, matches) =
            parse(&["daemon", "--rules", "/cli/rules", "--buffer-size", "999"]);
        let base = partial(
            "daemon:\n  rules: /file/rules\n  api:\n    addr: \"1.2.3.4:5\"\n  input:\n    buffer_size: 111\n",
        );
        apply_daemon_config(&mut args, &matches, base).unwrap();
        // CLI flags win over the file:
        assert_eq!(args.rules.as_deref(), Some(Path::new("/cli/rules")));
        assert_eq!(args.buffer_size, 999);
        // The file fills a flag the user did not set:
        assert_eq!(args.api_addr, "1.2.3.4:5");
    }

    #[test]
    fn config_fills_unset_rules() {
        let (mut args, matches) = parse(&["daemon"]);
        let base = partial("daemon:\n  rules: /file/rules\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert_eq!(args.rules.as_deref(), Some(Path::new("/file/rules")));
    }

    #[test]
    fn correlation_output_config_and_cli_precedence() {
        let (mut args, matches) = parse(&["daemon"]);
        let base = partial("daemon:\n  correlation:\n    emit_detections: true\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(args.emit_detections);

        let (mut args, matches) = parse(&["daemon"]);
        let base = partial("daemon:\n  correlation:\n    no_detections: false\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(args.emit_detections);

        let (mut args, matches) = parse(&["daemon", "--no-detections"]);
        let base = partial("daemon:\n  correlation:\n    emit_detections: true\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(!args.emit_detections);
        assert!(args.no_detections);
    }

    #[test]
    fn max_absence_entries_flag_beats_config_file() {
        let (mut args, matches) = parse(&["daemon", "--max-absence-entries", "7"]);
        let base = partial("daemon:\n  correlation:\n    max_absence_entries: 5\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert_eq!(args.max_absence_entries, 7);

        let (mut args, matches) = parse(&["daemon"]);
        let base = partial("daemon:\n  correlation:\n    max_absence_entries: 5\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert_eq!(args.max_absence_entries, 5);
    }

    #[test]
    fn late_event_keys_flag_beats_config_file() {
        let base = || {
            partial(
                "daemon:\n  stall_after: 2m\n  correlation:\n    absence_max_lag: 5m\n    absence_retract: 1h\n    reorder_window: 30s\n    max_reorder_events: 500\n    maintenance: /file/maintenance.yml\n",
            )
        };
        let (mut args, matches) = parse(&["daemon"]);
        apply_daemon_config(&mut args, &matches, base()).unwrap();
        assert_eq!(args.stall_after.as_deref(), Some("2m"));
        assert_eq!(args.absence_max_lag, "5m");
        assert_eq!(args.absence_retract.as_deref(), Some("1h"));
        assert_eq!(args.reorder_window, "30s");
        assert_eq!(args.max_reorder_events, 500);
        assert_eq!(
            args.maintenance.as_deref(),
            Some(Path::new("/file/maintenance.yml"))
        );

        let (mut args, matches) = parse(&[
            "daemon",
            "--stall-after",
            "10s",
            "--absence-max-lag",
            "1m",
            "--absence-retract",
            "5m",
            "--reorder-window",
            "2s",
            "--max-reorder-events",
            "7",
            "--maintenance",
            "/cli/maintenance.yml",
        ]);
        apply_daemon_config(&mut args, &matches, base()).unwrap();
        assert_eq!(args.stall_after.as_deref(), Some("10s"));
        assert_eq!(args.absence_max_lag, "1m");
        assert_eq!(args.absence_retract.as_deref(), Some("5m"));
        assert_eq!(args.reorder_window, "2s");
        assert_eq!(args.max_reorder_events, 7);
        assert_eq!(
            args.maintenance.as_deref(),
            Some(Path::new("/cli/maintenance.yml"))
        );
    }

    #[test]
    fn runtime_placeholder_budget_merges_from_engine_config() {
        let (mut args, matches) = parse(&["daemon"]);
        assert_eq!(
            args.runtime_placeholder_budget,
            rsigma_eval::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET
        );
        apply_daemon_config(
            &mut args,
            &matches,
            partial("daemon:\n  engine:\n    runtime_placeholder_budget: 900\n"),
        )
        .unwrap();
        assert_eq!(args.runtime_placeholder_budget, 900);
        let (mut args, matches) = parse(&["daemon", "--runtime-placeholder-budget", "9"]);
        apply_daemon_config(
            &mut args,
            &matches,
            partial("daemon:\n  engine:\n    runtime_placeholder_budget: 900\n"),
        )
        .unwrap();
        assert_eq!(args.runtime_placeholder_budget, 9);
    }

    #[test]
    fn runtime_placeholders_merges_like_strict_rules() {
        let (mut args, matches) = parse(&["daemon"]);
        assert_eq!(args.runtime_placeholders, "warn");
        let base = partial(
            "daemon:\n  engine:\n    runtime_placeholders: reject\n    strict_rules: true\n",
        );
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert_eq!(args.runtime_placeholders, "reject");
        assert!(args.strict_rules);

        let (mut args, matches) = parse(&["daemon", "--runtime-placeholders", "allow"]);
        let base = partial("daemon:\n  engine:\n    runtime_placeholders: reject\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert_eq!(args.runtime_placeholders, "allow");
    }

    #[test]
    fn legacy_no_detections_key_survives_the_defaults_layer() {
        use config::Merge;

        let layered = |file: &str| config::defaults::defaults_partial().merge(partial(file));

        let (mut args, matches) = parse(&["daemon"]);
        apply_daemon_config(&mut args, &matches, config::defaults::defaults_partial()).unwrap();
        assert!(!args.emit_detections);

        let (mut args, matches) = parse(&["daemon"]);
        let base = layered("daemon:\n  correlation:\n    no_detections: false\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(args.emit_detections);

        let (mut args, matches) = parse(&["daemon"]);
        let base = layered("daemon:\n  correlation:\n    no_detections: true\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(!args.emit_detections);

        // The current key wins when one layer sets both.
        let (mut args, matches) = parse(&["daemon"]);
        let base = layered(
            "daemon:\n  correlation:\n    emit_detections: false\n    no_detections: false\n",
        );
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(!args.emit_detections);

        // A higher layer's `emit_detections` beats a lower layer's legacy key.
        let (mut args, matches) = parse(&["daemon"]);
        let base = layered("daemon:\n  correlation:\n    no_detections: false\n").merge(partial(
            "daemon:\n  correlation:\n    emit_detections: false\n",
        ));
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(!args.emit_detections);

        // CLI flags still beat both keys.
        let (mut args, matches) = parse(&["daemon", "--no-detections"]);
        let base = layered("daemon:\n  correlation:\n    no_detections: false\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(!args.emit_detections);
    }

    #[test]
    fn batch_size_defaults_to_parallel_batch() {
        let (args, _) = parse(&["daemon"]);
        assert_eq!(args.batch_size, 128);
    }

    #[test]
    fn thread_sizing_flags_beat_the_config_file() {
        let yaml = "daemon:\n  runtime:\n    worker_threads: 3\n    detect_threads: 5\n    detect_inflight: 2\n";
        let (mut args, matches) = parse(&["daemon"]);
        apply_daemon_config(&mut args, &matches, partial(yaml)).unwrap();
        assert_eq!(
            (
                args.worker_threads,
                args.detect_threads,
                args.detect_inflight
            ),
            (Some(3), Some(5), Some(2))
        );

        let (mut args, matches) = parse(&[
            "daemon",
            "--worker-threads",
            "1",
            "--detect-threads",
            "2",
            "--detect-inflight",
            "4",
        ]);
        apply_daemon_config(&mut args, &matches, partial(yaml)).unwrap();
        assert_eq!(
            (
                args.worker_threads,
                args.detect_threads,
                args.detect_inflight
            ),
            (Some(1), Some(2), Some(4))
        );

        let (args, _) = parse(&["daemon"]);
        assert_eq!(
            (
                args.worker_threads,
                args.detect_threads,
                args.detect_inflight
            ),
            (None, None, None)
        );
    }

    #[test]
    fn out_of_range_thread_sizing_is_rejected() {
        for argv in [
            ["daemon", "--detect-inflight", "9"],
            ["daemon", "--detect-inflight", "0"],
            ["daemon", "--worker-threads", "0"],
            ["daemon", "--detect-threads", "0"],
        ] {
            let cmd = DaemonArgs::augment_args(Command::new("daemon"));
            let err = cmd.try_get_matches_from(argv).expect_err(argv[1]);
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        }
        let sizing = |worker, detect, inflight| daemon::server::ThreadSizing {
            worker_threads: worker,
            detect_threads: detect,
            detect_inflight: inflight,
        };
        assert_eq!(
            check_thread_sizing(&sizing(None, None, Some(9))).unwrap_err(),
            "Invalid daemon.runtime.detect_inflight 9: must be between 1 and 8"
        );
        assert_eq!(
            check_thread_sizing(&sizing(Some(0), None, None)).unwrap_err(),
            "Invalid daemon.runtime.worker_threads 0: must be at least 1"
        );
        assert_eq!(
            check_thread_sizing(&sizing(None, Some(0), None)).unwrap_err(),
            "Invalid daemon.runtime.detect_threads 0: must be at least 1"
        );
        assert!(check_thread_sizing(&sizing(Some(2), Some(4), Some(8))).is_ok());
    }

    #[test]
    fn zero_size_flags_are_rejected() {
        for flag in ["--buffer-size", "--batch-size", "--sink-batch-max"] {
            let cmd = DaemonArgs::augment_args(Command::new("daemon"));
            let err = cmd
                .try_get_matches_from(["daemon", flag, "0"])
                .expect_err(flag);
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{flag}"
            );
            assert!(err.to_string().contains("0 is not in 1.."), "{flag}: {err}");
        }
    }

    #[test]
    fn zero_sizes_from_a_config_file_are_rejected() {
        let cases = [
            (
                "daemon:\n  input:\n    buffer_size: 0\n",
                "daemon.input.buffer_size",
            ),
            (
                "daemon:\n  input:\n    batch_size: 0\n",
                "daemon.input.batch_size",
            ),
            (
                "daemon:\n  output:\n    batch_max: 0\n",
                "daemon.output.batch_max",
            ),
        ];
        for (yaml, key) in cases {
            let (mut args, matches) = parse(&["daemon"]);
            apply_daemon_config(&mut args, &matches, partial(yaml)).unwrap();
            let err = check_queue_sizes(args.buffer_size, args.batch_size, args.batch_max)
                .expect_err(key);
            assert_eq!(err, format!("Invalid {key} 0: must be at least 1"));
        }
        let (args, _) = parse(&["daemon"]);
        assert!(check_queue_sizes(args.buffer_size, args.batch_size, args.batch_max).is_ok());
    }

    #[test]
    fn batch_size_is_capped_at_buffer_size() {
        assert_eq!(effective_batch_size(128, 10_000), 128);
        assert_eq!(effective_batch_size(512, 64), 64);
    }

    #[test]
    fn parse_input_format_threads_strip_bom() {
        use rsigma_runtime::InputFormat;
        use rsigma_runtime::input::SyslogConfig;

        assert_eq!(
            parse_input_format("syslog", "+00:00", false).unwrap(),
            InputFormat::Syslog(SyslogConfig {
                default_tz_offset_secs: 0,
                strip_bom: false,
            })
        );
        assert_eq!(
            parse_input_format("auto", "+00:00", true).unwrap(),
            InputFormat::Auto(SyslogConfig {
                default_tz_offset_secs: 0,
                strip_bom: true,
            })
        );
    }

    #[test]
    fn syslog_strip_bom_default_on_config_off_flag_wins() {
        // Default (no flag, no file): stripping is on.
        let (args, _) = parse(&["daemon", "--rules", "/r"]);
        assert!(args.syslog_strip_bom);

        // File disables it and the operator did not set the flag: file applies.
        let (mut args, matches) = parse(&["daemon", "--rules", "/r"]);
        let base = partial("daemon:\n  input:\n    syslog_strip_bom: false\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(!args.syslog_strip_bom);

        // Explicit CLI flag wins over the file.
        let (mut args, matches) = parse(&["daemon", "--rules", "/r", "--syslog-strip-bom", "true"]);
        let base = partial("daemon:\n  input:\n    syslog_strip_bom: false\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(args.syslog_strip_bom);
    }

    #[test]
    fn stdin_mode_default_batch_config_stream_flag_wins() {
        let (args, _) = parse(&["daemon", "--rules", "/r"]);
        assert_eq!(args.stdin_mode, "batch");

        let (mut args, matches) = parse(&["daemon", "--rules", "/r"]);
        let base = partial("daemon:\n  input:\n    stdin_mode: stream\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert_eq!(args.stdin_mode, "stream");

        let (mut args, matches) = parse(&["daemon", "--rules", "/r", "--stdin-mode", "batch"]);
        let base = partial("daemon:\n  input:\n    stdin_mode: stream\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert_eq!(args.stdin_mode, "batch");
    }

    #[test]
    fn schema_block_from_config_file() {
        let (mut args, matches) = parse(&["daemon", "--rules", "/r"]);
        let base = partial(
            "daemon:\n  schema:\n    observe: true\n    routing: true\n    config: /file/schema.yml\n    on_unknown: drop\n",
        );
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(args.observe_schemas);
        assert!(args.schema_routing);
        assert_eq!(
            args.schema_config.as_deref(),
            Some(Path::new("/file/schema.yml"))
        );
        assert_eq!(args.on_unknown.as_deref(), Some("drop"));
    }

    #[test]
    fn schema_flag_beats_config_file() {
        let (mut args, matches) = parse(&["daemon", "--rules", "/r", "--on-unknown", "error"]);
        let base = partial("daemon:\n  schema:\n    routing: true\n    on_unknown: drop\n");
        apply_daemon_config(&mut args, &matches, base).unwrap();
        // Routing comes from the file; the explicit flag wins for on_unknown.
        assert!(args.schema_routing);
        assert_eq!(args.on_unknown.as_deref(), Some("error"));
    }

    #[test]
    fn logsource_block_from_config_file() {
        let (mut args, matches) = parse(&["daemon", "--rules", "/r"]);
        let base = partial(
            "daemon:\n  logsource_routing:\n    enabled: true\n    field_map:\n      product: os\n    event_logsource:\n      product: windows\n",
        );
        apply_daemon_config(&mut args, &matches, base).unwrap();
        assert!(args.logsource_routing);
        assert_eq!(args.logsource_field_map.as_deref(), Some("product=os"));
        assert_eq!(args.event_logsource.as_deref(), Some("product=windows"));
    }

    #[test]
    fn logsource_flag_beats_config_file() {
        let (mut args, matches) = parse(&[
            "daemon",
            "--rules",
            "/r",
            "--event-logsource",
            "product=linux",
        ]);
        let base = partial(
            "daemon:\n  logsource_routing:\n    enabled: true\n    event_logsource:\n      product: windows\n",
        );
        apply_daemon_config(&mut args, &matches, base).unwrap();
        // Enabled comes from the file; the explicit flag wins for event-logsource.
        assert!(args.logsource_routing);
        assert_eq!(args.event_logsource.as_deref(), Some("product=linux"));
    }
}
