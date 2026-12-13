//! The single source of truth for every config default.
//!
//! These constants and [`defaults_partial`] are the lowest layer of the
//! resolution stack. Once the daemon/eval flags are repointed at these
//! constants (in the command-wiring phase), there is exactly one place a
//! default is written, and a drift-guard test pins clap to these values.

use super::schema::{
    ApiPartial, BacktestPartial, CapturePartial, CorrelationPartial, DaemonPartial,
    DispositionsPartial, DocPartial, EnginePartial, EvalPartial, GlobalPartial, HygienePartial,
    InputPartial, LogsourcePartial, OutputPartial, RsigmaConfigPartial, SchemaPartial,
    ScorecardPartial, StatePartial, TailPartial, TapPartial,
};

pub(crate) const CONFIG_VERSION: u32 = 1;
pub(crate) const LOG_FORMAT: &str = "text";
pub(crate) const API_ADDR: &str = "127.0.0.1:9090";
pub(crate) const INPUT_SOURCE: &str = "stdin";
pub(crate) const STDIN_MODE: &str = "batch";
pub(crate) const INPUT_FORMAT: &str = "auto";
pub(crate) const SYSLOG_TZ: &str = "+00:00";
pub(crate) const SYSLOG_STRIP_BOM: bool = true;
pub(crate) const BUFFER_SIZE: usize = 10_000;
/// Most log records one OTLP request may carry.
pub(crate) const OTLP_MAX_RECORDS: usize = 10_000;
pub(crate) const BATCH_SIZE: usize = 128;
pub(crate) const DRAIN_TIMEOUT: u64 = 5;
pub(crate) const CORRELATION_ACTION: &str = "alert";
pub(crate) const CORRELATION_EVENT_MODE: &str = "none";
pub(crate) const MAX_CORRELATION_EVENTS: usize = 10;
/// Default hard cap on `(correlation, group-key)` state entries. Must match
/// `CorrelationConfig::default().max_state_entries` in rsigma-eval; a
/// drift-guard test pins the two together.
pub(crate) const MAX_STATE_ENTRIES: usize = 100_000;
/// Default cap on absence groups with a pending obligation or an armed
/// deadman. Must match `CorrelationConfig::default().max_absence_entries` in
/// rsigma-eval; a drift-guard test pins the two together.
pub(crate) const MAX_ABSENCE_ENTRIES: usize = 100_000;
/// Default bound on how far an event timestamp may run ahead of the wall
/// clock. Must parse to `CorrelationConfig::default().max_future_skew` in
/// rsigma-eval; a drift-guard test pins the two together.
pub(crate) const MAX_FUTURE_SKEW: &str = "5m";
pub(crate) const TIMESTAMP_FALLBACK: &str = "wallclock";
pub(crate) const STATE_SAVE_INTERVAL: u64 = 30;
/// How long saved indicators of a removed watchlist stay in the archive.
pub(crate) const WATCHLIST_ARCHIVE_MAX_AGE: &str = "90d";
pub(crate) const OBSERVE_FIELDS_MAX_KEYS: usize = 10_000;
/// Live event-tap defaults (`daemon.tap.*`). The tap is opt-in: it exfiltrates
/// raw event traffic, so it ships disabled and is enabled with
/// `daemon.tap.enabled: true` (or the `--enable-tap` flag).
pub(crate) const TAP_ENABLED: bool = false;
pub(crate) const TAP_BUFFER_EVENTS: usize = 8_192;
pub(crate) const TAP_MAX_SESSIONS: usize = 2;
pub(crate) const TAP_MAX_DURATION: &str = "5m";
/// Live detection-tail defaults (`daemon.tail.*`). Opt-in like the tap: it
/// ships disabled and is enabled with `daemon.tail.enabled: true` (or the
/// `--enable-tail` flag).
pub(crate) const TAIL_ENABLED: bool = false;
pub(crate) const TAIL_BUFFER_EVENTS: usize = 8_192;
pub(crate) const TAIL_MAX_SESSIONS: usize = 2;
/// Triage feedback loop defaults (`daemon.dispositions.*`). Opt-in: the
/// disposition endpoints and the per-rule false-positive ratio ship disabled
/// and are enabled with `daemon.dispositions.enabled: true` (or the
/// `--enable-dispositions` flag). The window matches the SOC-metrics reporting
/// cadence; the numerator counts false positives only; the minimum sample keeps
/// a single false positive from publishing a misleading 100%.
pub(crate) const DISPOSITIONS_ENABLED: bool = false;
pub(crate) const DISPOSITIONS_WINDOW: &str = "30d";
pub(crate) const DISPOSITIONS_NUMERATOR: &str = "fp_only";
pub(crate) const DISPOSITIONS_MIN_SAMPLE: u64 = 5;
pub(crate) const DISPOSITIONS_MAX_RULES: usize = 10_000;
pub(crate) const DISPOSITIONS_MAX_RULES_TOTAL: usize = 100_000;
/// Verdict-driven evidence capture (`daemon.capture.*`). Off by default and
/// startup-only: enabling it or changing bounds requires a daemon restart.
pub(crate) const CAPTURE_ENABLED: bool = false;
pub(crate) const CAPTURE_MAX_INCIDENTS: usize = 1_000;
pub(crate) const CAPTURE_MAX_EVENTS_PER_INCIDENT: usize = 1_000;
pub(crate) const CAPTURE_MAX_EVENT_BYTES: usize = 1024 * 1024;
pub(crate) const CAPTURE_MAX_BYTES_PER_INCIDENT: usize = 16 * 1024 * 1024;
pub(crate) const CAPTURE_MAX_CAPTURE_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const CAPTURE_TTL: &str = "24h";
pub(crate) const CAPTURE_MAX_SPOOL_BYTES: u64 = 10 * 1024 * 1024 * 1024;
pub(crate) const CAPTURE_SPOOL_QUEUE_CAPACITY: usize = 128;
/// Schema classification and routing defaults (`daemon.schema.*`,
/// `eval.schema.*`). Both observation and routing are opt-in. The unknown-schema
/// policy defaults to `warn` (log and evaluate against every set).
pub(crate) const SCHEMA_OBSERVE: bool = false;
pub(crate) const SCHEMA_DISCOVER: bool = false;
pub(crate) const SCHEMA_ROUTING: bool = false;
pub(crate) const SCHEMA_PARTITION_RULES: bool = false;
pub(crate) const SCHEMA_ON_UNKNOWN: &str = "warn";
/// Logsource-aware evaluation defaults (`daemon.logsource_routing.*`,
/// `eval.logsource_routing.*`). Opt-in; off by default, as is the reserved
/// strict subset-routing mode.
pub(crate) const LOGSOURCE_ROUTING: bool = false;
pub(crate) const LOGSOURCE_STRICT: bool = false;
pub(crate) const STDOUT_SINK: &str = "stdout";
/// Async delivery-layer tuning shared by every sink. `queue_depth` is not a
/// separate key; it follows `buffer_size`.
pub(crate) const SINK_RETRY_MAX: u32 = 3;
pub(crate) const SINK_BACKOFF_BASE_MS: u64 = 100;
pub(crate) const SINK_BACKOFF_MAX_MS: u64 = 5_000;
pub(crate) const SINK_BATCH_MAX: usize = 64;
pub(crate) const SINK_BATCH_FLUSH_MS: u64 = 0;
/// Default HTTP egress policy applied to dynamic-source and enrichment HTTP
/// clients. `default` blocks link-local and known cloud-metadata addresses
/// (the classic SSRF targets) while leaving loopback and RFC1918 private
/// addresses reachable so internal threat-intel APIs keep working.
pub(crate) const EGRESS_POLICY: &str = "default";
/// Default match-detail verbosity for detection output. `off` preserves the
/// historical `{ field, value }` wire shape.
pub(crate) const MATCH_DETAIL: &str = "off";
/// Default policy for rules that fill `expand` placeholders from event fields
/// at match time: load them with a warning.
pub(crate) const RUNTIME_PLACEHOLDERS: &str = "warn";
/// Default minimum TLS version for the daemon API listener. Only consumed by
/// the `--tls-min-version` flag, so it is gated on the same `daemon-tls`
/// feature to avoid a dead-code warning in builds without it.
#[cfg(feature = "daemon-tls")]
pub(crate) const TLS_MIN_VERSION: &str = "1.3";
/// Default TLS key exchange policy for the daemon and MCP listeners. Only
/// consumed by the `--tls-kx-policy` flags, so it is gated on the same
/// `daemon-tls` feature to avoid a dead-code warning in builds without it.
#[cfg(feature = "daemon-tls")]
pub(crate) const TLS_KX_POLICY: &str = "prefer-pq";
/// Default TLS handshake deadline for the daemon API listener.
#[cfg(feature = "daemon-tls")]
pub(crate) const TLS_HANDSHAKE_TIMEOUT: &str = "10s";
/// API listener connection cap and read timeout (`daemon.api.max_connections`,
/// `daemon.api.read_timeout`).
pub(crate) const API_MAX_CONNECTIONS: usize = 1024;
pub(crate) const API_READ_TIMEOUT: &str = "30s";
/// `rule scorecard` verdict thresholds, the SOC quality-metrics defaults from
/// the hackforlab detection-quality writeup. A drift-guard test pins the clap
/// flag defaults to these constants.
pub(crate) const SCORECARD_MIN_PRECISION: f64 = 0.80;
pub(crate) const SCORECARD_TUNE_MAX_PRECISION: f64 = 0.50;
pub(crate) const SCORECARD_RETIRE_MAX_PRECISION: f64 = 0.10;
pub(crate) const SCORECARD_MIN_VOLUME: u64 = 1;
pub(crate) const SCORECARD_STALE_WINDOW_DAYS: u64 = 30;
pub(crate) const SCORECARD_MAX_FP_RATIO: f64 = 0.50;
/// Default `--fail-on` policy: report only, never fail on verdicts.
pub(crate) const SCORECARD_FAIL_ON: &str = "none";
/// Default `rule doc --fail-on-missing`: report only, never fail. A drift-guard
/// test pins the clap flag default to this constant.
pub(crate) const DOC_FAIL_ON_MISSING: bool = false;
/// `rule hygiene` duration thresholds. A drift-guard test pins the clap flag
/// defaults to these constants. One year is a practical default for both
/// silence and modified-date staleness; override per program via flags or
/// `hygiene.*` config.
pub(crate) const HYGIENE_SILENT_THRESHOLD: &str = "365d";
pub(crate) const HYGIENE_STALE_THRESHOLD: &str = "365d";

/// A fully-populated partial holding every compiled default.
///
/// Fields that are genuinely required at runtime (e.g. `daemon.rules`) stay
/// `None`: they have no default and must be supplied by a file, env, or flag.
pub(crate) fn defaults_partial() -> RsigmaConfigPartial {
    RsigmaConfigPartial {
        version: Some(CONFIG_VERSION),
        global: Some(GlobalPartial {
            log_format: Some(LOG_FORMAT.to_string()),
            color: None,
            output_format: None,
            tls_client_kx_policy: None,
            allow_project_overwrite: None,
        }),
        daemon: Some(DaemonPartial {
            rules: None,
            pipelines: Some(Vec::new()),
            rulesets: None,
            sources: Some(Vec::new()),
            enrichers: None,
            stix_store: None,
            stix_store_allow_custom: false,
            alert_pipeline: None,
            risk: None,
            stall_after: None,
            api: Some(ApiPartial {
                addr: Some(API_ADDR.to_string()),
                tls: None,
                auth: None,
                allow_unauthenticated: Some(false),
                audit: None,
                allowed_hosts: None,
                max_connections: Some(API_MAX_CONNECTIONS),
                read_timeout: Some(API_READ_TIMEOUT.to_string()),
            }),
            input: Some(InputPartial {
                source: Some(INPUT_SOURCE.to_string()),
                stdin_mode: Some(STDIN_MODE.to_string()),
                format: Some(INPUT_FORMAT.to_string()),
                syslog_tz: Some(SYSLOG_TZ.to_string()),
                syslog_strip_bom: Some(SYSLOG_STRIP_BOM),
                buffer_size: Some(BUFFER_SIZE),
                batch_size: Some(BATCH_SIZE),
                otlp_max_records: Some(OTLP_MAX_RECORDS),
                jq: None,
                jsonpath: None,
                tenant: None,
                nats_tenants: None,
            }),
            output: Some(OutputPartial {
                sinks: Some(vec![STDOUT_SINK.to_string()]),
                dlq: None,
                drain_timeout: Some(DRAIN_TIMEOUT),
                include_event: Some(false),
                pretty: Some(false),
                retry_max: Some(SINK_RETRY_MAX),
                backoff_base_ms: Some(SINK_BACKOFF_BASE_MS),
                backoff_max_ms: Some(SINK_BACKOFF_MAX_MS),
                batch_max: Some(SINK_BATCH_MAX),
                batch_flush_ms: Some(SINK_BATCH_FLUSH_MS),
                webhooks: Some(Vec::new()),
            }),
            correlation: Some(CorrelationPartial {
                suppress: None,
                action: Some(CORRELATION_ACTION.to_string()),
                event_mode: Some(CORRELATION_EVENT_MODE.to_string()),
                max_events: Some(MAX_CORRELATION_EVENTS),
                max_state_entries: Some(MAX_STATE_ENTRIES),
                max_absence_entries: Some(MAX_ABSENCE_ENTRIES),
                max_group_entries: None,
                max_future_skew: Some(MAX_FUTURE_SKEW.to_string()),
                timestamp_fields: None,
                timestamp_fallback: Some(TIMESTAMP_FALLBACK.to_string()),
                emit_detections: Some(false),
                no_detections: None,
                absence_max_lag: Some("0s".to_string()),
                absence_retract: None,
                reorder_window: Some("0s".to_string()),
                max_reorder_events: Some(100_000),
                maintenance: None,
            }),
            state: Some(StatePartial {
                db: None,
                save_interval: Some(STATE_SAVE_INTERVAL),
                watchlist_archive_max_age: Some(WATCHLIST_ARCHIVE_MAX_AGE.to_string()),
            }),
            engine: Some(EnginePartial {
                bloom_prefilter: Some(false),
                bloom_max_bytes: None,
                observe_fields: Some(false),
                observe_fields_max_keys: Some(OBSERVE_FIELDS_MAX_KEYS),
                allow_remote_include: Some(false),
                strict_rules: Some(false),
                runtime_placeholders: Some(RUNTIME_PLACEHOLDERS.to_string()),
                runtime_placeholder_budget: Some(
                    rsigma_eval::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET,
                ),
                cross_rule_ac: Some(false),
                match_detail: Some(MATCH_DETAIL.to_string()),
                egress_policy: Some(EGRESS_POLICY.to_string()),
            }),
            nats: None,
            tap: Some(TapPartial {
                enabled: Some(TAP_ENABLED),
                buffer_events: Some(TAP_BUFFER_EVENTS),
                max_sessions: Some(TAP_MAX_SESSIONS),
                max_duration: Some(TAP_MAX_DURATION.to_string()),
            }),
            tail: Some(TailPartial {
                enabled: Some(TAIL_ENABLED),
                buffer_events: Some(TAIL_BUFFER_EVENTS),
                max_sessions: Some(TAIL_MAX_SESSIONS),
            }),
            dispositions: Some(DispositionsPartial {
                enabled: Some(DISPOSITIONS_ENABLED),
                source: None,
                window: Some(DISPOSITIONS_WINDOW.to_string()),
                numerator: Some(DISPOSITIONS_NUMERATOR.to_string()),
                min_sample: Some(DISPOSITIONS_MIN_SAMPLE),
                max_rules: Some(DISPOSITIONS_MAX_RULES),
                max_rules_total: Some(DISPOSITIONS_MAX_RULES_TOTAL),
            }),
            capture: Some(CapturePartial {
                enabled: Some(CAPTURE_ENABLED),
                spool_dir: None,
                max_captured_incidents: Some(CAPTURE_MAX_INCIDENTS),
                max_events_per_incident: Some(CAPTURE_MAX_EVENTS_PER_INCIDENT),
                max_event_bytes: Some(CAPTURE_MAX_EVENT_BYTES),
                max_bytes_per_incident: Some(CAPTURE_MAX_BYTES_PER_INCIDENT),
                max_capture_bytes: Some(CAPTURE_MAX_CAPTURE_BYTES),
                ttl: Some(CAPTURE_TTL.to_string()),
                max_spool_bytes: Some(CAPTURE_MAX_SPOOL_BYTES),
                spool_queue_capacity: Some(CAPTURE_SPOOL_QUEUE_CAPACITY),
            }),
            schema: Some(SchemaPartial {
                observe: Some(SCHEMA_OBSERVE),
                discover: Some(SCHEMA_DISCOVER),
                routing: Some(SCHEMA_ROUTING),
                partition_rules: Some(SCHEMA_PARTITION_RULES),
                config: None,
                on_unknown: Some(SCHEMA_ON_UNKNOWN.to_string()),
            }),
            logsource_routing: Some(LogsourcePartial {
                enabled: Some(LOGSOURCE_ROUTING),
                field_map: None,
                event_logsource: None,
                strict: Some(LOGSOURCE_STRICT),
            }),
            tenancy: None,
            runtime: None,
        }),
        eval: Some(EvalPartial {
            rules: None,
            pipelines: Some(Vec::new()),
            input_format: Some(INPUT_FORMAT.to_string()),
            evtx_shape: Some(Default::default()),
            timestamp_fields: None,
            timestamp_fallback: Some(TIMESTAMP_FALLBACK.to_string()),
            syslog_tz: Some(SYSLOG_TZ.to_string()),
            syslog_strip_bom: Some(SYSLOG_STRIP_BOM),
            output: None,
            fail_on_detection: Some(false),
            strict_rules: Some(false),
            runtime_placeholders: Some(RUNTIME_PLACEHOLDERS.to_string()),
            runtime_placeholder_budget: Some(
                rsigma_eval::matcher::DEFAULT_RUNTIME_PLACEHOLDER_BUDGET,
            ),
            finding_format: None,
            ocsf_version: None,
            schema: Some(SchemaPartial {
                observe: None,
                discover: None,
                routing: Some(SCHEMA_ROUTING),
                partition_rules: Some(SCHEMA_PARTITION_RULES),
                config: None,
                on_unknown: Some(SCHEMA_ON_UNKNOWN.to_string()),
            }),
            logsource_routing: Some(LogsourcePartial {
                enabled: Some(LOGSOURCE_ROUTING),
                field_map: None,
                event_logsource: None,
                strict: Some(LOGSOURCE_STRICT),
            }),
            ruleset: None,
            rulesets: None,
        }),
        backtest: Some(BacktestPartial {
            // rules, corpus, and expectations are required at runtime and have
            // no compiled default. `unexpected` is intentionally absent here so
            // the expectations-file default can take effect when neither the
            // CLI flag nor the config sets it.
            rules: None,
            corpus: None,
            expectations: None,
            unexpected: None,
            pipelines: Some(Vec::new()),
            input_format: Some(INPUT_FORMAT.to_string()),
            syslog_tz: Some(SYSLOG_TZ.to_string()),
            syslog_strip_bom: Some(SYSLOG_STRIP_BOM),
            ruleset: None,
            findings: None,
            finding_format: None,
            ocsf_version: None,
        }),
        // The `coverage` section has no compiled defaults: the cross-reference
        // inputs are opt-in and `fail_on_gaps` defaults to off via clap.
        coverage: None,
        // The `scorecard` verdict thresholds have compiled defaults (mirrored by
        // the clap flag defaults via the drift-guard test); the inputs and the
        // report path are opt-in and left unset.
        scorecard: Some(ScorecardPartial {
            backtest: None,
            coverage: None,
            metrics: None,
            metrics_window: None,
            triage: None,
            report: None,
            fail_on: Some(SCORECARD_FAIL_ON.to_string()),
            min_precision: Some(SCORECARD_MIN_PRECISION),
            tune_max_precision: Some(SCORECARD_TUNE_MAX_PRECISION),
            retire_max_precision: Some(SCORECARD_RETIRE_MAX_PRECISION),
            min_volume: Some(SCORECARD_MIN_VOLUME),
            stale_window: Some(SCORECARD_STALE_WINDOW_DAYS),
            max_fp_ratio: Some(SCORECARD_MAX_FP_RATIO),
        }),
        // The `visibility` section has no compiled defaults: the mapping table
        // falls back to the bundled default and `fail_on_blind_spots` defaults
        // to off via clap.
        visibility: None,
        // `rule doc` carries one compiled default (mirrored by the clap flag
        // default via the drift-guard test); the ADS bar lives in .rsigma-lint.yml.
        doc: Some(DocPartial {
            fail_on_missing: Some(DOC_FAIL_ON_MISSING),
        }),
        // `rule hygiene` carries the two duration thresholds as compiled
        // defaults (mirrored by the clap flag defaults via the drift-guard
        // test); the inputs and the `--fail-on` policy are opt-in.
        hygiene: Some(HygienePartial {
            rules: None,
            metrics: None,
            metrics_window: None,
            fields: None,
            silent_threshold: Some(HYGIENE_SILENT_THRESHOLD.to_string()),
            stale_threshold: Some(HYGIENE_STALE_THRESHOLD.to_string()),
            noisy_threshold: None,
            fail_on: None,
            ruleset: None,
        }),
        // The `mcp` section has no compiled defaults: stdio is the default
        // transport, and the lint-config / rules-dir roots have no default.
        mcp: None,
        // Rulesets are declared in config files only; no compiled default.
        rulesets: None,
        // Conversion groups are declared in config files only.
        convert: None,
        origin: Default::default(),
    }
}
