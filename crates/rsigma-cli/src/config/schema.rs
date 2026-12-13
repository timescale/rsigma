//! Deserializable, layer-friendly representation of `rsigma.yaml`.
//!
//! Every field is optional so that a config file may set only the keys it
//! cares about. Multiple files (system, user, project) are deserialized into
//! these `*Partial` structs and folded together with [`Merge`], where a
//! higher-precedence layer wins on a per-field basis.
//!
//! Secret-bearing daemon settings (NATS credentials/token/password/nkey, the
//! TLS key password) are deliberately absent: they stay env/flag-only so that
//! a version-controlled config file never carries secrets.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use rsigma_parser::ruleset::RulesetSpec;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Fold a higher-precedence layer (`over`) onto a lower one (`self`).
pub(crate) trait Merge {
    /// Returns the merged value: `over` wins on every field it sets.
    fn merge(self, over: Self) -> Self;
}

/// Merge two optional sub-sections, recursing when both are present.
fn merge_opt<T: Merge>(base: Option<T>, over: Option<T>) -> Option<T> {
    match (base, over) {
        (Some(base), Some(over)) => Some(base.merge(over)),
        (base, over) => over.or(base),
    }
}

/// Merge two named maps by replacing a whole entry, so a higher layer that
/// redefines a name does not inherit fields from the lower definition.
fn merge_named<T>(
    base: Option<BTreeMap<String, T>>,
    over: Option<BTreeMap<String, T>>,
) -> Option<BTreeMap<String, T>> {
    match (base, over) {
        (Some(mut base), Some(over)) => {
            for (name, value) in over {
                base.insert(name, value);
            }
            Some(base)
        }
        (base, over) => over.or(base),
    }
}

/// Top-level layered configuration. All sections optional.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct RsigmaConfigPartial {
    /// Config schema version, reserved for future migrations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Settings shared across all commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<GlobalPartial>,
    /// `rsigma engine daemon` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon: Option<DaemonPartial>,
    /// `rsigma engine eval` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval: Option<EvalPartial>,
    /// `rsigma rule backtest` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backtest: Option<BacktestPartial>,
    /// `rsigma rule coverage` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoveragePartial>,
    /// `rsigma rule scorecard` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorecard: Option<ScorecardPartial>,
    /// `rsigma rule visibility` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<VisibilityPartial>,
    /// `rsigma rule doc` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<DocPartial>,
    /// `rsigma rule hygiene` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hygiene: Option<HygienePartial>,
    /// `rsigma mcp serve` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpPartial>,
    /// Named rule sets: sources, selectors, dependency policy, overlays, and pipelines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rulesets: Option<BTreeMap<String, RulesetSpec>>,
    /// `rsigma backend build` conversion groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convert: Option<ConvertPartial>,
    /// Which values came from a project file. Never read from or written to
    /// YAML.
    #[serde(skip)]
    pub origin: ProjectOrigin,
}

/// The values a project file (`.rsigmarc`, `./rsigma.yaml`) supplied, each
/// with the directory holding that file. A value from a higher layer clears
/// the mark, since the merged value then no longer comes from the project.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ProjectOrigin {
    /// `eval.output`.
    pub eval_output: Option<PathBuf>,
    /// `backtest.findings`.
    pub backtest_findings: Option<PathBuf>,
    /// `scorecard.report`.
    pub scorecard_report: Option<PathBuf>,
    /// `mcp.lint_config`, whose pipeline files `mcp serve` keeps inside
    /// the project.
    pub mcp_lint_config: Option<PathBuf>,
    /// Named rulesets a project file defined.
    pub rulesets: BTreeMap<String, PathBuf>,
}

impl ProjectOrigin {
    fn merge(self, over: Self, over_config: &RsigmaConfigPartial) -> Self {
        let pick = |base: Option<PathBuf>, over_root: Option<PathBuf>, set: bool| {
            if set { over_root } else { base }
        };
        let mut rulesets = self.rulesets;
        for name in over_config.rulesets.iter().flatten().map(|(name, _)| name) {
            rulesets.remove(name);
        }
        rulesets.extend(over.rulesets);
        Self {
            eval_output: pick(
                self.eval_output,
                over.eval_output,
                over_config
                    .eval
                    .as_ref()
                    .is_some_and(|e| e.output.is_some()),
            ),
            backtest_findings: pick(
                self.backtest_findings,
                over.backtest_findings,
                over_config
                    .backtest
                    .as_ref()
                    .is_some_and(|b| b.findings.is_some()),
            ),
            scorecard_report: pick(
                self.scorecard_report,
                over.scorecard_report,
                over_config
                    .scorecard
                    .as_ref()
                    .is_some_and(|s| s.report.is_some()),
            ),
            mcp_lint_config: pick(
                self.mcp_lint_config,
                over.mcp_lint_config,
                over_config
                    .mcp
                    .as_ref()
                    .is_some_and(|m| m.lint_config.is_some()),
            ),
            rulesets,
        }
    }
}

impl Merge for RsigmaConfigPartial {
    fn merge(mut self, mut over: Self) -> Self {
        let origin =
            std::mem::take(&mut self.origin).merge(std::mem::take(&mut over.origin), &over);
        Self {
            origin,
            version: over.version.or(self.version),
            global: merge_opt(self.global, over.global),
            daemon: merge_opt(self.daemon, over.daemon),
            eval: merge_opt(self.eval, over.eval),
            backtest: merge_opt(self.backtest, over.backtest),
            coverage: merge_opt(self.coverage, over.coverage),
            scorecard: merge_opt(self.scorecard, over.scorecard),
            visibility: merge_opt(self.visibility, over.visibility),
            doc: merge_opt(self.doc, over.doc),
            hygiene: merge_opt(self.hygiene, over.hygiene),
            mcp: merge_opt(self.mcp, over.mcp),
            rulesets: merge_named(self.rulesets, over.rulesets),
            convert: merge_opt(self.convert, over.convert),
        }
    }
}

/// Cross-command settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct GlobalPartial {
    /// Diagnostic log format on stderr: `text` or `json` (maps to `--log-format`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_format: Option<String>,
    /// Color policy: `auto`, `always`, `never` (maps to `--color`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Default structured output format: `json`, `ndjson`, `table`, `csv`,
    /// `tsv` (maps to `--output-format`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_format: Option<String>,
    /// Key exchange policy for every outbound TLS connection: `prefer-pq`,
    /// `require-pq`, or `cnsa2` (maps to `--tls-client-kx-policy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_kx_policy: Option<String>,
    /// Let outputs a project file names replace existing files rsigma did
    /// not write. Default: false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_project_overwrite: Option<bool>,
}

impl Merge for GlobalPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            log_format: over.log_format.or(self.log_format),
            color: over.color.or(self.color),
            output_format: over.output_format.or(self.output_format),
            tls_client_kx_policy: over.tls_client_kx_policy.or(self.tls_client_kx_policy),
            allow_project_overwrite: over
                .allow_project_overwrite
                .or(self.allow_project_overwrite),
        }
    }
}

/// Daemon settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct DaemonPartial {
    /// Path to a Sigma rule file or directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<PathBuf>,
    /// Builtin pipeline names or YAML file paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelines: Option<Vec<PathBuf>>,
    /// Several named rulesets evaluated side by side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rulesets: Option<Vec<RulesetEntryPartial>>,
    /// External dynamic-source files or directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<PathBuf>>,
    /// Post-evaluation enricher config file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrichers: Option<PathBuf>,
    /// Local STIX store root for `type: stix` enrichers (`stix-enrich` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stix_store: Option<PathBuf>,
    /// Parse custom STIX types when loading `stix_store` (MITRE ATT&CK).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stix_store_allow_custom: bool,
    /// Alert-pipeline config file (dedup, grouping, silencing, inhibition).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_pipeline: Option<PathBuf>,
    /// Risk-based alerting config file (annotation + per-entity risk incidents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<ApiPartial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<InputPartial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<OutputPartial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<CorrelationPartial>,
    /// How long a watched tenant may go without input before it is stalled
    /// (e.g. `30s`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<StatePartial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<EnginePartial>,
    /// Non-secret NATS knobs. Ignored unless built with `daemon-nats`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats: Option<NatsPartial>,
    /// Live event-tap limits (`GET /api/v1/tap`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap: Option<TapPartial>,
    /// Live detection-tail limits (`GET /api/v1/detections/stream`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail: Option<TailPartial>,
    /// Triage feedback loop (analyst dispositions + per-rule false-positive ratio).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispositions: Option<DispositionsPartial>,
    /// Verdict-driven evidence capture. Startup-only; changing it requires a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CapturePartial>,
    /// Schema classification and routing settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<SchemaPartial>,
    /// Logsource-aware evaluation (conflict-based pruning) settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logsource_routing: Option<LogsourcePartial>,
    /// Logical multi-tenancy settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenancy: Option<TenancyPartial>,
    /// Thread pool sizing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimePartial>,
}

/// Daemon thread pool sizing.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct RuntimePartial {
    /// Tokio worker threads. Unset uses Tokio's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_threads: Option<usize>,
    /// Rayon threads for parallel parsing and detection. Unset honors
    /// `RAYON_NUM_THREADS`, then Rayon's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect_threads: Option<usize>,
    /// Detection batches evaluated concurrently (1 to 8). Unset honors
    /// `RSIGMA_DETECT_INFLIGHT`, then scales with the detection threads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect_inflight: Option<usize>,
}

impl Merge for RuntimePartial {
    fn merge(self, over: Self) -> Self {
        Self {
            worker_threads: over.worker_threads.or(self.worker_threads),
            detect_threads: over.detect_threads.or(self.detect_threads),
            detect_inflight: over.detect_inflight.or(self.detect_inflight),
        }
    }
}

/// Logical multi-tenancy settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct TenancyPartial {
    /// Enable tenant isolation. Startup-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Per-tenant state caps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quotas: Option<TenantQuotasPartial>,
    /// Tenants whose match counts get their own metric label. Others count
    /// under `other`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_tenant_allowlist: Option<Vec<String>>,
}

impl Merge for TenancyPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            enabled: over.enabled.or(self.enabled),
            quotas: merge_opt(self.quotas, over.quotas),
            metrics_tenant_allowlist: over
                .metrics_tenant_allowlist
                .or(self.metrics_tenant_allowlist),
        }
    }
}

/// Per-tenant state caps.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct TenantQuotasPartial {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_state: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_alerts: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incidents: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_entities: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silences: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inhibition_sources: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_sessions: Option<usize>,
    /// Bytes of completed capture bundles one tenant may hold in the spool.
    /// Over it, the tenant's own oldest bundles are evicted first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_spool_bytes: Option<usize>,
}

impl Merge for TenantQuotasPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            correlation_state: over.correlation_state.or(self.correlation_state),
            active_alerts: over.active_alerts.or(self.active_alerts),
            incidents: over.incidents.or(self.incidents),
            risk_entities: over.risk_entities.or(self.risk_entities),
            silences: over.silences.or(self.silences),
            maintenance: over.maintenance.or(self.maintenance),
            inhibition_sources: over.inhibition_sources.or(self.inhibition_sources),
            stream_sessions: over.stream_sessions.or(self.stream_sessions),
            capture_spool_bytes: over.capture_spool_bytes.or(self.capture_spool_bytes),
        }
    }
}

impl Merge for DaemonPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            rules: over.rules.or(self.rules),
            pipelines: over.pipelines.or(self.pipelines),
            rulesets: over.rulesets.or(self.rulesets),
            sources: over.sources.or(self.sources),
            enrichers: over.enrichers.or(self.enrichers),
            stix_store: over.stix_store.or(self.stix_store),
            stix_store_allow_custom: over.stix_store_allow_custom || self.stix_store_allow_custom,
            alert_pipeline: over.alert_pipeline.or(self.alert_pipeline),
            risk: over.risk.or(self.risk),
            api: merge_opt(self.api, over.api),
            input: merge_opt(self.input, over.input),
            output: merge_opt(self.output, over.output),
            correlation: merge_opt(self.correlation, over.correlation),
            stall_after: over.stall_after.or(self.stall_after),
            state: merge_opt(self.state, over.state),
            engine: merge_opt(self.engine, over.engine),
            nats: merge_opt(self.nats, over.nats),
            tap: merge_opt(self.tap, over.tap),
            tail: merge_opt(self.tail, over.tail),
            dispositions: merge_opt(self.dispositions, over.dispositions),
            capture: merge_opt(self.capture, over.capture),
            schema: merge_opt(self.schema, over.schema),
            logsource_routing: merge_opt(self.logsource_routing, over.logsource_routing),
            tenancy: merge_opt(self.tenancy, over.tenancy),
            runtime: merge_opt(self.runtime, over.runtime),
        }
    }
}

/// API listener settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct ApiPartial {
    /// Bind address for health, metrics, and the HTTP/OTLP API: a TCP
    /// `host:port`, or on Unix `unix:///path/to.sock` (TLS is rejected on a
    /// unix:// address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// TLS settings. Ignored unless built with `daemon-tls`, except
    /// `allow_plaintext`, which applies to every build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsPartial>,
    /// Bearer-token authentication with `resource:action` permissions.
    /// Absent = no authentication, which a non-loopback TCP address refuses
    /// unless `allow_unauthenticated` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthPartial>,
    /// Serve the API without authentication on a non-loopback TCP address
    /// (no `auth` block, no `--api-token-env`, no TLS client CA). Default:
    /// false, so such a daemon refuses to start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_unauthenticated: Option<bool>,
    /// Control-plane API audit trail (requires `--state-db`). Auto-enabled
    /// when a state database is configured; tune retention or disable here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditPartial>,
    /// Extra `Host` header values a TCP listener accepts (host names or
    /// `host:port`), on top of `localhost`, `127.0.0.1`, `::1`, and a
    /// specific bind IP. `"*"` accepts every host and needs every route
    /// except `/healthz` and `/readyz` to require credentials. Without it, a
    /// non-loopback listener that requires them everywhere (no
    /// `anonymous_permissions`) accepts every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Vec<String>>,
    /// Open connections the API serves at once. Default: 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    /// How long the API waits for a client's first bytes, each request head,
    /// and each chunk of a request body (e.g. `30s`). Default: 30s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_timeout: Option<String>,
}

impl Merge for ApiPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            addr: over.addr.or(self.addr),
            allowed_hosts: over.allowed_hosts.or(self.allowed_hosts),
            max_connections: over.max_connections.or(self.max_connections),
            read_timeout: over.read_timeout.or(self.read_timeout),
            tls: merge_opt(self.tls, over.tls),
            // An auth block replaces a lower-precedence one wholesale: deep
            // list merges across layers would be surprising for a security
            // config (a token granted in /etc could survive an override in
            // ./rsigma.yaml).
            auth: over.auth.or(self.auth),
            allow_unauthenticated: over.allow_unauthenticated.or(self.allow_unauthenticated),
            audit: over.audit.or(self.audit),
        }
    }
}

/// Control-plane API audit trail settings (`daemon.api.audit`). Requires
/// `--state-db`; auto-enabled when a state database is configured.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct AuditPartial {
    /// Explicit enable/disable. Default: enabled when `--state-db` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Maximum rows retained after pruning (newest kept). Default: 10000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<u64>,
    /// Maximum age of retained rows (e.g. `720h`, `30d`). Default: 720h.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<String>,
    /// Maximum request body bytes buffered for SHA-256 digest. Default: 65536.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// Optional sink spec for audit JSON lines (`on_full=drop` appended when
    /// absent). The SQLite table is always written when audit is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink: Option<String>,
    /// Per-token limit on audited writes. Default: 600 per `1m`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<AuditRateLimitPartial>,
}

/// Per-token limit on audited API writes (`daemon.api.audit.rate_limit`).
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct AuditRateLimitPartial {
    /// Writes each token may make per `per`, also the burst. `0` disables the
    /// limit. Default: 600.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<u32>,
    /// Window length (e.g. `1m`, `30s`). Default: `1m`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per: Option<String>,
}

/// Bearer-token authentication for the daemon API. Token secrets never live
/// in YAML: each token names an environment variable resolved at startup.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct AuthPartial {
    /// Permissions granted to requests with no `Authorization` header
    /// (e.g. `["metrics:read"]` keeps Prometheus scraping token-free, or
    /// `["*:read"]` protects only mutating endpoints). Default: none.
    /// `GET /healthz` and `GET /readyz` are always open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymous_permissions: Option<Vec<String>>,
    /// Operator-defined roles: role name to `resource:action` permission
    /// list (`*` wildcards allowed, e.g. `"*:read"`, `"silences:*"`).
    /// Merged over the built-in roles (reader, operator, ingest, admin),
    /// which cannot be redefined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<std::collections::BTreeMap<String, Vec<String>>>,
    /// The accepted bearer tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<Vec<AuthTokenPartial>>,
}

/// One bearer token: a name (for logs and metrics), exactly one of `role` /
/// `permissions`, and the environment variable holding the secret.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct AuthTokenPartial {
    /// Token name, used in audit logs; never the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A built-in (reader, operator, ingest, admin) or operator-defined role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Inline permission list, as an alternative to `role`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    /// Environment variable holding the token secret. Required; the daemon
    /// refuses to start when it is unset or empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// Tenant this token is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Token may see every tenant. Never implied by a role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_tenants: Option<bool>,
}

/// Server-side TLS settings (no key password; that stays env-only).
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct TlsPartial {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// Key exchange policy for the listener: `prefer-pq`, `require-pq`, or
    /// `cnsa2`. Default: prefer-pq.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx_policy: Option<String>,
    /// Serve plaintext on a non-loopback TCP address. Applies to every build,
    /// with or without `daemon-tls`. Default: false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_plaintext: Option<bool>,
    /// How long a client may take to complete the TLS handshake (e.g. `10s`).
    /// Default: 10s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_timeout: Option<String>,
}

impl Merge for TlsPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            cert: over.cert.or(self.cert),
            key: over.key.or(self.key),
            client_ca: over.client_ca.or(self.client_ca),
            min_version: over.min_version.or(self.min_version),
            kx_policy: over.kx_policy.or(self.kx_policy),
            allow_plaintext: over.allow_plaintext.or(self.allow_plaintext),
            handshake_timeout: over.handshake_timeout.or(self.handshake_timeout),
        }
    }
}

/// Event input settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct InputPartial {
    /// Event source: `stdin`, `http`, `nats://host:port/subject`, or on Unix
    /// `unix:///path/to.sock` (newline-delimited events over a Unix socket).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// How a stdin source ends: `batch` exits at end of input with the batch
    /// result, `stream` keeps running until a shutdown signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_mode: Option<String>,
    /// Log format: `auto`, `json`, `syslog`, `plain`, `logfmt`, `cef`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Default timezone offset for RFC 3164 syslog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_tz: Option<String>,
    /// Strip a leading UTF-8 BOM from RFC 5424 syslog messages (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_strip_bom: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<usize>,
    /// Most log records one OTLP request may carry; a request with more is
    /// refused before it is decoded (default 10,000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otlp_max_records: Option<usize>,
    /// jq filter to extract the event payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jq: Option<String>,
    /// JSONPath query to extract the event payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jsonpath: Option<String>,
    /// Tenant to bind to the single selected pull source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// One NATS subscription per tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nats_tenants: Option<Vec<NatsTenantPartial>>,
}

/// One tenant-bound NATS subscription.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct NatsTenantPartial {
    /// Exact subject this subscription consumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Tenant that owns every message from this subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Optional NATS credentials file for this subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_file: Option<PathBuf>,
}

impl Merge for InputPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            source: over.source.or(self.source),
            stdin_mode: over.stdin_mode.or(self.stdin_mode),
            format: over.format.or(self.format),
            syslog_tz: over.syslog_tz.or(self.syslog_tz),
            syslog_strip_bom: over.syslog_strip_bom.or(self.syslog_strip_bom),
            buffer_size: over.buffer_size.or(self.buffer_size),
            batch_size: over.batch_size.or(self.batch_size),
            otlp_max_records: over.otlp_max_records.or(self.otlp_max_records),
            jq: over.jq.or(self.jq),
            jsonpath: over.jsonpath.or(self.jsonpath),
            tenant: over.tenant.or(self.tenant),
            nats_tenants: over.nats_tenants.or(self.nats_tenants),
        }
    }
}

/// Detection output settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct OutputPartial {
    /// Detection sinks: `stdout`, `file://path`, `nats://host:port/subject`,
    /// `otlp(s)://host:port` (gRPC), `otlphttp(s)://host:port` (HTTP); the `s`
    /// variants use TLS. On Unix, `unix:///path/to.sock` writes NDJSON to a
    /// local socket. Optional query suffixes: `?on_full=drop`,
    /// `?format=ndjson|ocsf` (line sinks only: stdout, file, NATS, unix),
    /// `?compression=gzip` and `?timeout=<duration>` (OTLP, default `10s`), and
    /// for TLS `?ca=`, `?client_cert=`, `?client_key=`, `?tls_domain=`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sinks: Option<Vec<String>>,
    /// Dead-letter queue for events that fail processing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlq: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_timeout: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_event: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pretty: Option<bool>,
    /// Max delivery retries per sink before a result is routed to the DLQ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_max: Option<u32>,
    /// Base backoff in milliseconds for the first sink delivery retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_base_ms: Option<u64>,
    /// Backoff ceiling in milliseconds for sink delivery retries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_max_ms: Option<u64>,
    /// Max results drained into one sink delivery batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_max: Option<usize>,
    /// Time in milliseconds a partial sink batch waits for more results before
    /// it is delivered. 0 delivers at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_flush_ms: Option<u64>,
    /// Webhook config files or directories declaring template-driven HTTP
    /// sinks (`--webhook`). Each path is loaded and validated at startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhooks: Option<Vec<String>>,
}

impl Merge for OutputPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            sinks: over.sinks.or(self.sinks),
            dlq: over.dlq.or(self.dlq),
            drain_timeout: over.drain_timeout.or(self.drain_timeout),
            include_event: over.include_event.or(self.include_event),
            pretty: over.pretty.or(self.pretty),
            retry_max: over.retry_max.or(self.retry_max),
            backoff_base_ms: over.backoff_base_ms.or(self.backoff_base_ms),
            backoff_max_ms: over.backoff_max_ms.or(self.backoff_max_ms),
            batch_max: over.batch_max.or(self.batch_max),
            batch_flush_ms: over.batch_flush_ms.or(self.batch_flush_ms),
            webhooks: over.webhooks.or(self.webhooks),
        }
    }
}

/// Correlation settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct CorrelationPartial {
    /// Suppression window for correlation alerts (e.g. `5m`, `1h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress: Option<String>,
    /// Action after a correlation fires: `alert` or `reset`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Correlation event inclusion: `none`, `full`, `refs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events: Option<usize>,
    /// Hard cap on `(correlation, group-key)` state entries before
    /// stalest-first eviction (default 100,000). Absence groups with a
    /// pending deadline do not count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_state_entries: Option<usize>,
    /// Hard cap on absence groups with a pending obligation or an armed
    /// deadman (default 100,000, or `max_state_entries` when that is lower).
    /// Must not be larger than `max_state_entries`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_absence_entries: Option<usize>,
    /// Cap on retained entries within a single group's window state.
    /// Unset means 10,000, raised for count conditions with a larger
    /// threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_group_entries: Option<usize>,
    /// How far an event timestamp may be ahead of the wall clock (e.g. `5m`).
    /// Events further ahead are skipped for correlation; a smaller lead is
    /// clamped to the wall clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_future_skew: Option<String>,
    /// Extra event field names for timestamp extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_fields: Option<Vec<String>>,
    /// Behavior when no timestamp is found: `wallclock` or `skip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_fallback: Option<String>,
    /// Emit output for rules referenced by correlations, including
    /// correlations that feed another correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emit_detections: Option<bool>,
    /// Deprecated inverse of `emit_detections`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_detections: Option<bool>,
    /// How long an absence deadline may be held while its negated source lags
    /// (e.g. `10m`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absence_max_lag: Option<String>,
    /// How long after its deadline a fired absence alert can be retracted
    /// (e.g. `1h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absence_retract: Option<String>,
    /// Event-time reorder window for correlation input (e.g. `30s`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reorder_window: Option<String>,
    /// Maximum correlation events held for reordering, across all tenants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_reorder_events: Option<usize>,
    /// Maintenance window file (`windows:` plus API limits).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<PathBuf>,
}

impl Merge for CorrelationPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            suppress: over.suppress.or(self.suppress),
            action: over.action.or(self.action),
            event_mode: over.event_mode.or(self.event_mode),
            max_events: over.max_events.or(self.max_events),
            max_state_entries: over.max_state_entries.or(self.max_state_entries),
            max_absence_entries: over.max_absence_entries.or(self.max_absence_entries),
            max_group_entries: over.max_group_entries.or(self.max_group_entries),
            max_future_skew: over.max_future_skew.or(self.max_future_skew),
            timestamp_fields: over.timestamp_fields.or(self.timestamp_fields),
            timestamp_fallback: over.timestamp_fallback.or(self.timestamp_fallback),
            // A layer that only sets the legacy inverse key still overrides
            // `emit_detections` from lower layers, including the default.
            emit_detections: over
                .emit_detections
                .or(over.no_detections.map(|v| !v))
                .or(self.emit_detections),
            no_detections: over.no_detections.or(self.no_detections),
            absence_max_lag: over.absence_max_lag.or(self.absence_max_lag),
            absence_retract: over.absence_retract.or(self.absence_retract),
            reorder_window: over.reorder_window.or(self.reorder_window),
            max_reorder_events: over.max_reorder_events.or(self.max_reorder_events),
            maintenance: over.maintenance.or(self.maintenance),
        }
    }
}

/// Correlation state persistence settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct StatePartial {
    /// SQLite database for persisting correlation state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_interval: Option<u64>,
    /// How long saved indicators of a removed watchlist stay in the archive.
    /// A humantime duration; default `90d`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchlist_archive_max_age: Option<String>,
}

impl Merge for StatePartial {
    fn merge(self, over: Self) -> Self {
        Self {
            db: over.db.or(self.db),
            save_interval: over.save_interval.or(self.save_interval),
            watchlist_archive_max_age: over
                .watchlist_archive_max_age
                .or(self.watchlist_archive_max_age),
        }
    }
}

/// Matching-engine tuning settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct EnginePartial {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bloom_prefilter: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bloom_max_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observe_fields: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observe_fields_max_keys: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_remote_include: Option<bool>,
    /// Refuse to load a rule set in which any rule fails to parse. Default:
    /// false, so rules that fail to parse are skipped and only a load in
    /// which every rule fails is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_rules: Option<bool>,
    /// What a rule load does with rules that fill `expand` placeholders from
    /// event fields at match time: `allow`, `warn` (default), or `reject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_placeholders: Option<String>,
    /// Steps one rule evaluation may spend on runtime placeholder and
    /// fieldref comparisons; one that runs out is undecided, and an
    /// undecided rule fires with evaluation undecided_budget (default
    /// 1000000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_placeholder_budget: Option<u64>,
    /// Cross-rule Aho-Corasick pre-filter. Ignored unless built with `daachorse-index`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_rule_ac: Option<bool>,
    /// Match-detail verbosity for detection output: `off` (default),
    /// `summary`, or `full`. Controls how much per-field match information
    /// is attached to detection results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_detail: Option<String>,
    /// HTTP egress policy applied to dynamic-source and enrichment HTTP clients:
    /// `default` (block link-local + cloud metadata), `strict` (also block
    /// loopback + RFC1918 private), or `permissive` (allow everything).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_policy: Option<String>,
}

impl Merge for EnginePartial {
    fn merge(self, over: Self) -> Self {
        Self {
            bloom_prefilter: over.bloom_prefilter.or(self.bloom_prefilter),
            bloom_max_bytes: over.bloom_max_bytes.or(self.bloom_max_bytes),
            observe_fields: over.observe_fields.or(self.observe_fields),
            observe_fields_max_keys: over
                .observe_fields_max_keys
                .or(self.observe_fields_max_keys),
            allow_remote_include: over.allow_remote_include.or(self.allow_remote_include),
            strict_rules: over.strict_rules.or(self.strict_rules),
            runtime_placeholders: over.runtime_placeholders.or(self.runtime_placeholders),
            runtime_placeholder_budget: over
                .runtime_placeholder_budget
                .or(self.runtime_placeholder_budget),
            cross_rule_ac: over.cross_rule_ac.or(self.cross_rule_ac),
            match_detail: over.match_detail.or(self.match_detail),
            egress_policy: over.egress_policy.or(self.egress_policy),
        }
    }
}

/// Non-secret NATS knobs. Secrets stay env-only.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct NatsPartial {
    /// Shared durable consumer name for load balancing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_group: Option<String>,
}

impl Merge for NatsPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            consumer_group: over.consumer_group.or(self.consumer_group),
        }
    }
}

/// Live event-tap limits. The only flag is `--enable-tap`; the tuning keys
/// are config-file-only to keep the daemon flag surface minimal.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct TapPartial {
    /// Whether the `GET /api/v1/tap` endpoint accepts sessions (default
    /// false; the tap is opt-in because it exfiltrates raw events). Enabled
    /// by this key or the `--enable-tap` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Per-session bounded channel capacity. A full channel drops events
    /// (counted) rather than applying backpressure to the engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_events: Option<usize>,
    /// Maximum number of concurrent capture sessions (a new session over the
    /// cap is rejected with `409`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<usize>,
    /// Largest capture window (humantime, e.g. `5m`); a longer `duration`
    /// query param is rejected with `400`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration: Option<String>,
}

impl Merge for TapPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            enabled: over.enabled.or(self.enabled),
            buffer_events: over.buffer_events.or(self.buffer_events),
            max_sessions: over.max_sessions.or(self.max_sessions),
            max_duration: over.max_duration.or(self.max_duration),
        }
    }
}

/// Live detection-tail limits. The only flag is `--enable-tail`; the tuning
/// keys are config-file-only.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct TailPartial {
    /// Whether the `GET /api/v1/detections/stream` endpoint accepts sessions
    /// (default false; opt-in like the event tap). Enabled by this key or the
    /// `--enable-tail` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Per-session bounded channel capacity. A full channel drops detections
    /// (counted) rather than applying backpressure to the sink task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_events: Option<usize>,
    /// Maximum number of concurrent tail sessions (a new session over the cap
    /// is rejected with `409`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<usize>,
}

impl Merge for TailPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            enabled: over.enabled.or(self.enabled),
            buffer_events: over.buffer_events.or(self.buffer_events),
            max_sessions: over.max_sessions.or(self.max_sessions),
        }
    }
}

/// Triage feedback loop settings (`daemon.dispositions.*`). Opt-in: the
/// disposition endpoints and the per-rule false-positive ratio are off until
/// enabled by this key or the `--enable-dispositions` flag.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct DispositionsPartial {
    /// Whether `POST`/`GET /api/v1/dispositions` accept requests and the
    /// per-rule false-positive ratio is computed. Default false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Optional pull source for dispositions (a file, HTTP, or NATS `--source`
    /// style spec). When unset, dispositions arrive only over the endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    /// Rolling window over which dispositions are counted (humantime, e.g. `30d`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// Whether benign true positives count toward the ratio numerator:
    /// `fp_only` (default) or `fp_and_btp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numerator: Option<String>,
    /// Minimum dispositions a rule needs in the window before its ratio is
    /// published (so a single false positive cannot publish a misleading 100%).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sample: Option<u64>,
    /// Most rules the store counts for each tenant (and for the untenanted
    /// set). A disposition for a rule new to a tenant at the ceiling is
    /// refused. Default 10000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rules: Option<usize>,
    /// Most rules the store counts across every tenant together. A
    /// disposition for a new `(tenant, rule)` pair is refused once it is
    /// reached. Default 100000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rules_total: Option<usize>,
}

impl Merge for DispositionsPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            enabled: over.enabled.or(self.enabled),
            source: over.source.or(self.source),
            window: over.window.or(self.window),
            numerator: over.numerator.or(self.numerator),
            min_sample: over.min_sample.or(self.min_sample),
            max_rules: over.max_rules.or(self.max_rules),
            max_rules_total: over.max_rules_total.or(self.max_rules_total),
        }
    }
}

/// Verdict-driven evidence capture (`daemon.capture.*`).
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct CapturePartial {
    /// Retain admitted detection events for later spooling. Default false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Directory that receives completed disposition bundles. Required when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool_dir: Option<PathBuf>,
    /// Maximum simultaneously-retained incidents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_captured_incidents: Option<usize>,
    /// Maximum events retained per incident.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events_per_incident: Option<usize>,
    /// Maximum encoded JSON size of one event, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_event_bytes: Option<usize>,
    /// Maximum encoded JSON bytes retained for one incident.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_incident: Option<usize>,
    /// Maximum encoded JSON bytes retained across the ring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_capture_bytes: Option<usize>,
    /// Idle lifetime after last admission (humantime, e.g. `24h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    /// Maximum bytes of completed bundles kept under `spool_dir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_spool_bytes: Option<u64>,
    /// Bounded queue of pending spool jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool_queue_capacity: Option<usize>,
}

impl Merge for CapturePartial {
    fn merge(self, over: Self) -> Self {
        Self {
            enabled: over.enabled.or(self.enabled),
            spool_dir: over.spool_dir.or(self.spool_dir),
            max_captured_incidents: over.max_captured_incidents.or(self.max_captured_incidents),
            max_events_per_incident: over
                .max_events_per_incident
                .or(self.max_events_per_incident),
            max_event_bytes: over.max_event_bytes.or(self.max_event_bytes),
            max_bytes_per_incident: over.max_bytes_per_incident.or(self.max_bytes_per_incident),
            max_capture_bytes: over.max_capture_bytes.or(self.max_capture_bytes),
            ttl: over.ttl.or(self.ttl),
            max_spool_bytes: over.max_spool_bytes.or(self.max_spool_bytes),
            spool_queue_capacity: over.spool_queue_capacity.or(self.spool_queue_capacity),
        }
    }
}

/// One entry in a multi-ruleset list: a bare name or a schema-bound name.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub(crate) enum RulesetEntryPartial {
    /// A bare ruleset name.
    Name(String),
    /// A ruleset name with an optional schema binding.
    Bound {
        /// Ruleset name.
        name: String,
        /// Schemas that admit an event to this ruleset.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when: Option<WhenPartial>,
        /// Tenants that admit an event to this ruleset.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenants: Option<Vec<String>>,
        /// Unknown keys, rejected at validation time.
        #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
        unknown: BTreeMap<String, serde_json::Value>,
    },
}

/// A ruleset's schema binding.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct WhenPartial {
    /// Schema names that admit an event to this ruleset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schemas: Vec<String>,
    /// Unknown keys, rejected at validation time.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, serde_json::Value>,
}

/// `rsigma backend build` conversion groups.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct ConvertPartial {
    /// Values inherited by every group that does not set them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults: Option<ConvertGroupPartial>,
    /// Named conversion groups, keyed by group name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<BTreeMap<String, ConvertGroupPartial>>,
    /// Let groups that delegate to sigma-cli use a target, format, pipeline,
    /// or option a project file set. Default: false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_delegation: Option<bool>,
}

impl Merge for ConvertPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            defaults: merge_opt(self.defaults, over.defaults),
            groups: merge_named(self.groups, over.groups),
            allow_delegation: over.allow_delegation.or(self.allow_delegation),
        }
    }
}

impl ConvertPartial {
    /// `group` with the defaults folded in.
    pub(crate) fn effective(&self, group: &ConvertGroupPartial) -> ConvertGroupPartial {
        match &self.defaults {
            Some(defaults) => defaults.clone().merge(group.clone()),
            None => group.clone(),
        }
    }

    /// Groups whose query output or manifest is the same file another group
    /// already writes, as `(group, message)` in group name order. Paths are
    /// compared by the file they name: after `.` and `..`, through symlinks,
    /// and ignoring ASCII case where the filesystem usually does.
    pub(crate) fn output_collisions(&self) -> Vec<(String, String)> {
        let mut claimed: BTreeMap<std::ffi::OsString, String> = BTreeMap::new();
        let mut collisions = Vec::new();
        for (name, group) in self.groups.iter().flatten() {
            let Some(output) = self.effective(group).output else {
                continue;
            };
            let manifest = manifest_path(&output);
            for path in [output, manifest] {
                let key = physical_key(&path);
                if let Some(owner) = claimed.get(&key) {
                    collisions.push((
                        name.clone(),
                        format!(
                            "convert groups '{owner}' and '{name}' write the same file {}",
                            path.display()
                        ),
                    ));
                    break;
                } else {
                    claimed.insert(key, name.clone());
                }
            }
        }
        collisions
    }
}

/// The file `path` names, as a comparable key: its physical location (see
/// [`crate::fsutil::resolve`]), in ASCII lowercase on macOS and Windows,
/// whose filesystems ignore case by default.
fn physical_key(path: &Path) -> std::ffi::OsString {
    let real = crate::fsutil::resolve(path)
        .or_else(|| std::path::absolute(path).ok())
        .unwrap_or_else(|| path.to_path_buf());
    if cfg!(any(target_os = "macos", windows)) {
        real.as_os_str().to_ascii_lowercase()
    } else {
        real.into_os_string()
    }
}

/// Appended to a group's query output path to name its manifest.
pub(crate) const MANIFEST_SUFFIX: &str = ".manifest.json";

/// The manifest written next to a group's query output.
pub(crate) fn manifest_path(output: &Path) -> PathBuf {
    crate::fsutil::with_suffix(output, MANIFEST_SUFFIX)
}

/// One conversion group: a ruleset plus the target, format, and options used
/// to convert it.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct ConvertGroupPartial {
    /// Named ruleset from the `rulesets` section to convert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
    /// Conversion target backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Backend-specific output format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Conversion pipelines. Never inherited from the ruleset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelines: Option<Vec<PathBuf>>,
    /// Backend options, the `-O key=value` equivalents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<BTreeMap<String, String>>,
    /// Skip rules the backend cannot convert instead of failing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_unsupported: Option<bool>,
    /// Convert without requiring a pipeline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without_pipeline: Option<bool>,
    /// Query output path. The manifest is written next to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<PathBuf>,
    /// Opaque values copied verbatim into the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, serde_json::Value>>,
    /// The project directory `output` must stay inside, when the value came
    /// from a project file. Never read from or written to YAML.
    #[serde(skip)]
    pub output_root: Option<PathBuf>,
    /// The keys of this group a project file set, among those sigma-cli
    /// receives: `target`, `format`, `pipelines`, and `options.<key>`. Never
    /// read from or written to YAML.
    #[serde(skip)]
    pub project_values: BTreeSet<String>,
}

impl ConvertGroupPartial {
    /// Mark every value this group sets that sigma-cli would receive as
    /// coming from a project file.
    pub(crate) fn mark_project_values(&mut self) {
        let mut marked = BTreeSet::new();
        for (key, set) in [
            ("target", self.target.is_some()),
            ("format", self.format.is_some()),
            ("pipelines", self.pipelines.is_some()),
        ] {
            if set {
                marked.insert(key.to_string());
            }
        }
        for key in self.options.iter().flatten().map(|(key, _)| key) {
            marked.insert(format!("options.{key}"));
        }
        self.project_values = marked;
    }

    /// The project-file values sigma-cli would receive for this group, as
    /// dotted keys. A key counts only when it is set in the merged group.
    pub(crate) fn delegated_project_values(&self) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();
        for (key, set) in [
            ("target", self.target.is_some()),
            ("format", self.format.is_some()),
            (
                "pipelines",
                self.pipelines.as_ref().is_some_and(|p| !p.is_empty()),
            ),
        ] {
            if set && self.project_values.contains(key) {
                keys.push(key.to_string());
            }
        }
        for key in self.options.iter().flatten().map(|(key, _)| key) {
            let dotted = format!("options.{key}");
            if self.project_values.contains(&dotted) {
                keys.push(dotted);
            }
        }
        keys
    }
}

impl Merge for ConvertGroupPartial {
    fn merge(self, over: Self) -> Self {
        let mut project_values = BTreeSet::new();
        for (key, over_set) in [
            ("target", over.target.is_some()),
            ("format", over.format.is_some()),
            ("pipelines", over.pipelines.is_some()),
        ] {
            let from = if over_set {
                &over.project_values
            } else {
                &self.project_values
            };
            if from.contains(key) {
                project_values.insert(key.to_string());
            }
        }
        for key in self
            .options
            .iter()
            .flatten()
            .chain(over.options.iter().flatten())
            .map(|(key, _)| key)
        {
            let dotted = format!("options.{key}");
            let from = if over.options.as_ref().is_some_and(|o| o.contains_key(key)) {
                &over.project_values
            } else {
                &self.project_values
            };
            if from.contains(&dotted) {
                project_values.insert(dotted);
            }
        }
        let (output, output_root) = match over.output {
            Some(output) => (Some(output), over.output_root),
            None => (self.output, self.output_root),
        };
        Self {
            project_values,
            ruleset: over.ruleset.or(self.ruleset),
            target: over.target.or(self.target),
            format: over.format.or(self.format),
            pipelines: over.pipelines.or(self.pipelines),
            options: merge_string_map(self.options, over.options),
            skip_unsupported: over.skip_unsupported.or(self.skip_unsupported),
            without_pipeline: over.without_pipeline.or(self.without_pipeline),
            output,
            output_root,
            metadata: over.metadata.or(self.metadata),
        }
    }
}

/// Merge two string-keyed maps per key, with `over` winning on a collision.
fn merge_string_map<V>(
    base: Option<BTreeMap<String, V>>,
    over: Option<BTreeMap<String, V>>,
) -> Option<BTreeMap<String, V>> {
    match (base, over) {
        (Some(mut base), Some(over)) => {
            for (key, value) in over {
                base.insert(key, value);
            }
            Some(base)
        }
        (base, over) => over.or(base),
    }
}

/// `eval` settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct EvalPartial {
    /// Default rules path for `rsigma engine eval`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelines: Option<Vec<PathBuf>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_format: Option<String>,
    /// EVTX record shape: `flat` (default), `nested`, or `both`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evtx_shape: Option<crate::commands::evtx::EvtxShape>,
    /// Extra correlation timestamp fields, tried before format defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_fields: Option<Vec<String>>,
    /// Behavior when no timestamp is found: `wallclock` or `skip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_fallback: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_tz: Option<String>,
    /// Strip a leading UTF-8 BOM from RFC 5424 syslog messages (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_strip_bom: Option<bool>,
    /// Write detection and correlation results to this file instead of stdout
    /// (`--output`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on_detection: Option<bool>,
    /// Refuse to evaluate when any rule fails to parse (`--strict-rules`).
    /// Default: false, so rules that fail to parse are skipped and only a
    /// load in which every rule fails is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_rules: Option<bool>,
    /// What to do with rules that fill `expand` placeholders from event
    /// fields at match time: `allow`, `warn` (default), or `reject`
    /// (`--runtime-placeholders`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_placeholders: Option<String>,
    /// Steps one rule evaluation may spend on runtime placeholder and
    /// fieldref comparisons; one that runs out is undecided, and an
    /// undecided rule fires with evaluation undecided_budget
    /// (`--runtime-placeholder-budget`, default 1000000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_placeholder_budget: Option<u64>,
    /// Finding wire shape: `native` or `ocsf` (`--finding-format`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_format: Option<String>,
    /// OCSF schema version when `finding_format` is `ocsf` (`--ocsf-version`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsf_version: Option<String>,
    /// Schema classification and routing settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<SchemaPartial>,
    /// Logsource-aware evaluation (conflict-based pruning) settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logsource_routing: Option<LogsourcePartial>,
    /// Named ruleset to evaluate instead of `rules` (`--ruleset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
    /// Several named rulesets evaluated side by side (`--ruleset` repeated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rulesets: Option<Vec<RulesetEntryPartial>>,
}

impl Merge for EvalPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            rules: over.rules.or(self.rules),
            pipelines: over.pipelines.or(self.pipelines),
            input_format: over.input_format.or(self.input_format),
            evtx_shape: over.evtx_shape.or(self.evtx_shape),
            timestamp_fields: over.timestamp_fields.or(self.timestamp_fields),
            timestamp_fallback: over.timestamp_fallback.or(self.timestamp_fallback),
            syslog_tz: over.syslog_tz.or(self.syslog_tz),
            syslog_strip_bom: over.syslog_strip_bom.or(self.syslog_strip_bom),
            output: over.output.or(self.output),
            fail_on_detection: over.fail_on_detection.or(self.fail_on_detection),
            strict_rules: over.strict_rules.or(self.strict_rules),
            runtime_placeholders: over.runtime_placeholders.or(self.runtime_placeholders),
            runtime_placeholder_budget: over
                .runtime_placeholder_budget
                .or(self.runtime_placeholder_budget),
            finding_format: over.finding_format.or(self.finding_format),
            ocsf_version: over.ocsf_version.or(self.ocsf_version),
            schema: merge_opt(self.schema, over.schema),
            logsource_routing: merge_opt(self.logsource_routing, over.logsource_routing),
            ruleset: over.ruleset.or(self.ruleset),
            rulesets: over.rulesets.or(self.rulesets),
        }
    }
}

/// Schema classification and routing settings (shared by `daemon` and `eval`).
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct SchemaPartial {
    /// Enable the schema observer (daemon `--observe-schemas`). Ignored by eval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observe: Option<bool>,
    /// Enable schema signature discovery sampling (daemon `--discover-schemas`;
    /// implies `observe`). Ignored by eval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discover: Option<bool>,
    /// Enable schema routing (`--schema-routing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<bool>,
    /// Enable gated per-schema rule partitioning (`--schema-partition-rules`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_rules: Option<bool>,
    /// Path to the schema config file with signatures and routing bindings
    /// (`--schema-config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    /// Unknown-schema policy: `warn`, `drop`, `passthrough`, or `error`
    /// (`--on-unknown`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_unknown: Option<String>,
}

impl Merge for SchemaPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            observe: over.observe.or(self.observe),
            discover: over.discover.or(self.discover),
            routing: over.routing.or(self.routing),
            partition_rules: over.partition_rules.or(self.partition_rules),
            config: over.config.or(self.config),
            on_unknown: over.on_unknown.or(self.on_unknown),
        }
    }
}

/// Logsource-aware evaluation settings (shared by `daemon` and `eval`).
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct LogsourcePartial {
    /// Enable conflict-based logsource pruning (`--logsource-routing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Event field names each logsource dimension is read from
    /// (`--logsource-field-map`). Defaults to `product`/`service`/`category`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_map: Option<LogsourceDimensionsPartial>,
    /// Static event logsource applied when the field is absent
    /// (`--event-logsource`), for a single-source pipeline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_logsource: Option<LogsourceDimensionsPartial>,
    /// Reserved for a future strict subset-routing mode. Currently ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
}

impl Merge for LogsourcePartial {
    fn merge(self, over: Self) -> Self {
        Self {
            enabled: over.enabled.or(self.enabled),
            field_map: merge_opt(self.field_map, over.field_map),
            event_logsource: merge_opt(self.event_logsource, over.event_logsource),
            strict: over.strict.or(self.strict),
        }
    }
}

/// A `{ product, service, category }` triple plus optional `custom` dimensions,
/// used for both the logsource field-name map and the static event-logsource
/// override. Custom entries map a dimension name to an event field name (in
/// `field_map`) or to a literal value (in `event_logsource`).
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct LogsourceDimensionsPartial {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<HashMap<String, String>>,
}

impl Merge for LogsourceDimensionsPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            product: over.product.or(self.product),
            service: over.service.or(self.service),
            category: over.category.or(self.category),
            custom: over.custom.or(self.custom),
        }
    }
}

/// `rsigma rule backtest` settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct BacktestPartial {
    /// Default rules path for `rsigma rule backtest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<PathBuf>,
    /// Event corpus file(s) or directory(ies), walked recursively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus: Option<Vec<PathBuf>>,
    /// Expectations YAML file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expectations: Option<PathBuf>,
    /// Policy for unexpected fires: `fail`, `warn`, or `ignore`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected: Option<String>,
    /// Builtin pipeline names or YAML file paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelines: Option<Vec<PathBuf>>,
    /// Input log format for non-NDJSON corpus files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_format: Option<String>,
    /// Default timezone offset for RFC 3164 syslog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_tz: Option<String>,
    /// Strip a leading UTF-8 BOM from RFC 5424 syslog messages (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_strip_bom: Option<bool>,
    /// Named ruleset to backtest instead of `rules` (`--ruleset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
    /// Path for one finding per fire (`--findings`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<PathBuf>,
    /// Finding wire shape: `native` or `ocsf` (`--finding-format`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_format: Option<String>,
    /// OCSF schema version when `finding_format` is `ocsf` (`--ocsf-version`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsf_version: Option<String>,
}

impl Merge for BacktestPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            rules: over.rules.or(self.rules),
            corpus: over.corpus.or(self.corpus),
            expectations: over.expectations.or(self.expectations),
            unexpected: over.unexpected.or(self.unexpected),
            pipelines: over.pipelines.or(self.pipelines),
            input_format: over.input_format.or(self.input_format),
            syslog_tz: over.syslog_tz.or(self.syslog_tz),
            syslog_strip_bom: over.syslog_strip_bom.or(self.syslog_strip_bom),
            ruleset: over.ruleset.or(self.ruleset),
            findings: over.findings.or(self.findings),
            finding_format: over.finding_format.or(self.finding_format),
            ocsf_version: over.ocsf_version.or(self.ocsf_version),
        }
    }
}

/// `rsigma rule coverage` settings.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct CoveragePartial {
    /// Sigma rule file(s) or directory(ies) to map onto ATT&CK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<PathBuf>>,
    /// Atomic Red Team index path/URL, or an `atomics/` directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atomics: Option<String>,
    /// Baseline ATT&CK Navigator layer path/URL (e.g. the SigmaHQ heatmap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
    /// Target technique list file (one technique ID per line).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<PathBuf>,
    /// Exit non-zero when a requested cross-reference reports uncovered
    /// techniques.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on_gaps: Option<bool>,
    /// Named ruleset to map instead of `rules` (`--ruleset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
}

impl Merge for CoveragePartial {
    fn merge(self, over: Self) -> Self {
        Self {
            rules: over.rules.or(self.rules),
            atomics: over.atomics.or(self.atomics),
            baseline: over.baseline.or(self.baseline),
            targets: over.targets.or(self.targets),
            fail_on_gaps: over.fail_on_gaps.or(self.fail_on_gaps),
            ruleset: over.ruleset.or(self.ruleset),
        }
    }
}

/// `rsigma rule scorecard` settings. The verdict thresholds carry compiled
/// defaults; the inputs (including the two required JSON reports) and the report
/// path are opt-in.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct ScorecardPartial {
    /// The backtest JSON report (from `rule backtest --report`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backtest: Option<PathBuf>,
    /// The coverage JSON report (from `rule coverage --output-format json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<PathBuf>,
    /// Prometheus exposition snapshot path or `/metrics` URL for production volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<String>,
    /// Prometheus query-API range window (e.g. 7d) for last-fired and fire-rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_window: Option<String>,
    /// Triage disposition feed file for the live false-positive ratio and latency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<PathBuf>,
    /// Program-artifact output path (`.md`/`.html`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<PathBuf>,
    /// CI policy: `none`, `tune`, or `retire`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on: Option<String>,
    /// Keep floor: precision proxy at or above this keeps the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_precision: Option<f64>,
    /// Upper edge of the review band (used in the tune reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tune_max_precision: Option<f64>,
    /// Retire floor: precision proxy below this retires the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_max_precision: Option<f64>,
    /// Minimum total volume for a keep verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_volume: Option<u64>,
    /// Staleness window in days for the keep gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_window: Option<u64>,
    /// Live false-positive-ratio ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fp_ratio: Option<f64>,
}

impl Merge for ScorecardPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            backtest: over.backtest.or(self.backtest),
            coverage: over.coverage.or(self.coverage),
            metrics: over.metrics.or(self.metrics),
            metrics_window: over.metrics_window.or(self.metrics_window),
            triage: over.triage.or(self.triage),
            report: over.report.or(self.report),
            fail_on: over.fail_on.or(self.fail_on),
            min_precision: over.min_precision.or(self.min_precision),
            tune_max_precision: over.tune_max_precision.or(self.tune_max_precision),
            retire_max_precision: over.retire_max_precision.or(self.retire_max_precision),
            min_volume: over.min_volume.or(self.min_volume),
            stale_window: over.stale_window.or(self.stale_window),
            max_fp_ratio: over.max_fp_ratio.or(self.max_fp_ratio),
        }
    }
}

/// `rsigma rule visibility` settings. `rules` and `observed` are intentionally
/// absent: they are invocation-specific CLI arguments, not project defaults.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct VisibilityPartial {
    /// Logsource/field to ATT&CK data-source mapping table path or URL. Unset
    /// uses the bundled default table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping: Option<String>,
    /// Exit non-zero when a rule-expected data source has no observed
    /// telemetry (every mapped field sits in the broken-coverage `missing` set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on_blind_spots: Option<bool>,
}

impl Merge for VisibilityPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            mapping: over.mapping.or(self.mapping),
            fail_on_blind_spots: over.fail_on_blind_spots.or(self.fail_on_blind_spots),
        }
    }
}

/// `rsigma rule doc` settings. The ADS bar itself (enforced statuses and
/// required sections) lives in `.rsigma-lint.yml`, not here; this section only
/// carries the command's own defaults.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct DocPartial {
    /// Exit non-zero when any rule falls below the configured ADS bar (maps to
    /// `--fail-on-missing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on_missing: Option<bool>,
}

impl Merge for DocPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            fail_on_missing: over.fail_on_missing.or(self.fail_on_missing),
        }
    }
}

/// `rsigma rule hygiene` settings. The silence and staleness thresholds carry
/// compiled defaults; the inputs and the `--fail-on` policy are opt-in.
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct HygienePartial {
    /// Sigma rule file(s) or directory(ies) to report on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<PathBuf>>,
    /// Prometheus exposition snapshot path or `/metrics` URL for fire volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<String>,
    /// Prometheus query-API range window (e.g. 7d) for a true last-fired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_window: Option<String>,
    /// A #55 field-observability JSON snapshot for the broken-coverage signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<PathBuf>,
    /// Age past which a never-fired rule is a retirement candidate (e.g. 365d).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silent_threshold: Option<String>,
    /// Modified-date age past which a rule is flagged stale (e.g. 365d).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_threshold: Option<String>,
    /// Absolute per-window fire ceiling that overrides the robust outlier test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noisy_threshold: Option<u64>,
    /// CI policy: which findings fail (silent, noisy, untagged, no-owner,
    /// incomplete-ads, broken-fields, deprecated, any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on: Option<Vec<String>>,
    /// Named ruleset to report on instead of `rules` (`--ruleset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
}

impl Merge for HygienePartial {
    fn merge(self, over: Self) -> Self {
        Self {
            rules: over.rules.or(self.rules),
            metrics: over.metrics.or(self.metrics),
            metrics_window: over.metrics_window.or(self.metrics_window),
            fields: over.fields.or(self.fields),
            silent_threshold: over.silent_threshold.or(self.silent_threshold),
            stale_threshold: over.stale_threshold.or(self.stale_threshold),
            noisy_threshold: over.noisy_threshold.or(self.noisy_threshold),
            fail_on: over.fail_on.or(self.fail_on),
            ruleset: over.ruleset.or(self.ruleset),
        }
    }
}

/// `mcp serve` settings. The MCP HTTP auth token and the daemon token are
/// deliberately absent: secrets stay flag/env-only (`--auth-token` /
/// `RSIGMA_MCP_AUTH_TOKEN`, `--daemon-token` / `RSIGMA_MCP_DAEMON_TOKEN`).
#[derive(Debug, Default, Clone, Deserialize, Serialize, JsonSchema)]
pub(crate) struct McpPartial {
    /// Bind address for the Streamable HTTP transport (maps to `--http`).
    /// Unset means stdio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_addr: Option<String>,
    /// Lint config file applied by the `lint_rules` tool (maps to `--lint-config`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lint_config: Option<PathBuf>,
    /// Default root for relative path-based tool calls (maps to `--rules-dir`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_dir: Option<PathBuf>,
    /// Run without `rules_dir`, leaving tool path arguments unconfined (maps
    /// to `--allow-unconfined-paths`). Required for the HTTP transport without
    /// a root. Defaults to off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_unconfined_paths: Option<bool>,
    /// Allow the `convert_rules` tool to delegate targets without a native
    /// backend to an installed sigma-cli (maps to `--allow-sigma-cli`).
    /// Defaults to off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_sigma_cli: Option<bool>,
    /// Base URL of a running daemon (maps to `--daemon-url`). Unset means the
    /// operate-cycle tools stay unregistered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_url: Option<String>,
    /// Extra root CA PEM path for a self-signed daemon TLS listener (maps to
    /// `--daemon-ca`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_ca: Option<PathBuf>,
    /// Register the mutating operate tools (maps to `--allow-operate-writes`).
    /// Defaults to off. The daemon token is deliberately absent: secrets stay
    /// flag/env-only (`--daemon-token` / `RSIGMA_MCP_DAEMON_TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_operate_writes: Option<bool>,
}

impl Merge for McpPartial {
    fn merge(self, over: Self) -> Self {
        Self {
            http_addr: over.http_addr.or(self.http_addr),
            lint_config: over.lint_config.or(self.lint_config),
            rules_dir: over.rules_dir.or(self.rules_dir),
            allow_unconfined_paths: over.allow_unconfined_paths.or(self.allow_unconfined_paths),
            allow_sigma_cli: over.allow_sigma_cli.or(self.allow_sigma_cli),
            daemon_url: over.daemon_url.or(self.daemon_url),
            daemon_ca: over.daemon_ca.or(self.daemon_ca),
            allow_operate_writes: over.allow_operate_writes.or(self.allow_operate_writes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_prefers_higher_layer_per_field() {
        let base = RsigmaConfigPartial {
            version: Some(1),
            daemon: Some(DaemonPartial {
                rules: Some(PathBuf::from("/etc/rsigma/rules")),
                api: Some(ApiPartial {
                    addr: Some("0.0.0.0:9090".into()),
                    tls: None,
                    auth: None,
                    allow_unauthenticated: None,
                    audit: None,
                    allowed_hosts: None,
                    max_connections: None,
                    read_timeout: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let over = RsigmaConfigPartial {
            daemon: Some(DaemonPartial {
                // overrides addr but leaves rules untouched
                api: Some(ApiPartial {
                    addr: Some("127.0.0.1:8080".into()),
                    tls: None,
                    auth: None,
                    allow_unauthenticated: None,
                    audit: None,
                    allowed_hosts: None,
                    max_connections: None,
                    read_timeout: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let merged = base.merge(over);
        let daemon = merged.daemon.expect("daemon section");
        assert_eq!(daemon.rules, Some(PathBuf::from("/etc/rsigma/rules")));
        assert_eq!(
            daemon.api.expect("api section").addr,
            Some("127.0.0.1:8080".into())
        );
        assert_eq!(merged.version, Some(1));
    }

    #[test]
    fn mcp_section_parses_and_merges() {
        let base: RsigmaConfigPartial = yaml_serde::from_str(
            "mcp:\n  http_addr: 127.0.0.1:9100\n  rules_dir: /etc/rsigma/rules\n  allow_unconfined_paths: true\n  allow_sigma_cli: true\n  daemon_url: http://127.0.0.1:9090\n  allow_operate_writes: true\n",
        )
        .expect("parses mcp section");
        let over: RsigmaConfigPartial =
            yaml_serde::from_str("mcp:\n  rules_dir: /override/rules\n").expect("parses override");
        let merged = base.merge(over);
        let mcp = merged.mcp.expect("mcp section");
        // higher layer wins per-field; untouched fields are preserved
        assert_eq!(mcp.http_addr.as_deref(), Some("127.0.0.1:9100"));
        assert_eq!(mcp.rules_dir, Some(PathBuf::from("/override/rules")));
        assert_eq!(mcp.allow_unconfined_paths, Some(true));
        assert_eq!(mcp.allow_sigma_cli, Some(true));
        assert_eq!(mcp.daemon_url.as_deref(), Some("http://127.0.0.1:9090"));
        assert_eq!(mcp.allow_operate_writes, Some(true));
    }

    #[test]
    fn correlation_output_settings_parse() {
        let current: RsigmaConfigPartial =
            yaml_serde::from_str("daemon:\n  correlation:\n    emit_detections: true\n").unwrap();
        let correlation = current.daemon.unwrap().correlation.unwrap();
        assert_eq!(correlation.emit_detections, Some(true));
        assert_eq!(correlation.no_detections, None);

        let legacy: RsigmaConfigPartial =
            yaml_serde::from_str("daemon:\n  correlation:\n    no_detections: true\n").unwrap();
        let correlation = legacy.daemon.unwrap().correlation.unwrap();
        assert_eq!(correlation.emit_detections, None);
        assert_eq!(correlation.no_detections, Some(true));
    }

    #[test]
    fn merge_keeps_base_when_over_is_none() {
        let base = RsigmaConfigPartial {
            global: Some(GlobalPartial {
                log_format: Some("json".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let merged = base.merge(RsigmaConfigPartial::default());
        assert_eq!(
            merged.global.expect("global").log_format,
            Some("json".into())
        );
    }

    #[test]
    fn merge_named_replaces_a_whole_ruleset_entry() {
        let base = RsigmaConfigPartial {
            rulesets: Some(BTreeMap::from([
                (
                    "local".to_string(),
                    RulesetSpec {
                        description: Some("base".into()),
                        sources: vec![PathBuf::from("base-rules")],
                        ..Default::default()
                    },
                ),
                (
                    "vendor".to_string(),
                    RulesetSpec {
                        sources: vec![PathBuf::from("vendor-rules")],
                        ..Default::default()
                    },
                ),
            ])),
            ..Default::default()
        };
        let over = RsigmaConfigPartial {
            rulesets: Some(BTreeMap::from([(
                "local".to_string(),
                RulesetSpec {
                    sources: vec![PathBuf::from("over-rules")],
                    ..Default::default()
                },
            )])),
            ..Default::default()
        };

        let merged = base.merge(over);
        let rulesets = merged.rulesets.expect("rulesets");
        assert_eq!(
            rulesets["local"].sources,
            [PathBuf::from("over-rules")],
            "the higher layer must not inherit the lower entry's fields"
        );
        assert_eq!(rulesets["local"].description, None);
        assert_eq!(rulesets["vendor"].sources, [PathBuf::from("vendor-rules")]);
    }

    #[test]
    fn convert_defaults_merge_per_field_and_options_per_key() {
        let base: RsigmaConfigPartial = yaml_serde::from_str(
            "convert:\n  defaults:\n    format: default\n    options:\n      correlation_method: join\n      gap: 5m\n    skip_unsupported: true\n  groups:\n    linux_edge:\n      ruleset: linux_edge\n      target: postgres\n      options:\n        gap: 1m\n",
        )
        .expect("parses convert section");
        let over: RsigmaConfigPartial = yaml_serde::from_str(
            "convert:\n  defaults:\n    format: view\n    without_pipeline: true\n  groups:\n    cloud:\n      ruleset: cloud\n      target: lynxdb\n      output: build/cloud.txt\n",
        )
        .expect("parses override");

        let merged = base.merge(over);
        let convert = merged.convert.expect("convert section");
        let defaults = convert.defaults.expect("defaults");
        assert_eq!(defaults.format.as_deref(), Some("view"));
        assert_eq!(defaults.skip_unsupported, Some(true));
        assert_eq!(defaults.without_pipeline, Some(true));
        let options = defaults.options.clone().expect("options");
        assert_eq!(options["correlation_method"], "join");
        assert_eq!(options["gap"], "5m");

        let groups = convert.groups.expect("groups");
        assert_eq!(groups.len(), 2);
        let linux = &groups["linux_edge"];
        assert_eq!(linux.ruleset.as_deref(), Some("linux_edge"));
        assert_eq!(linux.target.as_deref(), Some("postgres"));
        assert_eq!(groups["cloud"].target.as_deref(), Some("lynxdb"));

        let effective = defaults.clone().merge(linux.clone());
        assert_eq!(effective.format.as_deref(), Some("view"));
        assert_eq!(effective.ruleset.as_deref(), Some("linux_edge"));
        assert_eq!(effective.target.as_deref(), Some("postgres"));
        assert_eq!(effective.skip_unsupported, Some(true));
        assert_eq!(effective.without_pipeline, Some(true));
        let merged_options = effective.options.expect("merged options");
        assert_eq!(merged_options["correlation_method"], "join");
        assert_eq!(merged_options["gap"], "1m");
    }

    #[test]
    fn convert_groups_replace_wholesale_across_layers() {
        let base: RsigmaConfigPartial = yaml_serde::from_str(
            "convert:\n  groups:\n    g:\n      ruleset: base\n      target: postgres\n      options:\n        gap: 5m\n",
        )
        .expect("parses convert");
        let over: RsigmaConfigPartial =
            yaml_serde::from_str("convert:\n  groups:\n    g:\n      output: build/g.sql\n")
                .expect("parses override");
        let groups = base.merge(over).convert.unwrap().groups.unwrap();
        assert_eq!(groups["g"].ruleset, None);
        assert_eq!(groups["g"].output, Some(PathBuf::from("build/g.sql")));
    }

    #[test]
    fn convert_group_replaces_metadata_wholesale() {
        let base: RsigmaConfigPartial = yaml_serde::from_str(
            "convert:\n  defaults:\n    metadata:\n      rule_group: linux\n      time_window: 5m\n  groups:\n    g:\n      metadata:\n        time_window: 1h\n        nested:\n          owner: soc\n",
        )
        .expect("parses metadata");
        let convert = base.convert.expect("convert");
        let effective = convert
            .defaults
            .expect("defaults")
            .merge(convert.groups.expect("groups")["g"].clone());
        let metadata = effective.metadata.expect("metadata");
        assert_eq!(metadata.len(), 2);
        assert_eq!(metadata["time_window"], serde_json::json!("1h"));
        assert_eq!(metadata["nested"], serde_json::json!({"owner": "soc"}));
        assert!(!metadata.contains_key("rule_group"));
    }

    fn collisions(outputs: [String; 2]) -> Vec<(String, String)> {
        let yaml = format!(
            "convert:\n  groups:\n    a:\n      output: '{}'\n    b:\n      output: '{}'\n",
            outputs[0], outputs[1]
        );
        let config: RsigmaConfigPartial = yaml_serde::from_str(&yaml).expect("parses convert");
        config.convert.unwrap().output_collisions()
    }

    #[test]
    fn two_groups_same_physical_file_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().display().to_string();
        let found = collisions([format!("{root}/./x.sql"), format!("{root}/sub/../x.sql")]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, "b");
        assert!(
            found[0]
                .1
                .starts_with("convert groups 'a' and 'b' write the same file "),
            "{found:?}"
        );

        std::fs::create_dir(dir.path().join("real")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("alias")).unwrap();
            let found = collisions([format!("{root}/real/q.sql"), format!("{root}/alias/q.sql")]);
            assert_eq!(found.len(), 1, "{found:?}");
        }
        let found = collisions([
            format!("{root}/x.sql.manifest.json"),
            format!("{root}/x.sql"),
        ]);
        assert_eq!(
            found.len(),
            1,
            "an output on another group's manifest: {found:?}"
        );
        if cfg!(any(target_os = "macos", windows)) {
            let found = collisions([format!("{root}/real/Q.sql"), format!("{root}/REAL/q.sql")]);
            assert_eq!(found.len(), 1, "{found:?}");
        }
        assert!(collisions([format!("{root}/a.sql"), format!("{root}/b.sql")]).is_empty());
    }
}
