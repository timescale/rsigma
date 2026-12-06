use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use super::audit_limit::AuditRateLimit;
use super::audit_limit::{RejectedWindow, WriteLimiter};
use super::auth::AuthIdentity;
use super::json::Json;
use super::metrics::Metrics;
use super::store::{AuditPrune, SqliteStateStore};
use rsigma_runtime::Sink;

pub const DEFAULT_MAX_ENTRIES: u64 = 10_000;
pub const DEFAULT_MAX_AGE: &str = "720h";
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;
pub const DEFAULT_RATE_LIMIT_REQUESTS: u32 = 600;
pub const DEFAULT_RATE_LIMIT_PER: &str = "1m";

/// Audit lines waiting for the optional sink. Past this, lines are dropped
/// (and counted) rather than queued without bound behind a slow sink.
const SINK_QUEUE: usize = 1024;

/// Seconds between two warnings about dropped sink lines.
const SINK_DROP_WARN_SECS: i64 = 10;

/// Seconds between two warnings about rows evicted by `max_entries`. Once
/// the table is full, every audited write evicts a row.
const EVICTION_WARN_SECS: i64 = 60;

/// Effective audit-trail settings resolved from config and `--state-db`.
#[derive(Debug, Clone)]
pub struct AuditSettings {
    pub enabled: bool,
    pub max_entries: u64,
    pub max_age: Duration,
    pub max_body_bytes: usize,
    pub rate_limit: Option<AuditRateLimit>,
    pub sink: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub max_entries: u64,
    pub max_age: Duration,
    pub max_body_bytes: usize,
    pub rate_limit: Option<AuditRateLimit>,
    /// Tenants the operator configured (in token, source, or ruleset
    /// bindings). Only these are recorded as the target of a write.
    pub known_tenants: Arc<HashSet<rsigma_eval::TenantId>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub ts: i64,
    pub method: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_digest: Option<String>,
    pub status: u16,
    /// On a rate-limit summary row: how many writes by this token were
    /// refused with `429` in the window the row closes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<u64>,
}

#[derive(Clone)]
pub struct AuditLog {
    store: Arc<SqliteStateStore>,
    config: AuditConfig,
    metrics: Arc<Metrics>,
    sink: Option<tokio::sync::mpsc::Sender<String>>,
    limiter: Option<Arc<WriteLimiter>>,
    last_drop_warning: Arc<AtomicI64>,
    eviction: Eviction,
}

/// Counts and reports the rows `max_entries` evicts.
#[derive(Clone)]
struct Eviction {
    max_entries: u64,
    metrics: Arc<Metrics>,
    last_warning: Arc<AtomicI64>,
}

impl Eviction {
    fn record(&self, pruned: AuditPrune) {
        self.metrics
            .audit_evicted_total
            .with_label_values(&["max_entries"])
            .inc_by(pruned.by_count);
        if pruned.by_count == 0 {
            return;
        }
        let now = now_ts();
        let last = self.last_warning.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= EVICTION_WARN_SECS
            && self
                .last_warning
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                evicted = pruned.by_count,
                principals = pruned.principals,
                max_entries = self.max_entries,
                "audit log over max_entries; evicted the oldest rows of the principals over their share"
            );
        }
    }
}

impl AuditLog {
    /// Build the audit log. With a sink, lines reach it through a bounded
    /// queue drained by one task, so a slow sink drops lines instead of
    /// holding requests.
    pub fn new(
        store: Arc<SqliteStateStore>,
        config: AuditConfig,
        metrics: Arc<Metrics>,
        sink: Option<Sink>,
    ) -> Self {
        let sink = sink.map(|mut sink| {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(SINK_QUEUE);
            let metrics = metrics.clone();
            tokio::spawn(async move {
                while let Some(line) = rx.recv().await {
                    if let Err(e) = sink.send_raw(&line).await {
                        tracing::warn!(error = %e, "audit sink emission failed");
                        metrics.audit_write_errors_total.inc();
                    }
                }
            });
            tx
        });
        let limiter = config
            .rate_limit
            .map(|limit| Arc::new(WriteLimiter::new(limit)));
        let eviction = Eviction {
            max_entries: config.max_entries,
            metrics: metrics.clone(),
            last_warning: Arc::new(AtomicI64::new(i64::MIN)),
        };
        Self {
            store,
            config,
            metrics,
            sink,
            limiter,
            last_drop_warning: Arc::new(AtomicI64::new(i64::MIN)),
            eviction,
        }
    }

    pub fn max_body_bytes(&self) -> usize {
        self.config.max_body_bytes
    }

    /// The tenant to record for a write the handler reports as aimed at
    /// `target`: the target when the operator configured it, otherwise none,
    /// so made-up tenant ids never become audit groups.
    fn known_target(&self, target: Option<&AuditTarget>) -> Option<String> {
        target
            .filter(|target| self.config.known_tenants.contains(&target.0))
            .map(|target| target.0.as_str().to_string())
    }

    /// Admit one audited write by `token`, or return how long until it would
    /// be admitted. A refused write is not recorded on its own: the refusals
    /// of one window are recorded as one summary row.
    pub fn admit(&self, token: Option<&str>, tenant: Option<&str>) -> Result<(), Duration> {
        let Some(limiter) = &self.limiter else {
            return Ok(());
        };
        let (admission, finished) = limiter.admit(token, tenant, Instant::now(), now_ts());
        if let Some(window) = finished {
            self.record_rejections(window);
        }
        if admission.is_err() {
            self.metrics.audit_rate_limited_total.inc();
        }
        admission
    }

    fn record_rejections(&self, window: RejectedWindow) {
        self.record(Self::rejection_record(window));
    }

    fn rejection_record(window: RejectedWindow) -> AuditRecord {
        tracing::warn!(
            token = window.token.as_deref().unwrap_or("anonymous"),
            tenant = window.tenant.as_deref().unwrap_or(""),
            rejected = window.rejected,
            "audited writes refused by the audit rate limit"
        );
        AuditRecord {
            id: None,
            ts: window.last_ts,
            method: "*".to_string(),
            endpoint: "*".to_string(),
            token: window.token,
            tenant: window.tenant,
            payload_digest: None,
            status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
            rejected: Some(window.rejected),
        }
    }

    /// Write a summary row for every open window of rate-limited writes and
    /// wait for the rows to land, so a shutdown does not lose them.
    pub async fn finish(&self) {
        let Some(limiter) = &self.limiter else {
            return;
        };
        for window in limiter.finished_windows(Instant::now(), true) {
            let record = Self::rejection_record(window);
            match self
                .store
                .insert_audit(&record, self.config.max_entries)
                .await
            {
                Ok(pruned) => {
                    self.metrics.audit_records_total.inc();
                    self.eviction.record(pruned);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "audit log insert failed");
                    self.metrics.audit_write_errors_total.inc();
                }
            }
        }
    }

    /// Write a summary row for every window of rate-limited writes that has
    /// ended.
    fn flush_rejections(&self) {
        let Some(limiter) = &self.limiter else {
            return;
        };
        for window in limiter.finished_windows(Instant::now(), false) {
            self.record_rejections(window);
        }
    }

    /// Persist (and optionally emit) an audit record without blocking the
    /// caller. Each call spawns its own task, so concurrent mutations may reach
    /// the optional sink out of timestamp order; the SQLite table remains the
    /// authoritative, id-ordered record.
    pub fn record(&self, rec: AuditRecord) {
        let store = self.store.clone();
        let metrics = self.metrics.clone();
        let sink = self.sink.clone();
        let last_drop_warning = self.last_drop_warning.clone();
        let eviction = self.eviction.clone();
        tokio::spawn(async move {
            match store.insert_audit(&rec, eviction.max_entries).await {
                Ok(pruned) => {
                    metrics.audit_records_total.inc();
                    eviction.record(pruned);
                    if let Some(sink) = sink
                        && let Ok(json) = serde_json::to_string(&rec)
                        && sink.try_send(json).is_err()
                    {
                        metrics.audit_sink_dropped_total.inc();
                        let now = now_ts();
                        let last = last_drop_warning.load(Ordering::Relaxed);
                        if now.saturating_sub(last) >= SINK_DROP_WARN_SECS
                            && last_drop_warning
                                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                                .is_ok()
                        {
                            tracing::warn!(
                                "audit sink queue full; dropping audit lines for the sink (the state database keeps them)"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "audit log insert failed");
                    metrics.audit_write_errors_total.inc();
                }
            }
        });
    }

    pub async fn query(
        &self,
        limit: u64,
        offset: u64,
        since: Option<i64>,
        until: Option<i64>,
        tenant: Option<String>,
    ) -> Result<(u64, Vec<AuditRecord>), String> {
        self.store
            .query_audit(limit, offset, since, until, tenant)
            .await
    }

    /// Record finished windows of rate-limited writes, then apply retention:
    /// `max_age` for every row, and `max_entries` shared among the principals
    /// (see [`SqliteStateStore::prune_audit`]).
    pub async fn prune(&self) {
        self.flush_rejections();
        let age_cutoff = now_ts() - self.config.max_age.as_secs() as i64;
        match self
            .store
            .prune_audit(self.config.max_entries, age_cutoff)
            .await
        {
            Ok(pruned) => {
                self.metrics
                    .audit_evicted_total
                    .with_label_values(&["max_age"])
                    .inc_by(pruned.by_age);
                self.eviction.record(pruned);
            }
            Err(e) => {
                tracing::warn!(error = %e, "audit log prune failed");
                self.metrics.audit_write_errors_total.inc();
            }
        }
    }
}

/// Append `on_full=drop` to a sink spec when absent so audit emission never
/// blocks on a slow downstream.
pub fn audit_sink_spec(spec: &str) -> String {
    let (_, params) = super::server::split_query(spec);
    if params.iter().any(|(k, _)| *k == "on_full") {
        spec.to_string()
    } else if spec.contains('?') {
        format!("{spec}&on_full=drop")
    } else {
        format!("{spec}?on_full=drop")
    }
}

pub fn is_audited(method: &Method, path: &str) -> bool {
    matches!(
        (method, path),
        (&Method::POST, "/api/v1/silences")
            | (&Method::DELETE, "/api/v1/silences/{id}")
            | (&Method::POST, "/api/v1/maintenance")
            | (&Method::DELETE, "/api/v1/maintenance/{id}")
            | (&Method::POST, "/api/v1/dispositions")
            | (&Method::POST, "/api/v1/reload")
            | (&Method::POST, "/api/v1/sources/resolve")
            | (&Method::POST, "/api/v1/sources/resolve/{source_id}")
            | (&Method::DELETE, "/api/v1/sources/cache/{source_id}")
            | (&Method::POST, "/api/v1/sources/{source_id}/indicators")
            | (&Method::PUT, "/api/v1/sources/{source_id}/indicators")
            | (&Method::DELETE, "/api/v1/sources/{source_id}/indicators")
            | (&Method::DELETE, "/api/v1/fields/observer")
            | (&Method::DELETE, "/api/v1/schemas")
    )
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn digest_hex(body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(body);
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
}

fn skip_body_buffer(headers: &HeaderMap) -> bool {
    // A missing length means there is no body. Indicator deletion is a
    // `DELETE` that carries one, so the method alone cannot decide.
    match headers.get(header::CONTENT_LENGTH) {
        Some(v) => v.as_bytes() == b"0",
        None => !headers.contains_key(header::TRANSFER_ENCODING),
    }
}

/// Read the declared body length from `Content-Length`, if present and valid.
fn declared_len(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

fn payload_too_large(max: usize) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(serde_json::json!({
            "error": "request body exceeds audit max_body_bytes",
            "max_body_bytes": max
        })),
    )
        .into_response()
}

fn rate_limited(wait: Duration) -> Response {
    let retry_after = wait.as_secs().max(1);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after.to_string())],
        Json(serde_json::json!({
            "error": "audited write rate limit exceeded",
            "hint": "this token made more audited writes than daemon.api.audit.rate_limit allows",
            "retry_after_secs": retry_after,
        })),
    )
        .into_response()
}

/// The tenant a write affected, set by the handler as a response extension.
/// The audit row records it when the caller's token has no tenant of its own
/// and the operator configured the tenant, so an `all_tenants` write shows up
/// in that tenant's audit reads.
#[derive(Debug, Clone)]
pub struct AuditTarget(pub rsigma_eval::TenantId);

/// Attach the write's target tenant to `response` for the audit log.
pub fn with_audit_target(
    mut response: Response,
    tenant: Option<&rsigma_eval::TenantId>,
) -> Response {
    if let Some(tenant) = tenant {
        response
            .extensions_mut()
            .insert(AuditTarget(tenant.clone()));
    }
    response
}

pub async fn audit_middleware(
    State(log): State<Arc<AuditLog>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    use axum::extract::MatchedPath;

    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());

    if !is_audited(request.method(), &path) {
        return next.run(request).await;
    }

    let method = request.method().clone();
    let token = request
        .extensions()
        .get::<AuthIdentity>()
        .map(|id| id.token.clone())
        .unwrap_or(None);
    let tenant = request
        .extensions()
        .get::<AuthIdentity>()
        .and_then(|id| id.tenant.clone())
        .map(|tenant| tenant.as_str().to_string());

    if let Err(wait) = log.admit(token.as_deref(), tenant.as_deref()) {
        return rate_limited(wait);
    }

    // Records the outcome once we know the status. Digest is `None` for
    // bodyless or rejected requests.
    let emit =
        |log: &AuditLog, status: u16, payload_digest: Option<String>, target: Option<String>| {
            log.record(AuditRecord {
                id: None,
                ts: now_ts(),
                method: method.to_string(),
                endpoint: path.clone(),
                token: token.clone(),
                tenant: tenant.clone().or(target),
                payload_digest,
                status,
                rejected: None,
            });
        };

    let max = log.max_body_bytes();
    let (parts, body) = request.into_parts();
    let body_bytes = if skip_body_buffer(&parts.headers) {
        Bytes::new()
    } else {
        // A declared `Content-Length` over the cap is a definitive reject
        // before reading the stream.
        if declared_len(&parts.headers).is_some_and(|len| len > max) {
            emit(&log, StatusCode::PAYLOAD_TOO_LARGE.as_u16(), None, None);
            return payload_too_large(max);
        }
        // `to_bytes` errors when the streamed body exceeds the limit; past the
        // `Content-Length` precheck the dominant cause of a limit hit is an
        // oversized chunked body, so we treat the error as too-large. A rare
        // mid-stream read error maps here too, which is acceptable.
        match axum::body::to_bytes(body, max).await {
            Ok(bytes) => bytes,
            Err(_) => {
                emit(&log, StatusCode::PAYLOAD_TOO_LARGE.as_u16(), None, None);
                return payload_too_large(max);
            }
        }
    };

    let payload_digest = digest_hex(&body_bytes);
    let request = Request::from_parts(parts, Body::from(body_bytes));
    let response = next.run(request).await;
    let status = response.status().as_u16();
    let target = log.known_target(response.extensions().get::<AuditTarget>());

    emit(&log, status, payload_digest, target);

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;

    #[test]
    fn is_audited_truth_table() {
        assert!(is_audited(&Method::POST, "/api/v1/silences"));
        assert!(is_audited(&Method::DELETE, "/api/v1/silences/{id}"));
        assert!(is_audited(&Method::POST, "/api/v1/reload"));
        assert!(is_audited(&Method::POST, "/api/v1/maintenance"));
        assert!(is_audited(&Method::DELETE, "/api/v1/maintenance/{id}"));
        assert!(!is_audited(&Method::GET, "/api/v1/silences"));
        assert!(!is_audited(&Method::GET, "/api/v1/maintenance"));
        assert!(!is_audited(&Method::GET, "/api/v1/audit"));
        assert!(!is_audited(&Method::POST, "/api/v1/events"));
        assert!(!is_audited(&Method::POST, "/v1/logs"));
        assert!(!is_audited(&Method::GET, "/metrics"));
        assert!(is_audited(
            &Method::POST,
            "/api/v1/sources/{source_id}/indicators"
        ));
        assert!(is_audited(
            &Method::PUT,
            "/api/v1/sources/{source_id}/indicators"
        ));
        assert!(is_audited(
            &Method::DELETE,
            "/api/v1/sources/{source_id}/indicators"
        ));
        assert!(!is_audited(
            &Method::GET,
            "/api/v1/sources/{source_id}/indicators"
        ));
    }

    #[test]
    fn digest_empty_body_is_none() {
        assert_eq!(digest_hex(b""), None);
    }

    #[test]
    fn digest_nonempty_body_is_sha256_hex() {
        let digest = digest_hex(b"hello").unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn audit_sink_spec_appends_drop_policy() {
        assert_eq!(audit_sink_spec("stdout"), "stdout?on_full=drop");
        assert_eq!(
            audit_sink_spec("file:///tmp/audit.jsonl?pretty=true"),
            "file:///tmp/audit.jsonl?pretty=true&on_full=drop"
        );
        assert_eq!(
            audit_sink_spec("stdout?on_full=block"),
            "stdout?on_full=block"
        );
    }
}
