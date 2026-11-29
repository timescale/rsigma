use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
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

use super::auth::AuthIdentity;
use super::metrics::Metrics;
use super::store::SqliteStateStore;
use rsigma_runtime::Sink;

pub const DEFAULT_MAX_ENTRIES: u64 = 10_000;
pub const DEFAULT_MAX_AGE: &str = "720h";
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;
pub const DEFAULT_MIN_ENTRIES_PER_PRINCIPAL: u64 = 100;
pub const DEFAULT_RATE_LIMIT_REQUESTS: u32 = 600;
pub const DEFAULT_RATE_LIMIT_PER: &str = "1m";

/// Audit lines waiting for the optional sink. Past this, lines are dropped
/// (and counted) rather than queued without bound behind a slow sink.
const SINK_QUEUE: usize = 1024;

/// Seconds between two warnings about dropped sink lines.
const SINK_DROP_WARN_SECS: i64 = 10;

/// Effective audit-trail settings resolved from config and `--state-db`.
#[derive(Debug, Clone)]
pub struct AuditSettings {
    pub enabled: bool,
    pub max_entries: u64,
    pub max_age: Duration,
    pub max_body_bytes: usize,
    pub min_entries_per_principal: u64,
    pub rate_limit: Option<AuditRateLimit>,
    pub sink: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub max_entries: u64,
    pub max_age: Duration,
    pub max_body_bytes: usize,
    pub min_entries_per_principal: u64,
    pub rate_limit: Option<AuditRateLimit>,
}

/// Audited writes each token may make: `requests` per `per`, with a burst of
/// `requests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRateLimit {
    pub requests: u32,
    pub per: Duration,
}

/// The rate-limited requests of one token in one window, written as one
/// audit row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RejectedWindow {
    token: Option<String>,
    tenant: Option<String>,
    rejected: u64,
    last_ts: i64,
}

#[derive(Debug)]
struct WriteBucket {
    tokens: f64,
    last: Instant,
    tenant: Option<String>,
    window: Option<(Instant, u64, i64)>,
}

/// A token bucket per API token for audited writes. Rejections are counted
/// per window of `per`, so a flood writes one summary row per window instead
/// of one row per request.
#[derive(Debug)]
struct WriteLimiter {
    limit: AuditRateLimit,
    buckets: Mutex<HashMap<Option<String>, WriteBucket>>,
}

impl WriteLimiter {
    fn new(limit: AuditRateLimit) -> Self {
        Self {
            limit,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Admit one write by `token` at `now`, or return how long until it would
    /// be admitted, together with a finished window of rejections to record.
    fn admit(
        &self,
        token: Option<&str>,
        tenant: Option<&str>,
        now: Instant,
        ts: i64,
    ) -> (Result<(), Duration>, Option<RejectedWindow>) {
        let capacity = f64::from(self.limit.requests);
        let refill_per_sec = capacity / self.limit.per.as_secs_f64();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = buckets
            .entry(token.map(str::to_string))
            .or_insert_with(|| WriteBucket {
                tokens: capacity,
                last: now,
                tenant: tenant.map(str::to_string),
                window: None,
            });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(capacity);
        bucket.last = bucket.last.max(now);
        let finished = Self::close_window(token, bucket, now, self.limit.per, false);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return (Ok(()), finished);
        }
        let (start, rejected, _) = bucket.window.unwrap_or((now, 0, ts));
        bucket.window = Some((start, rejected + 1, ts));
        let wait = Duration::from_secs_f64((1.0 - bucket.tokens) / refill_per_sec);
        (Err(wait), finished)
    }

    fn close_window(
        token: Option<&str>,
        bucket: &mut WriteBucket,
        now: Instant,
        per: Duration,
        force: bool,
    ) -> Option<RejectedWindow> {
        let (start, rejected, last_ts) = bucket.window?;
        if !force && now.saturating_duration_since(start) < per {
            return None;
        }
        bucket.window = None;
        Some(RejectedWindow {
            token: token.map(str::to_string),
            tenant: bucket.tenant.clone(),
            rejected,
            last_ts,
        })
    }

    /// Every window of rejections that has ended by `now` (or every open one
    /// when `force`).
    fn finished_windows(&self, now: Instant, force: bool) -> Vec<RejectedWindow> {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        buckets
            .iter_mut()
            .filter_map(|(token, bucket)| {
                Self::close_window(token.as_deref(), bucket, now, self.limit.per, force)
            })
            .collect()
    }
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
        Self {
            store,
            config,
            metrics,
            sink,
            limiter,
            last_drop_warning: Arc::new(AtomicI64::new(i64::MIN)),
        }
    }

    pub fn max_body_bytes(&self) -> usize {
        self.config.max_body_bytes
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
            match self.store.insert_audit(&record).await {
                Ok(()) => self.metrics.audit_records_total.inc(),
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
        tokio::spawn(async move {
            match store.insert_audit(&rec).await {
                Ok(()) => {
                    metrics.audit_records_total.inc();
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
            .prune_audit(
                self.config.max_entries,
                age_cutoff,
                self.config.min_entries_per_principal,
            )
            .await
        {
            Ok(pruned) => {
                self.metrics
                    .audit_evicted_total
                    .with_label_values(&["max_age"])
                    .inc_by(pruned.by_age);
                self.metrics
                    .audit_evicted_total
                    .with_label_values(&["max_entries"])
                    .inc_by(pruned.by_count);
                if pruned.by_count > 0 {
                    tracing::warn!(
                        evicted = pruned.by_count,
                        principals = pruned.principals,
                        max_entries = self.config.max_entries,
                        "audit log over max_entries; evicted the oldest rows of the principals over their share"
                    );
                }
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
        axum::Json(serde_json::json!({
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
        axum::Json(serde_json::json!({
            "error": "audited write rate limit exceeded",
            "hint": "this token made more audited writes than daemon.api.audit.rate_limit allows",
            "retry_after_secs": retry_after,
        })),
    )
        .into_response()
}

/// The tenant a write affected, set by the handler as a response extension.
/// The audit row records it when the caller's token has no tenant of its own,
/// so an `all_tenants` write shows up in that tenant's audit reads.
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
    let target = response
        .extensions()
        .get::<AuditTarget>()
        .map(|target| target.0.as_str().to_string());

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
        assert!(!is_audited(&Method::GET, "/api/v1/silences"));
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

    fn limiter(requests: u32, per_secs: u64) -> WriteLimiter {
        WriteLimiter::new(AuditRateLimit {
            requests,
            per: Duration::from_secs(per_secs),
        })
    }

    #[test]
    fn the_write_limiter_admits_a_burst_then_refuses_and_refills() {
        let limiter = limiter(3, 60);
        let start = Instant::now();
        for _ in 0..3 {
            assert_eq!(limiter.admit(Some("a"), None, start, 1).0, Ok(()));
        }
        let (refused, finished) = limiter.admit(Some("a"), None, start, 1);
        assert!(finished.is_none());
        let wait = refused.unwrap_err();
        assert!(wait <= Duration::from_secs(20) && wait > Duration::from_secs(19));
        // Another token has its own bucket.
        assert_eq!(limiter.admit(Some("b"), None, start, 1).0, Ok(()));
        // One token refills every 20 seconds.
        let later = start + Duration::from_secs(21);
        assert_eq!(limiter.admit(Some("a"), None, later, 22).0, Ok(()));
        assert!(limiter.admit(Some("a"), None, later, 22).0.is_err());
    }

    #[test]
    fn refusals_in_one_window_close_as_one_summary() {
        let limiter = limiter(1, 10);
        let start = Instant::now();
        assert!(limiter.admit(Some("a"), Some("t"), start, 100).0.is_ok());
        for i in 1..=50 {
            let at = start + Duration::from_millis(i * 10);
            assert!(limiter.admit(Some("a"), Some("t"), at, 100).0.is_err());
        }
        assert!(
            limiter
                .finished_windows(start + Duration::from_secs(5), false)
                .is_empty()
        );
        let closed = limiter.finished_windows(start + Duration::from_secs(11), false);
        assert_eq!(
            closed,
            vec![RejectedWindow {
                token: Some("a".into()),
                tenant: Some("t".into()),
                rejected: 50,
                last_ts: 100,
            }]
        );
        assert!(
            limiter
                .finished_windows(start + Duration::from_secs(30), true)
                .is_empty()
        );

        // The next request after a window ends closes it too.
        let next = start + Duration::from_secs(40);
        assert!(limiter.admit(Some("a"), Some("t"), next, 140).0.is_ok());
        assert!(limiter.admit(Some("a"), Some("t"), next, 140).0.is_err());
        let (_, finished) =
            limiter.admit(Some("a"), Some("t"), next + Duration::from_secs(10), 150);
        assert_eq!(finished.map(|w| w.rejected), Some(1));
        assert!(limiter.admit(None, None, next, 140).0.is_ok());
        assert_eq!(
            limiter
                .finished_windows(next + Duration::from_secs(1), true)
                .len(),
            0
        );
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
