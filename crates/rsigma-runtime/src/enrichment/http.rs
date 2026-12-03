//! `HttpEnricher`: per-result HTTP fetch with optional response cache.
//!
//! Builds a [`reqwest::Request`] from a template-expanded URL, optional
//! template-expanded headers, and an optional template-expanded body.
//! The response is parsed as JSON; if an `extract` expression is set,
//! it is compiled once and applied on the blocking pool using
//! the existing dynamic-pipelines extractor stack (jq / jsonpath / cel)
//! so operators learn one mental model, not two.
//!
//! Optional in-memory response cache via [`super::http_cache::HttpResponseCache`]
//! keyed on a digest of `(method, url, body, headers)` with configurable TTL
//! and entry and byte bounds. Mandatory
//! in practice for rate-limited APIs (VirusTotal: 4 req/min free tier).
//!
//! When the 2xx body, after the optional extract, is `null`, the configured
//! `default` is injected, or `null` when there is none; this is a success,
//! not a miss. A status listed in `miss_status` is a miss: the body is not
//! read, and the `default` is injected, or [`EnrichErrorKind::Miss`] is
//! returned when there is none. Listed statuses are cached for the same
//! `cache_ttl` as bodies. An extract evaluation error and every other failure (an unlisted
//! non-2xx status, timeout, transport error, body over the cap, invalid
//! JSON) apply `on_error`, even when a `default` is set.
//!
//! A rendered URL or header value over 8 KiB, or a rendered body over 1 MiB,
//! is not sent.
//!
//! A timeout, a transport error, and a 5xx, 408, or 429 status are
//! [`EnrichErrorKind::Fetch`], which counts against the circuit breaker;
//! another unlisted status, a body over the cap, an invalid rendered header,
//! a rendered request over the size limits, a request the client cannot
//! build, and a destination the egress policy refuses are
//! [`EnrichErrorKind::Rejected`], which does not.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rsigma_eval::EvaluationResult;
use rsigma_eval::pipeline::sources::ExtractExpr;
use serde_json::Value;

use super::extract::EnricherExtract;
use super::{
    EnrichError, EnrichErrorKind, Enricher, EnricherKind, OnError, Scope,
    http_cache::{CacheKey, CacheOutcome, HttpResponseCache},
    inject_enrichment, render_enricher_template, render_enricher_template_json,
    render_enricher_template_url, sanitize_header_value,
};
use crate::egress::{EgressClient, ProxyRoutes, SendError, default_egress_policy, send_checked};
use crate::metrics::{MetricsHook, NoopMetrics};
use crate::sources::MAX_SOURCE_RESPONSE_BYTES;

/// Default cap on the HTTP enricher response body, mirroring
/// [`crate::sources::MAX_SOURCE_RESPONSE_BYTES`]. An untrusted upstream
/// that streams an unbounded body cannot OOM the daemon: the chunked
/// reader bails out once the cap is reached.
pub const DEFAULT_ENRICHER_MAX_RESPONSE_BYTES: usize = MAX_SOURCE_RESPONSE_BYTES;

/// Longest rendered URL an enricher sends.
const MAX_RENDERED_URL_BYTES: usize = 8 * 1024;
/// Longest rendered header value an enricher sends.
const MAX_RENDERED_HEADER_VALUE_BYTES: usize = 8 * 1024;
/// Largest rendered request body an enricher sends.
const MAX_RENDERED_BODY_BYTES: usize = 1024 * 1024;

/// One HTTP enricher instance.
///
/// Constructed by the daemon config loader. The `Arc<reqwest::Client>`
/// is shared across all HTTP enrichers in the same daemon process so
/// connection pooling works at the process level rather than per-config-block.
pub struct HttpEnricher {
    id: String,
    kind: EnricherKind,
    inject_field: String,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
    timeout: Duration,
    on_error: OnError,
    on_miss: OnError,
    scope: Scope,
    extract: Option<EnricherExtract>,
    default: Option<Value>,
    miss_status: Vec<u16>,
    client: HttpEnricherClient,
    cache: HttpResponseCache,
    /// Status codes of recent `miss_status` responses, keyed like `cache`.
    miss_cache: Option<HttpResponseCache>,
    metrics: Arc<dyn MetricsHook>,
    /// Maximum number of bytes to read from the upstream response.
    /// Defaults to [`DEFAULT_ENRICHER_MAX_RESPONSE_BYTES`]. Configurable
    /// via [`HttpEnricher::with_max_response_bytes`] when an enricher
    /// genuinely needs a larger payload (and the operator has accepted
    /// the memory cost).
    max_response_bytes: usize,
}

/// Opaque handle around a process-wide `reqwest::Client`. Constructed by
/// [`build_default_http_client`] and passed by [`Arc`] to every
/// [`HttpEnricher`] so connection pooling works at the daemon level.
///
/// Wrapping the `reqwest::Client` keeps `reqwest` an internal dependency
/// of `rsigma-runtime` so consumer crates (e.g. `rsigma-cli`) do not
/// need a direct dep just to wire enrichers together.
#[derive(Clone)]
pub struct HttpEnricherClient {
    client: Arc<reqwest::Client>,
    /// The clients requests leave by when an egress policy applies: each
    /// request's destination and redirect hop is checked before it is sent.
    egress: Option<Arc<EgressClient>>,
}

impl HttpEnricherClient {
    /// Wrap an existing `reqwest::Client`. Useful for tests that want to
    /// stub out the client (e.g. a `wiremock`-backed tower stack).
    ///
    /// The wrapper applies no egress policy of its own: request URLs are
    /// sent as given, and only whatever resolver and redirect policy the
    /// caller configured on `client` filter them.
    pub fn from_reqwest(client: Arc<reqwest::Client>) -> Self {
        Self {
            client,
            egress: None,
        }
    }
    /// Wrap the clients of `egress`, so each request's destination and
    /// redirect hop is checked against its policy before it is sent.
    pub(crate) fn with_egress(egress: EgressClient) -> Self {
        Self {
            client: Arc::new(egress.direct().clone()),
            egress: Some(Arc::new(egress)),
        }
    }
    /// Access the inner client. Crate-private so external code goes
    /// through the wrapper.
    pub(crate) fn inner(&self) -> &reqwest::Client {
        &self.client
    }
    /// Send `request`, under the client's egress policy when it has one.
    pub(crate) async fn send(
        &self,
        request: reqwest::Request,
    ) -> Result<reqwest::Response, crate::egress::SendError> {
        match &self.egress {
            Some(egress) => send_checked(egress, request).await,
            None => self
                .client
                .execute(request)
                .await
                .map_err(crate::egress::SendError::Request),
        }
    }
}

/// Build the default shared HTTP client used by the daemon's enrichment
/// pipeline. All HTTP enrichers in the same daemon process share one
/// client to amortize TLS handshakes and DNS resolution.
///
/// The client enforces the [`default_egress_policy`] on every address it would
/// connect to: a hostname that resolves to a denied address (cloud metadata,
/// link-local) fails at connect time, an IP-literal URL or metadata host name
/// is refused before the request is sent, a request through a proxy is
/// refused when its host resolves here to a denied address, and each redirect
/// hop is checked the same way before it is followed.
pub fn build_default_http_client() -> Result<HttpEnricherClient, String> {
    EgressClient::build(default_egress_policy(), &ProxyRoutes::from_env(), |b| b)
        .map(HttpEnricherClient::with_egress)
        .map_err(|e| format!("reqwest client build failed: {e}"))
}

/// Check configured header names: each must be a valid HTTP header name, and
/// no two may differ only in case, since HTTP header names are
/// case-insensitive and one would silently replace the other.
pub(crate) fn validate_header_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let mut names: Vec<&str> = names.into_iter().collect();
    names.sort_unstable();
    let mut seen: Vec<HeaderName> = Vec::new();
    for name in names {
        let parsed = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| format!("invalid header name '{name}': {e}"))?;
        if seen.contains(&parsed) {
            return Err(format!(
                "header '{name}' is configured more than once (header names are case-insensitive)"
            ));
        }
        seen.push(parsed);
    }
    Ok(())
}

impl HttpEnricher {
    /// Build a new enricher.
    ///
    /// `client` is shared at the process level. `cache` may be a
    /// disabled cache (`HttpResponseCache::new(Duration::from_secs(0))`)
    /// when `cache_ttl` is unset; the lookup path treats that as "always
    /// miss".
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        kind: EnricherKind,
        inject_field: String,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
        timeout: Duration,
        on_error: OnError,
        scope: Scope,
        extract: Option<ExtractExpr>,
        client: HttpEnricherClient,
        cache: HttpResponseCache,
    ) -> Self {
        Self {
            id,
            kind,
            inject_field,
            method: method.to_ascii_uppercase(),
            url,
            headers,
            body,
            timeout,
            on_error,
            on_miss: on_error,
            scope,
            extract: extract.map(|expr| EnricherExtract::new(&expr, false)),
            default: None,
            miss_status: Vec::new(),
            client,
            cache,
            miss_cache: None,
            metrics: Arc::new(NoopMetrics),
            max_response_bytes: DEFAULT_ENRICHER_MAX_RESPONSE_BYTES,
        }
    }

    /// Set the policy applied when this enricher finds no data
    /// ([`EnrichErrorKind::Miss`]). Defaults to the `on_error` policy.
    pub fn with_on_miss(mut self, on_miss: OnError) -> Self {
        self.on_miss = on_miss;
        self
    }

    /// Override the maximum response-body size this enricher will read.
    ///
    /// The default is [`DEFAULT_ENRICHER_MAX_RESPONSE_BYTES`]. Setting a
    /// smaller value can help when consuming many small enrichment
    /// payloads concurrently and tightening the per-call memory bound is
    /// worth the rejection risk on the occasional larger response.
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Set the value injected when the response, after the optional
    /// `extract`, is `null`. Without a default, a `null` result is injected
    /// as `null`.
    pub fn with_default(mut self, default: Option<Value>) -> Self {
        self.default = default;
        self
    }

    /// Treat the listed HTTP statuses as misses: the body is not read, and
    /// the default is injected, or the enricher returns
    /// [`EnrichErrorKind::Miss`] when there is none. Miss responses are
    /// cached for the response cache's TTL. An empty list treats no status
    /// as a miss.
    pub fn with_miss_status(mut self, statuses: Vec<u16>) -> Self {
        self.miss_cache = if statuses.is_empty() {
            None
        } else {
            Some(self.cache.empty_like())
        };
        self.miss_status = statuses;
        self
    }

    /// Replace the metrics hook this enricher reports cache events into.
    ///
    /// Pre-registers the three HTTP-cache counter label sets for this
    /// enricher's `id` so `rsigma_enrichment_http_cache_{hits,misses,
    /// expirations}_total{...}` are emitted on `/metrics` from the
    /// first scrape, even before the enricher has run.
    pub fn with_metrics(mut self, metrics: Arc<dyn MetricsHook>) -> Self {
        metrics.register_http_enricher_cache(&self.id);
        self.metrics = metrics;
        self
    }

    /// Read-only view of the response cache. Used by the metrics layer
    /// to expose cache hit/miss/expiration counters.
    pub fn cache(&self) -> &HttpResponseCache {
        &self.cache
    }
}

#[async_trait]
impl Enricher for HttpEnricher {
    fn kind(&self) -> EnricherKind {
        self.kind
    }
    fn id(&self) -> &str {
        &self.id
    }
    fn inject_field(&self) -> &str {
        &self.inject_field
    }
    fn timeout(&self) -> Duration {
        self.timeout
    }
    fn scope(&self) -> &Scope {
        &self.scope
    }
    fn on_error(&self) -> OnError {
        self.on_error
    }
    fn on_miss(&self) -> OnError {
        self.on_miss
    }

    fn request_key(&self, result: &EvaluationResult) -> Option<String> {
        let mut key = format!(
            "{} {}",
            self.method,
            render_enricher_template_url(&self.url, result)
        );
        if let Some(body) = &self.body {
            key.push('\n');
            key.push_str(&render_enricher_template_json(body, result));
        }
        for (name, value) in &self.headers {
            key.push('\n');
            key.push_str(name);
            key.push(':');
            key.push_str(&sanitize_header_value(render_enricher_template(
                value, result,
            )));
        }
        Some(key)
    }

    async fn cached(&self, result: &EvaluationResult) -> Option<Value> {
        if self.cache.is_disabled() {
            return None;
        }
        let (url, body, headers) = self.render(result);
        if oversize_problem(&url, &headers, body.as_deref()).is_some() {
            return None;
        }
        let cache_key = CacheKey::new(&self.method, &url, body.as_deref().map(str::as_bytes))
            .with_headers(&headers);
        if let Some(miss_cache) = &self.miss_cache
            && miss_cache.peek(&cache_key).is_some()
        {
            return None;
        }
        let cached = self.cache.peek(&cache_key)?;
        let extracted = self.maybe_extract(cached, result).await.ok()?;
        self.cache.record_hit(&cache_key);
        self.metrics.on_enrichment_http_cache_hit(&self.id);
        Some(self.or_default(extracted))
    }

    async fn enrich(&self, result: &mut EvaluationResult) -> Result<(), EnrichError> {
        let (url, body, headers) = self.render(result);
        if let Some(problem) = oversize_problem(&url, &headers, body.as_deref()) {
            return Err(EnrichError {
                enricher_id: self.id.clone(),
                kind: EnrichErrorKind::Rejected(problem),
            });
        }

        let cache_key = CacheKey::new(&self.method, &url, body.as_deref().map(str::as_bytes))
            .with_headers(&headers);
        if let Some(miss_cache) = &self.miss_cache {
            match miss_cache.lookup(&cache_key) {
                (CacheOutcome::Hit, Some(status)) => {
                    self.metrics.on_enrichment_http_cache_hit(&self.id);
                    let status = status.as_u64().and_then(|n| u16::try_from(n).ok());
                    return self.miss_status_outcome(result, status.unwrap_or_default());
                }
                (CacheOutcome::Expired, _) => {
                    self.metrics.on_enrichment_http_cache_expiration(&self.id);
                }
                _ => {}
            }
        }
        let (outcome, cached) = self.cache.lookup(&cache_key);
        match outcome {
            CacheOutcome::Hit => self.metrics.on_enrichment_http_cache_hit(&self.id),
            CacheOutcome::Miss => self.metrics.on_enrichment_http_cache_miss(&self.id),
            CacheOutcome::Expired => {
                self.metrics.on_enrichment_http_cache_expiration(&self.id);
                self.metrics.on_enrichment_http_cache_miss(&self.id);
            }
        }
        if let Some(cached_value) = cached {
            let extracted = self.maybe_extract(cached_value, result).await?;
            self.inject_result(result, extracted);
            return Ok(());
        }

        let mut header_map = HeaderMap::with_capacity(headers.len());
        for (name, rendered) in &headers {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| EnrichError {
                enricher_id: self.id.clone(),
                kind: EnrichErrorKind::Rejected(format!("invalid header name '{name}': {e}")),
            })?;
            let header_value = HeaderValue::from_str(rendered).map_err(|e| EnrichError {
                enricher_id: self.id.clone(),
                kind: EnrichErrorKind::Rejected(format!("invalid header value for '{name}': {e}")),
            })?;
            header_map.insert(header_name, header_value);
        }

        let method =
            reqwest::Method::from_bytes(self.method.as_bytes()).map_err(|e| EnrichError {
                enricher_id: self.id.clone(),
                kind: EnrichErrorKind::Rejected(format!("invalid method '{}': {e}", self.method)),
            })?;

        let mut req = self
            .client
            .inner()
            .request(method, &url)
            .headers(header_map);
        if let Some(b) = &body {
            req = req.body(b.clone());
        }
        let req = req.build().map_err(|e| EnrichError {
            enricher_id: self.id.clone(),
            kind: EnrichErrorKind::Rejected(crate::egress::request_error(&e)),
        })?;
        let resp = self.client.send(req).await.map_err(|e| EnrichError {
            enricher_id: self.id.clone(),
            kind: match &e {
                _ if e.is_timeout() => EnrichErrorKind::Timeout,
                SendError::Request(request) if !e.is_denied() && !request.is_builder() => {
                    EnrichErrorKind::Fetch(e.to_string())
                }
                _ => EnrichErrorKind::Rejected(e.to_string()),
            },
        })?;

        let status = resp.status();
        if self.miss_status.contains(&status.as_u16()) {
            if let Some(miss_cache) = &self.miss_cache {
                miss_cache.insert_sized(cache_key, Value::from(status.as_u16()), 0);
            }
            return self.miss_status_outcome(result, status.as_u16());
        }
        if !status.is_success() {
            let message = format!("HTTP {status}");
            return Err(EnrichError {
                enricher_id: self.id.clone(),
                kind: if upstream_status(status) {
                    EnrichErrorKind::Fetch(message)
                } else {
                    EnrichErrorKind::Rejected(message)
                },
            });
        }

        // Reject the response up-front if the upstream advertises a body
        // size beyond the cap; otherwise stream chunks and bail as soon
        // as the accumulated size crosses the cap.
        if let Some(content_length) = resp.content_length()
            && content_length as usize > self.max_response_bytes
        {
            return Err(EnrichError {
                enricher_id: self.id.clone(),
                kind: EnrichErrorKind::Rejected(format!(
                    "HTTP response Content-Length ({content_length} bytes) exceeds {} byte limit",
                    self.max_response_bytes,
                )),
            });
        }
        let bytes = read_body_capped(resp, self.max_response_bytes, &self.id).await?;
        let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| EnrichError {
            enricher_id: self.id.clone(),
            kind: EnrichErrorKind::Parse(format!("JSON: {e}")),
        })?;

        // Cache the parsed value before extract, since the extract may read
        // the result. The response size is what counts against the budget.
        self.cache
            .insert_sized(cache_key, parsed.clone(), bytes.len());

        let extracted = self.maybe_extract(parsed, result).await?;
        self.inject_result(result, extracted);
        Ok(())
    }
}

/// Why a rendered request is too large to send, if it is. An upstream may
/// fail such a request as a server or connection error, which would count
/// against the circuit breaker though the event chose its size.
fn oversize_problem(url: &str, headers: &[(String, String)], body: Option<&str>) -> Option<String> {
    if url.len() > MAX_RENDERED_URL_BYTES {
        return Some(format!(
            "rendered URL is {} bytes, over the {MAX_RENDERED_URL_BYTES} byte limit",
            url.len()
        ));
    }
    if let Some((name, value)) = headers
        .iter()
        .find(|(_, value)| value.len() > MAX_RENDERED_HEADER_VALUE_BYTES)
    {
        return Some(format!(
            "rendered header '{name}' is {} bytes, over the {MAX_RENDERED_HEADER_VALUE_BYTES} byte limit",
            value.len()
        ));
    }
    body.filter(|body| body.len() > MAX_RENDERED_BODY_BYTES)
        .map(|body| {
            format!(
                "rendered body is {} bytes, over the {MAX_RENDERED_BODY_BYTES} byte limit",
                body.len()
            )
        })
}

/// Whether a status says the upstream is unwell rather than that it refused
/// this request: a 5xx, 408 Request Timeout, or 429 Too Many Requests.
fn upstream_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

/// Read a `reqwest::Response` body in chunks, bailing as soon as the
/// accumulated byte count exceeds `max_bytes`. Mirrors the source-side
/// helper so the daemon's two HTTP surfaces enforce the same hard cap.
async fn read_body_capped(
    mut response: reqwest::Response,
    max_bytes: usize,
    enricher_id: &str,
) -> Result<Vec<u8>, EnrichError> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| EnrichError {
        enricher_id: enricher_id.to_string(),
        kind: EnrichErrorKind::Fetch(format!("body read: {}", crate::egress::request_error(&e))),
    })? {
        if buf.len() + chunk.len() > max_bytes {
            return Err(EnrichError {
                enricher_id: enricher_id.to_string(),
                kind: EnrichErrorKind::Rejected(format!(
                    "HTTP response body exceeds {max_bytes} byte limit"
                )),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

impl HttpEnricher {
    /// Handle a response whose status is listed in `miss_status`.
    fn miss_status_outcome(
        &self,
        result: &mut EvaluationResult,
        status: u16,
    ) -> Result<(), EnrichError> {
        match &self.default {
            Some(default) => {
                inject_enrichment(result, &self.inject_field, default.clone());
                Ok(())
            }
            None => Err(EnrichError {
                enricher_id: self.id.clone(),
                kind: EnrichErrorKind::Miss(format!("HTTP {status}")),
            }),
        }
    }

    /// The request's URL, body, and header values, rendered for `result`.
    fn render(&self, result: &EvaluationResult) -> (String, Option<String>, Vec<(String, String)>) {
        let url = render_enricher_template_url(&self.url, result);
        let body = self
            .body
            .as_ref()
            .map(|b| render_enricher_template_json(b, result));
        let headers = self
            .headers
            .iter()
            .map(|(name, value_template)| {
                (
                    name.clone(),
                    sanitize_header_value(render_enricher_template(value_template, result)),
                )
            })
            .collect();
        (url, body, headers)
    }

    /// `value`, or the configured default when `value` is `null`.
    fn or_default(&self, value: Value) -> Value {
        match (&self.default, value.is_null()) {
            (Some(default), true) => default.clone(),
            _ => value,
        }
    }

    /// Inject `value`, or the configured default when `value` is `null`.
    fn inject_result(&self, result: &mut EvaluationResult, value: Value) {
        inject_enrichment(result, &self.inject_field, self.or_default(value));
    }

    /// Apply the configured `extract` expression to `value`. Returns the
    /// raw value untouched when no extract is configured.
    async fn maybe_extract(
        &self,
        value: Value,
        result: &EvaluationResult,
    ) -> Result<Value, EnrichError> {
        match &self.extract {
            None => Ok(value),
            Some(extract) => extract.apply(&self.id, value, result, self.timeout).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rsigma_eval::{DetectionBody, ResultBody, RuleHeader};

    use super::*;
    use crate::egress::EgressPolicy;

    #[test]
    fn only_server_errors_timeouts_and_rate_limits_are_upstream_statuses() {
        for code in [500, 502, 503, 504, 408, 429] {
            assert!(upstream_status(
                reqwest::StatusCode::from_u16(code).unwrap()
            ));
        }
        for code in [301, 400, 401, 403, 404, 410, 422] {
            assert!(!upstream_status(
                reqwest::StatusCode::from_u16(code).unwrap()
            ));
        }
    }

    fn result_for(user: &str) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "r".into(),
                rule_id: None,
                tenant_id: None,
                level: None,
                tags: vec![],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec![],
                matched_fields: vec![],
                event: Some(serde_json::json!({ "User": user })),
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    fn enricher_for(
        url: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
        client: HttpEnricherClient,
    ) -> HttpEnricher {
        HttpEnricher::new(
            "owner".into(),
            EnricherKind::Detection,
            "owner".into(),
            "POST".into(),
            url,
            headers,
            body,
            Duration::from_secs(5),
            OnError::Skip,
            Scope::default(),
            None,
            client,
            HttpResponseCache::new(Duration::ZERO),
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversize_rendered_requests_are_rejected_before_sending() {
        let server = wiremock::MockServer::start().await;
        let user = "${detection.event.User}".to_string();
        let cases = [
            (
                format!("{}/x?u={user}", server.uri()),
                Vec::new(),
                None,
                "a".repeat(8 * 1024),
            ),
            (
                server.uri(),
                vec![("X-User".to_string(), user.clone())],
                None,
                "a".repeat(8 * 1024 + 1),
            ),
            (
                server.uri(),
                Vec::new(),
                Some(format!("{{\"u\": \"{user}\"}}")),
                "a".repeat(1024 * 1024),
            ),
        ];
        for (url, headers, body, value) in cases {
            let enricher = enricher_for(url, headers, body, build_default_http_client().unwrap());
            let err = enricher.enrich(&mut result_for(&value)).await.unwrap_err();
            assert!(
                matches!(&err.kind, EnrichErrorKind::Rejected(m) if m.contains("byte limit")),
                "{err}"
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_the_client_cannot_make_is_rejected_not_a_fetch_failure() {
        let client = HttpEnricherClient::from_reqwest(Arc::new(reqwest::Client::new()));
        let enricher = enricher_for("ftp://example.com/x".into(), Vec::new(), None, client);
        let err = enricher.enrich(&mut result_for("u")).await.unwrap_err();
        assert!(matches!(&err.kind, EnrichErrorKind::Rejected(_)), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_destination_the_policy_denies_is_rejected_not_a_fetch_failure() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = HttpEnricherClient::with_egress(
            EgressClient::build(EgressPolicy::strict(), &ProxyRoutes::direct(), |b| b).unwrap(),
        );
        for url in [
            format!("http://127.0.0.1:{port}/x"),
            format!("http://localhost:{port}/x"),
        ] {
            let enricher = HttpEnricher::new(
                "owner".into(),
                EnricherKind::Detection,
                "owner".into(),
                "GET".into(),
                url.clone(),
                Vec::new(),
                None,
                Duration::from_secs(5),
                OnError::Skip,
                Scope::default(),
                None,
                client.clone(),
                HttpResponseCache::new(Duration::ZERO),
            );
            let mut result = EvaluationResult {
                header: RuleHeader {
                    rule_title: "r".into(),
                    rule_id: None,
                    tenant_id: None,
                    level: None,
                    tags: vec![],
                    custom_attributes: Arc::new(HashMap::new()),
                    enrichments: None,
                    ruleset: None,
                },
                body: ResultBody::Detection(DetectionBody {
                    matched_selections: vec![],
                    matched_fields: vec![],
                    event: None,
                    evaluation: None,
                }),
                enrichment_status: Default::default(),
                identity_digest: None,
            };
            let err = enricher.enrich(&mut result).await.unwrap_err();
            assert!(
                matches!(&err.kind, EnrichErrorKind::Rejected(m) if m.contains("loopback")),
                "{url}: {err}"
            );
        }
    }
}
