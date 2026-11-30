//! HTTP source resolver: fetches data from HTTP endpoints.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rsigma_eval::pipeline::sources::{DataFormat, ExtractExpr};

use super::extract::apply_extract;
use super::file::parse_data;
use super::{
    DEFAULT_SOURCE_TIMEOUT, MAX_SOURCE_RESPONSE_BYTES, ResolvedValue, SourceError, SourceErrorKind,
};
use crate::egress::{
    EgressPolicy, ProxyRoutes, SendError, default_egress_policy, egress_client_builder,
    send_checked,
};

/// Process-wide shared HTTP client for source fetches. Built lazily on first
/// use and reused for every subsequent call so refresh storms (e.g. a
/// dynamic-source pipeline pulling several feeds every 30 seconds) amortize
/// TLS handshakes, connection pooling, and DNS resolution. Per-call timeouts
/// are applied via [`reqwest::RequestBuilder::timeout`] so a shared client is
/// safe even when callers want different timeouts.
static DEFAULT_HTTP_SOURCE_CLIENT: OnceLock<SourceClient> = OnceLock::new();

/// The shared source client and the egress policy it was built with, so the
/// per-request URL check uses the same policy as the client's resolver.
struct SourceClient {
    client: Arc<reqwest::Client>,
    policy: EgressPolicy,
    routes: ProxyRoutes,
}

/// Return the process-wide HTTP client used by source resolution.
///
/// The first call constructs the client; subsequent calls return the same
/// `Arc<reqwest::Client>`. The client enforces the [`default_egress_policy`]
/// on resolved hostnames, routes requests through the proxies the environment
/// names, and follows no redirects; [`resolve_http`] checks each request's
/// destination, and each redirect hop's, before sending, so a Sigma rule that points the
/// daemon at a cloud metadata endpoint, by hostname or by IP literal, cannot
/// exfiltrate IAM credentials.
///
/// Errors building the client are surfaced as `SourceError` rather than
/// panicking so callers can fail-soft on broken TLS setups instead of
/// crashing the daemon.
pub fn shared_http_source_client() -> Result<Arc<reqwest::Client>, SourceError> {
    shared_source_client().map(|c| c.client.clone())
}

fn shared_source_client() -> Result<&'static SourceClient, SourceError> {
    if let Some(client) = DEFAULT_HTTP_SOURCE_CLIENT.get() {
        return Ok(client);
    }
    let policy = default_egress_policy();
    let routes = ProxyRoutes::from_env();
    let built = egress_client_builder(policy, &routes)
        .build()
        .map(Arc::new)
        .map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("failed to build HTTP client: {e}")),
        })?;
    // Other threads may have raced us; whichever insert wins is fine.
    Ok(DEFAULT_HTTP_SOURCE_CLIENT.get_or_init(|| SourceClient {
        client: built,
        policy,
        routes,
    }))
}

/// Resolve an HTTP source by fetching the URL and parsing the response.
pub async fn resolve_http(
    url: &str,
    method: Option<&str>,
    headers: &HashMap<String, String>,
    body: Option<&str>,
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
    timeout: Option<Duration>,
) -> Result<ResolvedValue, SourceError> {
    resolve_http_with_limit(
        url,
        method,
        headers,
        body,
        extract_expr,
        timeout,
        MAX_SOURCE_RESPONSE_BYTES,
        move |text, _| parse_data(text, format),
    )
    .await
}

/// Same as [`resolve_http`] but with a configurable response body size limit
/// and parser.
///
/// `timeout` bounds the request, and then, from when parsing starts, the
/// parse. `parse` gets the instant it should stop by.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_http_with_limit<F>(
    url: &str,
    method: Option<&str>,
    headers: &HashMap<String, String>,
    body: Option<&str>,
    extract_expr: Option<&ExtractExpr>,
    timeout: Option<Duration>,
    max_bytes: usize,
    parse: F,
) -> Result<ResolvedValue, SourceError>
where
    F: FnOnce(&str, Option<Instant>) -> Result<serde_json::Value, SourceError> + Send + 'static,
{
    let timeout = timeout.unwrap_or(DEFAULT_SOURCE_TIMEOUT);
    let SourceClient {
        client,
        policy,
        routes,
    } = shared_source_client()?;

    // A request carrying a body defaults to POST when no method is given; a
    // bodyless request defaults to GET. An explicit method always wins.
    let method_str = method.unwrap_or(if body.is_some() { "POST" } else { "GET" });
    let reqwest_method = method_str
        .parse::<reqwest::Method>()
        .map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("invalid HTTP method '{method_str}': {e}")),
        })?;

    let mut request = client.request(reqwest_method, url).timeout(timeout);

    for (key, value) in headers {
        let expanded_value = expand_env_vars(value);
        request = request.header(key.as_str(), expanded_value);
    }

    if let Some(body) = body {
        request = request.body(expand_env_vars(body));
    }

    let request = request.build().map_err(|e| SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::Fetch(format!(
            "invalid HTTP request: {}",
            crate::egress::request_error(&e)
        )),
    })?;
    let response = send_checked(client, request, *policy, routes)
        .await
        .map_err(|e: SendError| SourceError {
            source_id: String::new(),
            kind: if e.is_timeout() {
                SourceErrorKind::Timeout
            } else {
                SourceErrorKind::Fetch(format!("HTTP request failed: {e}"))
            },
        })?;

    let status = response.status();
    if !status.is_success() {
        let body = read_body_capped(response, max_bytes)
            .await
            .unwrap_or_default();
        return Err(SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("HTTP {status}: {}", body.trim())),
        });
    }

    if let Some(content_length) = response.content_length()
        && content_length as usize > max_bytes
    {
        return Err(SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::ResourceLimit(format!(
                "HTTP response Content-Length ({content_length} bytes) exceeds {max_bytes} byte limit"
            )),
        });
    }

    let body = read_body_capped(response, max_bytes).await?;

    let deadline = super::parse_deadline(timeout);
    let parsed = super::run_blocking(timeout, move || parse(&body, deadline)).await?;

    let data = if let Some(expr) = extract_expr {
        apply_extract(&parsed, expr)?
    } else {
        parsed
    };

    Ok(ResolvedValue {
        data,
        resolved_at: Instant::now(),
        from_cache: false,
    })
}

/// Read a response body in chunks, enforcing a maximum byte cap.
async fn read_body_capped(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<String, SourceError> {
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::Fetch(format!(
            "failed to read response chunk: {}",
            crate::egress::request_error(&e)
        )),
    })? {
        if buf.len() + chunk.len() > max_bytes {
            return Err(SourceError {
                source_id: String::new(),
                kind: SourceErrorKind::ResourceLimit(format!(
                    "HTTP response body exceeds {max_bytes} byte limit"
                )),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|e| SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::Parse(format!("response body is not valid UTF-8: {e}")),
    })
}

/// Expand `${ENV_VAR}` references in a string with environment variable values.
fn expand_env_vars(s: &str) -> String {
    let re = regex::Regex::new(r"\$\{([A-Z_][A-Z0-9_]*)\}").unwrap();
    re.replace_all(s, |caps: &regex::Captures| {
        let var_name = caps.get(1).unwrap().as_str();
        std::env::var(var_name).unwrap_or_default()
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_string, method as method_matcher, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn shared_http_source_client_is_arc_stable() {
        // Two calls return the same underlying Arc so source refresh
        // storms reuse the same connection pool.
        let a = shared_http_source_client().expect("first build");
        let b = shared_http_source_client().expect("second call");
        assert!(
            Arc::ptr_eq(&a, &b),
            "shared HTTP source client must be process-wide stable"
        );
    }

    #[tokio::test]
    async fn body_is_sent_and_method_defaults_to_post() {
        let server = MockServer::start().await;
        // The mock only answers a POST carrying the exact body, so a passing
        // request proves both the body was sent and the unset method defaulted
        // to POST.
        Mock::given(method_matcher("POST"))
            .and(path("/query"))
            .and(body_string(r#"{"query":"listCase"}"#))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"cases":3}"#))
            .expect(1)
            .mount(&server)
            .await;

        let result = resolve_http(
            &format!("{}/query", server.uri()),
            None,
            &HashMap::new(),
            Some(r#"{"query":"listCase"}"#),
            DataFormat::Json,
            None,
            None,
        )
        .await
        .expect("request should succeed");

        assert_eq!(result.data, serde_json::json!({"cases": 3}));
    }

    #[tokio::test]
    async fn body_expands_env_vars() {
        // SAFETY: a uniquely named variable avoids racing other tests' env use.
        unsafe { std::env::set_var("RSIGMA_TEST_HTTP_BODY_TOKEN", "s3cret") };

        let server = MockServer::start().await;
        Mock::given(method_matcher("POST"))
            .and(path("/query"))
            .and(body_string(r#"{"token":"s3cret"}"#))
            .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
            .expect(1)
            .mount(&server)
            .await;

        let result = resolve_http(
            &format!("{}/query", server.uri()),
            None,
            &HashMap::new(),
            Some(r#"{"token":"${RSIGMA_TEST_HTTP_BODY_TOKEN}"}"#),
            DataFormat::Json,
            None,
            None,
        )
        .await
        .expect("request should succeed");

        assert_eq!(result.data, serde_json::json!([]));
    }

    #[tokio::test]
    async fn bodyless_request_defaults_to_get() {
        let server = MockServer::start().await;
        Mock::given(method_matcher("GET"))
            .and(path("/feed"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"ok":true}"#))
            .expect(1)
            .mount(&server)
            .await;

        let result = resolve_http(
            &format!("{}/feed", server.uri()),
            None,
            &HashMap::new(),
            None,
            DataFormat::Json,
            None,
            None,
        )
        .await
        .expect("request should succeed");

        assert_eq!(result.data, serde_json::json!({"ok": true}));
    }
}
