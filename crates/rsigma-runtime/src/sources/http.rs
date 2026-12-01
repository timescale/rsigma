//! HTTP source resolver: fetches data from HTTP endpoints.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rsigma_eval::pipeline::sources::{DataFormat, ExtractExpr};

use super::extract::apply_extract;
use super::file::{ParseLimits, parse_data_with};
use super::{
    DEFAULT_SOURCE_TIMEOUT, MAX_SOURCE_RESPONSE_BYTES, ResolvedValue, SourceError, SourceErrorKind,
};
use crate::egress::{EgressClient, ProxyRoutes, SendError, default_egress_policy, send_checked};

/// Process-wide shared HTTP client for source fetches. Built lazily on first
/// use and reused for every subsequent call so refresh storms (e.g. a
/// dynamic-source pipeline pulling several feeds every 30 seconds) amortize
/// TLS handshakes, connection pooling, and DNS resolution. Per-call timeouts
/// are applied via [`reqwest::RequestBuilder::timeout`] so a shared client is
/// safe even when callers want different timeouts.
static DEFAULT_HTTP_SOURCE_CLIENT: OnceLock<SourceClient> = OnceLock::new();

/// The shared source clients, and the direct one handed out by
/// [`shared_http_source_client`].
struct SourceClient {
    client: Arc<reqwest::Client>,
    egress: EgressClient,
}

/// Return the process-wide HTTP client used by source resolution.
///
/// The first call constructs the client; subsequent calls return the same
/// `Arc<reqwest::Client>`. The client connects straight to its destination,
/// enforces the [`default_egress_policy`] on every resolved hostname, and
/// follows no redirects. [`resolve_http`] sends through the proxy the
/// environment names for a URL, when there is one, and checks each request's
/// destination, and each redirect hop's, before sending, so a Sigma rule that
/// points the daemon at a cloud metadata endpoint, by hostname or by IP
/// literal, cannot exfiltrate IAM credentials.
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
    let egress = EgressClient::build(default_egress_policy(), &ProxyRoutes::from_env(), |b| b)
        .map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("failed to build HTTP client: {e}")),
        })?;
    // Other threads may have raced us; whichever insert wins is fine.
    Ok(DEFAULT_HTTP_SOURCE_CLIENT.get_or_init(|| SourceClient {
        client: Arc::new(egress.direct().clone()),
        egress,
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
        move |text, deadline| {
            parse_data_with(
                text,
                format,
                &ParseLimits::new(MAX_SOURCE_RESPONSE_BYTES, deadline),
            )
        },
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
    let SourceClient { client, egress } = shared_source_client()?;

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
    let response = send_checked(egress, request)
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

    let parsed = super::run_blocking(timeout, move |deadline| parse(&body, deadline)).await?;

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

    /// Serve `body` and resolve it through [`DefaultSourceResolver`](super::super::DefaultSourceResolver)
    /// as an HTTP source read under a 1 MiB cap.
    async fn resolve_served(
        body: String,
        format: DataFormat,
    ) -> Result<ResolvedValue, SourceError> {
        use super::super::SourceResolver;
        use rsigma_eval::pipeline::sources::{
            DynamicSource, ErrorPolicy, RefreshPolicy, SourceType,
        };
        let server = MockServer::start().await;
        Mock::given(method_matcher("GET"))
            .and(path("/feed"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let source = DynamicSource {
            id: "feed".into(),
            source_type: SourceType::Http {
                url: format!("{}/feed", server.uri()),
                method: None,
                headers: HashMap::new(),
                body: None,
                format,
                extract: None,
                stix: None,
                max_body_size: Some(1024 * 1024),
            },
            refresh: RefreshPolicy::OnDemand,
            timeout: Some(Duration::from_secs(30)),
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        };
        super::super::DefaultSourceResolver::new()
            .resolve(&source)
            .await
    }

    #[tokio::test]
    async fn long_headers_many_rows_rejected() {
        use super::super::test_payloads::{WIDE_CSV_ROWS, is_csv_output_limit, wide_csv};
        let err = resolve_served(wide_csv(WIDE_CSV_ROWS), DataFormat::Csv)
            .await
            .expect_err("the rows repeat more names than the cap allows");
        assert!(is_csv_output_limit(&err), "{err}");
        assert!(err.to_string().contains("4194304 bytes"), "{err}");
    }

    #[tokio::test]
    async fn yaml_alias_bomb_rejected() {
        use super::super::test_payloads::{is_yaml_node_limit, yaml_alias_bomb};
        let err = resolve_served(yaml_alias_bomb(), DataFormat::Yaml)
            .await
            .expect_err("the aliases expand past the value limit");
        assert!(is_yaml_node_limit(&err), "{err}");
    }

    #[tokio::test]
    async fn timed_parse_stops() {
        use super::super::parse_probe::with_no_parse_time;
        use super::super::test_payloads::wide_csv;
        let (result, finished) =
            with_no_parse_time(resolve_served(wide_csv(10), DataFormat::Csv)).await;
        let err = result.expect_err("no time to parse");
        assert!(matches!(err.kind, SourceErrorKind::Timeout), "{err}");
        assert!(finished, "the parse returned before the resolve did");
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
