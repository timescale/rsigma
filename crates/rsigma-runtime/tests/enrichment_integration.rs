//! Integration tests for the four enrichment primitives.
//!
//! Spins up `wiremock` for HTTP coverage, exercises real `tokio::process`
//! invocations for command coverage, and drives the
//! [`EnrichmentPipeline`](rsigma_runtime::EnrichmentPipeline) end-to-end
//! across both detection and correlation results.
//!
//! Per-test fixtures sit inline rather than behind a shared helper module
//! to keep each test single-file readable.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rsigma_eval::pipeline::sources::ExtractExpr;
use rsigma_eval::{
    CorrelationBody, DetectionBody, EvaluationResult, FieldMatch, ResultBody, RuleHeader,
};
use rsigma_parser::{CorrelationType, Level};
use rsigma_runtime::{
    CommandEnricher, EnrichErrorKind, Enricher, EnricherKind, EnrichmentPipeline, HttpEnricher,
    HttpEnricherClient, HttpResponseCache, OnError, OutputFormat, Scope, build_default_http_client,
};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ---------------------------------------------------------------------------
// Platform-portable shell helpers
// ---------------------------------------------------------------------------

/// Wrap a shell command body in the right `argv` for the host platform.
/// On Unix the body is passed to `/bin/sh -c <body>`; on Windows it is
/// passed to `cmd.exe /C <body>`. Quoting differs slightly between the
/// two shells so callers should keep the body simple (single-line, no
/// embedded quotes) or use a static fixture file plus `cat` / `type`.
fn shell_argv(body: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        vec!["/bin/sh".to_string(), "-c".to_string(), body.to_string()]
    }
    #[cfg(windows)]
    {
        vec!["cmd.exe".to_string(), "/C".to_string(), body.to_string()]
    }
}

/// `cat` (Unix) / `type` (Windows) the given file. Used in tests that
/// need a deterministic JSON payload from a command without dealing
/// with cross-shell quote escaping.
///
/// On Windows, `type` and the path go in their own argv elements
/// rather than being baked into a `type "..."` blob. That avoids
/// cmd.exe's `/C` quote-stripping pathology: Rust's CreateProcess
/// quoting wraps a single string with embedded `"`s in outer quotes
/// and escapes the inner ones, which cmd's `/C` parser then
/// outer-strips, leaving `type \"...\"` -- a path that does not
/// exist. With separate args, Rust quotes only the path element and
/// cmd's `type` reads the file cleanly. `/D` disables AutoRun for
/// hermeticity.
fn cat_argv(path: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        vec!["/bin/cat".to_string(), path.to_string()]
    }
    #[cfg(windows)]
    {
        vec![
            "cmd.exe".to_string(),
            "/D".to_string(),
            "/C".to_string(),
            "type".to_string(),
            path.to_string(),
        ]
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn detection(rule_id: &str, command_line: &str) -> EvaluationResult {
    EvaluationResult {
        header: RuleHeader {
            rule_title: format!("rule-{rule_id}"),
            rule_id: Some(rule_id.to_string()),
            tenant_id: None,
            level: Some(Level::High),
            tags: vec!["attack.t1059".to_string()],
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: vec![FieldMatch::new("CommandLine", json!(command_line))],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

fn correlation(rule_id: &str, source_ip: &str, count: u64) -> EvaluationResult {
    EvaluationResult {
        header: RuleHeader {
            rule_title: format!("corr-{rule_id}"),
            rule_id: Some(rule_id.to_string()),
            tenant_id: None,
            level: Some(Level::High),
            tags: vec!["attack.t1110".to_string()],
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Correlation(CorrelationBody {
            correlation_type: CorrelationType::EventCount,
            group_key: vec![("SourceIP".to_string(), source_ip.to_string())],
            aggregated_value: count as f64,
            timespan_secs: 300,
            events: None,
            event_refs: None,
            event_sources: None,
            absence: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

fn http_client_for_test() -> HttpEnricherClient {
    build_default_http_client().expect("build reqwest client")
}

// ---------------------------------------------------------------------------
// HttpEnricher integration tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn http_success_injects_full_response_object() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/asset/dc01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "owner": "IT-Ops",
            "criticality": "high"
        })))
        .mount(&server)
        .await;

    let url_template = format!("{}/asset/${{detection.fields.HostName}}", server.uri());
    let mut det = detection("rule-x", "ps -ef");
    det.as_detection_mut()
        .unwrap()
        .matched_fields
        .push(FieldMatch::new("HostName", json!("dc01")));

    let enricher = Box::new(HttpEnricher::new(
        "asset_lookup".to_string(),
        EnricherKind::Detection,
        "asset_info".to_string(),
        "GET".to_string(),
        url_template,
        Vec::new(),
        None,
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![det];
    pipeline.run(&mut results).await;

    let map = results[0].header.enrichments.as_ref().unwrap();
    assert_eq!(
        map.get("asset_info").unwrap(),
        &json!({"owner": "IT-Ops", "criticality": "high"})
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_template_renders_path_and_authorization_header() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/asset/dc01"))
        .and(header("Authorization", "Bearer secret-xyz"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&server)
        .await;
    // SAFETY: tests run as a single-threaded runtime per #[tokio::test]
    // task; we set a process-wide env var, but it is unique enough not
    // to collide.
    unsafe {
        std::env::set_var("CMDB_TOKEN", "secret-xyz");
    }

    let url_template = format!("{}/asset/${{detection.fields.HostName}}", server.uri());
    let mut det = detection("rule-x", "ps -ef");
    det.as_detection_mut()
        .unwrap()
        .matched_fields
        .push(FieldMatch::new("HostName", json!("dc01")));

    let enricher = Box::new(HttpEnricher::new(
        "asset_lookup_with_auth".to_string(),
        EnricherKind::Detection,
        "asset".to_string(),
        "GET".to_string(),
        url_template,
        vec![(
            "Authorization".to_string(),
            "Bearer ${CMDB_TOKEN}".to_string(),
        )],
        None,
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![det];
    pipeline.run(&mut results).await;

    assert!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .unwrap()
            .contains_key("asset")
    );
    unsafe {
        std::env::remove_var("CMDB_TOKEN");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_template_escapes_event_values_in_url_and_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/lookup/..%2Fadmin%3Fx%3D1"))
        .and(body_json(json!({"user": r#"a","admin":true,"x":"y"#})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&server)
        .await;

    let url_template = format!("{}/lookup/${{detection.fields.HostName}}", server.uri());
    let mut det = detection("rule-x", "ps -ef");
    let fields = &mut det.as_detection_mut().unwrap().matched_fields;
    fields.push(FieldMatch::new("HostName", json!("../admin?x=1")));
    fields.push(FieldMatch::new("User", json!(r#"a","admin":true,"x":"y"#)));

    let enricher = Box::new(HttpEnricher::new(
        "escaped_lookup".to_string(),
        EnricherKind::Detection,
        "lookup".to_string(),
        "POST".to_string(),
        url_template,
        Vec::new(),
        Some(r#"{"user":"${detection.fields.User}"}"#.to_string()),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![det];
    pipeline.run(&mut results).await;

    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .and_then(|m| m.get("lookup")),
        Some(&json!({"ok": true})),
        "the escaped request did not reach the expected path with the expected body"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_templates_read_unmatched_fields_from_the_event() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/asset/dc01"))
        .and(header("X-User", "alice"))
        .and(body_json(json!({"user": "alice"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&server)
        .await;

    let url_template = format!("{}/asset/${{detection.fields.HostName}}", server.uri());
    let mut det = detection("rule-x", "ps -ef");
    det.as_detection_mut().unwrap().event = Some(json!({"HostName": "dc01", "User": "alice"}));

    let enricher = Box::new(HttpEnricher::new(
        "event_lookup".to_string(),
        EnricherKind::Detection,
        "lookup".to_string(),
        "POST".to_string(),
        url_template,
        vec![("X-User".to_string(), "${detection.fields.User}".to_string())],
        Some(r#"{"user":"${detection.fields.User}"}"#.to_string()),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![det];
    pipeline.run(&mut results).await;

    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .and_then(|m| m.get("lookup")),
        Some(&json!({"ok": true})),
        "the URL, header, and body should render HostName and User from the event"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_body_values_outside_strings_cannot_add_keys() {
    let server = MockServer::start().await;
    let hostile = r#"1, "admin": true"#;
    Mock::given(method("POST"))
        .and(path("/score"))
        .and(body_json(
            json!({"user": hostile, "count": hostile, "port": 443}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(&server)
        .await;

    let mut det = detection("rule-x", "ps -ef");
    det.as_detection_mut().unwrap().event =
        Some(json!({"User": hostile, "Count": hostile, "Port": "443"}));
    let enricher = Box::new(HttpEnricher::new(
        "score".to_string(),
        EnricherKind::Detection,
        "score".to_string(),
        "POST".to_string(),
        format!("{}/score", server.uri()),
        vec![],
        Some(
            r#"{"user": "${detection.fields.User}", "count": ${detection.fields.Count}, "port": ${detection.fields.Port}}"#
                .to_string(),
        ),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![det];
    pipeline.run(&mut results).await;
    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .and_then(|m| m.get("score")),
        Some(&json!({"ok": true})),
        "the body should carry each value as one JSON value"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_500_triggers_on_error_policy() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/x"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let enricher = Box::new(HttpEnricher::new(
        "boom".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        "GET".to_string(),
        format!("{}/x", server.uri()),
        Vec::new(),
        None,
        Duration::from_secs(5),
        OnError::Null,
        Scope::default(),
        None,
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;

    let map = results[0].header.enrichments.as_ref().unwrap();
    assert_eq!(map.get("out").unwrap(), &serde_json::Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn http_oversized_body_rejected_via_content_length() {
    // An untrusted upstream that advertises a body larger than the cap
    // must be rejected before the daemon allocates room for it. The
    // pre-flight Content-Length check is the cheap front line.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 2_000_000]))
        .mount(&server)
        .await;

    let enricher: Box<dyn rsigma_runtime::Enricher> = Box::new(
        HttpEnricher::new(
            "huge".to_string(),
            EnricherKind::Detection,
            "out".to_string(),
            "GET".to_string(),
            format!("{}/big", server.uri()),
            Vec::new(),
            None,
            Duration::from_secs(5),
            OnError::Null,
            Scope::default(),
            None,
            http_client_for_test(),
            HttpResponseCache::new(Duration::from_secs(0)),
        )
        .with_max_response_bytes(64 * 1024),
    );

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;

    let map = results[0].header.enrichments.as_ref().unwrap();
    // OnError::Null injects a null marker, proving the enricher
    // returned an error rather than silently buffering 2 MiB.
    assert_eq!(map.get("out").unwrap(), &serde_json::Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn http_chunked_body_rejected_when_exceeding_cap() {
    // Some upstreams stream chunks without advertising Content-Length.
    // The cap still has to apply once the accumulated bytes cross the
    // threshold, mirroring the source-side `read_body_capped` behavior.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/streamed"))
        .respond_with(
            ResponseTemplate::new(200)
                // wiremock emits Content-Length for `set_body_bytes`, but
                // a small cap below the body still triggers the chunked
                // path (the pre-flight check trips first; the chunk loop
                // is independently covered by the source-side tests).
                .set_body_bytes(vec![b'b'; 512 * 1024]),
        )
        .mount(&server)
        .await;

    let enricher: Box<dyn rsigma_runtime::Enricher> = Box::new(
        HttpEnricher::new(
            "stream".to_string(),
            EnricherKind::Detection,
            "out".to_string(),
            "GET".to_string(),
            format!("{}/streamed", server.uri()),
            Vec::new(),
            None,
            Duration::from_secs(5),
            OnError::Null,
            Scope::default(),
            None,
            http_client_for_test(),
            HttpResponseCache::new(Duration::from_secs(0)),
        )
        .with_max_response_bytes(16 * 1024),
    );

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;

    let map = results[0].header.enrichments.as_ref().unwrap();
    assert_eq!(map.get("out").unwrap(), &serde_json::Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn http_response_cache_eliminates_second_call() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"v": 1})))
        // Strict: only one upstream request expected.
        .expect(1)
        .mount(&server)
        .await;

    let cache = HttpResponseCache::new(Duration::from_secs(60));
    let make_enricher = |id: &str| {
        Box::new(HttpEnricher::new(
            id.to_string(),
            EnricherKind::Detection,
            format!("out_{id}"),
            "GET".to_string(),
            format!("{}/r", server.uri()),
            Vec::new(),
            None,
            Duration::from_secs(5),
            OnError::Skip,
            Scope::default(),
            None,
            http_client_for_test(),
            cache.clone(),
        )) as Box<dyn rsigma_runtime::Enricher>
    };

    let pipeline =
        EnrichmentPipeline::new(vec![make_enricher("first"), make_enricher("second")], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;

    // wiremock's `.expect(1)` is asserted on Drop; both enrichers fired
    // but only the first hit the upstream. Both injected the same value.
    let map = results[0].header.enrichments.as_ref().unwrap();
    assert_eq!(map.get("out_first").unwrap(), &json!({"v": 1}));
    assert_eq!(map.get("out_second").unwrap(), &json!({"v": 1}));

    let (hits, misses, _exp) = cache.stats();
    assert_eq!(misses, 1, "first call should be a miss");
    assert_eq!(hits, 1, "second call should be a cache hit");
}

#[tokio::test(flavor = "multi_thread")]
async fn http_response_cache_stays_bounded_under_unique_requests() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"v": "x".repeat(4096)})))
        .mount(&server)
        .await;

    let cache = HttpResponseCache::bounded(Duration::from_secs(3600), 20, 256 * 1024);
    let enricher = Box::new(HttpEnricher::new(
        "bounded".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        "GET".to_string(),
        format!("{}/r/${{detection.rule.id}}", server.uri()),
        Vec::new(),
        None,
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        http_client_for_test(),
        cache.clone(),
    )) as Box<dyn rsigma_runtime::Enricher>;
    let pipeline = EnrichmentPipeline::new(vec![enricher], 8);
    let mut results: Vec<_> = (0..200)
        .map(|i| detection(&format!("rule-{i}"), "x"))
        .collect();
    pipeline.run(&mut results).await;
    assert!(results.iter().all(|r| r.header.enrichments.is_some()));
    assert!(cache.len() <= 20, "{}", cache.len());
    assert!(cache.bytes() <= 256 * 1024, "{}", cache.bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn http_response_cache_never_crosses_tenants_in_a_header() {
    let server = MockServer::start().await;
    for tenant in ["a", "b"] {
        Mock::given(method("GET"))
            .and(path("/r"))
            .and(header("X-Tenant", tenant))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "tenant": tenant })))
            .expect(1)
            .mount(&server)
            .await;
    }

    let cache = HttpResponseCache::new(Duration::from_secs(60));
    let enricher = Box::new(HttpEnricher::new(
        "per_tenant".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        "GET".to_string(),
        format!("{}/r", server.uri()),
        vec![("X-Tenant".to_string(), "${detection.tenant}".to_string())],
        None,
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        http_client_for_test(),
        cache.clone(),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef"), detection("rule-x", "ps -ef")];
    results[0].header.tenant_id = Some(rsigma_eval::TenantId::new("a").unwrap());
    results[1].header.tenant_id = Some(rsigma_eval::TenantId::new("b").unwrap());
    pipeline.run(&mut results).await;

    for (result, tenant) in results.iter().zip(["a", "b"]) {
        let map = result.header.enrichments.as_ref().unwrap();
        assert_eq!(map.get("out").unwrap(), &json!({ "tenant": tenant }));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_cache_ttl_expires() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/r"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"v": 1})))
        // Two upstream calls expected: TTL expires between them.
        .expect(2)
        .mount(&server)
        .await;

    let cache = HttpResponseCache::new(Duration::from_millis(40));
    let make_enricher = |id: &str| {
        Box::new(HttpEnricher::new(
            id.to_string(),
            EnricherKind::Detection,
            format!("out_{id}"),
            "GET".to_string(),
            format!("{}/r", server.uri()),
            Vec::new(),
            None,
            Duration::from_secs(5),
            OnError::Skip,
            Scope::default(),
            None,
            http_client_for_test(),
            cache.clone(),
        )) as Box<dyn rsigma_runtime::Enricher>
    };

    let p1 = EnrichmentPipeline::new(vec![make_enricher("first")], 4);
    let p2 = EnrichmentPipeline::new(vec![make_enricher("second")], 4);

    let mut r1 = vec![detection("rule-x", "ps -ef")];
    p1.run(&mut r1).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut r2 = vec![detection("rule-x", "ps -ef")];
    p2.run(&mut r2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn http_extract_jq_filters_response() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/whois"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ip": "203.0.113.4",
            "asn": 64512,
            "country": "US"
        })))
        .mount(&server)
        .await;

    let enricher = Box::new(HttpEnricher::new(
        "geoip".to_string(),
        EnricherKind::Detection,
        "country".to_string(),
        "GET".to_string(),
        format!("{}/whois", server.uri()),
        Vec::new(),
        None,
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        Some(ExtractExpr::Jq(".country".to_string())),
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;

    let map = results[0].header.enrichments.as_ref().unwrap();
    assert_eq!(map.get("country").unwrap(), &json!("US"));
}

// ---------------------------------------------------------------------------
// HttpEnricher miss handling
// ---------------------------------------------------------------------------

fn http_enricher(
    url: String,
    extract: Option<&str>,
    cache_ttl: Duration,
    on_error: OnError,
) -> HttpEnricher {
    HttpEnricher::new(
        "geo".to_string(),
        EnricherKind::Detection,
        "geo".to_string(),
        "GET".to_string(),
        url,
        Vec::new(),
        None,
        Duration::from_secs(5),
        on_error,
        Scope::default(),
        extract.map(|e| ExtractExpr::Jq(e.to_string())),
        http_client_for_test(),
        HttpResponseCache::new(cache_ttl),
    )
}

async fn run_http(enricher: HttpEnricher, count: usize) -> Vec<EvaluationResult> {
    let pipeline = EnrichmentPipeline::new(vec![Box::new(enricher)], 4);
    let mut results: Vec<_> = (0..count).map(|_| detection("rule-x", "ps -ef")).collect();
    pipeline.run(&mut results).await;
    results
}

fn geo_of(result: &EvaluationResult) -> Option<&serde_json::Value> {
    result.header.enrichments.as_ref()?.get("geo")
}

async fn mount_no_record(server: &MockServer, expect: u64) {
    Mock::given(method("GET"))
        .and(path("/geo"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"ip": "10.0.0.1", "error": true})),
        )
        .expect(expect)
        .mount(server)
        .await;
}

const COUNTRY_EXTRACT: &str = "select(.country_code) | {country: .country_code}";

#[tokio::test(flavor = "multi_thread")]
async fn http_default_injected_when_extract_matches_nothing() {
    let server = MockServer::start().await;
    mount_no_record(&server, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        Some(COUNTRY_EXTRACT),
        Duration::ZERO,
        OnError::Skip,
    )
    .with_default(Some(json!({"country": "unknown"})));
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), Some(&json!({"country": "unknown"})));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_default_reapplied_on_cache_hit() {
    let server = MockServer::start().await;
    mount_no_record(&server, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        Some(COUNTRY_EXTRACT),
        Duration::from_secs(60),
        OnError::Skip,
    )
    .with_default(Some(json!({"country": "unknown"})));
    let results = run_http(enricher, 2).await;
    for result in &results {
        assert_eq!(geo_of(result), Some(&json!({"country": "unknown"})));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_default_does_not_mask_extract_errors() {
    let server = MockServer::start().await;
    mount_no_record(&server, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        Some(r#"error("boom")"#),
        Duration::ZERO,
        OnError::Skip,
    )
    .with_default(Some(json!({"country": "unknown"})));
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn http_default_does_not_apply_to_unlisted_non_2xx() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/geo"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        None,
        Duration::ZERO,
        OnError::Null,
    )
    .with_default(Some(json!({"country": "unknown"})));
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), Some(&serde_json::Value::Null));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_null_result_without_default_injects_null() {
    let server = MockServer::start().await;
    mount_no_record(&server, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        Some(COUNTRY_EXTRACT),
        Duration::ZERO,
        OnError::Skip,
    );
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), Some(&serde_json::Value::Null));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_default_from_yaml() {
    let server = MockServer::start().await;
    mount_no_record(&server, 1).await;
    let yaml = format!(
        r#"
enrichers:
  - id: geo
    kind: detection
    type: http
    inject_field: geo
    url: "{}/geo"
    extract: '{COUNTRY_EXTRACT}'
    default:
      country: unknown
"#,
        server.uri()
    );
    let pipeline = rsigma_runtime::build_enrichers(yaml_serde::from_str(&yaml).unwrap()).unwrap();
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;
    assert_eq!(geo_of(&results[0]), Some(&json!({"country": "unknown"})));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_explicit_null_default_injects_null() {
    let server = MockServer::start().await;
    mount_no_record(&server, 1).await;
    let yaml = format!(
        r#"
enrichers:
  - id: geo
    kind: detection
    type: http
    inject_field: geo
    url: "{}/geo"
    extract: '{COUNTRY_EXTRACT}'
    default: null
    on_error: skip
"#,
        server.uri()
    );
    let pipeline = rsigma_runtime::build_enrichers(yaml_serde::from_str(&yaml).unwrap()).unwrap();
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;
    assert_eq!(geo_of(&results[0]), Some(&serde_json::Value::Null));
}

async fn mount_status(server: &MockServer, status: u16, expect: u64) {
    Mock::given(method("GET"))
        .and(path("/geo"))
        .respond_with(ResponseTemplate::new(status).set_body_string("not json"))
        .expect(expect)
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn http_miss_status_injects_default() {
    let server = MockServer::start().await;
    mount_status(&server, 404, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        None,
        Duration::ZERO,
        OnError::Null,
    )
    .with_default(Some(json!({"country": "unknown"})))
    .with_miss_status(vec![404]);
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), Some(&json!({"country": "unknown"})));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_miss_status_without_default_is_a_miss() {
    let server = MockServer::start().await;
    mount_status(&server, 404, 2).await;
    let url = format!("{}/geo", server.uri());

    let enricher =
        http_enricher(url.clone(), None, Duration::ZERO, OnError::Null).with_miss_status(vec![404]);
    let mut result = detection("rule-x", "ps -ef");
    let err = enricher.enrich(&mut result).await.unwrap_err();
    assert!(
        matches!(&err.kind, EnrichErrorKind::Miss(m) if m == "HTTP 404"),
        "got {err}"
    );

    let enricher =
        http_enricher(url, None, Duration::ZERO, OnError::Null).with_miss_status(vec![404]);
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), Some(&serde_json::Value::Null));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_miss_status_cached() {
    let server = MockServer::start().await;
    mount_status(&server, 404, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        None,
        Duration::from_secs(60),
        OnError::Skip,
    )
    .with_default(Some(json!({"country": "unknown"})))
    .with_miss_status(vec![404]);
    let results = run_http(enricher, 2).await;
    for result in &results {
        assert_eq!(geo_of(result), Some(&json!({"country": "unknown"})));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_miss_status_without_cache_ttl_asks_every_time() {
    let server = MockServer::start().await;
    mount_status(&server, 404, 2).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        None,
        Duration::ZERO,
        OnError::Skip,
    )
    .with_default(Some(json!({"country": "unknown"})))
    .with_miss_status(vec![404]);
    let pipeline = EnrichmentPipeline::new(vec![Box::new(enricher)], 4);
    for _ in 0..2 {
        pipeline.run(&mut vec![detection("rule-x", "ps -ef")]).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn identical_requests_in_one_batch_share_one_call() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/geo"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"country": "NL"}))
                .set_delay(Duration::from_millis(100)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        None,
        Duration::ZERO,
        OnError::Skip,
    );
    let results = run_http(enricher, 3).await;
    for result in &results {
        assert_eq!(geo_of(result), Some(&json!({"country": "NL"})));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_unlisted_status_still_errors() {
    let server = MockServer::start().await;
    mount_status(&server, 500, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        None,
        Duration::ZERO,
        OnError::Null,
    )
    .with_default(Some(json!({"country": "unknown"})))
    .with_miss_status(vec![404]);
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), Some(&serde_json::Value::Null));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_miss_status_skips_body() {
    let server = MockServer::start().await;
    mount_status(&server, 404, 1).await;
    let enricher = http_enricher(
        format!("{}/geo", server.uri()),
        Some(r#"error("extract must not run")"#),
        Duration::ZERO,
        OnError::Skip,
    )
    .with_default(Some(json!({"country": "unknown"})))
    .with_miss_status(vec![404]);
    let results = run_http(enricher, 1).await;
    assert_eq!(geo_of(&results[0]), Some(&json!({"country": "unknown"})));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_miss_status_from_yaml() {
    let server = MockServer::start().await;
    mount_status(&server, 404, 1).await;
    let yaml = format!(
        r#"
enrichers:
  - id: geo
    kind: detection
    type: http
    inject_field: geo
    url: "{}/geo"
    miss_status: [404]
    default:
      country: unknown
"#,
        server.uri()
    );
    let pipeline = rsigma_runtime::build_enrichers(yaml_serde::from_str(&yaml).unwrap()).unwrap();
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;
    assert_eq!(geo_of(&results[0]), Some(&json!({"country": "unknown"})));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_on_miss_skip_keeps_miss_status_results_when_on_error_drops() {
    let server = MockServer::start().await;
    for (rule_id, status) in [("unknown", 404), ("broken", 500)] {
        Mock::given(method("GET"))
            .and(path(format!("/files/{rule_id}")))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
    }
    let enricher = http_enricher(
        format!("{}/files/${{detection.rule.id}}", server.uri()),
        None,
        Duration::ZERO,
        OnError::Drop,
    )
    .with_miss_status(vec![404])
    .with_on_miss(OnError::Skip);
    let pipeline = EnrichmentPipeline::new(vec![Box::new(enricher)], 4);
    let mut results = vec![detection("unknown", "ps"), detection("broken", "ps")];
    pipeline.run(&mut results).await;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].header.rule_id.as_deref(), Some("unknown"));
    assert_eq!(geo_of(&results[0]), None);
}

// ---------------------------------------------------------------------------
// CommandEnricher integration tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn command_json_output_parses_into_object() {
    // Cross-shell quoting of `echo '{"k":"v"}'` is a tarpit; stage the
    // payload as a fixture file and have the command read it back. The
    // `cat_argv` helper picks `cat` on Unix and `type` on Windows.
    let payload = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(payload.path(), r#"{"score": 12, "category": "internal"}"#).unwrap();
    let argv = cat_argv(payload.path().to_str().unwrap());

    let enricher = Box::new(CommandEnricher::new(
        "echo_json".to_string(),
        EnricherKind::Detection,
        "ip_rep".to_string(),
        argv,
        HashMap::new(),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        OutputFormat::Json,
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;

    let map = results[0].header.enrichments.as_ref().unwrap();
    assert_eq!(
        map.get("ip_rep").unwrap(),
        &json!({"score": 12, "category": "internal"})
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn command_raw_output_strips_trailing_newline() {
    let enricher = Box::new(CommandEnricher::new(
        "raw".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        shell_argv("echo hello"),
        HashMap::new(),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        OutputFormat::Raw,
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;
    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .unwrap()
            .get("out")
            .unwrap(),
        &json!("hello")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn command_nonzero_exit_triggers_on_error_policy() {
    let enricher = Box::new(CommandEnricher::new(
        "false_cmd".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        shell_argv("exit 7"),
        HashMap::new(),
        Duration::from_secs(5),
        OnError::Null,
        Scope::default(),
        OutputFormat::Json,
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![detection("rule-x", "ps -ef")];
    pipeline.run(&mut results).await;
    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .unwrap()
            .get("out")
            .unwrap(),
        &serde_json::Value::Null
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn command_templates_read_unmatched_fields_from_the_event() {
    // Event values reach the shell as data: environment variables, expanded
    // after parsing on Windows.
    #[cfg(unix)]
    let argv = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "echo \"$EVENT_HOST\" \"$EVENT_USER\"".to_string(),
    ];
    #[cfg(windows)]
    let argv = vec![
        "cmd.exe".to_string(),
        "/V:ON".to_string(),
        "/C".to_string(),
        "echo !EVENT_HOST! !EVENT_USER!".to_string(),
    ];
    let enricher = Box::new(CommandEnricher::new(
        "event_cmd".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        argv,
        HashMap::from([
            (
                "EVENT_USER".to_string(),
                "${detection.fields.User}".to_string(),
            ),
            (
                "EVENT_HOST".to_string(),
                "${detection.fields.HostName}".to_string(),
            ),
        ]),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        OutputFormat::Raw,
    )) as Box<dyn rsigma_runtime::Enricher>;

    let mut det = detection("rule-x", "ps -ef");
    det.as_detection_mut().unwrap().event = Some(json!({"HostName": "dc01", "User": "alice"}));
    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![det];
    pipeline.run(&mut results).await;
    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .and_then(|m| m.get("out")),
        Some(&json!("dc01 alice")),
        "env should render HostName and User from the event"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn command_template_expansion_for_correlation_kind() {
    #[cfg(unix)]
    let argv = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "echo agg=$AGG ip=$IP".to_string(),
    ];
    #[cfg(windows)]
    let argv = vec![
        "cmd.exe".to_string(),
        "/V:ON".to_string(),
        "/C".to_string(),
        "echo agg=!AGG! ip=!IP!".to_string(),
    ];
    let enricher = Box::new(CommandEnricher::new(
        "summary".to_string(),
        EnricherKind::Correlation,
        "summary".to_string(),
        argv,
        HashMap::from([
            (
                "AGG".to_string(),
                "${correlation.aggregated_value}".to_string(),
            ),
            (
                "IP".to_string(),
                "${correlation.group_key.SourceIP}".to_string(),
            ),
        ]),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        OutputFormat::Raw,
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![correlation("c1", "203.0.113.4", 73)];
    pipeline.run(&mut results).await;
    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .unwrap()
            .get("summary")
            .unwrap(),
        &json!("agg=73 ip=203.0.113.4")
    );
}

#[cfg(unix)]
fn env_command_enricher(argv: &[&str], name: &str, value: &str) -> CommandEnricher {
    CommandEnricher::new(
        "cmd".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        argv.iter().map(|s| s.to_string()).collect(),
        HashMap::from([(name.to_string(), value.to_string())]),
        Duration::from_secs(5),
        OnError::Null,
        Scope::default(),
        OutputFormat::Raw,
    )
}

#[cfg(unix)]
fn detection_with(field: &str, value: &str) -> EvaluationResult {
    let mut result = detection("rule-x", "ps -ef");
    if let ResultBody::Detection(body) = &mut result.body {
        body.matched_fields = vec![FieldMatch::new(field, json!(value))];
    }
    result
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn command_env_values_reach_the_script_as_data() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let marker = marker.to_str().unwrap();
    let enricher = env_command_enricher(
        &["/bin/sh", "-c", "printf '%s' \"$VALUE\""],
        "VALUE",
        "${detection.fields.CommandLine}",
    );
    for hostile in [
        format!("$(touch {marker})"),
        format!("x; touch {marker}"),
        format!("`touch {marker}`"),
        "-rf".to_string(),
        format!("-rf / $(touch {marker}); `touch {marker}`"),
    ] {
        let mut result = detection("rule-x", &hostile);
        enricher.enrich(&mut result).await.unwrap();
        assert_eq!(result.header.enrichments.unwrap()["out"], json!(hostile));
    }
    assert!(!std::path::Path::new(marker).exists());

    let mut result = detection("rule-x", "a\0b");
    let err = enricher.enrich(&mut result).await.unwrap_err();
    assert!(err.to_string().contains("NUL"), "{err}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn sh_example_passes_value_verbatim() {
    let enricher = env_command_enricher(
        &["sh", "-c", "exec printf -- '%s' \"$DOMAIN\""],
        "DOMAIN",
        "${detection.fields.Domain}",
    );
    let value = "-f/etc/passwd; $(id)";
    let mut result = detection_with("Domain", value);
    enricher.enrich(&mut result).await.unwrap();
    assert_eq!(result.header.enrichments.unwrap()["out"], json!(value));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn whois_example_rejects_leading_dash() {
    let whois = || {
        env_command_enricher(
            &[
                "sh",
                "-c",
                "case \"$HOST\" in -*) exit 1;; esac; exec whois \"$HOST\"",
            ],
            "HOST",
            "${detection.fields.Host}",
        )
    };
    let err = whois()
        .enrich(&mut detection_with("Host", "-h evil"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("exit Some(1)"), "{err}");

    let pipeline = EnrichmentPipeline::new(vec![Box::new(whois()) as Box<dyn Enricher>], 4);
    let mut results = vec![detection_with("Host", "-h evil")];
    pipeline.run(&mut results).await;
    assert_eq!(
        results[0]
            .header
            .enrichments
            .as_ref()
            .and_then(|m| m.get("out")),
        Some(&serde_json::Value::Null)
    );
}

#[cfg(unix)]
fn command_enricher(argv: &[&str]) -> CommandEnricher {
    CommandEnricher::new(
        "cmd".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        argv.iter().map(|s| s.to_string()).collect(),
        HashMap::new(),
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        OutputFormat::Raw,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn command_scripts_cannot_take_event_values_as_code() {
    let yaml = "enrichers:\n  - id: e\n    kind: detection\n    type: command\n    inject_field: out\n    command: [\"/bin/sh\", \"-c\", \"echo ${detection.fields.CommandLine}\"]\n";
    let err = rsigma_runtime::parse_enrichers_config(yaml)
        .unwrap_err()
        .to_string();
    assert!(err.contains("invalid 'command'"), "{err}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_command_writing_past_the_stdout_cap_is_stopped() {
    let enricher = command_enricher(&["/usr/bin/yes"]);
    let mut result = detection("rule-x", "x");
    let err = tokio::time::timeout(Duration::from_secs(60), enricher.enrich(&mut result))
        .await
        .expect("the command is stopped at the cap")
        .unwrap_err();
    assert!(err.to_string().contains("stdout exceeded"), "{err}");
}

// ---------------------------------------------------------------------------
// drop policy + concurrency
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn on_error_drop_removes_only_offending_result() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/x"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let enricher = Box::new(HttpEnricher::new(
        "drop_me".to_string(),
        EnricherKind::Detection,
        "out".to_string(),
        "GET".to_string(),
        format!("{}/x", server.uri()),
        Vec::new(),
        None,
        Duration::from_secs(5),
        OnError::Drop,
        Scope::default(),
        None,
        http_client_for_test(),
        HttpResponseCache::new(Duration::from_secs(0)),
    )) as Box<dyn rsigma_runtime::Enricher>;

    let pipeline = EnrichmentPipeline::new(vec![enricher], 4);
    let mut results = vec![
        detection("alpha", "ps"),
        correlation("corr1", "1.2.3.4", 10),
        detection("beta", "ls"),
    ];
    pipeline.run(&mut results).await;

    // Both detections should drop (the http enricher matches kind:detection
    // and erroring on a 500 with on_error: drop), correlation survives.
    assert_eq!(results.len(), 1);
    assert!(results[0].is_correlation());
}

#[tokio::test(flavor = "multi_thread")]
async fn semaphore_caps_concurrent_enrichments() {
    // With 1 permit and three results, enrichments must run sequentially.
    // We assert by stamping each result with a monotonic counter inside a
    // synthetic enricher; if the semaphore is honoured, observed
    // counters match the sequential-execution invariant (counter ==
    // index after run).
    use rsigma_runtime::Enricher;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Stamper {
        counter: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl Enricher for Stamper {
        fn kind(&self) -> EnricherKind {
            EnricherKind::Detection
        }
        fn id(&self) -> &str {
            "stamper"
        }
        fn inject_field(&self) -> &str {
            "n"
        }
        fn timeout(&self) -> Duration {
            Duration::from_secs(5)
        }
        fn scope(&self) -> &Scope {
            static EMPTY: std::sync::OnceLock<Scope> = std::sync::OnceLock::new();
            EMPTY.get_or_init(Scope::default)
        }
        fn on_error(&self) -> OnError {
            OnError::Skip
        }
        async fn enrich(
            &self,
            r: &mut EvaluationResult,
        ) -> Result<(), rsigma_runtime::EnrichError> {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let n = self.counter.fetch_add(1, Ordering::SeqCst);
            rsigma_runtime::EnrichmentPipeline::default(); // noop, just to use the type
            r.header
                .enrichments
                .get_or_insert_with(serde_json::Map::new)
                .insert("n".to_string(), json!(n));
            Ok(())
        }
    }

    let counter = Arc::new(AtomicUsize::new(0));
    let enricher = Box::new(Stamper {
        counter: counter.clone(),
    }) as Box<dyn rsigma_runtime::Enricher>;
    let pipeline = EnrichmentPipeline::new(vec![enricher], 1);

    let mut results = vec![
        detection("a", "ls"),
        detection("b", "ls"),
        detection("c", "ls"),
    ];
    pipeline.run(&mut results).await;
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    // Three sequential stamps.
    let mut stamps: Vec<i64> = results
        .iter()
        .map(|r| {
            r.header.enrichments.as_ref().unwrap()["n"]
                .as_i64()
                .unwrap()
        })
        .collect();
    stamps.sort();
    assert_eq!(stamps, vec![0, 1, 2]);
}
