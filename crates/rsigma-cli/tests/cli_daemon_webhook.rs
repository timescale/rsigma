//! E2E tests for the daemon's `--webhook` flag.
//!
//! Each test spawns `rsigma engine daemon` with a webhook config pointed at a
//! `wiremock` server, sends a detection-triggering event over `--input http`,
//! and asserts on the request the webhook made (rendered body and headers),
//! the retry / DLQ behavior, kind/scope filtering, env-header interpolation,
//! and that a stalled webhook never blocks a co-configured file sink.

#![cfg(feature = "daemon")]

use crate::common;

use std::time::Duration;

use common::{DaemonProcess, SIMPLE_RULE, http_get, http_post, poll_until, temp_file};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

const MATCHING_EVENT: &str = r#"{"CommandLine":"run malware.exe"}"#;

/// Detection webhook posting a rendered JSON body plus a static header.
const WEBHOOK_CFG: &str = r#"
webhooks:
  - id: slack
    kind: detection
    url: __URL__/hook
    headers:
      X-Source: rsigma
    body: '{"text":"${detection.rule.title}: ${detection.fields.CommandLine}"}'
"#;

/// Webhook whose Authorization header is an env-var template.
const WEBHOOK_AUTH_CFG: &str = r#"
webhooks:
  - id: slack
    kind: detection
    url: __URL__/hook
    headers:
      Authorization: "Bearer ${RSIGMA_TEST_WEBHOOK_TOKEN}"
    body: '{"text":"${detection.rule.title}"}'
"#;

/// Webhook that HMAC-signs deliveries using a secret from the environment.
const WEBHOOK_SIGNED_CFG: &str = r#"
webhooks:
  - id: slack
    kind: detection
    url: __URL__/hook
    body: '{"text":"${detection.rule.title}"}'
    signing:
      secret_env: RSIGMA_TEST_WEBHOOK_SECRET
"#;

/// Webhook scoped to a level the test rule (high) does not carry.
const WEBHOOK_SCOPED_CFG: &str = r#"
webhooks:
  - id: slack
    kind: detection
    url: __URL__/hook
    body: '{"text":"${detection.rule.title}"}'
    scope:
      levels: [critical]
"#;

/// HTTPS webhook trusting a private CA, retrying once so the unreachable
/// delivery reaches the DLQ quickly.
const TLS_CFG: &str = r#"
webhooks:
  - id: internal
    kind: detection
    url: https://127.0.0.1:1/hook
    body: '{"text":"${detection.rule.title}"}'
    retry:
      attempts: 1
    tls:
      ca: __CA__
"#;

/// Webhook with fast retry tuning so the retry loop runs within the test.
const WEBHOOK_RETRY_CFG: &str = r#"
webhooks:
  - id: slack
    kind: detection
    url: __URL__/hook
    body: '{"text":"${detection.rule.title}"}'
    retry:
      attempts: 3
      backoff: 100ms
      max_backoff: 300ms
"#;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Start a wiremock server that answers every POST with `status`.
fn mock_server(rt: &tokio::runtime::Runtime, status: u16) -> MockServer {
    rt.block_on(async {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&s)
            .await;
        s
    })
}

fn request_count(rt: &tokio::runtime::Runtime, server: &MockServer) -> usize {
    rt.block_on(server.received_requests())
        .map(|r| r.len())
        .unwrap_or(0)
}

/// A local HTTPS server that records each request head it receives.
struct TestTlsServer {
    port: u16,
    received: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl TestTlsServer {
    fn requests(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

/// Serve every request over TLS, restricted to `kx_groups`.
fn spawn_webhook_tls_server(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> TestTlsServer {
    use std::sync::{Arc, Mutex};

    use rustls::ServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let received = Arc::new(Mutex::new(Vec::new()));
    let (port_tx, port_rx) = std::sync::mpsc::channel();
    let received_task = received.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            port_tx.send(listener.local_addr().unwrap().port()).unwrap();
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let received = received_task.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    received
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&head).into_owned());
                    let body = "{}";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{body}"
                    );
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
    });
    TestTlsServer {
        port: port_rx.recv().unwrap(),
        received,
    }
}

/// Mint a CA and a `127.0.0.1` leaf with `alg` for both keys, returning the CA
/// PEM, the served chain, and the leaf key.
fn mint_chain(
    alg: &'static rcgen::SignatureAlgorithm,
) -> (
    String,
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate_for(alg).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "webhook-test-ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate_for(alg).unwrap();
    let leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    (
        ca_pem,
        vec![leaf.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
}

/// The webhook config from [`TLS_CFG`] pointed at `url` and trusting `ca`.
fn webhook_cfg(url: &str, ca: &std::path::Path) -> String {
    TLS_CFG
        .replace("__CA__", &ca.display().to_string())
        .replace("https://127.0.0.1:1/hook", url)
}

fn post_matching_event(daemon: &DaemonProcess) {
    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);
}

fn wait_for_dlq(path: &std::path::Path) {
    let dlqd = poll_until(Duration::from_secs(10), || {
        (!std::fs::read_to_string(path).unwrap_or_default().is_empty()).then_some(())
    });
    assert!(dlqd.is_some(), "the failed delivery never reached the DLQ");
}

#[test]
fn webhook_delivers_rendered_body_and_headers() {
    let rt = rt();
    let server = mock_server(&rt, 200);
    let webhook = temp_file(".yml", &WEBHOOK_CFG.replace("__URL__", &server.uri()));
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--webhook", webhook.path().to_str().unwrap()],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    let req = poll_until(Duration::from_secs(5), || {
        rt.block_on(server.received_requests())
            .unwrap_or_default()
            .into_iter()
            .next()
    })
    .expect("webhook never made a request");

    assert_eq!(
        req.headers.get("x-source").and_then(|v| v.to_str().ok()),
        Some("rsigma"),
        "the static header should be sent",
    );
    let body: serde_json::Value =
        serde_json::from_slice(&req.body).expect("rendered body must be valid JSON");
    assert_eq!(
        body["text"], "Test Rule: run malware.exe",
        "the body should interpolate the rule title and matched field",
    );
}

#[test]
fn webhook_permanent_4xx_routes_to_dlq() {
    let rt = rt();
    let server = mock_server(&rt, 400);
    let webhook = temp_file(".yml", &WEBHOOK_CFG.replace("__URL__", &server.uri()));
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    let dlqd = poll_until(Duration::from_secs(10), || {
        let s = std::fs::read_to_string(dlq.path()).unwrap_or_default();
        (s.contains("webhook slack") && s.contains("HTTP 400")).then_some(())
    });
    assert!(
        dlqd.is_some(),
        "a permanent 4xx should route to the DLQ with the webhook id and status",
    );
    // A permanent failure must not be retried: exactly one request.
    assert_eq!(
        request_count(&rt, &server),
        1,
        "permanent 4xx must not retry"
    );
}

#[test]
fn webhook_retries_then_exhausts_to_dlq() {
    let rt = rt();
    let server = mock_server(&rt, 500);
    let webhook = temp_file(".yml", &WEBHOOK_RETRY_CFG.replace("__URL__", &server.uri()));
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    // attempts: 3 => one initial try plus two retries.
    let dlqd = poll_until(Duration::from_secs(10), || {
        let s = std::fs::read_to_string(dlq.path()).unwrap_or_default();
        (s.contains("webhook slack") && s.contains("HTTP 500")).then_some(())
    });
    assert!(
        dlqd.is_some(),
        "a retryable 5xx should exhaust retries into the DLQ"
    );
    assert!(
        request_count(&rt, &server) >= 2,
        "the webhook should have retried at least once before the DLQ",
    );
}

#[test]
fn webhook_scope_filter_skips_out_of_scope() {
    let rt = rt();
    let server = mock_server(&rt, 200);
    let webhook = temp_file(
        ".yml",
        &WEBHOOK_SCOPED_CFG.replace("__URL__", &server.uri()),
    );
    let rule = temp_file(".yml", SIMPLE_RULE);
    let out = temp_file(".ndjson", "");
    let out_spec = format!("file://{}", out.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--output",
            &out_spec,
        ],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    // The detection reaches the file sink (so we know the event matched)...
    let landed = poll_until(Duration::from_secs(5), || {
        std::fs::read_to_string(out.path())
            .unwrap_or_default()
            .contains("Test Rule")
            .then_some(())
    });
    assert!(landed.is_some(), "detection should reach the file sink");

    // ...but the level-scoped-out webhook made no request. Give the webhook
    // worker (dispatched alongside the file sink) a moment to have skipped.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        request_count(&rt, &server),
        0,
        "a webhook scoped to critical must not fire for a high-severity detection",
    );
}

#[test]
fn webhook_header_from_event_data_cannot_add_a_header() {
    let rt = rt();
    let server = mock_server(&rt, 200);
    let cfg = r#"
webhooks:
  - id: slack
    kind: detection
    url: __URL__/hook
    headers:
      X-Command: "${detection.fields.CommandLine}"
    body: '{"text":"${detection.rule.title}"}'
"#;
    let webhook = temp_file(".yml", &cfg.replace("__URL__", &server.uri()));
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--webhook", webhook.path().to_str().unwrap()],
    );

    let event = r#"{"CommandLine":"run malware.exe\r\nX-Injected: 1"}"#;
    let (status, _) = http_post(&daemon.url("/api/v1/events"), event);
    assert_eq!(status, 200);

    let req = poll_until(Duration::from_secs(5), || {
        rt.block_on(server.received_requests())
            .unwrap_or_default()
            .into_iter()
            .next()
    })
    .expect("the alert must still be delivered");
    assert!(req.headers.get("x-injected").is_none(), "{:?}", req.headers);
    assert_eq!(
        req.headers.get("x-command").and_then(|v| v.to_str().ok()),
        Some("run malware.exe  X-Injected: 1"),
    );
}

#[test]
fn webhook_rejection_of_one_result_does_not_drop_the_next() {
    use wiremock::matchers::body_string_contains;

    let rt = rt();
    let server = rt.block_on(async {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("Rejected Rule"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&s)
            .await;
        s
    });
    let webhook = temp_file(".yml", &WEBHOOK_CFG.replace("__URL__", &server.uri()));
    let rules = format!(
        "{}\n---\n{}",
        SIMPLE_RULE
            .replace("Test Rule", "Rejected Rule")
            .replace("000000000001", "000000000002"),
        SIMPLE_RULE
    );
    let rule = temp_file(".yml", &rules);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    let dlq_line = poll_until(Duration::from_secs(10), || {
        let s = std::fs::read_to_string(dlq.path()).unwrap_or_default();
        s.contains("HTTP 400").then_some(s)
    })
    .expect("the rejected result is parked on the DLQ");
    assert_eq!(dlq_line.lines().count(), 1, "{dlq_line}");
    assert!(dlq_line.contains("Rejected Rule"), "{dlq_line}");
    assert!(
        !dlq_line.contains("\\\"Test Rule\\\""),
        "only the rejected result is parked: {dlq_line}"
    );

    let titles = poll_until(Duration::from_secs(5), || {
        let titles: Vec<String> = rt
            .block_on(server.received_requests())
            .unwrap_or_default()
            .iter()
            .filter_map(|req| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).ok()?;
                body["text"].as_str().map(str::to_string)
            })
            .collect();
        (titles.len() == 2).then_some(titles)
    })
    .expect("both results reach the endpoint once");
    assert!(titles[0].starts_with("Rejected Rule"), "{titles:?}");
    assert!(titles[1].starts_with("Test Rule"), "{titles:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(request_count(&rt, &server), 2, "nothing is sent twice");
}

#[test]
fn webhook_queue_full_drop_is_logged_and_recorded_on_the_dlq() {
    let rt = rt();
    let server = rt.block_on(async {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
            .mount(&s)
            .await;
        s
    });
    let cfg = format!(
        "{}    queue_size: 1\n",
        WEBHOOK_CFG.replace("__URL__", &server.uri())
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
    );

    for _ in 0..4 {
        let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
        assert_eq!(status, 200);
    }

    let dropped = poll_until(Duration::from_secs(10), || {
        let s = std::fs::read_to_string(dlq.path()).unwrap_or_default();
        s.contains("queue full").then_some(s)
    })
    .expect("a queue-full drop leaves a DLQ record");
    assert!(dropped.contains("sink slack queue full"), "{dropped}");
    assert!(dropped.contains("Test Rule"), "{dropped}");

    let warning = poll_until(Duration::from_secs(5), || {
        daemon
            .stderr_lines()
            .into_iter()
            .find(|l| l.contains("Sink queue full"))
    })
    .expect("a queue-full drop is logged");
    let warning: serde_json::Value = serde_json::from_str(&warning).unwrap();
    assert_eq!(warning["level"], "WARN");
    assert_eq!(warning["fields"]["sink"], "slack");
    assert_eq!(warning["fields"]["rule_id"], common::SIMPLE_RULE_ID);
    assert_eq!(warning["fields"]["level"], "high");
}

#[test]
fn webhook_env_header_is_interpolated() {
    let rt = rt();
    let server = mock_server(&rt, 200);
    let webhook = temp_file(".yml", &WEBHOOK_AUTH_CFG.replace("__URL__", &server.uri()));
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args_env(
        rule.path().to_str().unwrap(),
        &["--webhook", webhook.path().to_str().unwrap()],
        &[("RSIGMA_TEST_WEBHOOK_TOKEN", "secret-xyz")],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    let req = poll_until(Duration::from_secs(5), || {
        rt.block_on(server.received_requests())
            .unwrap_or_default()
            .into_iter()
            .next()
    })
    .expect("webhook never made a request");
    assert_eq!(
        req.headers
            .get("authorization")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer secret-xyz"),
        "the env-var header secret should be interpolated at render time",
    );
}

#[test]
fn webhook_signs_requests_when_configured() {
    let rt = rt();
    let server = mock_server(&rt, 200);
    let webhook = temp_file(
        ".yml",
        &WEBHOOK_SIGNED_CFG.replace("__URL__", &server.uri()),
    );
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args_env(
        rule.path().to_str().unwrap(),
        &["--webhook", webhook.path().to_str().unwrap()],
        &[("RSIGMA_TEST_WEBHOOK_SECRET", "test-secret")],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    let req = poll_until(Duration::from_secs(5), || {
        rt.block_on(server.received_requests())
            .unwrap_or_default()
            .into_iter()
            .next()
    })
    .expect("webhook never made a request");

    // The default scheme is Standard Webhooks: a signed id, timestamp, and a
    // versioned signature are present.
    assert!(
        req.headers.get("webhook-id").is_some(),
        "missing webhook-id header",
    );
    assert!(
        req.headers.get("webhook-timestamp").is_some(),
        "missing webhook-timestamp header",
    );
    let sig = req
        .headers
        .get("webhook-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        sig.starts_with("v1,"),
        "expected a v1 signature, got {sig:?}",
    );
}

#[test]
fn webhook_tls_with_ca_routes_unreachable_to_dlq() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    // A private CA the webhook is told to trust. The endpoint is unreachable,
    // so the handshake never happens; this exercises tls.ca file reading, the
    // TLS client build, and the delivery path into the DLQ end to end.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let ca = temp_file(".pem", &ca_pem);

    let cfg = TLS_CFG.replace("__CA__", &ca.path().display().to_string());
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    let dlqd = poll_until(Duration::from_secs(10), || {
        std::fs::read_to_string(dlq.path())
            .unwrap_or_default()
            .contains("webhook internal")
            .then_some(())
    });
    assert!(
        dlqd.is_some(),
        "an https webhook with a custom CA should build TLS and route the unreachable delivery to the DLQ",
    );
}

#[test]
fn webhook_tls_reaches_a_hybrid_ml_kem_only_server() {
    let (ca_pem, chain, key) = mint_chain(&rcgen::PKCS_ECDSA_P256_SHA256);
    let server = spawn_webhook_tls_server(
        chain,
        key,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
    );
    let ca = temp_file(".pem", &ca_pem);
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--webhook", webhook.path().to_str().unwrap()],
    );

    post_matching_event(&daemon);

    let delivered = poll_until(Duration::from_secs(10), || {
        (server.requests() > 0).then_some(())
    });
    assert!(
        delivered.is_some(),
        "the webhook should reach a server that only negotiates X25519MLKEM768"
    );
    let head = server.received.lock().unwrap()[0].clone();
    assert!(head.starts_with("POST /hook "), "{head}");
}

#[test]
fn client_policy_require_pq_rejects_a_classical_only_server() {
    let (ca_pem, chain, key) = mint_chain(&rcgen::PKCS_ECDSA_P256_SHA256);
    let server = spawn_webhook_tls_server(
        chain,
        key,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
    );
    let ca = temp_file(".pem", &ca_pem);
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--tls-client-kx-policy",
            "require-pq",
            "--dlq",
            &dlq_spec,
        ],
    );

    post_matching_event(&daemon);
    wait_for_dlq(dlq.path());
    assert_eq!(server.requests(), 0);
}

#[test]
fn client_policy_require_pq_reaches_a_hybrid_only_server() {
    let (ca_pem, chain, key) = mint_chain(&rcgen::PKCS_ECDSA_P256_SHA256);
    let server = spawn_webhook_tls_server(
        chain,
        key,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
    );
    let ca = temp_file(".pem", &ca_pem);
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--tls-client-kx-policy",
            "require-pq",
        ],
    );

    post_matching_event(&daemon);
    let delivered = poll_until(Duration::from_secs(10), || {
        (server.requests() > 0).then_some(())
    });
    assert!(delivered.is_some(), "the hybrid handshake should succeed");
}

fn x25519_only_server() -> (TestTlsServer, tempfile::NamedTempFile) {
    let (ca_pem, chain, key) = mint_chain(&rcgen::PKCS_ECDSA_P256_SHA256);
    let server = spawn_webhook_tls_server(
        chain,
        key,
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
    );
    (server, temp_file(".pem", &ca_pem))
}

#[test]
fn client_policy_from_the_environment_applies() {
    let (server, ca) = x25519_only_server();
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args_env(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
        &[("RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY", "require-pq")],
    );

    post_matching_event(&daemon);
    wait_for_dlq(dlq.path());
}

#[test]
fn client_policy_from_the_config_file_applies() {
    let (server, ca) = x25519_only_server();
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let config = temp_file(".yml", "global:\n  tls_client_kx_policy: require-pq\n");
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--config",
            config.path().to_str().unwrap(),
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
    );

    post_matching_event(&daemon);
    wait_for_dlq(dlq.path());
}

#[test]
fn client_policy_flag_beats_the_environment() {
    let (server, ca) = x25519_only_server();
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args_env(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--tls-client-kx-policy",
            "require-pq",
            "--dlq",
            &dlq_spec,
        ],
        &[("RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY", "prefer-pq")],
    );

    post_matching_event(&daemon);
    wait_for_dlq(dlq.path());
}

#[test]
fn client_policy_flag_can_relax_the_environment() {
    let (server, ca) = x25519_only_server();
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args_env(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--tls-client-kx-policy",
            "prefer-pq",
        ],
        &[("RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY", "require-pq")],
    );

    post_matching_event(&daemon);
    let delivered = poll_until(Duration::from_secs(10), || {
        (server.requests() > 0).then_some(())
    });
    assert!(
        delivered.is_some(),
        "prefer-pq should reach a classical server"
    );
}

#[test]
fn client_policy_cnsa2_accepts_a_p384_chain() {
    let (ca_pem, chain, key) = mint_chain(&rcgen::PKCS_ECDSA_P384_SHA384);
    let server = spawn_webhook_tls_server(
        chain,
        key,
        vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
    );
    let ca = temp_file(".pem", &ca_pem);
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--tls-client-kx-policy",
            "cnsa2",
        ],
    );

    post_matching_event(&daemon);
    let delivered = poll_until(Duration::from_secs(10), || {
        (server.requests() > 0).then_some(())
    });
    assert!(delivered.is_some(), "a P-384 chain should pass cnsa2");
}

#[test]
fn client_policy_cnsa2_rejects_a_p256_chain() {
    let (ca_pem, chain, key) = mint_chain(&rcgen::PKCS_ECDSA_P256_SHA256);
    let server = spawn_webhook_tls_server(
        chain,
        key,
        vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
    );
    let ca = temp_file(".pem", &ca_pem);
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--tls-client-kx-policy",
            "cnsa2",
            "--dlq",
            &dlq_spec,
        ],
    );

    post_matching_event(&daemon);
    wait_for_dlq(dlq.path());
    assert_eq!(server.requests(), 0);
}

#[test]
fn default_client_policy_reaches_an_mlkem1024_only_server() {
    let (ca_pem, chain, key) = mint_chain(&rcgen::PKCS_ECDSA_P256_SHA256);
    let server = spawn_webhook_tls_server(
        chain,
        key,
        vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
    );
    let ca = temp_file(".pem", &ca_pem);
    let cfg = webhook_cfg(
        &format!("https://127.0.0.1:{}/hook", server.port),
        ca.path(),
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--webhook", webhook.path().to_str().unwrap()],
    );

    post_matching_event(&daemon);
    let delivered = poll_until(Duration::from_secs(10), || {
        (server.requests() > 0).then_some(())
    });
    assert!(
        delivered.is_some(),
        "the default policy should reach MLKEM1024 through a HelloRetryRequest"
    );
}

#[test]
fn invalid_client_policy_is_a_config_error() {
    common::rsigma_isolated()
        .args(["--tls-client-kx-policy", "bogus", "engine", "status"])
        .assert()
        .code(3)
        .stderr(predicates::str::contains(
            "invalid --tls-client-kx-policy 'bogus', expected 'prefer-pq', 'require-pq', or 'cnsa2'",
        ));
}

#[test]
fn client_policy_from_the_environment_applies_when_the_config_file_is_broken() {
    let config = temp_file(".yml", "global: [not, a, mapping\n");
    common::rsigma_isolated()
        .args([
            "engine",
            "status",
            "--config",
            config.path().to_str().unwrap(),
        ])
        .env("RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY", "bogus")
        .assert()
        .code(3)
        .stderr(predicates::str::contains(
            "invalid --tls-client-kx-policy 'bogus'",
        ));
}

#[test]
fn an_unreadable_config_file_warns_that_its_client_policy_is_not_applied() {
    let config = temp_file(".yml", "global: [not, a, mapping\n");
    common::rsigma_isolated()
        .args([
            "engine",
            "status",
            "--config",
            config.path().to_str().unwrap(),
        ])
        .assert()
        .stderr(predicates::str::contains(
            "global.tls_client_kx_policy from it is not applied",
        ));
}

#[test]
fn webhook_does_not_block_file_sink_under_fanout() {
    // The webhook targets a closed port; the co-configured file sink must
    // still receive the detection, proving per-sink worker isolation.
    let webhook = temp_file(
        ".yml",
        &WEBHOOK_CFG.replace("__URL__", "http://127.0.0.1:1"),
    );
    let rule = temp_file(".yml", SIMPLE_RULE);
    let out = temp_file(".ndjson", "");
    let out_spec = format!("file://{}", out.path().display());
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--output",
            &out_spec,
        ],
    );

    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);

    let landed = poll_until(Duration::from_secs(5), || {
        std::fs::read_to_string(out.path())
            .unwrap_or_default()
            .contains("Test Rule")
            .then_some(())
    });
    assert!(
        landed.is_some(),
        "an unreachable webhook must not block the file sink behind it",
    );
}

#[test]
fn delivery_failures_without_dlq_log_one_rate_limited_warning() {
    let cfg = WEBHOOK_RETRY_CFG
        .replace("__URL__", "http://127.0.0.1:1")
        .replace("attempts: 3", "attempts: 1")
        .replace("backoff: 100ms", "backoff: 10ms");
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let daemon = DaemonProcess::spawn_http_with_args(
        rule.path().to_str().unwrap(),
        &["--webhook", webhook.path().to_str().unwrap()],
    );

    for _ in 0..3 {
        let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
        assert_eq!(status, 200);
    }

    let metrics = poll_until(Duration::from_secs(10), || {
        let (_, body) = http_get(&daemon.url("/metrics"));
        body.contains(r#"rsigma_sink_delivery_failures_total{sink="slack"} 3"#)
            .then_some(body)
    })
    .expect("all three deliveries should fail");
    assert!(
        metrics.contains("rsigma_dlq_write_failures_total 0"),
        "nothing reaches a DLQ sink when none is configured: {metrics}"
    );

    let warnings: Vec<String> = poll_until(Duration::from_secs(5), || {
        let lines: Vec<String> = daemon
            .stderr_lines()
            .into_iter()
            .filter(|l| l.contains("no DLQ sink is configured"))
            .collect();
        (!lines.is_empty()).then_some(lines)
    })
    .expect("a dropped delivery failure must be logged without --dlq");
    assert_eq!(
        warnings.len(),
        1,
        "later drops within the interval fold into the next warning: {warnings:?}"
    );
    let warning: serde_json::Value = serde_json::from_str(&warnings[0]).unwrap();
    assert_eq!(warning["level"], "WARN");
    assert_eq!(warning["fields"]["dropped"], 1);
    assert!(
        warning["fields"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("sink delivery failure")),
        "{warning}"
    );
}

/// The secret a webhook URL takes from the environment in the transport
/// failure tests.
const URL_SECRET: &str = "UrlSecretMarker7f3a";

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Deliver one detection to `url` (a webhook URL template), with one retry
/// and every log level enabled, and return the DLQ contents and the daemon's
/// log once the delivery has been parked.
fn failed_delivery_record(url: &str) -> (String, Vec<String>) {
    let cfg = format!(
        r#"
webhooks:
  - id: leaky
    kind: detection
    url: {url}
    body: '{{"text":"${{detection.rule.title}}"}}'
    retry:
      attempts: 2
      backoff: 50ms
      max_backoff: 100ms
"#
    );
    let webhook = temp_file(".yml", &cfg);
    let rule = temp_file(".yml", SIMPLE_RULE);
    let dlq = temp_file(".ndjson", "");
    let dlq_spec = format!("file://{}", dlq.path().display());
    let daemon = DaemonProcess::spawn_http_with_args_env(
        rule.path().to_str().unwrap(),
        &[
            "--webhook",
            webhook.path().to_str().unwrap(),
            "--dlq",
            &dlq_spec,
        ],
        &[
            ("RSIGMA_TEST_WEBHOOK_URL_SECRET", URL_SECRET),
            ("RUST_LOG", "trace"),
        ],
    );
    let (status, _) = http_post(&daemon.url("/api/v1/events"), MATCHING_EVENT);
    assert_eq!(status, 200);
    let parked = poll_until(Duration::from_secs(15), || {
        let s = std::fs::read_to_string(dlq.path()).unwrap_or_default();
        s.contains("webhook leaky").then_some(s)
    })
    .expect("the failed delivery never reached the DLQ");
    (parked, daemon.stderr_lines())
}

fn assert_secret_absent(parked: &str, logs: &[String]) {
    assert!(!parked.contains(URL_SECRET), "DLQ leaked the URL: {parked}");
    let leaked: Vec<&String> = logs.iter().filter(|l| l.contains(URL_SECRET)).collect();
    assert!(leaked.is_empty(), "logs leaked the URL: {leaked:#?}");
}

#[test]
fn webhook_transport_failure_never_shows_the_rendered_url() {
    let url = format!(
        "http://127.0.0.1:{}/hook/${{RSIGMA_TEST_WEBHOOK_URL_SECRET}}?token=${{RSIGMA_TEST_WEBHOOK_URL_SECRET}}",
        closed_port()
    );
    let (parked, logs) = failed_delivery_record(&url);
    assert!(parked.contains("connection failed"), "{parked}");
    assert_secret_absent(&parked, &logs);
}

#[test]
fn webhook_redirect_failures_never_show_a_url() {
    let rt = rt();
    let closed = closed_port();
    for location in [
        format!("http://127.0.0.1:{closed}/next/{URL_SECRET}?again={URL_SECRET}"),
        format!("http://[{URL_SECRET}"),
    ] {
        let server = rt.block_on(async {
            let s = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(
                    ResponseTemplate::new(307).insert_header("location", location.as_str()),
                )
                .mount(&s)
                .await;
            s
        });
        let url = format!("{}/hook/${{RSIGMA_TEST_WEBHOOK_URL_SECRET}}", server.uri());
        let (parked, logs) = failed_delivery_record(&url);
        assert!(
            parked.contains("redirect") || parked.contains("connection failed"),
            "{parked}"
        );
        assert_secret_absent(&parked, &logs);
    }
}
