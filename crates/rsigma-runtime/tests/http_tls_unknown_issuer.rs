//! An HTTP enricher fails with an unknown-issuer error when the server's CA is
//! absent from the system root store. The store is cached per process, so this
//! lives in its own test binary.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rsigma_eval::{DetectionBody, EvaluationResult, ResultBody, RuleHeader};
use rsigma_parser::Level;
use rsigma_runtime::{
    Enricher, EnricherKind, HttpEnricher, HttpResponseCache, OnError, Scope,
    build_default_http_client,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn detection() -> EvaluationResult {
    EvaluationResult {
        header: RuleHeader {
            rule_title: "rule-tls".to_string(),
            rule_id: Some("rule-tls".to_string()),
            tenant_id: None,
            level: Some(Level::High),
            tags: Vec::new(),
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec!["selection".to_string()],
            matched_fields: Vec::new(),
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

fn mint_ca() -> Issuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params
        .distinguished_name
        .push(DnType::CommonName, "runtime-untrusted-ca");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().expect("ca key");
    let _ = params.self_signed(&key).expect("ca cert");
    Issuer::new(params, key)
}

fn mint_leaf(
    names: &[&str],
    ca: &Issuer<'static, KeyPair>,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let params = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("leaf params");
    let key = KeyPair::generate().expect("leaf key");
    let cert = params.signed_by(&key, ca).expect("leaf cert");
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

async fn spawn_tls(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> u16 {
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
    let port = listener.local_addr().expect("tls addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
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
                let body = br#"{"owner":"IT-Ops"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.write_all(body).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn http_enricher_rejects_an_unknown_issuer() {
    let issuer = mint_ca();
    let (leaf, key) = mint_leaf(&["127.0.0.1"], &issuer);
    let port = spawn_tls(vec![leaf], key).await;

    let enricher = HttpEnricher::new(
        "asset_lookup".to_string(),
        EnricherKind::Detection,
        "asset_info".to_string(),
        "GET".to_string(),
        format!("https://127.0.0.1:{port}/asset"),
        Vec::new(),
        None,
        Duration::from_secs(5),
        OnError::Skip,
        Scope::default(),
        None,
        build_default_http_client().expect("client"),
        HttpResponseCache::new(Duration::from_secs(0)),
    );

    let mut det = detection();
    let err = enricher.enrich(&mut det).await.expect_err("unknown issuer");
    let debug = format!("{err:?}");
    assert!(
        debug.contains("UnknownIssuer") || debug.contains("unknown issuer"),
        "expected an unknown-issuer error, got {debug}"
    );
    assert!(det.header.enrichments.is_none());
}
