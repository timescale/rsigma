//! TLS / trust-policy tests (not exercisable over wiremock HTTP).

use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rstix::taxii::{
    ServerTrustPolicy, SpkiPin, TaxiiClient, TaxiiClientConfig, TlsaCache, build_rustls_config,
};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ServerConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn build_rustls_config_succeeds_for_all_policies() {
    build_rustls_config(&ServerTrustPolicy::SystemRoots, &TlsaCache::default(), None)
        .expect("system roots");
    let pin = SpkiPin::from_hex(&"ab".repeat(32)).expect("pin");
    build_rustls_config(
        &ServerTrustPolicy::PinnedSpki(vec![pin.clone()]),
        &TlsaCache::default(),
        None,
    )
    .expect("pinned spki");
    build_rustls_config(
        &ServerTrustPolicy::PinnedSpkiOnly(vec![pin]),
        &TlsaCache::default(),
        None,
    )
    .expect("pin only");
    build_rustls_config(&ServerTrustPolicy::Dane, &TlsaCache::default(), None).expect("dane");
}

#[test]
fn spki_pin_parses_valid_hex() {
    SpkiPin::from_hex(&"ab".repeat(32)).expect("pin");
}

#[test]
fn build_rustls_config_with_pem_client_auth() {
    let cert_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/taxii-live/fixtures/certs");
    let cert_pem = std::fs::read(cert_dir.join("client.pem")).ok();
    let key_pem = std::fs::read(cert_dir.join("client-key.pem")).ok();
    if cert_pem.is_none() || key_pem.is_none() {
        eprintln!("skip build_rustls_config_with_pem_client_auth: live harness certs missing");
        return;
    }
    let client_cert =
        rstix::taxii::ClientCertificate::from_pem(&cert_pem.unwrap(), &key_pem.unwrap())
            .expect("client cert");
    build_rustls_config(
        &ServerTrustPolicy::PinnedSpkiOnly(vec![SpkiPin::from_hex(&"ab".repeat(32)).expect("pin")]),
        &TlsaCache::default(),
        Some(&client_cert),
    )
    .expect("rustls config with client auth");
}

#[test]
fn client_certificate_from_pem_rejects_garbage() {
    let err = rstix::taxii::ClientCertificate::from_pem(b"not-a-cert", b"not-a-key")
        .expect_err("invalid pem");
    assert!(matches!(
        err,
        rstix::taxii::TaxiiError::InvalidClientCertificate { .. }
    ));
}

struct Ca {
    issuer: Issuer<'static, KeyPair>,
}

fn mint_ca() -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params
        .distinguished_name
        .push(DnType::CommonName, "rstix-tls-test-ca");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().expect("ca key");
    let _ = params.self_signed(&key).expect("ca cert");
    Ca {
        issuer: Issuer::new(params, key),
    }
}

fn mint_leaf(names: &[&str], ca: &Ca) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let params = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("leaf params");
    let key = KeyPair::generate().expect("leaf key");
    let cert = params.signed_by(&key, &ca.issuer).expect("leaf cert");
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

fn spki_pin(cert: &CertificateDer<'_>) -> SpkiPin {
    let spki = rustls_webpki::EndEntityCert::try_from(cert)
        .expect("end entity")
        .subject_public_key_info();
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(spki) {
        hex.push_str(&format!("{byte:02x}"));
    }
    SpkiPin::from_hex(&hex).expect("spki pin")
}

fn provider_with_group(group: &'static dyn rustls::crypto::SupportedKxGroup) -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![group];
    provider
}

/// Serve one TAXII discovery response over TLS restricted to `group`.
async fn spawn_tls(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    group: &'static dyn rustls::crypto::SupportedKxGroup,
) -> u16 {
    let config = ServerConfig::builder_with_provider(Arc::new(provider_with_group(group)))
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
                let body = br#"{"title":"TLS group test server","api_roots":[]}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/taxii+json;version=2.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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

async fn discover(port: u16, pin: SpkiPin) -> rstix::taxii::TaxiiDiscovery {
    TaxiiClient::new(
        TaxiiClientConfig::new(format!("https://127.0.0.1:{port}/"))
            .server_trust(ServerTrustPolicy::PinnedSpkiOnly(vec![pin]))
            .timeout(std::time::Duration::from_secs(10)),
    )
    .expect("client")
    .discover()
    .await
    .expect("discovery")
}

#[tokio::test]
async fn hybrid_ml_kem_only_server_serves_a_pinned_client() {
    let ca = mint_ca();
    let (leaf, key) = mint_leaf(&["127.0.0.1"], &ca);
    let pin = spki_pin(&leaf);
    let port = spawn_tls(vec![leaf], key, kx_group::X25519MLKEM768).await;
    let discovery = discover(port, pin).await;
    assert_eq!(discovery.title, "TLS group test server");
}

#[tokio::test]
async fn classical_x25519_only_server_still_serves_a_pinned_client() {
    let ca = mint_ca();
    let (leaf, key) = mint_leaf(&["127.0.0.1"], &ca);
    let pin = spki_pin(&leaf);
    let port = spawn_tls(vec![leaf], key, kx_group::X25519).await;
    let discovery = discover(port, pin).await;
    assert_eq!(discovery.title, "TLS group test server");
}

#[test]
fn default_client_offers_hybrid_ml_kem_first() {
    let config = build_rustls_config(&ServerTrustPolicy::SystemRoots, &TlsaCache::default(), None)
        .expect("config");
    assert_eq!(
        config.crypto_provider().kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );
}
