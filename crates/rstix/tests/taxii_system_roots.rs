//! `ServerTrustPolicy::SystemRoots` against a CA selected by `SSL_CERT_FILE`.
//!
//! The system root store is cached per process, so this lives in its own test
//! binary with one test.

use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rstix::taxii::{ServerTrustPolicy, TaxiiClient, TaxiiClientConfig};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn mint_ca() -> (String, Issuer<'static, KeyPair>) {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params
        .distinguished_name
        .push(DnType::CommonName, "rstix-system-roots-test-ca");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().expect("ca key");
    let cert = params.self_signed(&key).expect("ca cert");
    (cert.pem(), Issuer::new(params, key))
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
                let body = br#"{"title":"system roots test server","api_roots":[]}"#;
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

#[tokio::test]
async fn system_roots_trust_a_ca_from_ssl_cert_file() {
    let (ca_pem, issuer) = mint_ca();
    let (leaf, key) = mint_leaf(&["127.0.0.1"], &issuer);
    let port = spawn_tls(vec![leaf], key).await;

    let path = std::env::temp_dir().join(format!(
        "rstix-system-roots-{}-{port}.pem",
        std::process::id()
    ));
    std::fs::write(&path, ca_pem).expect("write ca pem");
    // SAFETY: this test binary has a single test, so no other test reads the
    // environment concurrently.
    unsafe { std::env::set_var("SSL_CERT_FILE", &path) };

    let client = TaxiiClient::new(
        TaxiiClientConfig::new(format!("https://127.0.0.1:{port}/"))
            .server_trust(ServerTrustPolicy::SystemRoots)
            .timeout(std::time::Duration::from_secs(10)),
    )
    .expect("client");
    let discovery = client.discover().await.expect("system roots discovery");
    assert_eq!(discovery.title, "system roots test server");

    std::fs::remove_file(&path).ok();
}
