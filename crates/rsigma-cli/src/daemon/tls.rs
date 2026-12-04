//! Server-side TLS termination for the daemon API listener.
//!
//! This module loads PEM-encoded certificates and keys from disk, builds a
//! `rustls::ServerConfig` with the `aws-lc-rs` provider (matching the rest
//! of the rsigma TLS surface), and exposes a small `TlsState` handle that
//! the daemon hot-reload path can swap in-place without dropping inflight
//! connections.
//!
//! Inspecting certificate expiry uses `x509-parser` so we can emit a single
//! WARN at startup when the leaf certificate expires within 30 days and
//! keep the `rsigma_tls_certificate_expiry_seconds` Prometheus gauge in
//! sync with the active certificate.
//!
//! Gated behind the `daemon-tls` Cargo feature.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use x509_parser::prelude::FromDer;

use crate::tls_policy::TlsKxPolicy;

/// Operator-supplied configuration assembled from CLI flags.
///
/// `cert_path` / `key_path` are required; the rest are optional.
/// Validation (loopback bypass, `--allow-plaintext`, file existence)
/// happens at `TlsState::from_paths` and `enforce_plaintext_policy`.
#[derive(Debug, Clone)]
pub struct TlsCliConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub key_password: Option<String>,
    pub client_ca_path: Option<PathBuf>,
    pub min_version: TlsMinVersion,
    pub kx_policy: TlsKxPolicy,
}

/// Minimum TLS protocol version accepted by the server.
///
/// Default is TLS 1.3. Operators can drop to TLS 1.2 for legacy agents
/// (Fluent Bit on old distros, ancient OpenSSL builds) by passing
/// `--tls-min-version 1.2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMinVersion {
    V1_2,
    #[default]
    V1_3,
}

impl std::str::FromStr for TlsMinVersion {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "1.2" | "tls1.2" | "TLS1.2" => Ok(Self::V1_2),
            "1.3" | "tls1.3" | "TLS1.3" => Ok(Self::V1_3),
            other => Err(format!(
                "invalid --tls-min-version '{other}', expected '1.2' or '1.3'"
            )),
        }
    }
}

/// Live TLS state shared between the accept loop and the SIGHUP reload path.
///
/// The `ArcSwap` holds the active `rustls::ServerConfig` so the reload path
/// can publish a new chain atomically without coordinating with in-flight
/// handshakes or connections. The CLI args are kept around so SIGHUP knows
/// where to read replacement certs from.
#[derive(Clone)]
pub struct TlsState {
    /// Atomically swappable `ServerConfig` used by every new handshake.
    pub config: Arc<ArcSwap<ServerConfig>>,
    /// Original CLI config so the reload path can re-read cert/key
    /// from disk on every `POST /api/v1/reload`, file-watcher event,
    /// or SIGHUP (the three triggers all funnel through the daemon's
    /// central reload task).
    pub cli: TlsCliConfig,
    /// Unix timestamp (seconds) at which the active cert expires. Updated
    /// on every successful reload so the Prometheus gauge stays accurate.
    pub expiry_unix: Arc<std::sync::atomic::AtomicI64>,
}

impl TlsState {
    /// Build a fresh `TlsState` from operator-supplied paths.
    pub fn from_paths(cli: TlsCliConfig) -> Result<Self, TlsError> {
        let config = build_server_config(&cli)?;
        let expiry = read_cert_expiry(&cli.cert_path)?;
        Ok(Self {
            config: Arc::new(ArcSwap::from_pointee(config)),
            cli,
            expiry_unix: Arc::new(std::sync::atomic::AtomicI64::new(expiry)),
        })
    }

    /// Re-read cert/key from disk and atomically swap the active config.
    ///
    /// Returns the new expiry timestamp so callers can update the
    /// Prometheus gauge. The previous config remains active if the
    /// reload fails, mirroring the rules-reload contract. Invoked
    /// cross-platform from the central reload task on every reload
    /// trigger (SIGHUP, file-watcher, `POST /api/v1/reload`).
    pub fn reload(&self) -> Result<i64, TlsError> {
        let new_config = build_server_config(&self.cli)?;
        let new_expiry = read_cert_expiry(&self.cli.cert_path)?;
        self.config.store(Arc::new(new_config));
        self.expiry_unix
            .store(new_expiry, std::sync::atomic::Ordering::Relaxed);
        Ok(new_expiry)
    }
}

/// Errors that can be produced while loading or parsing TLS material.
#[derive(Debug)]
pub enum TlsError {
    Io(io::Error, PathBuf),
    NoCertificates(PathBuf),
    NoPrivateKey(PathBuf),
    EncryptedKeyUnsupported(PathBuf),
    Rustls(rustls::Error),
    InvalidClientCa(PathBuf, String),
    InvalidCertificate(PathBuf, String),
    KxPolicyNeedsTls13(TlsKxPolicy),
    Cnsa2Certificate {
        path: PathBuf,
        index: usize,
        reason: String,
    },
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e, p) => write!(f, "I/O error reading {}: {e}", p.display()),
            Self::NoCertificates(p) => write!(f, "no certificates found in {}", p.display()),
            Self::NoPrivateKey(p) => write!(f, "no private key found in {}", p.display()),
            Self::EncryptedKeyUnsupported(p) => write!(
                f,
                "encrypted private key in {} is not supported yet; decrypt with `openssl rsa -in key.pem -out key-decrypted.pem` first",
                p.display()
            ),
            Self::Rustls(e) => write!(f, "rustls error: {e}"),
            Self::InvalidClientCa(p, e) => {
                write!(f, "invalid client CA bundle {}: {e}", p.display())
            }
            Self::InvalidCertificate(p, e) => {
                write!(f, "invalid certificate {}: {e}", p.display())
            }
            Self::KxPolicyNeedsTls13(policy) => write!(
                f,
                "--tls-kx-policy {policy} requires --tls-min-version 1.3; TLS 1.2 cannot negotiate ML-KEM"
            ),
            Self::Cnsa2Certificate {
                path,
                index,
                reason,
            } => write!(
                f,
                "certificate #{index} in {} is not CNSA 2.0 compliant: {reason}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for TlsError {}

/// Reject a post-quantum policy combined with a TLS 1.2 minimum.
fn check_kx_policy(min_version: TlsMinVersion, policy: TlsKxPolicy) -> Result<(), TlsError> {
    if min_version == TlsMinVersion::V1_2 && policy != TlsKxPolicy::PreferPq {
        return Err(TlsError::KxPolicyNeedsTls13(policy));
    }
    Ok(())
}

/// Check every certificate in `certs` against the CNSA 2.0 certificate rules:
/// an ECDSA P-384 or ML-DSA-87 subject public key and an ecdsa-with-SHA384 or
/// ML-DSA-87 signature algorithm.
fn check_cnsa2_chain(certs: &[CertificateDer<'_>]) -> Result<(), (usize, String)> {
    const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    const SECP384R1: &str = "1.3.132.0.34";
    const ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
    const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

    for (index, der) in certs.iter().enumerate() {
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der.as_ref())
            .map_err(|e| (index, format!("cannot parse the certificate: {e}")))?;
        let spki = cert.public_key();
        let key_oid = spki.algorithm.algorithm.to_id_string();
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|params| params.as_oid().ok())
            .map(|oid| oid.to_id_string());
        let p384 = key_oid == EC_PUBLIC_KEY && curve.as_deref() == Some(SECP384R1);
        if !p384 && key_oid != ML_DSA_87 {
            let curve = curve.map(|curve| format!(" ({curve})")).unwrap_or_default();
            return Err((
                index,
                format!(
                    "subject public key is {key_oid}{curve}, expected ECDSA P-384 or ML-DSA-87"
                ),
            ));
        }
        let signature_oid = cert.signature_algorithm.algorithm.to_id_string();
        if signature_oid != ECDSA_WITH_SHA384 && signature_oid != ML_DSA_87 {
            return Err((
                index,
                format!(
                    "signature algorithm is {signature_oid}, expected ecdsa-with-SHA384 or ML-DSA-87"
                ),
            ));
        }
    }
    Ok(())
}

/// The crypto provider the listener uses for `policy`.
fn server_provider(policy: TlsKxPolicy) -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(policy.provider())
}

/// Build a `rustls::ServerConfig` from the CLI config.
fn build_server_config(cli: &TlsCliConfig) -> Result<ServerConfig, TlsError> {
    if cli.key_password.is_some() {
        return Err(TlsError::EncryptedKeyUnsupported(cli.key_path.clone()));
    }

    check_kx_policy(cli.min_version, cli.kx_policy)?;

    let certs = load_certs(&cli.cert_path)?;
    if cli.kx_policy == TlsKxPolicy::Cnsa2 {
        check_cnsa2_chain(&certs).map_err(|(index, reason)| TlsError::Cnsa2Certificate {
            path: cli.cert_path.clone(),
            index,
            reason,
        })?;
    }
    let key = load_private_key(&cli.key_path)?;

    let provider = server_provider(cli.kx_policy);

    let protocol_versions: &[&rustls::SupportedProtocolVersion] = match cli.min_version {
        TlsMinVersion::V1_2 => rustls::ALL_VERSIONS,
        TlsMinVersion::V1_3 => &[&rustls::version::TLS13],
    };

    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions)
        .map_err(TlsError::Rustls)?;

    let builder = if let Some(ca_path) = cli.client_ca_path.as_ref() {
        let roots = load_client_ca_roots(ca_path)?;
        // Use the listener's provider for mTLS verification too, so client
        // chains are held to the same algorithms as server chains.
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            server_provider(cli.kx_policy),
        )
        .build()
        .map_err(|e| TlsError::InvalidClientCa(ca_path.clone(), e.to_string()))?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };

    let mut config = builder
        .with_single_cert(certs, key)
        .map_err(TlsError::Rustls)?;

    // Advertise both HTTP/2 (for OTLP/gRPC and modern HTTP/2 clients) and
    // HTTP/1.1 (for legacy REST clients and OTLP/HTTP/1.1 agents).
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(config)
}

/// Read a PEM bundle of one or more certificates.
///
/// Uses the `PemObject` API from `rustls-pki-types` directly. The
/// `rustls-pemfile` crate is unmaintained as of RUSTSEC-2025-0134 and
/// was always a thin wrapper around this same code; consuming it
/// straight from `rustls-pki-types` avoids the advisory without
/// changing behavior.
fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(|e| pem_error_to_tls(e, path))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_error_to_tls(e, path))?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificates(path.to_path_buf()));
    }
    Ok(certs)
}

/// Read a PEM-encoded private key (PKCS#8, RSA, or SEC1/EC).
fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => TlsError::NoPrivateKey(path.to_path_buf()),
        other => pem_error_to_tls(other, path),
    })
}

/// Load a PEM bundle of trusted CA certificates for mTLS verification.
fn load_client_ca_roots(path: &Path) -> Result<RootCertStore, TlsError> {
    let certs = load_certs(path)?;
    let mut roots = RootCertStore::empty();
    for (idx, cert) in certs.into_iter().enumerate() {
        roots.add(cert).map_err(|e| {
            TlsError::InvalidClientCa(path.to_path_buf(), format!("cert #{idx}: {e}"))
        })?;
    }
    Ok(roots)
}

/// Translate a `rustls-pki-types` PEM error to our `TlsError` variant,
/// preserving the source path so the operator-facing message names the
/// file that failed.
fn pem_error_to_tls(err: rustls::pki_types::pem::Error, path: &Path) -> TlsError {
    match err {
        rustls::pki_types::pem::Error::Io(io_err) => TlsError::Io(io_err, path.to_path_buf()),
        other => TlsError::InvalidCertificate(path.to_path_buf(), other.to_string()),
    }
}

/// Read the leaf certificate from `path` and return its `not_after` as a
/// Unix timestamp.
pub fn read_cert_expiry(path: &Path) -> Result<i64, TlsError> {
    let certs = load_certs(path)?;
    let leaf = certs
        .first()
        .ok_or_else(|| TlsError::NoCertificates(path.to_path_buf()))?;
    let (_, parsed) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| TlsError::InvalidCertificate(path.to_path_buf(), e.to_string()))?;
    Ok(parsed.validity().not_after.timestamp())
}

/// Handshakes in progress at once. Past this the listener stops accepting
/// TCP connections until a handshake finishes or times out.
pub const MAX_PENDING_HANDSHAKES: usize = 256;

/// Counters the TLS listener reports into.
#[derive(Clone)]
pub struct TlsListenerMetrics {
    /// Open TLS connections.
    pub active_connections: Arc<prometheus::IntGauge>,
    /// Failed handshakes, by `reason` (`timeout` or `error`).
    pub handshake_failures: prometheus::IntCounterVec,
    /// Completed handshakes, by negotiated key exchange group.
    pub handshakes: prometheus::IntCounterVec,
}

impl TlsListenerMetrics {
    /// Metrics that are not registered anywhere, for listeners outside the
    /// daemon.
    #[cfg(feature = "mcp")]
    pub fn unregistered(prefix: &str) -> Self {
        Self {
            active_connections: Arc::new(
                prometheus::IntGauge::new(
                    format!("{prefix}_tls_active_connections"),
                    "Active TLS connections",
                )
                .expect("valid gauge"),
            ),
            handshake_failures: prometheus::IntCounterVec::new(
                prometheus::Opts::new(
                    format!("{prefix}_tls_handshake_failures_total"),
                    "Failed TLS handshakes",
                ),
                &["reason"],
            )
            .expect("valid counter"),
            handshakes: prometheus::IntCounterVec::new(
                prometheus::Opts::new(
                    format!("{prefix}_tls_handshakes_total"),
                    "Completed TLS handshakes by negotiated key exchange group",
                ),
                &["kx_group"],
            )
            .expect("valid counter"),
        }
    }
}

/// An `axum::serve::Listener` that terminates TLS.
///
/// A background task accepts TCP connections and runs each handshake in its
/// own task, bounded by [`MAX_PENDING_HANDSHAKES`] and a per-handshake
/// timeout, so a client that connects and never sends a `ClientHello` holds
/// one slot for at most the timeout instead of blocking every other client.
/// `accept` hands out connections whose handshake completed.
///
/// The active `ServerConfig` is loaded from the shared `ArcSwap` for every
/// new connection, so a certificate reload takes effect on the next handshake
/// without dropping in-flight TLS connections.
pub struct RustlsListener {
    local_addr: SocketAddr,
    ready: mpsc::Receiver<(TrackedTlsStream, SocketAddr)>,
    acceptor: tokio::task::JoinHandle<()>,
}

impl RustlsListener {
    pub fn new(
        tcp: TcpListener,
        config: Arc<ArcSwap<ServerConfig>>,
        metrics: TlsListenerMetrics,
        handshake_timeout: Duration,
    ) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        for group in &config.load().crypto_provider().kx_groups {
            metrics
                .handshakes
                .with_label_values(&[kx_group_label(Some(group.name()))])
                .inc_by(0);
        }
        let (tx, ready) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let acceptor = tokio::spawn(accept_loop(tcp, config, metrics, handshake_timeout, tx));
        Ok(Self {
            local_addr,
            ready,
            acceptor,
        })
    }
}

impl Drop for RustlsListener {
    fn drop(&mut self) {
        self.acceptor.abort();
    }
}

/// The IANA TLS Supported Groups name for a negotiated group.
fn kx_group_label(group: Option<rustls::NamedGroup>) -> &'static str {
    match group {
        Some(rustls::NamedGroup::X25519MLKEM768) => "X25519MLKEM768",
        Some(rustls::NamedGroup::secp256r1MLKEM768) => "SecP256r1MLKEM768",
        Some(rustls::NamedGroup::MLKEM768) => "MLKEM768",
        Some(rustls::NamedGroup::MLKEM1024) => "MLKEM1024",
        Some(rustls::NamedGroup::X25519) => "x25519",
        Some(rustls::NamedGroup::secp256r1) => "secp256r1",
        Some(rustls::NamedGroup::secp384r1) => "secp384r1",
        Some(_) => "other",
        None => "none",
    }
}

async fn accept_loop(
    tcp: TcpListener,
    config: Arc<ArcSwap<ServerConfig>>,
    metrics: TlsListenerMetrics,
    handshake_timeout: Duration,
    ready: mpsc::Sender<(TrackedTlsStream, SocketAddr)>,
) {
    let pending = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    let failures = Arc::new(Mutex::new(FailureLog::default()));
    loop {
        let Ok(permit) = pending.clone().acquire_owned().await else {
            return;
        };
        let (stream, peer) = tokio::select! {
            accepted = tcp.accept() => match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(error = %e, "TCP accept failed, retrying after backoff");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = ready.closed() => return,
        };
        let acceptor = TlsAcceptor::from(config.load_full());
        let metrics = metrics.clone();
        let ready = ready.clone();
        let failures = failures.clone();
        tokio::spawn(async move {
            let reason = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream))
                .await
            {
                Ok(Ok(tls)) => {
                    metrics.active_connections.inc();
                    let group = tls
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .map(|group| group.name());
                    metrics
                        .handshakes
                        .with_label_values(&[kx_group_label(group)])
                        .inc();
                    let stream = TrackedTlsStream {
                        inner: tls,
                        counter: metrics.active_connections.clone(),
                    };
                    let _ = ready.send((stream, peer)).await;
                    drop(permit);
                    return;
                }
                Ok(Err(e)) => {
                    let suppressed = failures.lock().unwrap_or_else(|e| e.into_inner()).record();
                    if let Some(suppressed) = suppressed {
                        tracing::warn!(peer = %peer, error = %e, suppressed, "TLS handshake failed");
                    }
                    "error"
                }
                Err(_) => {
                    let suppressed = failures.lock().unwrap_or_else(|e| e.into_inner()).record();
                    if let Some(suppressed) = suppressed {
                        tracing::warn!(
                            peer = %peer,
                            timeout = ?handshake_timeout,
                            suppressed,
                            "TLS handshake timed out"
                        );
                    }
                    "timeout"
                }
            };
            metrics
                .handshake_failures
                .with_label_values(&[reason])
                .inc();
            drop(permit);
        });
    }
}

/// Folds handshake failure warnings into at most one per interval, so a
/// flood of bad clients cannot flood the log.
#[derive(Default)]
struct FailureLog {
    last_warn: Option<std::time::Instant>,
    suppressed: u64,
}

impl FailureLog {
    const INTERVAL: Duration = Duration::from_secs(10);

    /// Returns the failures suppressed since the last warning when this one
    /// should be logged, or `None` to suppress it.
    fn record(&mut self) -> Option<u64> {
        let now = std::time::Instant::now();
        if self
            .last_warn
            .is_some_and(|last| now.duration_since(last) < Self::INTERVAL)
        {
            self.suppressed += 1;
            return None;
        }
        self.last_warn = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

impl axum::serve::Listener for RustlsListener {
    type Io = TrackedTlsStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(conn) => conn,
            // The accept task only ends when this listener is dropped.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// `TlsStream<TcpStream>` wrapper that decrements the active-connection
/// gauge on drop. The gauge sits on the hot path so we use a cheap
/// `IntGauge` rather than a histogram.
pub struct TrackedTlsStream {
    inner: TlsStream<tokio::net::TcpStream>,
    counter: Arc<prometheus::IntGauge>,
}

impl Drop for TrackedTlsStream {
    fn drop(&mut self) {
        self.counter.dec();
    }
}

impl tokio::io::AsyncRead for TrackedTlsStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TrackedTlsStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, RsaKeySize};

    fn tls_config(cert: PathBuf, key: PathBuf, kx_policy: TlsKxPolicy) -> TlsCliConfig {
        TlsCliConfig {
            cert_path: cert,
            key_path: key,
            key_password: None,
            client_ca_path: None,
            min_version: TlsMinVersion::V1_3,
            kx_policy,
        }
    }

    fn mint_leaf(
        leaf_alg: &'static rcgen::SignatureAlgorithm,
        ca_alg: &'static rcgen::SignatureAlgorithm,
    ) -> CertificateDer<'static> {
        let ca_key = KeyPair::generate_for(ca_alg).expect("ca key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let _ = ca_params.self_signed(&ca_key).expect("ca cert");
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate_for(leaf_alg).expect("leaf key");
        let leaf_params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("leaf params");
        leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf cert")
            .der()
            .clone()
    }

    fn mint_rsa3072_leaf() -> CertificateDer<'static> {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("ca key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let _ = ca_params.self_signed(&ca_key).expect("ca cert");
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_3072)
            .expect("rsa leaf key");
        let leaf_params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("leaf params");
        leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf cert")
            .der()
            .clone()
    }

    fn mint_p384_leaf_and_p256_intermediate() -> Vec<CertificateDer<'static>> {
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("root key");
        let mut root_params = CertificateParams::new(Vec::<String>::new()).expect("root params");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let _ = root_params.self_signed(&root_key).expect("root cert");
        let root_issuer = Issuer::new(root_params, root_key);

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("leaf key");
        let leaf_params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("leaf params");
        let leaf = leaf_params
            .signed_by(&leaf_key, &root_issuer)
            .expect("leaf cert")
            .der()
            .clone();

        let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("inter key");
        let mut inter_params = CertificateParams::new(Vec::<String>::new()).expect("inter params");
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let intermediate = inter_params
            .signed_by(&inter_key, &root_issuer)
            .expect("intermediate cert")
            .der()
            .clone();

        vec![leaf, intermediate]
    }

    #[test]
    fn parse_min_version() {
        assert_eq!("1.2".parse::<TlsMinVersion>().unwrap(), TlsMinVersion::V1_2);
        assert_eq!("1.3".parse::<TlsMinVersion>().unwrap(), TlsMinVersion::V1_3);
        assert!("1.1".parse::<TlsMinVersion>().is_err());
    }

    #[test]
    fn missing_cert_file_is_clear_error() {
        let cli = tls_config(
            PathBuf::from("/nonexistent/cert.pem"),
            PathBuf::from("/nonexistent/key.pem"),
            TlsKxPolicy::PreferPq,
        );
        let err = TlsState::from_paths(cli).err().expect("expected an error");
        assert!(matches!(err, TlsError::Io(_, _)));
    }

    #[test]
    fn default_server_config_prefers_hybrid_ml_kem() {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let key = KeyPair::generate().expect("key");
        let params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let cert = params.self_signed(&key).expect("cert");
        let config = ServerConfig::builder_with_provider(server_provider(TlsKxPolicy::PreferPq))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("server config");
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn encrypted_key_is_rejected_with_guidance() {
        let mut cli = tls_config(
            PathBuf::from("/nonexistent/cert.pem"),
            PathBuf::from("/nonexistent/key.pem"),
            TlsKxPolicy::PreferPq,
        );
        cli.key_password = Some("hunter2".to_string());
        let err = TlsState::from_paths(cli).err().expect("expected an error");
        assert!(matches!(err, TlsError::EncryptedKeyUnsupported(_)));
        assert!(err.to_string().contains("openssl"));
    }

    #[test]
    fn kx_group_labels_match_iana_names() {
        for (group, label) in [
            (rustls::NamedGroup::X25519, "x25519"),
            (rustls::NamedGroup::secp256r1, "secp256r1"),
            (rustls::NamedGroup::secp384r1, "secp384r1"),
            (rustls::NamedGroup::X25519MLKEM768, "X25519MLKEM768"),
            (rustls::NamedGroup::secp256r1MLKEM768, "SecP256r1MLKEM768"),
            (rustls::NamedGroup::MLKEM768, "MLKEM768"),
            (rustls::NamedGroup::MLKEM1024, "MLKEM1024"),
            (rustls::NamedGroup::secp521r1, "other"),
        ] {
            assert_eq!(kx_group_label(Some(group)), label);
        }
        assert_eq!(kx_group_label(None), "none");
    }

    #[test]
    fn cnsa2_accepts_a_p384_chain() {
        let leaf = mint_leaf(
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        );
        check_cnsa2_chain(&[leaf]).expect("P-384 with SHA-384");
    }

    #[test]
    fn cnsa2_accepts_an_ml_dsa_87_chain() {
        let leaf = mint_leaf(&rcgen::PKCS_ML_DSA_87, &rcgen::PKCS_ML_DSA_87);
        check_cnsa2_chain(&[leaf]).expect("ML-DSA-87");
    }

    #[test]
    fn cnsa2_rejects_a_p384_leaf_signed_by_a_p256_key() {
        let leaf = mint_leaf(
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        );
        let (index, reason) = check_cnsa2_chain(&[leaf]).unwrap_err();
        assert_eq!(index, 0);
        assert!(reason.contains("signature algorithm"), "{reason}");
    }

    #[test]
    fn cnsa2_rejects_a_p256_intermediate_at_its_index() {
        let chain = mint_p384_leaf_and_p256_intermediate();
        let (index, reason) = check_cnsa2_chain(&chain).unwrap_err();
        assert_eq!(index, 1);
        assert!(reason.contains("subject public key"), "{reason}");
    }

    #[test]
    fn cnsa2_rejects_a_p256_leaf() {
        let leaf = mint_leaf(
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        );
        let (index, _) = check_cnsa2_chain(&[leaf]).unwrap_err();
        assert_eq!(index, 0);
    }

    #[test]
    fn cnsa2_rejects_an_rsa_3072_leaf() {
        let leaf = mint_rsa3072_leaf();
        let (index, reason) = check_cnsa2_chain(&[leaf]).unwrap_err();
        assert_eq!(index, 0);
        assert!(reason.contains("1.2.840.113549.1.1.1"), "{reason}");
    }

    #[test]
    fn cnsa2_rejects_an_ml_dsa_65_leaf() {
        let leaf = mint_leaf(&rcgen::PKCS_ML_DSA_65, &rcgen::PKCS_ML_DSA_65);
        let (index, reason) = check_cnsa2_chain(&[leaf]).unwrap_err();
        assert_eq!(index, 0);
        assert!(reason.contains("subject public key"), "{reason}");
    }

    #[test]
    fn cnsa2_client_verifier_accepts_a_p384_client_certificate() {
        use rcgen::ExtendedKeyUsagePurpose;
        use rustls::pki_types::UnixTime;

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let client_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            server_provider(TlsKxPolicy::Cnsa2),
        )
        .build()
        .unwrap();
        verifier
            .verify_client_cert(&client_cert.der().clone(), &[], UnixTime::now())
            .expect("P-384 client certificate");
    }

    #[test]
    fn post_quantum_policies_require_tls13() {
        for policy in [TlsKxPolicy::RequirePq, TlsKxPolicy::Cnsa2] {
            let err = check_kx_policy(TlsMinVersion::V1_2, policy).unwrap_err();
            assert!(matches!(err, TlsError::KxPolicyNeedsTls13(_)));
            assert!(err.to_string().contains("requires --tls-min-version 1.3"));
            check_kx_policy(TlsMinVersion::V1_3, policy).expect("TLS 1.3");
        }
        check_kx_policy(TlsMinVersion::V1_2, TlsKxPolicy::PreferPq).expect("TLS 1.2 allowed");
    }
}
