//! TLS trust roots shared by the crate's outbound clients.
//!
//! Outbound TLS clients trust the operating system's certificate store.
//! Operators select the files with `SSL_CERT_FILE` and `SSL_CERT_DIR`; the
//! platform store is used otherwise.

use std::sync::OnceLock;

use rustls::pki_types::CertificateDer;

/// Certificates from the operating system's root store, loaded once per
/// process.
///
/// Set `SSL_CERT_FILE` to a PEM bundle or `SSL_CERT_DIR` to a colon-separated
/// list of directories to override the platform store. An empty store logs one
/// warning and leaves the slice empty, so plaintext connections still work and
/// HTTPS fails with an unknown-issuer error.
pub fn system_roots() -> &'static [CertificateDer<'static>] {
    static ROOTS: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();
    ROOTS.get_or_init(load_system_roots)
}

/// The same roots as [`system_roots`], converted to reqwest certificates and
/// cached once per process.
pub(crate) fn reqwest_roots() -> &'static [reqwest::Certificate] {
    static ROOTS: OnceLock<Vec<reqwest::Certificate>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        system_roots()
            .iter()
            .filter_map(|cert| match reqwest::Certificate::from_der(cert.as_ref()) {
                Ok(cert) => Some(cert),
                Err(err) => {
                    tracing::warn!("ignoring an unparsable system root certificate: {err}");
                    None
                }
            })
            .collect()
    })
}

fn load_system_roots() -> Vec<CertificateDer<'static>> {
    let result = rustls_native_certs::load_native_certs();
    if result.certs.is_empty() {
        tracing::warn!(
            "no trusted root certificates found in the system store; install CA certificates or set SSL_CERT_FILE"
        );
    } else {
        for err in result.errors {
            tracing::warn!("failed to load some certificates from the system store: {err}");
        }
    }
    result.certs
}
