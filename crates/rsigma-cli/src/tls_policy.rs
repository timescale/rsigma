//! TLS trust roots and client key exchange policy for outbound connections.
//!
//! Outbound TLS clients trust the operating system's certificate store.
//! Operators select the files with `SSL_CERT_FILE` and `SSL_CERT_DIR`; the
//! platform store is used otherwise.

use std::sync::{Arc, OnceLock};

use rustls::pki_types::CertificateDer;

/// Certificates from the operating system's root store, loaded once per
/// process.
///
/// Set `SSL_CERT_FILE` to a PEM bundle or `SSL_CERT_DIR` to a colon-separated
/// list of directories to override the platform store. An empty store logs one
/// warning and leaves the slice empty, so plaintext connections still work and
/// HTTPS fails with an unknown-issuer error.
pub(crate) fn system_roots() -> &'static [CertificateDer<'static>] {
    static ROOTS: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();
    ROOTS.get_or_init(load_system_roots)
}

/// The ureq TLS configuration every CLI agent uses: the process-default
/// provider with the system root store.
pub(crate) fn ureq_tls_config() -> ureq::tls::TlsConfig {
    let roots: Vec<ureq::tls::Certificate<'static>> = system_roots()
        .iter()
        .map(|cert| ureq::tls::Certificate::from_der(cert.as_ref()))
        .collect();
    ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)))
        .build()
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

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    #[test]
    fn aws_lc_rs_default_kx_groups_prefer_hybrid_ml_kem() {
        assert_eq!(
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS[0].name(),
            NamedGroup::X25519MLKEM768
        );
    }
}
