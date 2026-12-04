//! TLS trust roots shared by the crate's outbound clients.
//!
//! Outbound TLS clients trust the operating system's certificate store.
//! Operators select the files with `SSL_CERT_FILE` and `SSL_CERT_DIR`; the
//! platform store is used otherwise.

use std::sync::{Once, OnceLock};

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;

/// Install aws-lc-rs as the process-default rustls provider unless one is
/// already installed.
///
/// The crate's outbound clients build their TLS configs from the process
/// default. An application that installed its own default keeps it; this only
/// fills the gap.
pub(crate) fn ensure_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = aws_lc_rs::default_provider().install_default();
    });
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn aws_lc_rs_default_kx_groups_prefer_hybrid_ml_kem() {
        assert_eq!(
            aws_lc_rs::DEFAULT_KX_GROUPS[0].name(),
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn ensure_crypto_provider_installs_hybrid_first() {
        ensure_crypto_provider();
        let provider = rustls::crypto::CryptoProvider::get_default().expect("provider");
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }
}
