//! TLS trust roots and client key exchange policy for outbound connections.
//!
//! Outbound TLS clients trust the operating system's certificate store.
//! Operators select the files with `SSL_CERT_FILE` and `SSL_CERT_DIR`; the
//! platform store is used otherwise.

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm};
use rustls::{SignatureScheme, crypto::WebPkiSupportedAlgorithms};
use rustls_webpki::aws_lc_rs as webpki_algs;

/// CNSA 2.0 certificate and handshake signature algorithms.
const CNSA2_SIGNATURE_ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] =
    &[webpki_algs::ECDSA_P384_SHA384, webpki_algs::ML_DSA_87];

/// The TLS signature schemes that map to the CNSA 2.0 algorithms.
const CNSA2_SIGNATURE_MAPPING: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] = &[
    (
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[webpki_algs::ECDSA_P384_SHA384],
    ),
    (SignatureScheme::ML_DSA_87, &[webpki_algs::ML_DSA_87]),
];

/// Key exchange policy for TLS connections.
///
/// All three policies are fixed for the process lifetime. `prefer-pq` advertises
/// hybrid ML-KEM first and still reaches classical peers; `require-pq` accepts
/// only post-quantum groups; `cnsa2` restricts key exchange, cipher suites, and
/// certificate signature algorithms to CNSA 2.0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsKxPolicy {
    PreferPq,
    RequirePq,
    Cnsa2,
}

impl TlsKxPolicy {
    /// The policy name as it appears on the command line and in config files.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PreferPq => "prefer-pq",
            Self::RequirePq => "require-pq",
            Self::Cnsa2 => "cnsa2",
        }
    }

    /// Parse `value`, naming `flag` in the error message.
    pub(crate) fn parse(flag: &str, value: &str) -> Result<Self, String> {
        Self::from_str(value).map_err(|_| {
            format!("invalid {flag} '{value}', expected 'prefer-pq', 'require-pq', or 'cnsa2'")
        })
    }

    /// The rustls provider that enforces this policy.
    pub(crate) fn provider(self) -> CryptoProvider {
        let mut provider = aws_lc_rs::default_provider();
        match self {
            Self::PreferPq => {
                provider.kx_groups = vec![
                    aws_lc_rs::kx_group::X25519MLKEM768,
                    aws_lc_rs::kx_group::X25519,
                    aws_lc_rs::kx_group::SECP256R1,
                    aws_lc_rs::kx_group::SECP384R1,
                    aws_lc_rs::kx_group::SECP256R1MLKEM768,
                    aws_lc_rs::kx_group::MLKEM1024,
                ];
            }
            Self::RequirePq => {
                provider.kx_groups = vec![
                    aws_lc_rs::kx_group::X25519MLKEM768,
                    aws_lc_rs::kx_group::SECP256R1MLKEM768,
                    aws_lc_rs::kx_group::MLKEM1024,
                ];
            }
            Self::Cnsa2 => {
                provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
                provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
                provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
                    all: CNSA2_SIGNATURE_ALGORITHMS,
                    mapping: CNSA2_SIGNATURE_MAPPING,
                };
            }
        }
        provider
    }
}

impl fmt::Display for TlsKxPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TlsKxPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "prefer-pq" => Ok(Self::PreferPq),
            "require-pq" => Ok(Self::RequirePq),
            "cnsa2" => Ok(Self::Cnsa2),
            _ => Err(format!(
                "invalid '{s}', expected 'prefer-pq', 'require-pq', or 'cnsa2'"
            )),
        }
    }
}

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
    use super::*;
    use rustls::NamedGroup;

    fn group_names(policy: TlsKxPolicy) -> Vec<NamedGroup> {
        policy
            .provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect()
    }

    fn suite_names(policy: TlsKxPolicy) -> Vec<rustls::CipherSuite> {
        policy
            .provider()
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect()
    }

    fn signature_names(policy: TlsKxPolicy) -> Vec<SignatureScheme> {
        policy
            .provider()
            .signature_verification_algorithms
            .mapping
            .iter()
            .map(|(scheme, _)| *scheme)
            .collect()
    }

    #[test]
    fn parses_the_three_policies() {
        assert_eq!(
            "prefer-pq".parse::<TlsKxPolicy>().unwrap(),
            TlsKxPolicy::PreferPq
        );
        assert_eq!(
            "require-pq".parse::<TlsKxPolicy>().unwrap(),
            TlsKxPolicy::RequirePq
        );
        assert_eq!("cnsa2".parse::<TlsKxPolicy>().unwrap(), TlsKxPolicy::Cnsa2);
    }

    #[test]
    fn parsing_is_case_sensitive() {
        assert!("Prefer-PQ".parse::<TlsKxPolicy>().is_err());
        assert!("CNSA2".parse::<TlsKxPolicy>().is_err());
    }

    #[test]
    fn parse_error_names_the_flag_and_the_values() {
        let err = TlsKxPolicy::parse("--tls-client-kx-policy", "bogus").unwrap_err();
        assert_eq!(
            err,
            "invalid --tls-client-kx-policy 'bogus', expected 'prefer-pq', 'require-pq', or 'cnsa2'"
        );
    }

    #[test]
    fn prefer_pq_orders_hybrid_first_and_appends_the_other_pq_groups() {
        assert_eq!(
            group_names(TlsKxPolicy::PreferPq),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::MLKEM1024,
            ]
        );
        assert_eq!(
            suite_names(TlsKxPolicy::PreferPq),
            aws_lc_rs::default_provider()
                .cipher_suites
                .iter()
                .map(|suite| suite.suite())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            signature_names(TlsKxPolicy::PreferPq),
            signature_names(TlsKxPolicy::RequirePq)
        );
    }

    #[test]
    fn require_pq_accepts_only_post_quantum_groups() {
        assert_eq!(
            group_names(TlsKxPolicy::RequirePq),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::MLKEM1024,
            ]
        );
        assert_eq!(
            suite_names(TlsKxPolicy::RequirePq),
            aws_lc_rs::default_provider()
                .cipher_suites
                .iter()
                .map(|suite| suite.suite())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn cnsa2_restricts_key_exchange_suites_and_signatures() {
        assert_eq!(group_names(TlsKxPolicy::Cnsa2), vec![NamedGroup::MLKEM1024]);
        assert_eq!(
            suite_names(TlsKxPolicy::Cnsa2),
            vec![rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]
        );
        assert_eq!(
            signature_names(TlsKxPolicy::Cnsa2),
            vec![
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ML_DSA_87,
            ]
        );
        let algorithms = TlsKxPolicy::Cnsa2
            .provider()
            .signature_verification_algorithms;
        assert_eq!(algorithms.all.len(), 2);
        assert_eq!(algorithms.mapping.len(), 2);
        assert_eq!(algorithms.mapping[0].1.len(), 1);
        assert_eq!(algorithms.mapping[1].1.len(), 1);
    }

    #[test]
    fn aws_lc_rs_default_kx_groups_prefer_hybrid_ml_kem() {
        assert_eq!(
            aws_lc_rs::DEFAULT_KX_GROUPS[0].name(),
            NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn policies_display_and_round_trip() {
        for policy in [
            TlsKxPolicy::PreferPq,
            TlsKxPolicy::RequirePq,
            TlsKxPolicy::Cnsa2,
        ] {
            assert_eq!(policy.as_str(), policy.to_string());
            assert_eq!(policy.to_string().parse::<TlsKxPolicy>().unwrap(), policy);
        }
    }
}
