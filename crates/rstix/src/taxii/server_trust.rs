//! Server TLS trust policies: PKIX, SPKI pinning, and DANE (TAXII 2.1 spec section 8.5.2).
//!
//! Default verification follows PKIX (RFC 5280 / RFC 6125). Optional policies:
//!
//! - **SPKI pinning** — [`ServerTrustPolicy::PinnedSpki`] adds a pin check before PKIX;
//!   [`ServerTrustPolicy::PinnedSpkiOnly`] accepts a matching pin **without** hostname (SAN)
//!   or notAfter validation (intentional for self-signed or test pins; see spec section 8.5.2
//!   certificate pinning).
//! - **DANE** — [`ServerTrustPolicy::Dane`] is fail-closed (RFC 7671): missing TLSA data or
//!   non-matching usable records reject the handshake. Usage 3 (DANE-EE) bypasses PKIX and
//!   therefore skips hostname and expiry checks (RFC 7671 §5.1). Usage 2 (DANE-TA) builds the
//!   chain to the TLSA-matched anchor and checks hostname and expiry. Usage 0 (PKIX-TA)
//!   requires the PKIX-validated path itself to pass through a TLSA-matched CA; a matching
//!   certificate the peer sends outside that path does not count.
//!   TLSA (and SRV during [`TaxiiClient::discover_via_srv`]) lookups use DNSSEC validation by
//!   default via [`TaxiiClientConfig::dane_require_dnssec`](super::client::TaxiiClientConfig::dane_require_dnssec) (TAXII spec section 8.5.2 SHOULD);
//!   with it on, only records the resolver proves Secure are used.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};

use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{ServerName, UnixTime};
use rustls::version::{TLS12, TLS13};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};
use rustls_pki_types::CertificateDer as CertDer;

use rustls_pki_types::TrustAnchor;
use rustls_webpki::{EndEntityCert, VerifiedPath};

use super::TaxiiError;
use super::dane::{DaneDecision, TlsaRecord, evaluate_dane, path_matches_pkix_ta, spki_sha256};
use super::tls::ClientCertificate;

/// SHA-256 SPKI pin for certificate pinning.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SpkiPin(pub [u8; 32]);

impl SpkiPin {
    /// Create a pin from a hex-encoded SHA-256 hash (64 hex chars).
    pub fn from_hex(hex: &str) -> Result<Self, TaxiiError> {
        let hex = hex.trim();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(TaxiiError::InvalidServerTrust {
                reason: "SPKI pin must be 64 hex characters".into(),
            });
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| {
                TaxiiError::InvalidServerTrust {
                    reason: "invalid SPKI pin hex".into(),
                }
            })?;
        }
        Ok(Self(out))
    }
}

/// Server certificate trust policy (TAXII 2.1 section 8.5.2; RFC 7671 for DANE).
#[derive(Clone, Default)]
pub enum ServerTrustPolicy {
    /// The operating system's certificate store (default).
    #[default]
    SystemRoots,
    /// Require SPKI SHA-256 pins (checked in addition to PKIX).
    PinnedSpki(Vec<SpkiPin>),
    /// Validate via TLSA (RFC 7671). Fail-closed when TLSA is missing or no record matches.
    /// DNSSEC on TLSA prefetch: [`TaxiiClientConfig::dane_require_dnssec`](super::client::TaxiiClientConfig::dane_require_dnssec) (default `true`).
    Dane,
    /// SPKI pins without PKIX fallback. Accepts a matching pin without hostname or expiry
    /// checks (spec section 8.5.2 certificate pinning for non-PKIX deployments).
    PinnedSpkiOnly(Vec<SpkiPin>),
}

/// Shared TLSA cache populated before requests when using [`ServerTrustPolicy::Dane`].
#[derive(Clone, Default)]
pub struct TlsaCache(Arc<RwLock<HashMap<String, Vec<TlsaRecord>>>>);

impl TlsaCache {
    /// Insert TLSA records for `host`.
    pub fn insert(&self, host: String, records: Vec<TlsaRecord>) {
        if let Ok(mut guard) = self.0.write() {
            guard.insert(host, records);
        }
    }

    pub(crate) fn get(&self, host: &str) -> Option<Vec<TlsaRecord>> {
        self.0.read().ok()?.get(host).cloned()
    }
}

/// Build a rustls [`ClientConfig`] enforcing TLS 1.2+ (spec section 8.5.1).
pub fn build_rustls_config(
    policy: &ServerTrustPolicy,
    tlsa_cache: &TlsaCache,
    client_certificate: Option<&ClientCertificate>,
) -> Result<ClientConfig, TaxiiError> {
    build_rustls_config_for(policy, tlsa_cache, client_certificate, None, system_roots())
}

/// Trust roots from the operating system's certificate store, loaded once per
/// process. `SSL_CERT_FILE` and `SSL_CERT_DIR` select the files to read.
pub(crate) fn system_roots() -> RootCertStore {
    static ROOTS: OnceLock<RootCertStore> = OnceLock::new();
    ROOTS.get_or_init(load_system_roots).clone()
}

fn load_system_roots() -> RootCertStore {
    let result = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    for cert in result.certs {
        if let Err(err) = roots.add(cert) {
            tracing::warn!("ignoring an unparsable system root certificate: {err}");
        }
    }
    if roots.is_empty() {
        tracing::warn!(
            "no trusted root certificates found in the system store; install CA certificates or set SSL_CERT_FILE"
        );
    } else {
        for err in result.errors {
            tracing::warn!("failed to load some certificates from the system store: {err}");
        }
    }
    roots
}

/// Like [`build_rustls_config`], checking certificates against `identity`
/// instead of the connection's server name when set, and trusting `roots`.
pub(crate) fn build_rustls_config_for(
    policy: &ServerTrustPolicy,
    tlsa_cache: &TlsaCache,
    client_certificate: Option<&ClientCertificate>,
    identity: Option<ServerName<'static>>,
    roots: RootCertStore,
) -> Result<ClientConfig, TaxiiError> {
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()));
    let verifier = build_verifier(policy, tlsa_cache, identity, roots, provider.clone())?;

    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS12, &TLS13])
        .map_err(|err| TaxiiError::InvalidServerTrust {
            reason: err.to_string(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    if let Some((certs, key)) = client_certificate.and_then(|cert| cert.rustls_auth()) {
        builder
            .with_client_auth_cert(certs.clone(), key.clone_key())
            .map_err(|err| TaxiiError::InvalidClientCertificate(err.to_string()))
    } else {
        Ok(builder.with_no_client_auth())
    }
}

pub(crate) fn build_verifier(
    policy: &ServerTrustPolicy,
    tlsa_cache: &TlsaCache,
    identity: Option<ServerName<'static>>,
    roots: RootCertStore,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, TaxiiError> {
    let anchors = roots.roots.clone();
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|err| TaxiiError::InvalidServerTrust {
            reason: err.to_string(),
        })?;

    let (pins, pin_only, use_dane) = match policy {
        ServerTrustPolicy::SystemRoots => (HashSet::new(), false, false),
        ServerTrustPolicy::PinnedSpki(pins) => (pins.iter().map(|p| p.0).collect(), false, false),
        ServerTrustPolicy::PinnedSpkiOnly(pins) => {
            (pins.iter().map(|p| p.0).collect(), true, false)
        }
        ServerTrustPolicy::Dane => (HashSet::new(), false, true),
    };

    if pins.is_empty() && !use_dane && identity.is_none() {
        return Ok(webpki);
    }
    Ok(Arc::new(PolicyVerifier {
        inner: webpki,
        anchors,
        pins,
        pin_only,
        tlsa_cache: tlsa_cache.clone(),
        use_dane,
        provider,
        identity,
    }))
}

struct PolicyVerifier {
    inner: Arc<WebPkiServerVerifier>,
    anchors: Vec<TrustAnchor<'static>>,
    pins: HashSet<[u8; 32]>,
    pin_only: bool,
    tlsa_cache: TlsaCache,
    use_dane: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
    identity: Option<ServerName<'static>>,
}

impl fmt::Debug for PolicyVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyVerifier")
            .field("pins", &self.pins.len())
            .field("pin_only", &self.pin_only)
            .field("use_dane", &self.use_dane)
            .field("identity", &self.identity)
            .finish()
    }
}

impl PolicyVerifier {
    /// PKIX-validate the chain and require a validated path through a CA that
    /// matches one of the usage 0 `records`.
    fn verify_pkix_trust_anchor(
        &self,
        records: &[TlsaRecord],
        end_entity: &CertDer<'_>,
        intermediates: &[CertDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let ee = EndEntityCert::try_from(end_entity)
            .map_err(|err| Error::General(format!("DANE PKIX-TA: invalid certificate: {err}")))?;
        let matches = |path: &VerifiedPath<'_>| {
            if path_matches_pkix_ta(records, path, intermediates) {
                Ok(())
            } else {
                Err(rustls_webpki::Error::UnknownIssuer)
            }
        };
        ee.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &self.anchors,
            intermediates,
            now,
            rustls_webpki::KeyUsage::server_auth(),
            None,
            Some(&matches),
        )
        .map_err(|_| {
            Error::General(
                "DANE PKIX-TA: no validated chain passes through a CA matching the TLSA records"
                    .into(),
            )
        })?;
        Ok(verified)
    }
}

impl ServerCertVerifier for PolicyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertDer<'_>,
        intermediates: &[CertDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let server_name = self.identity.as_ref().unwrap_or(server_name);
        let host = server_name_to_str(server_name);

        if self.use_dane {
            let Some(records) = self.tlsa_cache.get(&host) else {
                return Err(Error::General(format!(
                    "DANE: no TLSA records cached for {host} (prefetch TLSA before connect)"
                )));
            };
            if records.is_empty() {
                return Err(Error::General(format!(
                    "DANE: empty TLSA record set for {host}"
                )));
            }
            match evaluate_dane(
                &records,
                end_entity,
                intermediates,
                server_name,
                now,
                &self.provider,
            ) {
                Ok(DaneDecision::AcceptWithoutPkix) => {
                    // RFC 7671 §5.1: DANE-EE / verified DANE-TA — no hostname or expiry check.
                    return Ok(ServerCertVerified::assertion());
                }
                Ok(DaneDecision::RequirePkix) => {
                    return self.inner.verify_server_cert(
                        end_entity,
                        intermediates,
                        server_name,
                        ocsp_response,
                        now,
                    );
                }
                Ok(DaneDecision::RequirePkixTrustAnchor(records)) => {
                    return self.verify_pkix_trust_anchor(
                        &records,
                        end_entity,
                        intermediates,
                        server_name,
                        ocsp_response,
                        now,
                    );
                }
                Err(reason) => return Err(Error::General(reason)),
            }
        }

        if !self.pins.is_empty() {
            let Some(hash) = spki_sha256(end_entity) else {
                return Err(Error::General("failed to hash SPKI".into()));
            };
            if !self.pins.contains(&hash) {
                return Err(Error::General("certificate SPKI pin mismatch".into()));
            }
            if self.pin_only {
                // Pin-only: intentional bypass of hostname (SAN) and notAfter checks.
                return Ok(ServerCertVerified::assertion());
            }
        }

        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub(crate) fn server_name_to_str(name: &ServerName<'_>) -> String {
    match name {
        ServerName::DnsName(d) => d.as_ref().to_owned(),
        ServerName::IpAddress(ip) => match ip {
            rustls_pki_types::IpAddr::V4(v4) => std::net::Ipv4Addr::from(*v4.as_ref()).to_string(),
            rustls_pki_types::IpAddr::V6(v6) => std::net::Ipv6Addr::from(*v6.as_ref()).to_string(),
        },
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aws_lc_rs_default_kx_groups_prefer_hybrid_ml_kem() {
        assert_eq!(
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn builds_rustls_config_with_system_roots() {
        let config =
            build_rustls_config(&ServerTrustPolicy::SystemRoots, &TlsaCache::default(), None)
                .expect("config");
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn builder_accepts_tls12_and_tls13() {
        // `build_rustls_config` passes `[&TLS12, &TLS13]` to rustls; rejection would fail here.
        build_rustls_config(&ServerTrustPolicy::SystemRoots, &TlsaCache::default(), None)
            .expect("tls12+tls13");
    }

    #[test]
    fn parses_spki_pin_hex() {
        SpkiPin::from_hex(&"ab".repeat(32)).expect("pin");
    }

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use sha2::{Digest, Sha256};

    struct Ca {
        der: CertDer<'static>,
        issuer: Issuer<'static, KeyPair>,
    }

    fn ca(name: &str) -> Ca {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().clone();
        Ca {
            der,
            issuer: Issuer::new(params, key),
        }
    }

    fn intermediate(name: &str, parent: &Ca) -> Ca {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let der = params
            .signed_by(&key, &parent.issuer)
            .unwrap()
            .der()
            .clone();
        Ca {
            der,
            issuer: Issuer::new(params, key),
        }
    }

    fn leaf(host: &str, issuer: &Ca) -> CertDer<'static> {
        let params = CertificateParams::new(vec![host.to_owned()]).unwrap();
        let key = KeyPair::generate().unwrap();
        params
            .signed_by(&key, &issuer.issuer)
            .unwrap()
            .der()
            .clone()
    }

    fn roots(cas: &[&Ca]) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for ca in cas {
            roots.add(ca.der.clone()).unwrap();
        }
        roots
    }

    fn pkix_ta(cert: &CertDer<'_>) -> TlsaRecord {
        TlsaRecord {
            cert_usage: 0,
            selector: 0,
            matching: 1,
            cert_data: Sha256::digest(cert.as_ref()).to_vec(),
        }
    }

    fn dane_verifier(host: &str, records: Vec<TlsaRecord>, roots: RootCertStore) -> PolicyVerifier {
        let cache = TlsaCache::default();
        cache.insert(host.to_owned(), records);
        PolicyVerifier {
            inner: WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots.clone()),
                Arc::new(aws_lc_rs::default_provider()),
            )
            .build()
            .unwrap(),
            anchors: roots.roots,
            pins: HashSet::new(),
            pin_only: false,
            tlsa_cache: cache,
            use_dane: true,
            provider: Arc::new(aws_lc_rs::default_provider()),
            identity: None,
        }
    }

    fn verify(
        verifier: &dyn ServerCertVerifier,
        host: &str,
        ee: &CertDer<'_>,
        chain: &[CertDer<'_>],
    ) -> Result<ServerCertVerified, Error> {
        verifier.verify_server_cert(
            ee,
            chain,
            &ServerName::try_from(host.to_owned()).unwrap(),
            &[],
            UnixTime::now(),
        )
    }

    #[test]
    fn pkix_ta_ignores_a_pinned_ca_the_validated_path_does_not_use() {
        let (pinned, other) = (ca("pinned-ca"), ca("other-ca"));
        let ee = leaf("taxii.test", &other);
        let verifier = dane_verifier(
            "taxii.test",
            vec![pkix_ta(&pinned.der)],
            roots(&[&pinned, &other]),
        );
        let err = verify(
            &verifier,
            "taxii.test",
            &ee,
            std::slice::from_ref(&pinned.der),
        )
        .expect_err("path runs through other-ca");
        assert!(err.to_string().contains("PKIX-TA"), "{err}");
    }

    #[test]
    fn pkix_ta_accepts_a_path_through_the_pinned_ca() {
        let pinned = ca("pinned-ca");
        let ee = leaf("taxii.test", &pinned);
        let verifier = dane_verifier("taxii.test", vec![pkix_ta(&pinned.der)], roots(&[&pinned]));
        verify(
            &verifier,
            "taxii.test",
            &ee,
            std::slice::from_ref(&pinned.der),
        )
        .expect("anchor matches");
    }

    #[test]
    fn pkix_ta_matches_the_anchor_by_spki_without_the_certificate() {
        let pinned = ca("pinned-ca");
        let ee = leaf("taxii.test", &pinned);
        let spki = EndEntityCert::try_from(&pinned.der)
            .unwrap()
            .subject_public_key_info();
        let record = TlsaRecord {
            cert_usage: 0,
            selector: 1,
            matching: 1,
            cert_data: Sha256::digest(spki.as_ref()).to_vec(),
        };
        let verifier = dane_verifier("taxii.test", vec![record], roots(&[&pinned]));
        verify(&verifier, "taxii.test", &ee, &[]).expect("anchor SPKI matches");
    }

    #[test]
    fn pkix_ta_matches_intermediates_on_the_path_only() {
        let root = ca("root");
        let pinned = intermediate("pinned-intermediate", &root);
        let other = intermediate("other-intermediate", &root);
        let verifier = dane_verifier("taxii.test", vec![pkix_ta(&pinned.der)], roots(&[&root]));

        let through_pinned = leaf("taxii.test", &pinned);
        verify(
            &verifier,
            "taxii.test",
            &through_pinned,
            std::slice::from_ref(&pinned.der),
        )
        .expect("intermediate on the path matches");

        let through_other = leaf("taxii.test", &other);
        verify(
            &verifier,
            "taxii.test",
            &through_other,
            &[other.der.clone(), pinned.der.clone()],
        )
        .expect_err("pinned intermediate is not on the path");
    }

    #[test]
    fn pkix_ta_still_requires_pkix() {
        let pinned = ca("pinned-ca");
        let ee = leaf("taxii.test", &pinned);
        let verifier = dane_verifier("taxii.test", vec![pkix_ta(&pinned.der)], roots(&[&pinned]));
        verify(
            &verifier,
            "other.test",
            &ee,
            std::slice::from_ref(&pinned.der),
        )
        .expect_err("name mismatch fails PKIX");
    }

    #[test]
    fn server_identity_replaces_the_connection_name() {
        let root = ca("root");
        let target = leaf("taxii.target.test", &root);
        let source = leaf("example.test", &root);
        let identity = ServerName::try_from("example.test".to_owned()).unwrap();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier = build_verifier(
            &ServerTrustPolicy::SystemRoots,
            &TlsaCache::default(),
            Some(identity),
            roots(&[&root]),
            provider.clone(),
        )
        .unwrap();
        verify(verifier.as_ref(), "taxii.target.test", &target, &[])
            .expect_err("certificate names only the SRV target");
        verify(verifier.as_ref(), "taxii.target.test", &source, &[])
            .expect("certificate names the source domain");

        let plain = build_verifier(
            &ServerTrustPolicy::SystemRoots,
            &TlsaCache::default(),
            None,
            roots(&[&root]),
            provider,
        )
        .unwrap();
        verify(plain.as_ref(), "taxii.target.test", &target, &[]).expect("no identity override");
    }
}
