//! `rsigma_runtime::tls::system_roots` reads the CA named by `SSL_CERT_FILE`.
//! The store is cached per process, so this lives in its own test binary.

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

#[test]
fn system_roots_reads_ssl_cert_file() {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params
        .distinguished_name
        .push(DnType::CommonName, "runtime-system-roots-test-ca");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().expect("ca key");
    let cert = params.self_signed(&key).expect("ca cert");
    let der = cert.der().clone();

    let path =
        std::env::temp_dir().join(format!("rsigma-runtime-roots-{}.pem", std::process::id()));
    std::fs::write(&path, cert.pem()).expect("write ca pem");
    // SAFETY: this test binary has a single test, so no other test reads the
    // environment concurrently.
    unsafe { std::env::set_var("SSL_CERT_FILE", &path) };

    let roots = rsigma_runtime::tls::system_roots();
    assert!(
        roots.iter().any(|root| root.as_ref() == der.as_ref()),
        "the CA from SSL_CERT_FILE is not in the loaded roots"
    );

    std::fs::remove_file(&path).ok();
}
