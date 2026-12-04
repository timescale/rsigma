//! `NatsConnectConfig::connect` to a NATS server that requires TLS returns an
//! error instead of panicking. async-nats builds its TLS client from the
//! process-default rustls provider; the runtime installs aws-lc-rs before every
//! connection.
//!
//! One test per file: the default provider is process-wide, so a test that
//! pins it would hide a regression from any other test in the same binary.

#![cfg(feature = "nats")]

mod common;

use std::time::Duration;

use rsigma_runtime::NatsConnectConfig;

#[tokio::test]
async fn connect_to_a_tls_required_server_errors_without_panicking() {
    let url = common::nats_tls::tls_required_server().await;
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        NatsConnectConfig::new(url).connect(),
    )
    .await
    .expect("connect did not return");
    assert!(result.is_err());
}
