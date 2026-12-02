//! Circuit breaker health classes and outcomes, end to end through the
//! enrichers-file loader against local upstreams.

mod common;

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsigma_eval::EvaluationResult;
use rsigma_runtime::{
    EnricherResources, EnrichersFile, EnrichmentPipeline, MetricsHook, build_enrichers_full,
};
use serde_json::{Value, json};

use common::detection_result;

/// Counts the short circuits and breaker transitions a pipeline reports.
#[derive(Default)]
struct BreakerMetrics {
    short_circuits: AtomicUsize,
    opened: AtomicUsize,
}

impl MetricsHook for BreakerMetrics {
    fn on_parse_error(&self) {}
    fn on_events_processed(&self, _: u64) {}
    fn on_detection_matches(&self, _: u64) {}
    fn on_correlation_matches(&self, _: u64) {}
    fn observe_processing_latency(&self, _: f64) {}
    fn on_input_queue_depth_change(&self, _: i64) {}
    fn on_back_pressure(&self) {}
    fn observe_batch_size(&self, _: u64) {}
    fn on_output_queue_depth_change(&self, _: i64) {}
    fn observe_pipeline_latency(&self, _: f64) {}
    fn set_correlation_state_entries(&self, _: u64) {}
    fn on_enrichment_short_circuit(&self, _: &str) {
        self.short_circuits.fetch_add(1, Ordering::SeqCst);
    }
    fn on_enrichment_circuit(&self, _: &str, open: bool) {
        if open {
            self.opened.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn pipeline(yaml: &str) -> (EnrichmentPipeline, Arc<BreakerMetrics>) {
    let file: EnrichersFile = yaml_serde::from_str(yaml).expect("parse enrichers yaml");
    let metrics = Arc::new(BreakerMetrics::default());
    let pipeline = build_enrichers_full(file, EnricherResources::default(), metrics.clone())
        .expect("build enrichers pipeline");
    (pipeline, metrics)
}

/// An HTTP/1.1 server on 127.0.0.1 that answers every request with `status`
/// and counts the requests.
fn upstream(status: &'static str) -> (u16, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}")
                    .as_bytes(),
            );
        }
    });
    (port, requests)
}

fn http_yaml(port: u16, top: &str, entry: &str) -> String {
    format!(
        r#"
{top}
enrichers:
  - id: owner
    kind: detection
    type: http
    inject_field: owner
    url: "http://127.0.0.1:{port}/users/${{detection.fields.User}}"
{entry}
"#
    )
}

/// Enrich one detection per distinct user, one after another, and return
/// what each run delivered.
async fn run_users(pipeline: &EnrichmentPipeline, users: usize) -> Vec<Vec<EvaluationResult>> {
    let mut delivered = Vec::new();
    for i in 0..users {
        let mut results = vec![detection_result("User", json!(format!("user-{i}")))];
        pipeline.run(&mut results).await;
        delivered.push(results);
    }
    delivered
}

fn owner(result: &EvaluationResult) -> Option<&Value> {
    result.header.enrichments.as_ref()?.get("owner")
}

/// The open breaker skipped the `owner` enricher: its status is recorded and
/// `enrichments.owner` is absent.
fn skipped(result: &EvaluationResult) -> bool {
    result.enrichment_status.get("owner") == Some(&"skipped") && owner(result).is_none()
}

#[tokio::test(flavor = "multi_thread")]
async fn burst_of_4xx_does_not_open_breaker() {
    let (port, requests) = upstream("404 Not Found");
    let (pipeline, metrics) = pipeline(&http_yaml(port, "", "    on_error: null"));
    let delivered = run_users(&pipeline, 40).await;
    assert_eq!(
        requests.load(Ordering::SeqCst),
        40,
        "every user reached the upstream"
    );
    assert_eq!(metrics.opened.load(Ordering::SeqCst), 0);
    assert_eq!(metrics.short_circuits.load(Ordering::SeqCst), 0);
    for results in &delivered {
        assert_eq!(owner(&results[0]), Some(&Value::Null));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limited_upstream_opens_breaker() {
    let (port, requests) = upstream("429 Too Many Requests");
    let (pipeline, metrics) = pipeline(&http_yaml(port, "", "    on_error: null"));
    let delivered = run_users(&pipeline, 40).await;
    assert_eq!(metrics.opened.load(Ordering::SeqCst), 1);
    assert!(requests.load(Ordering::SeqCst) < 40);
    assert!(skipped(&delivered[39][0]));
}

#[tokio::test(flavor = "multi_thread")]
async fn breaker_open_delivers_unenriched_with_drop_policy() {
    let (port, requests) = upstream("503 Service Unavailable");
    let (pipeline, metrics) = pipeline(&http_yaml(port, "", "    on_error: drop"));
    let delivered = run_users(&pipeline, 40).await;
    assert_eq!(metrics.opened.load(Ordering::SeqCst), 1);
    let called = requests.load(Ordering::SeqCst);
    assert!(called < 40, "the open breaker stops calls: {called}");
    let kept: Vec<_> = delivered.iter().filter(|r| !r.is_empty()).collect();
    assert_eq!(
        kept.len(),
        40 - called,
        "failed calls drop under on_error; skipped ones are delivered"
    );
    for results in kept {
        assert!(skipped(&results[0]));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn on_breaker_open_drop_drops() {
    let (port, requests) = upstream("503 Service Unavailable");
    let (pipeline, metrics) = pipeline(&http_yaml(
        port,
        "circuit_breaker:\n  on_breaker_open: drop",
        "    on_error: skip",
    ));
    let delivered = run_users(&pipeline, 40).await;
    assert_eq!(metrics.opened.load(Ordering::SeqCst), 1);
    let called = requests.load(Ordering::SeqCst);
    assert!(called < 40, "{called}");
    for (i, results) in delivered.iter().enumerate() {
        if i < called {
            assert_eq!(results.len(), 1, "a failed call skips under on_error");
            assert_eq!(owner(&results[0]), None);
        } else {
            assert!(
                results.is_empty(),
                "a detection the open breaker skipped is dropped"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn nonzero_exits_do_not_open_breaker() {
    let (pipeline, metrics) = pipeline(
        r#"
enrichers:
  - id: owner
    kind: detection
    type: command
    inject_field: owner
    command: ["false"]
    env: { USER_NAME: "${detection.fields.User}" }
    on_error: null
"#,
    );
    let delivered = run_users(&pipeline, 30).await;
    assert_eq!(metrics.opened.load(Ordering::SeqCst), 0);
    assert_eq!(metrics.short_circuits.load(Ordering::SeqCst), 0);
    for results in &delivered {
        assert_eq!(owner(&results[0]), Some(&Value::Null));
    }
}

#[cfg(feature = "dns-enrich")]
mod dns {
    use super::*;
    use common::dns::StubDnsServer;

    fn dns_pipeline(stub: &StubDnsServer) -> (EnrichmentPipeline, Arc<BreakerMetrics>) {
        pipeline(&format!(
            r#"
enrichers:
  - id: owner
    kind: detection
    type: dns
    inject_field: owner
    record_type: A
    key: "${{detection.fields.User}}"
    nameservers: ["{}"]
    on_error: null
"#,
            stub.addr()
        ))
    }

    async fn run_names(pipeline: &EnrichmentPipeline, zone: &str) -> Vec<Vec<EvaluationResult>> {
        let mut delivered = Vec::new();
        for i in 0..40 {
            let mut results = vec![detection_result("User", json!(format!("n{i}.{zone}")))];
            pipeline.run(&mut results).await;
            delivered.push(results);
        }
        delivered
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn servfail_majority_does_not_open_breaker() {
        let stub = StubDnsServer::start().await;
        let (pipeline, metrics) = dns_pipeline(&stub);
        let delivered = run_names(&pipeline, "broken.example.com").await;
        assert_eq!(metrics.opened.load(Ordering::SeqCst), 0);
        assert_eq!(metrics.short_circuits.load(Ordering::SeqCst), 0);
        for results in &delivered {
            assert_eq!(owner(&results[0]), Some(&Value::Null));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nxdomain_does_not_open_breaker() {
        let stub = StubDnsServer::start().await;
        let (pipeline, metrics) = dns_pipeline(&stub);
        run_names(&pipeline, "missing.example.com").await;
        assert_eq!(metrics.opened.load(Ordering::SeqCst), 0);
        assert_eq!(metrics.short_circuits.load(Ordering::SeqCst), 0);
    }
}
