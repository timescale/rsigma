//! Alert-pipeline throughput benchmarks.
//!
//! Measures the sink-path overhead of the post-engine layer: dedup folding plus
//! incident grouping over a batch of synthetic detections at varying entity
//! cardinalities (how many distinct fingerprint/group values appear in the
//! batch). Low cardinality is the heavy-fold / single-incident case; high
//! cardinality is the many-distinct-alerts case. A second group measures
//! silence matching with the most API silences against matched fields of
//! growing size, which should stay flat.

use std::collections::HashMap;
use std::hint::black_box;
use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

use rsigma_eval::{
    DetectionBody, EvaluationResult, FieldMatch, ProcessResult, ResultBody, RuleHeader,
};
use rsigma_parser::Level;
use rsigma_runtime::{
    AlertPipelineState, DEFAULT_MAX_DYNAMIC_SILENCES, MAX_SILENCE_MATCHERS, MatchOp, MatcherSpec,
    NoopMetrics, Silence, SilenceLimits, SilenceSpec, SilenceStore, parse_alert_pipeline_config,
};

const BATCH: usize = 1_000;

fn detection(ip: &str) -> EvaluationResult {
    EvaluationResult {
        header: RuleHeader {
            rule_title: "Brute force".to_string(),
            rule_id: Some("rule-1".to_string()),
            tenant_id: None,
            level: Some(Level::High),
            tags: vec![],
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Detection(DetectionBody {
            matched_selections: vec![],
            matched_fields: vec![FieldMatch::new("SourceIp", serde_json::json!(ip))],
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

/// One result batch (one ProcessResult per synthetic event) cycling through
/// `cardinality` distinct source IPs.
fn batch(cardinality: usize) -> Vec<ProcessResult> {
    (0..BATCH)
        .map(|i| {
            vec![detection(&format!(
                "10.0.{}.{}",
                i % cardinality / 256,
                i % cardinality % 256
            ))]
        })
        .collect()
}

fn bench_alert_pipeline(c: &mut Criterion) {
    let pipeline = parse_alert_pipeline_config(
        "dedup:\n  fingerprint: [rule, match.SourceIp]\n  resolve_timeout: 1h\n\
         group:\n  by: [match.SourceIp]\n  group_wait: 30s\n  resolve_timeout: 1h\n",
    )
    .unwrap();
    let metrics = NoopMetrics;

    let mut group = c.benchmark_group("alert_pipeline_process");
    for &cardinality in &[1usize, 10, 100, 1000] {
        group.bench_with_input(
            BenchmarkId::from_parameter(cardinality),
            &cardinality,
            |b, &cardinality| {
                let batches = batch(cardinality);
                b.iter(|| {
                    // Fresh state per iteration so dedup/grouping does not
                    // accumulate across iterations.
                    let mut state = AlertPipelineState::default();
                    let mut now = 0i64;
                    for b in &batches {
                        now += 1;
                        let kept = pipeline.process(b.clone(), &mut state, now, &metrics);
                        black_box(kept);
                    }
                });
            },
        );
    }
    group.finish();
}

fn matcher(selector: &str, op: MatchOp, value: &str) -> MatcherSpec {
    MatcherSpec {
        selector: selector.to_string(),
        op,
        value: value.to_string(),
    }
}

/// The most API silences, each with the most matchers, every one evaluated
/// and none muting: a scoping `=` that holds, `!=` matchers on the large
/// field, and a final `!=` that fails.
fn full_silence_store(now: i64) -> SilenceStore {
    let ends_at = chrono::DateTime::from_timestamp(now + 3600, 0)
        .unwrap()
        .to_rfc3339();
    let mut store = SilenceStore::default();
    for i in 0..DEFAULT_MAX_DYNAMIC_SILENCES {
        let mut matchers = vec![matcher("rule", MatchOp::Eq, "rule-1")];
        while matchers.len() < MAX_SILENCE_MATCHERS - 1 {
            let j = matchers.len();
            matchers.push(matcher("match.Big", MatchOp::Ne, &format!("v{i}-{j}")));
        }
        matchers.push(matcher("match.SourceIp", MatchOp::Ne, "10.0.0.1"));
        let spec = SilenceSpec {
            matchers,
            ends_at: Some(ends_at.clone()),
            ..Default::default()
        };
        let silence = Silence::build_api(spec, &SilenceLimits::default(), now).unwrap();
        store.insert_api(silence, usize::MAX, None).unwrap();
    }
    store
}

fn bench_silence_matching(c: &mut Criterion) {
    let now = 1_767_225_600;
    let store = full_silence_store(now);
    let mut group = c.benchmark_group("silence_match_large_field");
    for &bytes in &[1usize << 10, 1 << 16, 1 << 20] {
        let mut result = detection("10.0.0.1");
        if let ResultBody::Detection(body) = &mut result.body {
            body.matched_fields
                .push(FieldMatch::new("Big", serde_json::json!("x".repeat(bytes))));
        }
        group.bench_with_input(BenchmarkId::from_parameter(bytes), &result, |b, result| {
            b.iter(|| black_box(store.active_match(result, now)));
        });
    }
    group.finish();
}

criterion_group!(benches, bench_alert_pipeline, bench_silence_matching);
criterion_main!(benches);
