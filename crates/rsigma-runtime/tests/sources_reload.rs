//! A source change from processor rebuild through the scheduler to the cache.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rsigma_eval::CorrelationConfig;
use rsigma_eval::pipeline::sources::{
    DataFormat, DynamicSource, ErrorPolicy, RefreshPolicy, SourceType,
};
use rsigma_runtime::sources::DefaultSourceResolver;
use rsigma_runtime::{LogProcessor, ProcessResultExt, RefreshScheduler, RuntimeEngine, sources};

fn file_source(id: &str, path: std::path::PathBuf, refresh: RefreshPolicy) -> DynamicSource {
    DynamicSource {
        id: id.to_owned(),
        source_type: SourceType::File {
            path,
            format: DataFormat::Json,
            extract: None,
            stix: None,
        },
        refresh,
        timeout: None,
        on_error: ErrorPolicy::Fail,
        required: true,
        default: None,
        wildcards: false,
    }
}

const RULE: &str = r#"
title: Feed
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
    category: test
detection:
    selection:
        Image|expand: '%feed%'
    condition: selection
"#;

fn pipeline(source_id: &str) -> String {
    format!(
        r#"
name: dynamic_pipeline
priority: 10
vars:
  feed: "${{source.{source_id}}}"
transformations:
  - type: value_placeholders
"#
    )
}

fn detects(proc: &LogProcessor, image: &str) -> bool {
    let batch = vec![format!(r#"{{"Image": "{image}"}}"#)];
    proc.process_batch_lines(&batch, &|value| vec![value])[0].detection_count() > 0
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_change_rebuilds_rules_and_reconfigures_the_scheduler() {
    let dir = tempfile::tempdir().unwrap();
    let rule_path = dir.path().join("rule.yml");
    std::fs::write(&rule_path, RULE).unwrap();
    let pipeline_path = dir.path().join("pipeline.yml");
    std::fs::write(&pipeline_path, pipeline("A")).unwrap();
    let a_path = dir.path().join("a.json");
    let b_path = dir.path().join("b.json");
    std::fs::write(&a_path, r#"["198.51.100.7"]"#).unwrap();
    std::fs::write(&b_path, r#"["203.0.113.9"]"#).unwrap();

    let a_source = file_source("A", a_path.clone(), RefreshPolicy::Watch);
    let b_source = file_source("B", b_path.clone(), RefreshPolicy::OnDemand);

    let resolver = Arc::new(DefaultSourceResolver::new());
    let scheduler = RefreshScheduler::new();
    let mut results = scheduler.result_receiver();
    let control = scheduler.control();
    let requests = scheduler.requests();
    let handle = scheduler.run(vec![a_source.clone(), b_source.clone()], resolver.clone());

    requests.request_source("A");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            results.changed().await.unwrap();
            if results
                .borrow_and_update()
                .as_ref()
                .and_then(|result| result.resolved.get("A"))
                .is_some()
            {
                break;
            }
        }
    })
    .await
    .expect("the scheduler resolves A");

    let configured = rsigma_eval::parse_pipeline_file(&pipeline_path).unwrap();
    let mut engine = RuntimeEngine::new(
        rule_path.clone(),
        vec![configured],
        CorrelationConfig::default(),
        false,
    );
    engine.set_source_resolver(resolver.clone());
    engine.set_external_sources(vec![a_source.clone()]);
    engine.set_pipeline_paths(vec![pipeline_path.clone()]);
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(rsigma_runtime::NoopMetrics));
    assert!(detects(&proc, "198.51.100.7"), "the running rules use A");

    // Add B and fetch it before the rebuild, as the daemon does.
    let pinned = sources::resolve_all(resolver.as_ref(), std::slice::from_ref(&b_source))
        .await
        .expect("B resolves");

    // Removing A while the pipeline still uses it is rejected.
    let err = proc
        .rebuild_with_sources(vec![b_source.clone()], HashMap::new())
        .expect_err("the pipeline still references A");
    assert!(err.contains("unresolved source placeholder"), "got: {err}");
    assert!(
        detects(&proc, "198.51.100.7"),
        "the old engine still matches"
    );

    // Switch the pipeline to B and rebuild against B alone.
    std::fs::write(&pipeline_path, pipeline("B")).unwrap();
    proc.rebuild_with_sources(vec![b_source.clone()], pinned)
        .expect("the pipeline now uses B");
    assert!(detects(&proc, "203.0.113.9"), "the rebuilt rules use B");
    assert!(!detects(&proc, "198.51.100.7"), "A is no longer used");

    // A removal now applies, and its watcher stops.
    let diff = control
        .reconfigure(vec![b_source.clone()])
        .await
        .expect("reconfigure");
    assert_eq!(diff.removed, ["A"]);

    let before = results
        .borrow()
        .clone()
        .and_then(|result| result.resolved.get("A").cloned())
        .expect("A has a published value");
    std::fs::write(&a_path, r#"["192.0.2.1"]"#).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = results
        .borrow()
        .clone()
        .and_then(|result| result.resolved.get("A").cloned());
    assert_eq!(after, Some(before), "the removed watcher publishes nothing");

    control.shutdown().await;
    handle.await.unwrap();
    std::mem::forget(dir);
}
