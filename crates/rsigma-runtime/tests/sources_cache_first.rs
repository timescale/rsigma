//! A rebuild from cached source values keeps what the running rules match
//! when an optional source's cache entry is gone.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsigma_eval::pipeline::sources::{
    DataFormat, DynamicSource, ErrorPolicy, RefreshPolicy, SourceType,
};
use rsigma_eval::{CorrelationConfig, ProcessResultExt, parse_pipeline};
use rsigma_runtime::sources::{
    DefaultSourceResolver, ResolvedValue, SourceError, SourceResolver, WatchlistItem,
    WatchlistRegistry,
};
use rsigma_runtime::{LogProcessor, NoopMetrics, RuntimeEngine};

const RULE: &str = r#"
title: Feed Match
status: test
logsource:
    category: test
detection:
    selection:
        Value|expand: '%feed%'
    condition: selection
level: high
"#;

/// Delegates to a [`DefaultSourceResolver`] and counts the fetches.
struct Counting {
    inner: DefaultSourceResolver,
    fetches: AtomicUsize,
}

#[async_trait::async_trait]
impl SourceResolver for Counting {
    async fn resolve(&self, source: &DynamicSource) -> Result<ResolvedValue, SourceError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        self.inner.resolve(source).await
    }

    fn cached(&self, source_id: &str) -> Option<serde_json::Value> {
        self.inner.cached(source_id)
    }

    fn store_cached(&self, source_id: &str, value: serde_json::Value) {
        self.inner.store_cached(source_id, value);
    }
}

fn watchlist(id: &str) -> DynamicSource {
    DynamicSource {
        id: id.into(),
        source_type: SourceType::Watchlist {
            max_indicators: 100,
            max_value_length: 64,
            default_ttl: None,
        },
        refresh: RefreshPolicy::OnDemand,
        timeout: None,
        on_error: ErrorPolicy::Fail,
        required: false,
        default: None,
        wildcards: false,
    }
}

fn file(id: &str, path: std::path::PathBuf) -> DynamicSource {
    DynamicSource {
        id: id.into(),
        source_type: SourceType::File {
            path,
            format: DataFormat::Json,
            extract: None,
            stix: None,
        },
        refresh: RefreshPolicy::OnDemand,
        timeout: None,
        on_error: ErrorPolicy::Fail,
        required: false,
        default: None,
        wildcards: false,
    }
}

/// An engine whose pipeline reads `%feed%` from `source`. Like the daemon, it
/// reads the pipeline file again on every load.
fn engine(
    dir: &tempfile::TempDir,
    source: &DynamicSource,
    resolver: Arc<dyn SourceResolver>,
) -> RuntimeEngine {
    let mut engine = in_memory_engine(dir, source, resolver);
    let pipeline_path = dir.path().join("pipeline.yml");
    std::fs::write(&pipeline_path, pipeline_yaml(source)).unwrap();
    engine.set_pipeline_paths(vec![pipeline_path]);
    engine
}

fn pipeline_yaml(source: &DynamicSource) -> String {
    format!(
        "name: feed\nvars:\n  feed: \"${{source.{}}}\"\ntransformations:\n  - type: value_placeholders\n",
        source.id
    )
}

/// An engine given its pipeline in memory, with no file to read again.
fn in_memory_engine(
    dir: &tempfile::TempDir,
    source: &DynamicSource,
    resolver: Arc<dyn SourceResolver>,
) -> RuntimeEngine {
    let rule_path = dir.path().join("rule.yml");
    std::fs::write(&rule_path, RULE).unwrap();
    let pipeline = parse_pipeline(&pipeline_yaml(source)).unwrap();
    let mut engine = RuntimeEngine::new(
        rule_path,
        vec![pipeline],
        CorrelationConfig::default(),
        false,
    );
    engine.set_source_resolver(resolver);
    engine.set_external_sources(vec![source.clone()]);
    engine
}

fn matches(proc: &LogProcessor, value: &str) -> bool {
    let line = serde_json::json!({ "Value": value }).to_string();
    proc.process_batch_lines(&[line], &|v| vec![v])[0].detection_count() == 1
}

#[tokio::test(flavor = "multi_thread")]
async fn invalidate_optional_watchlist_keeps_matches() {
    let dir = tempfile::tempdir().unwrap();
    let source = watchlist("c2");
    let registry = Arc::new(WatchlistRegistry::from_sources(std::slice::from_ref(
        &source,
    )));
    registry
        .add(
            "c2",
            &[WatchlistItem::Bare("198.51.100.7".into())],
            None,
            chrono::Utc::now(),
        )
        .unwrap();
    let resolver = Arc::new(DefaultSourceResolver::new().with_watchlists(registry.clone()));
    let mut engine = engine(&dir, &source, resolver.clone());
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    assert!(matches(&proc, "198.51.100.7"));

    resolver.invalidate("c2");
    assert_eq!(resolver.cached("c2"), None);
    proc.rebuild_from_sources().unwrap();
    assert!(
        matches(&proc, "198.51.100.7"),
        "the rebuild reads the watchlist from its registry"
    );
    assert_eq!(
        resolver.cached("c2"),
        Some(serde_json::json!(["198.51.100.7"]))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invalidate_refresh_once_keeps_matches() {
    let dir = tempfile::tempdir().unwrap();
    let feed = dir.path().join("feed.json");
    std::fs::write(&feed, r#"["evil.exe"]"#).unwrap();
    let source = file("feed", feed.clone());
    let resolver = Arc::new(Counting {
        inner: DefaultSourceResolver::new(),
        fetches: AtomicUsize::new(0),
    });
    let mut engine = engine(&dir, &source, resolver.clone());
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    assert!(matches(&proc, "evil.exe"));

    // The cache entry is cleared, and the one refresh that follows fails, so
    // nothing repopulates it.
    resolver.inner.invalidate("feed");
    std::fs::remove_file(&feed).unwrap();
    resolver
        .resolve(&source)
        .await
        .expect_err("the feed is gone");
    let fetches = resolver.fetches.load(Ordering::SeqCst);

    proc.rebuild_from_sources().unwrap();
    assert!(
        matches(&proc, "evil.exe"),
        "the rebuild keeps the value the running rules use"
    );
    assert_eq!(
        resolver.fetches.load(Ordering::SeqCst),
        fetches,
        "the rebuild does not fetch a source the running rules hold a value for"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_first_fetches_an_optional_source_the_running_rules_never_held() {
    let dir = tempfile::tempdir().unwrap();
    let feed = dir.path().join("feed.json");
    std::fs::write(&feed, r#"["evil.exe"]"#).unwrap();
    let source = file("feed", feed.clone());
    let resolver = Arc::new(DefaultSourceResolver::new());
    let mut engine = engine(&dir, &source, resolver.clone());
    engine.load_rules().unwrap();
    resolver.invalidate("feed");
    engine.set_resolved_sources(Arc::default());
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

    proc.rebuild_from_sources().unwrap();
    assert!(
        matches(&proc, "evil.exe"),
        "with no cached or running value the rebuild fetches the source"
    );
}

#[tokio::test]
async fn cache_first_fetches_a_missing_optional_source_instead_of_nulling_it() {
    let dir = tempfile::tempdir().unwrap();
    let feed = dir.path().join("feed.json");
    std::fs::write(&feed, r#"["evil.exe"]"#).unwrap();
    let source = file("feed", feed);
    assert!(!source.required);
    let resolver = Counting {
        inner: DefaultSourceResolver::new(),
        fetches: AtomicUsize::new(0),
    };

    let resolved =
        rsigma_runtime::sources::resolve_all_cache_first(&resolver, std::slice::from_ref(&source))
            .await
            .unwrap();
    assert_eq!(resolved["feed"], serde_json::json!(["evil.exe"]));
    assert_eq!(resolver.fetches.load(Ordering::SeqCst), 1);

    let resolved =
        rsigma_runtime::sources::resolve_all_cache_first(&resolver, std::slice::from_ref(&source))
            .await
            .unwrap();
    assert_eq!(resolved["feed"], serde_json::json!(["evil.exe"]));
    assert_eq!(
        resolver.fetches.load(Ordering::SeqCst),
        1,
        "the fetched value was cached"
    );

    let running =
        std::collections::HashMap::from([("feed".to_string(), serde_json::json!(["running.exe"]))]);
    resolver.inner.invalidate("feed");
    let resolved = rsigma_runtime::sources::resolve_all_cache_first_with_previous(
        &resolver,
        std::slice::from_ref(&source),
        &running,
    )
    .await
    .unwrap();
    assert_eq!(resolved["feed"], serde_json::json!(["running.exe"]));
    assert_eq!(resolver.fetches.load(Ordering::SeqCst), 1, "no fetch");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_expands_in_memory_pipelines_with_new_values() {
    let dir = tempfile::tempdir().unwrap();
    let feed = dir.path().join("feed.json");
    std::fs::write(&feed, r#"["old.exe"]"#).unwrap();
    let source = file("feed", feed.clone());
    let resolver = Arc::new(DefaultSourceResolver::new());
    let mut engine = in_memory_engine(&dir, &source, resolver.clone());
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    assert!(matches(&proc, "old.exe"));

    std::fs::write(&feed, r#"["new.exe"]"#).unwrap();
    resolver.resolve(&source).await.unwrap();
    proc.rebuild_from_sources().unwrap();
    assert!(
        matches(&proc, "new.exe"),
        "the rebuild uses the refreshed value"
    );
    assert!(!matches(&proc, "old.exe"));
    let snapshot = proc.engine_snapshot();
    let engine = snapshot.read();
    assert_eq!(
        engine.configured_pipelines()[0].vars["feed"],
        ["${source.feed}"]
    );
    assert_eq!(engine.pipelines()[0].vars["feed"], ["new.exe"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn running_values_survive_more_than_one_rebuild() {
    let dir = tempfile::tempdir().unwrap();
    let feed = dir.path().join("feed.json");
    std::fs::write(&feed, r#"["evil.exe"]"#).unwrap();
    let source = file("feed", feed.clone());
    let resolver = Arc::new(DefaultSourceResolver::new());
    let mut engine = engine(&dir, &source, resolver.clone());
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

    resolver.invalidate("feed");
    std::fs::remove_file(&feed).unwrap();
    for _ in 0..3 {
        proc.rebuild_from_sources().unwrap();
        assert!(matches(&proc, "evil.exe"));
    }
    assert_eq!(
        proc.engine_snapshot().read().resolved_sources()["feed"],
        serde_json::json!(["evil.exe"])
    );
}
