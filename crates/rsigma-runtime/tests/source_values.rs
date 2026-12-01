//! Values expanded from dynamic sources into `%placeholder%` rule values match
//! literally unless their source sets `wildcards: true`.

use std::sync::Arc;

use rsigma_eval::pipeline::sources::DynamicSource;
use rsigma_eval::{CorrelationConfig, ProcessResultExt, parse_pipeline, parse_sources_file};
use rsigma_runtime::sources::{DefaultSourceResolver, WatchlistItem, WatchlistRegistry};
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

/// Feed values: a lone wildcard of each kind, a value with an embedded
/// wildcard, a UNC path, and a literal percent.
const VALUES: [&str; 5] = ["*", "?", "a?c", r"\\host\share", "50%"];

fn pipeline(source: &str) -> rsigma_eval::Pipeline {
    parse_pipeline(&format!(
        "name: feed\nvars:\n  feed: \"${{source.{source}}}\"\ntransformations:\n  - type: value_placeholders\n"
    ))
    .unwrap()
}

fn engine(
    dir: &tempfile::TempDir,
    source: &str,
    sources: Vec<DynamicSource>,
    resolver: DefaultSourceResolver,
) -> LogProcessor {
    let rule_path = dir.path().join("rule.yml");
    std::fs::write(&rule_path, RULE).unwrap();
    let mut engine = RuntimeEngine::new(
        rule_path,
        vec![pipeline(source)],
        CorrelationConfig::default(),
        false,
    );
    engine.set_source_resolver(Arc::new(resolver));
    engine.set_external_sources(sources);
    engine.load_rules().unwrap();
    LogProcessor::new(engine, Arc::new(NoopMetrics))
}

fn matches(proc: &LogProcessor, value: &str) -> bool {
    let line = serde_json::json!({ "Value": value }).to_string();
    let results = proc.process_batch_lines(&[line], &|v| vec![v]);
    results[0].detection_count() == 1
}

fn sources_file(dir: &tempfile::TempDir, yaml: &str) -> Vec<DynamicSource> {
    let path = dir.path().join("sources.yml");
    std::fs::write(&path, yaml).unwrap();
    parse_sources_file(&path).unwrap()
}

/// Every feed value matches its own text and nothing else.
fn assert_literal(proc: &LogProcessor, origin: &str) {
    for value in VALUES {
        assert!(matches(proc, value), "{origin}: {value:?} matches itself");
    }
    for other in [
        "anything",
        "x",
        "abc",
        r"\host\share",
        r"\\host\sharex",
        "50",
    ] {
        assert!(!matches(proc, other), "{origin}: {other:?} must not match");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn file_source_values_match_literally() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("feed.txt"), VALUES.join("\n")).unwrap();
    std::fs::write(
        dir.path().join("feed.json"),
        serde_json::to_string(&VALUES).unwrap(),
    )
    .unwrap();
    for (id, format, file) in [
        ("lines_feed", "lines", "feed.txt"),
        ("json_feed", "json", "feed.json"),
    ] {
        let sources = sources_file(
            &dir,
            &format!(
                "sources:\n  - id: {id}\n    type: file\n    path: {}\n    format: {format}\n",
                dir.path().join(file).display()
            ),
        );
        assert!(!sources[0].wildcards);
        let proc = engine(&dir, id, sources, DefaultSourceResolver::new());
        assert_literal(&proc, id);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn watchlist_values_match_literally() {
    let dir = tempfile::tempdir().unwrap();
    let sources = sources_file(&dir, "sources:\n  - id: blocklist\n    type: watchlist\n");
    let registry = Arc::new(WatchlistRegistry::from_sources(&sources));
    let items: Vec<WatchlistItem> = VALUES
        .iter()
        .map(|v| WatchlistItem::Bare(v.to_string()))
        .collect();
    registry
        .add("blocklist", &items, None, chrono::Utc::now())
        .unwrap();
    let resolver = DefaultSourceResolver::new().with_watchlists(registry);
    let proc = engine(&dir, "blocklist", sources, resolver);
    assert_literal(&proc, "watchlist");
}

#[tokio::test(flavor = "multi_thread")]
async fn wildcards_true_keeps_pattern_semantics() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("patterns.txt"), "a?c\n*.evil.com\n").unwrap();
    let sources = sources_file(
        &dir,
        &format!(
            "sources:\n  - id: patterns\n    type: file\n    path: {}\n    format: lines\n    wildcards: true\n",
            dir.path().join("patterns.txt").display()
        ),
    );
    assert!(sources[0].wildcards);
    let proc = engine(&dir, "patterns", sources, DefaultSourceResolver::new());
    for value in ["abc", "a?c", "www.evil.com"] {
        assert!(matches(&proc, value), "{value:?}");
    }
    assert!(!matches(&proc, "evil.com.example"));
}

#[tokio::test(flavor = "multi_thread")]
async fn values_after_an_author_backslash_match_literally() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("names.txt"), "*\n?x\n").unwrap();
    let sources = sources_file(
        &dir,
        &format!(
            "sources:\n  - id: names\n    type: file\n    path: {}\n    format: lines\n",
            dir.path().join("names.txt").display()
        ),
    );
    let rule_path = dir.path().join("rule.yml");
    std::fs::write(&rule_path, RULE).unwrap();
    let pipeline = parse_pipeline(
        "name: feed\nvars:\n  feed:\n    - 'C:\\Temp\\${source.names.0}'\n    - 'C:\\Temp\\${source.names.1}'\ntransformations:\n  - type: value_placeholders\n",
    )
    .unwrap();
    assert_eq!(pipeline.vars["feed"][0], r"C:\Temp\${source.names.0}");
    let mut engine = RuntimeEngine::new(
        rule_path,
        vec![pipeline],
        CorrelationConfig::default(),
        false,
    );
    engine.set_source_resolver(Arc::new(DefaultSourceResolver::new()));
    engine.set_external_sources(sources);
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    for value in [r"C:\Temp\*", r"C:\Temp\?x"] {
        assert!(matches(&proc, value), "{value:?} matches itself");
    }
    for other in [
        r"C:\Temp\anything",
        r"C:\Temp\",
        r"C:\Temp\ax",
        r"C:\Temp\\*",
    ] {
        assert!(!matches(&proc, other), "{other:?} must not match");
    }
}

#[cfg(feature = "stix-source")]
#[tokio::test(flavor = "multi_thread")]
async fn stix_indicator_values_match_literally() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/stix-source/escaped.json"
    );
    let sources = sources_file(
        &dir,
        &format!(
            "sources:\n  - id: ti\n    type: file\n    path: {fixture}\n    format: stix\n    stix:\n      observables: [url, domain, file_name]\n"
        ),
    );
    let rule_path = dir.path().join("rule.yml");
    std::fs::write(&rule_path, RULE).unwrap();
    let pipeline = parse_pipeline(
        "name: feed\nvars:\n  feed:\n    - \"${source.ti.url}\"\n    - \"${source.ti.domain}\"\n    - \"${source.ti.file_name}\"\ntransformations:\n  - type: value_placeholders\n",
    )
    .unwrap();
    let mut engine = RuntimeEngine::new(
        rule_path,
        vec![pipeline],
        CorrelationConfig::default(),
        false,
    );
    engine.set_source_resolver(Arc::new(DefaultSourceResolver::new()));
    engine.set_external_sources(sources);
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    for value in ["http://bad.example/a.php?id=1", "*", r"C:\Windows\a*b"] {
        assert!(matches(&proc, value), "{value:?} matches itself");
    }
    for other in [
        "http://bad.example/a.phpXid=1",
        "evil.example",
        r"C:\Windows\aXXb",
    ] {
        assert!(!matches(&proc, other), "{other:?} must not match");
    }
}

#[test]
fn wildcards_must_be_a_boolean() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sources.yml");
    std::fs::write(
        &path,
        "sources:\n  - id: feed\n    type: watchlist\n    wildcards: sometimes\n",
    )
    .unwrap();
    let err = parse_sources_file(&path).unwrap_err().to_string();
    assert!(err.contains("wildcards must be true or false"), "{err}");
}

#[test]
fn stix_and_taxii_sources_reject_wildcards() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sources.yml");
    for source in [
        "type: file\n    path: feed.json\n    format: stix",
        "type: taxii\n    url: https://taxii.example/api/\n    collection: 91a7b528-80eb-42ed-a74d-c6fbd5a26116",
    ] {
        std::fs::write(
            &path,
            format!("sources:\n  - id: ti\n    {source}\n    wildcards: true\n"),
        )
        .unwrap();
        let err = parse_sources_file(&path).unwrap_err().to_string();
        assert!(err.contains("escape their own values"), "{err}");
    }
}
