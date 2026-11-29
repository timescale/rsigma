//! A source whose payload does not parse within its `timeout` fails on its own.

#![cfg(feature = "stix-source")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use rsigma_eval::pipeline::sources::{
    DataFormat, DynamicSource, ErrorPolicy, RefreshPolicy, SourceType, StixOptions,
};
use rsigma_runtime::SourceErrorKind;
use rsigma_runtime::SourceResolver;
use rsigma_runtime::sources::DefaultSourceResolver;
use rstix::core::StixTimestamp;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/stix-source")
        .join(format!("{name}.json"))
}

fn stix_file(id: &str, timeout: Duration, on_error: ErrorPolicy) -> DynamicSource {
    DynamicSource {
        id: id.to_owned(),
        source_type: SourceType::File {
            path: fixture("mixed"),
            format: DataFormat::Stix,
            extract: None,
            stix: Some(StixOptions::all()),
        },
        refresh: RefreshPolicy::OnDemand,
        timeout: Some(timeout),
        on_error,
        required: true,
        default: None,
        wildcards: false,
    }
}

fn resolver() -> DefaultSourceResolver {
    DefaultSourceResolver::new()
        .with_stix_clock(StixTimestamp::parse("2026-06-01T00:00:00.000Z").unwrap())
}

#[tokio::test]
async fn a_parse_past_the_source_timeout_fails_that_source_only() {
    let resolver = resolver();
    let slow = stix_file("slow", Duration::ZERO, ErrorPolicy::Fail);
    let err = resolver.resolve(&slow).await.expect_err("no time to parse");
    assert_eq!(err.source_id, "slow");
    assert!(matches!(err.kind, SourceErrorKind::Timeout), "{err}");

    let other = stix_file("other", Duration::from_secs(30), ErrorPolicy::Fail);
    let value = resolver.resolve(&other).await.expect("other source").data;
    assert!(value["domain"].as_array().is_some_and(|d| !d.is_empty()));
}

#[tokio::test]
async fn a_timed_out_parse_serves_the_cached_value_when_asked_to() {
    let resolver = resolver();
    let good = stix_file("feed", Duration::from_secs(30), ErrorPolicy::UseCached);
    let first = resolver.resolve(&good).await.expect("first resolve").data;

    let slow = stix_file("feed", Duration::ZERO, ErrorPolicy::UseCached);
    let cached = resolver.resolve(&slow).await.expect("cached value");
    assert!(cached.from_cache);
    assert_eq!(cached.data, first);
}
