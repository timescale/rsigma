use rstix::core::StixId;
use rstix::store::{MemoryStore, StixStore};
use rstix::taxii::{
    IngestError, IngestOptions, TaxiiError, TaxiiFilter, ingest_collection,
    ingest_collection_with_bundle_id,
};
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};

use super::ingest_support::{
    api_root_url, minimal_indicator, taxii_json, wiremock_client_no_preflight,
};

const API_ROOT: &str = "/api1/";

#[tokio::test]
async fn ingest_collection_imports_paginated_objects() {
    let server = wiremock::MockServer::start().await;
    let api = api_root_url(&server);

    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .and(query_param("limit", "1"))
        .and(query_param_is_missing("next"))
        .respond_with(taxii_json(
            200,
            serde_json::json!({
                "more": true,
                "next": "cursor-2",
                "objects": [minimal_indicator()]
            }),
        ))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .and(query_param("next", "cursor-2"))
        .respond_with(taxii_json(
            200,
            serde_json::json!({
                "more": false,
                "objects": [{
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--11111111-1111-1111-1111-111111111111",
                    "created": "2016-04-06T20:03:48.000Z",
                    "modified": "2016-04-06T20:03:48.000Z",
                    "indicator_types": ["malicious-activity"],
                    "pattern": "[ipv4-addr:value = '192.0.2.2']",
                    "pattern_type": "stix",
                    "valid_from": "2016-01-01T00:00:00Z"
                }]
            }),
        ))
        .mount(&server)
        .await;

    let client = wiremock_client_no_preflight(&server);
    let store = MemoryStore::new();
    let report = ingest_collection(&client, &store, &api, "col1", TaxiiFilter::new().limit(1))
        .await
        .expect("ingest");

    assert_eq!(report.import.objects_added, 2);
    assert!(
        store
            .get(&StixId::parse("indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f").unwrap())
            .expect("get")
            .is_some()
    );
    assert!(
        store
            .get(&StixId::parse("indicator--11111111-1111-1111-1111-111111111111").unwrap())
            .expect("get")
            .is_some()
    );
}

#[tokio::test]
async fn ingest_collection_is_idempotent() {
    let server = wiremock::MockServer::start().await;
    let api = api_root_url(&server);

    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .respond_with(taxii_json(
            200,
            serde_json::json!({
                "more": false,
                "objects": [minimal_indicator()]
            }),
        ))
        .mount(&server)
        .await;

    let client = wiremock_client_no_preflight(&server);
    let store = MemoryStore::new();
    let filter = TaxiiFilter::new();

    let first = ingest_collection(&client, &store, &api, "col1", filter.clone())
        .await
        .expect("first ingest");
    assert_eq!(first.import.objects_added, 1);

    let second = ingest_collection(&client, &store, &api, "col1", filter)
        .await
        .expect("second ingest");
    assert_eq!(second.import.objects_deduplicated, 1);
}

#[tokio::test]
async fn ingest_collection_resolves_forward_refs_across_pages() {
    let server = wiremock::MockServer::start().await;
    let api = api_root_url(&server);
    let indicator_id = "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f";

    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .and(query_param("limit", "1"))
        .and(query_param_is_missing("next"))
        .respond_with(taxii_json(
            200,
            serde_json::json!({
                "more": true,
                "next": "cursor-2",
                "objects": [{
                    "type": "report",
                    "spec_version": "2.1",
                    "id": "report--84e4d88f-44ea-4bcd-bbf3-b2c1c320bcb3",
                    "created": "2015-12-21T19:59:11.000Z",
                    "modified": "2015-12-21T19:59:11.000Z",
                    "name": "Forward ref report",
                    "published": "2016-01-20T17:00:00.000Z",
                    "report_types": ["threat-report"],
                    "object_refs": [indicator_id]
                }]
            }),
        ))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .and(query_param("next", "cursor-2"))
        .respond_with(taxii_json(
            200,
            serde_json::json!({
                "more": false,
                "objects": [minimal_indicator()]
            }),
        ))
        .mount(&server)
        .await;

    let client = wiremock_client_no_preflight(&server);
    let store = MemoryStore::new();
    let report = ingest_collection(&client, &store, &api, "col1", TaxiiFilter::new().limit(1))
        .await
        .expect("ingest");

    assert!(
        report.import.unresolved_references.is_empty(),
        "forward ref to indicator on page 2 must resolve after full ingest: {:?}",
        report.import.unresolved_references
    );
}

#[tokio::test]
async fn ingest_collection_stops_on_a_repeated_cursor() {
    let server = wiremock::MockServer::start().await;
    let api = api_root_url(&server);
    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .respond_with(taxii_json(
            200,
            serde_json::json!({ "more": true, "next": "same", "objects": [minimal_indicator()] }),
        ))
        .mount(&server)
        .await;
    let client = wiremock_client_no_preflight(&server);
    let store = MemoryStore::new();
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ingest_collection(&client, &store, &api, "col1", TaxiiFilter::new()),
    )
    .await
    .expect("a repeating cursor must end the ingest")
    .expect_err("repeated cursor");
    assert!(matches!(
        err,
        rstix::taxii::IngestError::Taxii(rstix::taxii::TaxiiError::RepeatedPaginationCursor)
    ));
}

#[tokio::test]
async fn ingest_collection_stops_when_416_recovery_repeats_the_filter() {
    let server = wiremock::MockServer::start().await;
    let api = api_root_url(&server);
    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .respond_with(taxii_json(416, serde_json::json!({ "title": "expired" })))
        .mount(&server)
        .await;
    let client = wiremock_client_no_preflight(&server);
    let store = MemoryStore::new();
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ingest_collection(&client, &store, &api, "col1", TaxiiFilter::new()),
    )
    .await
    .expect("416 recovery must end")
    .expect_err("416");
    assert!(matches!(
        err,
        rstix::taxii::IngestError::Taxii(
            rstix::taxii::TaxiiError::RequestedRangeNotSatisfiable { .. }
        )
    ));
}

fn numbered_indicator(n: usize) -> serde_json::Value {
    let mut indicator = minimal_indicator();
    indicator["id"] = serde_json::json!(format!("indicator--00000000-0000-4000-8000-{n:012x}"));
    indicator
}

/// Serves `per_page` new indicators per request and always has more,
/// handing out cursor `n` for page `n`.
#[derive(Clone)]
struct EndlessPages {
    per_page: usize,
    hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl wiremock::Respond for EndlessPages {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        self.hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let page: usize = request
            .url
            .query_pairs()
            .find(|(key, _)| key == "next")
            .and_then(|(_, value)| value.parse().ok())
            .unwrap_or(0);
        let objects: Vec<_> = (0..self.per_page)
            .map(|n| numbered_indicator(page * self.per_page + n))
            .collect();
        taxii_json(
            200,
            serde_json::json!({ "more": true, "next": (page + 1).to_string(), "objects": objects }),
        )
    }
}

async fn endless_server(per_page: usize) -> (wiremock::MockServer, EndlessPages) {
    let server = wiremock::MockServer::start().await;
    let responder = EndlessPages {
        per_page,
        hits: Default::default(),
    };
    Mock::given(method("GET"))
        .and(path(format!("{API_ROOT}collections/col1/objects/")))
        .respond_with(responder.clone())
        .mount(&server)
        .await;
    (server, responder)
}

async fn ingest_with(
    server: &wiremock::MockServer,
    store: &MemoryStore,
    filter: TaxiiFilter,
    options: IngestOptions,
) -> Result<rstix::taxii::IngestReport, rstix::taxii::IngestError> {
    ingest_collection_with_bundle_id(
        &wiremock_client_no_preflight(server),
        store,
        &api_root_url(server),
        "col1",
        filter,
        StixId::parse(rstix::taxii::DEFAULT_INGEST_BUNDLE_ID).unwrap(),
        options,
    )
    .await
}

fn stored(store: &MemoryStore) -> usize {
    store
        .query(&rstix::store::StixQuery::new())
        .expect("query")
        .objects
        .len()
}

#[tokio::test]
async fn oversized_page_rejected() {
    let (server, _) = endless_server(5).await;
    let store = MemoryStore::new();
    let err = ingest_with(
        &server,
        &store,
        TaxiiFilter::new().limit(2),
        IngestOptions::default(),
    )
    .await
    .expect_err("five objects for a limit of two");
    assert!(
        matches!(
            err,
            IngestError::Taxii(TaxiiError::OversizedPage { count: 5, limit: 2 })
        ),
        "{err:?}"
    );
    assert_eq!(stored(&store), 0, "the page is not imported");

    let (server, _) = endless_server(4).await;
    let err = ingest_with(
        &server,
        &store,
        TaxiiFilter::new().limit(2),
        IngestOptions::default().max_pages_per_sync(1),
    )
    .await
    .expect_err("one page allowed");
    assert!(
        matches!(
            err,
            IngestError::Taxii(TaxiiError::SyncLimitExceeded { .. })
        ),
        "twice the limit is accepted: {err:?}"
    );
    assert_eq!(stored(&store), 4);
}

#[tokio::test]
async fn ingest_stops_at_max_pages_per_sync() {
    let (server, responder) = endless_server(1).await;
    let store = MemoryStore::new();
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ingest_with(
            &server,
            &store,
            TaxiiFilter::new().limit(1),
            IngestOptions::default().max_pages_per_sync(3),
        ),
    )
    .await
    .expect("the page limit ends the ingest")
    .expect_err("more pages than allowed");
    assert!(
        matches!(
            err,
            IngestError::Taxii(TaxiiError::SyncLimitExceeded {
                max_pages: 3,
                max_objects: rstix::taxii::DEFAULT_MAX_OBJECTS_PER_SYNC,
            })
        ),
        "{err:?}"
    );
    assert_eq!(responder.hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(stored(&store), 3, "the pages fetched stay imported");
}

#[tokio::test]
async fn ingest_stops_before_a_page_past_max_objects_per_sync() {
    let (server, responder) = endless_server(2).await;
    let store = MemoryStore::new();
    let err = ingest_with(
        &server,
        &store,
        TaxiiFilter::new().limit(2),
        IngestOptions::default().max_objects_per_sync(5),
    )
    .await
    .expect_err("more objects than allowed");
    assert!(
        matches!(
            err,
            IngestError::Taxii(TaxiiError::SyncLimitExceeded { max_objects: 5, .. })
        ),
        "{err:?}"
    );
    assert_eq!(responder.hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(stored(&store), 4, "the third page would pass the limit");
}

#[test]
fn ingest_options_default_limits() {
    let options = IngestOptions::default();
    assert_eq!(options.max_pages_per_sync, 10_000);
    assert_eq!(options.max_objects_per_sync, 1_000_000);
}
