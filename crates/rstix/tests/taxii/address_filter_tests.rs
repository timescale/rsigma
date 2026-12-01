//! Address-filter behavior against a local TAXII mock.

use std::net::IpAddr;
use std::sync::Arc;

use rstix::taxii::{BearerAuth, RetryPolicy, TaxiiClient, TaxiiClientConfig, TaxiiError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::support::{taxii_json, wiremock_config};

fn no_retry(config: TaxiiClientConfig) -> TaxiiClientConfig {
    config.retry_policy(RetryPolicy {
        max_attempts: 0,
        ..RetryPolicy::default()
    })
}

fn reject_loopback() -> Arc<dyn Fn(IpAddr) -> bool + Send + Sync> {
    Arc::new(|ip: IpAddr| !ip.is_loopback())
}

fn discovery_ok() -> ResponseTemplate {
    taxii_json(200, serde_json::json!({ "title": "Server" }))
}

#[tokio::test]
async fn literal_loopback_is_rejected_before_the_request() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/taxii2/"))
        .respond_with(discovery_ok())
        .mount(&server)
        .await;

    let client =
        TaxiiClient::new(no_retry(wiremock_config(&server)).address_filter(reject_loopback()))
            .unwrap();
    let err = client.discover().await.expect_err("loopback literal");
    assert!(matches!(err, TaxiiError::DestinationRejected { .. }));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn hostname_resolving_to_loopback_is_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/taxii2/"))
        .respond_with(discovery_ok())
        .mount(&server)
        .await;
    let port = url::Url::parse(&server.uri()).unwrap().port().unwrap();
    let client = TaxiiClient::new(
        no_retry(TaxiiClientConfig::new(format!("http://localhost:{port}")))
            .allow_insecure_http(true)
            .address_filter(reject_loopback()),
    )
    .unwrap();
    assert!(client.discover().await.is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn filter_follows_redirects_one_hop_at_a_time() {
    let server = MockServer::start().await;
    let landed = format!("{}/taxii2/landed/", server.uri().trim_end_matches('/'));
    Mock::given(method("GET"))
        .and(path("/taxii2/"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", landed))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/taxii2/landed/"))
        .respond_with(discovery_ok())
        .mount(&server)
        .await;

    let filtered = TaxiiClient::new(
        no_retry(wiremock_config(&server)).address_filter(Arc::new(|_: IpAddr| true)),
    )
    .unwrap();
    filtered.discover().await.expect("redirect followed");
    assert_eq!(
        filtered_paths(&server).await,
        ["/taxii2/", "/taxii2/landed/"]
    );
}

#[tokio::test]
async fn a_redirect_to_a_rejected_address_is_not_followed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/taxii2/"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
        )
        .mount(&server)
        .await;
    let client =
        TaxiiClient::new(no_retry(wiremock_config(&server)).address_filter(reject_link_local()))
            .unwrap();
    let err = client.discover().await.expect_err("metadata redirect");
    assert!(
        matches!(err, TaxiiError::DestinationRejected { .. }),
        "{err}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn credentials_stay_with_the_original_origin() {
    let server = MockServer::start().await;
    let port = url::Url::parse(&server.uri()).unwrap().port().unwrap();
    Mock::given(method("GET"))
        .and(path("/taxii2/"))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "location",
            format!("http://localhost:{port}/taxii2/elsewhere/"),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/taxii2/elsewhere/"))
        .respond_with(discovery_ok())
        .mount(&server)
        .await;
    let client = TaxiiClient::new(
        no_retry(wiremock_config(&server))
            .auth(BearerAuth::new("s3cret"))
            .address_filter(Arc::new(|_: IpAddr| true)),
    )
    .unwrap();
    client.discover().await.expect("redirect followed");
    let requests = server.received_requests().await.unwrap();
    assert!(requests[0].headers.contains_key("authorization"));
    assert!(!requests[1].headers.contains_key("authorization"));
}

#[tokio::test]
async fn too_many_redirects_stop() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/taxii2/"))
        .mount(&server)
        .await;
    let client = TaxiiClient::new(
        no_retry(wiremock_config(&server)).address_filter(Arc::new(|_: IpAddr| true)),
    )
    .unwrap();
    let err = client.discover().await.expect_err("redirect loop");
    assert!(matches!(err, TaxiiError::Redirect { .. }), "{err}");
}

#[tokio::test]
async fn without_a_filter_redirects_follow_reqwests_policy() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/taxii2/"))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "location",
            format!("{}/taxii2/landed/", server.uri().trim_end_matches('/')),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/taxii2/landed/"))
        .respond_with(discovery_ok())
        .mount(&server)
        .await;
    let open = TaxiiClient::new(no_retry(wiremock_config(&server))).unwrap();
    open.discover().await.expect("redirect followed");
}

fn reject_link_local() -> Arc<dyn Fn(IpAddr) -> bool + Send + Sync> {
    Arc::new(|ip: IpAddr| match ip {
        IpAddr::V4(v4) => !v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    })
}

/// A forward proxy on 127.0.0.1 that answers every request with `response`
/// and records each request line.
fn forward_proxy(response: String) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = lines.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            seen.lock()
                .unwrap()
                .push(text.lines().next().unwrap_or_default().to_owned());
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (port, lines)
}

fn taxii_discovery_response() -> String {
    let body = r#"{"title":"Through the proxy"}"#;
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/taxii+json;version=2.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn through_proxy(base: &str, proxy_port: u16) -> TaxiiClientConfig {
    no_retry(TaxiiClientConfig::new(base))
        .allow_insecure_http(true)
        .proxies(Some(&format!("http://localhost:{proxy_port}")), None, None)
        .address_filter(Arc::new(|ip: IpAddr| {
            !ip.is_loopback()
                && !match ip {
                    IpAddr::V4(v4) => v4.is_link_local(),
                    IpAddr::V6(_) => false,
                }
        }))
}

#[tokio::test]
async fn a_proxy_on_a_rejected_address_still_carries_allowed_requests() {
    let (proxy_port, lines) = forward_proxy(taxii_discovery_response());
    let client = TaxiiClient::new(through_proxy(
        "http://taxii.rsigma-test.invalid",
        proxy_port,
    ))
    .unwrap();
    let discovery = client
        .discover()
        .await
        .expect("discovery through the proxy");
    assert_eq!(discovery.title, "Through the proxy");
    assert_eq!(
        lines.lock().unwrap().as_slice(),
        ["GET http://taxii.rsigma-test.invalid/taxii2/ HTTP/1.1"]
    );
}

#[tokio::test]
async fn proxied_destinations_are_checked_before_the_proxy_sees_them() {
    let (proxy_port, lines) = forward_proxy(taxii_discovery_response());
    for base in [
        "http://metadata.google.internal",
        "http://169.254.169.254",
        "http://localhost:1",
    ] {
        let client = TaxiiClient::new(through_proxy(base, proxy_port)).unwrap();
        let err = client.discover().await.expect_err(base);
        assert!(
            matches!(err, TaxiiError::DestinationRejected { .. }),
            "{base}: {err}"
        );
    }
    assert!(
        lines.lock().unwrap().is_empty(),
        "the proxy saw a rejected request"
    );
}

#[tokio::test]
async fn a_redirect_through_the_proxy_is_checked_per_hop() {
    let (proxy_port, lines) = forward_proxy(
        "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_owned(),
    );
    let client = TaxiiClient::new(through_proxy(
        "http://taxii.rsigma-test.invalid",
        proxy_port,
    ))
    .unwrap();
    let err = client.discover().await.expect_err("metadata redirect");
    assert!(
        matches!(err, TaxiiError::DestinationRejected { .. }),
        "{err}"
    );
    assert_eq!(lines.lock().unwrap().len(), 1);
}

/// Accept and close connections on 127.0.0.1, counting them.
fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stream.is_err() {
                break;
            }
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    (port, count)
}

#[tokio::test]
async fn the_proxy_host_is_filtered_for_requests_that_do_not_go_through_it() {
    let (origin, connections) = counting_listener();
    let (proxy_port, lines) = forward_proxy(format!(
        "HTTP/1.1 302 Found\r\nLocation: https://localhost:{origin}/taxii2/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ));

    let direct = TaxiiClient::new(through_proxy(
        &format!("https://localhost:{origin}"),
        proxy_port,
    ))
    .unwrap();
    direct
        .discover()
        .await
        .expect_err("direct request to the proxy host");

    let redirected = TaxiiClient::new(through_proxy(
        "http://taxii.rsigma-test.invalid",
        proxy_port,
    ))
    .unwrap();
    redirected
        .discover()
        .await
        .expect_err("redirect to the proxy host");
    assert_eq!(
        lines.lock().unwrap().len(),
        1,
        "the redirect came through the proxy"
    );
    assert_eq!(
        connections.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a request that does not go through the proxy reached a rejected address on its host"
    );
}

async fn filtered_paths(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|request| request.url.path().to_owned())
        .collect()
}
