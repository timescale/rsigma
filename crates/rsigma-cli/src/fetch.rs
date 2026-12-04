//! Downloads of the remote inputs commands accept in place of a local file:
//! the `rule coverage` Atomic Red Team index and baseline layer, the
//! `rule visibility` mapping table, and the `rule scorecard` and
//! `rule hygiene` metrics source.
//!
//! Every download follows the daemon's default egress policy: a link-local
//! or cloud-metadata address is refused whether the URL names it, a hostname
//! resolves to it, or a redirect leads to it, and a cloud-metadata host name
//! is refused outright. A download goes through the proxy `HTTPS_PROXY`,
//! `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY` name for it; a proxied
//! destination is refused when its host resolves here to a denied address.

/// Whether `spec` names a remote input (an `http` or `https` URL) rather
/// than a local path.
pub(crate) fn is_remote(spec: &str) -> bool {
    ["http://", "https://"].iter().any(|scheme| {
        spec.get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
    })
}

/// Whether `spec` is a Windows network or device path: a UNC share
/// (`\\host\share`), or a `\\?\` or `\\.\` path, with either slash. Opening
/// one, or only resolving it, can reach another machine, so the string form
/// is what counts on every platform.
pub(crate) fn is_network_path(spec: &str) -> bool {
    spec.replace('/', "\\").starts_with("\\\\")
}

/// Download `url` as text under the default egress policy. The error does
/// not repeat the URL.
pub(crate) fn get_text(url: &str) -> Result<String, String> {
    #[cfg(feature = "ocsf")]
    {
        http::get_text(
            url,
            rsigma_runtime::default_egress_policy(),
            &rsigma_runtime::ProxyRoutes::from_env(),
        )
    }
    #[cfg(not(feature = "ocsf"))]
    {
        let _ = url;
        Err("downloads need the egress policy of the default `daemon` feature (or `ocsf`); rebuild with it or pass a local file".to_string())
    }
}

#[cfg(feature = "ocsf")]
mod http {
    use std::io;

    use rsigma_runtime::{EgressPolicy, ProxyRoutes};
    use ureq::config::Config;
    use ureq::http::Uri;
    use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

    /// Redirect hops followed before giving up, as the daemon's clients do.
    const MAX_REDIRECTS: usize = 10;

    /// Resolves hostnames and keeps only the addresses `policy` permits, so
    /// the connection goes to an address that passed the check even when DNS
    /// answers differently on a second lookup. Only the proxy the request
    /// goes through, when it goes through one, is resolved without
    /// filtering, and only for its own host and port.
    #[derive(Debug)]
    struct EgressResolver {
        policy: EgressPolicy,
        /// Host and port of the proxy this request goes through.
        proxy: Option<(String, u16)>,
        inner: DefaultResolver,
    }

    fn normalize_host(host: &str) -> String {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }

    impl EgressResolver {
        fn is_proxy(&self, uri: &Uri) -> bool {
            let Some((host, port)) = &self.proxy else {
                return false;
            };
            let uri_port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                Some("https") => 443,
                _ => 80,
            });
            uri.host().is_some_and(|h| normalize_host(h) == *host) && uri_port == *port
        }
    }

    impl Resolver for EgressResolver {
        fn resolve(
            &self,
            uri: &Uri,
            config: &Config,
            timeout: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let resolved = self.inner.resolve(uri, config, timeout)?;
            if self.is_proxy(uri) {
                return Ok(resolved);
            }
            let mut permitted = self.inner.empty();
            let mut denial = None;
            for address in resolved.iter() {
                match self.policy.permit_ip(address.ip()) {
                    Ok(()) => permitted.push(*address),
                    Err(error) => {
                        denial.get_or_insert(error);
                    }
                }
            }
            match denial {
                Some(error) if permitted.is_empty() => Err(ureq::Error::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    error.to_string(),
                ))),
                _ => Ok(permitted),
            }
        }
    }

    /// Download `url` under `policy` through the proxies `routes` names,
    /// following redirects one hop at a time so each target is checked
    /// before it is requested.
    pub(super) fn get_text(
        url: &str,
        policy: EgressPolicy,
        routes: &ProxyRoutes,
    ) -> Result<String, String> {
        let mut current = url::Url::parse(url).map_err(|error| format!("invalid URL: {error}"))?;
        for _ in 0..=MAX_REDIRECTS {
            policy
                .check_destination_blocking(current.as_str(), routes)
                .map_err(|denial| denial.to_string())?;
            let proxy_url = routes.proxy_for(current.as_str());
            let proxy = match &proxy_url {
                Some(proxy) => Some(
                    ureq::Proxy::new(proxy).map_err(|error| format!("invalid proxy: {error}"))?,
                ),
                None => None,
            };
            let proxy_target = proxy_url
                .as_deref()
                .and_then(|proxy| url::Url::parse(proxy).ok())
                .and_then(|proxy| {
                    Some((
                        normalize_host(proxy.host_str()?),
                        proxy.port_or_known_default()?,
                    ))
                });
            let config = ureq::Agent::config_builder()
                .max_redirects(0)
                .http_status_as_error(false)
                .tls_config(crate::tls_policy::ureq_tls_config())
                .proxy(proxy)
                .build();
            let agent = ureq::Agent::with_parts(
                config,
                DefaultConnector::new(),
                EgressResolver {
                    policy,
                    proxy: proxy_target,
                    inner: DefaultResolver::default(),
                },
            );
            let response = agent
                .get(current.as_str())
                .call()
                .map_err(|error| error.to_string())?;
            let status = response.status();
            if status.is_redirection() {
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| format!("HTTP {} redirect has no Location", status.as_u16()))?;
                current = current
                    .join(location)
                    .map_err(|error| format!("invalid redirect location: {error}"))?;
                continue;
            }
            if !status.is_success() {
                return Err(format!("http status: {}", status.as_u16()));
            }
            return response
                .into_body()
                .read_to_string()
                .map_err(|error| format!("reading the response: {error}"));
        }
        Err("too many redirects".to_string())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// Serve `responses` in order, one per connection, on 127.0.0.1, and
        /// count the connections.
        fn serve(responses: Vec<String>) -> (String, Arc<AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let connections = Arc::new(AtomicUsize::new(0));
            let counter = connections.clone();
            std::thread::spawn(move || {
                for (stream, response) in listener.incoming().zip(responses) {
                    let Ok(mut stream) = stream else { break };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                        line.clear();
                    }
                    let _ = stream.write_all(response.as_bytes());
                }
            });
            (format!("127.0.0.1:{port}"), connections)
        }

        /// Serve `responses` in order as a forward proxy on 127.0.0.1,
        /// answering a `CONNECT` and then the request tunneled through it,
        /// and record each request line it receives.
        fn forward_proxy(responses: Vec<String>) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen = requests.clone();
            std::thread::spawn(move || {
                for (stream, response) in listener.incoming().zip(responses) {
                    let Ok(mut stream) = stream else { break };
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() {
                            break;
                        }
                        let tunnel = line.starts_with("CONNECT ");
                        seen.lock().unwrap().push(line.trim_end().to_string());
                        line.clear();
                        while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                            line.clear();
                        }
                        if !tunnel {
                            break;
                        }
                        let _ = stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                    }
                    let _ = stream.write_all(response.as_bytes());
                }
            });
            (format!("http://localhost:{port}"), requests)
        }

        fn redirect(to: &str) -> String {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        }

        fn ok(body: &str) -> String {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }

        #[test]
        fn downloads_and_follows_an_allowed_redirect() {
            let (addr, connections) = serve(vec![redirect("/next"), ok("payload")]);
            let body = get_text(
                &format!("http://{addr}/start"),
                EgressPolicy::default(),
                &ProxyRoutes::direct(),
            )
            .unwrap();
            assert_eq!(body, "payload");
            assert_eq!(connections.load(Ordering::SeqCst), 2);
        }

        #[test]
        fn refuses_link_local_and_metadata_literals() {
            for url in [
                "http://169.254.169.254/latest/meta-data/",
                "http://[fd00:ec2::254]/",
                "http://100.100.100.200/",
                "http://[::ffff:169.254.169.254]/",
            ] {
                let error =
                    get_text(url, EgressPolicy::default(), &ProxyRoutes::direct()).unwrap_err();
                assert!(error.contains("egress policy denied"), "{url}: {error}");
            }
        }

        #[test]
        fn refuses_a_redirect_to_a_metadata_address() {
            for target in [
                "http://169.254.169.254/latest/meta-data/iam/",
                "http://[fd00:ec2::254]/latest/",
                "http://[fe80::1]/",
            ] {
                let (addr, connections) = serve(vec![redirect(target)]);
                let error = get_text(
                    &format!("http://{addr}/"),
                    EgressPolicy::default(),
                    &ProxyRoutes::direct(),
                )
                .unwrap_err();
                assert!(error.contains("egress policy denied"), "{target}: {error}");
                assert_eq!(connections.load(Ordering::SeqCst), 1);
            }
        }

        #[test]
        fn filters_the_addresses_a_hostname_resolves_to() {
            let (addr, connections) = serve(vec![ok("never")]);
            let port = addr.rsplit_once(':').unwrap().1;
            let error = get_text(
                &format!("http://localhost:{port}/"),
                EgressPolicy::default().with_block_loopback(true),
                &ProxyRoutes::direct(),
            )
            .unwrap_err();
            assert!(
                error.contains("egress policy denied loopback address"),
                "{error}"
            );
            assert_eq!(connections.load(Ordering::SeqCst), 0);
        }

        #[test]
        fn reports_an_error_status() {
            let (addr, _) = serve(vec![
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            ]);
            let error = get_text(
                &format!("http://{addr}/"),
                EgressPolicy::default(),
                &ProxyRoutes::direct(),
            )
            .unwrap_err();
            assert_eq!(error, "http status: 404");
        }

        #[test]
        fn downloads_through_a_configured_proxy() {
            let (proxy, requests) = forward_proxy(vec![redirect("/next"), ok("payload")]);
            let routes = ProxyRoutes::new(Some(&proxy), None, None);
            let body = get_text(
                "http://feed.rsigma-test.invalid/start",
                EgressPolicy::default().with_block_loopback(true),
                &routes,
            )
            .unwrap();
            assert_eq!(body, "payload");
            assert_eq!(
                *requests.lock().unwrap(),
                [
                    "CONNECT feed.rsigma-test.invalid:80 HTTP/1.1",
                    "GET /start HTTP/1.1",
                    "CONNECT feed.rsigma-test.invalid:80 HTTP/1.1",
                    "GET /next HTTP/1.1",
                ]
            );
        }

        /// Accept and close connections on 127.0.0.1, counting them.
        fn counting_listener() -> (u16, Arc<AtomicUsize>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let connections = Arc::new(AtomicUsize::new(0));
            let counter = connections.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stream.is_err() {
                        break;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            });
            (port, connections)
        }

        #[test]
        fn filters_the_proxy_host_for_requests_that_do_not_go_through_it() {
            let strict = EgressPolicy::default().with_block_loopback(true);
            let (origin, connections) = counting_listener();
            let (proxy, requests) =
                forward_proxy(vec![redirect(&format!("https://localhost:{origin}/"))]);
            let routes = ProxyRoutes::new(Some(&proxy), None, None);

            let direct =
                get_text(&format!("https://localhost:{origin}/"), strict, &routes).unwrap_err();
            assert!(direct.contains("loopback address"), "{direct}");

            let redirected =
                get_text("http://feed.rsigma-test.invalid/", strict, &routes).unwrap_err();
            assert!(redirected.contains("loopback address"), "{redirected}");
            assert_eq!(requests.lock().unwrap().len(), 2, "CONNECT and GET");
            assert_eq!(
                connections.load(Ordering::SeqCst),
                0,
                "a request that does not go through the proxy reached a denied address on its host"
            );

            let (proxy, _) = forward_proxy(vec![ok("payload")]);
            let routes = ProxyRoutes::new(Some(&proxy), None, None);
            let body = get_text("http://feed.rsigma-test.invalid/", strict, &routes).unwrap();
            assert_eq!(body, "payload");
        }

        #[test]
        fn refuses_metadata_destinations_before_the_proxy_sees_them() {
            let (proxy, requests) = forward_proxy(vec![ok("never")]);
            let routes = ProxyRoutes::new(Some(&proxy), None, None);
            for url in [
                "http://169.254.169.254/latest/meta-data/",
                "http://metadata.google.internal/computeMetadata/v1/",
            ] {
                let error = get_text(url, EgressPolicy::default(), &routes).unwrap_err();
                assert!(error.contains("egress policy denied"), "{url}: {error}");
            }
            assert!(requests.lock().unwrap().is_empty());
        }

        #[test]
        fn checks_each_redirect_through_the_proxy() {
            let (proxy, requests) = forward_proxy(vec![
                redirect("http://169.254.169.254/latest/"),
                ok("never"),
            ]);
            let routes = ProxyRoutes::new(Some(&proxy), None, None);
            let error = get_text(
                "http://feed.rsigma-test.invalid/",
                EgressPolicy::default(),
                &routes,
            )
            .unwrap_err();
            assert!(error.contains("egress policy denied"), "{error}");
            assert_eq!(requests.lock().unwrap().len(), 2);
        }

        #[test]
        fn stops_after_too_many_redirects() {
            let (addr, _) = serve(vec![redirect("/again"); MAX_REDIRECTS + 1]);
            let error = get_text(
                &format!("http://{addr}/"),
                EgressPolicy::default(),
                &ProxyRoutes::direct(),
            )
            .unwrap_err();
            assert_eq!(error, "too many redirects");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_remote;

    #[test]
    fn remote_specs_are_http_and_https_urls_in_any_case() {
        for spec in [
            "http://x/metrics",
            "https://x",
            "HTTPS://X/index.yaml",
            "Http://x",
        ] {
            assert!(is_remote(spec), "{spec}");
        }
        for spec in [
            "./metrics.txt",
            "/srv/http/index.yaml",
            "file:///x",
            "ftp://x",
            "http:/x",
            "",
        ] {
            assert!(!is_remote(spec), "{spec}");
        }
    }
}
