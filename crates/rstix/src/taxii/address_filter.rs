//! Destination checks for TAXII HTTP.
//!
//! When a caller installs a filter, name resolution drops rejected addresses
//! and every request, including each redirect hop, is checked before it is
//! sent: an IP-literal host must pass the filter, the host name of a cloud
//! metadata service is treated as the address it stands for, and a request
//! that goes through a proxy is refused when its host resolves here to a
//! rejected address, since the proxy, not this host, picks the address it
//! connects to. Requests go through the proxies [`ProxyRoutes`] names, and
//! the proxies' own hosts are never filtered.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use hyper_util::client::proxy::matcher::Matcher;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Url;

use super::TaxiiError;

pub(crate) type AddressFilter = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Host names of cloud metadata services, checked as the address they stand
/// for.
const METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
];

const METADATA_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

const PROXY_VARIABLES: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Which proxy, if any, a TAXII request goes through. Built with the matcher
/// reqwest itself uses for `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and
/// `NO_PROXY`, or from explicit settings.
#[derive(Clone)]
pub(crate) struct ProxyRoutes {
    matcher: Arc<Matcher>,
    proxies: Arc<Vec<Url>>,
}

impl ProxyRoutes {
    pub(crate) fn from_env() -> Self {
        let values: Vec<String> = PROXY_VARIABLES
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .filter(|value| !value.is_empty())
            .collect();
        Self::with_matcher(Matcher::from_env(), &values)
    }

    pub(crate) fn new(http: Option<&str>, https: Option<&str>, no_proxy: Option<&str>) -> Self {
        let mut builder = Matcher::builder();
        if let Some(http) = http {
            builder = builder.http(http);
        }
        if let Some(https) = https {
            builder = builder.https(https);
        }
        if let Some(no_proxy) = no_proxy {
            builder = builder.no(no_proxy);
        }
        let values: Vec<String> = [http, https]
            .into_iter()
            .flatten()
            .map(str::to_owned)
            .collect();
        Self::with_matcher(builder.build(), &values)
    }

    fn with_matcher(matcher: Matcher, values: &[String]) -> Self {
        let proxies = values
            .iter()
            .filter_map(|value| {
                let value = if value.contains("://") {
                    value.clone()
                } else {
                    format!("http://{value}")
                };
                Url::parse(&value).ok()
            })
            .collect();
        Self {
            matcher: Arc::new(matcher),
            proxies: Arc::new(proxies),
        }
    }

    /// The proxy `url` goes through, with its credentials.
    pub(crate) fn proxy_for(&self, url: &Url) -> Option<Url> {
        let uri: http::Uri = url.as_str().parse().ok()?;
        let intercept = self.matcher.intercept(&uri)?;
        let chosen = Url::parse(&intercept.uri().to_string()).ok()?;
        let configured = self.proxies.iter().find(|proxy| {
            proxy.host_str() == chosen.host_str()
                && proxy.port_or_known_default() == chosen.port_or_known_default()
        });
        Some(configured.cloned().unwrap_or(chosen))
    }

    fn is_proxy_host(&self, host: &str) -> bool {
        let host = normalize_host(host);
        self.proxies
            .iter()
            .filter_map(Url::host_str)
            .any(|proxy| normalize_host(proxy) == host)
    }

    /// A reqwest proxy that routes each request the way [`Self::proxy_for`]
    /// says.
    pub(crate) fn reqwest_proxy(&self) -> reqwest::Proxy {
        let routes = self.clone();
        reqwest::Proxy::custom(move |url| routes.proxy_for(url))
    }
}

fn normalize_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(crate) struct FilteringResolver {
    pub permit: AddressFilter,
    pub routes: ProxyRoutes,
}

#[derive(Debug)]
struct NoPermittedAddress(String);

impl std::fmt::Display for NoPermittedAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no permitted address for {}", self.0)
    }
}

impl std::error::Error for NoPermittedAddress {}

impl Resolve for FilteringResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let permit = Arc::clone(&self.permit);
        let exempt = self.routes.is_proxy_host(&host);
        Box::pin(async move {
            let lookup_host = host.clone();
            let joined =
                tokio::task::spawn_blocking(move || (lookup_host.as_str(), 0u16).to_socket_addrs())
                    .await;
            let looked_up = match joined {
                Ok(Ok(addrs)) => addrs,
                Ok(Err(err)) => {
                    return Err(Box::new(err) as Box<dyn std::error::Error + Send + Sync>);
                }
                Err(err) => {
                    return Err(Box::new(err) as Box<dyn std::error::Error + Send + Sync>);
                }
            };
            let permitted: Vec<SocketAddr> = looked_up
                .filter(|addr| exempt || permit(addr.ip()))
                .collect();
            if permitted.is_empty() {
                return Err(
                    Box::new(NoPermittedAddress(host)) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            Ok(Box::new(permitted.into_iter()) as Addrs)
        })
    }
}

/// Check the destination of `url` before a request or redirect hop is sent
/// to it.
pub(crate) async fn check_destination(
    url: &Url,
    filter: &AddressFilter,
    routes: &ProxyRoutes,
) -> Result<(), TaxiiError> {
    let rejected = || TaxiiError::DestinationRejected {
        host: url.host_str().unwrap_or_default().to_owned(),
    };
    let host = match url.host() {
        Some(url::Host::Ipv4(ip)) => {
            return filter(IpAddr::V4(ip)).then_some(()).ok_or_else(rejected);
        }
        Some(url::Host::Ipv6(ip)) => {
            return filter(IpAddr::V6(ip)).then_some(()).ok_or_else(rejected);
        }
        Some(url::Host::Domain(domain)) => normalize_host(domain),
        None => return Ok(()),
    };
    if METADATA_HOSTS.contains(&host.as_str()) && !filter(METADATA_ADDRESS) {
        return Err(rejected());
    }
    if routes.proxy_for(url).is_none() {
        return Ok(());
    }
    let lookup = host.clone();
    if let Ok(Ok(addrs)) =
        tokio::task::spawn_blocking(move || (lookup.as_str(), 0u16).to_socket_addrs()).await
    {
        for addr in addrs {
            if !filter(addr.ip()) {
                return Err(rejected());
            }
        }
    }
    Ok(())
}
