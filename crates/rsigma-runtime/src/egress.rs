//! Egress policy enforcement for outbound HTTP traffic.
//!
//! Both the [pipeline source resolver](crate::sources::http) and the
//! [HTTP enricher](crate::enrichment::HttpEnricher) call out to operator-
//! configured URLs. Without a policy gate, any user with write access to
//! a Sigma rule or pipeline could point the daemon at well-known
//! sensitive endpoints (cloud metadata services at `169.254.169.254`,
//! internal admin APIs on link-local addresses, etc.) and trigger SSRF.
//!
//! [`EgressPolicy`] expresses a deny list of address classes (cloud
//! metadata, link-local, optionally loopback / private) and is applied
//! in three places:
//!
//! - At *DNS resolution time* via [`EgressFilteredResolver`], so a DNS
//!   rebinding attack that swaps the upstream's IP after a host-string
//!   check cannot defeat it.
//! - Before each request, via [`EgressPolicy::check_url`]. A URL whose host
//!   is an IP literal (`http://169.254.169.254/`, `http://[::1]/`) never
//!   reaches the resolver, because the HTTP client connects to the literal
//!   directly.
//! - On every redirect hop: the runtime's clients follow no redirects
//!   themselves, and `send_checked` follows them one hop at a time with the
//!   destination check before each, so an allowed upstream cannot bounce the
//!   request to a denied address.
//!
//! ## Proxies
//!
//! Requests go through the proxy that `HTTPS_PROXY`, `HTTP_PROXY`,
//! `ALL_PROXY`, and `NO_PROXY` name for them ([`ProxyRoutes`]), exactly as
//! reqwest would route them. A proxy resolves the destination itself, so for
//! a proxied request [`EgressPolicy::check_destination`] resolves the host
//! here first and refuses it when any address it resolves to is denied, and
//! refuses the host names of cloud metadata services outright. The proxy's
//! own address is the operator's choice and is not filtered for the
//! connection to the proxy, which a separate client makes; a request that
//! goes straight to the proxy's host, because the proxy does not serve its
//! scheme or `NO_PROXY` lists it, is filtered like any other.
//!
//! ## Defaults
//!
//! [`EgressPolicy::default()`] blocks link-local addresses (which
//! includes the canonical cloud-metadata endpoints `169.254.169.254`
//! and `fe80::/10`) and other known cloud-metadata addresses, but
//! leaves loopback and RFC1918 private addresses reachable. This
//! matches typical real-world deployments where the daemon may need
//! to reach an internal threat-intel API on a private IP while still
//! refusing to talk to a cloud metadata service.
//!
//! Operators can tighten the policy with
//! [`EgressPolicy::strict()`] (blocks loopback and private too) or
//! relax it with [`EgressPolicy::permissive()`] when running in a
//! controlled environment where SSRF is not a concern.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};

use hyper_util::client::proxy::matcher::Matcher;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Host names of cloud metadata services. They are refused like the address
/// they stand for even when a proxy, not this host, would resolve them.
const METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
];

/// The address the [`METADATA_HOSTS`] stand for.
const METADATA_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

/// Environment variables that name proxies.
const PROXY_VARIABLES: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Which proxy, if any, an outbound request goes through.
///
/// Built from `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and `NO_PROXY` (and
/// their lowercase forms) with the matcher reqwest itself uses, so the
/// egress check and the client agree on every URL.
#[derive(Clone)]
pub struct ProxyRoutes {
    matcher: Arc<Matcher>,
    /// The configured proxy URLs, with their credentials.
    proxies: Arc<Vec<reqwest::Url>>,
}

impl std::fmt::Debug for ProxyRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hosts: Vec<&str> = self.proxies.iter().filter_map(|p| p.host_str()).collect();
        f.debug_struct("ProxyRoutes")
            .field("proxy_hosts", &hosts)
            .finish()
    }
}

impl ProxyRoutes {
    /// The proxies the environment names.
    pub fn from_env() -> Self {
        let values: Vec<String> = PROXY_VARIABLES
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .filter(|value| !value.is_empty())
            .collect();
        Self::with_matcher(Matcher::from_env(), &values)
    }

    /// The given proxies, for callers that do not take them from the
    /// environment. `no_proxy` uses the `NO_PROXY` syntax.
    pub fn new(http: Option<&str>, https: Option<&str>, no_proxy: Option<&str>) -> Self {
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

    /// No proxy at all.
    pub fn direct() -> Self {
        Self::new(None, None, None)
    }

    fn with_matcher(matcher: Matcher, values: &[String]) -> Self {
        let proxies = values.iter().filter_map(|v| parse_proxy(v)).collect();
        Self {
            matcher: Arc::new(matcher),
            proxies: Arc::new(proxies),
        }
    }

    /// The proxy `url` goes through, with its credentials, or `None` when it
    /// goes straight to its destination.
    pub fn proxy_for(&self, url: &str) -> Option<String> {
        let uri: http::Uri = url.parse().ok()?;
        let intercept = self.matcher.intercept(&uri)?;
        let chosen = reqwest::Url::parse(&intercept.uri().to_string()).ok()?;
        let configured = self.proxies.iter().find(|proxy| {
            proxy.host_str() == chosen.host_str()
                && proxy.port_or_known_default() == chosen.port_or_known_default()
        });
        Some(configured.unwrap_or(&chosen).to_string())
    }

    /// Whether `host` is the host of a configured proxy.
    pub(crate) fn is_proxy_host(&self, host: &str) -> bool {
        let host = normalize_host(host);
        self.proxies
            .iter()
            .filter_map(|proxy| proxy.host_str())
            .any(|proxy| normalize_host(proxy) == host)
    }
}

/// A proxy setting such as `http://user:pass@proxy:3128` or `proxy:3128`.
fn parse_proxy(value: &str) -> Option<reqwest::Url> {
    let value = if value.contains("://") {
        value.to_owned()
    } else {
        format!("http://{value}")
    };
    reqwest::Url::parse(&value).ok()
}

fn normalize_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Process-wide egress policy used by the daemon's default HTTP clients
/// (sources and enrichers). Configured at startup via
/// [`set_default_egress_policy`]; defaults to [`EgressPolicy::default()`]
/// when unset.
static DEFAULT_EGRESS_POLICY: OnceLock<EgressPolicy> = OnceLock::new();

/// Install the process-wide egress policy. Returns an error if a policy
/// was already installed; first-set wins so the daemon's startup config
/// loader can call this once and library consumers can call it before
/// any client is built.
pub fn set_default_egress_policy(policy: EgressPolicy) -> Result<(), EgressPolicy> {
    DEFAULT_EGRESS_POLICY.set(policy)
}

/// Return the configured process-wide egress policy, or
/// [`EgressPolicy::default()`] if none was installed.
pub fn default_egress_policy() -> EgressPolicy {
    DEFAULT_EGRESS_POLICY
        .get()
        .copied()
        .unwrap_or_else(EgressPolicy::default)
}

/// Outbound HTTP egress policy.
///
/// Toggled via the [`Self::with_block_*`](EgressPolicy::with_block_link_local)
/// builder helpers, with [`Self::default()`], [`Self::permissive()`], and
/// [`Self::strict()`] as presets.
#[derive(Debug, Clone, Copy)]
pub struct EgressPolicy {
    block_link_local: bool,
    block_cloud_metadata: bool,
    block_loopback: bool,
    block_private: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            block_link_local: true,
            block_cloud_metadata: true,
            block_loopback: false,
            block_private: false,
        }
    }
}

impl EgressPolicy {
    /// Permit every address. Intended for tests and tightly-controlled
    /// environments where the operator has already vetted every URL.
    pub fn permissive() -> Self {
        Self {
            block_link_local: false,
            block_cloud_metadata: false,
            block_loopback: false,
            block_private: false,
        }
    }

    /// Block every category: link-local, cloud metadata, loopback, and
    /// RFC1918 private. The daemon can still reach public endpoints,
    /// which is what most production deployments want.
    pub fn strict() -> Self {
        Self {
            block_link_local: true,
            block_cloud_metadata: true,
            block_loopback: true,
            block_private: true,
        }
    }

    pub fn with_block_link_local(mut self, block: bool) -> Self {
        self.block_link_local = block;
        self
    }
    pub fn with_block_cloud_metadata(mut self, block: bool) -> Self {
        self.block_cloud_metadata = block;
        self
    }
    pub fn with_block_loopback(mut self, block: bool) -> Self {
        self.block_loopback = block;
        self
    }
    pub fn with_block_private(mut self, block: bool) -> Self {
        self.block_private = block;
        self
    }

    /// Decide whether the host of `url` is permitted when it is an IP literal.
    ///
    /// The HTTP client connects to an IP-literal host without consulting the
    /// resolver, so [`EgressFilteredResolver`] never sees it; callers check the
    /// URL with this method before sending. Hostnames return `Ok` because the
    /// resolver filters their addresses at connect time, and a string that
    /// does not parse as a URL returns `Ok` because the HTTP client rejects
    /// it on its own. IPv4 hosts written in shorthand, octal, or hex
    /// (`http://0x7f.1/`) are normalized by the URL parser before the check.
    pub fn check_url(&self, url: &str) -> Result<(), EgressDenial> {
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return Ok(());
        };
        let Some(host) = parsed.host_str() else {
            return Ok(());
        };
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match host.parse::<IpAddr>() {
            Ok(ip) => self.permit_ip(ip),
            Err(_) => Ok(()),
        }
    }

    /// Check the destination of `url` before a request is sent to it: an
    /// IP-literal host, the host name of a cloud metadata service, and, when
    /// `routes` sends the request through a proxy, every address the host
    /// resolves to here, since the proxy rather than this host's resolver
    /// picks the address it connects to. A host that does not resolve here
    /// is left to the proxy. A direct request's addresses are filtered at
    /// connect time by [`EgressFilteredResolver`].
    pub async fn check_destination(
        &self,
        url: &str,
        routes: &ProxyRoutes,
    ) -> Result<(), EgressDenial> {
        let Some(host) = self.proxied_host(url, routes)? else {
            return Ok(());
        };
        if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), 0)).await {
            for addr in addrs {
                self.permit_ip(addr.ip())?;
            }
        }
        Ok(())
    }

    /// [`Self::check_destination`] for blocking callers.
    pub fn check_destination_blocking(
        &self,
        url: &str,
        routes: &ProxyRoutes,
    ) -> Result<(), EgressDenial> {
        use std::net::ToSocketAddrs;
        let Some(host) = self.proxied_host(url, routes)? else {
            return Ok(());
        };
        if let Ok(addrs) = (host.as_str(), 0).to_socket_addrs() {
            for addr in addrs {
                self.permit_ip(addr.ip())?;
            }
        }
        Ok(())
    }

    /// Check what can be checked without resolving `url`'s host, and return
    /// the host name when a proxy will resolve it.
    fn proxied_host(
        &self,
        url: &str,
        routes: &ProxyRoutes,
    ) -> Result<Option<String>, EgressDenial> {
        self.check_url(url)?;
        let Some(host) = reqwest::Url::parse(url).ok().and_then(|parsed| {
            parsed
                .domain()
                .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        }) else {
            return Ok(None);
        };
        if METADATA_HOSTS.contains(&host.as_str()) && self.permit_ip(METADATA_ADDRESS).is_err() {
            return Err(EgressDenial::CloudMetadataHost(host));
        }
        Ok(routes.proxy_for(url).is_some().then_some(host))
    }

    /// Decide whether `ip` is permitted under the policy.
    pub fn permit_ip(&self, ip: IpAddr) -> Result<(), EgressDenial> {
        match ip {
            IpAddr::V4(v4) => {
                if self.block_cloud_metadata && is_known_cloud_metadata_v4(v4) {
                    return Err(EgressDenial::CloudMetadata(ip));
                }
                if self.block_link_local && v4.is_link_local() {
                    return Err(EgressDenial::LinkLocal(ip));
                }
                if self.block_loopback && v4.is_loopback() {
                    return Err(EgressDenial::Loopback(ip));
                }
                if self.block_private && v4.is_private() {
                    return Err(EgressDenial::Private(ip));
                }
                // Broadcast / multicast / unspecified rarely come back
                // from DNS, but they are equally unsafe as link-local
                // when they do. Treat as link-local for the purpose of
                // the deny reason.
                if self.block_link_local
                    && (v4.is_broadcast() || v4.is_multicast() || v4.is_unspecified())
                {
                    return Err(EgressDenial::LinkLocal(ip));
                }
            }
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                if self.block_link_local && (segs[0] & 0xffc0) == 0xfe80 {
                    return Err(EgressDenial::LinkLocal(ip));
                }
                if self.block_cloud_metadata && is_known_cloud_metadata_v6(v6) {
                    return Err(EgressDenial::CloudMetadata(ip));
                }
                if self.block_loopback && v6.is_loopback() {
                    return Err(EgressDenial::Loopback(ip));
                }
                // Unique local addresses (fc00::/7) are the IPv6 RFC4193
                // analog of RFC1918.
                if self.block_private && (segs[0] & 0xfe00) == 0xfc00 {
                    return Err(EgressDenial::Private(ip));
                }
                if self.block_link_local && (v6.is_multicast() || v6.is_unspecified()) {
                    return Err(EgressDenial::LinkLocal(ip));
                }
                // An IPv6 address that carries an IPv4 address (mapped,
                // compatible, NAT64, 6to4) can reach that IPv4 host, so it
                // inherits the v4 deny rules.
                if let Some(v4) = embedded_ipv4(v6) {
                    return self.permit_ip(IpAddr::V4(v4));
                }
            }
        }
        Ok(())
    }
}

fn is_known_cloud_metadata_v4(v4: Ipv4Addr) -> bool {
    // Alibaba Cloud instance metadata sits in shared address space
    // (100.64.0.0/10), which neither the link-local nor the private toggle
    // covers. The 169.254.169.254 endpoints are link-local.
    v4 == Ipv4Addr::new(100, 100, 100, 200)
}

fn is_known_cloud_metadata_v6(v6: Ipv6Addr) -> bool {
    // AWS (fd00:ec2::254) and GCP (fd20:ce::254) IPv6 instance metadata.
    // Both live in the unique-local space but are published as metadata
    // endpoints, so we deny them independently of the private toggle.
    v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        || v6 == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
}

/// The IPv4 address an IPv6 address forwards to, if any: IPv4-mapped
/// (`::ffff:0:0/96`), IPv4-compatible (`::/96`, except `::` and `::1`),
/// NAT64 (`64:ff9b::/96`, and `/96` prefixes in `64:ff9b:1::/48`), and
/// 6to4 (`2002::/16`).
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    let low = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    match s {
        [0, 0, 0, 0, 0, 0, hi, lo] if (hi, lo) != (0, 0) && (hi, lo) != (0, 1) => Some(low(hi, lo)),
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] | [0x64, 0xff9b, 1, _, _, _, hi, lo] => {
            Some(low(hi, lo))
        }
        [0x2002, hi, lo, ..] => Some(low(hi, lo)),
        _ => None,
    }
}

/// Reason an address was denied by an [`EgressPolicy`].
#[derive(Debug, Clone)]
pub enum EgressDenial {
    LinkLocal(IpAddr),
    CloudMetadata(IpAddr),
    Loopback(IpAddr),
    Private(IpAddr),
    /// The host name of a cloud metadata service.
    CloudMetadataHost(String),
}

impl std::fmt::Display for EgressDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LinkLocal(ip) => {
                write!(f, "egress policy denied link-local address {ip}")
            }
            Self::CloudMetadata(ip) => {
                write!(f, "egress policy denied cloud-metadata address {ip}")
            }
            Self::Loopback(ip) => write!(f, "egress policy denied loopback address {ip}"),
            Self::Private(ip) => write!(f, "egress policy denied private address {ip}"),
            Self::CloudMetadataHost(host) => {
                write!(f, "egress policy denied cloud-metadata host {host}")
            }
        }
    }
}

impl std::error::Error for EgressDenial {}

/// Redirect hops followed before giving up, matching reqwest's default policy.
const MAX_REDIRECTS: usize = 10;

/// The clients an outbound request can leave by, built for one policy and
/// one set of proxy routes.
///
/// A request that goes straight to its destination uses a client whose
/// [`EgressFilteredResolver`] filters every lookup. A request that goes
/// through a proxy uses a second client, built only when proxies are
/// configured, that connects to nothing but the proxies: its resolver
/// answers only for the proxies' own hosts, without filtering them, so a
/// proxy on a loopback or private address keeps working under a policy
/// that denies those addresses, while a direct request to the proxy's host
/// is filtered like any other. Neither client follows redirects; send with
/// [`send_checked`], which checks each destination first.
#[derive(Clone)]
pub(crate) struct EgressClient {
    direct: reqwest::Client,
    proxied: Option<reqwest::Client>,
    policy: EgressPolicy,
    routes: ProxyRoutes,
}

impl EgressClient {
    /// Build both clients, passing each builder through `configure` for
    /// settings such as TLS roots or a connect timeout.
    pub(crate) fn build(
        policy: EgressPolicy,
        routes: &ProxyRoutes,
        configure: impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> reqwest::Result<Self> {
        let direct = configure(
            reqwest::Client::builder()
                .no_proxy()
                .dns_resolver(EgressFilteredResolver::new(policy).into_dns_resolver())
                .redirect(reqwest::redirect::Policy::none()),
        )
        .build()?;
        let proxied = if routes.proxies.is_empty() {
            None
        } else {
            let proxies = routes.clone();
            let builder = reqwest::Client::builder()
                .no_proxy()
                .proxy(reqwest::Proxy::custom(move |url| {
                    proxies.proxy_for(url.as_str())
                }))
                .dns_resolver(Arc::new(ProxyHostResolver {
                    routes: routes.clone(),
                }))
                .redirect(reqwest::redirect::Policy::none());
            Some(configure(builder).build()?)
        };
        Ok(Self {
            direct,
            proxied,
            policy,
            routes: routes.clone(),
        })
    }

    /// The client for requests that go straight to their destination.
    pub(crate) fn direct(&self) -> &reqwest::Client {
        &self.direct
    }

    /// The client `url` leaves by.
    fn for_url(&self, url: &str) -> &reqwest::Client {
        match &self.proxied {
            Some(proxied) if self.routes.proxy_for(url).is_some() => proxied,
            _ => &self.direct,
        }
    }
}

/// The resolver of the client that only connects to proxies: it resolves
/// the configured proxies' hosts, unfiltered, and nothing else.
struct ProxyHostResolver {
    routes: ProxyRoutes,
}

impl Resolve for ProxyHostResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let is_proxy = self.routes.is_proxy_host(&host);
        Box::pin(async move {
            if !is_proxy {
                return Err(Box::<dyn std::error::Error + Send + Sync>::from(format!(
                    "{host} is not a configured proxy"
                )));
            }
            let resolved = tokio::net::lookup_host(format!("{host}:0"))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let addrs: Addrs = Box::new(resolved.collect::<Vec<_>>().into_iter());
            Ok(addrs)
        })
    }
}

/// Why [`send_checked`] did not return a response.
#[derive(Debug)]
pub(crate) enum SendError {
    /// The egress policy refused a destination.
    Denied(EgressDenial),
    /// The request failed.
    Request(reqwest::Error),
    /// A redirect could not be followed.
    Redirect(String),
}

impl SendError {
    pub(crate) fn is_timeout(&self) -> bool {
        matches!(self, Self::Request(e) if e.is_timeout())
    }

    /// Whether the egress policy refused the destination, before the
    /// request was sent or when its host resolved only to denied addresses.
    pub(crate) fn is_denied(&self) -> bool {
        match self {
            Self::Denied(_) => true,
            Self::Request(e) => {
                let mut source = std::error::Error::source(e);
                while let Some(cause) = source {
                    if cause.is::<EgressDenial>() {
                        return true;
                    }
                    source = cause.source();
                }
                false
            }
            Self::Redirect(_) => false,
        }
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(denial) => denial.fmt(f),
            Self::Request(e) => f.write_str(&request_error(e)),
            Self::Redirect(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for SendError {}

/// Send `request` with `client`, checking its destination with
/// [`EgressPolicy::check_destination`] first, then follow redirects one hop
/// at a time with the same check before each hop. Each hop leaves by the
/// client its own URL calls for, direct or through a proxy.
///
/// A 301, 302, or 303 turns any method but `GET` and `HEAD` into a `GET`
/// without a body; 307 and 308 keep the method and body. A hop to another
/// origin drops `Authorization`, `Cookie`, and `Proxy-Authorization`.
pub(crate) async fn send_checked(
    client: &EgressClient,
    request: reqwest::Request,
) -> Result<reqwest::Response, SendError> {
    use reqwest::header;
    use reqwest::{Method, StatusCode};

    let mut request = request;
    for _ in 0..=MAX_REDIRECTS {
        client
            .policy
            .check_destination(request.url().as_str(), &client.routes)
            .await
            .map_err(SendError::Denied)?;
        let retry = request.try_clone();
        let current = request.url().clone();
        let response = client
            .for_url(current.as_str())
            .execute(request)
            .await
            .map_err(SendError::Request)?;
        let status = response.status();
        if !status.is_redirection() {
            return Ok(response);
        }
        let (Some(location), Some(mut next)) = (
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            retry,
        ) else {
            return Ok(response);
        };
        let target = current
            .join(location)
            .map_err(|e| SendError::Redirect(format!("invalid redirect location: {e}")))?;
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER
        ) {
            *next.body_mut() = None;
            for name in [
                header::TRANSFER_ENCODING,
                header::CONTENT_ENCODING,
                header::CONTENT_TYPE,
                header::CONTENT_LENGTH,
            ] {
                next.headers_mut().remove(name);
            }
            if !matches!(*next.method(), Method::GET | Method::HEAD) {
                *next.method_mut() = Method::GET;
            }
        } else if !matches!(
            status,
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
        ) {
            return Ok(response);
        }
        if target.origin() != current.origin() {
            for name in [
                header::AUTHORIZATION,
                header::COOKIE,
                header::PROXY_AUTHORIZATION,
            ] {
                next.headers_mut().remove(name);
            }
        }
        *next.url_mut() = target;
        request = next;
    }
    Err(SendError::Redirect("too many redirects".to_string()))
}

/// Connect a TCP stream to `host:port` under `policy`, trying only the
/// addresses the policy permits. For clients, such as gRPC, that connect
/// through their own connector rather than reqwest.
#[cfg(feature = "otlp")]
pub(crate) async fn connect_checked(
    host: &str,
    port: u16,
    policy: EgressPolicy,
) -> std::io::Result<tokio::net::TcpStream> {
    let denied = |denial: EgressDenial| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, denial.to_string())
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let url = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("http://[{host}]:{port}/"),
        _ => format!("http://{host}:{port}/"),
    };
    policy
        .check_destination(&url, &ProxyRoutes::direct())
        .await
        .map_err(denied)?;
    let mut first_error = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        if let Err(denial) = policy.permit_ip(addr.ip()) {
            first_error.get_or_insert(denied(denial));
            continue;
        }
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    Err(first_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no addresses resolved".to_string(),
        )
    }))
}

/// Describe a failed request without its URL: the kind of failure (timeout,
/// connect, redirect, status, body, decode, invalid request) followed by each
/// error in its cause chain, with any part of the request URL that still
/// appears in a cause (its host, user name, password, path, query, or
/// fragment) replaced by `<redacted>`.
///
/// A rendered URL can carry secrets from `${ENV}` references or event data,
/// so a request error never reaches a log, a metric, or a dead-letter record
/// through `reqwest::Error`'s own `Display`, which prints the URL.
pub(crate) fn request_error(err: &reqwest::Error) -> String {
    let kind = if err.is_timeout() {
        "request timed out"
    } else if err.is_connect() {
        "connection failed"
    } else if err.is_redirect() {
        "redirect failed"
    } else if let Some(status) = err.status() {
        return format!("HTTP {status}");
    } else if err.is_body() {
        "request or response body failed"
    } else if err.is_decode() {
        "response body could not be decoded"
    } else if err.is_builder() {
        "invalid request"
    } else {
        "request failed"
    };
    let mut out = kind.to_string();
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        let text = cause.to_string();
        if !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        source = cause.source();
    }
    match err.url() {
        Some(url) => redact_url_parts(&out, url),
        None => out,
    }
}

/// Replace every part of `url` that could carry a secret (the whole URL, its
/// host, user name, password, path, query, fragment, and any path segment or
/// query value of at least 8 bytes, raw and percent-decoded) wherever it
/// appears in `text`.
pub(crate) fn redact_url_parts(text: &str, url: &reqwest::Url) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut push = |part: &str| {
        if part.len() >= 3 && !parts.iter().any(|p| p == part) {
            parts.push(part.to_string());
        }
        if let Ok(decoded) = percent_encoding::percent_decode_str(part).decode_utf8()
            && decoded.len() >= 3
            && !parts.iter().any(|p| p == decoded.as_ref())
        {
            parts.push(decoded.into_owned());
        }
    };
    push(url.as_str());
    if let Some(host) = url.host_str() {
        push(host);
    }
    push(url.username());
    if let Some(password) = url.password() {
        push(password);
    }
    if url.path() != "/" {
        push(url.path());
    }
    if let Some(query) = url.query() {
        push(query);
    }
    // A cause may quote one segment or one query value on its own; short ones
    // are ordinary words more often than secrets.
    let pieces: Vec<String> = url
        .path_segments()
        .into_iter()
        .flatten()
        .map(str::to_string)
        .chain(url.query_pairs().map(|(_, value)| value.into_owned()))
        .filter(|piece| piece.len() >= 8)
        .collect();
    for piece in &pieces {
        push(piece);
    }
    if let Some(fragment) = url.fragment() {
        push(fragment);
    }
    parts.sort_by_key(|part| std::cmp::Reverse(part.len()));
    let mut out = text.to_string();
    for part in &parts {
        if out.contains(part.as_str()) {
            out = out.replace(part.as_str(), "<redacted>");
        }
    }
    out
}

/// `url` as it can be shown in a log: scheme, host, port, and path, without
/// the user name, password, query, or fragment, which can carry credentials.
/// A comma-separated server list is shown entry by entry, and an entry that
/// does not parse as a URL is shown as `<unparseable URL>`.
pub fn display_url(url: &str) -> String {
    if url.contains(',') {
        return url
            .split(',')
            .map(|entry| display_url(entry.trim()))
            .collect::<Vec<_>>()
            .join(",");
    }
    match reqwest::Url::parse(url) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "<unparseable URL>".to_string(),
    }
}

/// A [`reqwest::dns::Resolve`] implementation that delegates to
/// `tokio::net::lookup_host` and then filters the resolved addresses
/// through an [`EgressPolicy`]. Used by both the HTTP source resolver
/// and the HTTP enricher so they share one safe deny list.
///
/// Every lookup is filtered, including one for the host of a configured
/// proxy: the runtime's clients reach proxies through a separate client
/// that never connects anywhere else.
pub struct EgressFilteredResolver {
    policy: EgressPolicy,
}

impl EgressFilteredResolver {
    pub fn new(policy: EgressPolicy) -> Self {
        Self { policy }
    }

    /// Wrap the resolver in the shared `Arc<EgressFilteredResolver>` shape
    /// [`reqwest::ClientBuilder::dns_resolver`] expects. Reqwest's
    /// `dns_resolver` is generic over `R: Resolve + 'static + Sized`, so
    /// the resolver type must be concrete (not `dyn Resolve`).
    pub fn into_dns_resolver(self) -> Arc<Self> {
        Arc::new(self)
    }
}

impl Resolve for EgressFilteredResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        let host = name.as_str().to_string();
        Box::pin(async move {
            // `tokio::net::lookup_host` needs a `host:port`; the port
            // is replaced by reqwest with the URL's port.
            let lookup_target = format!("{host}:0");
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host(lookup_target)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                .collect();

            let mut allowed: Vec<SocketAddr> = Vec::with_capacity(resolved.len());
            let mut first_denial: Option<EgressDenial> = None;
            for sa in resolved {
                match policy.permit_ip(sa.ip()) {
                    Ok(()) => allowed.push(sa),
                    Err(denial) => {
                        if first_denial.is_none() {
                            first_denial = Some(denial);
                        }
                    }
                }
            }
            if allowed.is_empty() {
                return Err(match first_denial {
                    Some(denial) => Box::new(denial),
                    None => {
                        Box::<dyn std::error::Error + Send + Sync>::from("no addresses resolved")
                    }
                });
            }
            let addrs: Addrs = Box::new(allowed.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[allow(clippy::too_many_arguments)]
    fn v6(s0: u16, s1: u16, s2: u16, s3: u16, s4: u16, s5: u16, s6: u16, s7: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(s0, s1, s2, s3, s4, s5, s6, s7))
    }

    #[test]
    fn default_blocks_link_local_and_cloud_metadata() {
        let p = EgressPolicy::default();
        assert!(matches!(
            p.permit_ip(v4(169, 254, 169, 254)),
            Err(EgressDenial::LinkLocal(_))
        ));
        assert!(matches!(
            p.permit_ip(v6(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            Err(EgressDenial::LinkLocal(_))
        ));
        assert!(matches!(
            p.permit_ip(v6(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
            Err(EgressDenial::CloudMetadata(_))
        ));
        assert!(matches!(
            p.permit_ip("fd00:ec2::254".parse().unwrap()),
            Err(EgressDenial::CloudMetadata(_))
        ));
    }

    #[test]
    fn default_allows_loopback_and_private() {
        // Internal threat-intel services commonly live on private
        // addresses; the default policy must let them through.
        let p = EgressPolicy::default();
        assert!(p.permit_ip(v4(127, 0, 0, 1)).is_ok());
        assert!(p.permit_ip(v4(10, 0, 0, 1)).is_ok());
        assert!(p.permit_ip(v4(192, 168, 1, 1)).is_ok());
        assert!(p.permit_ip(v4(8, 8, 8, 8)).is_ok());
        assert!(p.permit_ip(v6(0, 0, 0, 0, 0, 0, 0, 1)).is_ok());
    }

    #[test]
    fn strict_blocks_loopback_and_private() {
        let p = EgressPolicy::strict();
        assert!(matches!(
            p.permit_ip(v4(127, 0, 0, 1)),
            Err(EgressDenial::Loopback(_))
        ));
        assert!(matches!(
            p.permit_ip(v4(10, 0, 0, 1)),
            Err(EgressDenial::Private(_))
        ));
        assert!(matches!(
            p.permit_ip(v6(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
            Err(EgressDenial::Private(_))
        ));
        // Public addresses still allowed.
        assert!(p.permit_ip(v4(8, 8, 8, 8)).is_ok());
    }

    #[test]
    fn permissive_allows_everything() {
        let p = EgressPolicy::permissive();
        assert!(p.permit_ip(v4(169, 254, 169, 254)).is_ok());
        assert!(p.permit_ip(v4(127, 0, 0, 1)).is_ok());
        assert!(p.permit_ip(v4(10, 0, 0, 1)).is_ok());
        assert!(
            p.permit_ip(v6(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254))
                .is_ok()
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_inherits_v4_rules() {
        // ::ffff:169.254.169.254 must be denied as link-local even
        // though its IPv6 representation does not match fe80::/10.
        let p = EgressPolicy::default();
        let mapped = Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped();
        assert!(matches!(
            p.permit_ip(IpAddr::V6(mapped)),
            Err(EgressDenial::LinkLocal(_))
        ));
    }

    #[test]
    fn builder_overrides_individual_categories() {
        // Operators may want metadata blocked but private allowed
        // (typical case); flipping link-local to false should not
        // accidentally re-enable cloud metadata, since the IPv6
        // cloud-metadata address has its own toggle.
        let p = EgressPolicy::default().with_block_link_local(false);
        assert!(p.permit_ip(v4(169, 254, 169, 254)).is_ok());
        assert!(matches!(
            p.permit_ip(v6(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
            Err(EgressDenial::CloudMetadata(_))
        ));
    }

    #[test]
    fn check_url_denies_ip_literal_hosts() {
        let p = EgressPolicy::default();
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254:8080/",
            "https://[fe80::1]/",
            "http://[fd00:ec2::254]/",
            "http://[::ffff:169.254.169.254]/",
            "http://0xa9.0xfe.0xa9.0xfe/",
            "http://0xa9fea9fe/",
            "http://2852039166/",
            "http://[fd20:ce::254]/",
            "http://100.100.100.200/",
            "http://[::169.254.169.254]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[64:ff9b:1:abcd::169.254.169.254]/",
            "http://[2002:a9fe:a9fe::]/",
        ] {
            assert!(p.check_url(url).is_err(), "{url} must be denied");
        }
        assert!(matches!(
            p.check_url("http://[fd20:ce::254]/"),
            Err(EgressDenial::CloudMetadata(_))
        ));
        let strict = EgressPolicy::strict();
        assert!(matches!(
            strict.check_url("http://127.0.0.1:9090/"),
            Err(EgressDenial::Loopback(_))
        ));
        assert!(matches!(
            strict.check_url("http://[::1]/"),
            Err(EgressDenial::Loopback(_))
        ));
        assert!(matches!(
            strict.check_url("http://0x7f.1/"),
            Err(EgressDenial::Loopback(_))
        ));
        assert!(matches!(
            strict.check_url("http://10.1.2.3/"),
            Err(EgressDenial::Private(_))
        ));
        for url in [
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::10.0.0.1]/",
            "http://[2002:0a00:0001::]/",
        ] {
            assert!(strict.check_url(url).is_err(), "{url} must be denied");
        }
    }

    #[test]
    fn embedded_ipv4_decodes_only_forwarding_prefixes() {
        let v4 = |s: &str| embedded_ipv4(s.parse().unwrap());
        let meta = Some(Ipv4Addr::new(169, 254, 169, 254));
        assert_eq!(v4("::ffff:169.254.169.254"), meta);
        assert_eq!(v4("::169.254.169.254"), meta);
        assert_eq!(v4("64:ff9b::169.254.169.254"), meta);
        assert_eq!(v4("64:ff9b:1:abcd::169.254.169.254"), meta);
        assert_eq!(v4("2002:a9fe:a9fe::1"), meta);
        assert_eq!(v4("::"), None);
        assert_eq!(v4("::1"), None);
        assert_eq!(v4("2001:db8::a9fe:a9fe"), None);
        assert_eq!(v4("64:ff9b:2::a9fe:a9fe"), None);
    }

    #[test]
    fn check_url_leaves_hostnames_and_allowed_literals_to_the_client() {
        let p = EgressPolicy::default();
        assert!(p.check_url("http://127.0.0.1:9090/").is_ok());
        assert!(p.check_url("https://8.8.8.8/").is_ok());
        assert!(p.check_url("https://metadata.google.internal/").is_ok());
        assert!(p.check_url("not a url").is_ok());
        assert!(
            EgressPolicy::permissive()
                .check_url("http://169.254.169.254/")
                .is_ok()
        );
    }

    const MARKER: &str = "UrlSecretMarker7f3a";

    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn client(policy: EgressPolicy, routes: &ProxyRoutes) -> EgressClient {
        EgressClient::build(policy, routes, |builder| builder).unwrap()
    }

    async fn send_error(url: &str, timeout: Option<std::time::Duration>) -> String {
        let client = client(EgressPolicy::default(), &ProxyRoutes::direct());
        let mut request = client.direct().post(url).body("x");
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        let request = request.build().unwrap();
        match send_checked(&client, request).await {
            Ok(response) => panic!("expected a failure, got HTTP {}", response.status()),
            Err(error) => error.to_string(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn request_errors_never_show_the_url() {
        let port = closed_port();
        let refused = send_error(
            &format!("http://user:{MARKER}@127.0.0.1:{port}/hook/{MARKER}?token={MARKER}#{MARKER}"),
            None,
        )
        .await;
        assert!(refused.starts_with("connection failed"), "{refused}");
        assert!(!refused.contains(MARKER), "{refused}");
        assert!(!refused.contains(&port.to_string()), "{refused}");

        let unresolved = send_error(&format!("http://{MARKER}.invalid/hook"), None).await;
        assert!(
            !unresolved.to_lowercase().contains(&MARKER.to_lowercase()),
            "{unresolved}"
        );

        // An origin that accepts and never answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let silent = listener.local_addr().unwrap().port();
        let timed_out = send_error(
            &format!("http://127.0.0.1:{silent}/hook/{MARKER}"),
            Some(std::time::Duration::from_millis(200)),
        )
        .await;
        drop(listener);
        assert!(timed_out.starts_with("request timed out"), "{timed_out}");
        assert!(!timed_out.contains(MARKER), "{timed_out}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn redirect_errors_never_show_a_url() {
        let closed = closed_port();
        for location in [
            format!("http://127.0.0.1:{closed}/next/{MARKER}?again={MARKER}"),
            format!("http://[{MARKER}"),
        ] {
            let (port, _) = origin(vec![redirect("307 Temporary Redirect", &location)]);
            let error = send_error(&format!("http://127.0.0.1:{port}/hook/{MARKER}"), None).await;
            assert!(!error.contains(MARKER), "{location}: {error}");
        }
        let hops: Vec<String> = (0..=MAX_REDIRECTS)
            .map(|_| redirect("307 Temporary Redirect", &format!("/again/{MARKER}")))
            .collect();
        let (port, _) = origin(hops);
        let error = send_error(&format!("http://127.0.0.1:{port}/hook/{MARKER}"), None).await;
        assert_eq!(error, "too many redirects");
    }

    #[test]
    fn redact_url_parts_covers_raw_and_decoded_parts() {
        let url = reqwest::Url::parse(&format!(
            "https://u:p%40ss{MARKER}@{MARKER}.example/a%20b/{MARKER}?q={MARKER}#f{MARKER}"
        ))
        .unwrap();
        let text = format!(
            "x {url} {} segment {MARKER} p@ss{MARKER} invalid peer certificate for {}",
            url.path(),
            url.host_str().unwrap()
        );
        let redacted = redact_url_parts(&text, &url);
        assert!(
            !redacted.to_lowercase().contains(&MARKER.to_lowercase()),
            "{redacted}"
        );
        assert_eq!(redact_url_parts("plain", &url), "plain");
    }

    #[test]
    fn display_url_drops_credentials_query_and_fragment() {
        assert_eq!(
            display_url("nats://user:pass@nats.example:4222/x?token=t#f"),
            "nats://nats.example:4222/x"
        );
        assert_eq!(display_url("not a url"), "<unparseable URL>");
        assert_eq!(
            display_url("nats://u:p@a:4222, nats://b:4222"),
            "nats://a:4222,nats://b:4222"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn filtered_resolver_denies_link_local_lookup() {
        // Resolving a literal IP via getaddrinfo returns that IP; the
        // resolver filter must reject it just like any other deny case.
        let resolver = EgressFilteredResolver::new(EgressPolicy::default());
        let name: reqwest::dns::Name = "169.254.169.254".parse().unwrap();
        let result = resolver.resolve(name).await;
        // `Addrs` is `Box<dyn Iterator>` which has no `Debug`, so we
        // cannot use `expect_err`. Match the result manually instead.
        let err = match result {
            Ok(_) => panic!("policy must deny link-local literal"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("link-local"),
            "expected link-local denial, got: {msg}"
        );
    }

    /// A plain HTTP/1.1 server on 127.0.0.1 that answers each connection
    /// with the next of `responses` and records each request head.
    pub(crate) fn origin(responses: Vec<String>) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = heads.clone();
        std::thread::spawn(move || {
            for (stream, response) in listener.incoming().zip(responses) {
                let Ok(mut stream) = stream else { break };
                seen.lock().unwrap().push(read_head(&mut stream));
                let _ = stream.write_all(response.as_bytes());
                let mut rest = [0u8; 1024];
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(50)));
                let _ = stream.read(&mut rest);
            }
        });
        (port, heads)
    }

    fn read_head(stream: &mut std::net::TcpStream) -> String {
        use std::io::Read;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
            head.push(byte[0]);
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    /// A forward proxy on 127.0.0.1 for `http://` requests. A request for a
    /// `.invalid` host gets `canned`; any other is relayed to its origin.
    /// Records each request line.
    pub(crate) fn forward_proxy(canned: String) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = lines.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut client) = stream else { break };
                let head = read_head(&mut client);
                let line = head.lines().next().unwrap_or_default().to_string();
                seen.lock().unwrap().push(line.clone());
                let target = line.split_whitespace().nth(1).unwrap_or_default();
                let Ok(url) = reqwest::Url::parse(target) else {
                    continue;
                };
                if url.host_str().is_some_and(|h| h.ends_with(".invalid")) {
                    let _ = client.write_all(canned.as_bytes());
                    continue;
                }
                let addr = format!(
                    "{}:{}",
                    url.host_str().unwrap_or_default(),
                    url.port_or_known_default().unwrap_or(80)
                );
                let Ok(mut upstream) = std::net::TcpStream::connect(addr) else {
                    continue;
                };
                let rest: String = head.lines().skip(1).map(|l| format!("{l}\r\n")).collect();
                let method = line.split_whitespace().next().unwrap_or("GET");
                let _ = upstream
                    .write_all(format!("{method} {} HTTP/1.1\r\n{rest}", url.path()).as_bytes());
                let mut response = Vec::new();
                let _ = upstream.read_to_end(&mut response);
                let _ = client.write_all(&response);
            }
        });
        (port, lines)
    }

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn redirect(status: &str, to: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    async fn get(
        url: &str,
        policy: EgressPolicy,
        routes: &ProxyRoutes,
    ) -> Result<String, SendError> {
        let client = client(policy, routes);
        let request = client.direct().get(url).build().unwrap();
        let response = send_checked(&client, request).await?;
        Ok(response.text().await.unwrap())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requests_go_through_the_configured_proxy() {
        let (origin_port, _) = super::tests::origin(vec![ok("origin")]);
        let (proxy_port, lines) = forward_proxy(ok("canned"));
        let routes = ProxyRoutes::new(Some(&format!("http://127.0.0.1:{proxy_port}")), None, None);
        let body = get(
            &format!("http://127.0.0.1:{origin_port}/data"),
            EgressPolicy::default(),
            &routes,
        )
        .await
        .unwrap();
        assert_eq!(body, "origin");
        assert_eq!(
            lines.lock().unwrap().as_slice(),
            [format!("GET http://127.0.0.1:{origin_port}/data HTTP/1.1")]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_on_a_denied_address_keeps_working_for_allowed_destinations() {
        let (proxy_port, lines) = forward_proxy(ok("through the proxy"));
        let routes = ProxyRoutes::new(Some(&format!("http://localhost:{proxy_port}")), None, None);
        let body = get(
            "http://feed.rsigma-egress-test.invalid/indicators",
            EgressPolicy::strict(),
            &routes,
        )
        .await
        .unwrap();
        assert_eq!(body, "through the proxy");
        assert_eq!(lines.lock().unwrap().len(), 1);
    }

    /// A listener on 127.0.0.1 that accepts and closes connections, counting
    /// them.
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

    #[tokio::test(flavor = "multi_thread")]
    async fn the_proxy_host_is_filtered_for_requests_that_do_not_go_through_it() {
        let (origin_port, connections) = counting_listener();
        let (proxy_port, lines) = forward_proxy(redirect(
            "302 Found",
            &format!("https://localhost:{origin_port}/"),
        ));
        let routes = ProxyRoutes::new(Some(&format!("http://localhost:{proxy_port}")), None, None);

        let direct = get(
            &format!("https://localhost:{origin_port}/"),
            EgressPolicy::strict(),
            &routes,
        )
        .await
        .unwrap_err();
        assert!(direct.to_string().contains("loopback address"), "{direct}");
        assert!(direct.is_denied(), "{direct:?}");

        let redirected = get(
            "http://redirector.rsigma-egress-test.invalid/",
            EgressPolicy::strict(),
            &routes,
        )
        .await
        .unwrap_err();
        assert!(
            redirected.to_string().contains("loopback address"),
            "{redirected}"
        );
        assert_eq!(
            lines.lock().unwrap().len(),
            1,
            "the redirect came through the proxy"
        );
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a request that does not go through the proxy reached a denied address on its host"
        );

        let (proxy_port, _) = forward_proxy(ok("through the proxy"));
        let routes = ProxyRoutes::new(Some(&format!("http://localhost:{proxy_port}")), None, None);
        let body = get(
            "http://feed.rsigma-egress-test.invalid/",
            EgressPolicy::strict(),
            &routes,
        )
        .await
        .unwrap();
        assert_eq!(body, "through the proxy");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxied_destinations_are_checked_before_the_proxy_sees_them() {
        let (proxy_port, lines) = forward_proxy(ok("never"));
        let routes = ProxyRoutes::new(Some(&format!("http://localhost:{proxy_port}")), None, None);
        for (url, policy, expected) in [
            (
                "http://metadata.google.internal/computeMetadata/v1/",
                EgressPolicy::default(),
                "cloud-metadata host metadata.google.internal",
            ),
            (
                "http://169.254.169.254/latest/meta-data/",
                EgressPolicy::default(),
                "link-local address 169.254.169.254",
            ),
            (
                "http://localhost:1/",
                EgressPolicy::strict(),
                "loopback address",
            ),
        ] {
            let error = get(url, policy, &routes).await.unwrap_err();
            assert!(matches!(error, SendError::Denied(_)), "{url}: {error}");
            assert!(error.to_string().contains(expected), "{url}: {error}");
        }
        assert!(
            lines.lock().unwrap().is_empty(),
            "the proxy saw a denied request"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_through_the_proxy_is_checked_per_hop() {
        let (proxy_port, lines) = forward_proxy(redirect(
            "302 Found",
            "http://169.254.169.254/latest/meta-data/iam/",
        ));
        let routes = ProxyRoutes::new(Some(&format!("http://127.0.0.1:{proxy_port}")), None, None);
        let error = get(
            "http://redirector.rsigma-egress-test.invalid/",
            EgressPolicy::default(),
            &routes,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, SendError::Denied(_)), "{error}");
        assert_eq!(lines.lock().unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_proxy_hosts_go_direct() {
        let (origin_port, _) = super::tests::origin(vec![ok("direct")]);
        let (proxy_port, lines) = forward_proxy(ok("never"));
        let routes = ProxyRoutes::new(
            Some(&format!("http://127.0.0.1:{proxy_port}")),
            None,
            Some("127.0.0.1"),
        );
        let body = get(
            &format!("http://127.0.0.1:{origin_port}/"),
            EgressPolicy::default(),
            &routes,
        )
        .await
        .unwrap();
        assert_eq!(body, "direct");
        assert!(lines.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn redirects_are_followed_one_hop_at_a_time() {
        let routes = ProxyRoutes::direct();
        let (port, heads) = super::tests::origin(vec![redirect("302 Found", "/next"), ok("done")]);
        let body = get(
            &format!("http://127.0.0.1:{port}/start"),
            EgressPolicy::default(),
            &routes,
        )
        .await
        .unwrap();
        assert_eq!(body, "done");
        assert!(heads.lock().unwrap()[1].starts_with("GET /next "));

        let (port, heads) = super::tests::origin(vec![
            redirect("307 Temporary Redirect", "/again"),
            ok("kept"),
        ]);
        let client = client(EgressPolicy::default(), &routes);
        let request = client
            .direct()
            .post(format!("http://127.0.0.1:{port}/submit"))
            .body("payload")
            .build()
            .unwrap();
        let response = send_checked(&client, request).await.unwrap();
        assert_eq!(response.text().await.unwrap(), "kept");
        assert!(heads.lock().unwrap()[1].starts_with("POST /again "));

        let (other, other_heads) = super::tests::origin(vec![ok("elsewhere")]);
        let (port, _) = super::tests::origin(vec![redirect(
            "302 Found",
            &format!("http://localhost:{other}/"),
        )]);
        let request = client
            .direct()
            .get(format!("http://127.0.0.1:{port}/"))
            .header(reqwest::header::AUTHORIZATION, "Bearer secret")
            .build()
            .unwrap();
        let response = send_checked(&client, request).await.unwrap();
        assert_eq!(response.text().await.unwrap(), "elsewhere");
        let head = other_heads.lock().unwrap()[0].to_ascii_lowercase();
        assert!(!head.contains("authorization"), "{head}");

        let (port, _) = super::tests::origin(vec![redirect(
            "302 Found",
            "http://[fd00:ec2::254]/latest/",
        )]);
        let error = get(
            &format!("http://127.0.0.1:{port}/"),
            EgressPolicy::default(),
            &routes,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, SendError::Denied(_)), "{error}");

        let (port, _) =
            super::tests::origin(vec![redirect("302 Found", "/loop"); MAX_REDIRECTS + 1]);
        let error = get(
            &format!("http://127.0.0.1:{port}/"),
            EgressPolicy::default(),
            &routes,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "too many redirects");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_credentials_reach_the_proxy() {
        let (proxy_port, heads) = super::tests::origin(vec![ok("authorized")]);
        let routes = ProxyRoutes::new(
            Some(&format!("http://scanner:s3cret@127.0.0.1:{proxy_port}")),
            None,
            None,
        );
        let body = get(
            "http://feed.rsigma-egress-test.invalid/",
            EgressPolicy::default(),
            &routes,
        )
        .await
        .unwrap();
        assert_eq!(body, "authorized");
        let head = heads.lock().unwrap()[0].clone();
        assert!(
            head.starts_with("GET http://feed.rsigma-egress-test.invalid/ "),
            "{head}"
        );
        let auth = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("proxy-authorization")
                    .then(|| value.trim().to_string())
            })
            .unwrap_or_default();
        assert_eq!(auth, "Basic c2Nhbm5lcjpzM2NyZXQ=", "{head}");
    }

    #[test]
    fn proxy_routes_follow_the_proxy_settings() {
        let routes = ProxyRoutes::new(
            Some("http://user:p%40ss@proxy.corp:3128"),
            Some("http://secure.corp:8443"),
            Some(".internal,10.0.0.0/8"),
        );
        let http = routes.proxy_for("http://feed.example/x").unwrap();
        assert!(
            http.starts_with("http://user:p%40ss@proxy.corp:3128"),
            "{http}"
        );
        assert!(
            routes
                .proxy_for("https://feed.example/x")
                .unwrap()
                .contains("secure.corp:8443")
        );
        assert_eq!(routes.proxy_for("http://api.internal/x"), None);
        assert_eq!(routes.proxy_for("http://10.1.2.3/x"), None);
        assert!(routes.is_proxy_host("PROXY.corp."));
        assert!(!routes.is_proxy_host("feed.example"));
        assert_eq!(
            ProxyRoutes::direct().proxy_for("http://feed.example/"),
            None
        );
    }

    #[test]
    fn metadata_host_names_are_refused_without_a_proxy_too() {
        let routes = ProxyRoutes::direct();
        for host in [
            "metadata.google.internal",
            "METADATA.goog.",
            "instance-data",
        ] {
            assert!(matches!(
                EgressPolicy::default()
                    .check_destination_blocking(&format!("http://{host}/"), &routes),
                Err(EgressDenial::CloudMetadataHost(_))
            ));
        }
        assert!(
            EgressPolicy::permissive()
                .check_destination_blocking("http://metadata.google.internal/", &routes)
                .is_ok()
        );
    }

    #[cfg(feature = "otlp")]
    #[tokio::test(flavor = "multi_thread")]
    async fn connect_checked_tries_only_permitted_addresses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(
            connect_checked("127.0.0.1", port, EgressPolicy::default())
                .await
                .is_ok()
        );
        let denied = connect_checked("localhost", port, EgressPolicy::strict())
            .await
            .unwrap_err();
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        let denied = connect_checked("169.254.169.254", 80, EgressPolicy::default())
            .await
            .unwrap_err();
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        let denied = connect_checked("metadata.google.internal", 80, EgressPolicy::default())
            .await
            .unwrap_err();
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn filtered_resolver_permits_public_lookup() {
        // 8.8.8.8 is a literal public IP; the lookup short-circuits in
        // tokio's resolver without hitting DNS.
        let resolver = EgressFilteredResolver::new(EgressPolicy::default());
        let name: reqwest::dns::Name = "8.8.8.8".parse().unwrap();
        if resolver.resolve(name).await.is_err() {
            panic!("public IP must be permitted by default policy");
        }
    }
}
