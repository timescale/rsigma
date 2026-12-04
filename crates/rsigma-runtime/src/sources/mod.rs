//! Dynamic source resolution for Sigma pipelines.
//!
//! This module provides the [`SourceResolver`] trait and a [`DefaultSourceResolver`]
//! implementation that fetches data from file, command, HTTP, and NATS sources
//! declared in a pipeline's `sources` section.

pub mod cache;
pub mod command;
pub mod extract;
pub mod file;
pub mod http;
pub mod include;
#[cfg(feature = "nats")]
pub mod nats;
pub mod refresh;
pub mod registry;
#[cfg(feature = "stix-source")]
pub mod stix;
#[cfg(feature = "stix-source")]
pub(crate) mod taxii;
pub mod template;
pub mod watchlist;

use std::time::{Duration, Instant};

use rsigma_eval::pipeline::sources::{DataFormat, DynamicSource, ErrorPolicy, SourceType};

/// Maximum size of a source response body (HTTP, command stdout, NATS payload).
pub const MAX_SOURCE_RESPONSE_BYTES: usize = 10 * 1024 * 1024; // 10 MB

/// Minimum allowed refresh interval to prevent hot CPU loops.
pub const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

pub use cache::SourceCache;
pub use template::TemplateExpander;
pub use watchlist::{
    AddSummary, RemoveSummary, ReplaceSummary, WatchlistError, WatchlistItem, WatchlistRegistry,
    WatchlistRestore, WatchlistRow, WatchlistStatus,
};

/// The result of successfully resolving a dynamic source.
#[derive(Debug, Clone)]
pub struct ResolvedValue {
    /// The resolved data as a YAML value (can be scalar, sequence, or mapping).
    pub data: serde_json::Value,
    /// When this value was resolved.
    pub resolved_at: Instant,
    /// Whether this value was served from cache rather than freshly fetched.
    pub from_cache: bool,
}

/// An error that occurred while resolving a dynamic source.
#[derive(Debug, Clone)]
pub struct SourceError {
    /// The source ID that failed.
    pub source_id: String,
    /// What went wrong.
    pub kind: SourceErrorKind,
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "source '{}': {}", self.source_id, self.kind)
    }
}

impl std::error::Error for SourceError {}

/// The kind of error that occurred during source resolution.
#[derive(Debug, Clone)]
pub enum SourceErrorKind {
    /// Failed to fetch/read the source data.
    Fetch(String),
    /// Failed to parse the fetched data into the expected format.
    Parse(String),
    /// The `extract` expression failed or returned no data.
    Extract(String),
    /// The fetch exceeded the configured timeout.
    Timeout,
    /// The response exceeded the maximum allowed size.
    ResourceLimit(String),
    /// The resolver panicked. The message is the panic payload when it is text.
    Panic(String),
}

impl std::fmt::Display for SourceErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fetch(msg) => write!(f, "fetch failed: {msg}"),
            Self::Parse(msg) => write!(f, "parse failed: {msg}"),
            Self::Extract(msg) => write!(f, "extract failed: {msg}"),
            Self::Timeout => write!(f, "timed out"),
            Self::ResourceLimit(msg) => write!(f, "resource limit exceeded: {msg}"),
            Self::Panic(msg) => write!(f, "resolver panicked: {msg}"),
        }
    }
}

/// Trait for resolving dynamic pipeline sources.
///
/// Implementations fetch data from external sources (files, commands, HTTP, NATS)
/// and return it as a JSON value that can be injected into the pipeline.
#[async_trait::async_trait]
pub trait SourceResolver: Send + Sync {
    /// Resolve a single dynamic source, returning the fetched data.
    async fn resolve(&self, source: &DynamicSource) -> Result<ResolvedValue, SourceError>;

    /// The value last stored for `source_id`, if any.
    ///
    /// A cache-first rebuild uses this so a refresh does not fetch every
    /// source again. The default returns nothing.
    fn cached(&self, source_id: &str) -> Option<serde_json::Value> {
        let _ = source_id;
        None
    }

    /// Remember `value` as the current data for `source_id`.
    ///
    /// Push updates call this so later cache-first rebuilds and lookup
    /// enrichers see the payload. The default discards it.
    fn store_cached(&self, source_id: &str, value: serde_json::Value) {
        let _ = (source_id, value);
    }

    /// The authentication and TLS settings every `type: nats` source
    /// connection uses, including the push subscriptions the
    /// [`RefreshScheduler`](refresh::RefreshScheduler) opens. Its `url` is
    /// ignored; each source names its own server. A resolver that wraps
    /// another must forward this. The default connects without credentials
    /// or required TLS.
    #[cfg(feature = "nats")]
    fn nats_connect_config(&self) -> crate::NatsConnectConfig {
        crate::NatsConnectConfig::default()
    }
}

/// Default source resolver that dispatches to file, command, and HTTP resolvers.
pub struct DefaultSourceResolver {
    cache: std::sync::Arc<SourceCache>,
    watchlists: Option<std::sync::Arc<WatchlistRegistry>>,
    metrics: Option<std::sync::Arc<dyn crate::MetricsHook>>,
    /// Clock used when a STIX source is resolved. Unset uses the wall clock.
    #[cfg(feature = "stix-source")]
    stix_now: Option<rstix::core::StixTimestamp>,
    #[cfg(feature = "stix-source")]
    taxii: std::sync::Mutex<taxii::TaxiiSources>,
    #[cfg(feature = "nats")]
    nats: crate::NatsConnectConfig,
}

impl DefaultSourceResolver {
    /// Create a new resolver with an in-memory cache.
    pub fn new() -> Self {
        Self::with_cache(SourceCache::new())
    }

    /// Create a new resolver with the given cache.
    pub fn with_cache(cache: SourceCache) -> Self {
        Self::with_arc_cache(std::sync::Arc::new(cache))
    }

    /// Create a new resolver that shares an existing `Arc<SourceCache>`
    /// with another consumer (e.g. the daemon's enrichment pipeline,
    /// which reads from the same cache for `lookup` enrichers).
    pub fn with_arc_cache(cache: std::sync::Arc<SourceCache>) -> Self {
        Self {
            cache,
            watchlists: None,
            metrics: None,
            #[cfg(feature = "stix-source")]
            stix_now: None,
            #[cfg(feature = "stix-source")]
            taxii: std::sync::Mutex::new(taxii::TaxiiSources::default()),
            #[cfg(feature = "nats")]
            nats: crate::NatsConnectConfig::default(),
        }
    }

    /// Connect `type: nats` sources, and their push subscriptions, with the
    /// authentication and TLS settings of `config`. Its `url` is ignored.
    #[cfg(feature = "nats")]
    pub fn with_nats_config(mut self, config: crate::NatsConnectConfig) -> Self {
        self.set_nats_config(config);
        self
    }

    /// Set the NATS settings after the resolver already exists.
    #[cfg(feature = "nats")]
    pub fn set_nats_config(&mut self, config: crate::NatsConnectConfig) {
        self.nats = config;
    }

    /// Read TAXII credentials and build clients for `sources`.
    ///
    /// Preparation adds to the set already prepared; it does not replace it.
    /// Use [`retain_taxii`](Self::retain_taxii) to drop definitions that are
    /// no longer declared. A missing environment variable is an error that
    /// names the variable. Without the `stix-source` feature, a `type: taxii`
    /// source is rejected.
    pub fn prepare_taxii(&self, sources: &[DynamicSource]) -> Result<(), SourceError> {
        self.prepare_taxii_with(sources, crate::default_egress_policy(), false)
    }

    /// [`prepare_taxii`](Self::prepare_taxii) with an explicit egress policy.
    ///
    /// `allow_insecure_http` is for tests. Source YAML has no such field.
    #[doc(hidden)]
    pub fn prepare_taxii_with(
        &self,
        sources: &[DynamicSource],
        policy: crate::EgressPolicy,
        allow_insecure_http: bool,
    ) -> Result<(), SourceError> {
        #[cfg(feature = "stix-source")]
        {
            let mut taxii = self.taxii.lock().unwrap_or_else(|err| err.into_inner());
            taxii.prepare(sources, policy, allow_insecure_http)
        }
        #[cfg(not(feature = "stix-source"))]
        {
            let _ = (policy, allow_insecure_http);
            if let Some(source) = sources
                .iter()
                .find(|source| matches!(source.source_type, SourceType::Taxii { .. }))
            {
                return Err(SourceError {
                    source_id: source.id.clone(),
                    kind: SourceErrorKind::Fetch(
                        "TAXII source requires the stix-source feature".into(),
                    ),
                });
            }
            Ok(())
        }
    }

    /// Drop prepared TAXII definitions that are not in `sources`.
    ///
    /// Poll cursors of definitions that stay are kept. Without the
    /// `stix-source` feature this does nothing.
    pub fn retain_taxii(&self, sources: &[DynamicSource]) {
        #[cfg(feature = "stix-source")]
        {
            let mut taxii = self.taxii.lock().unwrap_or_else(|err| err.into_inner());
            taxii.retain(sources);
        }
        #[cfg(not(feature = "stix-source"))]
        let _ = sources;
    }

    /// Resolve STIX lifecycle checks at `now` instead of the wall clock.
    #[cfg(feature = "stix-source")]
    pub fn with_stix_clock(mut self, now: rstix::core::StixTimestamp) -> Self {
        self.stix_now = Some(now);
        self
    }

    #[cfg(feature = "stix-source")]
    fn stix_now(&self) -> rstix::core::StixTimestamp {
        self.stix_now
            .clone()
            .unwrap_or_else(rstix::core::StixTimestamp::now)
    }

    /// Record source metrics through `metrics`.
    pub fn with_metrics(mut self, metrics: std::sync::Arc<dyn crate::MetricsHook>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Resolve `type: watchlist` sources from `registry`.
    ///
    /// Without a registry those sources resolve to an empty list.
    pub fn with_watchlists(mut self, registry: std::sync::Arc<WatchlistRegistry>) -> Self {
        self.set_watchlists(registry);
        self
    }

    /// Attach a watchlist registry after the resolver already exists.
    pub fn set_watchlists(&mut self, registry: std::sync::Arc<WatchlistRegistry>) {
        self.watchlists = Some(registry);
    }

    /// Get a reference to the cache (for inspection/testing).
    pub fn cache(&self) -> &SourceCache {
        &self.cache
    }

    /// Borrow the shared `Arc<SourceCache>` so other components (e.g.
    /// the daemon's enrichment pipeline) can read from the same cache.
    pub fn arc_cache(&self) -> std::sync::Arc<SourceCache> {
        self.cache.clone()
    }

    /// Drop the cached value of `source_id`. A watchlist's changes then
    /// report pending until a resolve stores it again. Request a refresh of
    /// the source afterwards to repopulate the cache.
    pub fn invalidate(&self, source_id: &str) {
        self.cache.invalidate(source_id);
        if let Some(registry) = &self.watchlists {
            registry.mark_cache_cleared(source_id, Instant::now());
        }
    }

    async fn resolve_file_source(
        &self,
        source_id: &str,
        path: &std::path::Path,
        format: DataFormat,
        extract: Option<&rsigma_eval::pipeline::sources::ExtractExpr>,
        stix: Option<&rsigma_eval::pipeline::sources::StixOptions>,
        timeout: Option<Duration>,
    ) -> Result<ResolvedValue, SourceError> {
        let parse_timeout = timeout.unwrap_or(DEFAULT_SOURCE_TIMEOUT);
        #[cfg(feature = "stix-source")]
        if format == DataFormat::Stix {
            let contents = tokio::fs::read_to_string(path)
                .await
                .map_err(|e| SourceError {
                    source_id: String::new(),
                    kind: SourceErrorKind::Fetch(format!("failed to read {}: {e}", path.display())),
                })?;
            let options = stix
                .cloned()
                .unwrap_or_else(rsigma_eval::pipeline::sources::StixOptions::all);
            let now = self.stix_now();
            let built = run_blocking(parse_timeout, move |deadline| {
                stix::build_until(&contents, &options, &now, deadline)
            })
            .await?;
            return Ok(self.finish_stix(source_id, built));
        } else {
            let _ = (source_id, stix);
        }
        #[cfg(not(feature = "stix-source"))]
        let _ = (source_id, stix);
        file::resolve_file_within(path, format, extract, parse_timeout).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_http_source(
        &self,
        source_id: &str,
        url: &str,
        method: Option<&str>,
        headers: &std::collections::HashMap<String, String>,
        body: Option<&str>,
        format: DataFormat,
        extract: Option<&rsigma_eval::pipeline::sources::ExtractExpr>,
        timeout: Option<Duration>,
        stix: Option<&rsigma_eval::pipeline::sources::StixOptions>,
        max_body_size: usize,
    ) -> Result<ResolvedValue, SourceError> {
        #[cfg(feature = "stix-source")]
        if format == DataFormat::Stix {
            let options = stix
                .cloned()
                .unwrap_or_else(rsigma_eval::pipeline::sources::StixOptions::all);
            let now = self.stix_now();
            let id = source_id.to_owned();
            let metrics = self.metrics.clone();
            return http::resolve_http_with_limit(
                url,
                method,
                headers,
                body,
                extract,
                timeout,
                max_body_size,
                move |text, deadline| {
                    let built = stix::build_until(text, &options, &now, deadline)?;
                    if let Some(metrics) = &metrics {
                        stix::observe(metrics.as_ref(), &id, &built);
                    }
                    Ok(built.value)
                },
            )
            .await;
        } else {
            let _ = (source_id, stix);
        }
        #[cfg(not(feature = "stix-source"))]
        let _ = (source_id, stix);
        http::resolve_http_with_limit(
            url,
            method,
            headers,
            body,
            extract,
            timeout,
            max_body_size,
            move |text, deadline| {
                file::parse_data_with(
                    text,
                    format,
                    &file::ParseLimits::new(max_body_size, deadline),
                )
            },
        )
        .await
    }

    async fn resolve_taxii(&self, source: &DynamicSource) -> Result<ResolvedValue, SourceError> {
        #[cfg(not(feature = "stix-source"))]
        {
            let _ = source;
            Err(SourceError {
                source_id: String::new(),
                kind: SourceErrorKind::Fetch(
                    "TAXII source requires the stix-source feature".into(),
                ),
            })
        }
        #[cfg(feature = "stix-source")]
        {
            let (prepared, previous) = {
                let mut taxii = self.taxii.lock().unwrap_or_else(|err| err.into_inner());
                taxii.take_poll(source)?
            };
            let (state, built) = taxii::poll(&prepared, previous, &self.stix_now()).await;
            self.taxii
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .commit(source, state);
            Ok(self.finish_stix(&source.id, built?))
        }
    }

    #[cfg(feature = "stix-source")]
    fn finish_stix(&self, source_id: &str, built: stix::StixBuild) -> ResolvedValue {
        if let Some(metrics) = &self.metrics {
            stix::observe(metrics.as_ref(), source_id, &built);
        }
        ResolvedValue {
            data: built.value,
            resolved_at: Instant::now(),
            from_cache: false,
        }
    }
}

impl Default for DefaultSourceResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultSourceResolver {
    /// Fetch `source` by type, before the error policy applies.
    async fn dispatch(&self, source: &DynamicSource) -> Result<ResolvedValue, SourceError> {
        match &source.source_type {
            SourceType::File {
                path,
                format,
                extract,
                stix,
            } => {
                self.resolve_file_source(
                    &source.id,
                    path,
                    *format,
                    extract.as_ref(),
                    stix.as_ref(),
                    source.timeout,
                )
                .await
            }
            SourceType::Command {
                command,
                format,
                extract,
                max_stdout,
            } => {
                command::resolve_command_with_limit(
                    command,
                    *format,
                    extract.as_ref(),
                    source.timeout,
                    max_stdout.unwrap_or(MAX_SOURCE_RESPONSE_BYTES),
                )
                .await
            }
            SourceType::Http {
                url,
                method,
                headers,
                body,
                format,
                extract,
                stix,
                max_body_size,
            } => {
                self.resolve_http_source(
                    &source.id,
                    url,
                    method.as_deref(),
                    headers,
                    body.as_deref(),
                    *format,
                    extract.as_ref(),
                    source.timeout,
                    stix.as_ref(),
                    max_body_size.unwrap_or(MAX_SOURCE_RESPONSE_BYTES),
                )
                .await
            }
            #[cfg(feature = "nats")]
            SourceType::Nats {
                url,
                subject,
                format,
                extract,
            } => {
                nats::resolve_nats_initial(&self.nats, url, subject, *format, extract.as_ref())
                    .await
            }
            #[cfg(not(feature = "nats"))]
            SourceType::Nats { .. } => Err(SourceError {
                source_id: source.id.clone(),
                kind: SourceErrorKind::Fetch("NATS source requires the 'nats' feature".into()),
            }),
            SourceType::Taxii { .. } => self.resolve_taxii(source).await,
            SourceType::Watchlist { .. } => {
                let data = self
                    .watchlists
                    .as_ref()
                    .and_then(|registry| registry.values(&source.id, watchlist::now_utc()).ok())
                    .map(|values| {
                        serde_json::Value::Array(
                            values.into_iter().map(serde_json::Value::String).collect(),
                        )
                    })
                    .unwrap_or_else(|| serde_json::json!([]));
                Ok(ResolvedValue {
                    data,
                    resolved_at: Instant::now(),
                    from_cache: false,
                })
            }
        }
    }
}

#[async_trait::async_trait]
impl SourceResolver for DefaultSourceResolver {
    fn cached(&self, source_id: &str) -> Option<serde_json::Value> {
        self.cache.get(source_id)
    }

    fn store_cached(&self, source_id: &str, value: serde_json::Value) {
        self.cache.store(source_id, &value);
    }

    #[cfg(feature = "nats")]
    fn nats_connect_config(&self) -> crate::NatsConnectConfig {
        self.nats.clone()
    }

    async fn resolve(&self, source: &DynamicSource) -> Result<ResolvedValue, SourceError> {
        if let (SourceType::Watchlist { .. }, Some(registry)) =
            (&source.source_type, self.watchlists.as_ref())
            && let Ok((values, revision)) = registry.values_at(&source.id, watchlist::now_utc())
        {
            let data = serde_json::Value::Array(
                values.into_iter().map(serde_json::Value::String).collect(),
            );
            self.cache.store(&source.id, &data);
            if let Some(delay) =
                registry.mark_applied(&source.id, revision, std::time::Instant::now())
            {
                if delay >= WATCHLIST_SLOW_APPLY {
                    tracing::warn!(
                        source_id = %source.id,
                        delay_ms = delay.as_millis() as u64,
                        "Watchlist change reached the source cache late"
                    );
                }
                if let Some(metrics) = &self.metrics {
                    metrics.on_watchlist_applied(&source.id, delay);
                }
            }
            return Ok(ResolvedValue {
                data,
                resolved_at: Instant::now(),
                from_cache: false,
            });
        }
        let result = catch_resolver_panic(source, self.dispatch(source)).await;

        match result {
            Ok(value) => {
                tracing::debug!(source_id = %source.id, "Source fetched successfully");
                self.cache.store(&source.id, &value.data);
                Ok(value)
            }
            Err(mut err) => {
                err.source_id = source.id.clone();
                match source.on_error {
                    ErrorPolicy::UseCached => {
                        if let Some(cached) = self.cache.get(&source.id) {
                            tracing::warn!(
                                source_id = %source.id,
                                error = %err,
                                "Source resolution failed, using cached value"
                            );
                            Ok(ResolvedValue {
                                data: cached,
                                resolved_at: Instant::now(),
                                from_cache: true,
                            })
                        } else {
                            Err(err)
                        }
                    }
                    ErrorPolicy::UseDefault => {
                        if let Some(default) = &source.default {
                            tracing::warn!(
                                source_id = %source.id,
                                error = %err,
                                "Source resolution failed, using default value"
                            );
                            let json_default = yaml_value_to_json(default);
                            Ok(ResolvedValue {
                                data: json_default,
                                resolved_at: Instant::now(),
                                from_cache: false,
                            })
                        } else {
                            Err(err)
                        }
                    }
                    ErrorPolicy::Fail => Err(err),
                }
            }
        }
    }
}

/// A watchlist change that takes this long to reach the source cache is
/// logged.
const WATCHLIST_SLOW_APPLY: Duration = Duration::from_secs(5);

/// Most sources one [`resolve_all`] call fetches at the same time.
pub const MAX_CONCURRENT_RESOLVES: usize = 8;

/// How long a source fetch, and then the parse of what it fetched, may take
/// when the source sets no `timeout`.
pub(crate) const DEFAULT_SOURCE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long past its deadline a blocking job may run before the caller stops
/// waiting for it. Every parser checks the deadline itself and returns, so
/// this only bounds a job that does not.
pub(crate) const PARSE_GRACE: Duration = Duration::from_secs(5);

/// Run `job` on the blocking pool, so parsing a large payload does not stall
/// the async runtime.
///
/// `job` gets the instant `timeout` from now, by which it must stop with
/// [`SourceErrorKind::Timeout`]. The caller waits [`PARSE_GRACE`] longer
/// for it to do so, then fails with a timeout itself. A panic in `job`
/// resumes in the caller, where [`catch_resolver_panic`] reports it.
pub(crate) async fn run_blocking<T: Send + 'static>(
    timeout: Duration,
    job: impl FnOnce(Option<Instant>) -> Result<T, SourceError> + Send + 'static,
) -> Result<T, SourceError> {
    #[cfg(test)]
    let (timeout, finished) = match parse_probe::PROBE.try_with(Clone::clone) {
        Ok(probe) => (probe.timeout, Some(probe.finished)),
        Err(_) => (timeout, None),
    };
    let deadline = parse_deadline(timeout);
    let job = move || {
        let result = job(deadline);
        #[cfg(test)]
        if let Some(finished) = finished {
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        result
    };
    let wait = timeout.saturating_add(PARSE_GRACE);
    match tokio::time::timeout(wait, tokio::task::spawn_blocking(job)).await {
        Ok(Ok(result)) => result,
        Ok(Err(err)) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        Ok(Err(err)) => Err(SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("source task did not finish: {err}")),
        }),
        Err(_) => Err(SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Timeout,
        }),
    }
}

/// When a parse given `timeout` must stop, or `None` when that is too far
/// away to represent.
pub(crate) fn parse_deadline(timeout: Duration) -> Option<Instant> {
    Instant::now().checked_add(timeout)
}

/// Checks a parse deadline every [`ParseClock::EVERY`] steps of a parse loop.
pub(crate) struct ParseClock {
    deadline: Option<Instant>,
    steps: usize,
}

impl ParseClock {
    /// Steps between two reads of the clock.
    const EVERY: usize = 1024;

    pub(crate) fn new(deadline: Option<Instant>) -> Self {
        Self { deadline, steps: 0 }
    }

    /// Count one step, failing with [`SourceErrorKind::Timeout`] when this
    /// step reads the clock and the deadline has passed.
    pub(crate) fn tick(&mut self) -> Result<(), SourceError> {
        let check = self.steps.is_multiple_of(Self::EVERY);
        self.steps = self.steps.wrapping_add(1);
        match self.deadline {
            Some(deadline) if check && Instant::now() >= deadline => Err(SourceError {
                source_id: String::new(),
                kind: SourceErrorKind::Timeout,
            }),
            _ => Ok(()),
        }
    }
}

/// A test hook that replaces the timeout every [`run_blocking`] call in its
/// scope gets, and records when the blocking job has returned.
#[cfg(test)]
pub(crate) mod parse_probe {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[derive(Clone)]
    pub(crate) struct Probe {
        pub(crate) timeout: Duration,
        pub(crate) finished: Arc<AtomicBool>,
    }

    tokio::task_local! {
        pub(crate) static PROBE: Probe;
    }

    /// Run `fut` with every parse given no time, returning its output and
    /// whether the blocking parse had returned by the time `fut` did.
    pub(crate) async fn with_no_parse_time<T>(
        fut: impl std::future::Future<Output = T>,
    ) -> (T, bool) {
        let finished = Arc::new(AtomicBool::new(false));
        let probe = Probe {
            timeout: Duration::ZERO,
            finished: finished.clone(),
        };
        let output = PROBE.scope(probe, fut).await;
        (output, finished.load(std::sync::atomic::Ordering::SeqCst))
    }
}

/// Payloads that are small to send but large once parsed.
#[cfg(test)]
pub(crate) mod test_payloads {
    /// A CSV with 200 columns, each named in 200 bytes, and `rows` empty rows:
    /// every row repeats 40,000 bytes of column names.
    pub(crate) fn wide_csv(rows: usize) -> String {
        let header: Vec<String> = (0..200).map(|i| format!("{i:0>200}")).collect();
        let mut csv = header.join(",");
        csv.push('\n');
        for _ in 0..rows {
            csv.push_str(&",".repeat(199));
            csv.push('\n');
        }
        csv
    }

    /// Rows of [`wide_csv`] that hold more than 40 MiB of names, four times
    /// the default payload cap.
    pub(crate) const WIDE_CSV_ROWS: usize = 1100;

    /// A YAML document of about 6 KB whose aliases expand to more than
    /// [`MAX_YAML_NODES`](super::file::MAX_YAML_NODES) values.
    pub(crate) fn yaml_alias_bomb() -> String {
        format!(
            "a: &a [{}]\nb: [{}]\n",
            vec!["x"; 1000].join(","),
            vec!["*a"; 1001].join(",")
        )
    }

    /// Whether `err` is the limit [`wide_csv`] hits.
    pub(crate) fn is_csv_output_limit(err: &super::SourceError) -> bool {
        matches!(&err.kind, super::SourceErrorKind::ResourceLimit(message)
            if message.starts_with("CSV rows hold more than"))
    }

    /// Whether `err` is the limit [`yaml_alias_bomb`] hits.
    pub(crate) fn is_yaml_node_limit(err: &super::SourceError) -> bool {
        matches!(&err.kind, super::SourceErrorKind::ResourceLimit(message)
            if message.starts_with("YAML expands to more than 1000000 values"))
    }
}

/// Run `resolve`, turning a panic into a [`SourceErrorKind::Panic`] error for `source`.
async fn catch_resolver_panic<F>(
    source: &DynamicSource,
    resolve: F,
) -> Result<ResolvedValue, SourceError>
where
    F: std::future::Future<Output = Result<ResolvedValue, SourceError>>,
{
    use futures_util::FutureExt;
    match std::panic::AssertUnwindSafe(resolve).catch_unwind().await {
        Ok(result) => result,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-text panic payload".to_owned());
            tracing::error!(source_id = %source.id, panic = %message, "Source resolver panicked");
            Err(SourceError {
                source_id: source.id.clone(),
                kind: SourceErrorKind::Panic(message),
            })
        }
    }
}

/// Resolve `sources` with at most [`MAX_CONCURRENT_RESOLVES`] in flight,
/// returning the results in input order. A panicking resolve becomes an error
/// for its own source only.
pub(crate) async fn resolve_concurrently<'a>(
    resolver: &'a dyn SourceResolver,
    sources: impl IntoIterator<Item = &'a DynamicSource>,
) -> Vec<(&'a DynamicSource, Result<ResolvedValue, SourceError>)> {
    use futures_util::StreamExt;
    type Resolving<'a> = std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = (&'a DynamicSource, Result<ResolvedValue, SourceError>),
                > + Send
                + 'a,
        >,
    >;
    let pending: Vec<Resolving<'a>> = sources
        .into_iter()
        .map(|source| -> Resolving<'a> {
            Box::pin(async move {
                (
                    source,
                    catch_resolver_panic(source, resolver.resolve(source)).await,
                )
            })
        })
        .collect();
    futures_util::stream::iter(pending)
        .buffered(MAX_CONCURRENT_RESOLVES)
        .collect()
        .await
}

/// Resolve sources from the cache, fetching only sources with no cached value.
///
/// A hit is returned as stored. A watchlist with no cached value is read from
/// its registry at once. Every other miss, required or optional, calls
/// [`SourceResolver::resolve`] concurrently, which stores each fetched value,
/// and an optional source that still fails becomes JSON null. To keep the
/// values the running rules were built with instead of fetching optional
/// misses, use [`resolve_all_cache_first_with_previous`].
pub async fn resolve_all_cache_first(
    resolver: &dyn SourceResolver,
    sources: &[DynamicSource],
) -> Result<std::collections::HashMap<String, serde_json::Value>, SourceError> {
    resolve_all_cache_first_with_previous(resolver, sources, &std::collections::HashMap::new())
        .await
}

/// Resolve sources from the cache, fetching only sources with no cached value
/// and no value in the running rules.
///
/// As [`resolve_all_cache_first`], except that an optional source with no
/// cached value keeps its value in `previous`, the values the running rules
/// were built from, without a fetch: its last refresh failed, or its cache was
/// cleared, and the refresh scheduler fetches it again, so a source that never
/// answers cannot hold up a rebuild. Only sources in neither are fetched.
pub async fn resolve_all_cache_first_with_previous(
    resolver: &dyn SourceResolver,
    sources: &[DynamicSource],
    previous: &std::collections::HashMap<String, serde_json::Value>,
) -> Result<std::collections::HashMap<String, serde_json::Value>, SourceError> {
    resolve_all_cache_first_pinned(
        resolver,
        sources,
        previous,
        &std::collections::HashMap::new(),
    )
    .await
}

/// Resolve sources from the cache, but use a pinned value where one exists.
///
/// A value in `pinned` wins over the cache and over `previous`, so a source
/// change rebuild uses exactly the values it fetched before the rules were
/// built, even if an older definition of the source refreshed meanwhile.
/// Every other source resolves as in
/// [`resolve_all_cache_first_with_previous`].
pub async fn resolve_all_cache_first_pinned(
    resolver: &dyn SourceResolver,
    sources: &[DynamicSource],
    previous: &std::collections::HashMap<String, serde_json::Value>,
    pinned: &std::collections::HashMap<String, serde_json::Value>,
) -> Result<std::collections::HashMap<String, serde_json::Value>, SourceError> {
    let mut resolved = std::collections::HashMap::new();
    let mut misses = Vec::new();
    for source in sources {
        if let Some(value) = pinned.get(&source.id) {
            resolved.insert(source.id.clone(), value.clone());
            continue;
        }
        if let Some(cached) = resolver.cached(&source.id) {
            resolved.insert(source.id.clone(), cached);
            continue;
        }
        if matches!(source.source_type, SourceType::Watchlist { .. }) {
            let result = catch_resolver_panic(source, resolver.resolve(source)).await;
            match result {
                Ok(value) => {
                    resolved.insert(source.id.clone(), value.data);
                }
                Err(e) if source.required => return Err(e),
                Err(e) => {
                    tracing::warn!(
                        source_id = %source.id,
                        error = %e,
                        "Optional watchlist failed to resolve, keeping the running value"
                    );
                    let kept = previous.get(&source.id).cloned();
                    resolved.insert(source.id.clone(), kept.unwrap_or(serde_json::Value::Null));
                }
            }
            continue;
        }
        match previous.get(&source.id) {
            Some(running) if !source.required => {
                resolved.insert(source.id.clone(), running.clone());
            }
            _ => misses.push(source),
        }
    }
    for (source, result) in resolve_concurrently(resolver, misses).await {
        match result {
            Ok(value) => {
                resolved.insert(source.id.clone(), value.data);
            }
            Err(e) => {
                if source.required {
                    return Err(e);
                }
                tracing::warn!(
                    source_id = %source.id,
                    error = %e,
                    "Optional source has no cached value and failed to resolve, using null"
                );
                resolved.insert(source.id.clone(), serde_json::Value::Null);
            }
        }
    }
    Ok(resolved)
}

/// Resolve all sources in a pipeline, returning a map of source_id -> resolved data.
///
/// Sources resolve concurrently, at most [`MAX_CONCURRENT_RESOLVES`] at a
/// time, so a slow source holds the call only as long as its own timeout.
/// Applies error policies: `use_cached`, `use_default`, or `fail`.
/// The first required source, in input order, that still fails is the error.
/// Optional sources (required=false) that fail are logged and skipped
/// with a Null fallback value. A resolver panic fails only its own source.
pub async fn resolve_all(
    resolver: &dyn SourceResolver,
    sources: &[DynamicSource],
) -> Result<std::collections::HashMap<String, serde_json::Value>, SourceError> {
    resolve_all_with_state(resolver, sources, None).await
}

/// Like [`resolve_all`] but also updates a
/// [`PipelineState`](rsigma_eval::pipeline::state::PipelineState) with
/// source resolution status.
pub async fn resolve_all_with_state(
    resolver: &dyn SourceResolver,
    sources: &[DynamicSource],
    mut state: Option<&mut rsigma_eval::pipeline::state::PipelineState>,
) -> Result<std::collections::HashMap<String, serde_json::Value>, SourceError> {
    let mut resolved = std::collections::HashMap::new();
    for (source, result) in resolve_concurrently(resolver, sources).await {
        match result {
            Ok(value) => {
                resolved.insert(source.id.clone(), value.data);
                if let Some(s) = state.as_deref_mut() {
                    s.mark_source_resolved(&source.id);
                }
            }
            Err(e) => {
                if let Some(s) = state.as_deref_mut() {
                    s.mark_source_failed(&source.id);
                }
                if source.required {
                    return Err(e);
                }
                tracing::warn!(
                    source_id = %source.id,
                    error = %e,
                    "Optional source resolution failed, using null"
                );
                resolved.insert(source.id.clone(), serde_json::Value::Null);
            }
        }
    }
    Ok(resolved)
}

/// Convert a `yaml_serde::Value` to a `serde_json::Value`.
pub fn yaml_value_to_json(yaml: &yaml_serde::Value) -> serde_json::Value {
    match yaml {
        yaml_serde::Value::Null => serde_json::Value::Null,
        yaml_serde::Value::Bool(b) => serde_json::Value::Bool(*b),
        yaml_serde::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                serde_json::Value::Number(u.into())
            } else if let Some(f) = n.as_f64() {
                serde_json::json!(f)
            } else {
                serde_json::Value::Null
            }
        }
        yaml_serde::Value::String(s) => serde_json::Value::String(s.clone()),
        yaml_serde::Value::Sequence(seq) => {
            serde_json::Value::Array(seq.iter().map(yaml_value_to_json).collect())
        }
        yaml_serde::Value::Mapping(map) => {
            let obj = map
                .iter()
                .map(|(k, v)| {
                    let key = match k {
                        yaml_serde::Value::String(s) => s.clone(),
                        other => format!("{other:?}"),
                    };
                    (key, yaml_value_to_json(v))
                })
                .collect();
            serde_json::Value::Object(obj)
        }
        yaml_serde::Value::Tagged(tagged) => yaml_value_to_json(&tagged.value),
    }
}

#[cfg(test)]
mod invalidate {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn indicators_pending_until_repopulated() {
        let source = DynamicSource {
            id: "c2".into(),
            source_type: SourceType::Watchlist {
                max_indicators: 10,
                max_value_length: 64,
                default_ttl: None,
            },
            refresh: rsigma_eval::pipeline::sources::RefreshPolicy::OnDemand,
            timeout: None,
            on_error: ErrorPolicy::Fail,
            required: false,
            default: None,
            wildcards: false,
        };
        let registry = Arc::new(WatchlistRegistry::from_sources(std::slice::from_ref(
            &source,
        )));
        let resolver = DefaultSourceResolver::new().with_watchlists(registry.clone());
        let pending = || {
            registry
                .status("c2", Instant::now())
                .unwrap()
                .pending_for
                .is_some()
        };

        resolver.resolve(&source).await.unwrap();
        assert!(!pending(), "an empty watchlist the cache holds is applied");

        registry
            .add(
                "c2",
                &[WatchlistItem::Bare("198.51.100.7".into())],
                None,
                chrono::Utc::now(),
            )
            .unwrap();
        registry.mark_changed("c2", Instant::now());
        resolver.resolve(&source).await.unwrap();
        assert!(!pending());

        resolver.invalidate("c2");
        assert_eq!(resolver.cached("c2"), None);
        assert!(pending(), "the cache no longer holds the indicators");
        let status = registry.status("c2", Instant::now()).unwrap();
        assert_eq!((status.revision, status.applied_revision), (1, 0));

        resolver.resolve(&source).await.unwrap();
        assert!(!pending(), "the resolve repopulated the cache");
        assert_eq!(
            resolver.cached("c2"),
            Some(serde_json::json!(["198.51.100.7"]))
        );
        assert_eq!(
            registry
                .status("c2", Instant::now())
                .unwrap()
                .applied_revision,
            1
        );

        resolver.invalidate("not-a-watchlist");
    }
}

#[cfg(test)]
mod blocking {
    use super::*;

    fn source() -> DynamicSource {
        DynamicSource {
            id: "blocking".into(),
            source_type: SourceType::File {
                path: "unused".into(),
                format: DataFormat::Json,
                extract: None,
                stix: None,
            },
            refresh: rsigma_eval::pipeline::sources::RefreshPolicy::OnDemand,
            timeout: None,
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocking_job_result_and_panic_reach_the_caller() {
        assert_eq!(
            run_blocking(DEFAULT_SOURCE_TIMEOUT, |_| Ok(7))
                .await
                .expect("value"),
            7
        );
        let source = source();
        let err = catch_resolver_panic(&source, async {
            run_blocking(
                DEFAULT_SOURCE_TIMEOUT,
                |_| -> Result<ResolvedValue, SourceError> { panic!("parser bug") },
            )
            .await
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&err.kind, SourceErrorKind::Panic(message) if message == "parser bug"),
            "{err:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_job_fails_with_a_timeout_when_its_time_is_up() {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let started = Instant::now();
        let err = run_blocking(Duration::from_millis(50), move |_| {
            let _ = released.recv_timeout(Duration::from_secs(60));
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(matches!(err.kind, SourceErrorKind::Timeout), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the caller returns once the grace after the timeout ends, not when the job ends"
        );
        let _ = release.send(());
    }
}
