//! Re-read the `--source` files and apply the declared sources to a running
//! daemon.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rsigma_eval::pipeline::sources::{DataFormat, DynamicSource, SourceType};
use rsigma_runtime::sources::registry::{DaemonSourceRegistry, load_external_sources_with};
use rsigma_runtime::sources::{self, WatchlistRegistry};
use rsigma_runtime::{
    EngineStats, LogProcessor, MetricsHook, RefreshControl, RefreshRequests, SourceDiff,
    SourceResolver,
};

use super::instrumented_resolver::InstrumentedResolver;
use super::metrics::Metrics;

/// Whether `source` resolves through the STIX machinery.
pub(crate) fn declares_stix(source: &DynamicSource) -> bool {
    match &source.source_type {
        SourceType::Taxii { .. } => true,
        SourceType::File { format, .. } | SourceType::Http { format, .. } => {
            *format == DataFormat::Stix
        }
        _ => false,
    }
}

pub(crate) struct SourceReloader {
    paths: Vec<PathBuf>,
    follow_external_links: bool,
    registry: Arc<ArcSwap<DaemonSourceRegistry>>,
    resolver: Arc<InstrumentedResolver>,
    control: RefreshControl,
    requests: RefreshRequests,
    watchlists: Arc<WatchlistRegistry>,
    metrics: Arc<Metrics>,
    store: Option<Arc<super::store::SqliteStateStore>>,
}

pub(crate) enum SourceReloadOutcome {
    Unchanged,
    Applied {
        stats: EngineStats,
        diff: SourceDiff,
    },
    Rejected,
}

impl SourceReloader {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        paths: Vec<PathBuf>,
        follow_external_links: bool,
        registry: Arc<ArcSwap<DaemonSourceRegistry>>,
        resolver: Arc<InstrumentedResolver>,
        control: RefreshControl,
        requests: RefreshRequests,
        watchlists: Arc<WatchlistRegistry>,
        metrics: Arc<Metrics>,
        store: Option<Arc<super::store::SqliteStateStore>>,
    ) -> Self {
        Self {
            paths,
            follow_external_links,
            registry,
            resolver,
            control,
            requests,
            watchlists,
            metrics,
            store,
        }
    }

    pub(crate) async fn reload(
        &self,
        processor: &LogProcessor,
        lookups: &BTreeMap<String, Vec<String>>,
    ) -> SourceReloadOutcome {
        let candidate = match load_external_sources_with(&self.paths, self.follow_external_links)
            .map_err(|err| err.to_string())
            .and_then(|external| {
                DaemonSourceRegistry::from_external(external).map_err(|err| err.to_string())
            }) {
            Ok(candidate) => candidate,
            Err(error) => return self.reject(error),
        };

        let running = self.registry.load();
        let running_sources: Vec<DynamicSource> = running.sources().into_iter().cloned().collect();
        let candidate_sources: Vec<DynamicSource> =
            candidate.sources().into_iter().cloned().collect();
        let diff = SourceDiff::between(&running_sources, &candidate_sources);
        if diff.is_empty() {
            return SourceReloadOutcome::Unchanged;
        }

        for id in &diff.removed {
            if let Some(enrichers) = lookups.get(id) {
                return self.reject(format!(
                    "source '{id}' is still used by lookup enricher(s) {}",
                    enrichers.join(", ")
                ));
            }
        }

        if let Err(error) = self.resolver.prepare_taxii(&candidate_sources) {
            return self.reject(error.to_string());
        }

        let snapshots: Vec<(String, Option<serde_json::Value>)> = diff
            .changed
            .iter()
            .map(|id| (id.clone(), self.resolver.cached(id)))
            .collect();

        let refetch: HashSet<&str> = diff.refetch().collect();
        let added_and_changed: Vec<DynamicSource> = candidate_sources
            .iter()
            .filter(|source| refetch.contains(source.id.as_str()))
            .cloned()
            .collect();
        let pinned = match sources::resolve_all(self.resolver.as_ref(), &added_and_changed).await {
            Ok(pinned) => pinned,
            Err(error) => {
                return self.rollback(
                    error.to_string(),
                    &snapshots,
                    &diff,
                    &running_sources,
                    &candidate_sources,
                );
            }
        };

        let stats = match processor.rebuild_with_sources(candidate_sources.clone(), pinned.clone())
        {
            Ok(stats) => stats,
            Err(error) => {
                return self.rollback(
                    error,
                    &snapshots,
                    &diff,
                    &running_sources,
                    &candidate_sources,
                );
            }
        };

        // Reconfigure the scheduler before the registry swap, so an API
        // resolve for a newly listed ID always reaches a scheduler that
        // knows the source.
        let _ = self.control.reconfigure(candidate_sources.clone()).await;
        self.registry.store(Arc::new(candidate));
        for id in &diff.changed {
            if let Some(value) = pinned.get(id) {
                self.resolver.store_cached(id, value.clone());
            }
        }
        for id in &diff.removed {
            self.resolver.invalidate(id);
        }
        self.resolver.retain_taxii(&candidate_sources);

        let watchlist_diff = {
            let writes = self.watchlists.write_lock();
            let _guard = writes.lock().await;
            let diff = self.watchlists.sync(&candidate_sources);
            if let Some(store) = &self.store
                && !diff.removed.is_empty()
                && let Err(error) = store
                    .archive_watchlist_rows(&diff.removed, chrono::Utc::now())
                    .await
            {
                tracing::warn!(
                    error = %error,
                    "Failed to archive removed watchlist indicators; they are archived at the next start"
                );
            }
            diff
        };
        super::server::refresh_watchlist_caps(&self.watchlists, processor);
        if !watchlist_diff.added.is_empty() {
            super::watchlist_api::preregister_metrics(&self.metrics, &watchlist_diff.added);
            for id in &watchlist_diff.added {
                self.watchlists.mark_changed(id, std::time::Instant::now());
            }
        }

        for source in &candidate_sources {
            if refetch.contains(source.id.as_str()) && declares_stix(source) {
                self.metrics.register_stix_source(&source.id);
            }
        }
        for source in &running_sources {
            if diff.removed.iter().any(|id| id == &source.id) {
                self.metrics.forget_source(source);
            }
        }
        for id in &diff.changed {
            let old = running_sources.iter().find(|source| &source.id == id);
            let new = candidate_sources.iter().find(|source| &source.id == id);
            if let (Some(old), Some(new)) = (old, new) {
                self.metrics.forget_replaced_source(old, new);
            }
        }
        for id in diff.refetch() {
            self.requests.request_source(id);
        }

        self.metrics
            .source_reloads_total
            .with_label_values(&["success"])
            .inc();
        tracing::info!(
            added = diff.added.len(),
            removed = diff.removed.len(),
            changed = diff.changed.len(),
            "Sources reloaded"
        );
        SourceReloadOutcome::Applied { stats, diff }
    }

    fn rollback(
        &self,
        error: String,
        snapshots: &[(String, Option<serde_json::Value>)],
        diff: &SourceDiff,
        running_sources: &[DynamicSource],
        candidate_sources: &[DynamicSource],
    ) -> SourceReloadOutcome {
        for (id, value) in snapshots {
            match value {
                Some(value) => self.resolver.store_cached(id, value.clone()),
                None => self.resolver.invalidate(id),
            }
        }
        for id in &diff.added {
            self.resolver.invalidate(id);
        }
        for source in candidate_sources {
            if diff.added.iter().any(|id| id == &source.id) {
                self.metrics.forget_source(source);
            }
        }
        self.resolver.retain_taxii(running_sources);
        self.reject(error)
    }

    fn reject(&self, error: String) -> SourceReloadOutcome {
        self.metrics
            .source_reloads_total
            .with_label_values(&["error"])
            .inc();
        tracing::error!(
            error = %error,
            "Source reload rejected; keeping the previous sources"
        );
        SourceReloadOutcome::Rejected
    }
}
