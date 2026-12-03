//! The alert pipeline's mutable runtime state.
//!
//! Bundles the per-stage stores so the sink task owns one value (and shares one
//! `RwLock` with the admin API) rather than threading a store per stage. The
//! dedup store is sink-task-private in practice, but lives here so it persists
//! alongside the incident and silence state.

use std::collections::HashMap;
use std::sync::Arc;

use super::dedup::DedupStore;
use super::grouping::IncidentStore;
use super::inhibit::InhibitStore;
use super::silence::SilenceStore;

/// All mutable alert-pipeline state, owned by the sink task and shared behind
/// an `RwLock` with the `/api/v1/incidents` and `/api/v1/silences` handlers.
#[derive(Debug, Default)]
pub struct AlertPipelineState {
    /// Active-alert dedup store.
    pub dedup: DedupStore,
    /// Open incidents from the grouping stage.
    pub incidents: IncidentStore,
    /// Operator silences (static + API).
    pub silences: SilenceStore,
    /// Inhibition active-source index.
    pub inhibit: InhibitStore,
}

impl AlertPipelineState {
    /// Give silences and inhibition the map from each `inject_field` path to
    /// the ids of the enrichers that write it
    /// ([`EnrichmentPipeline::enrichment_fields`](crate::EnrichmentPipeline::enrichment_fields)),
    /// the one the alert pipeline was built with. Set it whenever that
    /// pipeline is built or rebuilt. A silence matcher that reads the field
    /// of an enricher the result's `enrichment_status` lists then never
    /// matches the result, and an inhibition rule whose `equal` selector
    /// does neither inhibits nor is inhibited by it.
    pub fn set_enrichment_fields(&mut self, fields: Arc<HashMap<Vec<String>, Vec<String>>>) {
        self.silences.set_enrichment_fields(Arc::clone(&fields));
        self.inhibit.set_enrichment_fields(fields);
    }
}
