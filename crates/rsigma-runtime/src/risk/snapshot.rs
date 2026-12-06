//! Versioned persistence snapshot for the per-entity risk accumulator.
//!
//! Saved to the daemon's SQLite store on the periodic and shutdown hooks, beside
//! the correlation and alert-pipeline snapshots, and restored on boot with
//! window-aware pruning. A version mismatch starts fresh rather than erroring.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use rsigma_eval::TenantId;

use super::accumulator::Contribution;
use crate::alert_pipeline::snapshot::{Entry, MAX_ENTRY_DEPTH};

/// Snapshot format version. Bump on any breaking change to the layout below; a
/// loaded snapshot whose version is newer is discarded and the accumulator
/// starts empty. Versions 1 and 2 hold no window aggregates and are rebuilt
/// from their contributions; version 3 holds them in time buckets.
pub const SNAPSHOT_VERSION: u32 = 4;

/// A point-in-time capture of the whole accumulator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskStateSnapshot {
    /// Snapshot layout version.
    pub version: u32,
    /// One entry per tracked entity.
    pub entities: Vec<EntitySnapshot>,
    /// Absence-alert contributions, so a retraction can subtract them after a
    /// restart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub absence: Vec<LedgerSnapshot>,
}

/// One risk contribution an absence alert made, kept so its retraction can
/// subtract it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerSnapshot {
    /// The absence alert that made the contribution.
    pub key: crate::alert_pipeline::AbsenceKey,
    /// Tenant that owns the entity, when tenancy is enabled.
    pub tenant: Option<TenantId>,
    /// The risk-object type.
    pub entity_type: String,
    /// The entity value.
    pub entity_value: String,
    /// The contribution to subtract.
    pub contribution: Contribution,
}

/// Parts of a snapshot [`RiskStateSnapshot::from_json`] could not read.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RiskSnapshotSkips {
    /// Entities left out whole.
    pub entities: usize,
    /// Sample contributions left out of entities that otherwise restored.
    pub contributions: usize,
    /// Absence ledger entries left out.
    pub ledger: usize,
}

#[derive(Deserialize)]
struct RawRiskSnapshot {
    version: u32,
    entities: Vec<Entry>,
    #[serde(default)]
    absence: Vec<Entry>,
}

impl RiskStateSnapshot {
    /// Parse a persisted snapshot entity by entity.
    ///
    /// Only the outer layout and `version` must be readable. An entity that
    /// fails to parse, or nests deeper than any snapshot the daemon writes,
    /// is logged, counted in the returned [`RiskSnapshotSkips`], and left out.
    /// Within a readable entity, an unreadable sample contribution is left
    /// out the same way, and the window aggregates still restore. A version
    /// this build does not read yields an empty snapshot carrying that
    /// version, which [`RiskState::restore`](super::RiskState::restore)
    /// refuses.
    pub fn from_json(json: &str) -> Result<(Self, RiskSnapshotSkips), String> {
        let parse = || -> serde_json::Result<RawRiskSnapshot> {
            // Entities bound their own depth and skip deeper input without
            // recursing, and may nest past the default limit of 128 levels.
            let mut de = serde_json::Deserializer::from_str(json);
            de.disable_recursion_limit();
            let raw = RawRiskSnapshot::deserialize(&mut de)?;
            de.end()?;
            Ok(raw)
        };
        let raw = parse().map_err(|e| format!("deserialize risk snapshot: {e}"))?;
        let mut snapshot = RiskStateSnapshot {
            version: raw.version,
            entities: Vec::new(),
            absence: Vec::new(),
        };
        let mut skips = RiskSnapshotSkips::default();
        if !(1..=SNAPSHOT_VERSION).contains(&raw.version) {
            return Ok((snapshot, skips));
        }
        snapshot.entities.reserve(raw.entities.len());
        for (index, Entry(value)) in raw.entities.into_iter().enumerate() {
            match parse_entity(value, index, &mut skips.contributions) {
                Ok(entity) => snapshot.entities.push(entity),
                Err(error) => {
                    tracing::warn!(
                        index,
                        error = %error,
                        "Skipping an unreadable risk snapshot entity"
                    );
                    skips.entities += 1;
                }
            }
        }
        snapshot.absence.reserve(raw.absence.len());
        for (index, Entry(value)) in raw.absence.into_iter().enumerate() {
            let parsed = value
                .ok_or_else(|| format!("nested deeper than {MAX_ENTRY_DEPTH} levels"))
                .and_then(|value| {
                    serde_json::from_value::<LedgerSnapshot>(value).map_err(|e| e.to_string())
                });
            match parsed {
                Ok(entry) => snapshot.absence.push(entry),
                Err(error) => {
                    tracing::warn!(
                        index,
                        error = %error,
                        "Skipping an unreadable risk ledger entry"
                    );
                    skips.ledger += 1;
                }
            }
        }
        Ok((snapshot, skips))
    }
}

/// Parse one entity, leaving out the sample contributions that do not parse.
fn parse_entity(
    value: Option<Value>,
    index: usize,
    skipped: &mut usize,
) -> Result<EntitySnapshot, String> {
    let Some(value) = value else {
        return Err(format!("nested deeper than {MAX_ENTRY_DEPTH} levels"));
    };
    let Value::Object(mut map) = value else {
        return Err("not an object".to_string());
    };
    let contributions = match map.insert("contributions".to_string(), Value::Array(Vec::new())) {
        Some(Value::Array(items)) => items,
        Some(_) => return Err("contributions is not an array".to_string()),
        None => return Err("missing field `contributions`".to_string()),
    };
    let mut entity: EntitySnapshot =
        serde_json::from_value(Value::Object(map)).map_err(|e| e.to_string())?;
    entity.contributions.reserve(contributions.len());
    for (sample, item) in contributions.into_iter().enumerate() {
        match serde_json::from_value::<Contribution>(item) {
            Ok(contribution) => entity.contributions.push(contribution),
            Err(error) => {
                tracing::warn!(
                    index,
                    sample,
                    error = %error,
                    "Skipping an unreadable risk snapshot sample"
                );
                *skipped += 1;
            }
        }
    }
    Ok(entity)
}

/// One tracked entity's window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntitySnapshot {
    /// Tenant that owns this entity, when tenancy is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantId>,
    /// The risk-object type.
    pub entity_type: String,
    /// The entity value.
    pub entity_value: String,
    /// When this entity last fired an incident, if ever (unix seconds).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub last_fired: Option<i64>,
    /// When this entity was last seen (unix seconds).
    pub last_seen: i64,
    /// The sample contributions kept for embedding in incidents.
    pub contributions: Vec<Contribution>,
    /// The window aggregates of a version 3 snapshot, oldest bucket first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<BucketSnapshot>,
    /// The risk sum and contribution count of each second with
    /// contributions in the window, oldest first. Version 4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slices: Vec<SliceSnapshot>,
    /// Each tactic in the window, as a canonical ATT&CK slug, with its newest
    /// contribution time, in the order the tactics first appeared. Version 4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tactics: Vec<(String, i64)>,
    /// Each source (rule identity) in the window with its newest contribution
    /// time, in the order the sources first appeared. Version 4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<(String, i64)>,
}

/// The risk sum and contribution count of one second of an entity's window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceSnapshot {
    /// The second (unix seconds).
    pub ts: i64,
    /// Risk sum of the contributions in that second.
    pub score: i64,
    /// Number of contributions in that second.
    pub count: u64,
}

/// The aggregates of the contributions in one time bucket of an entity's
/// window, as version 3 snapshots stored them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BucketSnapshot {
    /// Bucket start (unix seconds).
    pub start: i64,
    /// Oldest contribution time in the bucket (unix seconds).
    pub first: i64,
    /// Newest contribution time in the bucket (unix seconds). The bucket
    /// leaves the window when this does.
    pub last: i64,
    /// Risk sum of the bucket's contributions.
    pub score: i64,
    /// Number of contributions in the bucket.
    pub count: u64,
    /// Contributions per canonical ATT&CK tactic slug.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tactics: Vec<(String, u32)>,
    /// Contributions per source (rule identity).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<(String, u32)>,
}
