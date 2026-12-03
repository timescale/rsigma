//! Operator silences, modeled on Alertmanager.
//!
//! A silence mutes results matching a [`MatcherSet`] for a time window. The
//! first fire matching an active silence is acked and dropped before dedup, so
//! a silenced result neither emits nor opens an incident.
//!
//! Silences come from two origins: `static` ones declared in the
//! `--alert-pipeline` config (replaced on hot-reload) and `api` ones created at
//! runtime over `POST /api/v1/silences` (independent of the config file).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use rsigma_eval::EvaluationResult;
use rsigma_eval::TenantId;

use super::matcher::{MatchOp, MatcherError, MatcherSet, MatcherSpec, RegexLimits, Resolved};
use crate::selector::Selector;

/// Default for [`SilenceLimits::max_duration`]: an API silence must end
/// within 30 days of its creation.
pub const DEFAULT_MAX_SILENCE_DURATION: Duration = Duration::from_secs(720 * 3600);

/// Most matchers an API silence may carry.
pub const MAX_SILENCE_MATCHERS: usize = 32;
/// Longest matcher selector in an API silence, in bytes.
pub const MAX_SILENCE_SELECTOR_BYTES: usize = 256;
/// Longest matcher value (a literal or a regex) in an API silence, in bytes.
pub const MAX_SILENCE_VALUE_BYTES: usize = 1024;
/// Longest API silence `id` and `created_by`, in bytes.
pub const MAX_SILENCE_NAME_BYTES: usize = 256;
/// Longest API silence `comment`, in bytes.
pub const MAX_SILENCE_COMMENT_BYTES: usize = 4096;
/// Largest `POST /api/v1/silences` request body, in bytes.
pub const MAX_SILENCE_REQUEST_BYTES: usize = 64 * 1024;
/// Longest resolved value an API silence's regex is run against, in bytes.
/// A longer value matches neither `=~` nor `!~`, so the silence does not
/// mute the result.
pub const MAX_SILENCE_REGEX_SUBJECT_BYTES: usize = 4096;
/// Compile limits for the regexes of API silences.
pub const SILENCE_REGEX_LIMITS: RegexLimits = RegexLimits {
    size_limit: 64 * 1024,
    cache_capacity: 64 * 1024,
    max_subject_bytes: Some(MAX_SILENCE_REGEX_SUBJECT_BYTES),
};
/// Memory the regexes of all API silences may hold together, in bytes. Each
/// regex counts its compiled size plus its search cache capacity.
pub const MAX_SILENCE_REGEX_MEMORY: usize = 64 * 1024 * 1024;
/// Memory the regexes of one tenant's API silences may hold together, in
/// bytes, counted the same way.
pub const MAX_SILENCE_REGEX_MEMORY_PER_TENANT: usize = 8 * 1024 * 1024;
/// Part of [`MAX_SILENCE_REGEX_MEMORY`] that only untenanted (operator) API
/// silences may use, so tenants at their caps cannot block them.
pub const SILENCE_REGEX_MEMORY_OPERATOR_RESERVE: usize = 16 * 1024 * 1024;
/// Memory the regexes of every tenant's API silences may hold together, in
/// bytes: the global budget less the operator reserve. Untenanted silences
/// count only against [`MAX_SILENCE_REGEX_MEMORY`].
pub const MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS: usize =
    MAX_SILENCE_REGEX_MEMORY - SILENCE_REGEX_MEMORY_OPERATOR_RESERVE;

/// Check an API silence's sizes before anything is compiled.
fn check_shape(
    id: Option<&str>,
    matchers: &[MatcherSpec],
    created_by: Option<&str>,
    comment: Option<&str>,
) -> Result<(), SilenceError> {
    if matchers.len() > MAX_SILENCE_MATCHERS {
        return Err(SilenceError::TooManyMatchers {
            max: MAX_SILENCE_MATCHERS,
        });
    }
    let too_long = |field: String, max: usize| Err(SilenceError::FieldTooLong { field, max });
    for (field, value, max) in [
        ("id", id, MAX_SILENCE_NAME_BYTES),
        ("created_by", created_by, MAX_SILENCE_NAME_BYTES),
        ("comment", comment, MAX_SILENCE_COMMENT_BYTES),
    ] {
        if value.is_some_and(|v| v.len() > max) {
            return too_long(field.to_string(), max);
        }
    }
    for (i, m) in matchers.iter().enumerate() {
        if m.selector.len() > MAX_SILENCE_SELECTOR_BYTES {
            return too_long(
                format!("matchers[{i}].selector"),
                MAX_SILENCE_SELECTOR_BYTES,
            );
        }
        if m.value.len() > MAX_SILENCE_VALUE_BYTES {
            return too_long(format!("matchers[{i}].value"), MAX_SILENCE_VALUE_BYTES);
        }
    }
    Ok(())
}

/// Bounds on silences created over the API. Static silences from the config
/// file are operator-owned and not subject to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SilenceLimits {
    /// Latest `ends_at`, measured from creation. An API silence without
    /// `ends_at`, or ending later, is refused. `None` removes the bound.
    pub max_duration: Option<Duration>,
    /// Accept silences that are not pinned to a rule, entity, or correlation
    /// group. When `false`, an API silence needs at least one `=` matcher
    /// with a non-empty value on `rule`, `match.<field>`, or
    /// `correlation.group_key.<field>`.
    pub allow_broad: bool,
}

impl Default for SilenceLimits {
    fn default() -> Self {
        SilenceLimits {
            max_duration: Some(DEFAULT_MAX_SILENCE_DURATION),
            allow_broad: false,
        }
    }
}

/// Check an API silence's matchers and end time against `limits` at unix time
/// `now`.
fn check_limits(
    matchers: &[MatcherSpec],
    ends_at: Option<i64>,
    limits: &SilenceLimits,
    now: i64,
) -> Result<(), SilenceError> {
    if let Some(max) = limits.max_duration {
        let Some(ends_at) = ends_at else {
            return Err(SilenceError::Unbounded { max });
        };
        let max_secs = max.as_secs() + u64::from(max.subsec_nanos() > 0);
        let latest = i64::try_from(max_secs)
            .ok()
            .and_then(|secs| now.checked_add(secs))
            .unwrap_or(i64::MAX);
        if ends_at > latest {
            return Err(SilenceError::TooLong { max });
        }
    }
    if !limits.allow_broad && !matchers.iter().any(is_scoping_matcher) {
        return Err(SilenceError::TooBroad);
    }
    Ok(())
}

/// Whether `m` pins a silence to one rule, entity, or correlation group: an
/// `=` with a non-empty value on `rule`, `match.<field>`, or
/// `correlation.group_key.<field>`. `level`, `event.*`, and `enrichment.*`
/// values are shared by whole classes of results, so they do not count.
fn is_scoping_matcher(m: &MatcherSpec) -> bool {
    m.op == MatchOp::Eq
        && !m.value.is_empty()
        && matches!(
            Selector::parse(&m.selector),
            Ok(Selector::Rule | Selector::Match(_) | Selector::CorrelationGroupKey(_))
        )
}

/// Where a silence came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SilenceOrigin {
    /// Declared in the config `silences:` block.
    Static,
    /// Created at runtime over the API.
    Api,
}

/// A silence's lifecycle state, derived from the time window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SilenceState {
    /// `now` is before `starts_at`.
    Pending,
    /// Within the window (or unbounded).
    Active,
    /// `now` is at or after `ends_at`.
    Expired,
}

/// A silence input from config or the API.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SilenceSpec {
    /// Optional client-supplied id; a UUID is assigned when absent.
    #[serde(default)]
    pub id: Option<String>,
    /// Matchers (ANDed). At least one is required.
    #[serde(default)]
    pub matchers: Vec<MatcherSpec>,
    /// RFC 3339 start; absent means active immediately.
    #[serde(default)]
    pub starts_at: Option<String>,
    /// RFC 3339 end; absent means it never expires.
    #[serde(default)]
    pub ends_at: Option<String>,
    /// Who created it (recorded, does not affect matching).
    #[serde(default)]
    pub created_by: Option<String>,
    /// Free-text comment (recorded).
    #[serde(default)]
    pub comment: Option<String>,
    /// Tenant this silence is bound to. `None` applies to every tenant.
    #[serde(default)]
    pub tenant: Option<TenantId>,
}

/// The serialized view of a silence (the GET response shape).
#[derive(Debug, Clone, Serialize)]
pub struct SilenceView {
    pub id: String,
    pub matchers: Vec<MatcherSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantId>,
    pub origin: SilenceOrigin,
    pub state: SilenceState,
}

/// Persisted form of a dynamic (API) silence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SilenceSnap {
    pub id: String,
    pub matchers: Vec<MatcherSpec>,
    pub starts_at: Option<i64>,
    pub ends_at: Option<i64>,
    pub created_by: Option<String>,
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantId>,
}

/// Errors building a silence from a spec.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SilenceError {
    /// No matchers supplied.
    EmptyMatchers,
    /// A matcher failed to compile.
    Matcher(MatcherError),
    /// A time field failed to parse as RFC 3339.
    Time { field: &'static str, value: String },
    /// `ends_at` is not after `starts_at`.
    Window,
    /// An API silence has no `ends_at` while [`SilenceLimits::max_duration`]
    /// is set.
    Unbounded { max: Duration },
    /// An API silence ends later than [`SilenceLimits::max_duration`] from now.
    TooLong { max: Duration },
    /// An API silence has no `=` matcher with a non-empty value on `rule`,
    /// `match.<field>`, or `correlation.group_key.<field>` while
    /// [`SilenceLimits::allow_broad`] is off.
    TooBroad,
    /// An API silence has more than [`MAX_SILENCE_MATCHERS`] matchers.
    TooManyMatchers { max: usize },
    /// A field of an API silence is longer than `max` bytes.
    FieldTooLong { field: String, max: usize },
}

impl std::fmt::Display for SilenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SilenceError::EmptyMatchers => write!(f, "a silence requires at least one matcher"),
            SilenceError::Matcher(e) => write!(f, "{e}"),
            SilenceError::Time { field, value } => {
                write!(
                    f,
                    "invalid {field} '{value}': expected an RFC 3339 timestamp"
                )
            }
            SilenceError::Window => write!(f, "ends_at must be after starts_at"),
            SilenceError::Unbounded { max } => write!(
                f,
                "a silence created over the API needs ends_at (max_silence_duration is {})",
                humantime::format_duration(*max)
            ),
            SilenceError::TooLong { max } => write!(
                f,
                "ends_at is more than max_silence_duration ({}) from now",
                humantime::format_duration(*max)
            ),
            SilenceError::TooBroad => write!(
                f,
                "a silence created over the API needs at least one `=` matcher with a non-empty value on rule, match.<field>, or correlation.group_key.<field> (allow_broad_silences is off)"
            ),
            SilenceError::TooManyMatchers { max } => {
                write!(f, "a silence accepts at most {max} matchers")
            }
            SilenceError::FieldTooLong { field, max } => {
                write!(f, "{field} is longer than {max} bytes")
            }
        }
    }
}

impl std::error::Error for SilenceError {}

/// A compiled silence.
#[derive(Debug, Clone)]
pub struct Silence {
    id: String,
    matchers: MatcherSet,
    starts_at: Option<i64>,
    ends_at: Option<i64>,
    created_by: Option<String>,
    comment: Option<String>,
    origin: SilenceOrigin,
    tenant: Option<TenantId>,
}

impl Silence {
    /// Build and validate a silence from a spec.
    pub fn build(spec: SilenceSpec, origin: SilenceOrigin) -> Result<Self, SilenceError> {
        Self::build_with(spec, origin, &RegexLimits::DEFAULT)
    }

    fn build_with(
        spec: SilenceSpec,
        origin: SilenceOrigin,
        regex_limits: &RegexLimits,
    ) -> Result<Self, SilenceError> {
        if spec.matchers.is_empty() {
            return Err(SilenceError::EmptyMatchers);
        }
        let matchers = MatcherSet::compile_limited(&spec.matchers, regex_limits)
            .map_err(SilenceError::Matcher)?;
        let starts_at = parse_time(spec.starts_at.as_deref(), "starts_at")?;
        let ends_at = parse_time(spec.ends_at.as_deref(), "ends_at")?;
        if let (Some(s), Some(e)) = (starts_at, ends_at)
            && e <= s
        {
            return Err(SilenceError::Window);
        }
        Ok(Silence {
            id: spec.id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            matchers,
            starts_at,
            ends_at,
            created_by: spec.created_by,
            comment: spec.comment,
            origin,
            tenant: spec.tenant,
        })
    }

    /// Build an API-origin silence and enforce `limits` at unix time `now`.
    ///
    /// Sizes are checked before any regex is compiled, and each regex is
    /// compiled within [`SILENCE_REGEX_LIMITS`].
    pub fn build_api(
        spec: SilenceSpec,
        limits: &SilenceLimits,
        now: i64,
    ) -> Result<Self, SilenceError> {
        check_shape(
            spec.id.as_deref(),
            &spec.matchers,
            spec.created_by.as_deref(),
            spec.comment.as_deref(),
        )?;
        let matchers = spec.matchers.clone();
        let silence = Silence::build_with(spec, SilenceOrigin::Api, &SILENCE_REGEX_LIMITS)?;
        check_limits(&matchers, silence.ends_at, limits, now)?;
        Ok(silence)
    }

    /// The silence id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Memory this silence's regexes count against
    /// [`MAX_SILENCE_REGEX_MEMORY`]: their compiled size plus one search
    /// cache each.
    pub fn regex_memory(&self) -> usize {
        self.matchers.regex_bytes()
            + self.matchers.regex_count() * SILENCE_REGEX_LIMITS.cache_capacity
    }

    /// The lifecycle state at `now`.
    pub fn state(&self, now: i64) -> SilenceState {
        if self.starts_at.is_some_and(|s| now < s) {
            SilenceState::Pending
        } else if self.ends_at.is_some_and(|e| now >= e) {
            SilenceState::Expired
        } else {
            SilenceState::Active
        }
    }

    /// True when active, every matcher matches the result `resolved`
    /// belongs to, and the silence's tenant (when set) is the result's
    /// tenant.
    fn mutes<'s>(&'s self, resolved: &mut Resolved<'s, '_>, now: i64) -> bool {
        if let Some(tenant) = &self.tenant
            && resolved.result().header.tenant_id.as_ref() != Some(tenant)
        {
            return false;
        }
        self.state(now) == SilenceState::Active && self.matchers.matches_in(resolved)
    }

    /// Whether this silence is visible to a caller scoped to `tenant`.
    fn visible_to(&self, tenant: Option<&TenantId>) -> bool {
        match tenant {
            None => true,
            Some(tenant) => self.tenant.as_ref().is_none_or(|own| own == tenant),
        }
    }

    /// Persisted form (for API-origin silences).
    fn to_snap(&self) -> SilenceSnap {
        SilenceSnap {
            id: self.id.clone(),
            matchers: self.matchers.to_specs(),
            starts_at: self.starts_at,
            ends_at: self.ends_at,
            created_by: self.created_by.clone(),
            comment: self.comment.clone(),
            tenant: self.tenant.clone(),
        }
    }

    /// Rebuild an API-origin silence from its persisted form, applying the
    /// same size and regex limits as the API.
    fn from_snap(snap: SilenceSnap) -> Result<Self, SilenceError> {
        if snap.matchers.is_empty() {
            return Err(SilenceError::EmptyMatchers);
        }
        check_shape(
            Some(&snap.id),
            &snap.matchers,
            snap.created_by.as_deref(),
            snap.comment.as_deref(),
        )?;
        let matchers = MatcherSet::compile_limited(&snap.matchers, &SILENCE_REGEX_LIMITS)
            .map_err(SilenceError::Matcher)?;
        Ok(Silence {
            id: snap.id,
            matchers,
            starts_at: snap.starts_at,
            ends_at: snap.ends_at,
            created_by: snap.created_by,
            comment: snap.comment,
            origin: SilenceOrigin::Api,
            tenant: snap.tenant,
        })
    }

    fn view(&self, now: i64) -> SilenceView {
        SilenceView {
            id: self.id.clone(),
            matchers: self.matchers.to_specs(),
            starts_at: self.starts_at.map(unix_to_rfc3339),
            ends_at: self.ends_at.map(unix_to_rfc3339),
            created_by: self.created_by.clone(),
            comment: self.comment.clone(),
            tenant: self.tenant.clone(),
            origin: self.origin,
            state: self.state(now),
        }
    }
}

/// The runtime silence set, owned single-threaded by the sink task and shared
/// behind an `RwLock` so the silence API can mutate it.
#[derive(Debug, Default)]
pub struct SilenceStore {
    silences: Vec<Silence>,
    /// Positions in `silences` of the untenanted silences, which apply to
    /// every tenant, in order.
    untenanted: Vec<usize>,
    /// Positions in `silences` of each tenant's silences, in order.
    by_tenant: HashMap<TenantId, Vec<usize>>,
    /// The ids of the enrichers behind each `inject_field` path.
    enrichment_fields: Arc<HashMap<Vec<String>, Vec<String>>>,
}

/// Why [`SilenceStore::insert_api`] refused a silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilenceRejection {
    /// The dynamic-silence cap is reached.
    Full,
    /// The silence's tenant holds its quota of dynamic silences.
    TenantFull,
    /// A silence the new silence's tenant can see already has its id.
    DuplicateId,
    /// Adding the silence's regexes would take the API silences past
    /// [`MAX_SILENCE_REGEX_MEMORY`].
    RegexMemory,
    /// Adding the silence's regexes would take its tenant's API silences
    /// past [`MAX_SILENCE_REGEX_MEMORY_PER_TENANT`].
    TenantRegexMemory,
    /// Adding the silence's regexes would take the API silences of all
    /// tenants past [`MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS`].
    TenantsRegexMemory,
}

/// The outcome of [`SilenceStore::remove_scoped`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SilenceRemoval {
    /// The silence was removed; carries the tenant it belonged to.
    Removed(Option<TenantId>),
    /// No silence with the id is visible to the caller.
    NotFound,
    /// Several tenants have a silence with the id; the caller must name one.
    Ambiguous,
}

impl SilenceStore {
    /// Set the map from each `inject_field` path to the ids of the enrichers
    /// that write it. A matcher that reads the field of an enricher the
    /// result's `enrichment_status` lists then never matches the result.
    pub fn set_enrichment_fields(&mut self, fields: Arc<HashMap<Vec<String>, Vec<String>>>) {
        self.enrichment_fields = fields;
    }

    /// True when no silences are tracked.
    pub fn is_empty(&self) -> bool {
        self.silences.is_empty()
    }

    /// Add a silence (used by restore and tests). Prefer [`try_add`] on the API
    /// path so the dynamic-silence cap is enforced.
    ///
    /// [`try_add`]: SilenceStore::try_add
    pub fn add(&mut self, silence: Silence) {
        self.push(silence);
    }

    fn push(&mut self, silence: Silence) {
        let position = self.silences.len();
        match &silence.tenant {
            Some(tenant) => self
                .by_tenant
                .entry(tenant.clone())
                .or_default()
                .push(position),
            None => self.untenanted.push(position),
        }
        self.silences.push(silence);
    }

    /// Rebuild the tenant index after silences were removed.
    fn reindex(&mut self) {
        self.untenanted.clear();
        self.by_tenant.clear();
        for silence in std::mem::take(&mut self.silences) {
            self.push(silence);
        }
    }

    /// Count of dynamic (API-origin) silences currently tracked.
    pub fn dynamic_count(&self) -> usize {
        self.silences
            .iter()
            .filter(|s| s.origin == SilenceOrigin::Api)
            .count()
    }

    /// Add an API-origin silence unless the dynamic-silence cap is reached or
    /// its id is taken. Returns `false` (and does not add) in either case.
    pub fn try_add(&mut self, silence: Silence, max_dynamic: usize) -> bool {
        self.insert_api(silence, max_dynamic, None).is_ok()
    }

    /// Add an API-origin silence, refusing it when `max_dynamic` is reached,
    /// when its tenant already holds `max_per_tenant` dynamic silences, or
    /// when a silence its tenant can see already has its id. Ids only clash
    /// within one tenant (plus untenanted silences), so a refusal never
    /// reveals another tenant's ids.
    pub fn insert_api(
        &mut self,
        silence: Silence,
        max_dynamic: usize,
        max_per_tenant: Option<usize>,
    ) -> Result<(), SilenceRejection> {
        if self
            .silences
            .iter()
            .any(|s| s.id == silence.id && s.visible_to(silence.tenant.as_ref()))
        {
            return Err(SilenceRejection::DuplicateId);
        }
        if let (Some(max), Some(tenant)) = (max_per_tenant, silence.tenant.as_ref()) {
            let held = self
                .silences
                .iter()
                .filter(|s| s.origin == SilenceOrigin::Api && s.tenant.as_ref() == Some(tenant))
                .count();
            if held >= max {
                return Err(SilenceRejection::TenantFull);
            }
        }
        if self.dynamic_count() >= max_dynamic {
            return Err(SilenceRejection::Full);
        }
        let memory = silence.regex_memory();
        if let Some(tenant) = silence.tenant.as_ref()
            && self.tenant_regex_memory(tenant).saturating_add(memory)
                > MAX_SILENCE_REGEX_MEMORY_PER_TENANT
        {
            return Err(SilenceRejection::TenantRegexMemory);
        }
        if silence.tenant.is_some()
            && self.tenants_regex_memory().saturating_add(memory)
                > MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS
        {
            return Err(SilenceRejection::TenantsRegexMemory);
        }
        if self.api_regex_memory().saturating_add(memory) > MAX_SILENCE_REGEX_MEMORY {
            return Err(SilenceRejection::RegexMemory);
        }
        self.push(silence);
        Ok(())
    }

    /// Memory the regexes of `tenant`'s API silences count against
    /// [`MAX_SILENCE_REGEX_MEMORY_PER_TENANT`].
    pub fn tenant_regex_memory(&self, tenant: &TenantId) -> usize {
        self.by_tenant.get(tenant).map_or(0, |positions| {
            positions
                .iter()
                .map(|&i| &self.silences[i])
                .filter(|s| s.origin == SilenceOrigin::Api)
                .map(Silence::regex_memory)
                .sum()
        })
    }

    /// Memory the regexes of every tenant's API silences count against
    /// [`MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS`].
    pub fn tenants_regex_memory(&self) -> usize {
        self.by_tenant
            .keys()
            .map(|tenant| self.tenant_regex_memory(tenant))
            .sum()
    }

    /// Memory the regexes of the API silences count against
    /// [`MAX_SILENCE_REGEX_MEMORY`].
    pub fn api_regex_memory(&self) -> usize {
        self.silences
            .iter()
            .filter(|s| s.origin == SilenceOrigin::Api)
            .map(Silence::regex_memory)
            .sum()
    }

    /// Remove a silence by id. Returns whether one was removed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.silences.len();
        self.silences.retain(|s| s.id != id);
        let removed = self.silences.len() != before;
        if removed {
            self.reindex();
        }
        removed
    }

    /// Remove a silence by id for a caller scoped to `tenant`. A tenant removes
    /// only its own silence: it may read an untenanted silence but not remove
    /// it, since that would unmute every tenant. An unscoped caller removes
    /// the id only when it names one tenant's silence (or untenanted ones);
    /// when several tenants use the id, nothing is removed.
    pub fn remove_scoped(&mut self, id: &str, tenant: Option<&TenantId>) -> SilenceRemoval {
        if tenant.is_none() {
            let mut owners = self
                .silences
                .iter()
                .filter(|s| s.id == id)
                .map(|s| s.tenant.as_ref());
            if let Some(first) = owners.next()
                && owners.any(|other| other != first)
            {
                return SilenceRemoval::Ambiguous;
            }
        }
        let removable = |s: &Silence| {
            s.id == id
                && match tenant {
                    None => true,
                    Some(tenant) => s.tenant.as_ref() == Some(tenant),
                }
        };
        let Some(owner) = self.silences.iter().find(|s| removable(s)) else {
            return SilenceRemoval::NotFound;
        };
        let owner = owner.tenant.clone();
        self.silences.retain(|s| !removable(s));
        self.reindex();
        SilenceRemoval::Removed(owner)
    }

    /// Replace all `static`-origin silences with `statics`, keeping `api` ones.
    /// Used on config load and hot-reload.
    pub fn set_static(&mut self, statics: Vec<Silence>) {
        self.silences.retain(|s| s.origin != SilenceOrigin::Static);
        self.silences.extend(statics);
        self.reindex();
    }

    /// Drop expired silences.
    pub fn gc(&mut self, now: i64) {
        let before = self.silences.len();
        self.silences
            .retain(|s| s.state(now) != SilenceState::Expired);
        if self.silences.len() != before {
            self.reindex();
        }
    }

    /// The id of the first active silence muting the result, if any. Only
    /// the result's tenant's silences and the untenanted ones are checked,
    /// and each selector is resolved once for all of them. A matcher that
    /// reads the field of an enricher the result's `enrichment_status` lists
    /// does not match (see [`Self::set_enrichment_fields`]).
    pub fn active_match(&self, result: &EvaluationResult, now: i64) -> Option<&str> {
        self.active_match_counted(result, now, &crate::NoopMetrics)
    }

    /// [`Self::active_match`], counting the result in `metrics` under the
    /// `silence` stage when a matcher read a field that was not computed.
    pub(crate) fn active_match_counted(
        &self,
        result: &EvaluationResult,
        now: i64,
        metrics: &dyn crate::MetricsHook,
    ) -> Option<&str> {
        let mut resolved = Resolved::checked(result, &self.enrichment_fields);
        let id = self.active_match_in(&mut resolved, now);
        if resolved.read_unenriched() {
            metrics.on_alert_identity_incomplete("silence");
        }
        id
    }

    fn active_match_in<'s>(&'s self, resolved: &mut Resolved<'s, '_>, now: i64) -> Option<&'s str> {
        let untenanted = self.untenanted.as_slice();
        let tenant = resolved
            .result()
            .header
            .tenant_id
            .as_ref()
            .and_then(|tenant| self.by_tenant.get(tenant))
            .map_or(&[][..], Vec::as_slice);
        let (mut u, mut t) = (0, 0);
        while u < untenanted.len() || t < tenant.len() {
            let position =
                if t == tenant.len() || (u < untenanted.len() && untenanted[u] < tenant[t]) {
                    u += 1;
                    untenanted[u - 1]
                } else {
                    t += 1;
                    tenant[t - 1]
                };
            let silence = &self.silences[position];
            if silence.mutes(resolved, now) {
                return Some(silence.id.as_str());
            }
        }
        None
    }

    /// Count of currently-active silences.
    pub fn active_count(&self, now: i64) -> usize {
        self.silences
            .iter()
            .filter(|s| s.state(now) == SilenceState::Active)
            .count()
    }

    /// A snapshot of every silence for the API.
    pub fn snapshot(&self, now: i64) -> Vec<SilenceView> {
        self.silences.iter().map(|s| s.view(now)).collect()
    }

    /// A snapshot of the silences visible to `tenant`: those bound to it plus
    /// the untenanted ones that apply to every tenant.
    pub fn snapshot_scoped(&self, now: i64, tenant: Option<&TenantId>) -> Vec<SilenceView> {
        self.silences
            .iter()
            .filter(|s| s.visible_to(tenant))
            .map(|s| s.view(now))
            .collect()
    }

    /// Persisted form of the dynamic (API) silences only; static ones come from
    /// config and are re-seeded on boot.
    pub(crate) fn api_snapshot(&self) -> Vec<SilenceSnap> {
        self.silences
            .iter()
            .filter(|s| s.origin == SilenceOrigin::Api)
            .map(|s| s.to_snap())
            .collect()
    }

    /// Ids of unexpired API silences that `limits` would refuse at `now`, such
    /// as ones created before the limits applied.
    pub(crate) fn api_over_limits(&self, limits: &SilenceLimits, now: i64) -> Vec<String> {
        self.silences
            .iter()
            .filter(|s| s.origin == SilenceOrigin::Api && s.state(now) != SilenceState::Expired)
            .filter(|s| check_limits(&s.matchers.to_specs(), s.ends_at, limits, now).is_err())
            .map(|s| s.id.clone())
            .collect()
    }

    /// Restore API silences from persisted form, skipping any already expired
    /// at `now`, any over the API's size and regex limits, and any the
    /// dynamic-silence cap, the tenant quota, or the regex memory budgets
    /// would refuse. Returns how many were skipped for a reason other than
    /// expiry.
    pub(crate) fn restore_api(
        &mut self,
        snaps: Vec<SilenceSnap>,
        now: i64,
        max_dynamic: usize,
        max_per_tenant: Option<usize>,
    ) -> usize {
        let mut skipped = 0;
        for snap in snaps {
            let id = shorten(&snap.id).to_string();
            let silence = match Silence::from_snap(snap) {
                Ok(silence) => silence,
                Err(e) => {
                    tracing::warn!(id = %id, error = %e, "Dropping unrestorable silence");
                    skipped += 1;
                    continue;
                }
            };
            if silence.state(now) == SilenceState::Expired {
                continue;
            }
            if let Err(rejection) = self.insert_api(silence, max_dynamic, max_per_tenant) {
                tracing::warn!(id = %id, reason = ?rejection, "Dropping restored silence over a limit");
                skipped += 1;
            }
        }
        skipped
    }
}

/// `id` cut to [`MAX_SILENCE_NAME_BYTES`] for logging.
fn shorten(id: &str) -> &str {
    if id.len() <= MAX_SILENCE_NAME_BYTES {
        return id;
    }
    let mut end = MAX_SILENCE_NAME_BYTES;
    while !id.is_char_boundary(end) {
        end -= 1;
    }
    &id[..end]
}

/// Parse an optional RFC 3339 timestamp into unix seconds.
fn parse_time(raw: Option<&str>, field: &'static str) -> Result<Option<i64>, SilenceError> {
    match raw {
        None => Ok(None),
        Some(s) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|dt| Some(dt.timestamp()))
            .map_err(|_| SilenceError::Time {
                field,
                value: s.to_string(),
            }),
    }
}

/// Format unix seconds as an RFC 3339 timestamp (UTC).
fn unix_to_rfc3339(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .unwrap_or_default()
        .to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::{DetectionBody, EvaluationResult, FieldMatch, ResultBody, RuleHeader};
    use rsigma_parser::Level;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn detection(ip: &str) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "t".to_string(),
                rule_id: Some("rule-1".to_string()),
                tenant_id: None,
                level: Some(Level::High),
                tags: vec![],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec![],
                matched_fields: vec![FieldMatch::new("SourceIp", serde_json::json!(ip))],
                event: None,
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    fn spec(ip: &str) -> SilenceSpec {
        SilenceSpec {
            matchers: vec![MatcherSpec {
                selector: "match.SourceIp".to_string(),
                op: MatchOp::Eq,
                value: ip.to_string(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn unbounded_silence_is_active_and_mutes() {
        let mut store = SilenceStore::default();
        store.add(Silence::build(spec("10.0.0.1"), SilenceOrigin::Api).unwrap());
        assert!(store.active_match(&detection("10.0.0.1"), 100).is_some());
        assert!(store.active_match(&detection("10.0.0.2"), 100).is_none());
        assert_eq!(store.active_count(100), 1);
    }

    #[test]
    fn time_window_pending_active_expired() {
        let s = Silence::build(
            SilenceSpec {
                starts_at: Some("2026-01-01T00:00:00Z".to_string()),
                ends_at: Some("2026-01-02T00:00:00Z".to_string()),
                ..spec("10.0.0.1")
            },
            SilenceOrigin::Api,
        )
        .unwrap();
        let before = 1_767_139_200; // 2025-12-31
        let during = 1_767_283_200; // 2026-01-01T12:00
        let after = 1_767_312_000; // 2026-01-02T...
        assert_eq!(s.state(before), SilenceState::Pending);
        assert_eq!(s.state(during), SilenceState::Active);
        assert_eq!(s.state(after), SilenceState::Expired);
    }

    #[test]
    fn gc_drops_expired() {
        let mut store = SilenceStore::default();
        store.add(
            Silence::build(
                SilenceSpec {
                    ends_at: Some("2026-01-01T00:00:00Z".to_string()),
                    ..spec("10.0.0.1")
                },
                SilenceOrigin::Api,
            )
            .unwrap(),
        );
        store.gc(1_700_000_000); // before end: kept
        assert!(!store.is_empty());
        store.gc(1_800_000_000); // after end: dropped
        assert!(store.is_empty());
    }

    #[test]
    fn set_static_replaces_static_keeps_api() {
        let mut store = SilenceStore::default();
        store.add(Silence::build(spec("10.0.0.9"), SilenceOrigin::Api).unwrap());
        store.set_static(vec![
            Silence::build(spec("10.0.0.1"), SilenceOrigin::Static).unwrap(),
        ]);
        assert_eq!(store.snapshot(0).len(), 2);
        // Reseed with a different static set: the API one survives.
        store.set_static(vec![
            Silence::build(spec("10.0.0.2"), SilenceOrigin::Static).unwrap(),
        ]);
        let ips: Vec<String> = store
            .snapshot(0)
            .into_iter()
            .flat_map(|v| v.matchers.into_iter().map(|m| m.value))
            .collect();
        assert!(ips.contains(&"10.0.0.9".to_string()), "api silence kept");
        assert!(ips.contains(&"10.0.0.2".to_string()), "new static seeded");
        assert!(
            !ips.contains(&"10.0.0.1".to_string()),
            "old static replaced"
        );
    }

    #[test]
    fn remove_by_id() {
        let mut store = SilenceStore::default();
        let s = Silence::build(spec("10.0.0.1"), SilenceOrigin::Api).unwrap();
        let id = s.id().to_string();
        store.add(s);
        assert!(store.remove(&id));
        assert!(!store.remove(&id));
        assert!(store.is_empty());
    }

    #[test]
    fn empty_matchers_rejected() {
        let err = Silence::build(SilenceSpec::default(), SilenceOrigin::Api).unwrap_err();
        assert!(matches!(err, SilenceError::EmptyMatchers));
    }

    const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

    fn bounded(spec: SilenceSpec, ends_at: &str) -> SilenceSpec {
        SilenceSpec {
            ends_at: Some(ends_at.to_string()),
            ..spec
        }
    }

    fn matcher(selector: &str, op: MatchOp, value: &str) -> MatcherSpec {
        MatcherSpec {
            selector: selector.to_string(),
            op,
            value: value.to_string(),
        }
    }

    #[test]
    fn api_silence_without_ends_at_is_unbounded() {
        let err = Silence::build_api(spec("10.0.0.1"), &SilenceLimits::default(), NOW).unwrap_err();
        assert!(matches!(err, SilenceError::Unbounded { .. }), "{err}");
        assert!(err.to_string().contains("needs ends_at"));
    }

    #[test]
    fn api_silence_past_max_duration_is_too_long() {
        let limits = SilenceLimits::default();
        let far = bounded(spec("10.0.0.1"), "9999-12-31T23:59:59Z");
        let err = Silence::build_api(far, &limits, NOW).unwrap_err();
        assert!(matches!(err, SilenceError::TooLong { .. }), "{err}");

        // Exactly 720h from now is allowed; one second later is not.
        let edge = bounded(spec("10.0.0.1"), "2026-01-31T00:00:00Z");
        assert!(Silence::build_api(edge, &limits, NOW).is_ok());
        let over = bounded(spec("10.0.0.1"), "2026-01-31T00:00:01Z");
        assert!(Silence::build_api(over, &limits, NOW).is_err());
    }

    #[test]
    fn sub_second_max_duration_rounds_up_to_a_second() {
        let limits = SilenceLimits {
            max_duration: Some(Duration::from_millis(500)),
            allow_broad: false,
        };
        let next_second = bounded(spec("10.0.0.1"), "2026-01-01T00:00:01Z");
        assert!(Silence::build_api(next_second, &limits, NOW).is_ok());
        let two_seconds = bounded(spec("10.0.0.1"), "2026-01-01T00:00:02Z");
        assert!(Silence::build_api(two_seconds, &limits, NOW).is_err());
    }

    #[test]
    fn api_silence_without_a_scoped_eq_matcher_is_too_broad() {
        let limits = SilenceLimits::default();
        for matchers in [
            vec![matcher("rule", MatchOp::ReMatch, ".*")],
            vec![matcher("rule", MatchOp::Ne, "x")],
            vec![matcher("rule", MatchOp::ReNotMatch, "x")],
            vec![matcher("match.SourceIp", MatchOp::Eq, "")],
            vec![matcher("level", MatchOp::Eq, "critical")],
            vec![matcher("event.Channel", MatchOp::Eq, "Security")],
            vec![matcher("enrichment.team", MatchOp::Eq, "soc")],
        ] {
            let spec = SilenceSpec {
                matchers,
                ends_at: Some("2026-01-01T01:00:00Z".to_string()),
                ..Default::default()
            };
            let err = Silence::build_api(spec, &limits, NOW).unwrap_err();
            assert!(matches!(err, SilenceError::TooBroad), "{err}");
        }

        // One scoped `=` matcher is enough, even next to a regex.
        let spec = SilenceSpec {
            matchers: vec![
                matcher("rule", MatchOp::ReMatch, ".*"),
                matcher("match.SourceIp", MatchOp::Eq, "10.0.0.1"),
            ],
            ends_at: Some("2026-01-01T01:00:00Z".to_string()),
            ..Default::default()
        };
        assert!(Silence::build_api(spec, &limits, NOW).is_ok());

        for selector in ["rule", "correlation.group_key.SourceIp"] {
            let spec = SilenceSpec {
                matchers: vec![matcher(selector, MatchOp::Eq, "x")],
                ends_at: Some("2026-01-01T01:00:00Z".to_string()),
                ..Default::default()
            };
            assert!(Silence::build_api(spec, &limits, NOW).is_ok(), "{selector}");
        }
    }

    #[test]
    fn api_limits_can_be_lifted() {
        let open = SilenceLimits {
            max_duration: None,
            allow_broad: true,
        };
        let spec = SilenceSpec {
            matchers: vec![matcher("rule", MatchOp::ReMatch, ".*")],
            ..Default::default()
        };
        assert!(Silence::build_api(spec, &open, NOW).is_ok());
    }

    #[test]
    fn over_limit_api_silences_are_listed() {
        let mut store = SilenceStore::default();
        let broad = SilenceSpec {
            id: Some("broad".into()),
            matchers: vec![matcher("rule", MatchOp::ReMatch, ".*")],
            ..Default::default()
        };
        store.add(Silence::build(broad, SilenceOrigin::Api).unwrap());
        let scoped = bounded(spec("10.0.0.1"), "2026-01-01T01:00:00Z");
        let scoped = SilenceSpec {
            id: Some("scoped".into()),
            ..scoped
        };
        store.add(Silence::build(scoped, SilenceOrigin::Api).unwrap());
        let static_broad = SilenceSpec {
            id: Some("static".into()),
            matchers: vec![matcher("rule", MatchOp::ReMatch, ".*")],
            ..Default::default()
        };
        store.set_static(vec![
            Silence::build(static_broad, SilenceOrigin::Static).unwrap(),
        ]);

        assert_eq!(
            store.api_over_limits(&SilenceLimits::default(), NOW),
            ["broad"]
        );
        let open = SilenceLimits {
            max_duration: None,
            allow_broad: true,
        };
        assert!(store.api_over_limits(&open, NOW).is_empty());
    }

    fn scoped(extra: Vec<MatcherSpec>) -> SilenceSpec {
        let mut matchers = vec![matcher("rule", MatchOp::Eq, "r")];
        matchers.extend(extra);
        SilenceSpec {
            matchers,
            ends_at: Some("2026-01-01T01:00:00Z".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn api_silence_sizes_are_checked_before_compiling() {
        let limits = SilenceLimits::default();
        let many = scoped(vec![
            matcher("rule", MatchOp::ReMatch, "(");
            MAX_SILENCE_MATCHERS
        ]);
        let err = Silence::build_api(many, &limits, NOW).unwrap_err();
        assert!(matches!(err, SilenceError::TooManyMatchers { .. }), "{err}");

        let long_value = scoped(vec![matcher(
            "match.User",
            MatchOp::Eq,
            &"x".repeat(MAX_SILENCE_VALUE_BYTES + 1),
        )]);
        let err = Silence::build_api(long_value, &limits, NOW).unwrap_err();
        assert_eq!(
            err.to_string(),
            "matchers[1].value is longer than 1024 bytes"
        );

        let long_selector = scoped(vec![matcher(
            &format!("match.{}", "x".repeat(MAX_SILENCE_SELECTOR_BYTES)),
            MatchOp::Eq,
            "v",
        )]);
        let err = Silence::build_api(long_selector, &limits, NOW).unwrap_err();
        assert!(err.to_string().starts_with("matchers[1].selector"), "{err}");

        for spec in [
            SilenceSpec {
                id: Some("i".repeat(MAX_SILENCE_NAME_BYTES + 1)),
                ..scoped(vec![])
            },
            SilenceSpec {
                created_by: Some("c".repeat(MAX_SILENCE_NAME_BYTES + 1)),
                ..scoped(vec![])
            },
            SilenceSpec {
                comment: Some("c".repeat(MAX_SILENCE_COMMENT_BYTES + 1)),
                ..scoped(vec![])
            },
        ] {
            let err = Silence::build_api(spec, &limits, NOW).unwrap_err();
            assert!(matches!(err, SilenceError::FieldTooLong { .. }), "{err}");
        }

        let at_limits = SilenceSpec {
            id: Some("i".repeat(MAX_SILENCE_NAME_BYTES)),
            comment: Some("c".repeat(MAX_SILENCE_COMMENT_BYTES)),
            ..scoped(vec![
                matcher("match.User", MatchOp::Eq, "v");
                MAX_SILENCE_MATCHERS - 1
            ])
        };
        assert!(Silence::build_api(at_limits, &limits, NOW).is_ok());
    }

    #[test]
    fn an_api_regex_over_the_size_limit_is_refused() {
        let spec = scoped(vec![matcher("match.User", MatchOp::ReMatch, "a{5000}")]);
        let err = Silence::build_api(spec.clone(), &SilenceLimits::default(), NOW).unwrap_err();
        assert!(err.to_string().contains("size limit"), "{err}");
        // A static silence keeps the default regex limits.
        assert!(Silence::build(spec, SilenceOrigin::Static).is_ok());
    }

    #[test]
    fn api_silence_regexes_share_one_memory_budget() {
        let mut store = SilenceStore::default();
        let regex = |i: usize| {
            Silence::build_api(
                scoped(vec![matcher(
                    "match.User",
                    MatchOp::ReMatch,
                    &format!("u{i}-.*"),
                )]),
                &SilenceLimits::default(),
                NOW,
            )
            .unwrap()
        };
        let per_silence = regex(0).regex_memory();
        assert!(per_silence > SILENCE_REGEX_LIMITS.cache_capacity);
        let mut inserted = 0;
        let refused = loop {
            match store.insert_api(regex(inserted), usize::MAX, None) {
                Ok(()) => inserted += 1,
                Err(rejection) => break rejection,
            }
        };
        assert_eq!(refused, SilenceRejection::RegexMemory);
        assert!(
            inserted >= MAX_SILENCE_REGEX_MEMORY / per_silence / 2,
            "{inserted}"
        );
        assert!(store.api_regex_memory() <= MAX_SILENCE_REGEX_MEMORY);
        // A silence without a regex still fits.
        let plain = Silence::build_api(scoped(vec![]), &SilenceLimits::default(), NOW).unwrap();
        assert_eq!(plain.regex_memory(), 0);
        store.insert_api(plain, usize::MAX, None).unwrap();
    }

    #[test]
    fn static_silences_are_not_limited() {
        let spec = SilenceSpec {
            matchers: vec![matcher("rule", MatchOp::ReMatch, ".*")],
            ..Default::default()
        };
        assert!(Silence::build(spec, SilenceOrigin::Static).is_ok());
    }

    #[test]
    fn try_add_enforces_dynamic_cap() {
        let mut store = SilenceStore::default();
        // A static silence does not count against the dynamic cap.
        store.add(Silence::build(spec("10.0.0.0"), SilenceOrigin::Static).unwrap());
        assert!(store.try_add(
            Silence::build(spec("10.0.0.1"), SilenceOrigin::Api).unwrap(),
            2
        ));
        assert!(store.try_add(
            Silence::build(spec("10.0.0.2"), SilenceOrigin::Api).unwrap(),
            2
        ));
        // Third dynamic silence is rejected at the cap of 2.
        assert!(!store.try_add(
            Silence::build(spec("10.0.0.3"), SilenceOrigin::Api).unwrap(),
            2
        ));
        assert_eq!(store.dynamic_count(), 2);
    }

    fn tenant_detection(ip: &str, tenant: &str) -> EvaluationResult {
        let mut r = detection(ip);
        r.header.tenant_id = Some(TenantId::new(tenant).unwrap());
        r
    }

    #[test]
    fn a_tenant_silence_mutes_only_its_tenant() {
        let a = TenantId::new("a").unwrap();
        let mut bound = spec("10.0.0.1");
        bound.tenant = Some(a);
        let mut store = SilenceStore::default();
        store.add(Silence::build(bound, SilenceOrigin::Api).unwrap());

        assert!(
            store
                .active_match(&tenant_detection("10.0.0.1", "a"), 100)
                .is_some()
        );
        assert!(
            store
                .active_match(&tenant_detection("10.0.0.1", "b"), 100)
                .is_none()
        );
    }

    #[test]
    fn an_untenanted_silence_mutes_every_tenant() {
        let mut store = SilenceStore::default();
        store.add(Silence::build(spec("10.0.0.1"), SilenceOrigin::Static).unwrap());
        assert!(
            store
                .active_match(&tenant_detection("10.0.0.1", "a"), 100)
                .is_some()
        );
        assert!(
            store
                .active_match(&tenant_detection("10.0.0.1", "b"), 100)
                .is_some()
        );
    }

    #[test]
    fn silence_ids_clash_only_within_what_a_tenant_can_see() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let api = |id: &str, tenant: Option<&TenantId>| {
            let mut spec = spec("10.0.0.1");
            spec.id = Some(id.to_string());
            spec.tenant = tenant.cloned();
            Silence::build(spec, SilenceOrigin::Api).unwrap()
        };
        let mut store = SilenceStore::default();
        store.insert_api(api("maint", Some(&a)), 10, None).unwrap();
        assert_eq!(
            store.insert_api(api("maint", Some(&a)), 10, None),
            Err(SilenceRejection::DuplicateId)
        );
        store.insert_api(api("maint", Some(&b)), 10, None).unwrap();
        store.insert_api(api("global", None), 10, None).unwrap();
        assert_eq!(
            store.insert_api(api("global", Some(&a)), 10, None),
            Err(SilenceRejection::DuplicateId),
            "an untenanted silence is visible to every tenant"
        );

        assert_eq!(
            store.remove_scoped("maint", None),
            SilenceRemoval::Ambiguous,
            "an unscoped delete never removes several tenants' silences"
        );
        assert_eq!(store.snapshot_scoped(0, None).len(), 3);
        assert_eq!(
            store.remove_scoped("maint", Some(&b)),
            SilenceRemoval::Removed(Some(b.clone()))
        );
        assert_eq!(
            store.remove_scoped("maint", None),
            SilenceRemoval::Removed(Some(a.clone())),
            "an unscoped delete reports whose silence it removed"
        );
        assert_eq!(store.snapshot_scoped(0, None).len(), 1);
    }

    #[test]
    fn a_tenant_at_its_silence_quota_leaves_room_for_others() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let api = |tenant: &TenantId| {
            let mut spec = spec("10.0.0.1");
            spec.tenant = Some(tenant.clone());
            Silence::build(spec, SilenceOrigin::Api).unwrap()
        };
        let mut store = SilenceStore::default();
        for _ in 0..2 {
            store.insert_api(api(&a), 10, Some(2)).unwrap();
        }
        assert_eq!(
            store.insert_api(api(&a), 10, Some(2)),
            Err(SilenceRejection::TenantFull)
        );
        store.insert_api(api(&b), 10, Some(2)).unwrap();
    }

    #[test]
    fn listing_and_removal_respect_the_tenant_scope() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let mut store = SilenceStore::default();
        let mut bound = spec("10.0.0.1");
        bound.id = Some("a-silence".to_string());
        bound.tenant = Some(a.clone());
        store.add(Silence::build(bound, SilenceOrigin::Api).unwrap());
        store.add(Silence::build(spec("10.0.0.2"), SilenceOrigin::Static).unwrap());

        assert_eq!(store.snapshot_scoped(0, Some(&a)).len(), 2);
        assert_eq!(store.snapshot_scoped(0, Some(&b)).len(), 1);
        assert_eq!(store.snapshot_scoped(0, None).len(), 2);

        assert_eq!(
            store.remove_scoped("a-silence", Some(&b)),
            SilenceRemoval::NotFound
        );
        assert_eq!(
            store.remove_scoped("a-silence", Some(&a)),
            SilenceRemoval::Removed(Some(a.clone()))
        );

        // A tenant sees the untenanted static silence but may not remove it.
        let global = store.snapshot_scoped(0, None)[0].id.clone();
        assert_eq!(
            store.remove_scoped(&global, Some(&a)),
            SilenceRemoval::NotFound
        );
        assert_eq!(store.snapshot_scoped(0, None).len(), 1);
        assert_eq!(
            store.remove_scoped(&global, None),
            SilenceRemoval::Removed(None)
        );
    }

    fn big_detection(big: &str, tenant: Option<&str>) -> EvaluationResult {
        let mut r = detection("10.0.0.1");
        r.header.tenant_id = tenant.map(|t| TenantId::new(t).unwrap());
        if let ResultBody::Detection(body) = &mut r.body {
            body.matched_fields
                .push(FieldMatch::new("Big", serde_json::json!(big)));
        }
        r
    }

    fn regex_silence(tenant: Option<&TenantId>, i: usize) -> Silence {
        let mut spec = scoped(vec![matcher(
            "match.User",
            MatchOp::ReMatch,
            &format!("u{i}-.*"),
        )]);
        spec.tenant = tenant.cloned();
        Silence::build_api(spec, &SilenceLimits::default(), NOW).unwrap()
    }

    #[test]
    fn max_silences_large_field_bounded_time() {
        let mut store = SilenceStore::default();
        for i in 0..crate::alert_pipeline::DEFAULT_MAX_DYNAMIC_SILENCES {
            let mut matchers = vec![matcher("rule", MatchOp::Eq, "rule-1")];
            if i % 100 == 0 {
                matchers.push(matcher("match.Big", MatchOp::ReMatch, "x+"));
                matchers.push(matcher("match.Big", MatchOp::ReNotMatch, "y"));
            }
            while matchers.len() < MAX_SILENCE_MATCHERS - 1 {
                let j = matchers.len();
                matchers.push(matcher("match.Big", MatchOp::Ne, &format!("v{i}-{j}")));
            }
            matchers.push(matcher("match.SourceIp", MatchOp::Ne, "10.0.0.1"));
            let spec = SilenceSpec {
                matchers,
                ends_at: Some("2026-01-01T01:00:00Z".to_string()),
                ..Default::default()
            };
            let silence = Silence::build_api(spec, &SilenceLimits::default(), NOW).unwrap();
            store.insert_api(silence, usize::MAX, None).unwrap();
        }

        let result = big_detection(&"x".repeat(1 << 20), None);
        let mut resolved = Resolved::new(&result);
        assert!(store.active_match_in(&mut resolved, NOW).is_none());
        assert_eq!(
            resolved.resolutions, 3,
            "each distinct selector resolves once for every silence"
        );
        assert_eq!(
            resolved.regex_searches, 0,
            "no regex runs against a value over the subject limit"
        );
    }

    #[test]
    fn long_value_never_muted() {
        let api = |op: MatchOp, regex: &str| {
            let spec = SilenceSpec {
                matchers: vec![
                    matcher("rule", MatchOp::Eq, "rule-1"),
                    matcher("match.Big", op, regex),
                ],
                ends_at: Some("2026-01-01T01:00:00Z".to_string()),
                ..Default::default()
            };
            Silence::build_api(spec, &SilenceLimits::default(), NOW).unwrap()
        };
        let at_limit = "x".repeat(MAX_SILENCE_REGEX_SUBJECT_BYTES);
        let over = "x".repeat(MAX_SILENCE_REGEX_SUBJECT_BYTES + 1);
        for (op, regex) in [(MatchOp::ReMatch, "x*"), (MatchOp::ReNotMatch, "y")] {
            let mut store = SilenceStore::default();
            store.add(api(op, regex));
            assert!(
                store
                    .active_match(&big_detection(&at_limit, None), NOW)
                    .is_some(),
                "{op:?} mutes a value at the limit"
            );
            assert!(
                store
                    .active_match(&big_detection(&over, None), NOW)
                    .is_none(),
                "{op:?} never mutes a value over the limit"
            );
        }

        let mut store = SilenceStore::default();
        store.add(
            Silence::build(
                SilenceSpec {
                    matchers: vec![matcher("match.Big", MatchOp::ReMatch, "x*")],
                    ..Default::default()
                },
                SilenceOrigin::Static,
            )
            .unwrap(),
        );
        assert!(
            store
                .active_match(&big_detection(&over, None), NOW)
                .is_some(),
            "a static silence matches values of any length"
        );
    }

    #[test]
    fn other_tenants_silences_are_not_evaluated() {
        let a = TenantId::new("a").unwrap();
        let mut store = SilenceStore::default();
        for i in 0..100 {
            let mut spec = scoped(vec![matcher("match.User", MatchOp::Eq, &format!("u{i}"))]);
            spec.tenant = Some(a.clone());
            store.add(Silence::build_api(spec, &SilenceLimits::default(), NOW).unwrap());
        }
        store.add(Silence::build(spec("10.0.0.9"), SilenceOrigin::Static).unwrap());

        let result = big_detection("x", Some("b"));
        let mut resolved = Resolved::new(&result);
        assert!(store.active_match_in(&mut resolved, NOW).is_none());
        assert_eq!(resolved.resolutions, 1, "only the untenanted silence runs");

        let result = big_detection("x", Some("a"));
        let mut resolved = Resolved::new(&result);
        assert!(store.active_match_in(&mut resolved, NOW).is_none());
        assert_eq!(resolved.resolutions, 2);
    }

    #[test]
    fn the_first_silence_in_insertion_order_is_reported() {
        let a = TenantId::new("a").unwrap();
        let mut store = SilenceStore::default();
        for (id, tenant) in [
            ("t1", Some(&a)),
            ("g1", None),
            ("t2", Some(&a)),
            ("g2", None),
        ] {
            let mut spec = spec("10.0.0.1");
            spec.id = Some(id.to_string());
            spec.tenant = tenant.cloned();
            store.add(Silence::build(spec, SilenceOrigin::Api).unwrap());
        }
        assert_eq!(
            store.active_match(&tenant_detection("10.0.0.1", "a"), NOW),
            Some("t1")
        );
        assert_eq!(
            store.active_match(&tenant_detection("10.0.0.1", "b"), NOW),
            Some("g1")
        );
        assert!(store.remove("t1"));
        assert_eq!(
            store.active_match(&tenant_detection("10.0.0.1", "a"), NOW),
            Some("g1")
        );
        assert_eq!(
            store.remove_scoped("g1", None),
            SilenceRemoval::Removed(None)
        );
        assert_eq!(
            store.active_match(&tenant_detection("10.0.0.1", "a"), NOW),
            Some("t2")
        );
    }

    #[test]
    fn tenant_a_cannot_starve_tenant_b_regex_budget() {
        let a = TenantId::new("a").unwrap();
        let b = TenantId::new("b").unwrap();
        let mut store = SilenceStore::default();
        let mut inserted = 0;
        let refused = loop {
            match store.insert_api(regex_silence(Some(&a), inserted), usize::MAX, None) {
                Ok(()) => inserted += 1,
                Err(rejection) => break rejection,
            }
        };
        assert_eq!(refused, SilenceRejection::TenantRegexMemory);
        assert!(inserted > 0);
        assert!(store.tenant_regex_memory(&a) <= MAX_SILENCE_REGEX_MEMORY_PER_TENANT);
        store
            .insert_api(regex_silence(Some(&b), 0), usize::MAX, None)
            .unwrap();
        assert_eq!(
            store.tenant_regex_memory(&b),
            regex_silence(None, 0).regex_memory()
        );
    }

    #[test]
    fn admin_regex_silence_not_blocked_by_tenant() {
        let a = TenantId::new("a").unwrap();
        let mut store = SilenceStore::default();
        let mut i = 0;
        while store
            .insert_api(regex_silence(Some(&a), i), usize::MAX, None)
            .is_ok()
        {
            i += 1;
        }
        store
            .insert_api(regex_silence(None, i), usize::MAX, None)
            .unwrap();

        let mut restored = SilenceStore::default();
        let skipped = restored.restore_api(store.api_snapshot(), NOW, usize::MAX, None);
        assert_eq!(skipped, 0, "a snapshot within the caps restores whole");
        let mut over = store.api_snapshot();
        over.push(regex_silence(Some(&a), i + 1).to_snap());
        let mut restored = SilenceStore::default();
        assert_eq!(
            restored.restore_api(over, NOW, usize::MAX, None),
            1,
            "restore applies the tenant cap"
        );
    }

    #[test]
    fn tenants_at_their_caps_cannot_block_an_operator_regex_silence() {
        let mut store = SilenceStore::default();
        let mut i = 0;
        let mut refusal = None;
        'tenants: for t in 0.. {
            let tenant = TenantId::new(&format!("tenant-{t}")).unwrap();
            loop {
                match store.insert_api(regex_silence(Some(&tenant), i), usize::MAX, None) {
                    Ok(()) => i += 1,
                    Err(SilenceRejection::TenantRegexMemory) => break,
                    Err(other) => {
                        refusal = Some(other);
                        break 'tenants;
                    }
                }
            }
        }
        assert_eq!(refusal, Some(SilenceRejection::TenantsRegexMemory));
        assert!(store.tenants_regex_memory() <= MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS);

        let mut operator = 0;
        while store
            .insert_api(regex_silence(None, i + operator), usize::MAX, None)
            .is_ok()
        {
            operator += 1;
        }
        let operator_memory = store.api_regex_memory() - store.tenants_regex_memory();
        let refused = regex_silence(None, i + operator).regex_memory();
        assert!(
            operator_memory + refused > SILENCE_REGEX_MEMORY_OPERATOR_RESERVE,
            "operator silences get at least the reserve: {operator} fit in {operator_memory} bytes"
        );
        assert!(store.api_regex_memory() <= MAX_SILENCE_REGEX_MEMORY);

        let mut restored = SilenceStore::default();
        let mut snaps = store.api_snapshot();
        let tenant_snaps = snaps.len() - operator;
        snaps.rotate_left(tenant_snaps);
        let extra = TenantId::new("late").unwrap();
        snaps.push(regex_silence(Some(&extra), i + operator).to_snap());
        let skipped = restored.restore_api(snaps, NOW, usize::MAX, None);
        assert_eq!(
            skipped, 1,
            "restore refuses the tenant silence past the tenant total"
        );
        assert!(restored.tenants_regex_memory() <= MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS);
        assert_eq!(restored.api_regex_memory(), store.api_regex_memory());
    }
}
