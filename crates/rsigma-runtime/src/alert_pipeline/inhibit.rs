//! Inhibition, modeled on Alertmanager `inhibit_rules`.
//!
//! Each rule is `{ source_match, target_match, equal, duration }`. While an
//! active source alert exists (one matching `source_match`, seen within
//! `duration`), any target alert matching `target_match` that shares the same
//! `equal` selector values is muted.
//!
//! Two behaviors from the plan are encoded by the evaluation order in
//! [`InhibitStore::evaluate`]:
//!
//! - A *silenced* source still inhibits its targets: the source index is
//!   updated for every non-inhibited result before silencing runs.
//! - An *inhibited* target does not become a source: an inhibited result is
//!   dropped before the source index is updated, so it never inhibits others.
//!
//! Inhibition is non-transitive and carries the same self-inhibition guard as
//! Alertmanager: a result matching both `source_match` and `target_match` does
//! not inhibit itself.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rsigma_eval::EvaluationResult;
use rsigma_eval::TenantId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::matcher::MatcherSet;
use crate::selector::{Resolution, Selector};
use crate::{MetricsHook, NoopMetrics};

/// Persisted form of one active inhibition source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InhibitSourceSnap {
    pub rule: String,
    pub equal_key: String,
    pub last_seen: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantId>,
}

/// A validated inhibition rule.
#[derive(Debug, Clone)]
pub struct InhibitRule {
    /// Stable name, used as the metric label.
    pub name: String,
    /// Matchers a source alert must satisfy.
    pub source_match: MatcherSet,
    /// Matchers a target alert must satisfy.
    pub target_match: MatcherSet,
    /// Selectors whose values must be equal between source and target.
    pub equal: Vec<Selector>,
    /// How long a source remains active after it was last seen.
    pub duration: Duration,
}

/// Validated inhibition config (an ordered rule list).
#[derive(Debug, Clone)]
pub struct InhibitConfig {
    pub rules: Vec<InhibitRule>,
    /// Ceiling on tracked sources across all rules. At the cap, a result that
    /// would open a new source is still evaluated as a target but is not
    /// tracked; already-tracked sources keep refreshing.
    pub max_sources: usize,
}

type SourceKey = (String, Option<TenantId>, String);

/// Active-source index: `(rule_name, tenant, equal_key) -> last_seen`.
#[derive(Debug, Default)]
pub struct InhibitStore {
    sources: HashMap<SourceKey, i64>,
    /// Tracked sources per tenant, for the per-tenant cap.
    tenant_counts: HashMap<Option<TenantId>, usize>,
    /// The ids of the enrichers behind each `inject_field` path.
    enrichment_fields: Arc<HashMap<Vec<String>, Vec<String>>>,
}

impl InhibitStore {
    /// Set the map from each `inject_field` path to the ids of the enrichers
    /// that write it. A result whose `equal` selector of a rule reads the
    /// field of an enricher its `enrichment_status` lists then neither
    /// inhibits nor is inhibited by that rule.
    pub fn set_enrichment_fields(&mut self, fields: Arc<HashMap<Vec<String>, Vec<String>>>) {
        self.enrichment_fields = fields;
    }

    /// True when no active sources are tracked.
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// Evaluate a result. If it is an inhibited target, return the inhibiting
    /// rule name (and do not record it as a source). Otherwise record it as a
    /// source for every rule whose `source_match` it satisfies, and return
    /// `None`. A new source refused by `max_sources`, or by `max_per_tenant`
    /// for its tenant, is reported to `on_refused` with its rule name.
    pub fn evaluate(
        &mut self,
        cfg: &InhibitConfig,
        result: &EvaluationResult,
        now: i64,
        max_per_tenant: Option<usize>,
        on_refused: impl FnMut(&str),
    ) -> Option<String> {
        self.evaluate_counted(cfg, result, now, max_per_tenant, on_refused, &NoopMetrics)
    }

    /// Check whether `result` is an inhibited target, without recording it as
    /// a source. Used for resolving results, which are targets only.
    pub(crate) fn evaluate_target(
        &mut self,
        cfg: &InhibitConfig,
        result: &EvaluationResult,
        now: i64,
        metrics: &dyn MetricsHook,
    ) -> Option<String> {
        let tenant = result.header.tenant_id.clone();
        let mut unenriched = false;
        for rule in &cfg.rules {
            if rule.target_match.matches(result) && !rule.source_match.matches(result) {
                let Some(equal) = equal_key(&rule.equal, result, &self.enrichment_fields) else {
                    unenriched = true;
                    continue;
                };
                let key = (rule.name.clone(), tenant.clone(), equal);
                if let Some(&last) = self.sources.get(&key)
                    && now - last < rule.duration.as_secs() as i64
                {
                    if unenriched {
                        metrics.on_alert_identity_incomplete("inhibit");
                    }
                    return Some(rule.name.clone());
                }
            }
        }
        if unenriched {
            metrics.on_alert_identity_incomplete("inhibit");
        }
        None
    }

    /// [`Self::evaluate`], counting the result in `metrics` under the
    /// `inhibit` stage when a rule's `equal` selector read a field that was
    /// not computed, so the rule was left out for it.
    pub(crate) fn evaluate_counted(
        &mut self,
        cfg: &InhibitConfig,
        result: &EvaluationResult,
        now: i64,
        max_per_tenant: Option<usize>,
        mut on_refused: impl FnMut(&str),
        metrics: &dyn MetricsHook,
    ) -> Option<String> {
        let tenant = result.header.tenant_id.clone();
        let mut unenriched = false;
        // 1. Inhibited target? Checked against sources from prior results.
        for rule in &cfg.rules {
            // Self-inhibition guard: a result that is itself a source of this
            // rule is never inhibited by it.
            if rule.target_match.matches(result) && !rule.source_match.matches(result) {
                let Some(equal) = equal_key(&rule.equal, result, &self.enrichment_fields) else {
                    unenriched = true;
                    continue;
                };
                let key = (rule.name.clone(), tenant.clone(), equal);
                if let Some(&last) = self.sources.get(&key)
                    && now - last < rule.duration.as_secs() as i64
                {
                    if unenriched {
                        metrics.on_alert_identity_incomplete("inhibit");
                    }
                    return Some(rule.name.clone());
                }
            }
        }
        // 2. Not inhibited: record as a source where applicable.
        for rule in &cfg.rules {
            if rule.source_match.matches(result) {
                let Some(equal) = equal_key(&rule.equal, result, &self.enrichment_fields) else {
                    unenriched = true;
                    continue;
                };
                let key = (rule.name.clone(), tenant.clone(), equal);
                if let Some(last) = self.sources.get_mut(&key) {
                    *last = now;
                } else if self.sources.len() < cfg.max_sources
                    && max_per_tenant.is_none_or(|max| self.tenant_len(tenant.as_ref()) < max)
                {
                    *self.tenant_counts.entry(tenant.clone()).or_default() += 1;
                    self.sources.insert(key, now);
                } else {
                    on_refused(&rule.name);
                }
            }
        }
        if unenriched {
            metrics.on_alert_identity_incomplete("inhibit");
        }
        None
    }

    /// Drop sources older than their rule's `duration` (or whose rule no longer
    /// exists after a reload).
    pub fn gc(&mut self, cfg: &InhibitConfig, now: i64) {
        self.sources.retain(|(name, _, _), &mut last| {
            cfg.rules
                .iter()
                .find(|r| &r.name == name)
                .is_some_and(|r| now - last < r.duration.as_secs() as i64)
        });
        self.recount();
    }

    fn tenant_len(&self, tenant: Option<&TenantId>) -> usize {
        self.tenant_counts
            .get(&tenant.cloned())
            .copied()
            .unwrap_or(0)
    }

    fn recount(&mut self) {
        self.tenant_counts.clear();
        for (_, tenant, _) in self.sources.keys() {
            *self.tenant_counts.entry(tenant.clone()).or_default() += 1;
        }
    }

    /// Snapshot the active sources for persistence.
    pub(crate) fn snapshot(&self) -> Vec<InhibitSourceSnap> {
        self.sources
            .iter()
            .map(
                |((rule, tenant, equal_key), &last_seen)| InhibitSourceSnap {
                    rule: rule.clone(),
                    equal_key: equal_key.clone(),
                    last_seen,
                    tenant: tenant.clone(),
                },
            )
            .collect()
    }

    /// Restore active sources, dropping any whose rule no longer exists, that
    /// are already past their rule's `duration` at `now`, or whose `equal` key
    /// does not decode to one value per selector of the rule. Snapshots before
    /// version 3 only wrote the plain form, so a key in the length-prefixed
    /// form from one of them is dropped too.
    pub(crate) fn restore(
        &mut self,
        snaps: Vec<InhibitSourceSnap>,
        cfg: &InhibitConfig,
        now: i64,
        version: u32,
    ) {
        for snap in snaps {
            if let Some(rule) = cfg.rules.iter().find(|r| r.name == snap.rule)
                && now - snap.last_seen < rule.duration.as_secs() as i64
                && equal_key_is_valid(&snap.equal_key, rule.equal.len(), version >= 3)
            {
                self.sources
                    .insert((snap.rule, snap.tenant, snap.equal_key), snap.last_seen);
            }
        }
        self.recount();
    }

    /// Evict the least recently seen sources beyond `max`, returning how many
    /// were evicted.
    pub(crate) fn enforce_cap(&mut self, max: usize) -> usize {
        let excess = self.sources.len().saturating_sub(max);
        if excess == 0 {
            return 0;
        }
        let mut by_age: Vec<(i64, SourceKey)> = self
            .sources
            .iter()
            .map(|(key, &last_seen)| (last_seen, key.clone()))
            .collect();
        by_age.sort_unstable();
        for (_, key) in by_age.into_iter().take(excess) {
            self.sources.remove(&key);
        }
        self.recount();
        excess
    }

    /// Evict each tenant's least recently seen sources beyond `max`,
    /// returning how many were evicted.
    pub(crate) fn enforce_tenant_cap(&mut self, max: usize) -> usize {
        if self.tenant_counts.values().all(|&count| count <= max) {
            return 0;
        }
        let mut by_tenant: HashMap<Option<TenantId>, Vec<(i64, SourceKey)>> = HashMap::new();
        for (key, &last_seen) in &self.sources {
            by_tenant
                .entry(key.1.clone())
                .or_default()
                .push((last_seen, key.clone()));
        }
        let mut evicted = 0;
        for (_, mut sources) in by_tenant {
            let excess = sources.len().saturating_sub(max);
            sources.sort_unstable();
            for (_, key) in sources.into_iter().take(excess) {
                self.sources.remove(&key);
                evicted += 1;
            }
        }
        self.recount();
        evicted
    }

    /// Count of currently-active sources.
    pub fn active_count(&self, cfg: &InhibitConfig, now: i64) -> usize {
        self.sources
            .iter()
            .filter(|entry| {
                let name = &entry.0.0;
                let last = *entry.1;
                cfg.rules
                    .iter()
                    .find(|r| &r.name == name)
                    .is_some_and(|r| now - last < r.duration.as_secs() as i64)
            })
            .count()
    }
}

/// The `equal` selector values of a result as one key (absent selectors
/// resolve to the empty string, matching the matcher semantics), or `None`
/// when a selector reads the field of an enricher the result's
/// `enrichment_status` lists, per `fields`.
///
/// Values free of `\u{1f}` are each prefixed with it, as snapshots have always
/// stored them. When a value contains one, that plain form could shift values
/// across selectors, so the key is instead `n + 1` separators followed by each
/// value as `<byte length>:<value>`. A plain key holds exactly `n` separators
/// and a length-prefixed key at least `n + 2`, so the two forms never meet.
fn equal_key(
    equal: &[Selector],
    result: &EvaluationResult,
    fields: &HashMap<Vec<String>, Vec<String>>,
) -> Option<String> {
    let values: Vec<String> = equal
        .iter()
        .map(|sel| match sel.resolve_checked(result, fields) {
            Resolution::Value(Value::String(s)) => Some(s),
            Resolution::Value(other) => Some(other.to_string()),
            Resolution::Absent => Some(String::new()),
            Resolution::Unenriched => None,
        })
        .collect::<Option<_>>()?;
    let mut buf = String::new();
    if values.iter().any(|v| v.contains('\u{1f}')) {
        buf.extend(std::iter::repeat_n('\u{1f}', values.len() + 1));
        for value in &values {
            buf.push_str(&value.len().to_string());
            buf.push(':');
            buf.push_str(value);
        }
    } else {
        for value in &values {
            buf.push('\u{1f}');
            buf.push_str(value);
        }
    }
    Some(buf)
}

/// True when `key` is an [`equal_key`] of `n` values, in the plain form or,
/// when `prefixed` is allowed, the length-prefixed form.
fn equal_key_is_valid(key: &str, n: usize, prefixed: bool) -> bool {
    let separators = key.matches('\u{1f}').count();
    if separators == n {
        return if n == 0 {
            key.is_empty()
        } else {
            key.starts_with('\u{1f}')
        };
    }
    if !prefixed {
        return false;
    }
    let Some(mut rest) = key.strip_prefix(&"\u{1f}".repeat(n + 1)) else {
        return false;
    };
    let mut any_separator = false;
    for _ in 0..n {
        let Some((digits, tail)) = rest.split_once(':') else {
            return false;
        };
        let canonical = !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'));
        let Some(value) = digits
            .parse::<usize>()
            .ok()
            .filter(|_| canonical)
            .and_then(|len| tail.get(..len))
        else {
            return false;
        };
        any_separator |= value.contains('\u{1f}');
        rest = &tail[value.len()..];
    }
    rest.is_empty() && any_separator
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_eval::{DetectionBody, EvaluationResult, FieldMatch, ResultBody, RuleHeader};
    use rsigma_parser::Level;
    use std::collections::HashMap as Map;
    use std::sync::Arc;

    use super::super::matcher::{MatchOp, MatcherSet, MatcherSpec};

    fn detection(ip: &str, level: Level) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: "t".to_string(),
                rule_id: Some("rule-1".to_string()),
                tenant_id: None,
                level: Some(level),
                tags: vec![],
                custom_attributes: Arc::new(Map::new()),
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

    fn matcher(selector: &str, value: &str) -> MatcherSpec {
        MatcherSpec {
            selector: selector.to_string(),
            op: MatchOp::Eq,
            value: value.to_string(),
        }
    }

    fn cfg() -> InhibitConfig {
        InhibitConfig {
            rules: vec![InhibitRule {
                name: "critical-inhibits-high".to_string(),
                source_match: MatcherSet::compile(&[matcher("level", "critical")]).unwrap(),
                target_match: MatcherSet::compile(&[matcher("level", "high")]).unwrap(),
                equal: vec![Selector::parse("match.SourceIp").unwrap()],
                duration: Duration::from_secs(300),
            }],
            max_sources: 100,
        }
    }

    #[test]
    fn source_inhibits_matching_target() {
        let cfg = cfg();
        let mut store = InhibitStore::default();
        // A critical source on 10.0.0.1 registers.
        assert_eq!(
            store.evaluate(
                &cfg,
                &detection("10.0.0.1", Level::Critical),
                0,
                None,
                |_| {}
            ),
            None
        );
        // A high target on the same IP is inhibited.
        assert_eq!(
            store.evaluate(&cfg, &detection("10.0.0.1", Level::High), 1, None, |_| {}),
            Some("critical-inhibits-high".to_string())
        );
        // A high target on a different IP is not inhibited.
        assert_eq!(
            store.evaluate(&cfg, &detection("10.0.0.2", Level::High), 2, None, |_| {}),
            None
        );
    }

    #[test]
    fn source_expires_after_duration() {
        let cfg = cfg();
        let mut store = InhibitStore::default();
        store.evaluate(
            &cfg,
            &detection("10.0.0.1", Level::Critical),
            0,
            None,
            |_| {},
        );
        // After the 300s window, the source no longer inhibits.
        assert_eq!(
            store.evaluate(&cfg, &detection("10.0.0.1", Level::High), 400, None, |_| {}),
            None
        );
    }

    #[test]
    fn self_inhibition_guard() {
        // A rule whose source and target both match the same result must not
        // inhibit it.
        let cfg = InhibitConfig {
            rules: vec![InhibitRule {
                name: "self".to_string(),
                source_match: MatcherSet::compile(&[matcher("level", "high")]).unwrap(),
                target_match: MatcherSet::compile(&[matcher("level", "high")]).unwrap(),
                equal: vec![Selector::parse("match.SourceIp").unwrap()],
                duration: Duration::from_secs(300),
            }],
            max_sources: 100,
        };
        let mut store = InhibitStore::default();
        store.evaluate(&cfg, &detection("10.0.0.1", Level::High), 0, None, |_| {});
        // The same kind of result is a source, not an inhibited target.
        assert_eq!(
            store.evaluate(&cfg, &detection("10.0.0.1", Level::High), 1, None, |_| {}),
            None
        );
    }

    #[test]
    fn gc_and_active_count() {
        let cfg = cfg();
        let mut store = InhibitStore::default();
        store.evaluate(
            &cfg,
            &detection("10.0.0.1", Level::Critical),
            0,
            None,
            |_| {},
        );
        assert_eq!(store.active_count(&cfg, 100), 1);
        assert_eq!(store.active_count(&cfg, 400), 0, "past duration");
        store.gc(&cfg, 400);
        assert!(store.is_empty());
    }

    #[test]
    fn new_sources_past_the_cap_are_refused() {
        let cfg = InhibitConfig {
            max_sources: 2,
            ..cfg()
        };
        let mut store = InhibitStore::default();
        let mut refused = Vec::new();
        for (i, ip) in ["10.0.0.1", "10.0.0.2", "10.0.0.3"].into_iter().enumerate() {
            store.evaluate(
                &cfg,
                &detection(ip, Level::Critical),
                i as i64,
                None,
                |rule| refused.push(rule.to_string()),
            );
        }
        assert_eq!(refused, ["critical-inhibits-high"]);
        assert_eq!(store.active_count(&cfg, 10), 2);

        // The refused source does not inhibit; tracked ones still do and
        // still refresh at the cap.
        assert_eq!(
            store.evaluate(&cfg, &detection("10.0.0.3", Level::High), 10, None, |_| {}),
            None
        );
        store.evaluate(
            &cfg,
            &detection("10.0.0.1", Level::Critical),
            200,
            None,
            |_| panic!("refreshing a tracked source is not a refusal"),
        );
        assert_eq!(
            store.evaluate(&cfg, &detection("10.0.0.1", Level::High), 450, None, |_| {}),
            Some("critical-inhibits-high".to_string())
        );
    }

    #[test]
    fn enforce_cap_keeps_the_most_recently_seen() {
        let cfg = cfg();
        let mut store = InhibitStore::default();
        for (ip, now) in [("10.0.0.1", 30), ("10.0.0.2", 10), ("10.0.0.3", 20)] {
            store.evaluate(&cfg, &detection(ip, Level::Critical), now, None, |_| {});
        }
        assert_eq!(store.enforce_cap(5), 0);
        assert_eq!(store.enforce_cap(2), 1);
        assert_eq!(
            store.evaluate(&cfg, &detection("10.0.0.2", Level::High), 40, None, |_| {}),
            None,
            "the least recently seen source was evicted"
        );
        for ip in ["10.0.0.1", "10.0.0.3"] {
            assert!(
                store
                    .evaluate(&cfg, &detection(ip, Level::High), 40, None, |_| {})
                    .is_some()
            );
        }
    }

    fn tenant_detection(ip: &str, level: Level, tenant: &str) -> EvaluationResult {
        let mut r = detection(ip, level);
        r.header.tenant_id = Some(TenantId::new(tenant).unwrap());
        r
    }

    #[test]
    fn inhibition_stays_within_a_tenant() {
        let cfg = cfg();
        let mut store = InhibitStore::default();
        store.evaluate(
            &cfg,
            &tenant_detection("10.0.0.1", Level::Critical, "a"),
            0,
            None,
            |_| {},
        );
        assert_eq!(
            store.evaluate(
                &cfg,
                &tenant_detection("10.0.0.1", Level::High, "b"),
                1,
                None,
                |_| {}
            ),
            None,
            "tenant b has no critical source"
        );
        assert_eq!(
            store.evaluate(
                &cfg,
                &tenant_detection("10.0.0.1", Level::High, "a"),
                1,
                None,
                |_| {}
            ),
            Some("critical-inhibits-high".to_string())
        );
    }

    #[test]
    fn a_tenant_at_its_cap_cannot_crowd_out_another_tenant() {
        let cfg = cfg();
        let mut store = InhibitStore::default();
        let mut refused = 0;
        for i in 0..5 {
            store.evaluate(
                &cfg,
                &tenant_detection(&format!("10.0.0.{i}"), Level::Critical, "a"),
                i,
                Some(2),
                |_| refused += 1,
            );
        }
        assert_eq!(refused, 3, "tenant a keeps only its quota of sources");
        store.evaluate(
            &cfg,
            &tenant_detection("10.9.9.9", Level::Critical, "b"),
            10,
            Some(2),
            |_| panic!("tenant b has room"),
        );
        assert_eq!(
            store.evaluate(
                &cfg,
                &tenant_detection("10.9.9.9", Level::High, "b"),
                11,
                Some(2),
                |_| {}
            ),
            Some("critical-inhibits-high".to_string())
        );

        assert_eq!(store.enforce_tenant_cap(1), 1);
        assert_eq!(store.active_count(&cfg, 12), 2);
    }

    fn two_field_detection(a: &str, b: &str, level: Level) -> EvaluationResult {
        let mut r = detection("10.0.0.1", level);
        if let ResultBody::Detection(d) = &mut r.body {
            d.matched_fields = vec![
                FieldMatch::new("A", serde_json::json!(a)),
                FieldMatch::new("B", serde_json::json!(b)),
            ];
        }
        r
    }

    fn two_field_cfg() -> InhibitConfig {
        InhibitConfig {
            rules: vec![InhibitRule {
                equal: vec![
                    Selector::parse("match.A").unwrap(),
                    Selector::parse("match.B").unwrap(),
                ],
                ..cfg().rules.remove(0)
            }],
            max_sources: 100,
        }
    }

    #[test]
    fn a_separator_inside_a_value_cannot_shift_equal_values() {
        let cfg = two_field_cfg();
        let mut store = InhibitStore::default();
        store.evaluate(
            &cfg,
            &two_field_detection("x\u{1f}y", "z", Level::Critical),
            0,
            None,
            |_| {},
        );
        assert_eq!(
            store.evaluate(
                &cfg,
                &two_field_detection("x", "y\u{1f}z", Level::High),
                1,
                None,
                |_| {}
            ),
            None,
            "different equal values must not inhibit"
        );
        assert!(
            store
                .evaluate(
                    &cfg,
                    &two_field_detection("x\u{1f}y", "z", Level::High),
                    2,
                    None,
                    |_| {}
                )
                .is_some()
        );
    }

    #[test]
    fn plain_equal_keys_are_unchanged_and_restore_from_old_snapshots() {
        let cfg = two_field_cfg();
        let target = two_field_detection("x", "y", Level::High);
        assert_eq!(
            equal_key(&cfg.rules[0].equal, &target, &HashMap::new()).unwrap(),
            "\u{1f}x\u{1f}y",
            "keys without a separator keep the form older snapshots stored"
        );
        let mut store = InhibitStore::default();
        store.restore(
            vec![InhibitSourceSnap {
                rule: "critical-inhibits-high".to_string(),
                equal_key: "\u{1f}x\u{1f}y".to_string(),
                last_seen: 0,
                tenant: None,
            }],
            &cfg,
            1,
            2,
        );
        assert!(store.evaluate(&cfg, &target, 1, None, |_| {}).is_some());
    }

    #[test]
    fn restore_drops_equal_keys_that_do_not_decode_for_the_rule() {
        let cfg = two_field_cfg();
        let snap = |equal_key: &str| InhibitSourceSnap {
            rule: "critical-inhibits-high".to_string(),
            equal_key: equal_key.to_string(),
            last_seen: 0,
            tenant: None,
        };
        let shifted = equal_key(
            &cfg.rules[0].equal,
            &two_field_detection("x\u{1f}y", "z", Level::Critical),
            &HashMap::new(),
        )
        .unwrap();
        for (key, version, kept) in [
            ("\u{1f}x\u{1f}y\u{1f}z", 2, false),
            ("\u{1f}x", 2, false),
            ("x\u{1f}y", 2, false),
            (shifted.as_str(), 2, false),
            (shifted.as_str(), 3, true),
            ("\u{1f}\u{1f}\u{1f}01:x1:y", 3, false),
            ("\u{1f}\u{1f}\u{1f}1:x1:y", 3, false),
        ] {
            let mut store = InhibitStore::default();
            store.restore(vec![snap(key)], &cfg, 1, version);
            assert_eq!(!store.is_empty(), kept, "{key:?} at version {version}");
        }
    }
}
