//! Fuzz `POST /api/v1/silences` bodies through the API silence builder.
//!
//! Sizes are checked before anything compiles, every regex compiles within
//! the API regex limits, and a stored silence never takes the store past its
//! regex memory budget, its tenant's share of it, or the share of all
//! tenants. The stored silence is then matched against results built from
//! its own matcher values, both within and past the regex subject limit.

#![no_main]

use std::collections::HashMap;
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use rsigma_eval::{DetectionBody, EvaluationResult, FieldMatch, ResultBody, RuleHeader};
use rsigma_runtime::{
    MAX_SILENCE_MATCHERS, MAX_SILENCE_REGEX_MEMORY, MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS,
    MAX_SILENCE_REGEX_MEMORY_PER_TENANT, MAX_SILENCE_REGEX_SUBJECT_BYTES,
    MAX_SILENCE_REQUEST_BYTES, MatchOp, Silence, SilenceLimits, SilenceSpec, SilenceStore,
};

const NOW: i64 = 1_767_225_600;

/// A detection whose rule id, tenant, and matched fields come from the
/// matchers: each `match.<field>` selector resolves to `value`.
fn result(spec: &SilenceSpec, value: &str) -> EvaluationResult {
    let matched_fields = spec
        .matchers
        .iter()
        .filter_map(|m| m.selector.trim().strip_prefix("match."))
        .map(|field| FieldMatch::new(field, serde_json::json!(value)))
        .collect();
    let rule_id = spec
        .matchers
        .iter()
        .find(|m| m.selector.trim() == "rule")
        .map(|m| m.value.clone());
    EvaluationResult {
        header: RuleHeader {
            rule_title: "fuzz".to_string(),
            rule_id,
            tenant_id: spec.tenant.clone(),
            level: None,
            tags: Vec::new(),
            custom_attributes: Arc::new(HashMap::new()),
            enrichments: None,
            ruleset: None,
        },
        body: ResultBody::Detection(DetectionBody {
            matched_selections: Vec::new(),
            matched_fields,
            event: None,
            evaluation: None,
        }),
        enrichment_status: Default::default(),
        identity_digest: None,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_SILENCE_REQUEST_BYTES {
        return;
    }
    let Ok(spec) = serde_json::from_slice::<SilenceSpec>(data) else {
        return;
    };
    let matchers = spec.matchers.len();
    let probe = spec.clone();
    let Ok(silence) = Silence::build_api(spec, &SilenceLimits::default(), NOW) else {
        return;
    };
    assert!(matchers <= MAX_SILENCE_MATCHERS);
    let mut store = SilenceStore::default();
    let _ = store.insert_api(silence, usize::MAX, None);
    assert!(store.api_regex_memory() <= MAX_SILENCE_REGEX_MEMORY);
    if let Some(tenant) = &probe.tenant {
        assert!(store.tenant_regex_memory(tenant) <= MAX_SILENCE_REGEX_MEMORY_PER_TENANT);
    }
    assert!(store.tenants_regex_memory() <= MAX_SILENCE_REGEX_MEMORY_ALL_TENANTS);

    let value = probe.matchers.first().map_or("", |m| m.value.as_str());
    let _ = store.active_match(&result(&probe, value), NOW);
    let long = format!("{value}{}", "x".repeat(MAX_SILENCE_REGEX_SUBJECT_BYTES + 1));
    let muted = store.active_match(&result(&probe, &long), NOW).is_some();
    let regex_on_long_value = probe.matchers.iter().any(|m| {
        matches!(m.op, MatchOp::ReMatch | MatchOp::ReNotMatch)
            && m.selector.trim().starts_with("match.")
    });
    assert!(
        !(muted && regex_on_long_value),
        "a regex never mutes a value over the subject limit"
    );
});
