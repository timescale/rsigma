//! Fuzz risk snapshot restore.
//!
//! A snapshot parses entity by entity, so unreadable entities and samples
//! are skipped rather than failing the whole restore, and whatever restores
//! must save to a snapshot that reads back with nothing skipped.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rsigma_runtime::{RiskLayer, RiskSnapshotSkips, RiskState, RiskStateSnapshot};

const NOW: i64 = 1_767_225_600;

fn layer() -> &'static RiskLayer {
    static LAYER: OnceLock<RiskLayer> = OnceLock::new();
    LAYER.get_or_init(|| {
        rsigma_runtime::parse_risk_config(
            "score:\n  default_score: 60\nobjects:\n  - type: user\n    selector: match.User\nincident:\n  score_threshold: 1000\n  window: 1h\n  include: results\n",
        )
        .expect("fuzz risk config")
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok((snapshot, _)) = RiskStateSnapshot::from_json(text) else {
        return;
    };
    let mut state = RiskState::default();
    for tenancy in [false, true] {
        if !layer().restore(&mut state, snapshot.clone(), NOW, tenancy) {
            return;
        }
    }
    let saved = serde_json::to_string(&layer().snapshot(&state)).expect("snapshot serializes");
    let (_, skips) = RiskStateSnapshot::from_json(&saved).expect("a saved snapshot parses");
    assert_eq!(
        skips,
        RiskSnapshotSkips::default(),
        "a saved snapshot reads back whole: {saved}"
    );
});
