//! The `MATCHES` regex cache is one cache for the whole process. This binary
//! holds a single test so nothing else fills or reads the cache meanwhile.

#![cfg(all(feature = "pattern", feature = "serde"))]

use rstix::Pattern;
use rstix::model::sco::ScoObject;
use rstix::pattern::{MATCHES_REGEX_CACHE_BYTES_GLOBAL, matches_regex_cache_usage};

fn mutex(name: &str) -> ScoObject {
    ScoObject::parse_str(&format!(
        r#"{{"type":"mutex","spec_version":"2.1","id":"mutex--00000000-0000-4000-8000-000000000001","name":"{name}"}}"#
    ))
    .expect("mutex")
}

#[test]
fn many_patterns_with_large_regexes_share_one_bounded_cache() {
    let regexes = 4;
    let patterns = 10_000;
    for pattern in 0..patterns {
        let constants: Vec<String> = (0..regexes)
            .map(|regex| format!("^p{pattern}r{regex}_[a-z]{{1,64}}[0-9]{{4}}$"))
            .collect();
        let source = constants
            .iter()
            .map(|constant| format!("[mutex:name MATCHES '{constant}']"))
            .collect::<Vec<_>>()
            .join(" OR ");
        let parsed = Pattern::parse(&source).expect("pattern");
        let last = regexes - 1;
        assert!(
            parsed
                .matches_single(&mutex(&format!("p{pattern}r{last}_abc1234")))
                .is_err(),
            "four observations are not a single observation"
        );
        let observation = |name: &str| {
            let sco = mutex(name);
            let entries = [rstix::pattern::TimestampedObservation {
                sco: &sco,
                at: None,
            }];
            parsed
                .evaluate(&rstix::pattern::ObservationContext::from_scos(&entries))
                .expect("evaluate")
        };
        assert!(observation(&format!("p{pattern}r{last}_abc1234")));
        assert!(!observation(&format!("p{pattern}r{last}_abc123")));
        assert!(!observation(&format!("p{pattern}r{regexes}_abc1234")));
        let (bytes, _) = matches_regex_cache_usage();
        assert!(bytes <= MATCHES_REGEX_CACHE_BYTES_GLOBAL, "{bytes} bytes");
    }
    let (bytes, entries) = matches_regex_cache_usage();
    assert!(bytes <= MATCHES_REGEX_CACHE_BYTES_GLOBAL, "{bytes} bytes");
    assert!(
        entries < patterns * regexes,
        "the regexes compiled outgrow the budget, so some were dropped ({entries} kept)"
    );
    assert!(
        bytes > MATCHES_REGEX_CACHE_BYTES_GLOBAL / 2,
        "the cache fills up to its budget ({bytes} bytes)"
    );
}
