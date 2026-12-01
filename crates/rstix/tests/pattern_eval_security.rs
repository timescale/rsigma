//! Security and spec-semantics tests from PR #276 review (LIKE DoS, exact `=`, observation cap).

#![cfg(all(feature = "pattern", feature = "serde"))]

#[path = "support/sco_json.rs"]
mod sco_json;

use std::time::{Duration, Instant};

use rstix::Pattern;
use rstix::core::StixTimestamp;
use rstix::pattern::{
    MAX_OBSERVATIONS, ObservationContext, PatternMatchError, TimestampedObservation,
};
use sco_json::parse_sco_json;

/// PR #276: recursive `%` backtracking in LIKE was exponential; must stay linear-time.
#[test]
fn like_pathological_percent_pattern_completes_in_bounded_time() {
    let ipv4 = parse_sco_json(include_str!("fixtures/spec/sco/ipv4-addr-single.json"));
    let percent_run = "%".repeat(32);
    let pattern = format!("[ipv4-addr:value LIKE '{percent_run}198.51.100.3']");
    let parsed = Pattern::parse(&pattern).expect("parse LIKE pattern");

    let start = Instant::now();
    let matched = parsed.matches_single(&ipv4).expect("eval");
    let elapsed = start.elapsed();

    assert!(matched);
    assert!(
        elapsed < Duration::from_secs(1),
        "LIKE with {percent_run} took {elapsed:?}; expected O(n·m) matcher"
    );
}

/// PR #276: STIX §9.6 `=` is exact string equality; subnet containment is ISSUBSET only.
#[test]
fn equality_operator_does_not_match_cidr_containment() {
    let ipv4 = parse_sco_json(include_str!("fixtures/spec/sco/ipv4-addr-single.json"));
    let pattern = Pattern::parse("[ipv4-addr:value = '10.0.0.0/8']").expect("parse");
    assert!(
        !pattern.matches_single(&ipv4).expect("eval"),
        "=` must not treat CIDR strings as containment ranges"
    );

    let pattern = Pattern::parse("[ipv4-addr:value = '198.51.100.3']").expect("parse");
    assert!(pattern.matches_single(&ipv4).expect("eval"));
}

/// PR #276: CIDR host-in-network checks belong on ISSUBSET, not `=`.
#[test]
fn issubset_matches_host_in_prefix() {
    let ipv4 = parse_sco_json(include_str!("fixtures/spec/sco/ipv4-addr-single.json"));
    let pattern = Pattern::parse("[ipv4-addr:value ISSUBSET '198.51.100.0/24']").expect("parse");
    assert!(pattern.matches_single(&ipv4).expect("eval"));
}

/// PR #276: evaluation context must not exceed the pattern-side observation cap.
#[test]
fn too_many_observations_in_context_is_rejected() {
    let ipv4 = parse_sco_json(include_str!("fixtures/spec/sco/ipv4-addr-single.json"));
    let ts = StixTimestamp::parse("2024-01-01T00:00:00.000Z").expect("ts");
    let mut observations = Vec::with_capacity(MAX_OBSERVATIONS + 1);
    for _ in 0..=MAX_OBSERVATIONS {
        observations.push(TimestampedObservation {
            sco: &ipv4,
            at: Some(ts.clone()),
        });
    }
    let ctx = ObservationContext::from_scos(&observations);
    let pattern =
        Pattern::parse("[ipv4-addr:value = '198.51.100.3'] WITHIN 5 MINUTES").expect("parse");
    assert_eq!(
        pattern.evaluate(&ctx),
        Err(PatternMatchError::TooManyObservations {
            count: MAX_OBSERVATIONS + 1,
            max: MAX_OBSERVATIONS,
        })
    );
}

/// STIX §9.6.1: LIKE constant is NFC-normalized before wildcard comparison.
#[test]
fn like_nfc_normalizes_pattern_constant() {
    let composed = "\u{00F2}z";
    let decomposed = "o\u{0300}z";
    let mutex_json = format!(
        r#"{{
          "type": "mutex",
          "spec_version": "2.1",
          "id": "mutex--00000000-0000-0000-0000-000000000601",
          "name": "{composed}example"
        }}"#
    );
    let mutex = parse_sco_json(&mutex_json);
    let pattern = Pattern::parse(&format!("[mutex:name LIKE '{decomposed}%']")).expect("parse");
    assert!(pattern.matches_single(&mutex).expect("eval"));
}

/// STIX §9.6.1: MATCHES NFC-normalizes string properties before regex search.
#[test]
fn matches_nfc_normalizes_haystack() {
    let composed = "caf\u{00E9}";
    let decomposed = "cafe\u{0301}";
    let mutex_json = format!(
        r#"{{
          "type": "mutex",
          "spec_version": "2.1",
          "id": "mutex--00000000-0000-0000-0000-000000000602",
          "name": "{decomposed}"
        }}"#
    );
    let mutex = parse_sco_json(&mutex_json);
    let pattern = Pattern::parse(&format!("[mutex:name MATCHES '^{composed}$']")).expect("parse");
    assert!(pattern.matches_single(&mutex).expect("eval"));
}

/// STIX §9.6.1 MATCHES: DOTALL (`.` matches newlines) via PCRE semantics.
#[test]
fn matches_dotall_allows_dot_across_newline() {
    let mutex_json = r#"{
      "type": "mutex",
      "spec_version": "2.1",
      "id": "mutex--00000000-0000-0000-0000-000000000603",
      "name": "line1\nline2"
    }"#;
    let mutex = parse_sco_json(mutex_json);
    let pattern = Pattern::parse("[mutex:name MATCHES 'line1.line2']").expect("parse");
    assert!(pattern.matches_single(&mutex).expect("eval"));
}

/// STIX §9.5: AND inside one observation must match the same network-traffic SCO.
#[test]
fn observation_and_requires_same_sco_for_ref_paths() {
    use rstix::core::StixId;
    use rstix::model::sco::ScoObject;
    use rstix::model::{Bundle, StixObject};

    fn sco_from_bundle<'a>(bundle: &'a Bundle, id: &str) -> &'a ScoObject {
        let sid = StixId::parse(id).expect("id");
        match bundle.get(&sid).expect("object") {
            StixObject::Sco(sco) => sco,
            other => panic!("expected sco, got {other:?}"),
        }
    }

    let pattern = Pattern::parse(
        "[network-traffic:src_ref.value = '203.0.113.10' AND network-traffic:dst_ref.value = '198.51.100.58']",
    )
    .expect("parse");

    let split_bundle = Bundle::parse(include_str!(
        "fixtures/pattern/eval/spec-9-5-split-refs-bundle.json"
    ))
    .expect("bundle");
    let sco_src = sco_from_bundle(
        &split_bundle,
        "network-traffic--00000000-0000-0000-0000-000000000511",
    );
    let sco_dst = sco_from_bundle(
        &split_bundle,
        "network-traffic--00000000-0000-0000-0000-000000000512",
    );
    assert!(
        !pattern
            .matches_single_with_bundle(sco_src, Some(&split_bundle))
            .expect("eval src-only"),
        "src-only NT must not satisfy AND"
    );
    assert!(
        !pattern
            .matches_single_with_bundle(sco_dst, Some(&split_bundle))
            .expect("eval dst-only"),
        "dst-only NT must not satisfy AND"
    );
    let split_ctx = ObservationContext {
        observations: &[
            TimestampedObservation {
                sco: sco_src,
                at: None,
            },
            TimestampedObservation {
                sco: sco_dst,
                at: None,
            },
        ],
        bundle: Some(&split_bundle),
    };
    assert!(
        !pattern.evaluate(&split_ctx).expect("eval split"),
        "two NT SCOs with split src/dst must not satisfy AND on one observation"
    );

    let both_bundle = Bundle::parse(include_str!(
        "fixtures/pattern/eval/spec-9-5-both-refs-bundle.json"
    ))
    .expect("bundle");
    let sco_both = sco_from_bundle(
        &both_bundle,
        "network-traffic--00000000-0000-0000-0000-000000000513",
    );
    let both_ctx = ObservationContext {
        observations: &[TimestampedObservation {
            sco: sco_both,
            at: None,
        }],
        bundle: Some(&both_bundle),
    };
    assert!(
        pattern
            .matches_single_with_bundle(sco_both, Some(&both_bundle))
            .expect("matches_single both"),
        "Level-1 single-SCO path must match"
    );
    assert!(
        pattern.evaluate(&both_ctx).expect("eval both"),
        "single NT with both refs must match via evaluate"
    );
}

fn directory_id(n: usize) -> String {
    format!("directory--00000000-0000-4000-8000-{n:012x}")
}

/// `count` directories, each listing every directory in `contains_refs`.
fn directory_mesh(count: usize) -> rstix::model::Bundle {
    let refs: Vec<String> = (0..count)
        .map(|n| format!("\"{}\"", directory_id(n)))
        .collect();
    let objects: Vec<String> = (0..count)
        .map(|n| {
            format!(
                r#"{{"type":"directory","spec_version":"2.1","id":"{}","path":"/d{n}","contains_refs":[{}]}}"#,
                directory_id(n),
                refs.join(",")
            )
        })
        .collect();
    rstix::model::Bundle::parse(&format!(
        r#"{{"type":"bundle","id":"bundle--00000000-0000-4000-8000-000000000001","objects":[{}]}}"#,
        objects.join(",")
    ))
    .expect("mesh bundle")
}

/// Every `_refs[*]` step of a chain reaches each directory of the mesh once,
/// so the deepest chain the type-checker allows resolves over a 100-object mesh
/// (100^8 paths without deduplication).
#[test]
fn chained_refs_over_mutually_referencing_scos_resolve() {
    use rstix::model::StixObject;
    use rstix::pattern::MAX_REF_DEREFERENCES;

    let bundle = directory_mesh(100);
    let root_id = rstix::core::StixId::parse(&directory_id(0)).expect("id");
    let Some(StixObject::Sco(root)) = bundle.get(&root_id) else {
        panic!("root directory");
    };
    let chain = ["contains_refs[*]"; MAX_REF_DEREFERENCES].join(".");
    for (value, expected) in [("/d99", true), ("/missing", false)] {
        let pattern =
            Pattern::parse(&format!("[directory:{chain}.path = '{value}']")).expect("parse");
        assert_eq!(
            pattern.matches_single_with_bundle(root, Some(&bundle)),
            Ok(expected),
            "{value}"
        );
    }

    let too_deep = ["contains_refs[*]"; MAX_REF_DEREFERENCES + 1].join(".");
    assert!(matches!(
        Pattern::parse(&format!("[directory:{too_deep}.path = '/d0']")),
        Err(rstix::PatternError::TypeError { .. })
    ));
}

/// A left-deep `AND` of 256 observations whose first never matches evaluates
/// each observation expression once per observation.
#[test]
fn left_deep_and_chain_of_max_observations_evaluates() {
    let mut source = String::from("[ipv4-addr:value = '203.0.113.1']");
    for _ in 1..MAX_OBSERVATIONS {
        source.push_str(" AND [ipv4-addr:value = '198.51.100.3']");
    }
    let pattern = Pattern::parse(&source).expect("parse");
    let ipv4 = parse_sco_json(include_str!("fixtures/spec/sco/ipv4-addr-single.json"));
    for count in [2, MAX_OBSERVATIONS] {
        let observations: Vec<TimestampedObservation<'_>> = (0..count)
            .map(|_| TimestampedObservation {
                sco: &ipv4,
                at: None,
            })
            .collect();
        let ctx = ObservationContext::from_scos(&observations);
        assert_eq!(pattern.evaluate(&ctx), Ok(false), "{count} observations");
    }
}

#[test]
fn dereference_reaching_too_many_objects_is_rejected() {
    use rstix::pattern::MAX_PATH_TARGETS;

    let refs: Vec<String> = (0..=MAX_PATH_TARGETS)
        .map(|n| format!("\"file--00000000-0000-4000-8000-{n:012x}\""))
        .collect();
    let wide = parse_sco_json(&format!(
        r#"{{"type":"directory","spec_version":"2.1","id":"{}","path":"/wide","contains_refs":[{}]}}"#,
        directory_id(0),
        refs.join(",")
    ));
    let bundle = directory_mesh(1);
    let pattern = Pattern::parse("[directory:contains_refs[*].name = 'x']").expect("parse");
    assert_eq!(
        pattern.matches_single_with_bundle(&wide, Some(&bundle)),
        Err(PatternMatchError::PathTooWide {
            path: "directory:contains_refs[*]._ref.name".into(),
            max: MAX_PATH_TARGETS,
        })
    );
}

/// A large `MATCHES` regex the lazy DFA gives up on is searched in time
/// proportional to the haystack times the regex. Each search is charged for
/// the DFA states it builds before giving up and, up front, for the haystack
/// times the regex's NFA states, so 256 long observations, each ending in a
/// different run of `a` and `b`, stop at the step limit after a bounded
/// amount of that work.
#[test]
fn large_matches_regex_over_many_observations_stops_at_the_step_limit() {
    use rstix::model::sco::ScoObject;
    use rstix::pattern::MAX_EVAL_STEPS;

    let positions = 2_000;
    let regex = format!("[ab]*a{}", "[ab]".repeat(positions));
    let pattern = Pattern::parse(&format!("[mutex:name MATCHES '{regex}']")).expect("parse");
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let scos: Vec<ScoObject> = (0..MAX_OBSERVATIONS)
        .map(|n| {
            let tail: String = (0..positions)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    if state & 1 == 1 { 'a' } else { 'b' }
                })
                .collect();
            let name = format!("{}{tail}", "b".repeat(2 * positions));
            parse_sco_json(&format!(
                r#"{{"type":"mutex","spec_version":"2.1","id":"mutex--00000000-0000-4000-8000-{n:012x}","name":"{name}"}}"#
            ))
        })
        .collect();
    let observations: Vec<TimestampedObservation<'_>> = scos
        .iter()
        .map(|sco| TimestampedObservation { sco, at: None })
        .collect();
    let ctx = ObservationContext::from_scos(&observations);

    let start = Instant::now();
    assert_eq!(
        pattern.evaluate(&ctx),
        Err(PatternMatchError::StepLimitExceeded {
            max: MAX_EVAL_STEPS
        })
    );
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(60),
        "the step limit bounds the search work ({elapsed:?})"
    );

    let short = &scos[0];
    let one = [TimestampedObservation {
        sco: short,
        at: None,
    }];
    assert_eq!(
        pattern.evaluate(&ObservationContext::from_scos(&one)),
        Ok(false),
        "one observation fits within the limit"
    );
}

/// `MATCHES` regexes from published STIX content (the OASIS elevator and
/// slider idioms, the STIX 2.1 specification examples, the OASIS pattern
/// validator tests, and the spuc pattern examples), plus common detection
/// shapes with Unicode classes, large repetitions, and alternations, as
/// written in a pattern (backslashes doubled).
const REALISTIC_MATCHES: &[&str] = &[
    r"^.+>-add GlobalSign.cer -c -s -r localMachine Root$",
    r".+\\@example\\.com$",
    r"^Final Report.+\\.exe$",
    r"\\xd4\\xc3\\xb2\\xa1\\x02\\x00\\x04\\x00",
    r"(?i)^.*powershell(\\.exe)?\\s+.*DownloadString.*$",
    r"(?i)^.*cmd(\\.exe)?\\s+/c\\s+.*powershell(\\.exe)?\\s+.*-w\\s+hidden.*$",
    r"(?i)^.*certutil(\\.exe)?\\s+.*-urlcache\\s+.*-f\\s+.*https?://.+\\s+.+\\.exe.*$",
    r"(?i)^.*rundll32(\\.exe)?\\s+.*javascript:.*mshtml,RunHTMLApplication.*$",
    r"^(?i)(cloudflare|google|microsoft).*$",
    r"(?i)^/home/[^/]+/\\.ssh/?$",
    r"^HKEY_LOCAL_MACHINE\\\\System\\\\CurrentControlSet\\\\Services\\\\.+$",
    r"^svchost\\.[a-z0-9]{2,4}\\.exe$",
    r"fp[a-zA-Z0-9]{44}\\.bin",
    r"https?://example\\.(com|net)",
    r"Saves installation files used for updates and repairs and is required for the downloading of Setup updates and Watson error reports.",
    r"\\\\System32\\\\drivers",
    r"\\\\WINDOWS",
    r"services\\\\devfs\\\\dependondevice",
    r"(?i)^.*\\\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\\.exe$",
    r"[A-Za-z0-9+/]{100,}={0,2}",
    r"(?i)(?:https?|ftp)://[^\\s/$.?#].[^\\s]*",
    r"\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b",
    r"(?i)\\b(?:invoke-(?:expression|webrequest|mimikatz)|iex)\\b",
    r"\\w+@\\w+\\.\\w+",
    r"(?i)-e(nc(odedcommand)?)?\\s+[A-Za-z0-9+/=]{20,}",
    r"(?i)^[a-z]{12,32}\\.(com|net|org|info|biz|ru|cn)$",
];

/// Command-line-like ASCII text of `len` bytes, different for each `seed`.
fn command_line_text(len: usize, seed: usize) -> String {
    let words = [
        "C:\\\\Windows\\\\System32\\\\svc.exe",
        "-NoProfile",
        "/c",
        "https://cdn.example.org/a/b?x=1",
        "Program",
        "Files",
        "update",
        "--flag=value",
        "report",
    ];
    let mut text = String::new();
    let mut word = seed;
    while text.len() < len {
        text.push_str(words[word % words.len()]);
        text.push(' ');
        word = word.wrapping_mul(31).wrapping_add(7);
    }
    text.truncate(len);
    while text.ends_with('\\') {
        text.pop();
    }
    text
}

fn mutexes(names: impl Iterator<Item = String>) -> Vec<rstix::model::sco::ScoObject> {
    names
        .enumerate()
        .map(|(n, name)| {
            parse_sco_json(&format!(
                r#"{{"type":"mutex","spec_version":"2.1","id":"mutex--00000000-0000-4000-8000-{n:012x}","name":"{name}"}}"#
            ))
        })
        .collect()
}

/// Realistic `MATCHES` regexes evaluate over the most observations a context
/// may hold, each a 16 KiB string, within the default step limit, with ASCII
/// text and with non-ASCII text, where a Unicode word boundary sends the
/// search to the fallback engine.
#[test]
fn realistic_matches_regexes_fit_the_default_step_limit() {
    let ascii = mutexes((0..MAX_OBSERVATIONS).map(|n| command_line_text(16 << 10, n)));
    let unicode = mutexes((0..MAX_OBSERVATIONS).map(|n| {
        format!(
            "{} Grüße aus München",
            command_line_text((16 << 10) - 40, n)
        )
    }));
    for scos in [&ascii, &unicode] {
        let observations: Vec<TimestampedObservation<'_>> = scos
            .iter()
            .map(|sco| TimestampedObservation { sco, at: None })
            .collect();
        let ctx = ObservationContext::from_scos(&observations);
        for regex in REALISTIC_MATCHES {
            let pattern =
                Pattern::parse(&format!("[mutex:name MATCHES '{regex}']")).expect("parse");
            assert!(
                pattern.evaluate(&ctx).is_ok(),
                "{regex}: {:?}",
                pattern.evaluate(&ctx)
            );
        }
    }
}

/// A Unicode word boundary next to a non-ASCII byte makes the lazy DFA quit,
/// so this regex is searched by the fallback engine in time proportional to
/// the string times the regex, and still stops at the step limit.
#[test]
fn word_boundary_regex_over_non_ascii_observations_stops_at_the_step_limit() {
    use rstix::pattern::MAX_EVAL_STEPS;

    let positions = 2_000;
    let regex = format!("[ab]*a{}\\\\b", "[ab]".repeat(positions));
    let pattern = Pattern::parse(&format!("[mutex:name MATCHES '{regex}']")).expect("parse");
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let scos = mutexes((0..MAX_OBSERVATIONS).map(|_| {
        let tail: String = (0..positions)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if state & 1 == 1 { 'a' } else { 'b' }
            })
            .collect();
        format!("{}{tail} \u{e9}", "b".repeat(2 * positions))
    }));
    let observations: Vec<TimestampedObservation<'_>> = scos
        .iter()
        .map(|sco| TimestampedObservation { sco, at: None })
        .collect();
    assert_eq!(
        pattern.evaluate(&ObservationContext::from_scos(&observations)),
        Err(PatternMatchError::StepLimitExceeded {
            max: MAX_EVAL_STEPS
        })
    );
}
