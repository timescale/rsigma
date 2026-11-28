use std::sync::Arc;

use rsigma_eval::{CorrelationConfig, ProcessResultExt};
use rsigma_runtime::{LogProcessor, NoopMetrics, RuntimeEngine};

fn build_processor(rules_yaml: &str) -> (LogProcessor, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let rule_path = dir.path().join("test.yml");
    std::fs::write(&rule_path, rules_yaml).unwrap();

    let mut engine = RuntimeEngine::new(rule_path, vec![], CorrelationConfig::default(), false);
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    (proc, dir)
}

fn identity_filter(v: serde_json::Value) -> Vec<serde_json::Value> {
    vec![v]
}

#[test]
fn happy_path_single_detection() {
    let (proc, _dir) = build_processor(
        r#"
title: Suspicious Process
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: "powershell"
    condition: selection
level: high
"#,
    );

    let batch = vec![
        r#"{"CommandLine": "powershell -enc ABC", "Image": "cmd.exe"}"#.to_string(),
        r#"{"CommandLine": "notepad.exe", "Image": "explorer.exe"}"#.to_string(),
    ];
    let results = proc.process_batch_lines(&batch, &identity_filter);

    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0].detection_count(),
        1,
        "powershell line should match"
    );
    assert_eq!(
        results[0].detections().next().unwrap().header.rule_title,
        "Suspicious Process",
        "detection should carry the rule title"
    );
    assert!(
        results[1].detection_count() == 0,
        "notepad line should not match"
    );
}

#[cfg(all(feature = "cef", feature = "logfmt"))]
#[test]
fn non_ascii_rule_matches_cef_and_quoted_logfmt() {
    use rsigma_runtime::InputFormat;

    let (proc, _dir) = build_processor(
        r#"
title: Non-ASCII Values
status: test
logsource:
    category: test
detection:
    selection:
        suser: 'José Müller'
        msg|contains: 'échec de connexion 😀'
    condition: selection
level: high
"#,
    );

    let cef = vec![
        r"CEF:0|V|P|1|1|N|5|suser=José Müller msg=échec de connexion 😀 \= ok".to_string(),
        "CEF:0|V|P|1|1|N|5|suser=Jose Muller msg=echec de connexion".to_string(),
    ];
    let results = proc.process_batch_with_format(&cef, &InputFormat::Cef, None);
    assert_eq!(
        results[0].detection_count(),
        1,
        "non-ASCII CEF line must match"
    );
    assert_eq!(results[1].detection_count(), 0);

    let logfmt = vec![
        r#"suser="José Müller" msg="échec de connexion 😀 \"quoted\"""#.to_string(),
        r#"suser="Jose Muller" msg="echec de connexion""#.to_string(),
    ];
    let results = proc.process_batch_with_format(&logfmt, &InputFormat::Logfmt, None);
    assert_eq!(
        results[0].detection_count(),
        1,
        "non-ASCII quoted logfmt line must match"
    );
    assert_eq!(results[1].detection_count(), 0);
}

#[test]
fn no_match_yields_empty_detections() {
    let (proc, _dir) = build_processor(
        r#"
title: Never Matches
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 99999
    condition: selection
"#,
    );

    let batch = vec![r#"{"EventID": 1}"#.to_string()];
    let results = proc.process_batch_lines(&batch, &identity_filter);

    assert_eq!(results.len(), 1);
    assert!(results[0].detection_count() == 0);
}

#[test]
fn reload_picks_up_new_rules() {
    let dir = tempfile::tempdir().unwrap();
    let rule_path = dir.path().join("rule.yml");
    std::fs::write(
        &rule_path,
        r#"
title: Original
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#,
    )
    .unwrap();

    let mut engine = RuntimeEngine::new(
        rule_path.clone(),
        vec![],
        CorrelationConfig::default(),
        false,
    );
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

    let batch = vec![r#"{"EventID": 42}"#.to_string()];
    let results = proc.process_batch_lines(&batch, &identity_filter);
    assert!(
        results[0].detection_count() == 0,
        "should not match EventID=42 yet"
    );

    std::fs::write(
        &rule_path,
        r#"
title: Updated
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 42
    condition: selection
"#,
    )
    .unwrap();

    proc.reload_rules().expect("reload should succeed");

    let results = proc.process_batch_lines(&batch, &identity_filter);
    assert_eq!(
        results[0].detection_count(),
        1,
        "reloaded rule should match"
    );
    assert_eq!(
        results[0].detections().next().unwrap().header.rule_title,
        "Updated"
    );
}

const GOOD_RULE: &str = r#"
title: Good
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 1
    condition: selection
"#;

const BROKEN_RULE: &str = r#"
title: Broken
status: test
logsource:
    category: test
detection:
    selection:
        EventID: 2
    condition: selection and (
"#;

fn rules_dir(rules: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, yaml) in rules {
        std::fs::write(dir.path().join(name), yaml).unwrap();
    }
    dir
}

fn engine_for(dir: &tempfile::TempDir) -> RuntimeEngine {
    RuntimeEngine::new(
        dir.path().to_path_buf(),
        vec![],
        CorrelationConfig::default(),
        false,
    )
}

#[test]
fn load_fails_when_every_rule_fails_to_parse() {
    let dir = rules_dir(&[("broken.yml", BROKEN_RULE)]);
    let err = engine_for(&dir).load_rules().unwrap_err();
    assert!(err.contains("every rule failed to parse"), "{err}");
}

#[test]
fn load_skips_broken_rules_and_counts_them() {
    let dir = rules_dir(&[("good.yml", GOOD_RULE), ("broken.yml", BROKEN_RULE)]);
    let mut engine = engine_for(&dir);
    let stats = engine.load_rules().unwrap();
    assert_eq!(stats.detection_rules, 1);
    assert_eq!(stats.parse_errors, 1);
    assert_eq!(engine.stats().parse_errors, 1);
}

#[test]
fn empty_rules_dir_still_loads() {
    let dir = rules_dir(&[]);
    let stats = engine_for(&dir).load_rules().unwrap();
    assert_eq!(stats.detection_rules, 0);
    assert_eq!(stats.parse_errors, 0);
}

#[test]
fn strict_rules_rejects_any_parse_error() {
    let dir = rules_dir(&[("good.yml", GOOD_RULE), ("broken.yml", BROKEN_RULE)]);
    let mut engine = engine_for(&dir);
    engine.set_strict_rules(true);
    let err = engine.load_rules().unwrap_err();
    assert!(err.contains("strict rule loading"), "{err}");
}

#[test]
fn reload_keeps_rules_when_every_rule_fails_to_parse() {
    let dir = rules_dir(&[("good.yml", GOOD_RULE)]);
    let mut engine = engine_for(&dir);
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

    std::fs::write(dir.path().join("good.yml"), BROKEN_RULE).unwrap();
    assert!(proc.reload_rules().is_err());

    let batch = vec![r#"{"EventID": 1}"#.to_string()];
    let results = proc.process_batch_lines(&batch, &identity_filter);
    assert_eq!(
        results[0].detection_count(),
        1,
        "previous rules stay active"
    );
}

#[test]
fn reload_keeps_strict_rules() {
    let dir = rules_dir(&[("good.yml", GOOD_RULE)]);
    let mut engine = engine_for(&dir);
    engine.set_strict_rules(true);
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));

    std::fs::write(dir.path().join("broken.yml"), BROKEN_RULE).unwrap();
    let err = proc.reload_rules().unwrap_err();
    assert!(err.contains("strict rule loading"), "{err}");
    assert_eq!(proc.stats().detection_rules, 1);
}

#[cfg(unix)]
#[test]
fn reload_keeps_following_external_links() {
    let dir = rules_dir(&[("good.yml", GOOD_RULE)]);
    let outside = rules_dir(&[(
        "outside.yml",
        &GOOD_RULE.replace("title: ", "title: Outside "),
    )]);
    std::os::unix::fs::symlink(outside.path(), dir.path().join("vendor")).unwrap();

    let mut confined = engine_for(&dir);
    assert_eq!(confined.load_rules().unwrap().detection_rules, 1);

    let mut engine = engine_for(&dir);
    engine.set_follow_external_links(true);
    assert_eq!(engine.load_rules().unwrap().detection_rules, 2);
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    proc.reload_rules().unwrap();
    assert_eq!(proc.stats().detection_rules, 2);
}

#[test]
fn reload_handles_long_correlation_chain_on_small_stack() {
    // Each correlation references the one after it in the document.
    let len = 100_000;
    let mut chain = String::from(
        "title: Base\nname: base\nlogsource:\n    category: test\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n",
    );
    for i in (0..len).rev() {
        let target = if i == 0 {
            "base".to_string()
        } else {
            format!("c{}", i - 1)
        };
        chain.push_str(&format!(
            "---\ntitle: C{i}\nname: c{i}\ncorrelation:\n    type: event_count\n    rules: [{target}]\n    group-by: [Host]\n    timespan: 1m\n    condition:\n        gte: 1\n"
        ));
    }
    let stats = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let dir = rules_dir(&[("rules.yml", GOOD_RULE)]);
            let mut engine = engine_for(&dir);
            engine.load_rules().unwrap();
            let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
            std::fs::write(dir.path().join("rules.yml"), chain).unwrap();
            proc.reload_rules().unwrap();
            proc.stats()
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(stats.correlation_rules, len);
}
