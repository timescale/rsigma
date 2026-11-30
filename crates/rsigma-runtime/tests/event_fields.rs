//! Every surface that reads an event field by name resolves the value the
//! rule matched on: the matcher, the retained event, alert-pipeline and risk
//! selectors, and enrichment templates.

use std::sync::Arc;

use rsigma_eval::{CorrelationConfig, EvaluationResult, ProcessResult, ProcessResultExt};
use rsigma_runtime::enrichment::render_template;
use rsigma_runtime::{InputFormat, LogProcessor, NoopMetrics, RuntimeEngine, Selector};
use serde_json::{Value, json};

fn processor(rules_yaml: &str) -> (LogProcessor, tempfile::TempDir) {
    processor_with(rules_yaml, CorrelationConfig::default())
}

fn processor_with(
    rules_yaml: &str,
    config: CorrelationConfig,
) -> (LogProcessor, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let rule_path = dir.path().join("rules.yml");
    std::fs::write(&rule_path, rules_yaml).unwrap();
    let mut engine = RuntimeEngine::new(rule_path, vec![], config, false);
    engine.load_rules().unwrap();
    let proc = LogProcessor::new(engine, Arc::new(NoopMetrics));
    proc.set_include_event(true);
    (proc, dir)
}

fn rule(field: &str, value: &str) -> String {
    format!(
        r#"
title: Field Agreement
status: test
logsource:
    category: test
detection:
    selection:
        {field}: '{value}'
    condition: selection
level: high
"#
    )
}

/// The single detection produced by `line`.
fn detect(proc: &LogProcessor, line: &str, format: &InputFormat) -> Option<EvaluationResult> {
    let results = proc.process_batch_with_format(&[line.to_string()], format, None);
    let detections: Vec<EvaluationResult> = results[0].detections().cloned().collect();
    assert!(detections.len() <= 1, "{detections:?}");
    detections.into_iter().next()
}

/// The value `field` resolves to through the retained event, a selector, and
/// a template.
fn views(result: &EvaluationResult, field: &str) -> (Value, Value, String) {
    let event = result.as_detection().unwrap().event.clone().unwrap();
    let retained = rsigma_eval::json_field(&event, field)
        .map(|v| v.to_json())
        .unwrap_or(Value::Null);
    let selected = Selector::parse(&format!("event.{field}"))
        .unwrap()
        .resolve(result)
        .unwrap_or(Value::Null);
    let rendered = render_template(&format!("${{detection.event.{field}}}"), result);
    (retained, selected, rendered)
}

fn assert_agree(result: &EvaluationResult, field: &str, expected: &str) {
    let (retained, selected, rendered) = views(result, field);
    assert_eq!(retained, json!(expected), "retained event");
    assert_eq!(selected, json!(expected), "selector");
    assert_eq!(rendered, expected, "template");
}

#[cfg(feature = "logfmt")]
#[test]
fn a_repeated_logfmt_key_resolves_to_its_first_value_everywhere() {
    let line = "user=alice action=login user=mallory";
    let (proc, _dir) = processor(&rule("user", "alice"));
    let result = detect(&proc, line, &InputFormat::Logfmt).expect("first value matches");
    assert_agree(&result, "user", "alice");

    let (proc, _dir) = processor(&rule("user", "mallory"));
    assert!(
        detect(&proc, line, &InputFormat::Logfmt).is_none(),
        "a dropped repeat must not match"
    );
}

#[cfg(feature = "cef")]
#[test]
fn a_cef_extension_cannot_replace_a_header_field() {
    let line =
        "CEF:0|Vendor|Product|1.0|100|Real Name|5|name=Forged severity=1 src=10.0.0.1 src=10.0.0.2";
    let (proc, _dir) = processor(&rule("name", "Real Name"));
    let result = detect(&proc, line, &InputFormat::Cef).expect("header value matches");
    assert_agree(&result, "name", "Real Name");
    assert_agree(&result, "severity", "5");
    assert_agree(&result, "src", "10.0.0.1");

    for (field, value) in [("name", "Forged"), ("severity", "1"), ("src", "10.0.0.2")] {
        let (proc, _dir) = processor(&rule(field, value));
        assert!(
            detect(&proc, line, &InputFormat::Cef).is_none(),
            "{field}={value} must not match"
        );
    }
}

#[test]
fn a_flat_dotted_key_wins_over_the_nested_path_everywhere() {
    let line = r#"{"actor.id": "flat", "actor": {"id": "nested"}}"#;
    let (proc, _dir) = processor(&rule("actor.id", "flat"));
    let result = detect(&proc, line, &InputFormat::Json).expect("flat key matches");
    assert_agree(&result, "actor.id", "flat");

    let (proc, _dir) = processor(&rule("actor.id", "nested"));
    assert!(detect(&proc, line, &InputFormat::Json).is_none());
}

const SYSLOG_RULES: &str = r#"
title: SSH Login
id: 5d6a1a64-6f43-4d0e-9a54-3a1f1c3b2f10
name: ssh_login
status: test
logsource:
    product: linux
detection:
    selection:
        syslog.hostname: web01
        syslog.appname: sshd
    condition: selection
level: low
---
title: Repeated SSH Logins
status: test
correlation:
    type: event_count
    rules:
        - ssh_login
    group-by:
        - syslog.hostname
    timespan: 1m
    condition:
        gte: 2
level: high
"#;

/// A syslog line from `web01`/`sshd` at `time`, whose body forges the header
/// fields and claims `body_time` as its own timestamp.
fn syslog_line(time: &str, body_time: &str, json: bool) -> String {
    let body = if json {
        format!(
            r#"{{"syslog.hostname": "forged", "syslog_hostname": "forged", "syslog": {{"appname": "forged"}}, "@timestamp": "{body_time}", "timestamp": "{body_time}"}}"#
        )
    } else {
        format!("login at {body_time}")
    };
    format!("<38>1 {time} web01 sshd 77 - - {body}")
}

/// Correlation counts for three `web01`/`sshd` lines two minutes apart by
/// the relay clock and one second apart by the body.
fn syslog_window(json: bool, config: CorrelationConfig) -> (Vec<usize>, Vec<ProcessResult>) {
    let (proc, _dir) = processor_with(SYSLOG_RULES, config);
    let syslog = InputFormat::Syslog(rsigma_runtime::input::SyslogConfig::default());
    let batch = vec![
        syslog_line("2024-01-15T10:00:00Z", "2024-01-15T10:00:00Z", json),
        syslog_line("2024-01-15T10:02:00Z", "2024-01-15T10:00:01Z", json),
        syslog_line("2024-01-15T10:02:30Z", "2024-01-15T09:00:00Z", json),
    ];
    let results = proc.process_batch_with_format(&batch, &syslog, None);
    let counts = results.iter().map(|r| r.correlation_count()).collect();
    (counts, results)
}

#[test]
fn syslog_rules_and_windows_behave_the_same_for_plain_and_json_bodies() {
    // A plain body is timed by the header; a JSON body by its own
    // `@timestamp`, unless `syslog.timestamp` is listed first.
    let relay_first = CorrelationConfig {
        timestamp_fields: std::iter::once("syslog.timestamp".to_string())
            .chain(CorrelationConfig::default().timestamp_fields)
            .collect(),
        ..CorrelationConfig::default()
    };
    assert_eq!(
        syslog_window(true, CorrelationConfig::default()).0,
        [0, 1, 0]
    );
    assert_eq!(syslog_window(true, relay_first.clone()).0, [0, 0, 1]);
    for json in [false, true] {
        let syslog = InputFormat::Syslog(rsigma_runtime::input::SyslogConfig::default());
        let (correlations, results) = syslog_window(json, relay_first.clone());
        assert_eq!(correlations, [0, 0, 1], "json body: {json}");
        let correlation = results[2].correlations().next().unwrap();
        assert_eq!(
            correlation.as_correlation().unwrap().group_key,
            [("syslog.hostname".to_string(), "web01".to_string())]
        );
        let batch: Vec<String> = ["2024-01-15T10:00:00Z"]
            .iter()
            .map(|t| syslog_line(t, t, json))
            .collect();

        for (field, value, matches) in [
            ("syslog.hostname", "web01", true),
            ("syslog.appname", "sshd", true),
            ("syslog.hostname", "forged", false),
            ("syslog.appname", "forged", false),
        ] {
            let (proc, _dir) = processor(&rule(field, value));
            assert_eq!(
                detect(&proc, &batch[0], &syslog).is_some(),
                matches,
                "{field}={value} (json body: {json})"
            );
        }
    }
}

#[test]
fn selectors_and_templates_follow_arrays_like_the_matcher() {
    let line = r#"{"hosts": [{"name": "a"}, {"name": "b"}], "ips": ["10.0.0.1", "10.0.0.2"]}"#;
    let (proc, _dir) = processor(&rule("hosts.name", "b"));
    let result = detect(&proc, line, &InputFormat::Json).expect("any member matches");
    let (retained, selected, rendered) = views(&result, "hosts.name");
    assert_eq!(retained, json!(["a", "b"]));
    assert_eq!(selected, json!(["a", "b"]));
    assert_eq!(rendered, r#"["a","b"]"#);

    let (retained, selected, rendered) = views(&result, "ips[1]");
    assert_eq!(retained, json!("10.0.0.2"));
    assert_eq!(selected, json!("10.0.0.2"));
    assert_eq!(rendered, "10.0.0.2");
    assert_eq!(
        render_template("${detection.event.ips.1}", &result),
        "10.0.0.2",
        "a numeric segment still indexes an array in templates"
    );
}
