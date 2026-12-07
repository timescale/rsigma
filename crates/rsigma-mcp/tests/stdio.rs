//! Integration tests for the MCP boundary: a full client/server round-trip over
//! an in-process duplex transport (the same `AsyncRead + AsyncWrite` transport
//! rmcp drives over stdio). Covers `initialize` (implicit in `serve`),
//! `tools/list`, and `tools/call` for the representative tools.

use rmcp::model::CallToolRequestParams;
use rmcp::{ServiceExt, object};
use rsigma_mcp::{DaemonConnect, RsigmaMcp};
use rsigma_parser::LintConfig;

const RULE: &str = r#"
title: Whoami Execution
id: 8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a
status: test
description: Detects whoami execution
author: rsigma
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: whoami
    condition: selection
level: medium
tags:
    - attack.execution
"#;

/// Connect a `RsigmaMcp` server to a `()` client over an in-process pipe.
async fn connect() -> (
    rmcp::service::RunningService<rmcp::RoleServer, RsigmaMcp>,
    rmcp::service::RunningService<rmcp::RoleClient, ()>,
) {
    connect_handler(RsigmaMcp::default()).await
}

async fn connect_handler(
    handler: RsigmaMcp,
) -> (
    rmcp::service::RunningService<rmcp::RoleServer, RsigmaMcp>,
    rmcp::service::RunningService<rmcp::RoleClient, ()>,
) {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    // The server's `serve` blocks on the initialize handshake, so the client
    // must be connecting concurrently. Spawn the server, then drive the client.
    let server_task = tokio::spawn(async move { handler.serve(server_io).await });
    let client = ().serve(client_io).await.expect("client initialize");
    let server = server_task
        .await
        .expect("server task join")
        .expect("server initialize");
    (server, client)
}

fn operate_handler(allow_writes: bool) -> RsigmaMcp {
    RsigmaMcp::with_daemon(
        None,
        LintConfig::default(),
        false,
        DaemonConnect {
            url: "http://127.0.0.1:9090".into(),
            ca_pem: None,
            token: None,
        },
        allow_writes,
    )
    .expect("operate handler")
}

/// Extract the JSON text content of a tool result.
fn result_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    let text = result
        .content
        .iter()
        .find_map(|c| c.as_text().map(|t| t.text.clone()))
        .expect("text content present");
    serde_json::from_str(&text).expect("content is JSON")
}

#[tokio::test]
async fn tools_list_exposes_all_core_tools() {
    let (server, client) = connect().await;

    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();

    for expected in [
        "parse_rule",
        "parse_condition",
        "lint_rules",
        "validate_rules",
        "evaluate_events",
        "convert_rules",
        "list_backends",
        "list_fields",
        "resolve_pipeline",
        "list_builtin_pipelines",
        "fix_rules",
        "format_rules",
        "author_ads",
        "reverse_convert",
        "tune_rules",
        "test_exemplars",
        "lower_rules",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "missing tool {expected}"
        );
    }
    assert_eq!(tools.len(), 17, "expected exactly 17 tools, got {names:?}");

    // parse_rule advertises an input schema with the `yaml` property.
    let parse_rule = tools.iter().find(|t| t.name == "parse_rule").unwrap();
    let schema = serde_json::to_value(&parse_rule.input_schema).unwrap();
    assert!(
        schema.to_string().contains("yaml"),
        "parse_rule schema should mention `yaml`: {schema}"
    );

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn tools_list_gains_operate_reads_when_daemon_url_is_set() {
    let (server, client) = connect_handler(operate_handler(false)).await;
    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    for expected in [
        "list_incidents",
        "get_incident",
        "get_incident_bundle",
        "list_risk_entities",
        "get_rule_quality",
        "list_silences",
        "list_maintenance_windows",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "missing operate tool {expected} in {names:?}"
        );
    }
    assert_eq!(
        tools.len(),
        24,
        "expected 17 engineer tools plus 7 operate reads, got {names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|n| n == "create_silence" || n == "post_disposition"),
        "write tools must stay gated off: {names:?}"
    );

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn tools_list_gains_write_tools_only_when_gated_on() {
    let (server, client) = connect_handler(operate_handler(true)).await;
    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    assert!(names.contains(&"create_silence".to_string()));
    assert!(names.contains(&"create_maintenance_window".to_string()));
    assert!(names.contains(&"post_disposition".to_string()));
    assert_eq!(
        tools.len(),
        27,
        "expected 17 engineer tools plus 7 reads plus 3 writes, got {names:?}"
    );

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_parse_rule_round_trip() {
    let (server, client) = connect().await;

    let mut req = CallToolRequestParams::new("parse_rule");
    req.arguments = Some(object!({ "yaml": RULE }));
    let result = client.call_tool(req).await.expect("call parse_rule");
    let v = result_json(&result);
    assert_eq!(v["ok"], true);
    assert_eq!(v["rule_count"], 1);

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_lint_rules_round_trip() {
    let (server, client) = connect().await;

    let mut req = CallToolRequestParams::new("lint_rules");
    req.arguments = Some(
        object!({ "yaml": "title: T\nStatus: test\nlogsource:\n  category: test\ndetection:\n  sel:\n    a: b\n  condition: sel\n" }),
    );
    let result = client.call_tool(req).await.expect("call lint_rules");
    let v = result_json(&result);
    let findings = v["files"][0]["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule"] == "non_lowercase_key"));

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn resources_list_and_read_round_trip() {
    use rmcp::model::ReadResourceRequestParams;

    let (server, client) = connect().await;

    let resources = client.list_all_resources().await.expect("list resources");
    let uris: Vec<String> = resources.iter().map(|r| r.uri.clone()).collect();
    assert!(uris.contains(&"rsigma://lint/catalogue".to_string()));
    assert!(uris.contains(&"rsigma://ads/schema".to_string()));
    assert!(uris.contains(&"rsigma://reference/modifiers".to_string()));
    assert!(uris.contains(&"rsigma://reference/mitre-tactics".to_string()));

    let read = client
        .read_resource(ReadResourceRequestParams::new("rsigma://lint/catalogue"))
        .await
        .expect("read resource");
    let text = read
        .contents
        .iter()
        .find_map(|c| match c {
            rmcp::model::ResourceContents::TextResourceContents { text, .. } => Some(text.clone()),
            _ => None,
        })
        .expect("text resource");
    let catalogue: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(catalogue.as_array().unwrap().len(), 107);

    let ads = client
        .read_resource(ReadResourceRequestParams::new("rsigma://ads/schema"))
        .await
        .expect("read ads schema");
    let ads_text = ads
        .contents
        .iter()
        .find_map(|c| match c {
            rmcp::model::ResourceContents::TextResourceContents { text, .. } => Some(text.clone()),
            _ => None,
        })
        .expect("text resource");
    let schema: serde_json::Value = serde_json::from_str(&ads_text).unwrap();
    assert_eq!(schema.as_array().unwrap().len(), 9);

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_evaluate_events_round_trip() {
    let (server, client) = connect().await;

    let mut req = CallToolRequestParams::new("evaluate_events");
    req.arguments = Some(object!({
        "yaml": RULE,
        "events": [ { "CommandLine": "cmd /c whoami" } ],
    }));
    let result = client.call_tool(req).await.expect("call evaluate_events");
    let v = result_json(&result);
    assert_eq!(v["ok"], true);
    assert_eq!(v["summary"]["detection_matches"], 1);

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_fix_rules_cannot_read_outside_rules_dir() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "TOP-SECRET-MARKER\n").unwrap();
    let handler = RsigmaMcp::new(
        Some(root.path().to_path_buf()),
        LintConfig::default(),
        false,
    );
    let (server, client) = connect_handler(handler).await;

    let mut req = CallToolRequestParams::new("fix_rules");
    req.arguments = Some(object!({ "path": secret.display().to_string() }));
    let err = client.call_tool(req).await.unwrap_err();
    let message = format!("{err:?}");
    assert!(message.contains("escapes the configured --rules-dir"));
    assert!(!message.contains("TOP-SECRET-MARKER"));

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_evaluate_events_refuses_command_enricher() {
    let (server, client) = connect().await;

    let mut req = CallToolRequestParams::new("evaluate_events");
    req.arguments = Some(object!({
        "yaml": RULE,
        "events": [ { "CommandLine": "cmd /c whoami" } ],
        "enrichers": "enrichers:\n  - id: exec\n    kind: detection\n    type: command\n    inject_field: out\n    output: raw\n    command: [\"echo\", \"executed\"]\n",
    }));
    let err = client.call_tool(req).await.unwrap_err();
    assert!(format!("{err:?}").contains("not available over MCP"));

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_evaluate_events_refuses_env_reference_in_template() {
    let (server, client) = connect().await;
    let server_path = std::env::var("PATH").expect("PATH is set for the test process");

    let mut req = CallToolRequestParams::new("evaluate_events");
    req.arguments = Some(object!({
        "yaml": RULE,
        "events": [ { "CommandLine": "cmd /c whoami" } ],
        "enrichers": "enrichers:\n  - id: leak\n    kind: detection\n    type: template\n    inject_field: out\n    template: \"${PATH}\"\n",
    }));
    let err = format!("{:?}", client.call_tool(req).await.unwrap_err());
    assert!(
        err.contains("environment variable references are not available over MCP"),
        "{err}"
    );
    assert!(!err.contains(&server_path), "{err}");

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_tune_rules_round_trip() {
    let (server, client) = connect().await;

    let mut req = CallToolRequestParams::new("tune_rules");
    req.arguments = Some(object!({
        "yaml": RULE,
        "false_positives": [
            { "CommandLine": "whoami /all", "User": "svc_backup" },
            { "CommandLine": "whoami /all", "User": "svc_backup" }
        ],
        "true_positives": [
            { "CommandLine": "whoami", "User": "attacker" }
        ],
        "filter_id": "3f7b1c2e-9a44-4d1e-8f61-2b0c5d9e7a10"
    }));
    let result = client.call_tool(req).await.expect("call tune_rules");
    let value = result_json(&result);
    assert_eq!(value["ok"], true);
    assert_eq!(value["report"]["verification"]["false_positives_after"], 0);
    assert_eq!(value["report"]["verification"]["true_positives_after"], 1);

    client.cancel().await.ok();
    server.cancel().await.ok();
}

#[tokio::test]
async fn call_evaluate_events_reports_an_absence_at_end_of_input() {
    let (server, client) = connect().await;

    let yaml = r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: mfa-rule
logsource:
    category: auth
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
id: login-without-mfa
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and not mfa-rule
"#;
    let mut req = CallToolRequestParams::new("evaluate_events");
    req.arguments = Some(object!({
        "yaml": yaml,
        "events": [ { "@timestamp": 1735689600, "EventType": "login", "User": "alice" } ],
    }));
    let result = client.call_tool(req).await.expect("call evaluate_events");
    let v = result_json(&result);
    assert_eq!(v["ok"], true);
    assert_eq!(v["summary"]["correlation_matches"], 1);
    assert_eq!(v["results"][0]["event_index"], serde_json::Value::Null);
    assert_eq!(
        v["results"][0]["result"]["absence"]["missing"][0],
        "mfa-rule"
    );

    client.cancel().await.ok();
    server.cancel().await.ok();
}
