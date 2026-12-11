// What the diagram says. Every artifact is real: sandbox files under
// docs/sandbox/scenarios/base/files/, docs examples, or captured CLI output.

export type Artifact = { label: string; file?: string; text: string; json?: boolean; wrap?: boolean };
export type Item = { label: string; kicker: string; about: string; artifacts: Artifact[]; links: [string, string][] };
export type Col = "in" | "top" | "out";
export type NodeInfo = Item & { col: Col; sub: string; nLabel: string; nSub: string };
export type Scenario = Item & { button: string; hint: string };
export type Stage = { id: string; l1: string; l2: string; nLabel: string };

export const IN_IDS = ["otlp", "http", "nats", "file"] as const;
export const TOP_IDS = ["rules", "pipes", "intel"] as const;
export const OUT_IDS = ["webhook", "ocsf", "natsout", "archive"] as const;
export type InId = (typeof IN_IDS)[number];
export type TopId = (typeof TOP_IDS)[number];
export type OutId = (typeof OUT_IDS)[number];
export type NodeId = InId | TopId | OutId;
export type ScenarioKey = "match" | "corr" | "reload" | "noise";

// ---------------------------------------------------------------- artifacts

const EV_WHOAMI = String.raw`{"@timestamp":"2026-11-29T10:03:05Z","EventID":1,"Channel":"Microsoft-Windows-Sysmon/Operational","Computer":"ws-022","User":"CORP\\bob","Image":"C:\\Windows\\System32\\whoami.exe","CommandLine":"whoami /all","ParentImage":"C:\\Windows\\System32\\cmd.exe","os":"windows","org":"acme"}`;

const OUT_WHOAMI = String.raw`{"rule_title":"Whoami Execution","rule_id":"3c2c1c6e-6f3a-4a57-9c11-2f1c0e4b7a01","level":"medium","tags":["attack.discovery","attack.t1033"],"custom_attributes":{"rsigma.exemplars":[{"name":"whoami from a command shell","expect":"match","event":{"Image":"C:\\Windows\\System32\\whoami.exe","CommandLine":"cmd /c whoami"}},{"name":"hostname is not whoami","expect":"no-match","event":{"Image":"C:\\Windows\\System32\\hostname.exe","CommandLine":"hostname"}}]},"matched_selections":["selection"],"matched_fields":[{"field":"CommandLine","value":"whoami /all"}]}`;

const RULE_WHOAMI = `title: Whoami Execution
id: 3c2c1c6e-6f3a-4a57-9c11-2f1c0e4b7a01
status: test
description: Detects whoami, which attackers run right after initial access to learn which account they landed in.
references:
  - https://attack.mitre.org/techniques/T1033/
author: RSigma docs
date: 2026-11-29
tags:
  - attack.discovery
  - attack.t1033
logsource:
  category: process_creation
  product: windows
detection:
  selection:
      CommandLine|contains: whoami
  condition: selection
falsepositives:
  - Administrators checking their own account
level: medium`;

const RULE_BRUTE = `title: Failed Logon
id: 0d8e2f4a-1b3c-4d5e-9f60-7a8b9c0d1e04
name: failed_logon
status: test
description: A failed Windows logon.
author: RSigma docs
date: 2026-11-29
logsource:
  product: windows
  service: security
detection:
  selection:
      EventID: 4625
  condition: selection
level: informational
---
title: Brute Force Against One Account
id: 6f1a3b5c-7d9e-4f20-8a1b-2c3d4e5f6a05
status: test
description: Three or more failed logons for the same account within five minutes.
author: RSigma docs
date: 2026-11-29
tags:
  - attack.credential-access
  - attack.t1110
correlation:
  type: event_count
  rules:
      - failed_logon
  group-by:
      - TargetUserName
  timespan: 5m
  condition:
      gte: 3
level: high`;

const EV_SECURITY = `{"@timestamp": "2026-11-29T10:00:00Z", "EventID": 4625, "Channel": "Security", "Computer": "dc-01", "TargetUserName": "bob", "IpAddress": "203.0.113.7", "os": "windows", "svc": "security", "org": "acme"}
{"@timestamp": "2026-11-29T10:00:40Z", "EventID": 4625, "Channel": "Security", "Computer": "dc-01", "TargetUserName": "bob", "IpAddress": "203.0.113.7", "os": "windows", "svc": "security", "org": "acme"}
{"@timestamp": "2026-11-29T10:01:15Z", "EventID": 4625, "Channel": "Security", "Computer": "dc-01", "TargetUserName": "bob", "IpAddress": "203.0.113.7", "os": "windows", "svc": "security", "org": "acme"}
{"@timestamp": "2026-11-29T10:01:50Z", "EventID": 4625, "Channel": "Security", "Computer": "dc-01", "TargetUserName": "bob", "IpAddress": "203.0.113.7", "os": "windows", "svc": "security", "org": "acme"}
{"@timestamp": "2026-11-29T10:02:30Z", "EventID": 4624, "Channel": "Security", "Computer": "dc-01", "TargetUserName": "bob", "IpAddress": "203.0.113.7", "os": "windows", "svc": "security", "org": "acme"}`;

const OUT_BRUTE = `{"rule_title":"Brute Force Against One Account","rule_id":"6f1a3b5c-7d9e-4f20-8a1b-2c3d4e5f6a05","level":"high","tags":["attack.credential-access","attack.t1110"],"correlation_type":"event_count","group_key":[["TargetUserName","bob"]],"aggregated_value":3.0,"timespan_secs":300}
{"rule_title":"Brute Force Against One Account","rule_id":"6f1a3b5c-7d9e-4f20-8a1b-2c3d4e5f6a05","level":"high","tags":["attack.credential-access","attack.t1110"],"correlation_type":"event_count","group_key":[["TargetUserName","bob"]],"aggregated_value":4.0,"timespan_secs":300}`;

const OCSF_BRUTE = `{"action_id":0,"action":"Unknown","activity_id":1,"activity_name":"Create","category_uid":2,"category_name":"Findings","class_uid":2004,"class_name":"Detection Finding","type_uid":200401,"type_name":"Detection Finding: Create","severity_id":4,"severity":"High","status_id":1,"status":"New","time":1796948114074,"timezone_offset":0,"message":"Brute Force Against One Account","metadata":{"product":{"name":"rsigma","vendor_name":"rsigma","version":"0.30.0"},"version":"1.1.0","uid":"dbea14a8-37b8-4954-82cd-c87c275da4ac","profiles":["security_control"]},"finding_info":{"title":"Brute Force Against One Account","uid":"16e50203-25fb-48f0-8669-95b3b2a8cd33","analytic":{"type_id":1,"type":"Rule","name":"Brute Force Against One Account","uid":"6f1a3b5c-7d9e-4f20-8a1b-2c3d4e5f6a05"},"attacks":[{"tactic":{"name":"Credential Access","uid":"TA0006"}},{"technique":{"uid":"T1110"}}]},"unmapped":{"tags":["attack.credential-access","attack.t1110"],"correlation_type":"event_count","group_key":[["TargetUserName","bob"]],"aggregated_value":3.0,"timespan_secs":300}}`;

const EV_BENIGN = String.raw`{"@timestamp":"2026-11-29T09:58:12Z","EventID":1,"Channel":"Microsoft-Windows-Sysmon/Operational","Computer":"ws-014","User":"CORP\\alice","Image":"C:\\Windows\\System32\\notepad.exe","CommandLine":"notepad.exe C:\\Users\\alice\\todo.txt","ParentImage":"C:\\Windows\\explorer.exe","os":"windows","org":"acme"}
{"@timestamp":"2026-11-29T10:12:30Z","EventID":1,"Channel":"Microsoft-Windows-Sysmon/Operational","Computer":"ws-031","User":"CORP\\carol","Image":"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe","CommandLine":"chrome.exe --type=renderer","ParentImage":"C:\\Windows\\explorer.exe","os":"windows","org":"acme"}`;

const WEBHOOK_PD = `webhooks:
- id: pagerduty-brute-force
  kind: correlation
  url: https://events.pagerduty.com/v2/enqueue
  scope:
    levels: [high, critical]
  body: |
    {
      "routing_key": "\${PAGERDUTY_ROUTING_KEY}",
      "event_action": "trigger",
      "dedup_key": "\${correlation.rule.id}|\${correlation.group_key}",
      "payload": {
        "summary": "\${correlation.rule.title}: \${correlation.group_key}",
        "severity": "error",
        "source": "rsigma"
      }
    }`;

const PIPE_ECS = `name: ecs
priority: 20

transformations:
- id: ecs_process_fields
  type: field_name_mapping
  mapping:
    Image: process.executable
    CommandLine: process.command_line
    ParentImage: process.parent.executable
    User: user.name
  rule_conditions:
    - type: logsource
      category: process_creation`;

const PIPE_C2 = `name: c2-watchlist
priority: 20

vars:
c2_ips: "\${source.c2_ips}"

transformations:
- type: value_placeholders`;

const SOURCE_WATCHLIST = `sources:
- id: c2_ips
  type: watchlist
  max_indicators: 100000
  default_ttl: 30d`;

const PUSH_INDICATOR = `$ curl -sS -X POST http://127.0.0.1:9090/api/v1/sources/c2_ips/indicators \\
  -H 'content-type: application/json' \\
  -d '{"indicators":["198.51.100.7"]}'
{"source_id":"c2_ips","added":1,"updated":0,"total":1,"revision":1}`;

const RELOAD_CMD = `${PUSH_INDICATOR}

$ curl -sS -X POST http://127.0.0.1:9090/api/v1/reload
{"status":"reload_triggered"}`;

const RELOAD_LOG = `{"level":"INFO","fields":{"message":"Reloading rules and pipelines..."},"target":"rsigma::daemon::server"}
{"level":"INFO","fields":{"message":"Rules and pipelines reloaded","detection_rules":11,"correlation_rules":1,"path":"rules/"},"target":"rsigma::daemon::server"}`;

const ALLOY = `otelcol.exporter.otlphttp "rsigma" {
  client {
      endpoint = "http://rsigma.internal:9090"
  }
}

otelcol.receiver.filelog "app" {
  include   = ["/var/log/app.json"]
  start_at  = "beginning"

  operators = [{
      type     = "json_parser",
      parse_to = "body",
  }]

  output {
      logs = [otelcol.exporter.otlphttp.rsigma.input]
  }
}`;

const VECTOR = `sinks:
rsigma:
  type: http
  inputs: [parse_json]
  uri: http://rsigma.internal:9090/api/v1/events
  encoding:
    codec: json
  framing:
    method: newline_delimited
  request:
    headers:
      Content-Type: application/x-ndjson`;

const DAEMON_FULL = `rsigma engine daemon -r rules/ -p ecs_windows \\
  --input http --api-addr 127.0.0.1:9090 \\
  --state-db /var/lib/rsigma/state.db \\
  --output stdout \\
  --output 'file:///var/log/rsigma/findings.ocsf.ndjson?format=ocsf'`;

// ------------------------------------------------------------------ content

export const NODES: Record<NodeId, NodeInfo> = {
  otlp: {
    col: "in", label: "OTLP", sub: "Grafana Alloy · OTel Collector", nLabel: "OTLP", nSub: "Alloy · OTel",
    kicker: "Collector",
    about: "Grafana Alloy and the OpenTelemetry Collector export logs to <code>POST /v1/logs</code> or OTLP/gRPC on the daemon's API port. The endpoint is on whenever the binary has the <code>daemon-otlp</code> feature, next to whichever <code>--input</code> you choose.",
    artifacts: [
      { label: "Alloy config", file: "guide: OTLP Integration", text: ALLOY },
      { label: "Daemon", text: "rsigma engine daemon -r rules/ --input http --api-addr 127.0.0.1:9090\n\n# OTLP/HTTP: POST http://127.0.0.1:9090/v1/logs\n# OTLP/gRPC: the same address" },
    ],
    links: [["OTLP Integration", "guide/otlp-integration/"], ["Input Formats", "guide/input-formats/"]],
  },
  http: {
    col: "in", label: "HTTP / JSON", sub: "Vector · Fluent Bit · curl", nLabel: "HTTP / JSON", nSub: "Vector · curl",
    kicker: "Collector",
    about: "With <code>--input http</code>, the daemon accepts NDJSON on <code>POST /api/v1/events</code>. Vector, Fluent Bit, or plain <code>curl</code> can post to it, and every line is evaluated as its own event.",
    artifacts: [
      { label: "curl", text: String.raw`$ curl -sS -X POST http://127.0.0.1:9090/api/v1/events \
  -H 'Content-Type: application/x-ndjson' \
  --data-binary '{"EventID":1,"Image":"C:\\Windows\\System32\\whoami.exe","CommandLine":"whoami /all"}'
{"accepted":1}` },
      { label: "Vector sink", file: "guide: OTLP Integration", text: VECTOR },
    ],
    links: [["Streaming Detection", "guide/streaming-detection/"], ["HTTP API", "reference/http-api/"]],
  },
  nats: {
    col: "in", label: "NATS JetStream", sub: "durable consumers · replay", nLabel: "NATS", nSub: "JetStream",
    kicker: "Collector",
    about: "<code>--input nats://host:port/subject</code> reads a JetStream subject with at-least-once delivery: a message is acknowledged only after every sink has committed its result. Replay flags rewind by sequence or time, and <code>--consumer-group</code> shares one subject across several daemons.",
    artifacts: [
      { label: "Daemon", file: "guide: NATS Streaming", text: "rsigma engine daemon -r rules/ \\\n    --input 'nats://localhost:4222/events.>' \\\n    --output stdout \\\n    --output file:///var/log/rsigma/detections.ndjson \\\n    --output nats://localhost:4222/detections.urgent" },
    ],
    links: [["NATS Streaming", "guide/nats-streaming/"], ["engine daemon", "cli/engine/daemon/"]],
  },
  file: {
    col: "in", label: "Syslog / EVTX / stdin", sub: "format auto-detected per line", nLabel: "Syslog · EVTX", nSub: "stdin · files",
    kicker: "Collector",
    about: "Auto-detect tries JSON, then syslog, then plain text on every line, and <code>--input-format</code> pins one, including logfmt and CEF. Windows <code>.evtx</code> files go through <code>engine eval</code>, and the daemon reads stdin by default.",
    artifacts: [
      { label: "Commands", text: "# Windows Event Log file (engine eval only)\nrsigma engine eval -r rules/ -e @security.evtx\n\n# JSON or syslog lines on stdin, format auto-detected\ntail -F /var/log/syslog | rsigma engine daemon -r rules/ --input stdin" },
    ],
    links: [["Input Formats", "guide/input-formats/"], ["Evaluating Rules", "guide/evaluating-rules/"]],
  },
  rules: {
    col: "top", label: "Sigma rules", sub: "detection · correlation · filter · IR", nLabel: "Sigma rules", nSub: "YAML · IR",
    kicker: "Rules",
    about: "Detection, correlation, and filter rules load from YAML, or from IR documents that pySigma produced. All eight correlation types keep state, and the daemon reloads rules on a file change, <code>SIGHUP</code>, or <code>POST /api/v1/reload</code>.",
    artifacts: [
      { label: "Detection", file: "rules/windows/whoami.yml (excerpt)", text: RULE_WHOAMI },
      { label: "Correlation", file: "correlations/brute_force.yml", text: RULE_BRUTE },
    ],
    links: [["Core Concepts", "getting-started/concepts/"], ["Correlation Rules", "guide/correlations/"], ["IR Documents", "guide/ir-documents/"]],
  },
  pipes: {
    col: "top", label: "Processing pipelines", sub: "ECS · Sysmon · field mappings", nLabel: "Pipelines", nSub: "ECS · Sysmon",
    kicker: "Rules",
    about: "pySigma-compatible pipelines map the field names in rules to the names your telemetry uses. The <code>ecs_windows</code> and <code>sysmon</code> pipelines ship in the binary, and dynamic pipelines pull values from live sources.",
    artifacts: [
      { label: "Pipeline", file: "pipelines/ecs.yml", text: PIPE_ECS },
      { label: "Daemon", text: "# a builtin pipeline\nrsigma engine daemon -r rules/ -p ecs_windows --input http\n\n# or a pipeline file\nrsigma engine daemon -r rules/ -p pipelines/ecs.yml --input http" },
    ],
    links: [["Processing Pipelines", "guide/processing-pipelines/"], ["Builtin Pipelines", "reference/builtin-pipelines/"], ["Dynamic Pipelines", "reference/dynamic-pipelines/"]],
  },
  intel: {
    col: "top", label: "Dynamic intel", sub: "STIX/TAXII · watchlists · HTTP · NATS", nLabel: "Dynamic intel", nSub: "STIX · watchlists",
    kicker: "Intel",
    about: "Dynamic sources refresh values from files, commands, HTTP, NATS, and TAXII 2.1 collections, and watchlists take indicators pushed to the API. Pipelines expand them into rules as placeholders, and <code>lookup</code> enrichers attach them to matches.",
    artifacts: [
      { label: "Push", text: PUSH_INDICATOR },
      { label: "Source", file: "guide: Threat Intel Watchlists", text: SOURCE_WATCHLIST },
      { label: "Pipeline", file: "pipelines/c2.yml", text: PIPE_C2 },
    ],
    links: [["Threat Intel Watchlists", "guide/threat-intel-watchlists/"], ["Dynamic Sources", "reference/dynamic-sources/"], ["taxii sync", "cli/taxii/sync/"]],
  },
  webhook: {
    col: "out", label: "Webhooks", sub: "Slack · PagerDuty · Teams", nLabel: "Webhooks", nSub: "PagerDuty",
    kicker: "Sink",
    about: "Each webhook posts a templated JSON body for detections or correlations, scoped by level or rule, with optional HMAC signing. Failed deliveries retry and then go to the dead-letter queue.",
    artifacts: [{ label: "PagerDuty", file: "webhooks/pagerduty.yml", text: WEBHOOK_PD }],
    links: [["Webhooks", "guide/webhooks/"], ["Alert Pipeline", "guide/alert-pipeline/"]],
  },
  ocsf: {
    col: "out", label: "OCSF findings", sub: "SIEM · SOAR · class 2004", nLabel: "OCSF", nSub: "SIEM · SOAR",
    kicker: "Sink",
    about: "Append <code>?format=ocsf</code> to a stdout, file, NATS, or OTLP sink and each result leaves as an OCSF Detection Finding (class 2004), the shape Splunk, Elastic, Amazon Security Lake, and Datadog read.",
    artifacts: [
      { label: "Finding", file: "engine eval --finding-format ocsf", text: OCSF_BRUTE, json: true },
      { label: "Daemon", text: "rsigma engine daemon -r rules/ --input http \\\n    --output 'file:///var/log/rsigma/findings.ocsf.ndjson?format=ocsf'" },
    ],
    links: [["OCSF Findings", "guide/ocsf-findings/"], ["Output Formats", "reference/output/"]],
  },
  natsout: {
    col: "out", label: "NATS / OTLP export", sub: "republish downstream", nLabel: "Export", nSub: "NATS · OTLP",
    kicker: "Sink",
    about: "Repeat <code>--output</code> to send the same results to NATS subjects, OTLP collectors, files, and stdout at once. Every sink gets its own bounded queue and retries, with an optional dead-letter queue behind them.",
    artifacts: [
      { label: "Daemon", text: "rsigma engine daemon -r rules/ --input http \\\n    --output stdout \\\n    --output nats://localhost:4222/detections \\\n    --output 'otlphttp://otel-collector:4318?format=ocsf' \\\n    --dlq file:///var/log/rsigma/dlq.ndjson" },
    ],
    links: [["Streaming Detection", "guide/streaming-detection/"], ["engine daemon", "cli/engine/daemon/"]],
  },
  archive: {
    col: "out", label: "Postgres / TimescaleDB", sub: "archive · hunt run", nLabel: "Postgres", nSub: "hunt run",
    kicker: "Archive",
    about: "The native PostgreSQL backend compiles the same rules to SQL, including TimescaleDB continuous aggregates. <code>hunt run</code> executes a rule read-only against the archive and streams matches back as NDJSON for <code>rule draft</code> and <code>rule backtest</code>.",
    artifacts: [
      { label: "Convert", text: "$ rsigma backend convert rules/windows/whoami.yml -t postgres\nSELECT * FROM security_events WHERE \"CommandLine\" ILIKE '%whoami%'\n\n$ rsigma backend convert correlations/brute_force.yml -t postgres\nWITH combined_events AS (SELECT * FROM security_events WHERE \"EventID\" = 4625) SELECT \"TargetUserName\", COUNT(*) AS event_count FROM combined_events GROUP BY \"TargetUserName\" HAVING COUNT(*) >= 3", wrap: true },
      { label: "Hunt", file: "guide: Hunting in the Archive", text: "rsigma hunt run -r hunts/suspicious_curl.yml -t postgres \\\n    --dsn postgres://hunter@archive.example/siem \\\n    --since 7d -o hunted.ndjson\n\nrsigma rule backtest -r rules/ --corpus hunted.ndjson" },
    ],
    links: [["PostgreSQL backend", "reference/backends/postgres/"], ["Hunting", "guide/hunting/"]],
  },
};

export const ENGINE: Item = {
  label: "RSigma engine", kicker: "Engine",
  about: "One process holds the compiled rules, the correlation state, and every sink. Each event is parsed, matched against the rules that can apply to it, counted into correlation windows, enriched, and sent on, and a reload swaps the whole engine atomically.",
  artifacts: [
    { label: "Daemon", text: DAEMON_FULL },
    { label: "Health", text: "$ curl -sS http://127.0.0.1:9090/healthz\n{\"status\":\"ok\"}" },
  ],
  links: [["Streaming Detection", "guide/streaming-detection/"], ["engine daemon", "cli/engine/daemon/"], ["Architecture", "reference/architecture/"]],
};

export const STAGES: Stage[] = [
  { id: "detect", l1: "Auto-detect", l2: "+ prefilter", nLabel: "Auto-detect + prefilter" },
  { id: "eval", l1: "Rule", l2: "evaluation", nLabel: "Rule evaluation" },
  { id: "window", l1: "Correlation", l2: "window", nLabel: "Correlation window" },
  { id: "alert", l1: "Enrich", l2: "+ alert", nLabel: "Enrich + alert" },
];

export const SCENARIOS: Record<ScenarioKey, Scenario> = {
  match: {
    button: "Single match", hint: "whoami /all",
    label: "Single match: whoami /all", kicker: "Scenario",
    about: "A Windows <code>process_creation</code> event arrives over HTTP. Auto-detect parses it as JSON, <code>Whoami Execution</code> matches on <code>CommandLine|contains: whoami</code>, and the detection goes to stdout and the webhook sink.",
    artifacts: [
      { label: "Event", file: "events.ndjson, line 7", text: EV_WHOAMI, json: true },
      { label: "Rule", file: "rules/windows/whoami.yml (excerpt)", text: RULE_WHOAMI },
      { label: "Command", text: "$ sed -n 7p events.ndjson | rsigma engine eval -r rules/\nLoaded 10 rules from rules/\nProcessed 1 events, 1 matches." },
      { label: "Detection", file: "stdout (NDJSON)", text: OUT_WHOAMI, json: true },
    ],
    links: [["Evaluating Rules", "guide/evaluating-rules/"], ["Streaming Detection", "guide/streaming-detection/"], ["Webhooks", "guide/webhooks/"]],
  },
  corr: {
    button: "Correlation", hint: "4× failed logon",
    label: "Correlation: brute force against one account", kicker: "Scenario",
    about: "Four failed logons (<code>EventID: 4625</code>) for <code>bob</code> fill a five-minute <code>event_count</code> window grouped by <code>TargetUserName</code>. The third fires <code>Brute Force Against One Account</code>, the fourth fires it again, and the closing success (<code>4624</code>) matches nothing.",
    artifacts: [
      { label: "Events", file: "security-events.ndjson", text: EV_SECURITY, wrap: true },
      { label: "Rules", file: "correlations/brute_force.yml", text: RULE_BRUTE },
      { label: "Command", text: "$ rsigma engine eval -r correlations/brute_force.yml -e @security-events.ndjson\nLoaded 1 detection rules + 1 correlation rules from correlations/brute_force.yml\nProcessed 5 events, 0 detection matches, 2 correlation matches." },
      { label: "Incidents", file: "stdout (NDJSON)", text: OUT_BRUTE, wrap: true },
      { label: "OCSF", file: "--finding-format ocsf (first finding)", text: OCSF_BRUTE, json: true },
      { label: "PagerDuty", file: "webhooks/pagerduty.yml", text: WEBHOOK_PD },
    ],
    links: [["Correlation Rules", "guide/correlations/"], ["OCSF Findings", "guide/ocsf-findings/"], ["Webhooks", "guide/webhooks/"]],
  },
  reload: {
    button: "Hot reload", hint: "rule + watchlist",
    label: "Hot reload: rules and a watchlist", kicker: "Scenario",
    about: "A rule file changes and an indicator is pushed to the <code>c2_ips</code> watchlist. The daemon builds the new engine while events keep flowing through the old one, then swaps it atomically and carries correlation windows over, so no event is dropped.",
    artifacts: [
      { label: "API", text: RELOAD_CMD },
      { label: "Daemon log", file: "stderr (timestamps removed)", text: RELOAD_LOG, wrap: true },
      { label: "Watchlist", file: "guide: Threat Intel Watchlists", text: SOURCE_WATCHLIST },
      { label: "Pipeline", file: "pipelines/c2.yml", text: PIPE_C2 },
    ],
    links: [["Hot-reload", "guide/streaming-detection/#hot-reload"], ["Threat Intel Watchlists", "guide/threat-intel-watchlists/"], ["Dynamic Sources", "reference/dynamic-sources/"]],
  },
  noise: {
    button: "Noise", hint: "notepad, chrome",
    label: "Noise: benign process starts", kicker: "Scenario",
    about: "<code>notepad.exe</code> and <code>chrome.exe</code> start on two workstations. No loaded rule can match either event, so both stop inside the engine: no detection, no correlation state, and nothing sent to a sink.",
    artifacts: [
      { label: "Events", file: "events.ndjson, lines 1 and 12", text: EV_BENIGN, wrap: true },
      { label: "Command", text: "$ sed -n '1p;12p' events.ndjson | rsigma engine eval -r rules/\nLoaded 10 rules from rules/\nProcessed 2 events, 0 matches." },
    ],
    links: [["Logsource-Aware Evaluation", "guide/logsource-routing/"], ["Performance Tuning", "guide/performance-tuning/"]],
  },
};
