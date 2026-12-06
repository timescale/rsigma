//! Embedded daemon tests: in-process source, sink, reload, and shutdown.

#![cfg(feature = "daemon")]

use std::time::{Duration, Instant};

use rsigma::embed::{DaemonHandle, EmbedOptions, start};
use rsigma_runtime::io::embedded::RawEvent;

const RULE: &str = "title: Embedded whoami\nid: 11111111-1111-4111-8111-111111111111\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        CommandLine|contains: whoami\n    condition: selection\nlevel: medium\n";

const WHOAMI: &str =
    r#"{"CommandLine":"cmd /c whoami","product":"windows","category":"process_creation"}"#;

fn rules_file(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("rules.yml");
    std::fs::write(&path, RULE).unwrap();
    path
}

fn event(data: &str) -> RawEvent {
    RawEvent {
        data: data.as_bytes().to_vec(),
        event_id: None,
    }
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn rules_args(rules: &std::path::Path) -> Vec<String> {
    args(&["--rules", rules.to_str().unwrap()])
}

fn result_json(line: &[u8]) -> serde_json::Value {
    serde_json::from_slice(line).unwrap()
}

/// Wait for `check` to hold, failing the test after `limit`.
fn eventually(limit: Duration, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !check() {
        assert!(
            Instant::now() < deadline,
            "condition not met within {limit:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Run the binary as `engine daemon` with `daemon_args`, returning its exit
/// code and stderr.
fn run_cli(daemon_args: &[String]) -> (i32, String) {
    let output = crate::common::rsigma()
        .args(["engine", "daemon"])
        .args(daemon_args)
        .write_stdin("")
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Start an embedded daemon that must fail, check its code and message
/// against what the binary prints for the same arguments, and return them.
fn assert_fails_like_cli(daemon_args: Vec<String>) -> (i32, String) {
    let (code, stderr) = run_cli(&daemon_args);
    let error = start(daemon_args, EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, code, "{error}");
    assert!(
        stderr.trim_end().ends_with(&error.message),
        "binary stderr {stderr:?} does not end with {:?}",
        error.message
    );
    (error.code, error.message)
}

#[test]
fn embedded_daemon_detects_pushed_event() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    assert_eq!(daemon.api_addr, None, "no API without --api-addr");
    daemon.push_blocking(event(WHOAMI)).unwrap();
    let line = daemon
        .recv_result_timeout(Duration::from_secs(5))
        .expect("one result");
    assert_eq!(result_json(&line)["rule_title"], "Embedded whoami");
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_sends_one_message_per_result() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules.yml");
    std::fs::write(
        &rules,
        format!(
            "{RULE}---\ntitle: Also whoami\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        CommandLine|endswith: whoami\n    condition: selection\n"
        ),
    )
    .unwrap();
    let mut daemon = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    daemon.push_blocking(event(WHOAMI)).unwrap();
    let mut titles = Vec::new();
    for _ in 0..2 {
        let line = daemon
            .recv_result_timeout(Duration::from_secs(5))
            .expect("a result line");
        assert!(!line.contains(&b'\n'), "one result per message");
        titles.push(
            result_json(&line)["rule_title"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    titles.sort();
    assert_eq!(titles, ["Also whoami", "Embedded whoami"]);
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_correlates_with_event_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.yml");
    std::fs::write(
        &path,
        "title: Login\nid: login\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 4625\n    condition: selection\n---\ntitle: Many logins\nid: many\ncorrelation:\n    type: event_count\n    rules: [login]\n    group-by: [User]\n    timespan: 5m\n    condition:\n        gte: 2\n",
    )
    .unwrap();
    let mut daemon_args = rules_args(&path);
    daemon_args.extend(args(&[
        "--emit-detections",
        "--include-event",
        "--correlation-event-mode",
        "refs",
    ]));
    let mut daemon = start(daemon_args, EmbedOptions::default()).unwrap();
    for id in ["h1", "h2"] {
        daemon
            .push_blocking(RawEvent {
                data: br#"{"EventID":4625,"User":"alice","product":"windows","id":"theirs"}"#
                    .to_vec(),
                event_id: Some(id.to_string()),
            })
            .unwrap();
    }
    let mut correlation = None;
    while correlation.is_none() {
        let line = daemon
            .recv_result_timeout(Duration::from_secs(5))
            .expect("results for both events");
        let value = result_json(&line);
        if value["rule_title"] == "Login" {
            assert!(
                value["event"].get("event_id").is_none(),
                "the id is not spliced into the event: {value}"
            );
        } else if value["rule_title"] == "Many logins" {
            correlation = Some(value);
        }
    }
    let refs = &correlation.unwrap()["event_refs"];
    assert_eq!(refs[0]["id"], "h1");
    assert_eq!(refs[1]["id"], "h2");
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_honors_the_input_tenant() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let config = dir.path().join("rsigma.yaml");
    std::fs::write(
        &config,
        "daemon:\n  tenancy:\n    enabled: true\n  input:\n    tenant: tenant-a\n  api:\n    auth:\n      tokens:\n        - name: admin\n          role: admin\n          token_env: PATH\n          all_tenants: true\n",
    )
    .unwrap();
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--config", config.to_str().unwrap()]));
    let mut daemon = start(daemon_args, EmbedOptions::default()).unwrap();
    daemon.push_blocking(event(WHOAMI)).unwrap();
    let line = daemon
        .recv_result_timeout(Duration::from_secs(5))
        .expect("one result");
    assert_eq!(result_json(&line)["tenant_id"], "tenant-a");
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_reload_picks_up_new_rule() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    std::fs::write(
        &rules,
        format!(
            "{RULE}---\ntitle: Second\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 2\n    condition: selection\n"
        ),
    )
    .unwrap();
    daemon.reload().unwrap();
    let mut found = false;
    eventually(Duration::from_secs(10), || {
        daemon
            .push_blocking(event(r#"{"EventID":2,"product":"windows"}"#))
            .unwrap();
        found = daemon
            .recv_result_timeout(Duration::from_millis(200))
            .is_some_and(|line| result_json(&line)["rule_title"] == "Second");
        found
    });
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_api_addr_is_bound() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--api-addr", "127.0.0.1:0"]));
    let mut daemon = start(daemon_args, EmbedOptions::default()).unwrap();
    let addr = daemon.api_addr.expect("bound API address");
    let (status, _) = crate::common::http_get(&format!("http://{addr}/healthz"));
    assert_eq!(status, 200);
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_applies_config_file_outputs_and_api() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let file = dir.path().join("out.ndjson");
    let config = dir.path().join("rsigma.yaml");
    std::fs::write(
        &config,
        format!(
            "daemon:\n  api:\n    addr: \"127.0.0.1:0\"\n  output:\n    sinks: ['file://{}']\n",
            file.display()
        ),
    )
    .unwrap();
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--config", config.to_str().unwrap()]));
    let mut daemon = start(daemon_args, EmbedOptions::default()).unwrap();
    assert!(daemon.api_addr.is_some(), "daemon.api.addr opens the API");
    daemon.push_blocking(event(WHOAMI)).unwrap();
    assert!(
        daemon.recv_result_timeout(Duration::from_secs(5)).is_some(),
        "the embedded output runs next to the configured sinks"
    );
    eventually(Duration::from_secs(5), || {
        std::fs::read_to_string(&file).is_ok_and(|text| text.contains("Embedded whoami"))
    });
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_fans_out_to_file_output() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let file = dir.path().join("out.ndjson");
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--output", &format!("file://{}", file.display())]));
    let mut daemon = start(daemon_args, EmbedOptions::default()).unwrap();
    daemon.push_blocking(event(WHOAMI)).unwrap();
    assert!(daemon.recv_result_timeout(Duration::from_secs(5)).is_some());
    eventually(Duration::from_secs(5), || {
        std::fs::read_to_string(&file).is_ok_and(|text| text.contains("Embedded whoami"))
    });
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_bad_rules_fail_start() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.yml");
    let mut daemon_args = rules_args(&missing);
    daemon_args.extend(args(&["--api-addr", "127.0.0.1:0"]));
    let (code, stderr) = run_cli(&daemon_args);
    let error = start(daemon_args, EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::RULE_ERROR, "{error}");
    assert_eq!(error.code, code);
    let logged = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|line| line["level"] == "ERROR")
        .expect("the binary logs the failure");
    assert_eq!(
        error.message,
        format!(
            "{}: {}",
            logged["fields"]["message"].as_str().unwrap(),
            logged["fields"]["error"].as_str().unwrap()
        )
    );
}

#[test]
fn embedded_daemon_bad_config_fails_like_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let config = dir.path().join("rsigma.yaml");
    std::fs::write(&config, "daemon:\n  not_a_key: 1\n").unwrap();
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--config", config.to_str().unwrap()]));
    let (code, message) = assert_fails_like_cli(daemon_args);
    assert_eq!(code, rsigma::exit_code::CONFIG_ERROR);
    assert!(message.contains("unknown config key"), "{message}");

    let mut daemon = start(rules_args(&rules), EmbedOptions::default())
        .expect("the host process survives and can start a daemon");
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_bad_pipeline_fails_like_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let missing = dir.path().join("missing-pipeline.yml");
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["-p", missing.to_str().unwrap()]));
    let (code, message) = assert_fails_like_cli(daemon_args);
    assert_eq!(code, rsigma::exit_code::CONFIG_ERROR);
    assert!(message.starts_with("Error loading pipeline"), "{message}");
}

#[test]
fn embedded_daemon_bad_jq_fails_like_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--jq", ".["]));
    let (code, message) = assert_fails_like_cli(daemon_args);
    assert_eq!(code, rsigma::exit_code::CONFIG_ERROR);
    assert!(message.starts_with("Invalid jq filter"), "{message}");
}

#[test]
fn embedded_daemon_bad_output_fails_start() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--output", "bogus://sink"]));
    let error = start(daemon_args, EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::CONFIG_ERROR);
    assert!(
        error
            .message
            .starts_with("Unsupported output sink 'bogus://sink'"),
        "{error}"
    );
}

#[test]
fn embedded_daemon_rejects_a_second_egress_policy() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut first = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    let mut strict = rules_args(&rules);
    strict.extend(args(&["--egress-policy", "strict"]));
    let error = start(strict, EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::CONFIG_ERROR);
    assert_eq!(
        error.message,
        "the egress policy is process-wide and is already set to a different value; run daemons with different egress policies in separate processes"
    );
    let mut same = rules_args(&rules);
    same.extend(args(&["--egress-policy", "default"]));
    let mut second = start(same, EmbedOptions::default()).expect("the same policy is fine");
    second.stop(Duration::from_secs(10)).unwrap();
    first.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_rejects_a_second_tls_key_exchange_policy() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut first = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    let config = dir.path().join("rsigma.yaml");
    std::fs::write(&config, "global:\n  tls_client_kx_policy: cnsa2\n").unwrap();
    let mut cnsa2 = rules_args(&rules);
    cnsa2.extend(args(&["--config", config.to_str().unwrap()]));
    let error = start(cnsa2, EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::CONFIG_ERROR);
    assert!(
        error
            .message
            .starts_with("the TLS client key exchange policy is process-wide"),
        "{error}"
    );
    first.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_rejects_a_second_detection_pool_size() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let size = rsigma_runtime::detection_threads();
    let mut same = rules_args(&rules);
    same.extend(args(&["--detect-threads", &size.to_string()]));
    let mut daemon = start(same, EmbedOptions::default()).expect("the current size is fine");
    daemon.stop(Duration::from_secs(10)).unwrap();

    let mut other = rules_args(&rules);
    other.extend(args(&["--detect-threads", &(size + 1).to_string()]));
    let error = start(other, EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::CONFIG_ERROR);
    assert!(
        error
            .message
            .contains("the detection thread pool is process-wide"),
        "{error}"
    );
}

#[test]
fn embedded_daemon_rejects_subcommand_words_only_in_front() {
    let error = start(args(&["engine", "daemon"]), EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::USAGE_ERROR);
    let error = start(args(&["--rules", "daemon"]), EmbedOptions::default()).unwrap_err();
    assert_eq!(
        error.code,
        rsigma::exit_code::RULE_ERROR,
        "a flag value named daemon reaches rule loading: {error}"
    );
}

#[test]
fn embedded_daemon_push_fails_when_input_is_not_embedded() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--input", "http", "--api-addr", "127.0.0.1:0"]));
    let mut daemon = start(daemon_args, EmbedOptions::default().with_input_capacity(1)).unwrap();
    let error = daemon.push_blocking(event(WHOAMI)).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::RUNTIME_ERROR);
    daemon.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn embedded_daemon_http_input_needs_an_api() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--input", "http"]));
    let error = start(daemon_args, EmbedOptions::default()).unwrap_err();
    assert_eq!(error.code, rsigma::exit_code::CONFIG_ERROR);
    assert_eq!(
        error.message,
        "--input http needs --api-addr (or daemon.api.addr) in an embedded daemon"
    );
}

#[test]
fn embedded_daemon_stop_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    daemon.stop(Duration::from_secs(10)).unwrap();
    daemon.stop(Duration::from_secs(10)).unwrap();
    assert_eq!(daemon.try_wait(), Some(Ok(())));
}

#[test]
fn dropping_the_handle_stops_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut daemon_args = rules_args(&rules);
    daemon_args.extend(args(&["--api-addr", "127.0.0.1:0"]));
    let daemon: DaemonHandle = start(daemon_args, EmbedOptions::default()).unwrap();
    let addr = daemon.api_addr.unwrap();
    assert!(std::net::TcpStream::connect(addr).is_ok());
    drop(daemon);
    assert!(
        std::net::TcpStream::connect(addr).is_err(),
        "the API listener is closed once the handle is dropped"
    );
}

#[test]
fn embedded_daemon_restarts_in_process() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    let mut first = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    first.stop(Duration::from_secs(10)).unwrap();
    let mut second = start(rules_args(&rules), EmbedOptions::default()).unwrap();
    second.push_blocking(event(WHOAMI)).unwrap();
    assert!(second.recv_result_timeout(Duration::from_secs(5)).is_some());
    second.stop(Duration::from_secs(10)).unwrap();
}

#[test]
fn cli_rejects_embedded_scheme() {
    let dir = tempfile::tempdir().unwrap();
    let rules = rules_file(dir.path());
    for (flag, message) in [
        (
            "--input",
            "--input embedded:// is only available to embedded daemons",
        ),
        (
            "--output",
            "--output embedded:// is only available to embedded daemons",
        ),
    ] {
        let mut daemon_args = rules_args(&rules);
        daemon_args.extend(args(&[flag, "embedded://"]));
        let (code, stderr) = run_cli(&daemon_args);
        assert_eq!(code, rsigma::exit_code::CONFIG_ERROR, "{stderr}");
        assert_eq!(stderr, format!("{message}\n"));
    }
}
