//! Shared helpers and fixture constants for CLI integration tests.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::{Command as StdCommand, Stdio};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use assert_cmd::Command;
use tempfile::NamedTempFile;

/// The `rsigma` binary, recording the files it writes at project-chosen
/// paths in a scratch state directory instead of the developer's own.
#[allow(deprecated)]
pub fn rsigma() -> Command {
    let mut command = Command::cargo_bin("rsigma").expect("binary not found");
    command.env(
        "XDG_STATE_HOME",
        std::env::temp_dir().join("rsigma-test-state"),
    );
    command
}

/// `rsigma()` isolated from the developer's user config and `RSIGMA_*`
/// environment, for tests whose result depends on config discovery.
pub fn rsigma_isolated() -> Command {
    let home = std::env::temp_dir().join("rsigma-isolated-home");
    let mut command = rsigma();
    command
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local").join("state"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("RSIGMA_") {
            command.env_remove(key);
        }
    }
    command
}

/// Path to the freshly-built `rsigma` binary for tests that need to spawn
/// it directly via `std::process::Command` (long-running daemon processes).
pub fn rsigma_bin() -> String {
    assert_cmd::cargo::cargo_bin("rsigma")
        .to_str()
        .unwrap()
        .to_string()
}

/// Assert that `finding` conforms to the committed OCSF conformance schema for
/// its `class_uid` and `metadata.version`.
pub fn validate_ocsf_finding(finding: &serde_json::Value) {
    let class_uid = finding["class_uid"]
        .as_i64()
        .expect("finding has a class_uid");
    let version = finding["metadata"]["version"]
        .as_str()
        .expect("finding has a metadata.version");
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../rsigma-runtime/tests/fixtures/ocsf/{version}/class_{class_uid}.schema.json"
    ));
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&schema_path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).expect("conformance schema must compile");
    let errors: Vec<String> = validator
        .iter_errors(finding)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "finding is not a conformant class-{class_uid} finding: {errors:#?}"
    );
}

/// Write `contents` to a temporary file with the given suffix and return it.
pub fn temp_file(suffix: &str, contents: &str) -> NamedTempFile {
    let mut f = tempfile::Builder::new().suffix(suffix).tempfile().unwrap();
    f.write_all(contents.as_bytes()).unwrap();
    f.flush().unwrap();
    f
}

/// Compare `actual` with `tests/golden/<rel>`, rewriting the golden first
/// when `RSIGMA_UPDATE_GOLDEN` is set.
pub fn assert_golden(rel: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(rel);
    if std::env::var_os("RSIGMA_UPDATE_GOLDEN").is_some() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, actual)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
        .replace("\r\n", "\n");
    assert_eq!(
        actual,
        expected,
        "golden mismatch for {}; rerun with RSIGMA_UPDATE_GOLDEN=1",
        path.display()
    );
}

/// Compare `actual` with `tests/golden/<rel>` as JSON values, so object key
/// order does not depend on whether `serde_json/preserve_order` is unified
/// into the build.
pub fn assert_json_golden(rel: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(rel);
    if std::env::var_os("RSIGMA_UPDATE_GOLDEN").is_some() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, actual)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let actual: serde_json::Value =
        serde_json::from_str(actual).unwrap_or_else(|e| panic!("actual is not JSON: {e}"));
    let expected: serde_json::Value =
        serde_json::from_str(&expected).unwrap_or_else(|e| panic!("golden is not JSON: {e}"));
    assert_eq!(
        actual,
        expected,
        "golden mismatch for {}; rerun with RSIGMA_UPDATE_GOLDEN=1",
        path.display()
    );
}

// ---------------------------------------------------------------------------
// Daemon HTTP process helper
// ---------------------------------------------------------------------------

/// Events the spawn handshake waits for from the daemon's stderr.
enum StartupEvent {
    ApiAddr(String),
    SinkStarted,
}

/// Prefer a graceful SIGINT so instrumented daemon children can flush LLVM
/// coverage counters. `Child::kill` is SIGKILL on Unix and leaves empty or
/// header-corrupt `.profraw` files that make `cargo llvm-cov` profile merges
/// fail with "invalid instrumentation profile data (file header is corrupt)".
///
/// Falls back to `Child::kill` after `timeout` (or immediately on non-Unix).
pub fn terminate_child(child: &mut std::process::Child, timeout: Duration) {
    #[cfg(unix)]
    {
        let _ = StdCommand::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status();
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(None) | Err(_) => break,
            }
        }
    }
    // Windows has no SIGINT path above; keep the signature stable for callers.
    #[cfg(not(unix))]
    let _ = timeout;
    let _ = child.kill();
    let _ = child.wait();
}

/// Scope guard that owns a `Child` and kills + waits on drop. Used during
/// daemon startup so that a handshake panic does not leak a daemon process.
struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn as_child_mut(&mut self) -> &mut std::process::Child {
        self.0.as_mut().expect("guard already disarmed")
    }

    fn disarm(mut self) -> std::process::Child {
        self.0.take().expect("guard already disarmed")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            // Startup may not have installed signal handlers yet; keep this
            // path hard-kill so a failed handshake cannot hang the suite.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A live `rsigma engine daemon` subprocess with a known API address. Killed and
/// reaped on drop.
pub struct DaemonProcess {
    child: std::process::Child,
    api_addr: String,
    stderr: Arc<Mutex<Vec<String>>>,
}

impl DaemonProcess {
    /// Spawn `rsigma` with `args` and block until the daemon's HTTP API
    /// is actually accepting connections.
    ///
    /// The startup handshake:
    /// 1. Drain stdout in a background thread so a busy sink can never fill
    ///    the OS pipe buffer and block the daemon on its own write.
    /// 2. Read stderr in a background thread, forwarding the
    ///    `API server listening` and `Sink started` log lines over a
    ///    channel.
    /// 3. Wait for both events, with a 10s deadline.
    /// 4. Probe the listening TCP socket with `connect_timeout` in a 5s,
    ///    25ms-tick retry loop. `Sink started` is emitted just before
    ///    `axum::serve` enters its accept loop, so the log line alone is
    ///    not a sufficient readiness signal.
    ///
    /// Any panic during the handshake is caught by `ChildGuard`, which
    /// kills + waits on the daemon process so we never leak one.
    pub fn spawn(args: &[&str]) -> Self {
        Self::spawn_with_env(args, &[])
    }

    /// Like [`DaemonProcess::spawn`] but also sets environment variables on the
    /// daemon child. Used to exercise `${ENV_VAR}` template interpolation
    /// (e.g. webhook header secrets) without mutating the test process env.
    pub fn spawn_with_env(args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut command = StdCommand::new(rsigma_bin());
        command.args(args).envs(env.iter().copied());
        Self::spawn_command(command)
    }

    /// Like [`DaemonProcess::spawn`] but runs a caller-built `rsigma`
    /// command, for tests that also set the working directory.
    pub fn spawn_command(mut command: StdCommand) -> Self {
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn rsigma engine daemon");
        let mut guard = ChildGuard(Some(child));

        if let Some(stdout) = guard.as_child_mut().stdout.take() {
            std::thread::spawn(move || {
                let mut sink = std::io::sink();
                let _ = std::io::copy(&mut BufReader::new(stdout), &mut sink);
            });
        }

        let stderr = guard.as_child_mut().stderr.take().unwrap();
        let stderr_lines = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = std::sync::mpsc::channel::<StartupEvent>();
        let collected = stderr_lines.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { return };
                if line.contains("API server listening")
                    && let Some(addr) = extract_addr(&line)
                {
                    let _ = tx.send(StartupEvent::ApiAddr(addr));
                }
                if line.contains("Sink started") {
                    let _ = tx.send(StartupEvent::SinkStarted);
                }
                collected.lock().unwrap().push(line);
            }
        });

        let mut api_addr = String::new();
        let mut sink_started = false;
        let handshake_timeout = Duration::from_secs(10);
        let handshake_deadline = Instant::now() + handshake_timeout;
        while !sink_started || api_addr.is_empty() {
            let remaining = handshake_deadline
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::ZERO);
            match rx.recv_timeout(remaining) {
                Ok(StartupEvent::ApiAddr(addr)) => api_addr = addr,
                Ok(StartupEvent::SinkStarted) => sink_started = true,
                Err(error) => {
                    let outcome = match error {
                        RecvTimeoutError::Timeout => {
                            format!("did not finish startup within {handshake_timeout:?}")
                        }
                        RecvTimeoutError::Disconnected => "exited during startup".to_owned(),
                    };
                    let stderr = stderr_lines.lock().unwrap().join("\n");
                    panic!(
                        "daemon {outcome} (api_addr={api_addr:?}, sink_started={sink_started}); stderr:\n{stderr}"
                    );
                }
            }
        }

        // The daemon may log a wildcard bind address like `0.0.0.0:PORT`
        // (or `[::]:PORT`). Connecting to a wildcard address returns
        // `WSAEADDRNOTAVAIL` on Windows. Linux and macOS silently treat
        // it as loopback, so the same test was green there. Rewrite the
        // recorded address to the loopback equivalent before probing
        // and before exposing it via `url()`; the daemon listens on
        // every interface so loopback is always reachable.
        let api_addr = rewrite_wildcard_to_loopback(api_addr);

        let socket: std::net::SocketAddr = api_addr
            .parse()
            .unwrap_or_else(|e| panic!("invalid api_addr {api_addr:?}: {e}"));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if TcpStream::connect_timeout(&socket, Duration::from_millis(200)).is_ok() {
                return Self {
                    child: guard.disarm(),
                    api_addr,
                    stderr: stderr_lines,
                };
            }
            if Instant::now() >= deadline {
                panic!("daemon API at {api_addr} never became reachable within 5s");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// Spawn `rsigma engine daemon -r RULE --input http --api-addr 127.0.0.1:0`.
    pub fn spawn_http(rule_path: &str) -> Self {
        Self::spawn(&[
            "engine",
            "daemon",
            "-r",
            rule_path,
            "--input",
            "http",
            "--api-addr",
            "127.0.0.1:0",
        ])
    }

    /// Spawn the daemon in HTTP-input mode with extra CLI flags appended
    /// after the standard scaffolding (`-r`, `--input http`,
    /// `--api-addr 127.0.0.1:0`). Useful for opt-in flags like
    /// `--observe-fields` that integration tests need to exercise.
    pub fn spawn_http_with_args(rule_path: &str, extra_args: &[&str]) -> Self {
        let mut args = vec![
            "engine",
            "daemon",
            "-r",
            rule_path,
            "--input",
            "http",
            "--api-addr",
            "127.0.0.1:0",
        ];
        args.extend_from_slice(extra_args);
        Self::spawn(&args)
    }

    /// Like [`DaemonProcess::spawn_http_with_args`] but also sets environment
    /// variables on the daemon child.
    pub fn spawn_http_with_args_env(
        rule_path: &str,
        extra_args: &[&str],
        env: &[(&str, &str)],
    ) -> Self {
        let mut args = vec![
            "engine",
            "daemon",
            "-r",
            rule_path,
            "--input",
            "http",
            "--api-addr",
            "127.0.0.1:0",
        ];
        args.extend_from_slice(extra_args);
        Self::spawn_with_env(&args, env)
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.api_addr)
    }

    /// Convenience constructor that returns an `https://...` URL.
    pub fn https_url(&self, path: &str) -> String {
        format!("https://{}{path}", self.api_addr)
    }

    pub fn api_addr(&self) -> &str {
        &self.api_addr
    }

    /// The daemon's stderr log lines read so far.
    pub fn stderr_lines(&self) -> Vec<String> {
        self.stderr.lock().unwrap().clone()
    }

    fn kill(&mut self) {
        terminate_child(&mut self.child, Duration::from_secs(5));
    }
}

/// Spawn the daemon and return either a `DaemonProcess` on success or the
/// stderr line that caused the failure on a hard startup error.
///
/// Use this when a test wants to assert that a misconfigured invocation
/// (e.g. plaintext bind on `0.0.0.0` without `--allow-plaintext`) refuses
/// to start with a specific error message.
pub fn spawn_expect_failure(args: &[&str], deadline: Duration) -> String {
    spawn_expect_failure_with_env(args, &[], deadline)
}

/// Like [`spawn_expect_failure`], with extra environment variables.
#[allow(dead_code)]
pub fn spawn_expect_failure_with_env(
    args: &[&str],
    env: &[(&str, &str)],
    deadline: Duration,
) -> String {
    let mut child = StdCommand::new(rsigma_bin())
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn rsigma engine daemon");

    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { return };
            let _ = tx.send(line);
        }
    });

    let end = Instant::now() + deadline;
    let mut collected = Vec::new();
    while Instant::now() < end {
        let remaining = end
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        match rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
            Ok(line) => {
                collected.push(line);
            }
            Err(_) => continue,
        }
    }
    terminate_child(&mut child, Duration::from_secs(2));
    // The child may exit before the reader thread forwards its final
    // lines, so drain what is still in flight. `wait()` closed the
    // pipe, so the reader thread hits EOF and drops the sender, which
    // makes `recv_timeout` return `Disconnected` once the channel is
    // empty. The timeout is only a safety net.
    while let Ok(line) = rx.recv_timeout(Duration::from_secs(1)) {
        collected.push(line);
    }
    collected.join("\n")
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Extract the `addr` field from a structured JSON log line of the form
/// `{"fields":{"message":"API server listening","addr":"127.0.0.1:PORT"},...}`.
fn extract_addr(line: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|v| v["fields"]["addr"].as_str().map(|s| s.to_string()))
}

/// Rewrite a wildcard bind address (`0.0.0.0:PORT` or `[::]:PORT`) to the
/// loopback equivalent. Connecting to a wildcard works on Linux/macOS
/// (silently routed to loopback) but fails with `WSAEADDRNOTAVAIL` on
/// Windows, which made `public_bind_with_allow_plaintext_starts` flake
/// only on Windows CI before this rewrite.
fn rewrite_wildcard_to_loopback(addr: String) -> String {
    match addr.parse::<std::net::SocketAddr>() {
        Ok(parsed) if parsed.ip().is_unspecified() => {
            let port = parsed.port();
            match parsed {
                std::net::SocketAddr::V4(_) => format!("127.0.0.1:{port}"),
                std::net::SocketAddr::V6(_) => format!("[::1]:{port}"),
            }
        }
        _ => addr,
    }
}

// ---------------------------------------------------------------------------
// HTTP and polling helpers
// ---------------------------------------------------------------------------

/// GET `url`. Returns (status, body) for any HTTP response code
/// (including 4xx/5xx with their JSON error bodies). Panics on transport
/// errors only.
pub fn http_get(url: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent.get(url).call().expect("HTTP GET failed");
    let status = resp.status().as_u16();
    let body = resp.into_body().read_to_string().unwrap();
    (status, body)
}

/// POST `body` to `url`. Returns (status, body) for both ok and
/// `StatusCode` responses; panics on transport errors.
pub fn http_post(url: &str, body: &str) -> (u16, String) {
    match ureq::post(url).send(body) {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.into_body().read_to_string().unwrap();
            (status, body)
        }
        Err(ureq::Error::StatusCode(code)) => (code, String::new()),
        Err(e) => panic!("HTTP POST failed: {e}"),
    }
}

/// DELETE `url`. Returns (status, body) for any HTTP response code
/// (including 4xx/5xx with their JSON error bodies). Panics on transport
/// errors only.
pub fn http_delete(url: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent.delete(url).call().expect("HTTP DELETE failed");
    let status = resp.status().as_u16();
    let body = resp.into_body().read_to_string().unwrap();
    (status, body)
}

/// GET `url` with a bearer token. Returns (status, body) for any HTTP
/// response code; panics on transport errors only.
#[allow(dead_code)]
pub fn http_get_bearer(url: &str, token: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .get(url)
        .header("authorization", format!("Bearer {token}"))
        .call()
        .expect("HTTP GET failed");
    let status = resp.status().as_u16();
    let body = resp.into_body().read_to_string().unwrap();
    (status, body)
}

/// POST `body` to `url` with a bearer token. Returns (status, body) for any
/// HTTP response code; panics on transport errors only.
#[allow(dead_code)]
pub fn http_post_bearer(url: &str, token: &str, body: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .post(url)
        .header("authorization", format!("Bearer {token}"))
        .send(body)
        .expect("HTTP POST failed");
    let status = resp.status().as_u16();
    let body = resp.into_body().read_to_string().unwrap();
    (status, body)
}

/// DELETE `url` with a bearer token. Returns (status, body) for any HTTP
/// response code; panics on transport errors only.
#[allow(dead_code)]
pub fn http_delete_bearer(url: &str, token: &str) -> (u16, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .delete(url)
        .header("authorization", format!("Bearer {token}"))
        .call()
        .expect("HTTP DELETE failed");
    let status = resp.status().as_u16();
    let body = resp.into_body().read_to_string().unwrap();
    (status, body)
}

/// Spawn the daemon and return its exit status, killing it when `deadline`
/// elapses.
pub fn spawn_expect_exit(args: &[&str], deadline: Duration) -> std::process::ExitStatus {
    let mut child = StdCommand::new(rsigma_bin())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn rsigma engine daemon");

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if start.elapsed() > deadline {
            terminate_child(&mut child, Duration::from_secs(2));
            panic!("daemon did not exit within {deadline:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Make sure a reload starts after this call. A 429 means reloads are already
/// queued (the file watcher may have queued them for the same write), and a
/// queued reload has not started yet, so it reads the current files too.
pub fn retry_reload(daemon: &DaemonProcess) {
    for _ in 0..10 {
        let (status, _) = http_post(&daemon.url("/api/v1/reload"), "");
        if status == 200 || status == 429 {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("reload failed after retries");
}

/// Read and parse the daemon `/api/v1/status` payload.
pub fn read_status(daemon: &DaemonProcess) -> serde_json::Value {
    let (_, body) = http_get(&daemon.url("/api/v1/status"));
    serde_json::from_str(&body).expect("status should be valid JSON")
}

/// Poll `/api/v1/status` until `pred` holds, returning the matching payload.
pub fn wait_for_status(
    daemon: &DaemonProcess,
    deadline: Duration,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let end = Instant::now() + deadline;
    loop {
        let v = read_status(daemon);
        if pred(&v) {
            return v;
        }
        if Instant::now() >= end {
            panic!("status condition not met within {deadline:?}: {v}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Like [`wait_for_status`] but returns whether the condition was observed
/// instead of panicking.
pub fn observe_status(
    daemon: &DaemonProcess,
    deadline: Duration,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> bool {
    let end = Instant::now() + deadline;
    loop {
        if pred(&read_status(daemon)) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Post `payload` repeatedly until `detection_matches` reaches `target` or the
/// deadline elapses. Robust to asynchronous reloads and re-resolution: events
/// posted before the rebuilt engine is live simply do not match.
pub fn wait_for_detections(
    daemon: &DaemonProcess,
    payload: &str,
    target: u64,
    deadline: Duration,
) -> serde_json::Value {
    let end = Instant::now() + deadline;
    loop {
        http_post(&daemon.url("/api/v1/events"), payload);
        std::thread::sleep(Duration::from_millis(100));
        let v = read_status(daemon);
        if v["detection_matches"].as_u64().unwrap_or(0) >= target {
            return v;
        }
        if Instant::now() >= end {
            panic!("detection_matches did not reach {target} within {deadline:?}: {v}");
        }
    }
}

/// Total source-resolution activity (resolves + errors) reported by the daemon.
pub fn resolve_activity(v: &serde_json::Value) -> u64 {
    let ds = &v["dynamic_sources"];
    ds["resolves_total"].as_u64().unwrap_or(0) + ds["errors_total"].as_u64().unwrap_or(0)
}

/// Write `content` to `path` and flush it, so a file watcher sees the change.
pub fn write_source_file(path: &std::path::Path, content: &str) {
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(content.as_bytes()).unwrap();
    f.flush().unwrap();
    f.sync_all().unwrap();
}

/// Poll `check` every 50ms until it returns `Some(value)` or `deadline`
/// elapses. Use this in place of fixed sleeps when you want to wait for a
/// specific observable condition.
pub fn poll_until<T>(deadline: Duration, mut check: impl FnMut() -> Option<T>) -> Option<T> {
    let end = Instant::now() + deadline;
    loop {
        if let Some(v) = check() {
            return Some(v);
        }
        if Instant::now() >= end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The `id` of [`SIMPLE_RULE`].
pub const SIMPLE_RULE_ID: &str = "00000000-0000-0000-0000-000000000001";

/// A `POST /api/v1/silences` body that passes the default silence limits: a
/// `rule =` matcher on [`SIMPLE_RULE_ID`] and an `ends_at` one hour out.
pub fn bounded_silence(comment: &str) -> String {
    let ends_at = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    serde_json::json!({
        "matchers": [{ "selector": "rule", "op": "=", "value": SIMPLE_RULE_ID }],
        "ends_at": ends_at,
        "comment": comment,
        "created_by": "tests",
    })
    .to_string()
}

pub const SIMPLE_RULE: &str = r#"
title: Test Rule
id: 00000000-0000-0000-0000-000000000001
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        CommandLine|contains: "malware"
    condition: selection
level: high
"#;

pub const PIPELINE_YAML: &str = r#"
name: test-pipeline
priority: 10
transformations:
  - type: field_name_mapping
    mapping:
      CommandLine: process.command_line
"#;
