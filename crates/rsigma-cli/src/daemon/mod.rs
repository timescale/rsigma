pub(crate) mod audit;
mod audit_limit;
pub(crate) mod auth;
mod batch;
pub(crate) mod bundle;
pub(crate) mod capture;
pub(crate) mod dispositions;
pub(crate) mod enrichment;
mod health;
mod host_guard;
mod instrumented_resolver;
pub(crate) mod json;
pub(crate) mod listen;
mod metrics;
#[cfg(feature = "daemon-otlp")]
mod otlp;
mod reload;
pub(crate) mod server;
mod source_reload;
mod store;
pub(crate) mod tail;
pub(crate) mod tap;
pub(crate) mod tenancy;
#[cfg(feature = "daemon-tls")]
pub(crate) mod tls;
pub(crate) mod watchlist_api;
pub(crate) mod webhook;

use std::io::Write as _;

pub use server::run_daemon;

/// A daemon failure that stops the run with a CLI exit code.
///
/// The CLI prints the message and exits with `code`; an embedded daemon returns
/// it to its host instead, so one process can host several daemons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonExit {
    pub code: i32,
    pub message: String,
    logged: bool,
}

impl DaemonExit {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        DaemonExit {
            code,
            message: message.into(),
            logged: false,
        }
    }

    /// A failure the daemon already reported through its log, which the CLI
    /// does not print a second time.
    pub(crate) fn logged(code: i32, message: impl Into<String>) -> Self {
        DaemonExit {
            logged: true,
            ..DaemonExit::new(code, message)
        }
    }

    /// Print the message to stderr unless the log already carries it.
    pub(crate) fn report(&self) {
        if !self.logged && !self.message.is_empty() {
            let _ = writeln!(std::io::stderr(), "{}", self.message);
        }
    }
}

impl std::fmt::Display for DaemonExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DaemonExit {}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use clap::FromArgMatches;
    use tokio::sync::{mpsc, oneshot};

    use super::DaemonExit;
    use super::server::{EmbeddedChannels, ShutdownSource};

    #[test]
    fn daemon_exit_display_is_message() {
        let exit = DaemonExit::new(2, "bad configuration");
        assert_eq!(exit.to_string(), "bad configuration");
        assert_eq!(exit.code, 2);
    }

    fn rules_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("rule.yml"),
            "title: t\nlogsource:\n  product: test\ndetection:\n  selection:\n    a: 1\n  condition: selection\n",
        )
        .unwrap();
        dir
    }

    type Fatal = (mpsc::Sender<DaemonExit>, mpsc::Receiver<DaemonExit>);

    /// Run a daemon on its own thread with external shutdown, reading and
    /// writing embedded channels, and wait until it is ready.
    fn spawn_daemon(
        rules: &std::path::Path,
        fatal: Option<Fatal>,
    ) -> (
        oneshot::Sender<()>,
        std::thread::JoinHandle<Result<(), DaemonExit>>,
    ) {
        let argv = [
            "rsigma",
            "--rules",
            rules.to_str().unwrap(),
            "--input",
            "embedded://",
            "--output",
            "embedded://",
        ];
        let command =
            <crate::commands::DaemonArgs as clap::Args>::augment_args(clap::Command::new("daemon"));
        let matches = command.try_get_matches_from(argv).unwrap();
        let args = crate::commands::DaemonArgs::from_arg_matches(&matches).unwrap();
        let (_input_tx, input_rx) = mpsc::channel(4);
        let (output_tx, _output_rx) = mpsc::channel(4);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let join = std::thread::spawn(move || {
            let _keep = (_input_tx, _output_rx);
            crate::commands::run_daemon_blocking(
                args,
                &matches,
                crate::output::OutputCtx::default(),
                Some(ShutdownSource::External(shutdown_rx)),
                Some(ready_tx),
                Some(EmbeddedChannels {
                    input: Some(input_rx),
                    output: Some(output_tx),
                }),
                fatal,
            )
        });
        ready_rx.blocking_recv().expect("daemon became ready");
        (shutdown_tx, join)
    }

    fn join_within(
        join: std::thread::JoinHandle<Result<(), DaemonExit>>,
        limit: Duration,
    ) -> Result<(), DaemonExit> {
        let deadline = std::time::Instant::now() + limit;
        while !join.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "daemon did not stop within {limit:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        join.join().unwrap()
    }

    #[test]
    fn external_shutdown_stops_without_signals() {
        let rules = rules_dir();
        let (shutdown, join) = spawn_daemon(rules.path(), None);
        shutdown.send(()).unwrap();
        assert_eq!(join_within(join, Duration::from_secs(5)), Ok(()));
    }

    #[test]
    fn fatal_task_error_is_returned() {
        let rules = rules_dir();
        let (fatal_tx, fatal_rx) = mpsc::channel(4);
        let (_shutdown, join) = spawn_daemon(rules.path(), Some((fatal_tx.clone(), fatal_rx)));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let source = tokio::spawn(async { panic!("source failed") });
            super::server::watch_task("event source", source, fatal_tx)
                .await
                .unwrap();
        });
        let exit = join_within(join, Duration::from_secs(5)).unwrap_err();
        assert_eq!(exit.code, crate::exit_code::RUNTIME_ERROR);
        assert_eq!(
            exit.message,
            "the event source task panicked: source failed"
        );
    }
}
