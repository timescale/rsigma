//! Run the daemon inside a host process.

use std::net::SocketAddr;
use std::time::Duration;

use clap::FromArgMatches;
use tokio::sync::{mpsc, oneshot};

use crate::commands::{DaemonArgs, run_daemon_blocking};
use crate::daemon::DaemonExit;
use crate::daemon::server::{EmbeddedChannels, ShutdownSource};
use rsigma_runtime::io::embedded::RawEvent;

/// Capacities for the in-process event and result channels.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EmbedOptions {
    /// Events the input channel holds before a push blocks.
    pub input_capacity: usize,
    /// Result lines the output channel holds before the daemon waits for the
    /// host to receive them.
    pub output_capacity: usize,
}

impl Default for EmbedOptions {
    fn default() -> Self {
        EmbedOptions {
            input_capacity: 10_000,
            output_capacity: 10_000,
        }
    }
}

impl EmbedOptions {
    #[must_use]
    pub fn with_input_capacity(mut self, capacity: usize) -> Self {
        self.input_capacity = capacity;
        self
    }

    #[must_use]
    pub fn with_output_capacity(mut self, capacity: usize) -> Self {
        self.output_capacity = capacity;
        self
    }
}

/// Pushes events into an embedded daemon from any thread. Cheap to clone,
/// and holds no lock on the [`DaemonHandle`] while a push waits for room.
#[derive(Debug, Clone)]
pub struct EventPusher(mpsc::Sender<RawEvent>);

impl EventPusher {
    /// Push one event, blocking while the input queue is full.
    ///
    /// # Panics
    ///
    /// When called from inside a tokio runtime.
    pub fn push_blocking(&self, event: RawEvent) -> Result<(), DaemonExit> {
        self.0.blocking_send(event).map_err(|_| {
            DaemonExit::new(
                crate::exit_code::RUNTIME_ERROR,
                "the embedded daemon stopped accepting events",
            )
        })
    }
}

/// A running embedded daemon.
///
/// The blocking methods ([`push_blocking`](Self::push_blocking),
/// [`recv_result_timeout`](Self::recv_result_timeout),
/// [`reload`](Self::reload), and [`stop`](Self::stop)) must not be called
/// from inside a tokio runtime; async hosts use [`push`](Self::push) and
/// [`results`](Self::results) directly.
pub struct DaemonHandle {
    /// Sends events to the daemon's `embedded://` input. Clone it to push
    /// from several threads. Sends fail once the daemon stopped, or right
    /// away when it reads another input.
    pub push: mpsc::Sender<RawEvent>,
    /// Receives one message per result line of the `embedded://` output.
    pub results: mpsc::Receiver<Vec<u8>>,
    /// The bound API address, or `None` without `--api-addr` (or
    /// `daemon.api.addr`).
    pub api_addr: Option<SocketAddr>,
    reload: mpsc::Sender<()>,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<Result<(), DaemonExit>>>,
    exited: Option<Result<(), DaemonExit>>,
    wait: tokio::runtime::Runtime,
}

impl std::fmt::Debug for DaemonHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonHandle")
            .field("api_addr", &self.api_addr)
            .finish_non_exhaustive()
    }
}

impl DaemonHandle {
    /// Push one event, blocking while the input queue is full.
    ///
    /// # Panics
    ///
    /// When called from inside a tokio runtime.
    pub fn push_blocking(&self, event: RawEvent) -> Result<(), DaemonExit> {
        self.pusher().push_blocking(event)
    }

    /// A pusher that outlives borrows of this handle.
    pub fn pusher(&self) -> EventPusher {
        EventPusher(self.push.clone())
    }

    /// Receive one result if one is ready.
    pub fn try_recv_result(&mut self) -> Option<Vec<u8>> {
        self.results.try_recv().ok()
    }

    /// Receive one result, waiting at most `timeout`. `None` when the
    /// timeout passed or the daemon stopped and every result was received.
    ///
    /// # Panics
    ///
    /// When called from inside a tokio runtime.
    pub fn recv_result_timeout(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        self.wait.block_on(async {
            tokio::time::timeout(timeout, self.results.recv())
                .await
                .ok()
                .flatten()
        })
    }

    /// Ask the daemon to reload its rules.
    ///
    /// # Panics
    ///
    /// When called from inside a tokio runtime.
    pub fn reload(&self) -> Result<(), DaemonExit> {
        self.reload.blocking_send(()).map_err(|_| {
            DaemonExit::new(
                crate::exit_code::RUNTIME_ERROR,
                "the embedded daemon is no longer running",
            )
        })
    }

    /// Ask the daemon to shut down without waiting for it. It drains its
    /// pipeline into [`results`](Self::results), then exits.
    pub fn request_stop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }

    /// How the daemon ended, once its thread has exited: `Ok(())` after a
    /// requested stop or the end of its input, or the failure that stopped
    /// it. `None` while it runs.
    pub fn try_wait(&mut self) -> Option<Result<(), DaemonExit>> {
        if self.exited.is_none() && self.join.as_ref().is_some_and(|j| j.is_finished()) {
            self.exited = self.join.take().map(join_daemon);
        }
        self.exited.clone()
    }

    /// Stop the daemon and wait up to `timeout` for it to finish. Results it
    /// writes while draining stay in [`results`](Self::results). Calling it
    /// again returns the same outcome.
    pub fn stop(&mut self, timeout: Duration) -> Result<(), DaemonExit> {
        self.request_stop();
        let deadline = std::time::Instant::now() + timeout;
        while self.try_wait().is_none() {
            if std::time::Instant::now() >= deadline {
                return Err(DaemonExit::new(
                    crate::exit_code::RUNTIME_ERROR,
                    format!("daemon did not stop within {}s", timeout.as_secs()),
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.exited.clone().unwrap_or(Ok(()))
    }
}

fn join_daemon(join: std::thread::JoinHandle<Result<(), DaemonExit>>) -> Result<(), DaemonExit> {
    join.join().unwrap_or_else(|_| {
        Err(DaemonExit::new(
            crate::exit_code::RUNTIME_ERROR,
            "the daemon thread panicked",
        ))
    })
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        // Nobody reads results any more, so the drain must not wait for room.
        self.results.close();
        if let Err(error) = self.stop(Duration::from_secs(10)) {
            tracing::warn!("{error}");
        }
    }
}

/// Start the daemon in this process.
///
/// `args` are `engine daemon` arguments without the program name and
/// subcommand, parsed like the command line, so every flag and `--config`
/// works. Unless the flags or the config file choose an input, the daemon
/// reads `embedded://`; it always writes `embedded://`, next to any
/// configured outputs. It serves the HTTP API only with `--api-addr` or
/// `daemon.api.addr`.
///
/// The egress policy, the TLS client key exchange policy, and the detection
/// thread pool are process-wide: a later daemon in the same process that asks
/// for a different value fails to start.
///
/// # Example
///
/// ```rust,no_run
/// use std::time::Duration;
/// use rsigma::embed::{EmbedOptions, start};
/// use rsigma_runtime::io::embedded::RawEvent;
///
/// let mut daemon = start(
///     vec!["--rules".to_string(), "rules/".to_string()],
///     EmbedOptions::default(),
/// )
/// .unwrap();
/// daemon
///     .push_blocking(RawEvent {
///         data: br#"{"EventID":4625}"#.to_vec(),
///         event_id: None,
///     })
///     .unwrap();
/// let _ = daemon.recv_result_timeout(Duration::from_secs(2));
/// daemon.stop(Duration::from_secs(10)).unwrap();
/// ```
pub fn start(args: Vec<String>, opts: EmbedOptions) -> Result<DaemonHandle, DaemonExit> {
    if matches!(args.first().map(String::as_str), Some("engine" | "daemon")) {
        return Err(DaemonExit::new(
            crate::exit_code::USAGE_ERROR,
            "embed::start takes `engine daemon` flags without the subcommand words",
        ));
    }

    let command = <DaemonArgs as clap::Args>::augment_args(clap::Command::new("daemon"));
    let mut argv = vec!["rsigma".to_string()];
    argv.extend(args);
    let matches = command
        .try_get_matches_from(argv)
        .map_err(|error| DaemonExit::new(crate::exit_code::USAGE_ERROR, error.to_string()))?;
    let daemon_args = DaemonArgs::from_arg_matches(&matches)
        .map_err(|error| DaemonExit::new(crate::exit_code::USAGE_ERROR, error.to_string()))?;

    let (input_tx, input_rx) = mpsc::channel(opts.input_capacity.max(1));
    let (output_tx, output_rx) = mpsc::channel(opts.output_capacity.max(1));
    let (ready_tx, ready_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let embedded = EmbeddedChannels {
        input: Some(input_rx),
        output: Some(output_tx),
    };

    let join = std::thread::Builder::new()
        .name("rsigma-daemon".to_string())
        .spawn(move || {
            run_daemon_blocking(
                daemon_args,
                &matches,
                crate::output::OutputCtx::default(),
                Some(ShutdownSource::External(shutdown_rx)),
                Some(ready_tx),
                Some(embedded),
                None,
            )
        })
        .map_err(|error| {
            DaemonExit::new(
                crate::exit_code::RUNTIME_ERROR,
                format!("cannot spawn the daemon thread: {error}"),
            )
        })?;

    let ready = match ready_rx.blocking_recv() {
        Ok(ready) => ready,
        Err(_) => {
            return Err(match join_daemon(join) {
                Err(error) => error,
                Ok(()) => DaemonExit::new(
                    crate::exit_code::RUNTIME_ERROR,
                    "the daemon exited before it became ready",
                ),
            });
        }
    };
    let wait = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|error| {
            DaemonExit::new(
                crate::exit_code::RUNTIME_ERROR,
                format!("cannot build the result-wait runtime: {error}"),
            )
        })?;
    Ok(DaemonHandle {
        push: input_tx,
        results: output_rx,
        api_addr: ready.api_addr,
        reload: ready.reload,
        shutdown: Some(shutdown_tx),
        join: Some(join),
        exited: None,
        wait,
    })
}
