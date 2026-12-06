//! The `rsigma.Daemon` binding over the embedded daemon.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList};
use rsigma::embed::{
    DaemonExit, DaemonHandle, EmbedOptions, EmbeddedEvent, EventPusher, start as embed_start,
};

use crate::errors::DaemonError;

/// The result lines a stopped daemon wrote while draining, and its exit code
/// and message when it did not end cleanly.
type StopOutcome = (Vec<Py<PyBytes>>, Option<i32>, Option<String>);

/// How often a blocking receive checks whether the daemon has exited.
const POLL: Duration = Duration::from_millis(10);

#[pyclass]
pub(crate) struct _DaemonCore {
    handle: Mutex<Option<DaemonHandle>>,
}

#[pymethods]
impl _DaemonCore {
    #[new]
    fn new() -> Self {
        _DaemonCore {
            handle: Mutex::new(None),
        }
    }

    fn start(
        &self,
        py: Python<'_>,
        args: Vec<String>,
        input_capacity: usize,
        output_capacity: usize,
    ) -> PyResult<()> {
        let previous = {
            let mut guard = self.lock();
            if guard
                .as_mut()
                .is_some_and(|handle| handle.try_wait().is_none())
            {
                return Err(daemon_error(DaemonExit::new(
                    rsigma::exit_code::USAGE_ERROR,
                    "the daemon is already running",
                )));
            }
            guard.take()
        };
        let options = EmbedOptions::default()
            .with_input_capacity(input_capacity)
            .with_output_capacity(output_capacity);
        let handle = py
            .detach(move || {
                drop(previous);
                embed_start(args, options)
            })
            .map_err(daemon_error)?;
        *self.lock() = Some(handle);
        Ok(())
    }

    #[pyo3(signature = (data, event_id=None))]
    fn push(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        event_id: Option<String>,
    ) -> PyResult<()> {
        let event = EmbeddedEvent {
            data: bytes(data)?,
            event_id,
        };
        let pusher = self.pusher()?;
        if py.detach(|| pusher.push_blocking(event)).is_err() {
            return Err(self.stopped());
        }
        Ok(())
    }

    fn push_many(&self, py: Python<'_>, events: &Bound<'_, PyList>) -> PyResult<()> {
        let events = events
            .iter()
            .map(|item| {
                Ok(EmbeddedEvent {
                    data: bytes(&item)?,
                    event_id: None,
                })
            })
            .collect::<PyResult<Vec<_>>>()?;
        let pusher = self.pusher()?;
        let sent = py.detach(|| {
            events
                .into_iter()
                .try_for_each(|event| pusher.push_blocking(event))
        });
        if sent.is_err() {
            return Err(self.stopped());
        }
        Ok(())
    }

    /// Wait up to `timeout_secs` for the first result line (not at all when
    /// `None`), then return every line that is ready. Raises the daemon's
    /// failure once it exited with one and every line was received.
    #[pyo3(signature = (timeout_secs=None))]
    fn recv(&self, py: Python<'_>, timeout_secs: Option<f64>) -> PyResult<Vec<Py<PyBytes>>> {
        let deadline = timeout_secs.map(|seconds| Instant::now() + duration(seconds));
        let (lines, exit) = py.detach(|| {
            let mut lines = Vec::new();
            loop {
                let exit = {
                    let mut guard = self.lock();
                    let Some(handle) = guard.as_mut() else {
                        return (lines, None);
                    };
                    let exit = handle.try_wait();
                    while let Some(line) = handle.try_recv_result() {
                        lines.push(line);
                    }
                    exit
                };
                if !lines.is_empty() || exit.is_some() {
                    return (lines, exit);
                }
                match deadline {
                    Some(deadline) if Instant::now() < deadline => std::thread::sleep(POLL),
                    _ => return (lines, None),
                }
            }
        });
        if lines.is_empty()
            && let Some(Err(exit)) = exit
        {
            return Err(daemon_error(exit));
        }
        Ok(to_py(py, lines))
    }

    fn reload(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| {
            let guard = self.lock();
            let handle = guard.as_ref().ok_or_else(not_running)?;
            handle.reload()
        })
        .map_err(daemon_error)
    }

    /// Stop the daemon, wait up to `timeout_secs`, and return the result
    /// lines it wrote while draining with its exit code and message, which
    /// are `None` when it ended cleanly. A daemon that is not running returns
    /// no lines and a clean exit.
    fn stop(&self, py: Python<'_>, timeout_secs: f64) -> StopOutcome {
        let Some(mut handle) = self.lock().take() else {
            return (Vec::new(), None, None);
        };
        let deadline = Instant::now() + duration(timeout_secs);
        let (lines, outcome) = py.detach(move || {
            handle.request_stop();
            let mut lines = Vec::new();
            loop {
                while let Some(line) = handle.try_recv_result() {
                    lines.push(line);
                }
                if handle.try_wait().is_some() {
                    while let Some(line) = handle.try_recv_result() {
                        lines.push(line);
                    }
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
                if let Some(line) = handle.recv_result_timeout(POLL) {
                    lines.push(line);
                }
            }
            let outcome = handle.stop(deadline.saturating_duration_since(Instant::now()));
            (lines, outcome)
        });
        let (code, message) = match outcome {
            Ok(()) => (None, None),
            Err(exit) => (Some(exit.code), Some(exit.message)),
        };
        (to_py(py, lines), code, message)
    }

    fn api_addr(&self) -> Option<String> {
        self.lock()
            .as_ref()
            .and_then(|handle| handle.api_addr)
            .map(|addr| addr.to_string())
    }

    fn running(&self) -> bool {
        self.lock()
            .as_mut()
            .is_some_and(|handle| handle.try_wait().is_none())
    }
}

impl _DaemonCore {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<DaemonHandle>> {
        self.handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A pusher for the daemon's input, so a blocked push holds no lock that
    /// receiving or stopping needs.
    fn pusher(&self) -> PyResult<EventPusher> {
        let mut guard = self.lock();
        let handle = guard.as_mut().ok_or_else(|| daemon_error(not_running()))?;
        if let Some(exit) = handle.try_wait() {
            return Err(daemon_error(exit.err().unwrap_or_else(not_running)));
        }
        Ok(handle.pusher())
    }

    /// The error for a push the daemon no longer accepts: the failure it
    /// exited with, or that it is not running.
    fn stopped(&self) -> PyErr {
        let exit = self.lock().as_mut().and_then(DaemonHandle::try_wait);
        daemon_error(match exit {
            Some(Err(exit)) => exit,
            _ => DaemonExit::new(
                rsigma::exit_code::RUNTIME_ERROR,
                "the daemon stopped accepting events",
            ),
        })
    }
}

fn duration(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or(Duration::ZERO)
}

fn to_py(py: Python<'_>, lines: Vec<Vec<u8>>) -> Vec<Py<PyBytes>> {
    lines
        .into_iter()
        .map(|line| PyBytes::new(py, &line).unbind())
        .collect()
}

fn not_running() -> DaemonExit {
    DaemonExit::new(
        rsigma::exit_code::RUNTIME_ERROR,
        "the daemon is not running",
    )
}

fn daemon_error(exit: DaemonExit) -> PyErr {
    Python::attach(|py| {
        let error = DaemonError::new_err(exit.message);
        match error.value(py).setattr("code", exit.code) {
            Ok(()) => error,
            Err(failure) => failure,
        }
    })
}

fn bytes(value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(bytes.as_bytes().to_vec());
    }
    if let Ok(text) = value.extract::<String>() {
        return Ok(text.into_bytes());
    }
    Err(PyTypeError::new_err("event must be bytes or str"))
}
