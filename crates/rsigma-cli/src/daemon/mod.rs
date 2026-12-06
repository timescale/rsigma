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

pub use server::run_daemon;

/// A daemon failure that stops the run with a CLI exit code.
///
/// The CLI prints the message and exits with `code`; an embedded daemon returns
/// it to its host instead, so one process can host several daemons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonExit {
    pub code: i32,
    pub message: String,
}

impl DaemonExit {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        DaemonExit {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for DaemonExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DaemonExit {}

/// Fail the daemon setup with a CLI exit code.
///
/// Setup helpers run before the async runtime, so they cannot return through
/// `run_daemon`'s `Result`. They panic with a [`DaemonExit`] payload instead;
/// `cmd_daemon` and `embed::start` catch it, so an embedded daemon reports the
/// error to its host instead of killing the process.
pub fn daemon_fail(code: i32, message: impl Into<String>) -> ! {
    std::panic::panic_any(DaemonExit::new(code, message));
}

/// Install a panic hook that stays quiet for [`DaemonExit`] payloads, which the
/// daemon wrappers report themselves.
pub fn install_exit_panic_hook() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if info.payload().downcast_ref::<DaemonExit>().is_none() {
                default(info);
            }
        }));
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn daemon_exit_display_is_message() {
        let exit = super::DaemonExit::new(2, "bad configuration");
        assert_eq!(exit.to_string(), "bad configuration");
        assert_eq!(exit.code, 2);
    }
}
