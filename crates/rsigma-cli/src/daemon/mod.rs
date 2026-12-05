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
