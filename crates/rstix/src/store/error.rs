//! Store errors.

#[cfg(feature = "store-fs")]
use std::path::Path;

/// Errors from the STIX object store.
#[non_exhaustive]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    /// Internal lock poisoned.
    #[error("store lock poisoned")]
    LockPoisoned,
    /// Query parameters are invalid.
    #[error("invalid store query: {0}")]
    InvalidQuery(String),
    /// Filesystem operation failed.
    #[error("I/O error at {path}: {message}")]
    Io {
        /// Path involved in the failure.
        path: String,
        /// OS error message.
        message: String,
    },
    /// JSON serialization or deserialization failed.
    #[error("JSON error: {0}")]
    Json(String),
    /// Object id cannot be mapped to a file name inside the store root.
    #[error("object id `{0}` cannot be stored as a file name")]
    InvalidObjectId(String),
    /// A query checked more objects and compared more indexed text than its
    /// [`StixQuery::step_limit`](super::StixQuery::step_limit) allows.
    #[error("store query exceeded its budget of {max} steps")]
    Budget {
        /// The step limit the query ran under.
        max: u64,
    },
    /// The stored form of an object would not load back under the store's parse options.
    #[error("object `{id}` would not load back from the store: {reason}")]
    NotReloadable {
        /// Object id.
        id: String,
        /// Why the stored form fails to parse.
        reason: String,
    },
}

impl StoreError {
    #[cfg(feature = "store-fs")]
    pub(crate) fn io(path: impl AsRef<Path>, err: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().display().to_string(),
            message: err.to_string(),
        }
    }
}
