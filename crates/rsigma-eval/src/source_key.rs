//! Stable identity for a detection rule's log source.
//!
//! A [`SourceKey`] is a hash of the lowercased `(product, category, service)`
//! triple of a compiled rule's log source. It lets the correlation engine
//! track per-source event clocks without keeping the strings on every
//! detection hit, and it is stable across processes.
//!
//! [`LogSourceKey`] carries the display triple for introspection, metrics, and
//! snapshots.

use std::fmt;

use rsigma_parser::LogSource;

/// Stable hash of a rule's log source, for per-source event clocks.
///
/// The key is an FNV-1a hash of the lowercased `product`, `category`, and
/// `service` parts joined with `\u{1f}`, so it is stable across processes and
/// does not depend on the order the parts were declared in.
///
/// ```
/// use rsigma_eval::SourceKey;
/// use rsigma_parser::LogSource;
///
/// let linux = LogSource {
///     product: Some("Linux".into()),
///     category: Some("process_creation".into()),
///     ..LogSource::default()
/// };
/// let same = LogSource {
///     category: Some("process_creation".into()),
///     product: Some("linux".into()),
///     ..LogSource::default()
/// };
/// assert_eq!(SourceKey::of(&linux), SourceKey::of(&same));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceKey(u64);

impl SourceKey {
    /// Compute the key of `logsource`.
    pub fn of(logsource: &LogSource) -> SourceKey {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for (index, part) in [
            logsource.product.as_deref(),
            logsource.category.as_deref(),
            logsource.service.as_deref(),
        ]
        .into_iter()
        .enumerate()
        {
            if index > 0 {
                hash ^= 0x1f;
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            for byte in part.unwrap_or_default().trim().to_ascii_lowercase().bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        SourceKey(hash)
    }

    /// The raw hash value.
    pub fn get(self) -> u64 {
        self.0
    }

    /// Rebuild a key from a stored hash.
    pub(crate) fn from_hash(hash: u64) -> SourceKey {
        SourceKey(hash)
    }
}

/// The display form of a [`SourceKey`]: the lowercased log source triple.
///
/// ```
/// use rsigma_eval::LogSourceKey;
///
/// let key = LogSourceKey {
///     product: "linux".into(),
///     category: "process_creation".into(),
///     service: String::new(),
/// };
/// assert_eq!(key.to_string(), "linux/process_creation/");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
pub struct LogSourceKey {
    /// Lowercased product, empty when unset.
    pub product: String,
    /// Lowercased category, empty when unset.
    pub category: String,
    /// Lowercased service, empty when unset.
    pub service: String,
}

impl LogSourceKey {
    /// The display triple of `logsource`, lowercased with unset parts empty.
    pub fn of(logsource: &LogSource) -> LogSourceKey {
        let part = |value: Option<&str>| value.unwrap_or_default().trim().to_ascii_lowercase();
        LogSourceKey {
            product: part(logsource.product.as_deref()),
            category: part(logsource.category.as_deref()),
            service: part(logsource.service.as_deref()),
        }
    }
}

impl fmt::Display for LogSourceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.product, self.category, self.service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ls(product: Option<&str>, category: Option<&str>, service: Option<&str>) -> LogSource {
        LogSource {
            product: product.map(str::to_string),
            category: category.map(str::to_string),
            service: service.map(str::to_string),
            ..LogSource::default()
        }
    }

    #[test]
    fn the_key_is_case_insensitive() {
        assert_eq!(
            SourceKey::of(&ls(Some("Windows"), Some("Process_Creation"), None)),
            SourceKey::of(&ls(Some("windows"), Some("process_creation"), None))
        );
    }

    #[test]
    fn missing_parts_are_empty() {
        assert_eq!(
            SourceKey::of(&ls(None, Some("process_creation"), None)),
            SourceKey::of(&ls(Some(""), Some("process_creation"), Some("")))
        );
    }

    #[test]
    fn parts_are_positional() {
        assert_ne!(
            SourceKey::of(&ls(Some("a"), Some("b"), None)),
            SourceKey::of(&ls(Some("b"), Some("a"), None))
        );
    }

    #[test]
    fn the_display_triple_is_lowercased() {
        let key = LogSourceKey::of(&ls(Some("Windows"), Some("Security"), Some("Sysmon")));
        assert_eq!(key.to_string(), "windows/security/sysmon");
    }
}
