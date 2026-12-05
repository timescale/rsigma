//! Maintenance windows that suppress or defer correlation alerts.
//!
//! A window names a correlation by id, name, or title, or matches an exact
//! group-key subset. Times are compared with the tenant's event-time clock, so
//! a replay honors historic windows.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::tenant::TenantId;

/// Largest number of rules a window may name.
pub const MAX_MAINTENANCE_RULES: usize = 32;
/// Largest number of group-key pairs a window may match.
pub const MAX_MAINTENANCE_GROUP_PAIRS: usize = 32;
/// Longest string a window field may hold.
pub const MAX_MAINTENANCE_STRING_BYTES: usize = 256;
/// Longest comment a window may carry.
pub const MAX_MAINTENANCE_COMMENT_BYTES: usize = 4096;

/// Where a maintenance window came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceOrigin {
    /// Loaded from the maintenance file and replaced on reload.
    Static,
    /// Created over the API and persisted in the correlation snapshot.
    Api,
}

/// One maintenance window.
///
/// ```
/// use rsigma_eval::{MaintenanceOrigin, MaintenanceWindow};
///
/// let window = MaintenanceWindow {
///     id: "db-patching".into(),
///     tenant: None,
///     rules: vec!["Host stopped sending heartbeats".into()],
///     group: vec![("host.id".into(), "db-01".into())],
///     starts_at: Some(1_765_512_000),
///     ends_at: Some(1_765_519_200),
///     comment: Some("monthly patching".into()),
///     created_by: Some("ops".into()),
///     origin: MaintenanceOrigin::Static,
/// };
/// assert!(window.validate().is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceWindow {
    /// Stable identifier, unique across origins.
    pub id: String,
    /// Tenant the window applies to. `None` applies to every tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantId>,
    /// Correlation ids, names, or titles the window applies to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Exact group-key field values the window matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group: Vec<(String, String)>,
    /// Start of the one-off window, in epoch seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<i64>,
    /// End of the one-off window, in epoch seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<i64>,
    /// Free-form comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Who created the window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Where the window came from.
    pub origin: MaintenanceOrigin,
}

impl MaintenanceWindow {
    /// Validate the window's selector, bounds, and sizes.
    pub fn validate(&self) -> Result<(), MaintenanceError> {
        if self.id.is_empty() {
            return Err(MaintenanceError::EmptyId);
        }
        check_len(&self.id, "id")?;
        if self.rules.is_empty() && self.group.is_empty() {
            return Err(MaintenanceError::EmptySelector);
        }
        if self.rules.len() > MAX_MAINTENANCE_RULES {
            return Err(MaintenanceError::TooManyRules(self.rules.len()));
        }
        if self.group.len() > MAX_MAINTENANCE_GROUP_PAIRS {
            return Err(MaintenanceError::TooManyGroupPairs(self.group.len()));
        }
        for rule in &self.rules {
            check_len(rule, "rule")?;
        }
        let mut seen = HashSet::new();
        for (field, value) in &self.group {
            check_len(field, "group field")?;
            check_len(value, "group value")?;
            if !seen.insert(field.as_str()) {
                return Err(MaintenanceError::DuplicateGroupField(field.clone()));
            }
        }
        if let Some(comment) = &self.comment
            && comment.len() > MAX_MAINTENANCE_COMMENT_BYTES
        {
            return Err(MaintenanceError::CommentTooLong(comment.len()));
        }
        if let Some(created_by) = &self.created_by {
            check_len(created_by, "created_by")?;
        }
        match (self.starts_at, self.ends_at) {
            (Some(start), Some(end)) if start < end => {}
            (Some(_), Some(_)) => return Err(MaintenanceError::InvalidBounds),
            _ => return Err(MaintenanceError::MissingBounds),
        }
        Ok(())
    }

    /// Whether the window matches a correlation and its group.
    ///
    /// `identity` is the correlation's id, name, and title; `group` is the
    /// resolved group-key fields.
    pub fn matches(
        &self,
        tenant: Option<&TenantId>,
        identity: &[&str],
        group: &[(String, String)],
    ) -> bool {
        if self.tenant.as_ref() != tenant {
            return false;
        }
        let rules_match = self
            .rules
            .iter()
            .any(|rule| identity.iter().any(|key| key == rule));
        let group_match = !self.group.is_empty()
            && self
                .group
                .iter()
                .all(|(field, value)| group.iter().any(|(f, v)| f == field && v == value));
        rules_match || group_match
    }

    /// The window's inclusive occurrence, when it is a one-off window.
    pub fn occurrence(&self) -> Option<(i64, i64)> {
        match (self.starts_at, self.ends_at) {
            (Some(start), Some(end)) => Some((start, end)),
            _ => None,
        }
    }

    /// Whether the one-off occurrence overlaps the inclusive interval
    /// `[lo, hi]`, returning its bounds when it does.
    pub fn overlap(&self, lo: i64, hi: i64) -> Option<(i64, i64)> {
        let (start, end) = self.occurrence()?;
        (start <= hi && end >= lo).then_some((start, end))
    }
}

fn check_len(value: &str, field: &str) -> Result<(), MaintenanceError> {
    if value.len() > MAX_MAINTENANCE_STRING_BYTES {
        return Err(MaintenanceError::StringTooLong {
            field: field.to_string(),
            len: value.len(),
        });
    }
    Ok(())
}

/// Why a maintenance window was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MaintenanceError {
    /// The window has no id.
    #[error("a maintenance window needs an id")]
    EmptyId,
    /// The window names neither rules nor group-key fields.
    #[error("a maintenance window needs at least one rule or group-key pair")]
    EmptySelector,
    /// The window names too many rules.
    #[error("a maintenance window may name at most {0} rules")]
    TooManyRules(usize),
    /// The window matches too many group-key fields.
    #[error("a maintenance window may match at most {0} group-key pairs")]
    TooManyGroupPairs(usize),
    /// A group-key field appears twice.
    #[error("group-key field '{0}' appears twice in the window")]
    DuplicateGroupField(String),
    /// A string field is too long.
    #[error("{field} is {len} bytes; the limit is {MAX_MAINTENANCE_STRING_BYTES}")]
    StringTooLong {
        /// Field that is too long.
        field: String,
        /// Its length in bytes.
        len: usize,
    },
    /// The comment is too long.
    #[error("the comment is {0} bytes; the limit is {MAX_MAINTENANCE_COMMENT_BYTES}")]
    CommentTooLong(usize),
    /// The window is missing a start or end time.
    #[error("a one-off maintenance window needs both starts_at and ends_at")]
    MissingBounds,
    /// The window's end is not after its start.
    #[error("a maintenance window's ends_at must be after its starts_at")]
    InvalidBounds,
    /// A window with this id already exists.
    #[error("a maintenance window with id '{0}' already exists")]
    DuplicateId(String),
}

/// Parse an RFC 3339 timestamp into epoch seconds.
pub fn parse_rfc3339(value: &str) -> Result<i64, MaintenanceError> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|time| time.timestamp())
        .map_err(|_| MaintenanceError::InvalidBounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window() -> MaintenanceWindow {
        MaintenanceWindow {
            id: "w".into(),
            tenant: None,
            rules: vec!["rule".into()],
            group: Vec::new(),
            starts_at: Some(100),
            ends_at: Some(200),
            comment: None,
            created_by: None,
            origin: MaintenanceOrigin::Static,
        }
    }

    #[test]
    fn validation_rejects_an_empty_selector() {
        let mut w = window();
        w.rules.clear();
        assert_eq!(w.validate(), Err(MaintenanceError::EmptySelector));
    }

    #[test]
    fn validation_rejects_inverted_bounds() {
        let mut w = window();
        w.ends_at = Some(100);
        assert_eq!(w.validate(), Err(MaintenanceError::InvalidBounds));
    }

    #[test]
    fn matching_uses_rule_identity_and_exact_group_fields() {
        let mut w = window();
        assert!(w.matches(None, &["rule"], &[]));
        assert!(!w.matches(None, &["other"], &[]));
        w.group = vec![("host.id".into(), "db-01".into())];
        assert!(w.matches(None, &["other"], &[("host.id".into(), "db-01".into())]));
        assert!(!w.matches(None, &["other"], &[("host.id".into(), "db-02".into())]));
    }
}
