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

/// A recurring maintenance schedule: a cron expression in a time zone, with a
/// duration per occurrence.
///
/// ```
/// use rsigma_eval::MaintenanceSchedule;
///
/// let schedule = MaintenanceSchedule {
///     cron: "0 1 * * SUN".into(),
///     duration_secs: 10_800,
///     timezone: Some("Europe/Berlin".into()),
/// };
/// assert_eq!(schedule.duration_secs, 10_800);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceSchedule {
    /// A five- or six-field cron expression.
    pub cron: String,
    /// How long each occurrence lasts.
    pub duration_secs: u64,
    /// IANA time zone for the expression. Defaults to UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

impl MaintenanceSchedule {
    /// Validate the cron expression, duration, time zone, and density.
    pub fn validate(&self) -> Result<(), MaintenanceError> {
        check_len(&self.cron, "cron")?;
        if let Some(timezone) = &self.timezone {
            check_len(timezone, "timezone")?;
        }
        if self.duration_secs == 0 {
            return Err(MaintenanceError::ZeroDuration);
        }
        #[cfg(not(feature = "maintenance-schedules"))]
        {
            return Err(MaintenanceError::SchedulesDisabled);
        }
        #[cfg(feature = "maintenance-schedules")]
        {
            use std::str::FromStr;

            let cron = croner::Cron::from_str(&self.cron)
                .map_err(|_| MaintenanceError::InvalidCron(self.cron.clone()))?;
            let tz: chrono_tz::Tz =
                self.timezone
                    .as_deref()
                    .unwrap_or("UTC")
                    .parse()
                    .map_err(|_| {
                        MaintenanceError::InvalidTimezone(self.timezone.clone().unwrap_or_default())
                    })?;
            let mut cursor = chrono::Utc::now().with_timezone(&tz);
            let mut previous: Option<i64> = None;
            let mut minimum_gap = i64::MAX;
            for _ in 0..10_000 {
                let Ok(next) = cron.find_next_occurrence(&cursor, true) else {
                    break;
                };
                if let Some(previous) = previous {
                    minimum_gap = minimum_gap.min(next.timestamp() - previous);
                }
                previous = Some(next.timestamp());
                cursor = next + chrono::Duration::seconds(1);
            }
            if minimum_gap > 0 && (self.duration_secs as i64) / minimum_gap > 10_000 {
                return Err(MaintenanceError::TooDense);
            }
        }
        Ok(())
    }

    /// The latest occurrence overlapping `[lo, hi]`, clamped to the series
    /// bounds when they are set.
    #[cfg(feature = "maintenance-schedules")]
    pub fn overlap(
        &self,
        lo: i64,
        hi: i64,
        series_start: Option<i64>,
        series_end: Option<i64>,
    ) -> Option<(i64, i64)> {
        use chrono::TimeZone;
        use std::str::FromStr;

        let cron = croner::Cron::from_str(&self.cron).ok()?;
        let tz: chrono_tz::Tz = self.timezone.as_deref().unwrap_or("UTC").parse().ok()?;
        let duration = self.duration_secs as i64;
        let from = lo.saturating_sub(duration);
        let mut cursor = tz.timestamp_opt(from, 0).single()?;
        let mut latest: Option<(i64, i64)> = None;
        for _ in 0..10_000 {
            let next = cron.find_next_occurrence(&cursor, true).ok()?;
            let start = next.timestamp();
            if start > hi {
                break;
            }
            let mut end = start.saturating_add(duration);
            if let Some(bound) = series_start
                && start < bound
            {
                if bound > hi {
                    cursor = next + chrono::Duration::seconds(1);
                    continue;
                }
            }
            if let Some(bound) = series_end
                && end > bound
            {
                end = bound;
            }
            let start = series_start.map_or(start, |bound| start.max(bound));
            if start <= hi && end >= lo && start <= end {
                latest = match latest {
                    Some((_, previous_end)) if previous_end >= end => latest,
                    _ => Some((start, end)),
                };
            }
            cursor = next + chrono::Duration::seconds(1);
        }
        latest
    }

    /// Without the feature a schedule never reaches the firing path because
    /// validation rejects it.
    #[cfg(not(feature = "maintenance-schedules"))]
    pub fn overlap(
        &self,
        _lo: i64,
        _hi: i64,
        _series_start: Option<i64>,
        _series_end: Option<i64>,
    ) -> Option<(i64, i64)> {
        None
    }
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
///     schedule: None,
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
    /// Recurring schedule. When present, `starts_at` and `ends_at` bound the
    /// series instead of describing one window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<MaintenanceSchedule>,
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
            (None, None) if self.schedule.is_some() => {}
            _ => return Err(MaintenanceError::MissingBounds),
        }
        if let Some(schedule) = &self.schedule {
            schedule.validate()?;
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
        if self.schedule.is_some() {
            return None;
        }
        match (self.starts_at, self.ends_at) {
            (Some(start), Some(end)) => Some((start, end)),
            _ => None,
        }
    }

    /// Whether a matching occurrence overlaps the inclusive interval
    /// `[lo, hi]`, returning the latest overlapping occurrence's bounds.
    pub fn overlap(&self, lo: i64, hi: i64) -> Option<(i64, i64)> {
        if let Some(schedule) = &self.schedule {
            return schedule.overlap(lo, hi, self.starts_at, self.ends_at);
        }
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
    /// A schedule was given but the `maintenance-schedules` feature is off.
    #[error("maintenance schedules need the 'maintenance-schedules' feature")]
    SchedulesDisabled,
    /// The cron expression is invalid.
    #[error("invalid cron expression '{0}'")]
    InvalidCron(String),
    /// The time zone is not an IANA zone name.
    #[error("invalid time zone '{0}'")]
    InvalidTimezone(String),
    /// The schedule's duration is zero.
    #[error("a maintenance schedule needs a positive duration")]
    ZeroDuration,
    /// The schedule has too many occurrences for its duration.
    #[error("a maintenance schedule is too dense for its duration")]
    TooDense,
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
            schedule: None,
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

    #[cfg(feature = "maintenance-schedules")]
    fn schedule(cron: &str, duration_secs: u64, timezone: Option<&str>) -> MaintenanceSchedule {
        MaintenanceSchedule {
            cron: cron.into(),
            duration_secs,
            timezone: timezone.map(str::to_string),
        }
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn a_weekly_schedule_follows_a_dst_change() {
        use chrono::TimeZone;

        let tz = chrono_tz::Europe::Berlin;
        let before = tz
            .with_ymd_and_hms(2026, 10, 18, 4, 0, 0)
            .unwrap()
            .timestamp();
        let after = tz
            .with_ymd_and_hms(2026, 10, 25, 4, 0, 0)
            .unwrap()
            .timestamp();
        let weekly = schedule("0 4 * * SUN", 3_600, Some("Europe/Berlin"));

        assert_eq!(
            weekly.overlap(before, before, None, None),
            Some((before, before + 3_600))
        );
        assert_eq!(
            weekly.overlap(after, after, None, None),
            Some((after, after + 3_600))
        );
        assert_eq!(
            after - before,
            7 * 86_400 + 3_600,
            "the local 04:00 occurrence moves one hour on the DST change"
        );
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn a_six_field_schedule_is_accepted() {
        let six = schedule("0 0 1 * * SUN", 3_600, Some("UTC"));
        assert!(six.validate().is_ok());
        assert!(
            six.overlap(1_765_000_000, 1_765_100_000, None, None)
                .is_some()
        );
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn series_bounds_limit_the_occurrences() {
        let bounded = schedule("0 1 * * *", 3_600, Some("UTC"));
        // A series that starts after the first candidate occurrence.
        assert_eq!(
            bounded.overlap(1_765_000_000, 1_765_000_000, Some(1_765_000_001), None),
            None
        );
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn an_overlapping_series_returns_the_latest_end() {
        let daily = schedule("0 1 * * *", 30 * 3_600, Some("UTC"));
        let (start, end) = daily
            .overlap(1_765_000_000, 1_765_200_000, None, None)
            .expect("an occurrence overlaps");
        assert!(end - start <= 30 * 3_600);
        assert!(end > start);
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn a_too_dense_schedule_is_rejected() {
        let dense = schedule("* * * * * *", 20_000, Some("UTC"));
        assert_eq!(dense.validate(), Err(MaintenanceError::TooDense));
    }

    #[cfg(not(feature = "maintenance-schedules"))]
    #[test]
    fn a_schedule_needs_the_feature() {
        let schedule = MaintenanceSchedule {
            cron: "0 1 * * SUN".into(),
            duration_secs: 3_600,
            timezone: None,
        };
        assert_eq!(
            schedule.validate(),
            Err(MaintenanceError::SchedulesDisabled)
        );
    }
}
