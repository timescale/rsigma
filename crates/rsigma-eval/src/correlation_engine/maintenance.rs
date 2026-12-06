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

/// Count windows by origin, as `(static, api)`.
pub(crate) fn origin_counts<'a>(
    windows: impl Iterator<Item = &'a MaintenanceWindow>,
) -> (usize, usize) {
    windows.fold((0, 0), |(stat, api), window| match window.origin {
        MaintenanceOrigin::Static => (stat + 1, api),
        MaintenanceOrigin::Api => (stat, api + 1),
    })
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
    /// Validate the cron expression, duration, and time zone.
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
            Err(MaintenanceError::SchedulesDisabled)
        }
        #[cfg(feature = "maintenance-schedules")]
        {
            use std::str::FromStr;

            croner::Cron::from_str(&self.cron)
                .map_err(|_| MaintenanceError::InvalidCron(self.cron.clone()))?;
            self.timezone
                .as_deref()
                .unwrap_or("UTC")
                .parse::<chrono_tz::Tz>()
                .map_err(|_| {
                    MaintenanceError::InvalidTimezone(self.timezone.clone().unwrap_or_default())
                })?;
            Ok(())
        }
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
        // Occurrences share one duration, so the one starting last at or
        // before `min(hi, series_end)` ends last; when it misses the
        // interval, every earlier occurrence misses it too.
        let cutoff = series_end.map_or(hi, |bound| hi.min(bound));
        let cursor = tz.timestamp_opt(cutoff, 0).single()?;
        let start = cron
            .find_previous_occurrence(&cursor, true)
            .ok()?
            .timestamp();
        let end = start.saturating_add(self.duration_secs as i64);
        let end = series_end.map_or(end, |bound| end.min(bound));
        let start = series_start.map_or(start, |bound| start.max(bound));
        (start <= hi && end >= lo && start <= end).then_some((start, end))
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
    /// Stable identifier, unique per tenant across origins.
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
            (Some(start), Some(end)) if start >= end => {
                return Err(MaintenanceError::InvalidBounds);
            }
            (Some(_), Some(_)) => {}
            _ if self.schedule.is_some() => {}
            _ => return Err(MaintenanceError::MissingBounds),
        }
        if let Some(schedule) = &self.schedule {
            schedule.validate()?;
        }
        Ok(())
    }

    /// Whether the window matches a correlation and its group: one of its
    /// `rules` names the correlation and every `group` pair is in the group
    /// key. An empty `rules` or `group` matches anything.
    ///
    /// `identity` is the correlation's id, name, and title; `group` is the
    /// resolved group-key fields.
    pub fn matches(
        &self,
        tenant: Option<&TenantId>,
        identity: &[&str],
        group: &[(String, String)],
    ) -> bool {
        if self.tenant.is_some() && self.tenant.as_ref() != tenant {
            return false;
        }
        let rules_match = self.rules.is_empty()
            || self
                .rules
                .iter()
                .any(|rule| identity.iter().any(|key| key == rule));
        rules_match
            && self
                .group
                .iter()
                .all(|(field, value)| group.iter().any(|(f, v)| f == field && v == value))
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
    /// A window with this id already exists for the window's tenant.
    #[error("a maintenance window with id '{0}' already exists")]
    DuplicateId(String),
    /// No correlation rule is loaded, so the window would have no effect.
    #[error("no correlation rule is loaded, so a maintenance window has no effect")]
    NoCorrelations,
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
    fn matching_needs_the_rule_and_every_group_pair() {
        let db01 = [("host.id".to_string(), "db-01".to_string())];
        let db02 = [("host.id".to_string(), "db-02".to_string())];
        let mut w = window();
        assert!(w.matches(None, &["rule"], &[]));
        assert!(w.matches(None, &["rule"], &db02));
        assert!(!w.matches(None, &["other"], &[]));
        w.group = db01.to_vec();
        assert!(w.matches(None, &["rule"], &db01));
        assert!(!w.matches(None, &["rule"], &db02));
        assert!(!w.matches(None, &["rule"], &[]));
        assert!(!w.matches(None, &["other"], &db01));
        w.rules.clear();
        assert!(w.matches(None, &["other"], &db01));
        assert!(!w.matches(None, &["other"], &db02));
    }

    #[test]
    fn an_untenanted_window_applies_to_every_tenant() {
        let acme = TenantId::new("acme").unwrap();
        let other = TenantId::new("other").unwrap();
        let mut w = window();
        assert!(w.matches(Some(&acme), &["rule"], &[]));
        assert!(w.matches(None, &["rule"], &[]));
        w.tenant = Some(acme.clone());
        assert!(w.matches(Some(&acme), &["rule"], &[]));
        assert!(!w.matches(Some(&other), &["rule"], &[]));
        assert!(!w.matches(None, &["rule"], &[]));
    }

    #[test]
    fn a_recurring_window_may_set_one_series_bound() {
        let mut w = window();
        w.schedule = Some(MaintenanceSchedule {
            cron: "0 1 * * *".into(),
            duration_secs: 3_600,
            timezone: None,
        });
        w.starts_at = None;
        #[cfg(feature = "maintenance-schedules")]
        assert_eq!(w.validate(), Ok(()));
        #[cfg(not(feature = "maintenance-schedules"))]
        assert_eq!(w.validate(), Err(MaintenanceError::SchedulesDisabled));
        w.schedule = None;
        assert_eq!(w.validate(), Err(MaintenanceError::MissingBounds));
    }

    /// 2025-12-06 01:00 UTC.
    #[cfg(feature = "maintenance-schedules")]
    const DAY_0100: i64 = 1_764_982_800;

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
        assert_eq!(
            six.overlap(DAY_0100 + 3_600, DAY_0100 + 2 * 86_400, None, None),
            Some((DAY_0100 + 86_400, DAY_0100 + 86_400 + 3_600)),
            "the next occurrence is Sunday 01:00:00"
        );
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn a_wide_interval_returns_the_last_occurrence() {
        let minutely = schedule("* * * * *", 30, Some("UTC"));
        let hi = DAY_0100 + 30 * 86_400;
        assert_eq!(
            minutely.overlap(DAY_0100, hi, None, None),
            Some((hi, hi + 30))
        );
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn a_series_end_between_occurrences_keeps_the_last_one_inside() {
        let daily = schedule("0 1 * * *", 3_600, Some("UTC"));
        let series_end = DAY_0100 + 2 * 86_400 + 1_800;
        assert_eq!(
            daily.overlap(DAY_0100, DAY_0100 + 10 * 86_400, None, Some(series_end)),
            Some((DAY_0100 + 2 * 86_400, series_end))
        );
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn series_bounds_limit_the_occurrences() {
        let daily = schedule("0 1 * * *", 3_600, Some("UTC"));
        let at = DAY_0100 + 1_800;
        assert_eq!(
            daily.overlap(at, at, None, None),
            Some((DAY_0100, DAY_0100 + 3_600))
        );
        assert_eq!(
            daily.overlap(at, at, Some(DAY_0100 + 86_400), None),
            None,
            "the series starts the next day"
        );
        assert_eq!(
            daily.overlap(at, at, None, Some(DAY_0100 + 900)),
            None,
            "the series ends before the instant"
        );
        assert_eq!(
            daily.overlap(at, at, None, Some(DAY_0100 + 2_700)),
            Some((DAY_0100, DAY_0100 + 2_700)),
            "the series end clips the occurrence"
        );
    }

    #[cfg(feature = "maintenance-schedules")]
    #[test]
    fn an_overlapping_series_returns_the_latest_end() {
        let daily = schedule("0 1 * * *", 30 * 3_600, Some("UTC"));
        let at = DAY_0100 + 1_800;
        assert_eq!(
            daily.overlap(at, at, None, None),
            Some((DAY_0100, DAY_0100 + 30 * 3_600)),
            "yesterday's occurrence also covers the instant, but today's ends later"
        );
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
