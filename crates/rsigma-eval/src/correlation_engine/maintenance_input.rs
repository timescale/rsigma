//! Maintenance window files and API requests: the untrusted shapes that
//! become [`MaintenanceWindow`]s.

use std::collections::BTreeMap;
use std::time::Duration;

use super::maintenance::{
    MAX_MAINTENANCE_STRING_BYTES, MaintenanceOrigin, MaintenanceSchedule, MaintenanceWindow,
};
use crate::TenantId;

/// Longest API window when the file does not set `max_maintenance_duration`.
pub const DEFAULT_MAX_MAINTENANCE_DURATION: Duration = Duration::from_secs(720 * 3600);

/// Most API windows when the file does not set `max_maintenance_windows`.
pub const DEFAULT_MAX_MAINTENANCE_WINDOWS: usize = 1000;

/// Largest `POST /api/v1/maintenance` body, in bytes.
pub const MAX_MAINTENANCE_REQUEST_BYTES: usize = 65_536;

/// A parsed maintenance file.
#[derive(Debug, Clone)]
pub struct MaintenanceFile {
    /// Static windows, each validated.
    pub windows: Vec<MaintenanceWindow>,
    /// Longest API window. `None` lifts the limit.
    pub max_duration: Option<Duration>,
    /// Largest number of API windows.
    pub max_windows: usize,
}

/// `max_maintenance_duration` as a duration string or a bare `0`.
#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum DurationWire {
    Seconds(u64),
    Text(String),
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MaintenanceFileWire {
    #[serde(default)]
    max_maintenance_duration: Option<DurationWire>,
    #[serde(default)]
    max_maintenance_windows: Option<usize>,
    #[serde(default)]
    windows: Vec<FileWindowWire>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FileWindowWire {
    id: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    group: BTreeMap<String, String>,
    #[serde(default)]
    starts_at: Option<String>,
    #[serde(default)]
    ends_at: Option<String>,
    #[serde(default)]
    schedule: Option<ScheduleWire>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    created_by: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleWire {
    cron: String,
    duration: String,
    #[serde(default)]
    timezone: Option<String>,
}

/// Parse and validate the text of a maintenance file.
pub fn parse_maintenance_file(text: &str) -> Result<MaintenanceFile, String> {
    let wire: MaintenanceFileWire = yaml_serde::from_str(text).map_err(|e| e.to_string())?;
    let max_duration = match wire.max_maintenance_duration {
        None => Some(DEFAULT_MAX_MAINTENANCE_DURATION),
        Some(DurationWire::Seconds(0)) => None,
        Some(DurationWire::Seconds(seconds)) => {
            return Err(format!(
                "invalid max_maintenance_duration '{seconds}': give a unit, such as {seconds}s"
            ));
        }
        Some(DurationWire::Text(value)) if value.trim() == "0" => None,
        Some(DurationWire::Text(value)) => match rsigma_parser::Timespan::parse(&value) {
            Ok(ts) if ts.seconds == 0 => None,
            Ok(ts) => Some(Duration::from_secs(ts.seconds)),
            Err(error) => {
                return Err(format!(
                    "invalid max_maintenance_duration '{value}': {error}"
                ));
            }
        },
    };
    let mut windows = Vec::with_capacity(wire.windows.len());
    for window in wire.windows {
        let starts_at = window
            .starts_at
            .as_deref()
            .map(|value| parse_time("starts_at", value))
            .transpose()?;
        let ends_at = window
            .ends_at
            .as_deref()
            .map(|value| parse_time("ends_at", value))
            .transpose()?;
        let schedule = window.schedule.map(parse_schedule).transpose()?;
        let tenant = window
            .tenant
            .as_deref()
            .map(TenantId::new)
            .transpose()
            .map_err(|error| error.to_string())?;
        let converted = MaintenanceWindow {
            id: window.id,
            tenant,
            rules: window.rules,
            group: window.group.into_iter().collect(),
            starts_at,
            ends_at,
            schedule,
            comment: window.comment,
            created_by: window.created_by,
            origin: MaintenanceOrigin::Static,
        };
        converted
            .validate()
            .map_err(|error| format!("invalid maintenance window '{}': {error}", converted.id))?;
        windows.push(converted);
    }
    Ok(MaintenanceFile {
        windows,
        max_duration,
        max_windows: wire
            .max_maintenance_windows
            .unwrap_or(DEFAULT_MAX_MAINTENANCE_WINDOWS),
    })
}

/// Why a `POST /api/v1/maintenance` body was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MaintenanceRequestError {
    /// The body exceeds [`MAX_MAINTENANCE_REQUEST_BYTES`].
    #[error("maintenance request exceeds {MAX_MAINTENANCE_REQUEST_BYTES} bytes")]
    TooLarge,
    /// The body is malformed or out of bounds.
    #[error("{error}")]
    Invalid {
        /// What is wrong with the request.
        error: String,
        /// The setting that would admit it, when one exists.
        hint: Option<&'static str>,
    },
}

impl MaintenanceRequestError {
    fn invalid(error: impl Into<String>) -> Self {
        Self::Invalid {
            error: error.into(),
            hint: None,
        }
    }

    fn too_long(error: String) -> Self {
        Self::Invalid {
            error,
            hint: Some("raise max_maintenance_duration in the maintenance file"),
        }
    }
}

/// A `POST /api/v1/maintenance` body.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    group: BTreeMap<String, String>,
    #[serde(default)]
    starts_at: Option<String>,
    #[serde(default)]
    ends_at: Option<String>,
    #[serde(default)]
    schedule: Option<ScheduleWire>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    created_by: Option<String>,
}

impl MaintenanceRequest {
    /// Parse a request body, refusing one over
    /// [`MAX_MAINTENANCE_REQUEST_BYTES`].
    pub fn parse(body: &str) -> Result<Self, MaintenanceRequestError> {
        if body.len() > MAX_MAINTENANCE_REQUEST_BYTES {
            return Err(MaintenanceRequestError::TooLarge);
        }
        serde_json::from_str(body)
            .map_err(|e| MaintenanceRequestError::invalid(format!("invalid maintenance JSON: {e}")))
    }

    /// Take the tenant the body names, for the caller to authorize.
    pub fn take_tenant(&mut self) -> Option<String> {
        self.tenant.take()
    }

    /// Build the API window for `tenant` at `now` (epoch seconds).
    ///
    /// `ends_at` is required and at most `max_duration` after `now`, and so
    /// is a schedule's duration; `None` lifts both bounds. `default_id` names
    /// a window the body leaves unnamed. The window is not validated; adding
    /// it to an engine does that.
    pub fn into_window(
        self,
        tenant: Option<TenantId>,
        now: i64,
        max_duration: Option<Duration>,
        default_id: impl FnOnce() -> String,
    ) -> Result<MaintenanceWindow, MaintenanceRequestError> {
        let starts_at = match self.starts_at.as_deref() {
            Some(value) => {
                parse_time("starts_at", value).map_err(MaintenanceRequestError::invalid)?
            }
            None => now,
        };
        let ends_at = self
            .ends_at
            .as_deref()
            .ok_or_else(|| MaintenanceRequestError::invalid("ends_at is required"))?;
        let ends_at = parse_time("ends_at", ends_at).map_err(MaintenanceRequestError::invalid)?;
        if let Some(max) = max_duration
            && ends_at.saturating_sub(now) > max.as_secs() as i64
        {
            return Err(MaintenanceRequestError::too_long(format!(
                "ends_at is more than {} seconds from now",
                max.as_secs()
            )));
        }
        let schedule = self
            .schedule
            .map(parse_schedule)
            .transpose()
            .map_err(MaintenanceRequestError::invalid)?;
        if let (Some(max), Some(schedule)) = (max_duration, &schedule)
            && schedule.duration_secs > max.as_secs()
        {
            return Err(MaintenanceRequestError::too_long(format!(
                "schedule duration is more than {} seconds",
                max.as_secs()
            )));
        }
        let id = self.id.unwrap_or_else(default_id);
        if id.len() > MAX_MAINTENANCE_STRING_BYTES {
            return Err(MaintenanceRequestError::invalid(format!(
                "id exceeds {MAX_MAINTENANCE_STRING_BYTES} bytes"
            )));
        }
        Ok(MaintenanceWindow {
            id,
            tenant,
            rules: self.rules,
            group: self.group.into_iter().collect(),
            starts_at: Some(starts_at),
            ends_at: Some(ends_at),
            schedule,
            comment: self.comment,
            created_by: self.created_by,
            origin: MaintenanceOrigin::Api,
        })
    }
}

fn parse_time(field: &str, value: &str) -> Result<i64, String> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|time| time.timestamp())
        .map_err(|_| format!("invalid {field} '{value}'"))
}

fn parse_schedule(schedule: ScheduleWire) -> Result<MaintenanceSchedule, String> {
    let duration = rsigma_parser::Timespan::parse(&schedule.duration)
        .map_err(|error| format!("invalid schedule duration '{}': {error}", schedule.duration))?;
    Ok(MaintenanceSchedule {
        cron: schedule.cron,
        duration_secs: duration.seconds,
        timezone: schedule.timezone,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_767_225_600;

    fn build(
        body: &str,
        max: Option<Duration>,
    ) -> Result<MaintenanceWindow, MaintenanceRequestError> {
        MaintenanceRequest::parse(body)?.into_window(None, NOW, max, || "api-1".to_string())
    }

    #[test]
    fn parses_a_window_file() {
        let file = parse_maintenance_file(
            r#"
max_maintenance_duration: 720h
windows:
  - id: db-patching
    rules: ["Host stopped sending heartbeats"]
    group:
      host.id: db-01
    starts_at: 2026-12-12T02:00:00Z
    ends_at: 2026-12-12T04:00:00Z
    comment: monthly patching
"#,
        )
        .unwrap();
        assert_eq!(file.windows.len(), 1);
        assert_eq!(file.windows[0].id, "db-patching");
        assert_eq!(file.windows[0].origin, MaintenanceOrigin::Static);
        assert_eq!(
            file.windows[0].group,
            vec![("host.id".into(), "db-01".into())]
        );
        assert_eq!(file.max_duration, Some(Duration::from_secs(720 * 3600)));
        assert_eq!(file.max_windows, DEFAULT_MAX_MAINTENANCE_WINDOWS);
    }

    #[test]
    fn a_zero_max_duration_lifts_the_limit() {
        for value in ["0", "0s", "'0'"] {
            let file =
                parse_maintenance_file(&format!("max_maintenance_duration: {value}\n")).unwrap();
            assert_eq!(file.max_duration, None, "{value}");
        }
        let file = parse_maintenance_file("windows: []\n").unwrap();
        assert_eq!(file.max_duration, Some(DEFAULT_MAX_MAINTENANCE_DURATION));
        assert!(parse_maintenance_file("max_maintenance_duration: 3600\n").is_err());
    }

    #[test]
    fn a_file_window_with_a_bad_time_names_the_field() {
        let error = parse_maintenance_file(
            "windows:\n  - id: w\n    rules: [r]\n    starts_at: yesterday\n    ends_at: 2026-01-01T00:00:00Z\n",
        )
        .unwrap_err();
        assert_eq!(error, "invalid starts_at 'yesterday'");
    }

    #[test]
    fn a_request_becomes_an_api_window() {
        let window = build(
            r#"{"rules": ["r"], "group": {"User": "alice"}, "ends_at": "2026-01-01T01:00:00Z"}"#,
            Some(Duration::from_secs(7200)),
        )
        .unwrap();
        assert_eq!(window.id, "api-1");
        assert_eq!(window.origin, MaintenanceOrigin::Api);
        assert_eq!(window.starts_at, Some(NOW));
        assert_eq!(window.ends_at, Some(NOW + 3600));
        assert_eq!(window.group, vec![("User".into(), "alice".into())]);
    }

    #[test]
    fn requests_are_bounded() {
        let max = Some(Duration::from_secs(3600));
        let too_large = format!(
            r#"{{"comment": "{}"}}"#,
            "x".repeat(MAX_MAINTENANCE_REQUEST_BYTES)
        );
        assert_eq!(
            build(&too_large, max).unwrap_err(),
            MaintenanceRequestError::TooLarge
        );
        for (body, needle) in [
            (r#"{"rules": ["r"]}"#, "ends_at is required"),
            (
                r#"{"rules": ["r"], "ends_at": "soon"}"#,
                "invalid ends_at 'soon'",
            ),
            (
                r#"{"rules": ["r"], "ends_at": "2026-01-01T02:00:01Z"}"#,
                "more than 3600 seconds",
            ),
            (
                r#"{"rules": ["r"], "ends_at": "2026-01-01T00:30:00Z", "schedule": {"cron": "0 2 * * *", "duration": "2h"}}"#,
                "schedule duration is more than 3600 seconds",
            ),
            (r#"{"rules": ["r"], "color": "red"}"#, "color"),
        ] {
            let error = build(body, max).unwrap_err().to_string();
            assert!(error.contains(needle), "{body}: {error}");
        }
        let long_id = format!(
            r#"{{"id": "{}", "rules": ["r"], "ends_at": "2026-01-01T00:30:00Z"}}"#,
            "i".repeat(257)
        );
        assert!(
            build(&long_id, max)
                .unwrap_err()
                .to_string()
                .contains("id exceeds")
        );
    }

    #[test]
    fn no_max_duration_lifts_both_bounds() {
        let window = build(
            r#"{"rules": ["r"], "ends_at": "2030-01-01T00:00:00Z", "schedule": {"cron": "0 2 * * *", "duration": "48h"}}"#,
            None,
        )
        .unwrap();
        assert_eq!(window.schedule.unwrap().duration_secs, 48 * 3600);
    }
}
