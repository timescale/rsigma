//! The maintenance window file loaded by `engine eval` and `engine daemon`.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use rsigma_eval::{MaintenanceOrigin, MaintenanceSchedule, MaintenanceWindow};

/// A parsed maintenance file.
#[derive(Debug, Clone)]
pub struct MaintenanceFile {
    /// Static windows.
    pub windows: Vec<MaintenanceWindow>,
    /// Longest API window, when set.
    #[allow(dead_code)]
    pub max_duration: Option<Duration>,
    /// Largest number of API windows, when set.
    #[allow(dead_code)]
    pub max_windows: Option<usize>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MaintenanceFileWire {
    #[serde(default)]
    max_maintenance_duration: Option<String>,
    #[serde(default)]
    max_maintenance_windows: Option<usize>,
    #[serde(default)]
    windows: Vec<WindowWire>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowWire {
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

/// Load and validate a maintenance file.
pub fn load_maintenance_file(path: &Path) -> Result<MaintenanceFile, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let wire: MaintenanceFileWire = yaml_serde::from_str(&text)
        .map_err(|error| format!("invalid {}: {error}", path.display()))?;
    let max_duration = wire
        .max_maintenance_duration
        .as_deref()
        .map(|value| {
            rsigma_parser::Timespan::parse(value)
                .map(|ts| Duration::from_secs(ts.seconds))
                .map_err(|error| format!("invalid max_maintenance_duration '{value}': {error}"))
        })
        .transpose()?;
    let mut windows = Vec::with_capacity(wire.windows.len());
    for window in wire.windows {
        let starts_at = window.starts_at.as_deref().map(parse_rfc3339).transpose()?;
        let ends_at = window.ends_at.as_deref().map(parse_rfc3339).transpose()?;
        let schedule = window
            .schedule
            .map(|schedule| {
                rsigma_parser::Timespan::parse(&schedule.duration)
                    .map(|ts| MaintenanceSchedule {
                        cron: schedule.cron,
                        duration_secs: ts.seconds,
                        timezone: schedule.timezone,
                    })
                    .map_err(|error| {
                        format!("invalid schedule duration '{}': {error}", schedule.duration)
                    })
            })
            .transpose()?;
        let tenant = window
            .tenant
            .as_deref()
            .map(rsigma_eval::TenantId::new)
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
        max_windows: wire.max_maintenance_windows,
    })
}

fn parse_rfc3339(value: &str) -> Result<i64, String> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|time| time.timestamp())
        .map_err(|error| format!("invalid RFC 3339 timestamp '{value}': {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_window_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("maintenance.yml");
        std::fs::write(
            &path,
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
        let file = load_maintenance_file(&path).unwrap();
        assert_eq!(file.windows.len(), 1);
        assert_eq!(file.windows[0].id, "db-patching");
        assert_eq!(
            file.windows[0].group,
            vec![("host.id".into(), "db-01".into())]
        );
        assert_eq!(file.max_duration, Some(Duration::from_secs(720 * 3600)));
    }
}
