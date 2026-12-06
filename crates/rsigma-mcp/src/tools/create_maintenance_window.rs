//! The `create_maintenance_window` tool: wrap `POST /api/v1/maintenance`.

use rmcp::{
    ErrorData as McpError, handler::server::wrapper::Parameters, model::CallToolResult, tool,
    tool_router,
};
use serde_json::{Value, json};

use super::RsigmaMcp;
use super::shared::{invalid, json_result};

/// Input for `create_maintenance_window`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CreateMaintenanceWindowInput {
    /// Client-supplied id.
    #[serde(default)]
    pub id: Option<String>,
    /// Correlation ids, names, or titles the window applies to.
    #[serde(default)]
    pub rules: Vec<String>,
    /// Exact group-key fields the window matches.
    #[serde(default)]
    pub group: std::collections::BTreeMap<String, String>,
    /// RFC 3339 start; absent means now.
    #[serde(default)]
    pub starts_at: Option<String>,
    /// RFC 3339 end. Required.
    pub ends_at: String,
    /// Recurring schedule.
    #[serde(default)]
    pub schedule: Option<MaintenanceScheduleInput>,
    /// Free-text comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// Who created it. Defaults to `rsigma-mcp`.
    #[serde(default)]
    pub created_by: Option<String>,
    /// Tenant to bind the window to.
    #[serde(default)]
    pub tenant: Option<String>,
}

/// A recurring maintenance schedule.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct MaintenanceScheduleInput {
    /// Five- or six-field cron expression.
    pub cron: String,
    /// Duration per occurrence (humantime, e.g. `3h`).
    pub duration: String,
    /// IANA time zone. Defaults to UTC.
    #[serde(default)]
    pub timezone: Option<String>,
}

#[tool_router(router = create_maintenance_window_router, vis = "pub(crate)")]
impl RsigmaMcp {
    /// Create a maintenance window on the daemon.
    #[tool(
        description = "Create a maintenance window on the configured rsigma daemon (POST /api/v1/maintenance). Supply ends_at (RFC 3339) and at least one of rules or group; with both, the window covers only those groups of those rules. A schedule makes the window recurring. The daemon caps ends_at at max_maintenance_duration and the number of API windows at max_maintenance_windows."
    )]
    async fn create_maintenance_window(
        &self,
        Parameters(input): Parameters<CreateMaintenanceWindowInput>,
    ) -> Result<CallToolResult, McpError> {
        Ok(json_result(
            &self.run_create_maintenance_window(input).await?,
        ))
    }

    pub(crate) async fn run_create_maintenance_window(
        &self,
        input: CreateMaintenanceWindowInput,
    ) -> Result<Value, McpError> {
        if input.rules.is_empty() && input.group.is_empty() {
            return Err(invalid("supply at least one rule or group-key pair"));
        }
        let mut body = json!({
            "ends_at": input.ends_at,
            "created_by": input.created_by.as_deref().unwrap_or("rsigma-mcp"),
        });
        if let Some(id) = input.id {
            body["id"] = json!(id);
        }
        if !input.rules.is_empty() {
            body["rules"] = json!(input.rules);
        }
        if !input.group.is_empty() {
            body["group"] = json!(input.group);
        }
        if let Some(starts_at) = input.starts_at {
            body["starts_at"] = json!(starts_at);
        }
        if let Some(schedule) = input.schedule {
            body["schedule"] = json!({
                "cron": schedule.cron,
                "duration": schedule.duration,
                "timezone": schedule.timezone,
            });
        }
        if let Some(comment) = input.comment {
            body["comment"] = json!(comment);
        }
        if let Some(tenant) = input.tenant.filter(|t| !t.is_empty()) {
            body["tenant"] = json!(tenant);
        }
        Ok(self.daemon_post(&["api", "v1", "maintenance"], &body).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::spawn_stub;
    use crate::test_json::Json;
    use crate::tools::{block_on, operate_handler};
    use axum::routing::post;
    use serde_json::json;

    async fn created() -> Json<Value> {
        Json(json!({"status": "created", "id": "w-1"}))
    }

    #[test]
    fn creates_a_maintenance_window() {
        block_on(async {
            let url =
                spawn_stub(axum::Router::new().route("/api/v1/maintenance", post(created))).await;
            let handler = operate_handler(&url, true);
            let value = handler
                .run_create_maintenance_window(CreateMaintenanceWindowInput {
                    id: Some("w-1".into()),
                    rules: vec!["Missing".into()],
                    group: Default::default(),
                    starts_at: None,
                    ends_at: "2026-12-12T04:00:00Z".into(),
                    schedule: None,
                    comment: None,
                    created_by: None,
                    tenant: None,
                })
                .await
                .unwrap();
            assert_eq!(value["ok"], true);
            assert_eq!(value["id"], "w-1");
        });
    }
}
