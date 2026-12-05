//! The `list_maintenance_windows` tool: wrap `GET /api/v1/maintenance`.

use rmcp::{ErrorData as McpError, model::CallToolResult, tool, tool_router};
use serde_json::Value;

use super::RsigmaMcp;
use super::shared::json_result;

#[tool_router(router = list_maintenance_windows_router, vis = "pub(crate)")]
impl RsigmaMcp {
    /// List maintenance windows from the daemon.
    #[tool(
        description = "List maintenance windows from the configured rsigma daemon (GET /api/v1/maintenance). Each entry includes its origin (static/api), rules, group-key fields, and time bounds."
    )]
    async fn list_maintenance_windows(&self) -> Result<CallToolResult, McpError> {
        Ok(json_result(&self.run_list_maintenance_windows().await))
    }

    pub(crate) async fn run_list_maintenance_windows(&self) -> Value {
        self.daemon_get(&["api", "v1", "maintenance"], &[]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::spawn_stub;
    use crate::test_json::Json;
    use crate::tools::{block_on, operate_handler};
    use axum::routing::get;
    use serde_json::json;

    async fn canned() -> Json<Value> {
        Json(json!({
            "windows": [{
                "id": "db-patching",
                "origin": "static",
                "rules": ["Host stopped sending heartbeats"]
            }],
            "count": 1
        }))
    }

    #[test]
    fn lists_maintenance_windows() {
        block_on(async {
            let url =
                spawn_stub(axum::Router::new().route("/api/v1/maintenance", get(canned))).await;
            let handler = operate_handler(&url, false);
            let value = handler.run_list_maintenance_windows().await;
            assert_eq!(value["ok"], true);
            assert_eq!(value["windows"][0]["id"], "db-patching");
        });
    }
}
