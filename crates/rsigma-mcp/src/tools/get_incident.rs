//! The `get_incident` tool: wrap `GET /api/v1/incidents/{id}`.

use rmcp::{
    ErrorData as McpError, handler::server::wrapper::Parameters, model::CallToolResult, tool,
    tool_router,
};
use serde_json::Value;

use super::RsigmaMcp;
use super::shared::{invalid, json_result};

/// Input for `get_incident`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetIncidentInput {
    /// Open incident id.
    pub id: String,
}

#[tool_router(router = get_incident_router, vis = "pub(crate)")]
impl RsigmaMcp {
    /// Fetch one open incident from the daemon.
    #[tool(
        description = "Fetch one open incident from the configured rsigma daemon (GET /api/v1/incidents/{id}). Unknown ids return a 404 content error; a daemon without grouping returns 503."
    )]
    async fn get_incident(
        &self,
        Parameters(input): Parameters<GetIncidentInput>,
    ) -> Result<CallToolResult, McpError> {
        Ok(json_result(&self.run_get_incident(input).await?))
    }

    pub(crate) async fn run_get_incident(
        &self,
        input: GetIncidentInput,
    ) -> Result<Value, McpError> {
        let id = validate_incident_id(&input.id)?;
        Ok(self.daemon_get(&["api", "v1", "incidents", id], &[]).await)
    }
}

/// Longest incident id accepted.
const MAX_INCIDENT_ID_LEN: usize = 128;

/// Accept only the characters a daemon incident id is made of (ASCII letters,
/// digits, `_`, and `-`, at most 128 of them), so an id can only ever name
/// an incident.
pub(crate) fn validate_incident_id(id: &str) -> Result<&str, McpError> {
    if id.is_empty() {
        return Err(invalid("`id` must not be empty"));
    }
    if id.len() > MAX_INCIDENT_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(invalid(format!(
            "`id` must be 1 to {MAX_INCIDENT_ID_LEN} ASCII letters, digits, '_', or '-', as the daemon reports it"
        )));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::spawn_stub;
    use crate::tools::{block_on, operate_handler};
    use axum::Json;
    use axum::extract::Path;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use serde_json::json;

    async fn one(Path(id): Path<String>) -> Response {
        if id == "inc-1" {
            Json(json!({
                "incident_id": "inc-1",
                "state": "open",
                "max_level": "high"
            }))
            .into_response()
        } else {
            (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "error": "no such open incident",
                    "hint": "the id is unknown, or the incident has already resolved and been evicted",
                    "incident_id": id
                })),
            )
                .into_response()
        }
    }

    #[test]
    fn fetches_one_incident() {
        block_on(async {
            let url =
                spawn_stub(axum::Router::new().route("/api/v1/incidents/{id}", get(one))).await;
            let handler = operate_handler(&url, false);
            let value = handler
                .run_get_incident(GetIncidentInput { id: "inc-1".into() })
                .await
                .unwrap();
            assert_eq!(value["ok"], true);
            assert_eq!(value["incident_id"], "inc-1");
            insta::with_settings!({sort_maps => true}, {
                insta::assert_json_snapshot!("get_incident", value);
            });
        });
    }

    #[test]
    fn unknown_id_is_404_content_error() {
        block_on(async {
            let url =
                spawn_stub(axum::Router::new().route("/api/v1/incidents/{id}", get(one))).await;
            let handler = operate_handler(&url, false);
            let value = handler
                .run_get_incident(GetIncidentInput {
                    id: "missing".into(),
                })
                .await
                .unwrap();
            assert_eq!(value["ok"], false);
            assert_eq!(value["status"], 404);
            assert_eq!(value["error"], "no such open incident");
        });
    }

    /// Ids that could reach another route if they were put into a URL as
    /// written.
    pub(crate) const HOSTILE_IDS: &[&str] = &[
        "..",
        ".",
        "../risk",
        "inc-1/bundle",
        "a\\b",
        "a?tenant=other",
        "a#frag",
        "%2e%2e",
        "%2F",
        "a%20b",
        "a\tb",
        "a\nb",
        "a b",
        "inc-1;x",
        "ïnc",
    ];

    #[test]
    fn ids_outside_the_incident_id_charset_are_input_errors() {
        let handler = operate_handler("http://127.0.0.1:9", false);
        for id in HOSTILE_IDS
            .iter()
            .copied()
            .chain([&"x".repeat(129) as &str])
        {
            let err = block_on(handler.run_get_incident(GetIncidentInput { id: id.into() }))
                .expect_err(id);
            assert!(
                format!("{err:?}").contains("ASCII letters"),
                "{id:?}: {err:?}"
            );
        }
        assert!(validate_incident_id(&"a".repeat(128)).is_ok());
        assert!(validate_incident_id("f8bcd62a829b1126").is_ok());
        assert!(validate_incident_id("inc_1-A").is_ok());
    }

    #[test]
    fn empty_id_is_input_error() {
        let handler = operate_handler("http://127.0.0.1:9090", false);
        let err =
            block_on(handler.run_get_incident(GetIncidentInput { id: String::new() })).unwrap_err();
        assert!(format!("{err:?}").contains("empty"));
    }
}
