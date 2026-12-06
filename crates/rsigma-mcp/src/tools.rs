//! The `RsigmaMcp` handler, its `ServerHandler` implementation, and the
//! per-tool modules.
//!
//! Each MCP tool lives in its own submodule under `tools/`. A tool is a thin
//! `#[tool]` wrapper over a `run_*` helper that returns `serde_json::Value`;
//! the helpers carry the logic and are unit-tested directly. Errors in the
//! *input* (bad params, unreadable file) surface as MCP errors; errors in the
//! *content* (a rule that fails to parse or convert) come back inside a
//! successful result as `{ "ok": false, ... }` so an agent can read and act on
//! them.
//!
//! Per-tool routers are declared with `#[tool_router(router = ...)]` in each
//! submodule and summed together in [`RsigmaMcp::tool_router`]; rmcp's
//! [`ToolRouter`] implements `Add`, so the combined router exposes every tool
//! exactly as a single `#[tool_router]` block would.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::router::tool::ToolRouter,
    model::{
        Implementation, ListResourcesResult, PaginatedRequestParams, ReadResourceRequestParams,
        ReadResourceResponse, ReadResourceResult, Resource, ResourceContents, ServerCapabilities,
        ServerConfig,
    },
    service::RequestContext,
    tool_handler,
};
use rsigma_parser::reference::{MITRE_TACTICS, MODIFIERS};
use rsigma_parser::ruleset::RulesetSpec;
use rsigma_parser::{LintConfig, ads_catalogue, catalogue};
use serde_json::{Value, json};

use crate::daemon::{DaemonClient, DaemonConnect, DaemonError};
use shared::to_value;

mod author_ads;
#[cfg(test)]
mod confinement_tests;
mod convert_rules;
mod create_maintenance_window;
mod create_silence;
#[cfg(all(test, unix))]
mod directory_walk_tests;
mod evaluate_events;
mod fix_rules;
mod format_rules;
mod get_incident;
mod get_incident_bundle;
mod get_rule_quality;
mod lint_rules;
mod list_backends;
mod list_builtin_pipelines;
mod list_fields;
mod list_incidents;
mod list_maintenance_windows;
mod list_risk_entities;
mod list_silences;
mod lower_rules;
mod parse_condition;
mod parse_rule;
mod post_disposition;
mod resolve_pipeline;
mod reverse;
mod shared;
mod test_exemplars;
mod tune_rules;
mod validate_rules;

/// Maximum number of concurrent sigma-cli delegations, matching the
/// `max_sessions: 2` convention the tap/tail surfaces chose.
const DELEGATE_MAX_CONCURRENT: usize = 2;

/// Shared, immutable server state behind the cloneable handler.
struct State {
    /// Default root for relative path-based tool calls (`--rules-dir`).
    root: Option<PathBuf>,
    /// Lint configuration applied by `lint_rules` and `fix_rules`.
    lint_config: LintConfig,
    /// Whether `convert_rules` may delegate unknown targets to an external
    /// sigma-cli (`--allow-sigma-cli`). Off by default.
    allow_sigma_cli: bool,
    /// Bounds concurrent sigma-cli subprocesses across all sessions.
    delegate_permits: tokio::sync::Semaphore,
    /// Client for a running daemon's control-plane API. `None` keeps the
    /// server on the Engineer-cycle surface: operate tools are not registered.
    daemon: Option<DaemonClient>,
    /// Whether the two mutating operate tools register. Ignored when `daemon`
    /// is `None`.
    allow_operate_writes: bool,
}

/// The rsigma MCP handler. Cloned per request by rmcp; the real state lives
/// behind an `Arc` so cloning is cheap.
#[derive(Clone)]
pub struct RsigmaMcp {
    tool_router: ToolRouter<Self>,
    state: Arc<State>,
    /// Named rulesets declared in the server's configuration.
    rulesets: Arc<BTreeMap<String, RulesetSpec>>,
    /// Follow links in rule directories that resolve outside them. Has no
    /// effect with a root: links never leave `--rules-dir`.
    follow_external_links: bool,
    /// The directory the lint config's pipeline files must stay inside when
    /// there is no root, such as the project a discovered config file came
    /// from.
    lint_config_root: Option<Arc<PathBuf>>,
}

impl RsigmaMcp {
    /// Build a handler with an optional default root for path-based calls, a
    /// lint configuration, and the sigma-cli delegation switch
    /// (`--allow-sigma-cli`; pass `false` for the previous behavior).
    pub fn new(root: Option<PathBuf>, lint_config: LintConfig, allow_sigma_cli: bool) -> Self {
        Self::build(root, lint_config, allow_sigma_cli, None, false)
            .expect("building without a daemon cannot fail")
    }

    /// Build a handler that also fronts a running daemon's control-plane API.
    ///
    /// The six read tools register whenever `connect` is supplied. The two
    /// write tools register only when `allow_operate_writes` is also true.
    pub fn with_daemon(
        root: Option<PathBuf>,
        lint_config: LintConfig,
        allow_sigma_cli: bool,
        connect: DaemonConnect,
        allow_operate_writes: bool,
    ) -> Result<Self, DaemonError> {
        Self::build(
            root,
            lint_config,
            allow_sigma_cli,
            Some(connect),
            allow_operate_writes,
        )
    }

    fn build(
        root: Option<PathBuf>,
        lint_config: LintConfig,
        allow_sigma_cli: bool,
        connect: Option<DaemonConnect>,
        allow_operate_writes: bool,
    ) -> Result<Self, DaemonError> {
        let daemon = connect.as_ref().map(DaemonClient::connect).transpose()?;
        let has_daemon = daemon.is_some();
        Ok(Self {
            tool_router: Self::tool_router(has_daemon, has_daemon && allow_operate_writes),
            state: Arc::new(State {
                root,
                lint_config,
                allow_sigma_cli,
                delegate_permits: tokio::sync::Semaphore::new(DELEGATE_MAX_CONCURRENT),
                daemon,
                allow_operate_writes: has_daemon && allow_operate_writes,
            }),
            rulesets: Arc::new(BTreeMap::new()),
            follow_external_links: false,
            lint_config_root: None,
        })
    }

    /// Attach the named rulesets declared in the server's configuration.
    pub fn with_rulesets(mut self, rulesets: BTreeMap<String, RulesetSpec>) -> Self {
        self.rulesets = Arc::new(rulesets);
        self
    }

    /// Follow links in rule, lint, and ruleset directories that resolve
    /// outside the directory being loaded. Ignored when a root is set, so a
    /// link never leads out of `--rules-dir`.
    pub fn with_follow_external_links(mut self, follow: bool) -> Self {
        self.follow_external_links = follow;
        self
    }

    /// Confine the lint config's pipeline files to `root` when the server
    /// has no `--rules-dir`, which confines them otherwise. Pass the project
    /// directory when the lint config came from a project config file.
    pub fn with_lint_config_root(mut self, root: Option<PathBuf>) -> Self {
        self.lint_config_root = root.map(Arc::new);
        self
    }

    fn root(&self) -> Option<&Path> {
        self.state.root.as_deref()
    }

    /// The directory the lint config's pipeline files must stay inside:
    /// the root, or else the one [`Self::with_lint_config_root`] set.
    fn lint_pipeline_root(&self) -> Option<&Path> {
        self.root()
            .or_else(|| self.lint_config_root.as_deref().map(PathBuf::as_path))
    }

    /// How rule directories are walked: confined to the root when one is
    /// set, otherwise to the directory, following external links only when
    /// asked to.
    fn rule_walk_options(&self) -> rsigma_parser::walk::WalkOptions<'_> {
        let options = rsigma_parser::walk::WalkOptions::new();
        match self.root() {
            Some(root) => options.confine_to(root),
            None => options.follow_external_links(self.follow_external_links),
        }
    }

    /// The lint configuration applied by `lint_rules` and `fix_rules`.
    fn lint_config(&self) -> &LintConfig {
        &self.state.lint_config
    }

    /// Whether `convert_rules` may delegate unknown targets to sigma-cli.
    fn allow_sigma_cli(&self) -> bool {
        self.state.allow_sigma_cli
    }

    /// The semaphore bounding concurrent sigma-cli subprocesses.
    fn delegate_permits(&self) -> &tokio::sync::Semaphore {
        &self.state.delegate_permits
    }

    /// The daemon client, when operate tools are registered.
    pub(crate) fn daemon(&self) -> Option<&DaemonClient> {
        self.state.daemon.as_ref()
    }

    /// `GET` a daemon route, or a content error when no daemon is configured.
    pub(crate) async fn daemon_get(&self, segments: &[&str], query: &[(&str, &str)]) -> Value {
        match self.daemon() {
            Some(client) => client.get(segments, query).await,
            None => json!({
                "ok": false,
                "error": "no daemon configured",
                "hint": "pass --daemon-url (or mcp.daemon_url)",
            }),
        }
    }

    /// `POST` to a daemon route, or a content error when no daemon is
    /// configured.
    pub(crate) async fn daemon_post(&self, segments: &[&str], body: &Value) -> Value {
        match self.daemon() {
            Some(client) => client.post(segments, body).await,
            None => json!({
                "ok": false,
                "error": "no daemon configured",
                "hint": "pass --daemon-url (or mcp.daemon_url)",
            }),
        }
    }

    /// Whether the mutating operate tools are registered.
    #[cfg(test)]
    pub(crate) fn allow_operate_writes(&self) -> bool {
        self.state.allow_operate_writes
    }

    /// Combine the per-tool routers into the single router rmcp dispatches over.
    ///
    /// Each submodule contributes a `*_router()` built by `#[tool_router]`;
    /// [`ToolRouter`] implements `Add`, so summing them yields a router holding
    /// the Engineer-cycle tools plus, when configured, the operate tools.
    fn tool_router(has_daemon: bool, allow_writes: bool) -> ToolRouter<Self> {
        let mut router = Self::parse_rule_router()
            + Self::parse_condition_router()
            + Self::lint_rules_router()
            + Self::validate_rules_router()
            + Self::evaluate_events_router()
            + Self::convert_rules_router()
            + Self::list_backends_router()
            + Self::list_fields_router()
            + Self::resolve_pipeline_router()
            + Self::list_builtin_pipelines_router()
            + Self::fix_rules_router()
            + Self::format_rules_router()
            + Self::author_ads_router()
            + Self::reverse_router()
            + Self::tune_rules_router()
            + Self::test_exemplars_router()
            + Self::lower_rules_router();
        if has_daemon {
            router = router
                + Self::list_incidents_router()
                + Self::get_incident_router()
                + Self::get_incident_bundle_router()
                + Self::list_risk_entities_router()
                + Self::get_rule_quality_router()
                + Self::list_silences_router()
                + Self::list_maintenance_windows_router();
            if allow_writes {
                router = router
                    + Self::create_silence_router()
                    + Self::create_maintenance_window_router()
                    + Self::post_disposition_router();
            }
        }
        router
    }
}

impl Default for RsigmaMcp {
    /// A handler with no path root, default lint configuration, and sigma-cli
    /// delegation disabled.
    fn default() -> Self {
        Self::new(None, LintConfig::default(), false)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for RsigmaMcp {
    fn get_info(&self) -> ServerConfig {
        // `ServerConfig` and `Implementation` are `#[non_exhaustive]`, so build
        // from `default()` and override the fields we care about.
        let mut info = ServerConfig::default();
        info.capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .build();
        info.server_info = Implementation::from_build_env();
        info.server_info.name = "rsigma-mcp".to_string();
        info.server_info.version = env!("CARGO_PKG_VERSION").to_string();
        let mut instructions = String::from(
            "Sigma detection-rule toolchain: parse, parse_condition, lint, validate, evaluate, \
             convert, tune, test exemplars, fix, list fields, resolve pipelines, and author ADS \
             detection-strategy metadata. Every tool accepts inline content (e.g. `yaml`) or a \
             file `path`. Resources expose the lint catalogue, the ADS section catalogue, and \
             modifier / MITRE reference data.",
        );
        if self.daemon().is_some() {
            instructions.push_str(
                " A daemon URL is configured, so operate tools are available: list_incidents, \
                 get_incident, get_incident_bundle, list_risk_entities, get_rule_quality, \
                 list_silences, and list_maintenance_windows.",
            );
            if self.state.allow_operate_writes {
                instructions.push_str(
                    " Write tools are also enabled: create_silence, create_maintenance_window, and post_disposition.",
                );
            }
        }
        info.instructions = Some(instructions);
        info
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let resources = vec![
            Resource::new(RESOURCE_LINT_CATALOGUE, "Lint rule catalogue"),
            Resource::new(RESOURCE_ADS_SCHEMA, "ADS section catalogue"),
            Resource::new(RESOURCE_MODIFIERS, "Sigma field modifiers"),
            Resource::new(RESOURCE_MITRE_TACTICS, "MITRE ATT&CK tactics"),
        ];
        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let value = match request.uri.as_str() {
            RESOURCE_LINT_CATALOGUE => to_value(&catalogue()),
            RESOURCE_ADS_SCHEMA => to_value(&ads_catalogue()),
            RESOURCE_MODIFIERS => reference_pairs_json(MODIFIERS),
            RESOURCE_MITRE_TACTICS => reference_pairs_json(MITRE_TACTICS),
            other => {
                return Err(McpError::resource_not_found(
                    format!("unknown resource '{other}'"),
                    None,
                ));
            }
        };
        let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
        Ok(ReadResourceResult::new(vec![ResourceContents::text(text, &request.uri)]).into())
    }
}

const RESOURCE_LINT_CATALOGUE: &str = "rsigma://lint/catalogue";
const RESOURCE_ADS_SCHEMA: &str = "rsigma://ads/schema";
const RESOURCE_MODIFIERS: &str = "rsigma://reference/modifiers";
const RESOURCE_MITRE_TACTICS: &str = "rsigma://reference/mitre-tactics";

/// Render a `(name, description)` reference table as a JSON array of objects.
fn reference_pairs_json(pairs: &[(&str, &str)]) -> Value {
    Value::Array(
        pairs
            .iter()
            .map(|(name, description)| json!({ "name": name, "description": description }))
            .collect(),
    )
}

// =============================================================================
// Test-only helpers shared across the per-tool `mod tests` modules
// =============================================================================
//
// Defined at the module root (not inside a `mod tests`) so every per-tool test
// module can reach them as `crate::tools::{handler, src, VALID_RULE,
// GOLDEN_RULE}` without duplicating the bodies.

/// A handler with no path root, default lint configuration, and sigma-cli
/// delegation disabled.
#[cfg(test)]
pub(crate) fn handler() -> RsigmaMcp {
    RsigmaMcp::new(None, LintConfig::default(), false)
}

/// A handler with sigma-cli delegation enabled and an optional rules root.
#[cfg(test)]
pub(crate) fn delegating_handler(root: Option<PathBuf>) -> RsigmaMcp {
    RsigmaMcp::new(root, LintConfig::default(), true)
}

/// A handler carrying the named rulesets under test.
#[cfg(test)]
pub(crate) fn ruleset_handler(
    root: Option<PathBuf>,
    rulesets: BTreeMap<String, RulesetSpec>,
) -> RsigmaMcp {
    RsigmaMcp::new(root, LintConfig::default(), false).with_rulesets(rulesets)
}

/// A ruleset spec with the given sources, relative ones joined onto `root`
/// (config paths resolve against the working directory, not `--rules-dir`),
/// and pipelines.
#[cfg(test)]
pub(crate) fn ruleset_spec(root: &Path, sources: &[&str], pipelines: &[&str]) -> RulesetSpec {
    RulesetSpec {
        sources: sources.iter().map(|source| root.join(source)).collect(),
        pipelines: pipelines.iter().map(|name| (*name).to_string()).collect(),
        ..Default::default()
    }
}

/// A handler pointed at `daemon_url`, with write tools gated by `allow_writes`.
#[cfg(test)]
pub(crate) fn operate_handler(daemon_url: &str, allow_writes: bool) -> RsigmaMcp {
    RsigmaMcp::with_daemon(
        None,
        LintConfig::default(),
        false,
        DaemonConnect {
            url: daemon_url.into(),
            ca_pem: None,
            token: None,
        },
        allow_writes,
    )
    .expect("test daemon client")
}

/// Run a future on a fresh current-thread runtime (the per-tool tests are
/// plain `#[test]` functions).
///
/// The runtime is shut down in the background: on Windows, tokio reads child
/// pipes through blocking-pool operations that only finish at pipe EOF, and a
/// killed `cmd.exe` fake can leave an orphaned grandchild holding the pipe
/// (there is no process-tree kill), so a synchronous runtime drop could block
/// until the orphan exits.
#[cfg(test)]
pub(crate) fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let output = runtime.block_on(future);
    runtime.shutdown_background();
    output
}

/// Write a fake `sigma` executable into `dir` that prints `stdout_body`,
/// prints `stderr_body` to stderr, sleeps `sleep_secs`, and exits with
/// `exit_code`. Returns the executable path (a shell script on Unix, a `.cmd`
/// batch file on Windows).
#[cfg(test)]
pub(crate) fn fake_sigma(
    dir: &Path,
    stdout_body: &str,
    stderr_body: &str,
    sleep_secs: u32,
    exit_code: i32,
) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("sigma");
        // `exec` replaces the shell with the sleeper so kill_on_drop
        // terminates the actual sleeping process; a plain `sleep` would be a
        // grandchild that survives the shell's death.
        let tail = if sleep_secs > 0 {
            format!("exec sleep {sleep_secs}")
        } else {
            format!("exit {exit_code}")
        };
        let script = format!(
            "#!/bin/sh\nprintf '%s' '{stdout_body}'\nprintf '%s' '{stderr_body}' >&2\n{tail}\n"
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let path = dir.join("sigma.cmd");
        let mut script = String::from("@echo off\r\n");
        if !stdout_body.is_empty() {
            script.push_str(&format!("echo {stdout_body}\r\n"));
        }
        if !stderr_body.is_empty() {
            script.push_str(&format!("echo {stderr_body} 1>&2\r\n"));
        }
        if sleep_secs > 0 {
            // Fully detach the sleeper from our stdio pipes: ping must not
            // inherit them, or an orphaned ping (kill_on_drop only kills
            // cmd.exe, not the tree) keeps the pipes open and blocks the
            // reader until it exits.
            script.push_str(&format!(
                "ping -n {} 127.0.0.1 > nul 2>&1 < nul\r\n",
                sleep_secs + 1
            ));
        }
        script.push_str(&format!("exit /b {exit_code}\r\n"));
        std::fs::write(&path, script).unwrap();
        path
    }
}

/// Wrap inline YAML as a [`shared::SourceInput`].
#[cfg(test)]
pub(crate) fn src(yaml: &str) -> shared::SourceInput {
    shared::SourceInput {
        yaml: Some(yaml.to_string()),
        path: None,
    }
}

/// A minimal valid rule reused across the per-tool tests.
#[cfg(test)]
pub(crate) const VALID_RULE: &str = r#"
title: Whoami Execution
id: 8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a
status: test
description: Detects whoami
author: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: whoami
    condition: selection
level: medium
tags:
    - attack.execution
"#;

/// A lowered IR document of [`VALID_RULE`], for tools that accept documents.
#[cfg(test)]
pub(crate) fn ir_document() -> String {
    let collection = rsigma_parser::parse_sigma_yaml(VALID_RULE).unwrap();
    let rule =
        rsigma_ir::lower_rule(&collection.rules[0], &rsigma_ir::LowerOptions::default()).unwrap();
    rsigma_ir::encode_document_json(
        &rsigma_ir::IrDocument::new(vec![rule], Vec::new(), None),
        false,
    )
    .unwrap()
}

/// A fuller rule used by the golden snapshot tests.
#[cfg(test)]
pub(crate) const GOLDEN_RULE: &str = r#"
title: Whoami Execution
id: 8b1d8c97-5b3a-4d77-9b48-7c5f7c8b1a2a
status: test
description: Detects whoami execution
author: rsigma
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: whoami
    condition: selection
level: medium
tags:
    - attack.execution
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_resources_round_trip() {
        // The data behind the MCP reference resources.
        let modifiers = reference_pairs_json(MODIFIERS);
        assert!(
            modifiers
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["name"] == "contains")
        );
        let cat = to_value(&catalogue());
        assert_eq!(cat.as_array().unwrap().len(), 107);
    }

    #[test]
    fn with_daemon_stores_client_and_write_gate() {
        let writes = operate_handler("http://127.0.0.1:9090", true);
        assert_eq!(
            writes.daemon().map(DaemonClient::base_url),
            Some("http://127.0.0.1:9090")
        );
        assert!(writes.allow_operate_writes());

        let reads_only = operate_handler("http://127.0.0.1:9090", false);
        assert!(reads_only.daemon().is_some());
        assert!(!reads_only.allow_operate_writes());

        let engineer = handler();
        assert!(engineer.daemon().is_none());
        assert!(!engineer.allow_operate_writes());
    }

    #[test]
    fn ads_schema_resource_round_trips() {
        // The data behind the rsigma://ads/schema resource: nine ADS sections,
        // each with an id and a carrier field.
        let schema = to_value(&ads_catalogue());
        let entries = schema.as_array().unwrap();
        assert_eq!(entries.len(), 9);
        assert!(entries.iter().any(|e| e["id"] == "validation"));
        let goal = entries.iter().find(|e| e["id"] == "goal").unwrap();
        assert_eq!(goal["carrier"]["field"], "description");
    }
}
