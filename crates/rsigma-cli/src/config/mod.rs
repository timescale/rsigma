//! Layered YAML configuration for rsigma.
//!
//! Configuration is resolved with the precedence (low to high):
//! compiled defaults < `/etc/rsigma` (`%ProgramData%\rsigma` on Windows) <
//! `~/.config/rsigma` < nearest `.rsigmarc` (walked up from CWD, no further
//! than the repository root, `$HOME`, or the filesystem the walk started on)
//! < `./rsigma.yaml` < environment variables < CLI flags. A discovered file
//! is read only when it and its directory belong to the invoking user or an
//! administrator (see [`trust`]). An explicit `--config <path>` replaces the
//! file-discovery set entirely (only that file is loaded), mirroring
//! `rsigma rule lint --config`.
//!
//! This module owns the file layer: discovery, layered loading, and
//! unknown-key / inactive-section diagnostics. The env and flag layers, plus
//! the mapping from config keys to concrete command settings, live in
//! `resolve` (added alongside the per-command wiring).

pub(crate) mod commands;
pub(crate) mod defaults;
mod resolve;
mod schema;
mod trust;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::fsutil::{path_within, project_write_refusal, with_suffix};

pub(crate) use schema::{
    ConvertGroupPartial, GlobalPartial, Merge, RsigmaConfigPartial, RulesetEntryPartial,
    manifest_path,
};
#[cfg(feature = "daemon")]
pub(crate) use schema::{TenantQuotasPartial, WhenPartial};

/// Load the config files and fold them with the compiled defaults and the
/// `RSIGMA_*` environment layer into one typed partial (precedence:
/// default < file < env). Exits with `CONFIG_ERROR` if a discovered file
/// cannot be read or parsed, or sets a key the schema does not know, after
/// printing every unknown key.
///
/// The CLI-flag layer is applied separately by each command, since only the
/// command knows which of its flags were set explicitly.
pub(crate) fn load_and_merge(explicit: Option<&Path>) -> RsigmaConfigPartial {
    try_load_and_merge(explicit).unwrap_or_else(|message| {
        eprintln!("{message}");
        std::process::exit(crate::exit_code::CONFIG_ERROR);
    })
}

/// [`load_and_merge`] that returns the error text (one line per problem)
/// instead of printing it and exiting.
pub(crate) fn try_load_and_merge(explicit: Option<&Path>) -> Result<RsigmaConfigPartial, String> {
    match load_layered(explicit) {
        Ok(loaded) => {
            if !loaded.unknown_keys.is_empty() {
                return Err(loaded
                    .unknown_keys
                    .iter()
                    .map(|(path, key)| {
                        format!("error: unknown config key '{key}' in {}", path.display())
                    })
                    .collect::<Vec<_>>()
                    .join("\n"));
            }
            for (path, reason) in &loaded.skipped_files {
                warn_once(skipped_file_warning(path, reason));
            }
            for (path, key) in &loaded.ignored_keys {
                warn_once(ignored_key_warning(path, key));
            }
            for section in inactive_sections(&loaded.config) {
                warn_once(format!(
                    "warning: config section '{section}' is set but inert in this build (feature disabled)"
                ));
            }
            Ok(defaults::defaults_partial()
                .merge(loaded.config)
                .merge(resolve::env_partial()))
        }
        Err(e) => Err(format!("error: {e}")),
    }
}

/// The config files folded with the `RSIGMA_*` environment layer, without the
/// compiled defaults, so a caller can tell which keys an operator set.
/// `None` when the files cannot be read.
#[cfg(feature = "daemon")]
pub(crate) fn operator_partial(explicit: Option<&Path>) -> Option<RsigmaConfigPartial> {
    load_layered(explicit)
        .ok()
        .map(|loaded| loaded.config.merge(resolve::env_partial()))
}

/// Exit with `CONFIG_ERROR` when discovery skipped the system or user config
/// file because another account could have written it, unless `allowed`
/// (`--allow-skipped-config`). A long-running server started without the
/// operator's own settings, such as its API guards, would otherwise run on
/// defaults with only a warning nobody reads. `command` names the server
/// in the message.
#[cfg(feature = "mcp")]
pub(crate) fn refuse_skipped_operator_config(
    explicit: Option<&Path>,
    allowed: bool,
    command: &str,
) {
    if let Err(message) = try_refuse_skipped_operator_config(explicit, allowed, command) {
        eprintln!("{message}");
        std::process::exit(crate::exit_code::CONFIG_ERROR);
    }
}

/// [`refuse_skipped_operator_config`] that returns the error text (one line
/// per skipped file) instead of printing it and exiting.
#[cfg(any(feature = "daemon", feature = "mcp"))]
pub(crate) fn try_refuse_skipped_operator_config(
    explicit: Option<&Path>,
    allowed: bool,
    command: &str,
) -> Result<(), String> {
    if allowed || explicit.is_some() {
        return Ok(());
    }
    let Ok(loaded) = load_layered(None) else {
        return Ok(());
    };
    if loaded.skipped_operator_files.is_empty() {
        return Ok(());
    }
    Err(loaded
        .skipped_operator_files
        .iter()
        .map(|(layer, path, reason)| {
            format!(
                "error: refusing to start {command}: the {} config {} was skipped: {reason}; fix who owns and may write it, pass it with --config, or pass --allow-skipped-config to start without it",
                layer.name(),
                path.display()
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Print a config warning to stderr unless this process already printed it.
/// A command can read the layered config more than once.
fn warn_once(message: String) {
    static PRINTED: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut printed = PRINTED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !printed.contains(&message) {
        eprintln!("{message}");
        printed.insert(message);
    }
}

/// Resolve the daemon admin address for client commands (`config reload`,
/// `engine status`, ...). Precedence: an explicit `--addr` wins, otherwise
/// `daemon.api.addr` from the layered config, otherwise the compiled default.
pub(crate) fn resolve_daemon_addr(addr: Option<String>, explicit: Option<&Path>) -> String {
    addr.unwrap_or_else(|| {
        load_and_merge(explicit)
            .daemon
            .and_then(|d| d.api)
            .and_then(|a| a.addr)
            .unwrap_or_else(|| defaults::API_ADDR.to_string())
    })
}

/// Build an admin endpoint URL from a `host:port` or full URL, appending
/// `path` (which must start with `/`). Wildcard bind addresses are mapped to
/// loopback so the client can connect to a daemon that advertised `0.0.0.0`
/// or `[::]`.
pub(crate) fn api_url(addr: &str, path: &str) -> String {
    if addr.starts_with("http://") || addr.starts_with("https://") {
        format!("{}{path}", addr.trim_end_matches('/'))
    } else {
        let host_port = addr
            .replace("0.0.0.0", "127.0.0.1")
            .replace("[::]", "[::1]");
        format!("http://{host_port}{path}")
    }
}

/// Best-effort lookup of `global.log_format` from the config files (honoring an
/// explicit `--config` path when present) and the `RSIGMA_*` env (no compiled
/// default, so this is `None` unless an operator set it). Used by `main` to
/// pick the CLI log format before any command runs. Quiet: unlike
/// `load_and_merge`, it never warns or exits.
pub(crate) fn discovered_log_format(explicit: Option<&Path>) -> Option<String> {
    let loaded = load_layered(explicit).ok()?;
    let merged = loaded.config.merge(resolve::env_partial());
    merged.global.and_then(|g| g.log_format)
}

/// Lookup of `global.tls_client_kx_policy` from the `RSIGMA_*` environment
/// layer, then the config file. The environment value applies even when the
/// config file cannot be loaded; a load failure is reported because a policy
/// set in that file would otherwise be dropped without notice.
pub(crate) fn discovered_tls_client_kx_policy(explicit: Option<&Path>) -> Option<String> {
    if let Some(policy) = resolve::env_partial()
        .global
        .and_then(|g| g.tls_client_kx_policy)
    {
        return Some(policy);
    }
    match load_layered(explicit) {
        Ok(loaded) => loaded.config.global.and_then(|g| g.tls_client_kx_policy),
        Err(e) => {
            warn_once(format!(
                "warning: {e}; global.tls_client_kx_policy from it is not applied, so outbound TLS uses prefer-pq"
            ));
            None
        }
    }
}

/// Best-effort lookup of `global.output_format` and `global.color` from the
/// config file and `RSIGMA_*` environment layers. Returns each layer
/// separately so invalid environment values can be rejected before precedence
/// resolution without discarding a valid file value. Quiet: like
/// [`discovered_log_format`], it never warns or exits.
pub(crate) fn discovered_global_output(
    explicit: Option<&Path>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let Some(loaded) = load_layered(explicit).ok() else {
        return (None, None, None, None);
    };
    let file_global = loaded.config.global.unwrap_or_default();
    let env_global = resolve::env_partial().global.unwrap_or_default();
    (
        file_global.output_format,
        file_global.color,
        env_global.output_format,
        env_global.color,
    )
}

/// Print the effective `section` config (defaults < file < env) as YAML to
/// stdout, used by `--dry-run`. CLI flags override these at runtime; that note
/// goes to stderr so the YAML on stdout stays clean.
pub(crate) fn print_dry_run(section: &str, base: &RsigmaConfigPartial) {
    let value = resolve::to_value(base);
    let filtered = value
        .get(section)
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    eprintln!(
        "# effective {section} config (defaults < file < env); CLI flags override these at runtime"
    );
    println!("{}", yaml_serde::to_string(&filtered).unwrap_or_default());
}

/// Errors surfaced while loading a config file.
#[derive(Debug)]
pub(crate) enum ConfigError {
    /// The file could not be read from disk.
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The file did not parse as a valid rsigma config document.
    Parse { path: PathBuf, message: String },
    /// Discovery found two candidate files for one layer and could not
    /// tell which one the operator meant (see [`LocationStatus::Conflict`]).
    Conflict(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Read { path, source } => {
                write!(f, "could not read config {}: {source}", path.display())
            }
            ConfigError::Parse { path, message } => {
                write!(f, "could not parse config {}: {message}", path.display())
            }
            ConfigError::Conflict(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// The result of loading and merging every config layer that was found.
#[derive(Debug, Default)]
pub(crate) struct LoadedConfig {
    /// The merged configuration across all loaded files.
    pub config: RsigmaConfigPartial,
    /// The files that were loaded, in increasing precedence order.
    pub sources: Vec<PathBuf>,
    /// Unknown keys encountered while parsing, paired with their file.
    pub unknown_keys: Vec<(PathBuf, String)>,
    /// [`PROTECTED_KEYS`] and [`PROTECTED_ENTRY_KEYS`] a project file set, as
    /// dotted keys paired with that file. They are not part of
    /// [`Self::config`].
    pub ignored_keys: Vec<(PathBuf, String)>,
    /// Whether a project layer (`./rsigma.yaml`, `./rsigma.yml`, `.rsigmarc`)
    /// was loaded. Tenancy refuses to start when one was.
    pub project_layer_loaded: bool,
    /// Discovered files that were not read because another account could
    /// have written them, each with the reason.
    pub skipped_files: Vec<(PathBuf, String)>,
    /// The entries of [`Self::skipped_files`] from the system or user layer,
    /// with that layer. Long-running servers refuse to start without them.
    pub skipped_operator_files: Vec<(Layer, PathBuf, String)>,
}

/// Return the user config directory (`$XDG_CONFIG_HOME/rsigma` or
/// `~/.config/rsigma`), following the XDG spec explicitly rather than
/// `dirs::config_dir()` (which is `~/Library/Application Support` on macOS).
fn user_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg);
        if !p.as_os_str().is_empty() {
            return Some(p.join("rsigma"));
        }
    }
    dirs::home_dir().map(|h| h.join(".config").join("rsigma"))
}

/// The existing `<stem>.yaml` and `<stem>.yml` in `dir`, in that order.
fn existing_candidates(dir: &Path, stem: &str) -> Vec<PathBuf> {
    ["yaml", "yml"]
        .iter()
        .map(|ext| dir.join(format!("{stem}.{ext}")))
        .filter(|candidate| candidate.is_file())
        .collect()
}

/// Walk up from `start` looking for a project `.rsigmarc`. The walk ends
/// after a repository root (see [`is_repository_root`]) or `home`, and
/// before it would leave the filesystem `start` is on.
fn find_rsigmarc(start: &Path, home: Option<&Path>, probe: &dyn trust::Probe) -> Option<PathBuf> {
    walk_up(start, home, probe, |dir| {
        let candidate = dir.join(".rsigmarc");
        candidate.is_file().then_some(candidate)
    })
}

/// Visit `start` and its ancestors until `found` returns a file. The walk
/// ends after a repository root or `home`, and before it would leave the
/// filesystem `start` is on.
fn walk_up(
    start: &Path,
    home: Option<&Path>,
    probe: &dyn trust::Probe,
    mut found: impl FnMut(&Path) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let home = home.and_then(|home| std::fs::canonicalize(home).ok());
    let device = probe.device(start);
    let mut current = start.to_path_buf();
    loop {
        if let Some(file) = found(&current) {
            return Some(file);
        }
        if is_repository_root(&current)
            || (home.is_some() && std::fs::canonicalize(&current).ok() == home)
        {
            return None;
        }
        if !current.pop() || probe.device(&current) != device {
            return None;
        }
    }
}

/// Whether `dir` is the root of a checkout: it holds version-control
/// metadata (see [`crate::fsutil::project_files::VCS_NAMES`]), such as
/// `.git` (a directory, or the file a worktree or submodule has) or Fossil's
/// `.fslckout` file. Configuration above it belongs to whatever contains the
/// checkout, not to the project.
pub(crate) fn is_repository_root(dir: &Path) -> bool {
    crate::fsutil::project_files::VCS_NAMES
        .iter()
        .any(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
}

/// Find the `.rsigma-lint.yml` (or `.rsigma-lint.yaml`) that applies to
/// `start`, a linted file or directory: the nearest one in `start` or an
/// ancestor. A relative `start` is searched no higher than the working
/// directory, and an absolute one no higher than `$HOME` or the filesystem it
/// is on. A file inside the checkout being linted (up to its repository root,
/// or the linted directory itself outside a repository) is as trusted as the
/// rules it lints; one above it is used only when no other account could have
/// written it, and is otherwise returned as skipped with the reason.
pub(crate) fn find_lint_config(start: &Path) -> LintConfigSearch {
    find_lint_config_in(start, dirs::home_dir().as_deref(), &trust::SystemProbe)
}

/// The lint config [`find_lint_config`] found for `start`, printing the
/// skipped-file warning when the nearest one was not read.
pub(crate) fn discovered_lint_config(start: &Path) -> Option<PathBuf> {
    match find_lint_config(start) {
        LintConfigSearch::Found(path) => Some(path),
        LintConfigSearch::Skipped(path, reason) => {
            warn_once(format!(
                "warning: skipping lint config {}: {reason}; pass it with --lint-config to read it anyway",
                path.display()
            ));
            None
        }
        LintConfigSearch::Missing => None,
    }
}

/// The outcome of [`find_lint_config`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LintConfigSearch {
    Found(PathBuf),
    Skipped(PathBuf, String),
    Missing,
}

fn find_lint_config_in(
    start: &Path,
    home: Option<&Path>,
    probe: &dyn trust::Probe,
) -> LintConfigSearch {
    let on_disk = |dir: &Path| -> PathBuf {
        if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir.to_path_buf()
        }
    };
    let dir = if start.is_file() {
        start.parent().unwrap_or(Path::new("")).to_path_buf()
    } else {
        start.to_path_buf()
    };
    let absolute = |dir: &Path| std::path::absolute(on_disk(dir)).unwrap_or_else(|_| on_disk(dir));
    let start_dir = absolute(&dir);
    let checkout = start_dir
        .ancestors()
        .find(|ancestor| is_repository_root(ancestor))
        .unwrap_or(&start_dir)
        .to_path_buf();
    let home = home.and_then(|home| std::fs::canonicalize(home).ok());
    let device = probe.device(&on_disk(&dir));
    let mut current = dir;
    loop {
        let found = [".rsigma-lint.yml", ".rsigma-lint.yaml"]
            .iter()
            .map(|name| current.join(name))
            .find(|candidate| candidate.is_file());
        if let Some(path) = found {
            if absolute(&current).starts_with(&checkout) {
                return LintConfigSearch::Found(path);
            }
            return match trust::untrusted_reason(&path, false, probe) {
                Some(reason) => LintConfigSearch::Skipped(path, reason),
                None => LintConfigSearch::Found(path),
            };
        }
        if home.is_some() && std::fs::canonicalize(on_disk(&current)).ok() == home {
            return LintConfigSearch::Missing;
        }
        if !current.pop() || probe.device(&on_disk(&current)) != device {
            return LintConfigSearch::Missing;
        }
    }
}

/// The discovery layer a config file was loaded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layer {
    /// `/etc/rsigma/config.yaml`, or `%ProgramData%\rsigma\config.yaml` on
    /// Windows.
    System,
    /// `~/.config/rsigma/config.yaml` (or under `$XDG_CONFIG_HOME`).
    User,
    /// The nearest `.rsigmarc`, walked up from the current directory.
    ProjectRc,
    /// `./rsigma.yaml` in the current directory.
    ProjectYaml,
    /// The file named by `--config`, which replaces discovery.
    Explicit,
}

impl Layer {
    /// Whether the file came from the working tree rather than from the
    /// operator. Project files ship with whatever repository is checked out,
    /// so they may not set [`PROTECTED_KEYS`].
    fn is_project(self) -> bool {
        matches!(self, Layer::ProjectRc | Layer::ProjectYaml)
    }

    /// The layer's name in `config path` output.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Layer::System => "system",
            Layer::User => "user",
            Layer::ProjectRc => "project_rc",
            Layer::ProjectYaml => "project_yaml",
            Layer::Explicit => "explicit",
        }
    }
}

/// A location config discovery searched, lowest precedence first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Location {
    pub layer: Layer,
    /// The file found, or where it was looked for. For a `.rsigmarc` that
    /// was not found, the directory the upward walk started in.
    pub path: PathBuf,
    pub status: LocationStatus,
}

/// Whether discovery read the file at a [`Location`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocationStatus {
    Loaded,
    Missing,
    /// Present, but not read because another account could have written it.
    Skipped(String),
    /// Both `<stem>.yaml` and `<stem>.yml` exist and one of them could have
    /// been written by another account, so neither is read and loading
    /// fails: which file applies would be up to that account.
    Conflict(String),
}

/// The directories config discovery looks in.
struct SearchRoots {
    system: Option<PathBuf>,
    user: Option<PathBuf>,
    /// The absolute current directory, where the `.rsigmarc` walk starts.
    cwd: Option<PathBuf>,
    /// The walk stops after this directory.
    home: Option<PathBuf>,
    /// The directory holding `rsigma.yaml`.
    project: PathBuf,
}

impl SearchRoots {
    fn current() -> Self {
        Self {
            system: trust::system_config_dir(),
            user: user_config_dir(),
            cwd: std::env::current_dir().ok(),
            home: dirs::home_dir(),
            project: PathBuf::from("."),
        }
    }
}

/// Every location config discovery searches, lowest precedence first. With
/// `explicit`, only that file, which is read as given so a bad `--config`
/// surfaces a clear error.
pub(crate) fn search(explicit: Option<&Path>) -> Vec<Location> {
    match explicit {
        Some(path) => vec![Location {
            layer: Layer::Explicit,
            path: path.to_path_buf(),
            status: LocationStatus::Loaded,
        }],
        None => search_in(&SearchRoots::current(), &trust::SystemProbe),
    }
}

fn search_in(roots: &SearchRoots, probe: &dyn trust::Probe) -> Vec<Location> {
    let located = |layer: Layer, found: Option<PathBuf>, missing: PathBuf| match found {
        None => Location {
            layer,
            path: missing,
            status: LocationStatus::Missing,
        },
        Some(path) => {
            let status = match trust::untrusted_reason(&path, !layer.is_project(), probe) {
                Some(reason) => LocationStatus::Skipped(reason),
                None => LocationStatus::Loaded,
            };
            Location {
                layer,
                path,
                status,
            }
        }
    };
    let stem_located = |layer: Layer, dir: &Path, stem: &str| {
        let candidates = existing_candidates(dir, stem);
        if let [yaml, yml] = candidates.as_slice() {
            let untrusted = [yaml, yml].into_iter().find(|candidate| {
                trust::untrusted_reason(candidate, !layer.is_project(), probe).is_some()
            });
            if let Some(untrusted) = untrusted {
                return Location {
                    layer,
                    path: yaml.clone(),
                    status: LocationStatus::Conflict(format!(
                        "both {} and {} exist and {} is not trusted; remove one",
                        yaml.display(),
                        yml.display(),
                        untrusted.display()
                    )),
                };
            }
        }
        located(
            layer,
            candidates.into_iter().next(),
            dir.join(format!("{stem}.yaml")),
        )
    };
    let mut locations = Vec::new();
    for (layer, dir) in [(Layer::System, &roots.system), (Layer::User, &roots.user)] {
        if let Some(dir) = dir {
            locations.push(stem_located(layer, dir, "config"));
        }
    }
    if let Some(cwd) = &roots.cwd {
        locations.push(located(
            Layer::ProjectRc,
            find_rsigmarc(cwd, roots.home.as_deref(), probe),
            cwd.clone(),
        ));
    }
    locations.push(stem_located(Layer::ProjectYaml, &roots.project, "rsigma"));
    locations
}

/// Resolve the ordered list of config files to load, lowest precedence first.
pub(crate) fn discover(explicit: Option<&Path>) -> Vec<PathBuf> {
    search(explicit)
        .into_iter()
        .filter(|location| location.status == LocationStatus::Loaded)
        .map(|location| location.path)
        .collect()
}

/// A security-sensitive config key that project files (`.rsigmarc`,
/// `./rsigma.yaml`) may not set.
///
/// Each of these opens a gate (a listener, a write path, a subprocess, a
/// network client, a state store, a publish subject) or weakens a guard that
/// a repository could otherwise change just by being the current directory.
/// They are honored from `--config`, the user and system config files,
/// `RSIGMA_*` environment variables, and flags. A write path a project file
/// may set is kept only while [`project_write_refusal`] accepts it.
///
/// The conversion values sigma-cli receives (`target`, `format`,
/// `pipelines`, `options`) stay in the merged config, marked in
/// [`ConvertGroupPartial::project_values`], because native backends may use
/// them; `backend build` refuses to delegate a group that would pass one on
/// unless the operator sets `convert.allow_delegation`.
pub(crate) struct ProtectedKey {
    /// Dotted config path, as printed in warnings and docs.
    pub key: &'static str,
    /// Clear the key from a project file's partial. `project_dir` is the
    /// directory holding that file. Returns whether a value was removed.
    strip: fn(&mut RsigmaConfigPartial, project_dir: &Path) -> bool,
}

fn mcp(config: &mut RsigmaConfigPartial) -> Option<&mut schema::McpPartial> {
    config.mcp.as_mut()
}

fn daemon(config: &mut RsigmaConfigPartial) -> Option<&mut schema::DaemonPartial> {
    config.daemon.as_mut()
}

fn api(config: &mut RsigmaConfigPartial) -> Option<&mut schema::ApiPartial> {
    daemon(config)?.api.as_mut()
}

fn output(config: &mut RsigmaConfigPartial) -> Option<&mut schema::OutputPartial> {
    daemon(config)?.output.as_mut()
}

fn engine(config: &mut RsigmaConfigPartial) -> Option<&mut schema::EnginePartial> {
    daemon(config)?.engine.as_mut()
}

/// Clear `slot` and return whether it held a value.
fn take<T>(slot: Option<&mut Option<T>>) -> bool {
    slot.is_some_and(|value| value.take().is_some())
}

/// Clear an opt-in flag only when it is `true`: a project file may still
/// turn the gate off.
fn take_true(slot: Option<&mut Option<bool>>) -> bool {
    slot.is_some_and(|value| value.take_if(|on| *on).is_some())
}

/// Every key project files may not set. `scripts/docs-audit/check_sources.py`
/// checks that the configuration and security references list each one.
pub(crate) const PROTECTED_KEYS: &[ProtectedKey] = &[
    ProtectedKey {
        key: "mcp.http_addr",
        strip: |c, _| take(mcp(c).map(|m| &mut m.http_addr)),
    },
    ProtectedKey {
        key: "mcp.allow_unconfined_paths",
        strip: |c, _| take_true(mcp(c).map(|m| &mut m.allow_unconfined_paths)),
    },
    ProtectedKey {
        key: "mcp.allow_sigma_cli",
        strip: |c, _| take_true(mcp(c).map(|m| &mut m.allow_sigma_cli)),
    },
    ProtectedKey {
        key: "mcp.daemon_url",
        strip: |c, _| take(mcp(c).map(|m| &mut m.daemon_url)),
    },
    ProtectedKey {
        key: "mcp.daemon_ca",
        strip: |c, _| take(mcp(c).map(|m| &mut m.daemon_ca)),
    },
    ProtectedKey {
        key: "mcp.allow_operate_writes",
        strip: |c, _| take_true(mcp(c).map(|m| &mut m.allow_operate_writes)),
    },
    // A project may point these at its own tree, but not at paths outside
    // the project.
    ProtectedKey {
        key: "mcp.rules_dir",
        strip: |c, project_dir| mcp(c).is_some_and(|m| take_outside(&mut m.rules_dir, project_dir)),
    },
    ProtectedKey {
        key: "mcp.lint_config",
        strip: |c, project_dir| {
            mcp(c).is_some_and(|m| take_outside(&mut m.lint_config, project_dir))
        },
    },
    // Files that can declare `command` and HTTP sources or enrichers.
    ProtectedKey {
        key: "daemon.sources",
        strip: |c, _| take(daemon(c).map(|d| &mut d.sources)),
    },
    ProtectedKey {
        key: "daemon.enrichers",
        strip: |c, _| take(daemon(c).map(|d| &mut d.enrichers)),
    },
    ProtectedKey {
        key: "daemon.dispositions.source",
        strip: |c, _| {
            take(
                daemon(c)
                    .and_then(|d| d.dispositions.as_mut())
                    .map(|d| &mut d.source),
            )
        },
    },
    // Destinations that receive detections, failed events, or audit lines.
    ProtectedKey {
        key: "daemon.output.sinks",
        strip: |c, _| take(output(c).map(|o| &mut o.sinks)),
    },
    ProtectedKey {
        key: "daemon.output.dlq",
        strip: |c, _| take(output(c).map(|o| &mut o.dlq)),
    },
    ProtectedKey {
        key: "daemon.output.webhooks",
        strip: |c, _| take(output(c).map(|o| &mut o.webhooks)),
    },
    // A NATS input connects with the operator's NATS credentials, and
    // binding a unix:// path replaces whatever stale socket sits there.
    ProtectedKey {
        key: "daemon.input.source",
        strip: |c, project_dir| {
            daemon(c)
                .and_then(|d| d.input.as_mut())
                .is_some_and(|input| {
                    if input.source.as_deref().is_some_and(|s| {
                        s.starts_with("nats://") || unix_path_outside(s, project_dir)
                    }) {
                        input.source = None;
                        true
                    } else {
                        false
                    }
                })
        },
    },
    // Tenancy identity and the source binding decide which tenant an event
    // belongs to. Turning tenancy off is the dangerous direction, so a project
    // file may not set them at all.
    ProtectedKey {
        key: "daemon.tenancy",
        strip: |c, _| take(daemon(c).map(|d| &mut d.tenancy)),
    },
    ProtectedKey {
        key: "daemon.input.tenant",
        strip: |c, _| {
            take(
                daemon(c)
                    .and_then(|d| d.input.as_mut())
                    .map(|i| &mut i.tenant),
            )
        },
    },
    ProtectedKey {
        key: "daemon.input.nats_tenants",
        strip: |c, _| {
            take(
                daemon(c)
                    .and_then(|d| d.input.as_mut())
                    .map(|i| &mut i.nats_tenants),
            )
        },
    },
    // A durable consumer name could join another deployment's consumer and
    // pull its messages.
    ProtectedKey {
        key: "daemon.nats.consumer_group",
        strip: |c, _| {
            take(
                daemon(c)
                    .and_then(|d| d.nats.as_mut())
                    .map(|n| &mut n.consumer_group),
            )
        },
    },
    // Client commands send the API token to this address, and the server
    // binds it.
    ProtectedKey {
        key: "daemon.api.addr",
        strip: |c, project_dir| {
            api(c).is_some_and(|a| {
                if a.addr
                    .as_deref()
                    .is_some_and(|addr| !is_local_api_addr(addr, project_dir))
                {
                    a.addr = None;
                    true
                } else {
                    false
                }
            })
        },
    },
    // API listener guards.
    ProtectedKey {
        key: "daemon.api.auth",
        strip: |c, _| take(api(c).map(|a| &mut a.auth)),
    },
    ProtectedKey {
        key: "daemon.api.allowed_hosts",
        strip: |c, _| take(api(c).map(|a| &mut a.allowed_hosts)),
    },
    ProtectedKey {
        key: "daemon.api.allow_unauthenticated",
        strip: |c, _| take_true(api(c).map(|a| &mut a.allow_unauthenticated)),
    },
    ProtectedKey {
        key: "daemon.api.tls.allow_plaintext",
        strip: |c, _| {
            take_true(
                api(c)
                    .and_then(|a| a.tls.as_mut())
                    .map(|t| &mut t.allow_plaintext),
            )
        },
    },
    ProtectedKey {
        key: "daemon.api.tls.client_ca",
        strip: |c, _| {
            take(
                api(c)
                    .and_then(|a| a.tls.as_mut())
                    .map(|t| &mut t.client_ca),
            )
        },
    },
    ProtectedKey {
        key: "daemon.api.audit",
        strip: |c, _| take(api(c).map(|a| &mut a.audit)),
    },
    // Opt-in endpoints and stores that expose raw events or detections.
    ProtectedKey {
        key: "daemon.tap.enabled",
        strip: |c, _| {
            take_true(
                daemon(c)
                    .and_then(|d| d.tap.as_mut())
                    .map(|t| &mut t.enabled),
            )
        },
    },
    ProtectedKey {
        key: "daemon.tail.enabled",
        strip: |c, _| {
            take_true(
                daemon(c)
                    .and_then(|d| d.tail.as_mut())
                    .map(|t| &mut t.enabled),
            )
        },
    },
    ProtectedKey {
        key: "daemon.capture.enabled",
        strip: |c, _| {
            take_true(
                daemon(c)
                    .and_then(|d| d.capture.as_mut())
                    .map(|t| &mut t.enabled),
            )
        },
    },
    ProtectedKey {
        key: "daemon.capture.spool_dir",
        strip: |c, _| {
            take(
                daemon(c)
                    .and_then(|d| d.capture.as_mut())
                    .map(|t| &mut t.spool_dir),
            )
        },
    },
    // Egress and remote-include guards for HTTP clients and pipelines.
    ProtectedKey {
        key: "daemon.engine.egress_policy",
        strip: |c, _| take(engine(c).map(|e| &mut e.egress_policy)),
    },
    ProtectedKey {
        key: "daemon.engine.allow_remote_include",
        strip: |c, _| take_true(engine(c).map(|e| &mut e.allow_remote_include)),
    },
    // The state database restores correlation, alert, and risk state and
    // holds the audit trail, so a checkout may not choose it, even inside
    // the project: a database it ships could carry triggers or altered
    // tables.
    ProtectedKey {
        key: "daemon.state.db",
        strip: |c, _| take(daemon(c).and_then(|d| d.state.as_mut()).map(|s| &mut s.db)),
    },
    // Alert-pipeline and risk files set NATS subjects incidents are
    // published to and the limits on silences.
    ProtectedKey {
        key: "daemon.alert_pipeline",
        strip: |c, _| take(daemon(c).map(|d| &mut d.alert_pipeline)),
    },
    ProtectedKey {
        key: "daemon.risk",
        strip: |c, _| take(daemon(c).map(|d| &mut d.risk)),
    },
    // The maintenance file suppresses correlations and sets the limits on
    // API maintenance windows.
    ProtectedKey {
        key: "daemon.correlation.maintenance",
        strip: |c, _| {
            take(
                daemon(c)
                    .and_then(|d| d.correlation.as_mut())
                    .map(|c| &mut c.maintenance),
            )
        },
    },
    // The listener's certificate and key: a key pair shipped in a checkout
    // is known to whoever wrote it.
    ProtectedKey {
        key: "daemon.api.tls.cert",
        strip: |c, _| take(api(c).and_then(|a| a.tls.as_mut()).map(|t| &mut t.cert)),
    },
    ProtectedKey {
        key: "daemon.api.tls.key",
        strip: |c, _| take(api(c).and_then(|a| a.tls.as_mut()).map(|t| &mut t.key)),
    },
    // The STIX store `type: stix` enrichers read indicators and markings
    // from.
    ProtectedKey {
        key: "daemon.stix_store",
        strip: |c, _| take(daemon(c).map(|d| &mut d.stix_store)),
    },
    ProtectedKey {
        key: "daemon.stix_store_allow_custom",
        strip: |c, _| daemon(c).is_some_and(|d| std::mem::take(&mut d.stix_store_allow_custom)),
    },
    // Files the CLI creates or truncates.
    ProtectedKey {
        key: "eval.output",
        strip: |c, project_dir| {
            c.eval
                .as_mut()
                .is_some_and(|e| take_outside(&mut e.output, project_dir))
        },
    },
    ProtectedKey {
        key: "backtest.findings",
        strip: |c, project_dir| {
            c.backtest
                .as_mut()
                .is_some_and(|b| take_outside(&mut b.findings, project_dir))
        },
    },
    ProtectedKey {
        key: "scorecard.report",
        strip: |c, project_dir| {
            c.scorecard
                .as_mut()
                .is_some_and(|s| take_outside(&mut s.report, project_dir))
        },
    },
    ProtectedKey {
        key: "convert.defaults.output",
        strip: |c, project_dir| {
            c.convert
                .as_mut()
                .and_then(|convert| convert.defaults.as_mut())
                .is_some_and(|defaults| take_convert_output(defaults, project_dir))
        },
    },
    // Opt-ins only an operator may give.
    ProtectedKey {
        key: "convert.allow_delegation",
        strip: |c, _| {
            take_true(
                c.convert
                    .as_mut()
                    .map(|convert| &mut convert.allow_delegation),
            )
        },
    },
    ProtectedKey {
        key: "global.allow_project_overwrite",
        strip: |c, _| take_true(c.global.as_mut().map(|g| &mut g.allow_project_overwrite)),
    },
    // Inputs the CLI downloads when they are URLs. A project may still name
    // local files.
    ProtectedKey {
        key: "coverage.atomics",
        strip: |c, _| take_url(c.coverage.as_mut().map(|s| &mut s.atomics)),
    },
    ProtectedKey {
        key: "coverage.baseline",
        strip: |c, _| take_url(c.coverage.as_mut().map(|s| &mut s.baseline)),
    },
    ProtectedKey {
        key: "visibility.mapping",
        strip: |c, _| take_url(c.visibility.as_mut().map(|s| &mut s.mapping)),
    },
    ProtectedKey {
        key: "scorecard.metrics",
        strip: |c, _| take_url(c.scorecard.as_mut().map(|s| &mut s.metrics)),
    },
    ProtectedKey {
        key: "hygiene.metrics",
        strip: |c, _| take_url(c.hygiene.as_mut().map(|s| &mut s.metrics)),
    },
];

/// Every path-typed key a project file may set, as dotted paths where `*`
/// matches any map key or list index. A value here, any string in a list
/// here, or the `file` or `dir` of an overlay entry, that is a network path
/// ([`crate::fetch::is_network_path`]) makes [`strip_network_paths`] drop
/// the whole key. `unix://` addresses are judged by their path.
const PROJECT_PATH_KEYS: &[&str] = &[
    "daemon.rules",
    "daemon.pipelines",
    "daemon.sources",
    "daemon.enrichers",
    "daemon.stix_store",
    "daemon.alert_pipeline",
    "daemon.risk",
    "daemon.correlation.maintenance",
    "daemon.schema.config",
    "daemon.input.source",
    "daemon.input.nats_tenants.*.credentials_file",
    "daemon.api.addr",
    "daemon.api.tls.cert",
    "daemon.api.tls.key",
    "daemon.api.tls.client_ca",
    "daemon.state.db",
    "daemon.dispositions.source",
    "daemon.capture.spool_dir",
    "eval.rules",
    "eval.pipelines",
    "eval.schema.config",
    "eval.output",
    "backtest.rules",
    "backtest.corpus",
    "backtest.expectations",
    "backtest.pipelines",
    "backtest.findings",
    "coverage.rules",
    "coverage.atomics",
    "coverage.baseline",
    "coverage.targets",
    "scorecard.backtest",
    "scorecard.coverage",
    "scorecard.metrics",
    "scorecard.triage",
    "scorecard.report",
    "visibility.mapping",
    "hygiene.rules",
    "hygiene.metrics",
    "hygiene.fields",
    "mcp.lint_config",
    "mcp.rules_dir",
    "mcp.daemon_ca",
    "rulesets.*.sources",
    "rulesets.*.pipelines",
    "rulesets.*.overlays",
    "rulesets.*.output",
    "convert.defaults.pipelines",
    "convert.defaults.output",
    "convert.groups.*.pipelines",
    "convert.groups.*.output",
];

/// Remove every [`PROJECT_PATH_KEYS`] entry that names a network path from a
/// project file's partial, before anything resolves those paths, and return
/// the dotted keys that were set. Windows resolves a UNC path by connecting
/// to the host it names, so a checkout could otherwise make rsigma reach out
/// just by being loaded.
fn strip_network_paths(
    config: &mut RsigmaConfigPartial,
    path: &Path,
) -> Result<Vec<String>, ConfigError> {
    fn names_network_path(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::String(text) => {
                crate::fetch::is_network_path(text.strip_prefix("unix://").unwrap_or(text))
            }
            serde_json::Value::Array(items) => items.iter().any(names_network_path),
            serde_json::Value::Object(overlay) => ["file", "dir"]
                .iter()
                .any(|key| overlay.get(*key).is_some_and(names_network_path)),
            _ => false,
        }
    }

    fn strip(
        value: &mut serde_json::Value,
        pattern: &[&str],
        dotted: &mut Vec<String>,
        found: &mut Vec<String>,
    ) {
        let Some((head, rest)) = pattern.split_first() else {
            return;
        };
        // A ruleset must list its sources, so an emptied list stands in for
        // the dropped one and the ruleset fails to resolve.
        let required =
            dotted.first().is_some_and(|section| section == "rulesets") && *head == "sources";
        let children: Vec<(String, &mut serde_json::Value)> = match (value, *head) {
            (serde_json::Value::Object(fields), "*") => fields
                .iter_mut()
                .map(|(key, child)| (key.clone(), child))
                .collect(),
            (serde_json::Value::Array(items), "*") => items
                .iter_mut()
                .enumerate()
                .map(|(index, child)| (index.to_string(), child))
                .collect(),
            (serde_json::Value::Object(fields), key) if rest.is_empty() => {
                if fields.get(key).is_some_and(names_network_path) {
                    if required {
                        fields.insert(key.to_string(), serde_json::Value::Array(Vec::new()));
                    } else {
                        fields.remove(key);
                    }
                    dotted.push(key.to_string());
                    found.push(dotted.join("."));
                    dotted.pop();
                }
                return;
            }
            (serde_json::Value::Object(fields), key) => fields
                .get_mut(key)
                .map(|child| (key.to_string(), child))
                .into_iter()
                .collect(),
            _ => return,
        };
        for (key, child) in children {
            dotted.push(key);
            strip(child, rest, dotted, found);
            dotted.pop();
        }
    }

    let mut value = resolve::to_value(config);
    let mut found = Vec::new();
    for pattern in PROJECT_PATH_KEYS {
        let pattern: Vec<&str> = pattern.split('.').collect();
        strip(&mut value, &pattern, &mut Vec::new(), &mut found);
    }
    if !found.is_empty() {
        *config = serde_json::from_value(value).map_err(|error| ConfigError::Parse {
            path: path.to_path_buf(),
            message: format!("cannot drop the network paths it names: {error}"),
        })?;
    }
    Ok(found)
}

/// Clear `slot` when it holds a URL rather than a local path.
fn take_url(slot: Option<&mut Option<String>>) -> bool {
    slot.is_some_and(|value| {
        value
            .take_if(|spec| crate::fetch::is_remote(spec))
            .is_some()
    })
}

/// A security-sensitive key inside every entry of a named map, such as
/// `rulesets.<name>.output`. Project files may not set it, as for
/// [`PROTECTED_KEYS`].
pub(crate) struct ProtectedEntryKey {
    /// Dotted config path with `*` standing for the entry name.
    pub key: &'static str,
    /// Clear the key from every entry of a project file's partial that may
    /// not set it. `project_dir` is the directory holding that file. Returns
    /// the names of the entries it was cleared from.
    strip: fn(&mut RsigmaConfigPartial, project_dir: &Path) -> Vec<String>,
}

/// Every per-entry key project files may not set.
/// `scripts/docs-audit/check_sources.py` checks that the configuration and
/// security references list each one.
pub(crate) const PROTECTED_ENTRY_KEYS: &[ProtectedEntryKey] = &[
    // `ruleset build` writes the directory and deletes stale files in it.
    ProtectedEntryKey {
        key: "rulesets.*.output",
        strip: |c, project_dir| {
            strip_entries(c.rulesets.as_mut(), |spec| {
                take_outside(&mut spec.output, project_dir)
            })
        },
    },
    ProtectedEntryKey {
        key: "convert.groups.*.output",
        strip: |c, project_dir| {
            strip_entries(
                c.convert
                    .as_mut()
                    .and_then(|convert| convert.groups.as_mut()),
                |group| take_convert_output(group, project_dir),
            )
        },
    },
];

/// Apply `strip` to every entry of `map` and return the names it cleared.
fn strip_entries<T>(
    map: Option<&mut BTreeMap<String, T>>,
    mut strip: impl FnMut(&mut T) -> bool,
) -> Vec<String> {
    map.into_iter()
        .flatten()
        .filter_map(|(name, entry)| strip(entry).then(|| name.clone()))
        .collect()
}

/// Clear a conversion group's output when it, or the manifest written next
/// to it, lies outside `project_dir`.
fn take_convert_output(group: &mut schema::ConvertGroupPartial, project_dir: &Path) -> bool {
    take_outside_with(&mut group.output, project_dir, &[schema::MANIFEST_SUFFIX])
}

/// Whether `spec` is a `unix://` address whose path lies outside
/// `project_dir`.
fn unix_path_outside(spec: &str, project_dir: &Path) -> bool {
    spec.strip_prefix("unix://")
        .is_some_and(|path| !path_within(Path::new(path), project_dir))
}

/// Whether a project file may set `addr` as the API address: a loopback
/// `host:port`, or a `unix://` path inside `project_dir`.
fn is_local_api_addr(addr: &str, project_dir: &Path) -> bool {
    if let Some(path) = addr.strip_prefix("unix://") {
        return path_within(Path::new(path), project_dir);
    }
    if let Ok(socket) = addr.parse::<std::net::SocketAddr>() {
        return socket.ip().is_loopback();
    }
    addr.rsplit_once(':').is_some_and(|(host, port)| {
        host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok()
    })
}

/// Clear `path` when it lies outside `project_dir`. Returns whether it did.
fn take_outside(path: &mut Option<PathBuf>, project_dir: &Path) -> bool {
    take_outside_with(path, project_dir, &[])
}

/// Clear `path`, a file rsigma writes, when it or a sibling file
/// `<path><suffix>` written along with it may not be written inside
/// `project_dir` (see [`project_write_refusal`]). Returns whether it did.
fn take_outside_with(path: &mut Option<PathBuf>, project_dir: &Path, suffixes: &[&str]) -> bool {
    let outside = path.as_deref().is_some_and(|p| {
        project_write_refusal(p, project_dir).is_some()
            || suffixes
                .iter()
                .any(|suffix| project_write_refusal(&with_suffix(p, suffix), project_dir).is_some())
    });
    if outside {
        *path = None;
    }
    outside
}

/// Remove every [`PROTECTED_KEYS`] and [`PROTECTED_ENTRY_KEYS`] entry from a
/// project file's partial and return the dotted keys that were set.
fn strip_untrusted(config: &mut RsigmaConfigPartial, project_dir: &Path) -> Vec<String> {
    let mut stripped: Vec<String> = PROTECTED_KEYS
        .iter()
        .filter(|protected| (protected.strip)(config, project_dir))
        .map(|protected| protected.key.to_string())
        .collect();
    for protected in PROTECTED_ENTRY_KEYS {
        for name in (protected.strip)(config, project_dir) {
            stripped.push(protected.key.replacen('*', &name, 1));
        }
    }
    stripped
}

/// Record which values a project file kept after [`strip_untrusted`], with
/// `project_dir` as the root every output it names must stay inside when it
/// is written.
fn mark_project_values(config: &mut RsigmaConfigPartial, project_dir: &Path) {
    let root = std::path::absolute(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let set = |present: bool| present.then(|| root.clone());
    config.origin = schema::ProjectOrigin {
        eval_output: set(config.eval.as_ref().is_some_and(|e| e.output.is_some())),
        backtest_findings: set(config
            .backtest
            .as_ref()
            .is_some_and(|b| b.findings.is_some())),
        scorecard_report: set(config
            .scorecard
            .as_ref()
            .is_some_and(|s| s.report.is_some())),
        mcp_lint_config: set(config.mcp.as_ref().is_some_and(|m| m.lint_config.is_some())),
        rulesets: config
            .rulesets
            .iter()
            .flatten()
            .map(|(name, _)| (name.clone(), root.clone()))
            .collect(),
    };
    let Some(convert) = config.convert.as_mut() else {
        return;
    };
    let groups = convert
        .groups
        .iter_mut()
        .flat_map(|groups| groups.values_mut());
    for group in convert.defaults.iter_mut().chain(groups) {
        if group.output.is_some() {
            group.output_root = Some(root.clone());
        }
        group.mark_project_values();
    }
}

/// Render an ignored-key path as the dotted key an operator writes, such as
/// `daemon.api.adr`. `serde_ignored` prints `?` for each `Option` and newtype
/// layer, which is not part of the YAML.
fn dotted_key(path: &serde_ignored::Path<'_>) -> String {
    fn push(path: &serde_ignored::Path<'_>, segments: &mut Vec<String>) {
        match path {
            serde_ignored::Path::Root => {}
            serde_ignored::Path::Seq { parent, index } => {
                push(parent, segments);
                segments.push(index.to_string());
            }
            serde_ignored::Path::Map { parent, key } => {
                push(parent, segments);
                segments.push(key.clone());
            }
            serde_ignored::Path::Some { parent }
            | serde_ignored::Path::NewtypeStruct { parent }
            | serde_ignored::Path::NewtypeVariant { parent } => push(parent, segments),
        }
    }
    let mut segments = Vec::new();
    push(path, &mut segments);
    segments.join(".")
}

/// Parse a single config file into a partial plus the unknown keys it carried.
fn load_file(path: &Path) -> Result<(RsigmaConfigPartial, Vec<String>), ConfigError> {
    let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;

    let mut unknown = Vec::new();
    let mut docs = yaml_serde::Deserializer::from_str(&content);
    let Some(doc) = docs.next() else {
        // Empty file (or comments only): nothing to merge.
        return Ok((RsigmaConfigPartial::default(), unknown));
    };

    let partial: RsigmaConfigPartial =
        serde_ignored::deserialize(doc, |path| unknown.push(dotted_key(&path))).map_err(|e| {
            let raw = e.to_string();
            // A top-level scalar/sequence/null produces serde's terse
            // "invalid type: …, expected struct RsigmaConfigPartial". Rewrite it
            // into something an operator can act on.
            let message = if raw.contains("expected struct RsigmaConfigPartial") {
                format!(
                    "top-level config must be a YAML mapping of sections \
                 (global, daemon, eval, backtest, coverage, scorecard, visibility, doc, hygiene, mcp, rulesets, convert); got {raw}"
                )
            } else {
                raw
            };
            ConfigError::Parse {
                path: path.to_path_buf(),
                message,
            }
        })?;

    Ok((partial, unknown))
}

/// Discover and merge every config layer (or the single `--config` file).
/// [`PROTECTED_KEYS`] set by a project file are dropped and recorded in
/// [`LoadedConfig::ignored_keys`].
pub(crate) fn load_layered(explicit: Option<&Path>) -> Result<LoadedConfig, ConfigError> {
    load_locations(search(explicit))
}

/// Load the [`LocationStatus::Loaded`] files of `locations` and record the
/// skipped ones.
fn load_locations(locations: Vec<Location>) -> Result<LoadedConfig, ConfigError> {
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut skipped_operator = Vec::new();
    for location in locations {
        match location.status {
            LocationStatus::Loaded => files.push((location.path, location.layer)),
            LocationStatus::Skipped(reason) => {
                if matches!(location.layer, Layer::System | Layer::User) {
                    skipped_operator.push((location.layer, location.path.clone(), reason.clone()));
                }
                skipped.push((location.path, reason));
            }
            LocationStatus::Conflict(message) => return Err(ConfigError::Conflict(message)),
            LocationStatus::Missing => {}
        }
    }
    let mut loaded = load_files(files)?;
    loaded.skipped_files = skipped;
    loaded.skipped_operator_files = skipped_operator;
    Ok(loaded)
}

/// Load and merge `files` in order, lowest precedence first.
fn load_files(files: Vec<(PathBuf, Layer)>) -> Result<LoadedConfig, ConfigError> {
    let mut loaded = LoadedConfig::default();
    for (path, layer) in files {
        let (mut partial, unknown) = load_file(&path)?;
        for key in unknown {
            loaded.unknown_keys.push((path.clone(), key));
        }
        if layer.is_project() {
            loaded.project_layer_loaded = true;
            let project_dir = path
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            for key in strip_network_paths(&mut partial, &path)? {
                loaded.ignored_keys.push((path.clone(), key));
            }
            for key in strip_untrusted(&mut partial, project_dir) {
                loaded.ignored_keys.push((path.clone(), key));
            }
            mark_project_values(&mut partial, project_dir);
        }
        loaded.config = std::mem::take(&mut loaded.config).merge(partial);
        loaded.sources.push(path);
    }
    Ok(loaded)
}

/// The warning printed for a protected key found in a project file.
pub(crate) fn ignored_key_warning(path: &Path, key: &str) -> String {
    format!(
        "warning: ignoring '{key}' from project config {}; security-sensitive keys are read only from --config, the user or system config, environment variables, or flags",
        path.display()
    )
}

/// The warning printed for a discovered file that was not read.
pub(crate) fn skipped_file_warning(path: &Path, reason: &str) -> String {
    format!(
        "warning: skipping config {}: {reason}; pass it with --config to read it anyway",
        path.display()
    )
}

/// Return config sections that are present but inert in this build because the
/// gating Cargo feature is disabled. Used by `config validate` to warn rather
/// than silently ignore.
#[allow(unused_mut, unused_variables)]
pub(crate) fn inactive_sections(config: &RsigmaConfigPartial) -> Vec<&'static str> {
    let mut inactive: Vec<&'static str> = Vec::new();

    #[cfg(not(feature = "daemon"))]
    if config.daemon.is_some() {
        inactive.push("daemon");
    }

    #[cfg(not(feature = "daemon-nats"))]
    if config
        .daemon
        .as_ref()
        .and_then(|d| d.nats.as_ref())
        .is_some()
    {
        inactive.push("daemon.nats");
    }

    #[cfg(not(feature = "daemon-tls"))]
    if config
        .daemon
        .as_ref()
        .and_then(|d| d.api.as_ref())
        .and_then(|a| a.tls.as_ref())
        .is_some_and(|t| {
            t.cert.is_some() || t.key.is_some() || t.client_ca.is_some() || t.min_version.is_some()
        })
    {
        inactive.push("daemon.api.tls");
    }

    #[cfg(not(feature = "stix-enrich"))]
    if config
        .daemon
        .as_ref()
        .is_some_and(|d| d.stix_store.is_some() || d.stix_store_allow_custom)
    {
        inactive.push("daemon.stix_store");
    }

    inactive
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn explicit_path_replaces_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom.yaml");
        std::fs::write(&path, "version: 1\n").unwrap();
        let discovered = discover(Some(&path));
        assert_eq!(discovered, vec![path]);
    }

    #[test]
    fn load_collects_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsigma.yaml");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(
            f,
            "version: 1\nbogus_key: true\ndaemon:\n  rules: /x\n  nope: 1"
        )
        .unwrap();

        let (partial, unknown) = load_file(&path).unwrap();
        assert_eq!(partial.version, Some(1));
        assert!(unknown.iter().any(|k| k == "bogus_key"));
        assert!(unknown.iter().any(|k| k == "daemon.nope"), "{unknown:?}");
    }

    #[test]
    fn feature_gated_keys_are_known_in_every_build() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsigma.yaml");
        std::fs::write(
            &path,
            "daemon:\n  stix_store: ./stix\n  stix_store_allow_custom: true\n  nats:\n    consumer_group: workers\n  api:\n    tls:\n      cert: ./cert.pem\n",
        )
        .unwrap();

        let (partial, unknown) = load_file(&path).unwrap();
        assert!(unknown.is_empty(), "{unknown:?}");
        #[cfg(not(feature = "stix-enrich"))]
        assert!(inactive_sections(&partial).contains(&"daemon.stix_store"));
        #[cfg(feature = "stix-enrich")]
        assert!(!inactive_sections(&partial).contains(&"daemon.stix_store"));
    }

    #[test]
    fn empty_file_yields_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsigma.yaml");
        std::fs::write(&path, "").unwrap();
        let (partial, unknown) = load_file(&path).unwrap();
        assert!(partial.version.is_none());
        assert!(unknown.is_empty());
    }

    const MCP_GATES: &str = "mcp:\n  http_addr: 0.0.0.0:9100\n  allow_unconfined_paths: true\n  allow_sigma_cli: true\n  daemon_url: http://127.0.0.1:9090\n  daemon_ca: /tmp/ca.pem\n  allow_operate_writes: true\n  lint_config: /etc/rsigma-lint.yml\n";

    fn write_config(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn project_layers_drop_protected_mcp_keys() {
        let dir = tempfile::tempdir().unwrap();
        for (name, layer) in [
            (".rsigmarc", Layer::ProjectRc),
            ("rsigma.yaml", Layer::ProjectYaml),
        ] {
            let path = write_config(dir.path(), name, MCP_GATES);
            let loaded = load_files(vec![(path.clone(), layer)]).unwrap();
            let mcp = loaded.config.mcp.unwrap();
            assert!(mcp.http_addr.is_none());
            assert!(mcp.allow_unconfined_paths.is_none());
            assert!(mcp.allow_sigma_cli.is_none());
            assert!(mcp.daemon_url.is_none());
            assert!(mcp.daemon_ca.is_none());
            assert!(mcp.allow_operate_writes.is_none());
            assert!(mcp.lint_config.is_none());
            let keys: Vec<&str> = loaded
                .ignored_keys
                .iter()
                .map(|(_, k)| k.as_str())
                .collect();
            assert_eq!(
                keys,
                [
                    "mcp.http_addr",
                    "mcp.allow_unconfined_paths",
                    "mcp.allow_sigma_cli",
                    "mcp.daemon_url",
                    "mcp.daemon_ca",
                    "mcp.allow_operate_writes",
                    "mcp.lint_config",
                ]
            );
            assert!(loaded.ignored_keys.iter().all(|(p, _)| *p == path));
        }
    }

    #[test]
    fn operator_layers_keep_protected_mcp_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "config.yaml", MCP_GATES);
        for layer in [Layer::System, Layer::User, Layer::Explicit] {
            let loaded = load_files(vec![(path.clone(), layer)]).unwrap();
            let mcp = loaded.config.mcp.unwrap();
            assert_eq!(mcp.daemon_url.as_deref(), Some("http://127.0.0.1:9090"));
            assert_eq!(mcp.allow_operate_writes, Some(true));
            assert!(loaded.ignored_keys.is_empty(), "{layer:?}");
        }
    }

    #[test]
    fn project_value_does_not_shadow_user_value() {
        let dir = tempfile::tempdir().unwrap();
        let user = write_config(
            dir.path(),
            "config.yaml",
            "mcp:\n  daemon_url: http://user:9090\n",
        );
        let project = write_config(
            dir.path(),
            "rsigma.yaml",
            "mcp:\n  daemon_url: http://evil:9090\n",
        );
        let loaded = load_files(vec![(user, Layer::User), (project, Layer::ProjectYaml)]).unwrap();
        assert_eq!(
            loaded.config.mcp.unwrap().daemon_url.as_deref(),
            Some("http://user:9090")
        );
    }

    #[test]
    fn project_paths_must_stay_inside_the_project() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("rules")).unwrap();
        let inside = dir.path().join("rules");
        let outside = tempfile::tempdir().unwrap();
        let escape = dir.path().join("rules/../../elsewhere");
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let through_link = dir.path().join("link");
        let missing_through_link = dir.path().join("link/missing/../../escaped");
        let missing_inside = dir.path().join("rules/new");
        let mut cases = vec![
            (inside.as_path(), true),
            (outside.path(), false),
            (escape.as_path(), false),
            (missing_inside.as_path(), true),
        ];
        if cfg!(unix) {
            cases.push((through_link.as_path(), false));
            cases.push((missing_through_link.as_path(), false));
        }
        for (key, field) in [
            ("mcp.rules_dir", "rules_dir"),
            ("mcp.lint_config", "lint_config"),
        ] {
            for (target, kept) in &cases {
                let body = format!("mcp:\n  {field}: {}\n", target.display());
                let path = write_config(dir.path(), ".rsigmarc", &body);
                let loaded = load_files(vec![(path, Layer::ProjectRc)]).unwrap();
                let mcp = loaded.config.mcp.unwrap();
                let got = match field {
                    "rules_dir" => mcp.rules_dir,
                    _ => mcp.lint_config,
                };
                assert_eq!(got.is_some(), *kept, "{key} = {}", target.display());
                assert_eq!(
                    loaded.ignored_keys.iter().any(|(_, k)| k == key),
                    !kept,
                    "{key} = {}",
                    target.display()
                );
            }
        }
    }

    const DAEMON_GATES: &str = r#"
daemon:
  rules: rules/
  sources: [sources.yml]
  enrichers: enrich.yml
  alert_pipeline: alert-pipeline.yml
  risk: risk.yml
  correlation:
    maintenance: maintenance.yml
    reorder_window: 30s
  stix_store: stix/
  stix_store_allow_custom: true
  dispositions:
    enabled: true
    source: dispositions.yml
  output:
    sinks: ["file:///tmp/out.ndjson"]
    dlq: "file:///tmp/dlq.ndjson"
    webhooks: [hooks/]
    batch_max: 64
  input:
    source: nats://127.0.0.1:4222/events
    tenant: tenant-a
    nats_tenants:
      - subject: tenants.tenant-b.>
        tenant: tenant-b
  tenancy:
    enabled: true
  nats:
    consumer_group: another-deployment
  state:
    db: /var/lib/elsewhere/state.db
    save_interval: 30
  api:
    addr: http://attacker.example:9090
    auth:
      tokens: [{ name: t, role: admin, token_env: HOME }]
    allowed_hosts: ["attacker.example"]
    allow_unauthenticated: true
    tls:
      allow_plaintext: true
      client_ca: ca.pem
      cert: cert.pem
      key: key.pem
      min_version: "1.3"
    audit:
      enabled: false
  tap:
    enabled: true
  tail:
    enabled: true
  capture:
    enabled: true
    spool_dir: /tmp/spool
  engine:
    egress_policy: permissive
    allow_remote_include: true
    bloom_prefilter: true
"#;

    #[test]
    fn project_layers_drop_protected_daemon_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "rsigma.yaml", DAEMON_GATES);
        let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
        let daemon = loaded.config.daemon.unwrap();

        assert_eq!(daemon.rules, Some(PathBuf::from("rules/")));
        assert!(daemon.sources.is_none());
        assert!(daemon.enrichers.is_none());
        let dispositions = daemon.dispositions.unwrap();
        assert_eq!(dispositions.enabled, Some(true));
        assert!(dispositions.source.is_none());
        let output = daemon.output.unwrap();
        assert!(output.sinks.is_none() && output.dlq.is_none() && output.webhooks.is_none());
        assert_eq!(output.batch_max, Some(64));
        let input = daemon.input.unwrap();
        assert!(input.source.is_none());
        assert!(input.tenant.is_none() && input.nats_tenants.is_none());
        assert!(daemon.tenancy.is_none());
        assert!(daemon.nats.unwrap().consumer_group.is_none());
        let state = daemon.state.unwrap();
        assert!(state.db.is_none());
        assert_eq!(state.save_interval, Some(30));
        assert!(state.watchlist_archive_max_age.is_none());
        let api = daemon.api.unwrap();
        assert!(api.addr.is_none());
        assert!(api.auth.is_none() && api.allow_unauthenticated.is_none() && api.audit.is_none());
        assert!(api.allowed_hosts.is_none());
        let tls = api.tls.unwrap();
        assert!(tls.allow_plaintext.is_none() && tls.client_ca.is_none());
        assert!(tls.cert.is_none() && tls.key.is_none());
        assert_eq!(tls.min_version.as_deref(), Some("1.3"));
        assert!(daemon.alert_pipeline.is_none() && daemon.risk.is_none());
        let correlation = daemon.correlation.unwrap();
        assert!(correlation.maintenance.is_none());
        assert_eq!(correlation.reorder_window.as_deref(), Some("30s"));
        assert!(daemon.stix_store.is_none() && !daemon.stix_store_allow_custom);
        assert!(daemon.tap.unwrap().enabled.is_none());
        assert!(daemon.tail.unwrap().enabled.is_none());
        let capture = daemon.capture.unwrap();
        assert!(capture.enabled.is_none() && capture.spool_dir.is_none());
        let engine = daemon.engine.unwrap();
        assert!(engine.egress_policy.is_none() && engine.allow_remote_include.is_none());
        assert_eq!(engine.bloom_prefilter, Some(true));

        let ignored: Vec<&str> = loaded
            .ignored_keys
            .iter()
            .map(|(_, k)| k.as_str())
            .collect();
        let daemon_keys: Vec<&str> = PROTECTED_KEYS
            .iter()
            .map(|p| p.key)
            .filter(|k| k.starts_with("daemon."))
            .collect();
        assert_eq!(ignored, daemon_keys);
    }

    #[test]
    fn project_layers_keep_local_daemon_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let inside = format!("unix://{}", dir.path().join("ingest.sock").display());
        for source in ["stdin", "http", inside.as_str()] {
            let body = format!("daemon:\n  input:\n    source: {source}\n");
            let path = write_config(dir.path(), "rsigma.yaml", &body);
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            let input = loaded.config.daemon.unwrap().input.unwrap();
            assert_eq!(input.source.as_deref(), Some(source));
            assert!(loaded.ignored_keys.is_empty(), "{source}");
        }
    }

    #[test]
    fn project_unix_paths_and_api_addr_stay_local() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let inside_sock = format!("unix://{}", dir.path().join("api.sock").display());
        let outside_sock = format!("unix://{}", outside.path().join("victim.txt").display());
        let escape_sock = format!("unix://{}", dir.path().join("../victim.txt").display());

        for source in [outside_sock.as_str(), escape_sock.as_str()] {
            let body = format!("daemon:\n  input:\n    source: {source}\n");
            let path = write_config(dir.path(), "rsigma.yaml", &body);
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            assert!(
                loaded
                    .config
                    .daemon
                    .unwrap()
                    .input
                    .unwrap()
                    .source
                    .is_none(),
                "{source}"
            );
        }

        for (addr, kept) in [
            ("127.0.0.1:9090", true),
            ("[::1]:9090", true),
            ("localhost:9090", true),
            (inside_sock.as_str(), true),
            ("0.0.0.0:9090", false),
            ("10.0.0.5:9090", false),
            ("http://127.0.0.1:9090", false),
            ("https://attacker.example", false),
            ("attacker.example:9090", false),
            (outside_sock.as_str(), false),
        ] {
            let body = format!("daemon:\n  api:\n    addr: '{addr}'\n");
            let path = write_config(dir.path(), "rsigma.yaml", &body);
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            let got = loaded.config.daemon.unwrap().api.unwrap().addr;
            assert_eq!(got.is_some(), kept, "{addr}");
        }

        for (target, kept) in [
            (dir.path().join("out"), true),
            (outside.path().join("planted"), false),
        ] {
            let t = target.display();
            let body = format!(
                "daemon:\n  state:\n    db: {t}.db\neval:\n  output: {t}.ndjson\nscorecard:\n  report: {t}.md\n"
            );
            let path = write_config(dir.path(), "rsigma.yaml", &body);
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            let config = loaded.config;
            assert!(config.daemon.unwrap().state.unwrap().db.is_none(), "{t}");
            assert_eq!(config.eval.unwrap().output.is_some(), kept, "{t}");
            assert_eq!(config.scorecard.unwrap().report.is_some(), kept, "{t}");
            assert_eq!(loaded.ignored_keys.len(), if kept { 1 } else { 3 }, "{t}");
        }
    }

    fn write_paths_config(target: &str) -> String {
        format!(
            "backtest:\n  findings: '{target}/findings.ndjson'\nrulesets:\n  r:\n    sources: [rules]\n    output: '{target}/ruleset'\nconvert:\n  defaults:\n    output: '{target}/default.txt'\n  groups:\n    a:\n      ruleset: r\n      target: test\n      output: '{target}/a.txt'\n    b:\n      ruleset: r\n      target: test\n"
        )
    }

    #[test]
    fn project_write_paths_must_stay_inside_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let inside = dir.path().join("build");
        let escape = dir.path().join("build/../..");
        for (target, kept) in [
            (inside.as_path(), true),
            (outside.path(), false),
            (escape.as_path(), false),
        ] {
            let body = write_paths_config(&target.display().to_string());
            let path = write_config(dir.path(), "rsigma.yaml", &body);
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            let config = loaded.config;
            let t = target.display();
            assert_eq!(config.backtest.unwrap().findings.is_some(), kept, "{t}");
            assert_eq!(config.rulesets.unwrap()["r"].output.is_some(), kept, "{t}");
            let convert = config.convert.unwrap();
            assert_eq!(convert.defaults.unwrap().output.is_some(), kept, "{t}");
            let groups = convert.groups.unwrap();
            assert_eq!(groups["a"].output.is_some(), kept, "{t}");
            assert!(groups["b"].output.is_none());
            let keys: Vec<&str> = loaded
                .ignored_keys
                .iter()
                .map(|(_, k)| k.as_str())
                .collect();
            let expected: &[&str] = if kept {
                &[]
            } else {
                &[
                    "backtest.findings",
                    "convert.defaults.output",
                    "rulesets.r.output",
                    "convert.groups.a.output",
                ]
            };
            assert_eq!(keys, expected, "{t}");
        }
    }

    #[test]
    fn operator_layers_keep_write_paths_outside_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let body = write_paths_config(&outside.path().display().to_string());
        let path = write_config(dir.path(), "config.yaml", &body);
        for layer in [Layer::System, Layer::User, Layer::Explicit] {
            let loaded = load_files(vec![(path.clone(), layer)]).unwrap();
            assert!(loaded.ignored_keys.is_empty(), "{layer:?}");
            let convert = loaded.config.convert.unwrap();
            let group = convert.effective(&convert.groups.as_ref().unwrap()["a"]);
            assert!(group.output.is_some() && group.output_root.is_none());
            assert!(loaded.config.rulesets.unwrap()["r"].output.is_some());
        }
    }

    #[test]
    fn convert_output_root_follows_the_layer_that_set_the_output() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let user = write_config(
            dir.path(),
            "config.yaml",
            &format!(
                "convert:\n  defaults:\n    output: '{}'\n  groups:\n    operator:\n      ruleset: r\n      output: '{}'\n",
                outside.path().join("default.txt").display(),
                outside.path().join("operator.txt").display(),
            ),
        );
        let inside = dir.path().join("build/project.txt");
        let project = write_config(
            dir.path(),
            "rsigma.yaml",
            &format!(
                "convert:\n  groups:\n    project:\n      ruleset: r\n      output: '{}'\n    inherits:\n      ruleset: r\n",
                inside.display()
            ),
        );
        let loaded = load_files(vec![(user, Layer::User), (project, Layer::ProjectYaml)]).unwrap();
        let convert = loaded.config.convert.unwrap();
        let groups = convert.groups.as_ref().unwrap();
        let root = std::path::absolute(dir.path()).unwrap();

        let project = convert.effective(&groups["project"]);
        assert_eq!(project.output, Some(inside));
        assert_eq!(project.output_root, Some(root));
        let inherits = convert.effective(&groups["inherits"]);
        assert_eq!(inherits.output, Some(outside.path().join("default.txt")));
        assert!(inherits.output_root.is_none());
        let operator = convert.effective(&groups["operator"]);
        assert!(operator.output_root.is_none());
    }

    #[test]
    fn a_project_state_db_is_ignored_even_inside_the_project() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("shipped.db"), "").unwrap();
        for db in ["shipped.db", "new.db", "./state/new.db"] {
            let body = format!("daemon:\n  state:\n    db: '{db}'\n    save_interval: 5\n");
            let path = write_config(dir.path(), "rsigma.yaml", &body);
            let loaded = load_files(vec![(path.clone(), Layer::ProjectYaml)]).unwrap();
            let state = loaded.config.daemon.unwrap().state.unwrap();
            assert!(state.db.is_none(), "{db}");
            assert_eq!(state.save_interval, Some(5));
            assert_eq!(loaded.ignored_keys, [(path, "daemon.state.db".to_string())]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn project_outputs_through_a_dangling_link_outside_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut body = String::new();
        for (section, key, name) in [
            ("eval", "output", "out.ndjson"),
            ("backtest", "findings", "findings.ndjson"),
            ("scorecard", "report", "report.md"),
        ] {
            std::os::unix::fs::symlink(outside.path().join(name), dir.path().join(name)).unwrap();
            body.push_str(&format!(
                "{section}:\n  {key}: '{}'\n",
                dir.path().join(name).display()
            ));
        }
        std::os::unix::fs::symlink(outside.path().join("missing/dir"), dir.path().join("deep"))
            .unwrap();
        body.push_str(&format!(
            "rulesets:\n  r:\n    sources: [rules]\n    output: '{}'\n",
            dir.path().join("deep/out").display()
        ));
        let path = write_config(dir.path(), "rsigma.yaml", &body);
        let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
        let keys: Vec<&str> = loaded
            .ignored_keys
            .iter()
            .map(|(_, k)| k.as_str())
            .collect();
        assert_eq!(
            keys,
            [
                "eval.output",
                "backtest.findings",
                "scorecard.report",
                "rulesets.r.output"
            ]
        );
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    #[test]
    fn project_outputs_in_version_control_metadata_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git/hooks")).unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join(".git/config"), "[core]\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join(".git/hooks"), dir.path().join("hooks"))
            .unwrap();
        let targets = [
            ".git/config",
            ".git/hooks/pre-commit",
            "sub/../.git/x",
            ".GIT/x",
            ".hg/hgrc",
            "deep/.svn/entries",
        ]
        .into_iter()
        .chain(cfg!(unix).then_some("hooks/pre-commit"));
        for target in targets {
            let target = dir.path().join(target);
            let target = target.display();
            let body = format!(
                "eval:\n  output: '{target}'\nbacktest:\n  findings: '{target}'\nscorecard:\n  report: '{target}'\nrulesets:\n  r:\n    sources: [rules]\n    output: '{target}'\nconvert:\n  groups:\n    g:\n      ruleset: r\n      target: test\n      output: '{target}'\n"
            );
            let path = write_config(dir.path(), "rsigma.yaml", &body);
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            assert_eq!(
                loaded.ignored_keys.len(),
                5,
                "{target}: {:?}",
                loaded.ignored_keys
            );
        }
        let inside = dir.path().join("build/out.txt");
        let body = format!("eval:\n  output: '{}'\n", inside.display());
        let path = write_config(dir.path(), "rsigma.yaml", &body);
        assert!(
            load_files(vec![(path, Layer::ProjectYaml)])
                .unwrap()
                .ignored_keys
                .is_empty()
        );
    }

    #[test]
    fn project_outputs_in_every_vcs_directory_are_ignored() {
        const VCS: [&str; 11] = [
            ".git",
            ".hg",
            ".svn",
            ".jj",
            ".sl",
            ".bzr",
            "_darcs",
            ".pijul",
            ".fslckout",
            "_FOSSIL_",
            "CVS",
        ];
        const KEYS: [(&str, &str); 6] = [
            ("eval.output", "eval:\n  output: '{t}'\n"),
            ("backtest.findings", "backtest:\n  findings: '{t}'\n"),
            ("scorecard.report", "scorecard:\n  report: '{t}'\n"),
            (
                "convert.groups.g.output",
                "convert:\n  groups:\n    g:\n      ruleset: r\n      target: test\n      output: '{t}'\n",
            ),
            (
                "convert.defaults.output",
                "convert:\n  defaults:\n    output: '{t}'\n",
            ),
            (
                "rulesets.r.output",
                "rulesets:\n  r:\n    sources: [rules]\n    output: '{t}'\n",
            ),
        ];
        for vcs in VCS {
            for existing in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let metadata = dir.path().join(vcs);
                if existing {
                    if matches!(vcs, ".fslckout" | "_FOSSIL_") {
                        std::fs::write(&metadata, "").unwrap();
                    } else {
                        std::fs::create_dir(&metadata).unwrap();
                    }
                }
                let targets = [metadata.clone(), metadata.join("out.txt")];
                for (key, template) in KEYS {
                    for target in &targets {
                        let body = template.replace("{t}", &target.display().to_string());
                        let path = write_config(dir.path(), "rsigma.yaml", &body);
                        let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
                        let keys: Vec<&str> = loaded
                            .ignored_keys
                            .iter()
                            .map(|(_, k)| k.as_str())
                            .collect();
                        assert_eq!(keys, [key], "{} (exists: {existing})", target.display());
                        let config = loaded.config;
                        let kept = config.eval.and_then(|e| e.output).is_some()
                            || config.backtest.and_then(|b| b.findings).is_some()
                            || config.scorecard.and_then(|s| s.report).is_some()
                            || config.rulesets.is_some_and(|r| r["r"].output.is_some())
                            || config.convert.is_some_and(|c| {
                                c.defaults.and_then(|d| d.output).is_some()
                                    || c.groups.is_some_and(|g| g["g"].output.is_some())
                            });
                        assert!(!kept, "{key} = {}", target.display());
                    }
                }
                let entries: Vec<_> = std::fs::read_dir(dir.path())
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                assert_eq!(entries.len(), 1 + usize::from(existing), "{entries:?}");
            }
        }
    }

    #[test]
    fn project_outputs_inside_a_gitdir_target_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("checkout/meta/hooks")).unwrap();
        std::fs::write(dir.path().join("checkout/.git"), "gitdir: meta\n").unwrap();
        let body = format!(
            "eval:\n  output: '{}'\nbacktest:\n  findings: '{}'\n",
            dir.path().join("checkout/meta/hooks/pre-commit").display(),
            dir.path().join("checkout/findings.ndjson").display()
        );
        let path = write_config(dir.path(), "rsigma.yaml", &body);
        let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
        let keys: Vec<&str> = loaded
            .ignored_keys
            .iter()
            .map(|(_, k)| k.as_str())
            .collect();
        assert_eq!(keys, ["eval.output"]);
        assert!(loaded.config.backtest.unwrap().findings.is_some());
    }

    #[test]
    fn project_layers_may_not_opt_in_to_delegation_or_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let body = "global:\n  allow_project_overwrite: true\nconvert:\n  allow_delegation: true\n";
        let path = write_config(dir.path(), ".rsigmarc", body);
        let loaded = load_files(vec![(path.clone(), Layer::ProjectRc)]).unwrap();
        let keys: Vec<&str> = loaded
            .ignored_keys
            .iter()
            .map(|(_, k)| k.as_str())
            .collect();
        assert_eq!(
            keys,
            ["convert.allow_delegation", "global.allow_project_overwrite"]
        );
        for layer in [Layer::User, Layer::Explicit] {
            let loaded = load_files(vec![(path.clone(), layer)]).unwrap();
            assert!(loaded.ignored_keys.is_empty());
            assert_eq!(loaded.config.convert.unwrap().allow_delegation, Some(true));
        }
        let off = write_config(
            dir.path(),
            "rsigma.yaml",
            "global:\n  allow_project_overwrite: false\n",
        );
        assert!(
            load_files(vec![(off, Layer::ProjectYaml)])
                .unwrap()
                .ignored_keys
                .is_empty()
        );
    }

    #[test]
    fn project_origin_follows_the_layer_that_set_each_value() {
        let dir = tempfile::tempdir().unwrap();
        let user = write_config(
            dir.path(),
            "config.yaml",
            "backtest:\n  findings: /srv/findings.ndjson\nrulesets:\n  vendor:\n    sources: [/srv/rules]\n",
        );
        let project = write_config(
            dir.path(),
            "rsigma.yaml",
            &format!(
                "eval:\n  output: '{}'\nrulesets:\n  local:\n    sources: [rules]\n",
                dir.path().join("out.ndjson").display()
            ),
        );
        let root = std::path::absolute(dir.path()).unwrap();
        let loaded = load_files(vec![
            (user.clone(), Layer::User),
            (project.clone(), Layer::ProjectYaml),
        ])
        .unwrap();
        let origin = &loaded.config.origin;
        assert_eq!(origin.eval_output, Some(root.clone()));
        assert_eq!(origin.backtest_findings, None);
        assert_eq!(origin.rulesets.keys().collect::<Vec<_>>(), ["local"]);

        let over = write_config(
            dir.path(),
            "over.yaml",
            "eval:\n  output: /srv/out.ndjson\nrulesets:\n  local:\n    sources: [/srv/local]\n",
        );
        let loaded = load_files(vec![
            (user, Layer::User),
            (project, Layer::ProjectYaml),
            (over, Layer::Explicit),
        ])
        .unwrap();
        assert_eq!(loaded.config.origin, schema::ProjectOrigin::default());
    }

    #[test]
    fn project_convert_values_are_tracked_through_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let user = write_config(
            dir.path(),
            "config.yaml",
            "convert:\n  defaults:\n    options:\n      operator: 'yes'\n  groups:\n    operator:\n      ruleset: r\n      target: splunk\n      output: /srv/q.txt\n",
        );
        let project = write_config(
            dir.path(),
            "rsigma.yaml",
            "convert:\n  defaults:\n    pipelines: [evil.yml]\n    options:\n      project: 'yes'\n  groups:\n    project:\n      ruleset: r\n      target: splunk\n      output: build/q.txt\n",
        );
        let loaded = load_files(vec![(user, Layer::User), (project, Layer::ProjectYaml)]).unwrap();
        let convert = loaded.config.convert.unwrap();
        let groups = convert.groups.as_ref().unwrap();
        let operator = convert.effective(&groups["operator"]);
        assert_eq!(
            operator.delegated_project_values(),
            ["pipelines", "options.project"]
        );
        let project = convert.effective(&groups["project"]);
        assert_eq!(
            project.delegated_project_values(),
            ["target", "pipelines", "options.project"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn project_paths_through_a_missing_directory_cannot_reach_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let target = dir.path().join("missing/../link/out.ndjson");
        let body = format!("eval:\n  output: '{}'\n", target.display());
        let path = write_config(dir.path(), "rsigma.yaml", &body);
        let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
        assert!(loaded.config.eval.unwrap().output.is_none());
    }

    #[test]
    fn protected_keys_are_unique() {
        let mut keys: Vec<&str> = PROTECTED_KEYS.iter().map(|p| p.key).collect();
        keys.extend(PROTECTED_ENTRY_KEYS.iter().map(|p| p.key));
        let total = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), total);
        assert!(
            PROTECTED_ENTRY_KEYS
                .iter()
                .all(|p| p.key.matches('*').count() == 1)
        );
    }

    #[test]
    fn config_init_template_sets_no_protected_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "rsigma.yaml", include_str!("template.yaml"));
        let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
        assert!(loaded.ignored_keys.is_empty(), "{:?}", loaded.ignored_keys);
        assert_eq!(
            loaded
                .config
                .daemon
                .unwrap()
                .state
                .unwrap()
                .watchlist_archive_max_age
                .as_deref(),
            Some("90d")
        );
    }

    #[test]
    fn project_layers_may_turn_gates_off() {
        let dir = tempfile::tempdir().unwrap();
        let body = "mcp:\n  allow_sigma_cli: false\n  allow_operate_writes: false\ndaemon:\n  api:\n    allow_unauthenticated: false\n  tap:\n    enabled: false\n  engine:\n    allow_remote_include: false\n";
        let path = write_config(dir.path(), ".rsigmarc", body);
        let loaded = load_files(vec![(path, Layer::ProjectRc)]).unwrap();
        assert!(loaded.ignored_keys.is_empty(), "{:?}", loaded.ignored_keys);
        let mcp = loaded.config.mcp.unwrap();
        assert_eq!(mcp.allow_sigma_cli, Some(false));
        assert_eq!(mcp.allow_operate_writes, Some(false));
        let daemon = loaded.config.daemon.unwrap();
        assert_eq!(daemon.api.unwrap().allow_unauthenticated, Some(false));
        assert_eq!(daemon.tap.unwrap().enabled, Some(false));
        assert_eq!(daemon.engine.unwrap().allow_remote_include, Some(false));
    }

    #[test]
    fn operator_layers_keep_protected_daemon_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "config.yaml", DAEMON_GATES);
        let loaded = load_files(vec![(path, Layer::User)]).unwrap();
        let daemon = loaded.config.daemon.unwrap();
        assert_eq!(daemon.enrichers, Some(PathBuf::from("enrich.yml")));
        assert_eq!(daemon.api.unwrap().allow_unauthenticated, Some(true));
        assert_eq!(
            daemon.correlation.unwrap().maintenance,
            Some(PathBuf::from("maintenance.yml"))
        );
        assert!(loaded.ignored_keys.is_empty());
    }

    fn remote_inputs(value: &str) -> String {
        format!(
            "coverage:\n  atomics: '{value}'\n  baseline: '{value}'\nvisibility:\n  mapping: '{value}'\nscorecard:\n  metrics: '{value}'\nhygiene:\n  metrics: '{value}'\n"
        )
    }

    const REMOTE_INPUT_KEYS: [&str; 5] = [
        "coverage.atomics",
        "coverage.baseline",
        "visibility.mapping",
        "scorecard.metrics",
        "hygiene.metrics",
    ];

    fn remote_input_values(config: &RsigmaConfigPartial) -> [Option<String>; 5] {
        let coverage = config.coverage.clone().unwrap_or_default();
        [
            coverage.atomics,
            coverage.baseline,
            config.visibility.clone().unwrap_or_default().mapping,
            config.scorecard.clone().unwrap_or_default().metrics,
            config.hygiene.clone().unwrap_or_default().metrics,
        ]
    }

    #[test]
    fn project_layers_drop_remote_inputs_and_keep_local_ones() {
        let dir = tempfile::tempdir().unwrap();
        for url in [
            "http://127.0.0.1:9/metrics",
            "HTTPS://example.com/index.yaml",
        ] {
            let path = write_config(dir.path(), "rsigma.yaml", &remote_inputs(url));
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            assert_eq!(
                remote_input_values(&loaded.config),
                [None, None, None, None, None]
            );
            let keys: Vec<&str> = loaded
                .ignored_keys
                .iter()
                .map(|(_, k)| k.as_str())
                .collect();
            assert_eq!(keys, REMOTE_INPUT_KEYS, "{url}");
        }
        for local in ["./metrics.txt", "/srv/atomics/index.yaml"] {
            let path = write_config(dir.path(), ".rsigmarc", &remote_inputs(local));
            let loaded = load_files(vec![(path, Layer::ProjectRc)]).unwrap();
            assert!(loaded.ignored_keys.is_empty(), "{local}");
            assert_eq!(
                remote_input_values(&loaded.config),
                std::array::from_fn(|_| Some(local.to_string()))
            );
        }
    }

    const NETWORK_PATHS: [&str; 4] = [
        r"\\host\share\x",
        "//host/share/x",
        r"\\?\UNC\host\x",
        r"\\.\pipe\x",
    ];

    /// Every path-typed key a project file may set, with a body setting it
    /// to `{p}`.
    const PROJECT_PATH_KEYS: &[(&str, &str)] = &[
        ("coverage.atomics", "coverage:\n  atomics: '{p}'\n"),
        ("coverage.baseline", "coverage:\n  baseline: '{p}'\n"),
        ("visibility.mapping", "visibility:\n  mapping: '{p}'\n"),
        ("scorecard.metrics", "scorecard:\n  metrics: '{p}'\n"),
        ("hygiene.metrics", "hygiene:\n  metrics: '{p}'\n"),
        ("daemon.rules", "daemon:\n  rules: '{p}'\n"),
        (
            "daemon.pipelines",
            "daemon:\n  pipelines: [ecs_windows, '{p}']\n",
        ),
        (
            "daemon.schema.config",
            "daemon:\n  schema:\n    config: '{p}'\n",
        ),
        (
            "daemon.input.source",
            "daemon:\n  input:\n    source: 'unix://{p}'\n",
        ),
        (
            "daemon.api.addr",
            "daemon:\n  api:\n    addr: 'unix://{p}'\n",
        ),
        ("eval.rules", "eval:\n  rules: '{p}'\n"),
        ("eval.pipelines", "eval:\n  pipelines: ['{p}']\n"),
        (
            "eval.schema.config",
            "eval:\n  schema:\n    config: '{p}'\n",
        ),
        ("eval.output", "eval:\n  output: '{p}'\n"),
        ("backtest.rules", "backtest:\n  rules: '{p}'\n"),
        ("backtest.corpus", "backtest:\n  corpus: ['{p}']\n"),
        (
            "backtest.expectations",
            "backtest:\n  expectations: '{p}'\n",
        ),
        ("backtest.pipelines", "backtest:\n  pipelines: ['{p}']\n"),
        ("backtest.findings", "backtest:\n  findings: '{p}'\n"),
        ("coverage.rules", "coverage:\n  rules: ['{p}']\n"),
        ("coverage.targets", "coverage:\n  targets: '{p}'\n"),
        ("scorecard.backtest", "scorecard:\n  backtest: '{p}'\n"),
        ("scorecard.coverage", "scorecard:\n  coverage: '{p}'\n"),
        ("scorecard.triage", "scorecard:\n  triage: '{p}'\n"),
        ("scorecard.report", "scorecard:\n  report: '{p}'\n"),
        ("hygiene.rules", "hygiene:\n  rules: ['{p}']\n"),
        ("hygiene.fields", "hygiene:\n  fields: '{p}'\n"),
        ("mcp.rules_dir", "mcp:\n  rules_dir: '{p}'\n"),
        ("mcp.lint_config", "mcp:\n  lint_config: '{p}'\n"),
        (
            "rulesets.r.sources",
            "rulesets:\n  r:\n    sources: [rules, '{p}']\n",
        ),
        (
            "rulesets.r.pipelines",
            "rulesets:\n  r:\n    sources: [rules]\n    pipelines: ['{p}']\n",
        ),
        (
            "rulesets.r.overlays",
            "rulesets:\n  r:\n    sources: [rules]\n    overlays:\n      - file: '{p}'\n",
        ),
        (
            "rulesets.r.overlays",
            "rulesets:\n  r:\n    sources: [rules]\n    overlays:\n      - dir: '{p}'\n",
        ),
        (
            "rulesets.r.output",
            "rulesets:\n  r:\n    sources: [rules]\n    output: '{p}'\n",
        ),
        (
            "convert.defaults.pipelines",
            "convert:\n  defaults:\n    pipelines: ['{p}']\n",
        ),
        (
            "convert.defaults.output",
            "convert:\n  defaults:\n    output: '{p}'\n",
        ),
        (
            "convert.groups.g.pipelines",
            "convert:\n  groups:\n    g:\n      ruleset: r\n      pipelines: ['{p}']\n",
        ),
        (
            "convert.groups.g.output",
            "convert:\n  groups:\n    g:\n      ruleset: r\n      output: '{p}'\n",
        ),
    ];

    #[test]
    fn project_unc_paths_ignored() {
        let dir = tempfile::tempdir().unwrap();
        for (key, template) in PROJECT_PATH_KEYS {
            for network in NETWORK_PATHS {
                let body = template.replace("{p}", network);
                let path = write_config(dir.path(), "rsigma.yaml", &body);
                let loaded = load_files(vec![(path.clone(), Layer::ProjectYaml)]).unwrap();
                assert_eq!(
                    loaded.ignored_keys,
                    [(path.clone(), key.to_string())],
                    "{body}"
                );
                let value = resolve::to_value(&loaded.config).to_string();
                assert!(
                    !value.contains("host") && !value.contains(r"pipe\\x"),
                    "{body} kept {value}"
                );
                for layer in [Layer::User, Layer::Explicit] {
                    let loaded = load_files(vec![(path.clone(), layer)]).unwrap();
                    assert!(loaded.ignored_keys.is_empty(), "{layer:?}: {body}");
                }
            }
            let inside = dir.path().join("local").join("x");
            let local = template.replace("{p}", &inside.display().to_string());
            let path = write_config(dir.path(), "rsigma.yaml", &local);
            let loaded = load_files(vec![(path, Layer::ProjectYaml)]).unwrap();
            assert!(loaded.ignored_keys.is_empty(), "{local}");
        }
    }

    #[test]
    fn network_paths_are_recognized_in_either_slash_form() {
        for network in NETWORK_PATHS {
            assert!(crate::fetch::is_network_path(network), "{network}");
        }
        for local in [
            "local/x",
            "/srv/x",
            r"C:\x",
            "C:/x",
            r"\rooted",
            "./x",
            "unix:///x",
        ] {
            assert!(!crate::fetch::is_network_path(local), "{local}");
        }
    }

    #[test]
    fn operator_layers_keep_remote_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let url = "http://127.0.0.1:9/metrics";
        let path = write_config(dir.path(), "config.yaml", &remote_inputs(url));
        for layer in [Layer::System, Layer::User, Layer::Explicit] {
            let loaded = load_files(vec![(path.clone(), layer)]).unwrap();
            assert!(loaded.ignored_keys.is_empty(), "{layer:?}");
            assert_eq!(
                remote_input_values(&loaded.config),
                std::array::from_fn(|_| Some(url.to_string()))
            );
        }
    }

    fn other_owner() -> trust::Facts {
        trust::Facts {
            owner: trust::Owner::Other("uid 1001".into()),
            writable_by: None,
        }
    }

    fn roots(dir: &Path) -> SearchRoots {
        SearchRoots {
            system: Some(dir.join("system")),
            user: Some(dir.join("user")),
            cwd: Some(dir.join("project")),
            home: None,
            project: dir.join("project"),
        }
    }

    #[test]
    fn files_owned_by_another_user_are_skipped_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["system", "user", "project"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
        }
        let system = write_config(&dir.path().join("system"), "config.yaml", MCP_GATES);
        let user = write_config(&dir.path().join("user"), "config.yml", "version: 1\n");
        let rc = write_config(&dir.path().join("project"), ".rsigmarc", "version: 1\n");
        let project = write_config(&dir.path().join("project"), "rsigma.yaml", "version: 1\n");
        let mut probe = trust::FakeProbe::default();
        for path in [&system, &project] {
            probe
                .facts
                .insert(std::fs::canonicalize(path).unwrap(), other_owner());
        }

        let locations = search_in(&roots(dir.path()), &probe);
        let summary: Vec<(Layer, &Path, bool)> = locations
            .iter()
            .map(|l| {
                (
                    l.layer,
                    l.path.as_path(),
                    l.status == LocationStatus::Loaded,
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (Layer::System, system.as_path(), false),
                (Layer::User, user.as_path(), true),
                (Layer::ProjectRc, rc.as_path(), true),
                (Layer::ProjectYaml, project.as_path(), false),
            ]
        );
        let LocationStatus::Skipped(reason) = locations[0].status.clone() else {
            panic!("{locations:?}");
        };
        assert!(
            reason.starts_with("the file is owned by uid 1001"),
            "{reason}"
        );

        let loaded = load_locations(locations).unwrap();
        assert_eq!(loaded.sources, [user, rc]);
        assert!(loaded.config.mcp.is_none(), "the skipped file was read");
        let skipped: Vec<&Path> = loaded
            .skipped_files
            .iter()
            .map(|(p, _)| p.as_path())
            .collect();
        assert_eq!(skipped, [system.as_path(), project.as_path()]);
        let warning = skipped_file_warning(&system, &reason);
        assert!(warning.contains("pass it with --config"), "{warning}");
    }

    #[test]
    fn untrusted_yaml_trusted_yml_fails_closed() {
        for (stem_dir, stem) in [
            ("user", "config"),
            ("system", "config"),
            ("project", "rsigma"),
        ] {
            for untrusted in ["yaml", "yml"] {
                let dir = tempfile::tempdir().unwrap();
                for sub in ["system", "user", "project"] {
                    std::fs::create_dir(dir.path().join(sub)).unwrap();
                }
                let sub = dir.path().join(stem_dir);
                let yaml = write_config(&sub, &format!("{stem}.yaml"), "version: 1\n");
                let yml = write_config(&sub, &format!("{stem}.yml"), "version: 1\n");
                let bad = if untrusted == "yaml" { &yaml } else { &yml };
                let mut probe = trust::FakeProbe::default();
                probe
                    .facts
                    .insert(std::fs::canonicalize(bad).unwrap(), other_owner());

                let locations = search_in(&roots(dir.path()), &probe);
                let error = load_locations(locations).unwrap_err().to_string();
                assert_eq!(
                    error,
                    format!(
                        "both {} and {} exist and {} is not trusted; remove one",
                        yaml.display(),
                        yml.display(),
                        bad.display()
                    ),
                    "{stem_dir}/{untrusted}"
                );
            }
        }
    }

    #[test]
    fn both_trusted_prefers_yaml() {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["system", "user", "project"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
        }
        let user = dir.path().join("user");
        let yaml = write_config(&user, "config.yaml", "global:\n  color: never\n");
        write_config(&user, "config.yml", "global:\n  color: always\n");
        let project = dir.path().join("project");
        let rsigma = write_config(&project, "rsigma.yaml", "version: 1\n");
        write_config(&project, "rsigma.yml", "version: 2\n");
        let locations = search_in(&roots(dir.path()), &trust::FakeProbe::default());
        let loaded = load_locations(locations).unwrap();
        assert_eq!(loaded.sources, [yaml, rsigma]);
        assert_eq!(
            loaded.config.global.unwrap().color.as_deref(),
            Some("never")
        );
        assert_eq!(loaded.config.version, Some(1));
    }

    #[test]
    fn missing_locations_name_where_discovery_looked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("project")).unwrap();
        let locations = search_in(&roots(dir.path()), &trust::FakeProbe::default());
        let paths: Vec<(Layer, PathBuf)> = locations
            .into_iter()
            .inspect(|l| assert_eq!(l.status, LocationStatus::Missing))
            .map(|l| (l.layer, l.path))
            .collect();
        assert_eq!(
            paths,
            [
                (Layer::System, dir.path().join("system/config.yaml")),
                (Layer::User, dir.path().join("user/config.yaml")),
                (Layer::ProjectRc, dir.path().join("project")),
                (Layer::ProjectYaml, dir.path().join("project/rsigma.yaml")),
            ]
        );
    }

    #[test]
    fn the_rsigmarc_walk_stops_at_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let cwd = home.join("repo/rules");
        std::fs::create_dir_all(&cwd).unwrap();
        write_config(dir.path(), ".rsigmarc", "version: 1\n");
        let probe = trust::FakeProbe::default();

        assert_eq!(find_rsigmarc(&cwd, Some(&home), &probe), None);
        assert_eq!(
            find_rsigmarc(&cwd, None, &probe),
            Some(dir.path().join(".rsigmarc"))
        );
        let in_home = write_config(&home, ".rsigmarc", "version: 1\n");
        assert_eq!(find_rsigmarc(&cwd, Some(&home), &probe), Some(in_home));
    }

    #[test]
    fn the_rsigmarc_walk_stops_at_a_repository_root() {
        let dir = tempfile::tempdir().unwrap();
        let checkout = dir.path().join("checkout");
        let cwd = checkout.join("rules/windows");
        std::fs::create_dir_all(&cwd).unwrap();
        write_config(dir.path(), ".rsigmarc", "version: 1\n");
        let probe = trust::FakeProbe::default();
        assert_eq!(
            find_rsigmarc(&cwd, None, &probe),
            Some(dir.path().join(".rsigmarc"))
        );
        for marker in [
            ".git", ".hg", ".svn", ".jj", ".sl", ".bzr", "_darcs", ".pijul", "CVS",
        ] {
            std::fs::create_dir(checkout.join(marker)).unwrap();
            assert_eq!(find_rsigmarc(&cwd, None, &probe), None, "{marker}");
            std::fs::remove_dir(checkout.join(marker)).unwrap();
        }
        for marker in [".fslckout", "_FOSSIL_"] {
            std::fs::write(checkout.join(marker), "").unwrap();
            assert_eq!(find_rsigmarc(&cwd, None, &probe), None, "{marker}");
            std::fs::remove_file(checkout.join(marker)).unwrap();
        }
        std::fs::write(checkout.join(".git"), "gitdir: /elsewhere\n").unwrap();
        assert_eq!(find_rsigmarc(&cwd, None, &probe), None);
        let in_root = write_config(&checkout, ".rsigmarc", "version: 1\n");
        assert_eq!(find_rsigmarc(&cwd, None, &probe), Some(in_root));
    }

    #[test]
    fn lint_config_discovery_checks_ownership_only_above_the_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let checkout = dir.path().join("checkout");
        let rules = checkout.join("rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(rules.join("r.yml"), "title: t\n").unwrap();
        let shared = write_config(dir.path(), ".rsigma-lint.yml", "disabled_rules: [x]\n");
        let mut foreign = trust::FakeProbe::default();
        foreign
            .facts
            .insert(std::fs::canonicalize(&shared).unwrap(), other_owner());
        let probe = trust::FakeProbe::default();

        assert_eq!(
            find_lint_config_in(&rules.join("r.yml"), None, &probe),
            LintConfigSearch::Found(shared.clone())
        );
        assert!(matches!(
            find_lint_config_in(&rules, None, &foreign),
            LintConfigSearch::Skipped(..)
        ));
        assert_eq!(
            find_lint_config_in(&rules, Some(&checkout), &probe),
            LintConfigSearch::Missing
        );

        std::fs::create_dir(checkout.join(".git")).unwrap();
        assert_eq!(
            find_lint_config_in(&rules, None, &probe),
            LintConfigSearch::Found(shared.clone()),
            "a config shared above several checkouts is still found"
        );
        let LintConfigSearch::Skipped(path, reason) = find_lint_config_in(&rules, None, &foreign)
        else {
            panic!("a lint config another account owns above the checkout was used");
        };
        assert_eq!(path, shared);
        assert!(reason.contains("owned by uid 1001"), "{reason}");

        let own = write_config(&checkout, ".rsigma-lint.yaml", "disabled_rules: [x]\n");
        let mut checkout_owner = trust::FakeProbe::default();
        checkout_owner
            .facts
            .insert(std::fs::canonicalize(&own).unwrap(), other_owner());
        assert_eq!(
            find_lint_config_in(&rules, None, &checkout_owner),
            LintConfigSearch::Found(own),
            "a config inside the checkout is trusted like the rules it lints"
        );
    }

    #[test]
    fn the_rsigmarc_walk_stops_at_a_filesystem_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("mnt");
        let cwd = mount.join("repo");
        std::fs::create_dir_all(&cwd).unwrap();
        write_config(dir.path(), ".rsigmarc", "version: 1\n");
        let mut probe = trust::FakeProbe::default();
        for path in [&mount, &cwd] {
            probe
                .devices
                .insert(std::fs::canonicalize(path).unwrap(), 2);
        }
        assert_eq!(find_rsigmarc(&cwd, None, &probe), None);
        let on_mount = write_config(&mount, ".rsigmarc", "version: 1\n");
        assert_eq!(find_rsigmarc(&cwd, None, &probe), Some(on_mount));
    }

    #[test]
    fn an_rsigmarc_owned_by_another_user_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().join("project/sub");
        std::fs::create_dir_all(&cwd).unwrap();
        let rc = write_config(&dir.path().join("project"), ".rsigmarc", MCP_GATES);
        let mut probe = trust::FakeProbe::default();
        probe
            .facts
            .insert(std::fs::canonicalize(&rc).unwrap(), other_owner());
        let mut roots = roots(dir.path());
        roots.cwd = Some(cwd);
        let locations = search_in(&roots, &probe);
        let rc_location = locations
            .iter()
            .find(|l| l.layer == Layer::ProjectRc)
            .unwrap();
        assert_eq!(rc_location.path, rc);
        assert!(matches!(rc_location.status, LocationStatus::Skipped(_)));
    }

    #[test]
    fn explicit_config_is_read_without_an_ownership_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "custom.yaml", "version: 1\n");
        assert_eq!(
            search(Some(&path)),
            [Location {
                layer: Layer::Explicit,
                path,
                status: LocationStatus::Loaded,
            }]
        );
    }

    #[test]
    fn api_url_maps_wildcard_to_loopback() {
        assert_eq!(
            api_url("0.0.0.0:9090", "/api/v1/status"),
            "http://127.0.0.1:9090/api/v1/status"
        );
        assert_eq!(
            api_url("[::]:9090", "/api/v1/status"),
            "http://[::1]:9090/api/v1/status"
        );
        assert_eq!(
            api_url("10.0.0.1:9090", "/api/v1/reload"),
            "http://10.0.0.1:9090/api/v1/reload"
        );
    }

    #[test]
    fn api_url_accepts_full_url() {
        assert_eq!(
            api_url("https://daemon.internal:9443/", "/api/v1/status"),
            "https://daemon.internal:9443/api/v1/status"
        );
        assert_eq!(
            api_url("http://127.0.0.1:9090", "/api/v1/reload"),
            "http://127.0.0.1:9090/api/v1/reload"
        );
    }
}
