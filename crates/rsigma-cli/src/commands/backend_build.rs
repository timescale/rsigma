//! `rsigma backend build`: convert named rulesets into query files and
//! manifests.
//!
//! Each conversion group names a ruleset and a target. A group writes its
//! converted queries to `output` and a manifest to `<output>.manifest.json`.
//! A group that fails does not stop the others; the command exits 2 when any
//! conversion failed, 3 for configuration errors, and 1 for drift under
//! `--check`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};

use crate::config::{ConvertGroupPartial, manifest_path};
use crate::exit_code::{CONFIG_ERROR, FINDINGS, RULE_ERROR};
use crate::fsutil::{ProjectTarget, artifacts, atomic_write};
use crate::output::{OutputCtx, Tabular, render_report};
use crate::ruleset::build::{ManifestDocument, manifest_documents};

use rsigma_convert::backends::native_backend;

use super::convert::{
    ConvertFailure, ConvertRequest, RuleStatus, convert_delegated, convert_native,
};

/// Arguments for `rsigma backend build`.
#[derive(Args, Debug)]
pub(crate) struct BackendBuildArgs {
    /// Path to an rsigma config file. Overrides config-file discovery.
    #[arg(long = "config", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Convert only these groups (repeatable). Defaults to every group.
    #[arg(long = "group", value_name = "NAME")]
    pub groups: Vec<String>,

    /// Report drift without writing anything. Exits 1 when either file
    /// differs from what a build would write.
    #[arg(long)]
    pub check: bool,

    /// Let groups that delegate to sigma-cli use a target, format, pipeline,
    /// or option set by a project config file (`./rsigma.yaml`, `.rsigmarc`).
    #[arg(long)]
    pub allow_delegation: bool,

    /// Let an output or manifest path a project config file names replace
    /// an existing file that rsigma has no record of writing, such as one
    /// committed to the checkout. Config key (operator layers only):
    /// `global.allow_project_overwrite`.
    #[arg(long)]
    pub overwrite_untracked: bool,
}

/// What the operator allowed, from flags and operator config layers.
struct BuildPolicy {
    allow_delegation: bool,
    allow_overwrite: bool,
}

/// Manifest written next to each group's query output.
#[derive(Debug, Serialize)]
struct Manifest {
    manifest_version: u32,
    group: String,
    ruleset: String,
    target: String,
    format: String,
    pipelines: Vec<String>,
    output: String,
    generator: String,
    queries: usize,
    rules: Vec<ManifestRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: Option<BTreeMap<String, Value>>,
}

/// One rule listed in a manifest.
#[derive(Debug, Clone, Serialize)]
struct ManifestRule {
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    title: String,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
}

/// One group's result, rendered as a report row.
#[derive(Debug, Serialize)]
struct BuildRow {
    group: String,
    ruleset: String,
    target: String,
    rules: usize,
    queries: usize,
    status: String,
    output: String,
}

impl Tabular for BuildRow {
    fn headers() -> &'static [&'static str] {
        &[
            "GROUP", "RULESET", "TARGET", "RULES", "QUERIES", "STATUS", "OUTPUT",
        ]
    }

    fn row(&self) -> Vec<String> {
        vec![
            self.group.clone(),
            self.ruleset.clone(),
            self.target.clone(),
            self.rules.to_string(),
            self.queries.to_string(),
            self.status.clone(),
            self.output.clone(),
        ]
    }
}

/// A file whose contents differ from what a build would write.
#[derive(Debug, Serialize)]
struct DriftRow {
    group: String,
    path: String,
}

impl Tabular for DriftRow {
    fn headers() -> &'static [&'static str] {
        &["GROUP", "PATH"]
    }

    fn row(&self) -> Vec<String> {
        vec![self.group.clone(), self.path.clone()]
    }
}

/// The contents a successful build would write for one group.
struct GroupOutput {
    ruleset: String,
    target: String,
    rules: Vec<ManifestRule>,
    queries: usize,
    manifest: Manifest,
    output: PathBuf,
    /// The project directory `output` came from, which both files must stay
    /// inside.
    output_root: Option<PathBuf>,
    query_text: String,
}

enum GroupResult {
    Converted(GroupOutput),
    RuleFailed(GroupOutput, String),
    ConversionFailed(String),
    ConfigFailed(String),
}

pub(crate) fn cmd_build(args: BackendBuildArgs, ctx: OutputCtx) {
    let config = crate::config::load_and_merge(args.config.as_deref());
    let Some(convert) = config.convert.as_ref() else {
        eprintln!("error: no convert groups are configured; add a `convert:` section");
        process::exit(CONFIG_ERROR);
    };
    let Some(groups) = convert.groups.as_ref().filter(|groups| !groups.is_empty()) else {
        eprintln!("error: no convert groups are configured; add `convert.groups` entries");
        process::exit(CONFIG_ERROR);
    };
    let collisions = convert.output_collisions();
    if !collisions.is_empty() {
        for (_, message) in &collisions {
            eprintln!("error: {message}");
        }
        process::exit(CONFIG_ERROR);
    }
    let specs = config.rulesets.clone().unwrap_or_default();
    let policy = BuildPolicy {
        allow_delegation: args.allow_delegation || convert.allow_delegation.unwrap_or(false),
        allow_overwrite: args.overwrite_untracked
            || config
                .global
                .as_ref()
                .and_then(|g| g.allow_project_overwrite)
                .unwrap_or(false),
    };

    let selected: BTreeSet<String> = if args.groups.is_empty() {
        groups.keys().cloned().collect()
    } else {
        let mut selected = BTreeSet::new();
        for name in &args.groups {
            if !groups.contains_key(name) {
                eprintln!(
                    "error: unknown convert group '{name}'; configured groups: {}",
                    groups.keys().cloned().collect::<Vec<_>>().join(", ")
                );
                process::exit(CONFIG_ERROR);
            }
            selected.insert(name.clone());
        }
        selected
    };

    let mut rows = Vec::new();
    let mut drift = Vec::new();
    let mut config_failed = false;
    let mut rule_failed = false;

    for name in selected {
        let group = &groups[&name];
        let effective = convert.effective(group);
        match build_group(&name, &effective, &specs, &ctx, &policy) {
            GroupResult::Converted(output) => {
                let status = if args.check {
                    let drifted = check_group(&output);
                    if drifted.is_empty() {
                        "clean".to_string()
                    } else {
                        for path in drifted {
                            drift.push(DriftRow {
                                group: name.clone(),
                                path,
                            });
                        }
                        "drifted".to_string()
                    }
                } else {
                    match write_group(&output, &policy) {
                        Ok(written) => {
                            if written {
                                "written".to_string()
                            } else {
                                "unchanged".to_string()
                            }
                        }
                        Err(error) => {
                            eprintln!("error: group '{name}': {error}");
                            config_failed = true;
                            "failed".to_string()
                        }
                    }
                };
                rows.push(BuildRow {
                    group: name,
                    ruleset: output.ruleset,
                    target: output.target,
                    rules: output.rules.len(),
                    queries: output.queries,
                    status,
                    output: output.manifest.output,
                });
            }
            GroupResult::RuleFailed(output, message) => {
                eprintln!("error: group '{name}': {message}");
                rule_failed = true;
                if args.check {
                    for path in check_group(&output) {
                        drift.push(DriftRow {
                            group: name.clone(),
                            path,
                        });
                    }
                } else if let Err(error) = write_group(&output, &policy) {
                    eprintln!("error: group '{name}': {error}");
                    config_failed = true;
                }
                rows.push(BuildRow {
                    group: name,
                    ruleset: output.ruleset,
                    target: output.target,
                    rules: output.rules.len(),
                    queries: output.queries,
                    status: "failed".to_string(),
                    output: output.manifest.output,
                });
            }
            GroupResult::ConversionFailed(message) => {
                eprintln!("error: group '{name}': {message}");
                rule_failed = true;
                rows.push(BuildRow {
                    group: name.clone(),
                    ruleset: effective.ruleset.clone().unwrap_or_default(),
                    target: effective.target.clone().unwrap_or_default(),
                    rules: 0,
                    queries: 0,
                    status: "failed".to_string(),
                    output: effective
                        .output
                        .as_ref()
                        .map(|path| path.to_string_lossy().to_string())
                        .unwrap_or_default(),
                });
            }
            GroupResult::ConfigFailed(message) => {
                eprintln!("error: group '{name}': {message}");
                config_failed = true;
                rows.push(BuildRow {
                    group: name.clone(),
                    ruleset: effective.ruleset.clone().unwrap_or_default(),
                    target: effective.target.clone().unwrap_or_default(),
                    rules: 0,
                    queries: 0,
                    status: "failed".to_string(),
                    output: effective
                        .output
                        .as_ref()
                        .map(|path| path.to_string_lossy().to_string())
                        .unwrap_or_default(),
                });
            }
        }
    }

    if args.check {
        if drift.is_empty() {
            eprintln!("No drift in the configured conversion groups");
        } else {
            let envelope = json!({ "drifted": &drift });
            render_report(&ctx, &envelope, &drift);
        }
    } else {
        let envelope = json!({ "groups": &rows });
        render_report(&ctx, &envelope, &rows);
    }

    if config_failed {
        process::exit(CONFIG_ERROR);
    }
    if rule_failed {
        process::exit(RULE_ERROR);
    }
    if args.check && !drift.is_empty() {
        process::exit(FINDINGS);
    }
}

/// Resolve a group's ruleset and convert it.
fn build_group(
    name: &str,
    group: &ConvertGroupPartial,
    specs: &BTreeMap<String, rsigma_parser::ruleset::RulesetSpec>,
    ctx: &OutputCtx,
    policy: &BuildPolicy,
) -> GroupResult {
    let Some(ruleset_name) = group.ruleset.as_deref() else {
        return GroupResult::ConfigFailed("no ruleset is set".to_string());
    };
    let Some(spec) = specs.get(ruleset_name) else {
        let defined: Vec<&str> = specs.keys().map(String::as_str).collect();
        let message = if defined.is_empty() {
            format!("unknown ruleset '{ruleset_name}': no rulesets are defined")
        } else {
            format!(
                "unknown ruleset '{ruleset_name}'; defined rulesets: {}",
                defined.join(", ")
            )
        };
        return GroupResult::ConfigFailed(message);
    };
    let Some(target) = group.target.as_deref() else {
        return GroupResult::ConfigFailed("no target is set".to_string());
    };
    let Some(output) = group.output.as_ref() else {
        return GroupResult::ConfigFailed("no output is set".to_string());
    };
    let format = group.format.as_deref().unwrap_or("default");
    let skip_unsupported = group.skip_unsupported.unwrap_or(false);
    let without_pipeline = group.without_pipeline.unwrap_or(false);
    let pipeline_paths = group.pipelines.clone().unwrap_or_default();
    let options: BTreeMap<String, String> = group.options.clone().unwrap_or_default();

    let resolved = match rsigma_parser::ruleset::resolve_ruleset(
        ruleset_name,
        spec,
        &crate::resolve_options(),
    ) {
        Ok(resolved) => {
            crate::report_load_diagnostics(&resolved.collection);
            if !ctx.quiet {
                for warning in &resolved.warnings {
                    eprintln!("warning: {warning}");
                }
            }
            resolved
        }
        Err(error) => {
            let message = error.to_string();
            return GroupResult::ConfigFailed(
                if message.starts_with(&format!("ruleset '{ruleset_name}'")) {
                    message
                } else {
                    format!("ruleset '{ruleset_name}': {message}")
                },
            );
        }
    };
    let manifest_rules = manifest_documents(&resolved);

    let manifest_path = manifest_path(output);
    let output_text = output.to_string_lossy().to_string();

    let native_options: HashMap<String, String> = options
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if native_backend(target, &native_options).is_some() {
        let pipelines = match crate::try_load_pipelines(&pipeline_paths) {
            Ok(pipelines) => pipelines,
            Err(message) => return GroupResult::ConfigFailed(message),
        };
        let request = ConvertRequest {
            collection: &resolved.collection,
            target,
            format,
            pipelines,
            options: native_options,
            skip_unsupported,
            without_pipeline,
        };
        let converted = match convert_native(&request) {
            Ok(converted) => converted,
            Err(ConvertFailure::Config(message)) => return GroupResult::ConfigFailed(message),
            Err(ConvertFailure::Rule(message)) => return GroupResult::ConversionFailed(message),
        };

        let statuses = ConversionStatuses::new(&converted.rules);
        let rules = manifest_rules
            .into_iter()
            .map(|document| {
                let status = statuses.of(&document);
                manifest_rule(document, Some(status))
            })
            .collect::<Vec<_>>();
        let failed_rules = rules
            .iter()
            .filter(|rule| rule.status == Some("failed"))
            .count();
        for (title, message) in &converted.warnings {
            eprintln!("  warning: group '{name}', rule '{title}': {message}");
        }

        let manifest = Manifest {
            manifest_version: 1,
            group: name.to_string(),
            ruleset: ruleset_name.to_string(),
            target: target.to_string(),
            format: format.to_string(),
            pipelines: pipeline_strings(&pipeline_paths),
            output: output_text.clone(),
            generator: generator(),
            queries: converted.queries,
            rules,
            metadata: group.metadata.clone(),
        };
        let group_output = GroupOutput {
            ruleset: ruleset_name.to_string(),
            target: target.to_string(),
            rules: manifest.rules.clone(),
            queries: converted.queries,
            manifest,
            output: output.clone(),
            output_root: group.output_root.clone(),
            query_text: converted.text,
        };
        return if failed_rules > 0 {
            GroupResult::RuleFailed(
                group_output,
                format!(
                    "{failed_rules} rule(s) failed to convert; see {}",
                    manifest_path.display()
                ),
            )
        } else {
            GroupResult::Converted(group_output)
        };
    }

    if let Some(message) = refused_delegation(group, policy.allow_delegation) {
        return GroupResult::ConfigFailed(message);
    }

    // Delegated targets are materialized so sigma-cli reads a stable tree.
    let materialized = match crate::ruleset::build::materialize_temp(&resolved, spec) {
        Ok(dir) => dir,
        Err(error) => return GroupResult::ConfigFailed(error),
    };
    let option_list = options
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>();
    let delegated = convert_delegated(
        &[materialized.path().to_path_buf()],
        target,
        format,
        &pipeline_paths,
        &option_list,
        skip_unsupported,
        without_pipeline,
    );
    drop(materialized);

    let delegated = match delegated {
        Ok(delegated) => delegated,
        Err(ConvertFailure::Config(message)) => return GroupResult::ConfigFailed(message),
        Err(ConvertFailure::Rule(message)) => {
            return GroupResult::ConversionFailed(if message.is_empty() {
                "sigma-cli reported a conversion failure".to_string()
            } else {
                message
            });
        }
    };
    for warning in &delegated.warnings {
        eprintln!("{warning}");
    }
    if !delegated.stderr.is_empty() {
        eprint!("{}", delegated.stderr);
    }

    let rules = manifest_rules
        .into_iter()
        .map(|document| manifest_rule(document, None))
        .collect::<Vec<_>>();
    let queries = delegated.queries.len();
    let manifest = Manifest {
        manifest_version: 1,
        group: name.to_string(),
        ruleset: ruleset_name.to_string(),
        target: target.to_string(),
        format: format.to_string(),
        pipelines: pipeline_strings(&pipeline_paths),
        output: output_text,
        generator: generator(),
        queries,
        rules,
        metadata: group.metadata.clone(),
    };
    GroupResult::Converted(GroupOutput {
        ruleset: ruleset_name.to_string(),
        target: target.to_string(),
        rules: manifest.rules.clone(),
        queries,
        manifest,
        output: output.clone(),
        output_root: group.output_root.clone(),
        query_text: delegated.raw,
    })
}

/// Every configured group a build would refuse to hand to sigma-cli, as
/// `(group, message)` in group name order. `allowed` is the operator's
/// `--allow-delegation`, which `config validate` and `config show` lack.
pub(crate) fn refused_delegations(
    config: &crate::config::RsigmaConfigPartial,
    allowed: bool,
) -> Vec<(String, String)> {
    let Some(convert) = config.convert.as_ref() else {
        return Vec::new();
    };
    let allowed = allowed || convert.allow_delegation.unwrap_or(false);
    convert
        .groups
        .iter()
        .flatten()
        .filter_map(|(name, group)| {
            let effective = convert.effective(group);
            let target = effective.target.as_deref()?;
            let options: HashMap<String, String> = effective
                .options
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect();
            if native_backend(target, &options).is_some() {
                return None;
            }
            refused_delegation(&effective, allowed).map(|message| (name.clone(), message))
        })
        .collect()
}

/// Why `group`, which delegates to sigma-cli, may not run: sigma-cli would
/// receive a target, format, pipeline, or option from a project config file
/// and the operator has not allowed that. `None` when it may run.
pub(crate) fn refused_delegation(group: &ConvertGroupPartial, allowed: bool) -> Option<String> {
    let keys = group.delegated_project_values();
    if allowed || keys.is_empty() {
        return None;
    }
    Some(format!(
        "refusing to run sigma-cli: its {} come from a project config file; allow it with convert.allow_delegation: true in --config, the user or system config, RSIGMA_CONVERT__ALLOW_DELEGATION=true, or --allow-delegation",
        keys.join(", ")
    ))
}

/// Conversion outcomes indexed for matching back to ruleset documents.
struct ConversionStatuses<'a> {
    converted_ids: HashSet<&'a str>,
    converted_without_id: HashSet<&'a str>,
    errors: HashMap<&'a str, RuleStatus>,
}

impl<'a> ConversionStatuses<'a> {
    fn new(outcomes: &'a [super::convert::RuleOutcome]) -> Self {
        let mut statuses = Self {
            converted_ids: HashSet::new(),
            converted_without_id: HashSet::new(),
            errors: HashMap::new(),
        };
        for outcome in outcomes {
            match (outcome.status, &outcome.id) {
                (RuleStatus::Converted, Some(id)) => {
                    statuses.converted_ids.insert(id);
                }
                (RuleStatus::Converted, None) => {
                    statuses.converted_without_id.insert(&outcome.title);
                }
                (status, _) => {
                    statuses.errors.insert(&outcome.title, status);
                }
            }
        }
        statuses
    }

    /// A document is converted when the backend returned a result for its id
    /// (or, without an id, its title). Failed and skipped rules carry only a
    /// title. Anything else produced no query of its own.
    fn of(&self, document: &ManifestDocument) -> &'static str {
        let converted = match &document.id {
            Some(id) => self.converted_ids.contains(id.as_str()),
            None => self.converted_without_id.contains(document.title.as_str()),
        };
        if converted {
            return "converted";
        }
        match self.errors.get(document.title.as_str()) {
            Some(RuleStatus::Failed) => "failed",
            Some(_) => "skipped",
            None => "no_query",
        }
    }
}

fn manifest_rule(document: ManifestDocument, status: Option<&'static str>) -> ManifestRule {
    ManifestRule {
        kind: document.kind.to_string(),
        id: document.id,
        title: document.title,
        sha256: document.sha256,
        status,
    }
}

fn generator() -> String {
    format!("rsigma {}", env!("CARGO_PKG_VERSION"))
}

fn pipeline_strings(pipelines: &[PathBuf]) -> Vec<String> {
    pipelines
        .iter()
        .map(|path| path.to_string_lossy().to_string())
        .collect()
}

fn manifest_contents(manifest: &Manifest) -> String {
    let mut text = serde_json::to_string_pretty(manifest).unwrap_or_default();
    text.push('\n');
    text
}

fn check_group(output: &GroupOutput) -> Vec<String> {
    let mut drifted = Vec::new();
    if !fs::read(&output.output).is_ok_and(|existing| existing == output.query_text.as_bytes()) {
        drifted.push(output.output.to_string_lossy().to_string());
    }
    let manifest = manifest_path(&output.output);
    let contents = manifest_contents(&output.manifest);
    if !fs::read(&manifest).is_ok_and(|existing| existing == contents.as_bytes()) {
        drifted.push(manifest.to_string_lossy().to_string());
    }
    drifted
}

/// Write the query output and manifest. Returns whether anything changed.
fn write_group(output: &GroupOutput, policy: &BuildPolicy) -> Result<bool, String> {
    let manifest = manifest_path(&output.output);
    let contents = manifest_contents(&output.manifest);
    write_files(
        &[
            (&output.output, output.query_text.as_str()),
            (&manifest, contents.as_str()),
        ],
        output.output_root.as_deref(),
        policy.allow_overwrite,
    )
}

/// Write each `(path, text)` whose file does not already hold it. Returns
/// whether anything changed.
///
/// Paths from a project file (with `root`) go through a [`ProjectTarget`]:
/// they cannot leave `root` or reach version-control metadata, and a
/// symlink at the path itself is replaced rather than followed. An existing
/// file is replaced only when the [`artifacts`] registry shows rsigma wrote
/// it and it is unchanged since, or `allow_overwrite` is set; a manifest in
/// the checkout proves nothing, since the checkout can hold any file. Every
/// file is checked before any is written, so a refusal leaves the group's
/// files as they were. Each file written, or found already holding its
/// text, is recorded.
fn write_files(
    files: &[(&Path, &str)],
    root: Option<&Path>,
    allow_overwrite: bool,
) -> Result<bool, String> {
    let Some(root) = root else {
        let mut changed = false;
        for (path, text) in files {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
            }
            if fs::read(path).is_ok_and(|existing| existing == text.as_bytes()) {
                continue;
            }
            atomic_write(path, text)
                .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
            changed = true;
        }
        return Ok(changed);
    };
    let mut pending = Vec::new();
    for (path, text) in files {
        let target = ProjectTarget::open(path, root)
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        if target
            .read_sibling(target.name(), text.len() as u64)
            .is_some_and(|existing| existing == text.as_bytes())
        {
            artifacts::record(&target.real_path(), &artifacts::digest(text.as_bytes()));
            continue;
        }
        target.check_replace(allow_overwrite, Some("--overwrite-untracked"), |_| false)?;
        pending.push((path, target, text));
    }
    for (path, target, text) in &pending {
        target
            .replace(text.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        artifacts::record(&target.real_path(), &artifacts::digest(text.as_bytes()));
    }
    Ok(!pending.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Merge;

    fn write_if_changed(
        path: &Path,
        text: &str,
        root: Option<&Path>,
        allow_overwrite: bool,
    ) -> Result<bool, String> {
        write_files(&[(path, text)], root, allow_overwrite)
    }

    #[test]
    fn a_rooted_write_creates_missing_directories_and_skips_unchanged_files() {
        let state = tempfile::tempdir().unwrap();
        artifacts::use_test_registry(state.path());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("build/deep/q.txt");
        assert!(write_if_changed(&path, "q", Some(dir.path()), false).unwrap());
        assert!(!write_if_changed(&path, "q", Some(dir.path()), false).unwrap());
        assert!(write_if_changed(&path, "q2", Some(dir.path()), false).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "q2");
    }

    #[test]
    fn a_rooted_write_refuses_a_path_outside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        fs::create_dir(&root).unwrap();
        let error = write_if_changed(&root.join("../q.txt"), "q", Some(&root), false).unwrap_err();
        assert!(error.contains("resolves outside"), "{error}");
        assert!(!dir.path().join("q.txt").exists());
    }

    #[test]
    fn a_rooted_write_refuses_to_replace_a_file_no_build_wrote() {
        let state = tempfile::tempdir().unwrap();
        artifacts::use_test_registry(state.path());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        fs::write(&path, "mine").unwrap();
        let error = write_if_changed(&path, "q", Some(dir.path()), false).unwrap_err();
        assert!(error.starts_with("refusing to replace"), "{error}");
        assert!(error.contains("pass --overwrite-untracked"), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "mine");
        assert!(write_if_changed(&path, "q", Some(dir.path()), true).unwrap());
        assert!(write_if_changed(&path, "q2", Some(dir.path()), false).unwrap());
    }

    #[test]
    fn handwritten_manifest_does_not_unlock_replace() {
        let state = tempfile::tempdir().unwrap();
        artifacts::use_test_registry(state.path());
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("main.rs");
        fs::write(&source, "fn main() {}\n").unwrap();
        fs::write(
            manifest_path(&source),
            r#"{"manifest_version":1,"group":"old_name","output":"main.rs","rules":[]}"#,
        )
        .unwrap();
        let notes = dir.path().join("notes.manifest.json");
        fs::write(
            &notes,
            r#"{"manifest_version":1,"group":"g","output":"x","rules":[]}"#,
        )
        .unwrap();
        for path in [&source, &manifest_path(&source), &notes] {
            let error = write_if_changed(path, "q", Some(dir.path()), false).unwrap_err();
            assert!(error.starts_with("refusing to replace"), "{error}");
        }
        assert_eq!(fs::read_to_string(&source).unwrap(), "fn main() {}\n");

        let error = write_files(
            &[(&dir.path().join("fresh.txt"), "q"), (&source, "q")],
            Some(dir.path()),
            false,
        )
        .unwrap_err();
        assert!(error.contains("main.rs"), "{error}");
        assert!(
            !dir.path().join("fresh.txt").exists(),
            "a refused group writes none of its files"
        );
    }

    #[test]
    fn a_rooted_write_never_touches_version_control_metadata() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".git/hooks")).unwrap();
        fs::write(dir.path().join(".git/config"), "[core]\n").unwrap();
        for target in [
            ".git/config",
            ".git/hooks/pre-commit",
            "sub/../.git/x",
            ".GIT/x",
        ] {
            let path = dir.path().join(target);
            assert!(
                write_if_changed(&path, "q", Some(dir.path()), true).is_err(),
                "{target}"
            );
        }
        assert_eq!(
            fs::read_to_string(dir.path().join(".git/config")).unwrap(),
            "[core]\n"
        );
        assert!(!dir.path().join(".git/hooks/pre-commit").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_rooted_write_refuses_a_directory_linked_outside_after_loading() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("build")).unwrap();
        let path = dir.path().join("build/q.txt");
        assert!(write_if_changed(&path, "q", Some(dir.path()), false).is_err());
        assert!(fs::read_dir(outside.path()).unwrap().next().is_none());

        assert!(write_if_changed(&path, "q", None, false).unwrap());
        assert!(outside.path().join("q.txt").is_file());
    }

    fn delegated_group(yaml: &str) -> ConvertGroupPartial {
        let mut group: ConvertGroupPartial = yaml_serde::from_str(yaml).unwrap();
        group.mark_project_values();
        group
    }

    #[test]
    fn delegation_is_refused_for_project_values_unless_allowed() {
        let group = delegated_group("ruleset: r\ntarget: splunk\noutput: build/q.txt\n");
        let message = refused_delegation(&group, false).unwrap();
        assert!(
            message.contains("its target come from a project config file"),
            "{message}"
        );
        assert!(refused_delegation(&group, true).is_none());

        let operator: ConvertGroupPartial =
            yaml_serde::from_str("ruleset: r\ntarget: splunk\noutput: build/q.txt\n").unwrap();
        assert!(refused_delegation(&operator, false).is_none());
        let project_defaults = delegated_group("pipelines: [evil.yml]\noptions:\n  k: v\n");
        let merged = project_defaults.merge(operator);
        let message = refused_delegation(&merged, false).unwrap();
        assert!(
            message.contains("its pipelines, options.k come from"),
            "{message}"
        );
    }
}
