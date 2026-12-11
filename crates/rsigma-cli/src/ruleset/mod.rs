//! Shared loading and resolution of named rulesets for `rsigma ruleset`.

pub(crate) mod build;
pub(crate) mod lock;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process;

use rsigma_parser::ruleset::{ResolvedRuleset, RulesetSpec, resolve_ruleset};
use rsigma_parser::{CollectionDiagnostic, SigmaCollection};

use crate::config;
use crate::exit_code;
use crate::output::{OutputCtx, ProjectOutput};

/// Read the merged `rulesets` section from the configuration layers.
pub(crate) fn load_specs(config: Option<&Path>) -> BTreeMap<String, RulesetSpec> {
    config::load_and_merge(config).rulesets.unwrap_or_default()
}

/// Look up one named ruleset, exiting with a configuration error when the
/// name is unknown.
pub(crate) fn load_named(name: &str, config: Option<&Path>) -> (String, RulesetSpec) {
    let (name, spec, _) = load_named_with_origin(name, config);
    (name, spec)
}

/// Like [`load_named`], also returning the project a project config file
/// defined the ruleset in, which its `output` must stay inside.
pub(crate) fn load_named_with_origin(
    name: &str,
    config: Option<&Path>,
) -> (String, RulesetSpec, Option<ProjectOutput>) {
    let base = config::load_and_merge(config);
    let project = ProjectOutput::from_origin(
        base.origin.rulesets.get(name).cloned(),
        base.global.as_ref(),
    );
    let specs = base.rulesets.unwrap_or_default();
    let Some(spec) = specs.get(name) else {
        let defined: Vec<&str> = specs.keys().map(String::as_str).collect();
        if defined.is_empty() {
            let files = config::discover(config);
            if files.is_empty() {
                eprintln!(
                    "error: unknown ruleset '{name}': no rulesets are defined and no config files were found"
                );
            } else {
                eprintln!(
                    "error: unknown ruleset '{name}': no rulesets are defined; config files read: {}",
                    files
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        } else {
            eprintln!(
                "error: unknown ruleset '{name}'; defined rulesets: {}",
                defined.join(", ")
            );
        }
        process::exit(exit_code::CONFIG_ERROR);
    };
    (name.to_string(), spec.clone(), project)
}

/// Resolve one named ruleset, exiting with a configuration error when the
/// name is unknown or resolution fails.
pub(crate) fn resolve_named(name: &str, config: Option<&Path>, ctx: &OutputCtx) -> ResolvedRuleset {
    let (name, spec) = load_named(name, config);
    resolve_or_exit(&name, &spec, ctx)
}

/// Resolve a spec and exit 3 on failure, printing diagnostics and warnings.
pub(crate) fn resolve_or_exit(name: &str, spec: &RulesetSpec, ctx: &OutputCtx) -> ResolvedRuleset {
    resolve_reporting(name, spec, ctx, crate::report_load_diagnostics)
}

fn resolve_reporting(
    name: &str,
    spec: &RulesetSpec,
    ctx: &OutputCtx,
    report: fn(&SigmaCollection),
) -> ResolvedRuleset {
    match resolve_ruleset(name, spec, &crate::resolve_options()) {
        Ok(resolved) => {
            report(&resolved.collection);
            if !ctx.quiet {
                for warning in &resolved.warnings {
                    eprintln!("warning: {warning}");
                }
            }
            resolved
        }
        Err(error) => {
            let message = error.to_string();
            if message.starts_with(&format!("ruleset '{name}'")) {
                eprintln!("error: {message}");
            } else {
                eprintln!("error: ruleset '{name}': {message}");
            }
            process::exit(exit_code::CONFIG_ERROR);
        }
    }
}

/// The pipeline paths a ruleset declares, in declaration order.
pub(crate) fn ruleset_pipelines(spec: &RulesetSpec) -> Vec<PathBuf> {
    spec.pipelines.iter().map(PathBuf::from).collect()
}

/// How a command selects the rules it operates on: explicit paths, or one
/// named ruleset from the configuration.
pub(crate) struct RuleInput<'a> {
    pub rules: &'a [PathBuf],
    pub ruleset: Option<&'a str>,
    pub config: Option<&'a Path>,
}

impl RuleInput<'_> {
    /// Load the selected rules. A ruleset resolves through the configuration
    /// and exits 3 on unknown names or resolution errors.
    pub(crate) fn collection(&self, ctx: &OutputCtx) -> SigmaCollection {
        match self.resolved(ctx) {
            Some(resolved) => resolved.collection,
            None => crate::load_collection_multi(self.rules),
        }
    }

    /// Like [`collection`](Self::collection), but a single explicit path loads
    /// through [`crate::load_collection`], which accepts a path holding no
    /// detection rules but not one whose rules all fail to parse. For the
    /// commands whose `--rules` takes one path.
    pub(crate) fn single_path_collection(&self, ctx: &OutputCtx) -> SigmaCollection {
        match (self.resolved(ctx), self.rules) {
            (Some(resolved), _) => resolved.collection,
            (None, [path]) => crate::load_collection(path),
            (None, paths) => crate::load_collection_multi(paths),
        }
    }

    /// Like [`collection`](Self::collection), but leaves the per-rule parse
    /// errors in the collection for the caller to report: they are not
    /// printed, and paths whose rules all fail to parse are not an error here.
    pub(crate) fn collection_keeping_errors(&self, ctx: &OutputCtx) -> SigmaCollection {
        if let Some(name) = self.ruleset {
            let (name, spec) = load_named(name, self.config);
            return resolve_reporting(&name, &spec, ctx, report_load_warnings).collection;
        }
        let mut collection = SigmaCollection::new();
        for path in self.rules {
            let loaded = if path.is_dir() {
                rsigma_ir::document::parse_rules_directory(path, &crate::walk_options())
                    .unwrap_or_else(|e| {
                        eprintln!("Error parsing directory {}: {e}", path.display());
                        process::exit(exit_code::RULE_ERROR);
                    })
            } else if path.is_file() {
                rsigma_ir::document::parse_rules_file(path)
                    .map_err(|e| e.into_parser_error())
                    .unwrap_or_else(|e| {
                        eprintln!("Error parsing {}: {e}", path.display());
                        process::exit(exit_code::RULE_ERROR);
                    })
            } else {
                eprintln!("Path not found: {}", path.display());
                process::exit(exit_code::RULE_ERROR);
            };
            collection.rules.extend(loaded.rules);
            collection.correlations.extend(loaded.correlations);
            collection.filters.extend(loaded.filters);
            collection.diagnostics.extend(loaded.diagnostics);
        }
        report_load_warnings(&collection);
        if collection.error_count() == 0
            && collection.rules.is_empty()
            && collection.correlations.is_empty()
        {
            eprintln!("No rules found in specified path(s)");
            process::exit(exit_code::RULE_ERROR);
        }
        collection
    }

    /// Resolve the selected ruleset, when one is selected.
    pub(crate) fn resolved(&self, ctx: &OutputCtx) -> Option<ResolvedRuleset> {
        self.ruleset
            .map(|name| resolve_named(name, self.config, ctx))
    }

    /// Apply the pipeline precedence for commands with `-p`: explicit flags
    /// win, then a selected ruleset's pipelines. Commands with a config
    /// pipeline key apply the config fallback themselves.
    pub(crate) fn pipelines(&self, explicit: &[PathBuf]) -> Vec<PathBuf> {
        if !explicit.is_empty() {
            return explicit.to_vec();
        }
        let Some(name) = self.ruleset else {
            return Vec::new();
        };
        let (_, spec) = load_named(name, self.config);
        ruleset_pipelines(&spec)
    }

    /// A human label for reports: the ruleset name, or the joined paths.
    pub(crate) fn label(&self) -> String {
        match self.ruleset {
            Some(name) => format!("ruleset {name}"),
            None => self
                .rules
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
        }
    }
}

/// Print what [`crate::report_load_diagnostics`] prints, minus the per-rule
/// parse errors.
fn report_load_warnings(collection: &SigmaCollection) {
    let mut warnings = SigmaCollection::new();
    warnings.diagnostics = collection.warnings().cloned().collect();
    crate::report_load_diagnostics(&warnings);
}

/// A parse diagnostic prefixed with its file, unless the message already
/// names it.
pub(crate) fn diagnostic_label(diagnostic: &CollectionDiagnostic) -> String {
    match &diagnostic.path {
        Some(path) if !diagnostic.message.starts_with(&*path.to_string_lossy()) => {
            format!("{}: {diagnostic}", path.display())
        }
        _ => diagnostic.to_string(),
    }
}
