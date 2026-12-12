pub(crate) mod backend_build;
mod backtest;
mod classify;
mod completions;
mod convert;
mod corpus;
mod coverage;
#[cfg(feature = "daemon")]
mod daemon;
mod discover;
#[cfg(feature = "daemon")]
mod disposition_spool;
mod doc;
mod draft;
#[cfg(feature = "stix-draft")]
mod draft_stix;
mod eval;
mod eval_input;
mod eval_stream;
pub(crate) mod evtx;
mod explain;
mod fields;
mod fmt;
mod hunt;
mod hygiene;
mod incidents;
mod lint;
mod lower;
#[cfg(feature = "mcp")]
mod mcp;
mod migrate_sources;
mod navigator;
mod parse;
mod pipeline_diff;
// Shared serializable report shapes for the detection-as-code `rule` commands:
// `backtest`/`coverage` produce them, `scorecard` consumes them.
pub(crate) mod reports;
// `pipeline resolve` needs the async runtime + source resolver, which only
// ship with the `daemon` feature.
#[cfg(feature = "daemon")]
mod resolve;
mod reverse;
pub(crate) mod ruleset;
mod scorecard;
// Delegation to an external sigma-cli for non-native conversion targets.
mod status;
mod tail;
mod tap;
#[cfg(feature = "taxii-sync")]
mod taxii;
mod test;
mod tune;
mod validate;
mod visibility;

pub(crate) use backend_build::{BackendBuildArgs, cmd_build};
pub(crate) use backtest::{BacktestArgs, apply_backtest_config, cmd_backtest};
pub(crate) use classify::{ClassifyArgs, cmd_classify};
pub(crate) use completions::{CompletionsArgs, cmd_completions};
pub(crate) use convert::{
    ConvertArgs, ListFormatsArgs, cmd_convert, cmd_list_formats, cmd_list_targets,
};
pub(crate) use coverage::{CoverageArgs, apply_coverage_config, cmd_coverage};
#[cfg(feature = "daemon")]
pub(crate) use daemon::{DaemonArgs, cmd_daemon, parse_input_format, run_daemon_blocking};
pub(crate) use discover::{DiscoverArgs, cmd_discover};
pub(crate) use doc::{DocArgs, apply_doc_config, cmd_doc};
pub(crate) use draft::{DraftArgs, cmd_draft};
pub(crate) use eval::{EvalArgs, apply_eval_config, cmd_eval};
pub(crate) use explain::{ExplainArgs, cmd_explain};
pub(crate) use fields::{FieldsArgs, cmd_fields};
pub(crate) use fmt::{FmtArgs, cmd_fmt};
pub(crate) use hunt::{HuntCommands, dispatch_hunt};
pub(crate) use hygiene::{HygieneArgs, apply_hygiene_config, cmd_hygiene};
pub(crate) use incidents::{IncidentsCommands, dispatch_incidents};
pub(crate) use lint::{LintArgs, LintCounts, cmd_lint};
pub(crate) use lower::{LowerArgs, cmd_lower};
#[cfg(feature = "mcp")]
pub(crate) use mcp::{McpCommands, dispatch_mcp};
pub(crate) use migrate_sources::{MigrateSourcesArgs, cmd_migrate_sources};
pub(crate) use parse::{ConditionArgs, ParseArgs, StdinArgs, cmd_condition, cmd_parse, cmd_stdin};
pub(crate) use pipeline_diff::{PipelineDiffArgs, cmd_pipeline_diff};
#[cfg(feature = "daemon")]
pub(crate) use resolve::{ResolveArgs, cmd_resolve};
pub(crate) use reverse::{ReverseArgs, cmd_reverse};
pub(crate) use ruleset::RulesetCommands;
pub(crate) use scorecard::{ScorecardArgs, apply_scorecard_config, cmd_scorecard};
pub(crate) use status::{StatusArgs, cmd_status};
pub(crate) use tail::{TailArgs, cmd_tail};
pub(crate) use tap::{TapArgs, cmd_tap};
#[cfg(feature = "taxii-sync")]
pub(crate) use taxii::{TaxiiCommands, dispatch_taxii};
pub(crate) use test::{TestArgs, cmd_test};
pub(crate) use tune::{TuneArgs, cmd_tune};
pub(crate) use validate::{ValidateArgs, cmd_validate};
pub(crate) use visibility::{VisibilityArgs, apply_visibility_config, cmd_visibility};
