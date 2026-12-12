mod commands;
mod config;
#[cfg(feature = "daemon")]
mod daemon;
#[cfg(feature = "daemon")]
pub mod embed;
pub mod exit_code;
mod features;
pub(crate) mod fetch;
mod fix;
pub(crate) mod fsutil;
pub(crate) mod logsource_opts;
mod maintenance_file;
pub(crate) mod metrics_source;
pub(crate) mod output;
pub(crate) mod rule_meta;
mod ruleset;
pub(crate) mod runtime_placeholders;
pub(crate) mod tls_policy;

use std::path::PathBuf;
use std::process;

use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};
use commands::{
    BackendBuildArgs, BacktestArgs, ClassifyArgs, CompletionsArgs, ConditionArgs, ConvertArgs,
    CoverageArgs, DiscoverArgs, DocArgs, DraftArgs, EvalArgs, ExplainArgs, FieldsArgs, FmtArgs,
    HuntCommands, HygieneArgs, LintArgs, LintCounts, ListFormatsArgs, MigrateSourcesArgs,
    ParseArgs, PipelineDiffArgs, ReverseArgs, RulesetCommands, ScorecardArgs, StatusArgs,
    StdinArgs, TailArgs, TapArgs, TestArgs, TuneArgs, ValidateArgs, VisibilityArgs, dispatch_hunt,
};
// `pipeline resolve` resolves dynamic sources, which needs the async runtime
// (tokio) and the source resolver from rsigma-runtime. Both ship with the
// `daemon` feature, so the command is gated on it.
#[cfg(feature = "daemon")]
use commands::ResolveArgs;
#[cfg(feature = "daemon")]
use commands::{DaemonArgs, cmd_daemon};
#[cfg(feature = "mcp")]
use commands::{McpCommands, dispatch_mcp};
#[cfg(feature = "taxii-sync")]
use commands::{TaxiiCommands, dispatch_taxii};
use jaq_core::load::{Arena, File, Loader};
use jaq_core::{Compiler, Ctx, Vars, data};
use jaq_json::Val;
use rsigma_eval::{
    CorrelationAction, CorrelationConfig, CorrelationEventMode, Pipeline, parse_pipeline_file,
    resolve_builtin_pipeline,
};
use rsigma_parser::walk::WalkOptions;
use rsigma_parser::{CollectionDiagnostic, SigmaCollection};
use serde_json_path::JsonPath;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Parser)]
#[command(name = "rsigma")]
#[command(about = "Parse, validate, and evaluate Sigma detection rules")]
#[command(version)]
struct Cli {
    /// Emit structured diagnostic logs to stderr (for CI / log aggregation).
    ///
    /// When set, initializes a tracing-subscriber on stderr using the chosen
    /// format. Verbosity is controlled via the RUST_LOG environment variable
    /// (default: info). Human-readable stdout/stderr output is unchanged;
    /// this flag only adds machine-readable diagnostic logs alongside it.
    ///
    /// Has no effect on the `engine daemon` subcommand, which always logs JSON.
    #[arg(long = "log-format", value_enum, global = true)]
    log_format: Option<LogFormat>,

    /// Output format for structured CLI data (matches, fields, lint findings).
    ///
    /// Values: `json` (default on a TTY), `ndjson` (default when piped),
    /// `table`, `csv`, `tsv`, `ocsf`. Resolution: flag > `RSIGMA_GLOBAL__OUTPUT_FORMAT`
    /// > `global.output_format` in the config file > TTY-aware default.
    ///
    /// `convert` keeps its own `-f/--format` for the backend query format and
    /// only honors `json` for this flag (wraps queries); other values fall
    /// back to raw text.
    #[arg(long = "output-format", value_enum, global = true)]
    output_format: Option<output::OutputFormat>,

    /// Key exchange policy for every outbound TLS connection.
    ///
    /// Values: `prefer-pq` (hybrid ML-KEM first, classical peers still work,
    /// the default), `require-pq` (post-quantum groups only), `cnsa2`
    /// (ML-KEM-1024, AES-256-GCM, and P-384 or ML-DSA-87 certificates only).
    /// Resolution: flag > `RSIGMA_GLOBAL__TLS_CLIENT_KX_POLICY` >
    /// `global.tls_client_kx_policy` in the config file > `prefer-pq`.
    #[arg(long = "tls-client-kx-policy", value_name = "POLICY", global = true)]
    tls_client_kx_policy: Option<String>,

    /// Color policy for human-friendly output (lint findings, summaries).
    ///
    /// Values: `auto` (color on a TTY when `NO_COLOR` is unset, the default),
    /// `always`, `never`. Resolution: flag > `RSIGMA_GLOBAL__COLOR` >
    /// `global.color` in the config file > `auto`.
    #[arg(long = "color", value_enum, global = true)]
    color: Option<output::ColorChoice>,

    /// Suppress all non-data output (progress + stats). Errors still go to
    /// stderr. Useful in CI when only the matched results matter.
    #[arg(long = "quiet", short = 'q', global = true)]
    quiet: bool,

    /// Suppress only the trailing summary / stats line. Progress messages
    /// stay on stderr. Useful when piping to a tool that does not expect a
    /// summary footer but the operator still wants to see what happened.
    #[arg(long = "no-stats", global = true)]
    no_stats: bool,

    /// Follow symlinks and junctions in rule, pipeline source, ruleset, and
    /// corpus directories that resolve outside the directory being loaded,
    /// instead of skipping them with a warning. Cycles are still detected and
    /// each file still loads once.
    #[arg(long = "follow-external-links", global = true)]
    follow_external_links: bool,

    /// Print compiled-in Cargo features and exit.
    #[arg(long = "features")]
    list_features: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum LogFormat {
    /// Structured JSON (one object per line).
    Json,
    /// Human-readable text with ANSI colors when stderr is a TTY.
    Text,
}

// The CLI is organized into noun-led command groups (`engine`, `rule`,
// `backend`, `pipeline`). Each group owns its leaf subcommands; the group
// enums below are the single source of truth for arguments and dispatch.
//
// We deliberately use a `//` comment (not `///`) so clap does not promote it
// to the top-level `--help` `about` text and override the explicit
// `#[command(about = ...)]` on `Cli`.
#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Run rules against events (eval / daemon)
    Engine {
        #[command(subcommand)]
        cmd: EngineCommands,
    },

    /// Inspect and operate on Sigma rule files
    Rule {
        #[command(subcommand)]
        cmd: RuleCommands,
    },

    /// Convert Sigma rules to backend-native queries
    Backend {
        #[command(subcommand)]
        cmd: BackendCommands,
    },

    /// Pipeline tooling (diff a rule through pipelines, resolve dynamic sources, …)
    Pipeline {
        #[command(subcommand)]
        cmd: PipelineCommands,
    },

    /// Curate named rule sets declared in rsigma.yaml (list, show, build, diff)
    Ruleset {
        #[command(subcommand)]
        cmd: RulesetCommands,
    },

    /// Hunt an archive with converted rules, streaming matches back as events
    Hunt {
        #[command(subcommand)]
        cmd: HuntCommands,
    },

    /// Run the Model Context Protocol (MCP) server for AI agents
    #[cfg(feature = "mcp")]
    Mcp {
        #[command(subcommand)]
        cmd: McpCommands,
    },

    /// Manage rsigma configuration files (init, validate, schema, path)
    Config {
        #[command(subcommand)]
        cmd: config::commands::ConfigCommands,
    },

    /// Print a shell completion script (bash, elvish, fish, powershell, zsh)
    Completions(CompletionsArgs),

    /// TAXII sync and local STIX bundle import (`taxii-sync` feature)
    #[cfg(feature = "taxii-sync")]
    Taxii {
        #[command(subcommand)]
        cmd: TaxiiCommands,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum EngineCommands {
    /// Evaluate events against Sigma rules
    Eval(EvalArgs),

    /// Explain why a rule did or did not match a single event
    Explain(ExplainArgs),

    /// Report which schema each event matches (content-based recognition)
    Classify(ClassifyArgs),

    /// Mine unrecognized events into candidate schema signatures
    DiscoverSchemas(DiscoverArgs),

    /// Query a running daemon's status (GET /api/v1/status)
    Status(StatusArgs),

    /// Work with a running daemon's open incidents
    Incidents {
        #[command(subcommand)]
        cmd: commands::IncidentsCommands,
    },

    /// Record a running daemon's live event stream to a replayable fixture
    /// (GET /api/v1/tap)
    Tap(TapArgs),

    /// Stream a running daemon's live detections to the terminal
    /// (GET /api/v1/detections/stream)
    Tail(TailArgs),

    /// Run as a long-running daemon with hot-reload, health checks, and metrics
    #[cfg(feature = "daemon")]
    Daemon(DaemonArgs),
}

#[derive(Subcommand)]
enum RuleCommands {
    /// Parse a single Sigma YAML file and print the AST as JSON
    Parse(ParseArgs),

    /// Lower rules to an rsigma IR document (JSON)
    Lower(commands::LowerArgs),

    /// Parse a Sigma rule file, or all rules in a directory (recursive), and report results
    Validate(ValidateArgs),

    /// Lint Sigma rules against the specification
    Lint(LintArgs),

    /// Format Sigma rules into the canonical layout, keeping comments
    Fmt(FmtArgs),

    /// List all fields referenced by Sigma rules
    Fields(FieldsArgs),

    /// Draft a detection rule from exemplar events, or from a STIX bundle with stix-draft
    Draft(DraftArgs),

    /// Propose a verified filter from false-positive and true-positive events
    Tune(TuneArgs),

    /// Convert a SIEM query into a draft Sigma rule (reverse conversion)
    Reverse(ReverseArgs),

    /// Report or scaffold the ADS detection-strategy document for rules
    Doc(DocArgs),

    /// Replay embedded rsigma.exemplars against their host rules
    Test(TestArgs),

    /// Replay an event corpus and diff per-rule fires against expectations
    Backtest(BacktestArgs),

    /// Map rules onto MITRE ATT&CK: Navigator layer export + coverage gaps
    Coverage(CoverageArgs),

    /// Fuse backtest + coverage (+ metrics, triage) into keep/tune/retire verdicts
    Scorecard(ScorecardArgs),

    /// Score telemetry visibility: DeTT&CT export + visibility Navigator layer
    Visibility(VisibilityArgs),

    /// Flag rule hygiene and retirement candidates (silence, noise, tags, owner, ADS, fields, status)
    Hygiene(HygieneArgs),

    /// Parse a condition expression and print the AST
    Condition(ConditionArgs),

    /// Read Sigma YAML from stdin and print parsed AST as JSON
    Stdin(StdinArgs),

    /// Extract pipeline-embedded sources: into standalone source files
    MigrateSources(MigrateSourcesArgs),
}

#[derive(Subcommand)]
enum BackendCommands {
    /// Convert Sigma rules to backend-native queries
    Convert(ConvertArgs),

    /// Convert every configured group into query files and manifests
    Build(BackendBuildArgs),

    /// List available conversion targets (backends)
    Targets,

    /// List available output formats for a target
    Formats(ListFormatsArgs),
}

#[derive(Subcommand)]
enum PipelineCommands {
    /// Show how processing pipelines rewrite a rule (before/after AST diff)
    Diff(PipelineDiffArgs),

    /// Resolve dynamic pipeline sources and display their data
    #[cfg(feature = "daemon")]
    Resolve(ResolveArgs),
}

pub fn run() -> std::process::ExitCode {
    // `rsigma --features` has no subcommand, so clap would reject it. Detect
    // that invocation before `get_matches` and print the compile-time list.
    if features::requested(std::env::args().skip(1)) {
        features::print_enabled();
        return std::process::ExitCode::SUCCESS;
    }

    // Parse into `ArgMatches` (not just the typed `Cli`) so commands can ask
    // clap which flags were set explicitly on the command line. That drives
    // the config precedence (CLI flag > env > file > default).
    let matches = Cli::command()
        .long_version(features::long_version())
        .after_help(features::help_footer())
        .get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
    if cli.list_features {
        features::print_enabled();
        return std::process::ExitCode::SUCCESS;
    }
    FOLLOW_EXTERNAL_LINKS.store(cli.follow_external_links, Ordering::Relaxed);

    // Daemon installs its own JSON subscriber unconditionally; only init for
    // other subcommands when the user opts in via --log-format.
    #[cfg(feature = "daemon")]
    let is_daemon = matches!(
        cli.command,
        Commands::Engine {
            cmd: EngineCommands::Daemon(_),
            ..
        }
    );
    #[cfg(not(feature = "daemon"))]
    let is_daemon = false;
    // The --log-format flag wins; otherwise honor global.log_format from a
    // discovered config file (or an explicit --config path) or
    // RSIGMA_GLOBAL__LOG_FORMAT.
    let cfg_override = scan_config_flag();
    // Every outbound TLS client builds its config from the process default.
    // Resolve the client key exchange policy before any command runs.
    let policy_value = cli
        .tls_client_kx_policy
        .clone()
        .or_else(|| config::discovered_tls_client_kx_policy(cfg_override.as_deref()))
        .unwrap_or_else(|| tls_policy::TlsKxPolicy::PreferPq.as_str().to_string());
    let policy = match tls_policy::TlsKxPolicy::parse("--tls-client-kx-policy", &policy_value) {
        Ok(policy) => policy,
        Err(message) => {
            eprintln!("{message}");
            return std::process::ExitCode::from(exit_code::CONFIG_ERROR as u8);
        }
    };
    let _ = install_tls_client_kx_policy(policy);
    let log_format = cli.log_format.or_else(|| {
        config::discovered_log_format(cfg_override.as_deref()).and_then(|s| parse_log_format(&s))
    });
    if !is_daemon && let Some(format) = log_format {
        init_cli_log_subscriber(format);
    }

    // Build the global output context once, after the config layer is loaded
    // but before any command runs. The same precedence model that drives
    // --log-format applies here: flag > env > file > default.
    let (file_format, file_color, env_format, env_color) =
        config::discovered_global_output(cfg_override.as_deref());
    let (cfg_format, cfg_color) =
        output::resolve_global_output_layers(file_format, file_color, env_format, env_color);
    let stdout_is_tty = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let ctx = output::OutputCtx::resolve(
        cli.output_format,
        cfg_format.as_deref(),
        cli.color,
        cfg_color.as_deref(),
        cli.quiet,
        cli.no_stats,
        stdout_is_tty,
    );

    dispatch(cli.command, &matches, ctx);

    std::process::ExitCode::SUCCESS
}

/// Install `policy` as the default for every outbound TLS client.
///
/// rustls keeps one default provider per process, so the first policy
/// installed stays; a different `policy` later returns the installed one.
pub(crate) fn install_tls_client_kx_policy(
    policy: tls_policy::TlsKxPolicy,
) -> Result<(), tls_policy::TlsKxPolicy> {
    static INSTALLED: std::sync::OnceLock<tls_policy::TlsKxPolicy> = std::sync::OnceLock::new();
    let installed = *INSTALLED.get_or_init(|| {
        let _ = policy.provider().install_default();
        policy
    });
    if installed == policy {
        Ok(())
    } else {
        Err(installed)
    }
}

/// Pre-scan argv for an explicit `--config <PATH>` / `--config=<PATH>` /
/// `-c <PATH>` / `-c<PATH>` so early global setting resolution honors the same
/// file the subcommand will load.
fn scan_config_flag() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" || arg == "-c" {
            return args.next().map(PathBuf::from);
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            return Some(PathBuf::from(value));
        }
        if let Some(value) = arg.strip_prefix("-c")
            && !value.is_empty()
        {
            return Some(PathBuf::from(value));
        }
    }
    None
}

/// Parse a `global.log_format` config string into a `LogFormat`.
fn parse_log_format(s: &str) -> Option<LogFormat> {
    match s {
        "json" => Some(LogFormat::Json),
        "text" => Some(LogFormat::Text),
        _ => None,
    }
}

fn dispatch(command: Commands, matches: &ArgMatches, ctx: output::OutputCtx) {
    match command {
        Commands::Engine { cmd } => dispatch_engine(cmd, matches, ctx),
        Commands::Rule { cmd } => dispatch_rule(cmd, matches, ctx),
        Commands::Backend { cmd } => dispatch_backend(cmd, ctx),
        Commands::Pipeline { cmd } => dispatch_pipeline(cmd, ctx),
        Commands::Ruleset { cmd } => commands::ruleset::dispatch(cmd, ctx),
        Commands::Hunt { cmd } => dispatch_hunt(cmd, ctx),
        #[cfg(feature = "mcp")]
        Commands::Mcp { cmd } => dispatch_mcp(cmd, ctx),
        Commands::Config { cmd } => config::commands::dispatch(cmd, ctx),
        Commands::Completions(args) => commands::cmd_completions(args, Cli::command()),
        #[cfg(feature = "taxii-sync")]
        Commands::Taxii { cmd } => dispatch_taxii(cmd, ctx),
    }
}

fn dispatch_engine(cmd: EngineCommands, matches: &ArgMatches, ctx: output::OutputCtx) {
    match cmd {
        EngineCommands::Eval(args) => {
            let em = matches
                .subcommand_matches("engine")
                .and_then(|m| m.subcommand_matches("eval"))
                .expect("engine eval submatches present");
            run_eval(args, em, ctx);
        }
        EngineCommands::Explain(args) => commands::cmd_explain(args, ctx),
        EngineCommands::Classify(args) => commands::cmd_classify(args, ctx),
        EngineCommands::DiscoverSchemas(args) => commands::cmd_discover(args, ctx),
        EngineCommands::Status(args) => commands::cmd_status(args, ctx),
        EngineCommands::Incidents { cmd } => commands::dispatch_incidents(cmd, ctx),
        EngineCommands::Tap(args) => commands::cmd_tap(args, ctx),
        EngineCommands::Tail(args) => commands::cmd_tail(args, ctx),
        #[cfg(feature = "daemon")]
        EngineCommands::Daemon(args) => {
            let dm = matches
                .subcommand_matches("engine")
                .and_then(|m| m.subcommand_matches("daemon"))
                .expect("engine daemon submatches present");
            cmd_daemon(args, dm, ctx);
        }
    }
}

fn dispatch_rule(cmd: RuleCommands, matches: &ArgMatches, ctx: output::OutputCtx) {
    match cmd {
        RuleCommands::Parse(args) => commands::cmd_parse(args, ctx),
        RuleCommands::Lower(args) => commands::cmd_lower(args, ctx),
        RuleCommands::Validate(args) => commands::cmd_validate(args, ctx),
        RuleCommands::Lint(args) => run_lint(args, ctx),
        RuleCommands::Fmt(args) => {
            let code = commands::cmd_fmt(args, ctx);
            process::exit(code);
        }
        RuleCommands::Fields(args) => commands::cmd_fields(args, ctx),
        RuleCommands::Draft(args) => commands::cmd_draft(args, ctx),
        RuleCommands::Tune(args) => commands::cmd_tune(args, ctx),
        RuleCommands::Reverse(args) => commands::cmd_reverse(args, ctx),
        RuleCommands::Doc(args) => {
            let dm = matches
                .subcommand_matches("rule")
                .and_then(|m| m.subcommand_matches("doc"))
                .expect("rule doc submatches present");
            run_doc(args, dm, ctx);
        }
        RuleCommands::Test(args) => {
            let code = commands::cmd_test(args, ctx);
            process::exit(code);
        }
        RuleCommands::Backtest(args) => {
            let bm = matches
                .subcommand_matches("rule")
                .and_then(|m| m.subcommand_matches("backtest"))
                .expect("rule backtest submatches present");
            run_backtest(args, bm, ctx);
        }
        RuleCommands::Coverage(args) => {
            let cm = matches
                .subcommand_matches("rule")
                .and_then(|m| m.subcommand_matches("coverage"))
                .expect("rule coverage submatches present");
            run_coverage(args, cm, ctx);
        }
        RuleCommands::Scorecard(args) => {
            let sm = matches
                .subcommand_matches("rule")
                .and_then(|m| m.subcommand_matches("scorecard"))
                .expect("rule scorecard submatches present");
            run_scorecard(args, sm, ctx);
        }
        RuleCommands::Visibility(args) => {
            let vm = matches
                .subcommand_matches("rule")
                .and_then(|m| m.subcommand_matches("visibility"))
                .expect("rule visibility submatches present");
            run_visibility(args, vm, ctx);
        }
        RuleCommands::Hygiene(args) => {
            let hm = matches
                .subcommand_matches("rule")
                .and_then(|m| m.subcommand_matches("hygiene"))
                .expect("rule hygiene submatches present");
            run_hygiene(args, hm, ctx);
        }
        RuleCommands::Condition(args) => commands::cmd_condition(args, ctx),
        RuleCommands::Stdin(args) => commands::cmd_stdin(args, ctx),
        RuleCommands::MigrateSources(args) => commands::cmd_migrate_sources(args, ctx),
    }
}

fn dispatch_backend(cmd: BackendCommands, ctx: output::OutputCtx) {
    match cmd {
        BackendCommands::Convert(args) => commands::cmd_convert(args, ctx),
        BackendCommands::Build(args) => commands::cmd_build(args, ctx),
        BackendCommands::Targets => commands::cmd_list_targets(ctx),
        BackendCommands::Formats(ListFormatsArgs { target }) => {
            commands::cmd_list_formats(target, ctx)
        }
    }
}

fn dispatch_pipeline(cmd: PipelineCommands, ctx: output::OutputCtx) {
    match cmd {
        PipelineCommands::Diff(args) => commands::cmd_pipeline_diff(args, ctx),
        #[cfg(feature = "daemon")]
        PipelineCommands::Resolve(args) => commands::cmd_resolve(args, ctx),
    }
}

/// Entry point for `engine eval`. Applies config (CLI flag > env > file >
/// default) before reading `fail_on_detection`, then centralizes the
/// exit-code handling.
fn run_eval(mut args: EvalArgs, matches: &ArgMatches, ctx: output::OutputCtx) {
    commands::apply_eval_config(&mut args, matches);
    let fail_on_detection = args.fail_on_detection;
    let had_matches = commands::cmd_eval(args, ctx);
    if fail_on_detection && had_matches {
        process::exit(exit_code::FINDINGS);
    }
}

/// Entry point for `rule backtest`. Applies config (CLI flag > env > file >
/// default) before running, then exits with the report's house exit code
/// (0 pass, 1 findings, 2 rule error, 3 config error).
fn run_backtest(mut args: BacktestArgs, matches: &ArgMatches, ctx: output::OutputCtx) {
    commands::apply_backtest_config(&mut args, matches);
    let code = commands::cmd_backtest(args, ctx);
    process::exit(code);
}

/// Entry point for `rule coverage`. Applies config (CLI flag > env > file >
/// default) before running, then exits with the report's house exit code
/// (0 success, 1 gaps under --fail-on-gaps, 2 rule error, 3 config error).
fn run_coverage(mut args: CoverageArgs, matches: &ArgMatches, ctx: output::OutputCtx) {
    commands::apply_coverage_config(&mut args, matches);
    let code = commands::cmd_coverage(args, ctx);
    process::exit(code);
}

/// Entry point for `rule scorecard`. Applies config (CLI flag > env > file >
/// default) before running, then exits with the report's house exit code
/// (0 success or under --fail-on, 1 verdicts hit --fail-on, 2 input unreadable,
/// 3 bad flags or a malformed/version-mismatched report).
fn run_scorecard(mut args: ScorecardArgs, matches: &ArgMatches, ctx: output::OutputCtx) {
    commands::apply_scorecard_config(&mut args, matches);
    let code = commands::cmd_scorecard(args, ctx);
    process::exit(code);
}

/// Entry point for `rule doc`. Applies the `doc` config section (CLI flag >
/// env > file > default) before running, then exits with the house exit code
/// (0 success or plain render, 1 when --fail-on-missing finds rules below the
/// ADS bar, 2 unreadable rule, 3 bad flags).
fn run_doc(mut args: DocArgs, matches: &ArgMatches, ctx: output::OutputCtx) {
    commands::apply_doc_config(&mut args, matches);
    let code = commands::cmd_doc(args, ctx);
    process::exit(code);
}

/// Entry point for `rule visibility`. Applies config (CLI flag > env > file >
/// default) before running, then exits with the report's house exit code
/// (0 success, 1 blind spots under --fail-on-blind-spots, 2 rule error, 3
/// config error).
fn run_visibility(mut args: VisibilityArgs, matches: &ArgMatches, ctx: output::OutputCtx) {
    commands::apply_visibility_config(&mut args, matches);
    let code = commands::cmd_visibility(args, ctx);
    process::exit(code);
}

/// Entry point for `rule hygiene`. Applies the `hygiene` config section (CLI
/// flag > env > file > default) before running, then exits with the house exit
/// code (0 success or report-only, 1 when a --fail-on condition matches, 2 on
/// rule load failure, 3 on bad flags or an unreadable metrics/fields input).
fn run_hygiene(mut args: HygieneArgs, matches: &ArgMatches, ctx: output::OutputCtx) {
    commands::apply_hygiene_config(&mut args, matches);
    let code = commands::cmd_hygiene(args, ctx);
    process::exit(code);
}

/// Entry point for `rule lint`. Centralizes the `--fail-level` exit-code
/// handling.
fn run_lint(args: LintArgs, ctx: output::OutputCtx) {
    let fail_level = args.fail_level.clone();
    let LintCounts {
        errors,
        warnings,
        infos,
    } = commands::cmd_lint(args, ctx);
    let should_fail = match fail_level.as_str() {
        "info" => errors > 0 || warnings > 0 || infos > 0,
        "warning" => errors > 0 || warnings > 0,
        _ => errors > 0,
    };
    if should_fail {
        process::exit(exit_code::FINDINGS);
    }
}

/// Initialize a stderr tracing subscriber for non-daemon subcommands.
///
/// Verbosity follows `RUST_LOG` and defaults to `info`. Errors during global
/// subscriber registration are ignored so the CLI keeps working even if the
/// flag is passed twice or another consumer of the process already installed
/// a subscriber.
fn init_cli_log_subscriber(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .log_internal_errors(false);
    match format {
        LogFormat::Json => {
            let _ = builder.json().try_init();
        }
        LogFormat::Text => {
            let _ = builder.try_init();
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers (used across commands)
// ---------------------------------------------------------------------------

/// Set from `--follow-external-links` before any command runs.
static FOLLOW_EXTERNAL_LINKS: AtomicBool = AtomicBool::new(false);

/// Whether `--follow-external-links` was passed.
pub(crate) fn follow_external_links() -> bool {
    FOLLOW_EXTERNAL_LINKS.load(Ordering::Relaxed)
}

/// Walk options for rule and corpus directories, honoring
/// `--follow-external-links`.
pub(crate) fn walk_options() -> WalkOptions<'static> {
    WalkOptions::new().follow_external_links(follow_external_links())
}

/// Ruleset resolution options, honoring `--follow-external-links`.
pub(crate) fn resolve_options() -> rsigma_parser::ruleset::ResolveOptions {
    rsigma_parser::ruleset::ResolveOptions {
        follow_external_links: follow_external_links(),
        reader: rsigma_ir::document::RULE_FILE_READER,
        ..Default::default()
    }
}

pub(crate) fn load_pipelines(paths: &[PathBuf]) -> Vec<Pipeline> {
    try_load_pipelines(paths).unwrap_or_else(|message| {
        eprintln!("{message}");
        process::exit(exit_code::CONFIG_ERROR);
    })
}

/// Load pipelines like [`load_pipelines`], returning the first load error
/// instead of exiting.
pub(crate) fn try_load_pipelines(paths: &[PathBuf]) -> Result<Vec<Pipeline>, String> {
    let mut pipelines = Vec::new();
    for path in paths {
        let name = path.to_str().unwrap_or("");
        if let Some(result) = resolve_builtin_pipeline(name) {
            let p = result.map_err(|e| format!("Error parsing builtin pipeline '{name}': {e}"))?;
            eprintln!(
                "Loaded builtin pipeline: {} (priority {})",
                p.name, p.priority
            );
            pipelines.push(p);
        } else {
            let p = parse_pipeline_file(path)
                .map_err(|e| format!("Error loading pipeline {}: {e}", path.display()))?;
            eprintln!("Loaded pipeline: {} (priority {})", p.name, p.priority);
            if p.is_dynamic() {
                let source_ids: Vec<&str> = p
                    .dynamic_references()
                    .iter()
                    .map(|r| r.source_id.as_str())
                    .collect::<std::collections::BTreeSet<&str>>()
                    .into_iter()
                    .collect();
                eprintln!("  dynamic source ref(s): {}", source_ids.join(", "));
            }
            pipelines.push(p);
        }
    }
    pipelines.sort_by_key(|p| p.priority);
    Ok(pipelines)
}

pub(crate) fn load_collection(path: &std::path::Path) -> SigmaCollection {
    let collection = if path.is_dir() {
        match rsigma_ir::document::parse_rules_directory(path, &walk_options()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error loading rules from {}: {e}", path.display());
                process::exit(exit_code::RULE_ERROR);
            }
        }
    } else {
        match rsigma_ir::document::parse_rules_file(path).map_err(|e| e.into_parser_error()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error loading rule {}: {e}", path.display());
                process::exit(exit_code::RULE_ERROR);
            }
        }
    };

    report_load_diagnostics(&collection);
    refuse_failed_rule_load(&collection, false, None);

    collection
}

/// Exit with `RULE_ERROR` when every rule of a loaded collection failed to
/// parse, or, with `strict`, when any rule did. A collection with no rules
/// and no parse errors is left to the caller. `scope` names the ruleset the
/// collection came from, if any.
pub(crate) fn refuse_failed_rule_load(
    collection: &SigmaCollection,
    strict: bool,
    scope: Option<&str>,
) {
    let errors = collection.error_count();
    if errors == 0 {
        return;
    }
    let scope = scope
        .map(|name| format!("ruleset '{name}': "))
        .unwrap_or_default();
    if strict {
        eprintln!("error: {scope}{errors} rule parse error(s) with strict rule loading enabled");
        process::exit(exit_code::RULE_ERROR);
    }
    if collection.rules.is_empty() && collection.correlations.is_empty() {
        eprintln!(
            "error: {scope}no rules loaded: every rule failed to parse ({errors} parse error(s))"
        );
        process::exit(exit_code::RULE_ERROR);
    }
}

/// Load and merge a Sigma collection from one or more file/directory paths.
///
/// Directories are parsed recursively; each path's rules, correlations,
/// filters, and per-rule parse errors are concatenated. Exits with
/// `RULE_ERROR` if any path is missing or unreadable, or if no rules were
/// found across all paths. Accumulated per-rule parse errors are reported as a
/// stderr warning (matching [`load_collection`]) rather than aborting, so a
/// single malformed rule in a large directory does not silently vanish. Shared
/// by `backend convert` and `rule coverage`.
pub(crate) fn load_collection_multi(paths: &[PathBuf]) -> SigmaCollection {
    let mut collection = SigmaCollection::new();
    for path in paths {
        if path.is_dir() {
            match rsigma_ir::document::parse_rules_directory(path, &walk_options()) {
                Ok(dir_collection) => {
                    collection.rules.extend(dir_collection.rules);
                    collection.correlations.extend(dir_collection.correlations);
                    collection.filters.extend(dir_collection.filters);
                    collection.diagnostics.extend(dir_collection.diagnostics);
                }
                Err(e) => {
                    eprintln!("Error parsing directory {}: {e}", path.display());
                    process::exit(exit_code::RULE_ERROR);
                }
            }
        } else if path.is_file() {
            match rsigma_ir::document::parse_rules_file(path).map_err(|e| e.into_parser_error()) {
                Ok(file_collection) => {
                    collection.rules.extend(file_collection.rules);
                    collection.correlations.extend(file_collection.correlations);
                    collection.filters.extend(file_collection.filters);
                    collection.diagnostics.extend(file_collection.diagnostics);
                }
                Err(e) => {
                    eprintln!("Error parsing {}: {e}", path.display());
                    process::exit(exit_code::RULE_ERROR);
                }
            }
        } else {
            eprintln!("Path not found: {}", path.display());
            process::exit(exit_code::RULE_ERROR);
        }
    }
    report_load_diagnostics(&collection);
    refuse_failed_rule_load(&collection, false, None);
    if collection.rules.is_empty() && collection.correlations.is_empty() {
        eprintln!("No rules found in specified path(s)");
        process::exit(exit_code::RULE_ERROR);
    }
    collection
}

/// Print the per-rule parse error and warning counts of a loaded collection
/// to stderr. Loading continues with the documents that parsed.
pub(crate) fn report_load_diagnostics(collection: &SigmaCollection) {
    const SHOWN_ERRORS: usize = 3;
    let errors = collection.error_count();
    if errors > 0 {
        eprintln!("Warning: {errors} parse errors while loading rules");
        for error in collection.errors().take(SHOWN_ERRORS) {
            match &error.path {
                Some(path) if !error.message.starts_with(&*path.to_string_lossy()) => {
                    eprintln!("  - {}: {error}", path.display());
                }
                _ => eprintln!("  - {error}"),
            }
        }
        if errors > SHOWN_ERRORS {
            eprintln!("  - ... and {} more", errors - SHOWN_ERRORS);
        }
    }
    let warnings = collection.warning_count();
    if warnings > 0 {
        eprintln!("Warning: {warnings} parse warnings while loading rules");
    }
    for skipped in collection
        .diagnostics
        .iter()
        .filter(|d| d.kind == rsigma_parser::DiagnosticKind::SkippedPath)
    {
        eprintln!("Warning: {skipped}");
    }
}

pub(crate) fn print_warnings(diagnostics: &[CollectionDiagnostic]) {
    if !diagnostics.is_empty() {
        eprintln!("Warnings:");
        for diagnostic in diagnostics {
            eprintln!("  - {diagnostic}");
        }
    }
}

// ---------------------------------------------------------------------------
// Event filtering (jq / JSONPath)
// ---------------------------------------------------------------------------

/// Compiled jq filter parameterised over the JSON value type used by jaq.
type CompiledJqFilter = jaq_core::Filter<data::JustLut<Val>>;

/// Pre-compiled event filter -- either a jq filter or a JSONPath query.
pub(crate) enum EventFilter {
    /// No filter -- pass through the entire event.
    None,
    /// A compiled jq filter.
    Jq(CompiledJqFilter),
    /// A compiled JSONPath query.
    JsonPath(JsonPath),
}

/// Compile a jq event filter. The `env` builtin is left out, so a filter from
/// a project config file cannot copy the process environment into events, and
/// so are `halt` and `halt_error`, which would end the process (a running
/// daemon included) on the first event that reaches them.
fn compile_jq_filter(jq_expr: &str) -> Result<CompiledJqFilter, String> {
    let program = File {
        code: jq_expr,
        path: (),
    };
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs())
        .filter(|def| def.name != "halt" && def.name != "halt_error");
    let funs = jaq_core::funs()
        .chain(jaq_std::funs().filter(|fun| fun.0 != "env" && fun.0 != "halt"))
        .chain(jaq_json::funs());
    let arena = Arena::default();
    let modules = Loader::new(defs)
        .load(&arena, program)
        .map_err(|e| format!("Invalid jq filter '{jq_expr}': {} module error(s)", e.len()))?;
    Compiler::default()
        .with_funs(funs)
        .compile(modules)
        .map_err(|e| format!("jq compilation errors ({} error(s))", e.len()))
}

/// Build an `EventFilter` from CLI arguments. Exits on parse errors.
pub(crate) fn build_event_filter(jq: Option<String>, jsonpath: Option<String>) -> EventFilter {
    try_build_event_filter(jq, jsonpath).unwrap_or_else(|message| {
        eprintln!("{message}");
        process::exit(exit_code::CONFIG_ERROR);
    })
}

/// [`build_event_filter`] that returns the error text instead of exiting.
pub(crate) fn try_build_event_filter(
    jq: Option<String>,
    jsonpath: Option<String>,
) -> Result<EventFilter, String> {
    if let Some(jq_expr) = jq {
        eprintln!("Event filter: jq '{jq_expr}'");
        compile_jq_filter(&jq_expr).map(EventFilter::Jq)
    } else if let Some(jp_expr) = jsonpath {
        eprintln!("Event filter: jsonpath '{jp_expr}'");
        JsonPath::parse(&jp_expr)
            .map(EventFilter::JsonPath)
            .map_err(|e| format!("Invalid JSONPath: {e}"))
    } else {
        Ok(EventFilter::None)
    }
}

/// Build a `CorrelationConfig` from CLI arguments. Exits on parse errors.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_correlation_config(
    suppress: Option<String>,
    action: Option<String>,
    emit_detections: bool,
    correlation_event_mode: String,
    max_correlation_events: usize,
    max_state_entries: usize,
    max_absence_entries: usize,
    max_group_entries: Option<usize>,
    max_future_skew: &str,
    extra_timestamp_fields: Vec<String>,
    timestamp_fallback: &str,
    absence_max_lag: &str,
    absence_retract: Option<&str>,
    reorder_window: &str,
    max_reorder_events: usize,
) -> CorrelationConfig {
    try_build_correlation_config(
        suppress,
        action,
        emit_detections,
        correlation_event_mode,
        max_correlation_events,
        max_state_entries,
        max_absence_entries,
        max_group_entries,
        max_future_skew,
        extra_timestamp_fields,
        timestamp_fallback,
        absence_max_lag,
        absence_retract,
        reorder_window,
        max_reorder_events,
    )
    .unwrap_or_else(|message| {
        eprintln!("{message}");
        process::exit(exit_code::CONFIG_ERROR);
    })
}

/// [`build_correlation_config`] that returns the error text instead of
/// exiting.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_build_correlation_config(
    suppress: Option<String>,
    action: Option<String>,
    emit_detections: bool,
    correlation_event_mode: String,
    max_correlation_events: usize,
    max_state_entries: usize,
    max_absence_entries: usize,
    max_group_entries: Option<usize>,
    max_future_skew: &str,
    extra_timestamp_fields: Vec<String>,
    timestamp_fallback: &str,
    absence_max_lag: &str,
    absence_retract: Option<&str>,
    reorder_window: &str,
    max_reorder_events: usize,
) -> Result<CorrelationConfig, String> {
    let suppress_secs = suppress
        .map(|s| match rsigma_parser::Timespan::parse(&s) {
            Ok(ts) => Ok(ts.seconds),
            Err(e) => Err(format!("Invalid suppress duration '{s}': {e}")),
        })
        .transpose()?;

    let max_future_skew = match rsigma_parser::Timespan::parse(max_future_skew) {
        Ok(ts) => ts.seconds,
        Err(e) => {
            return Err(format!(
                "Invalid max-future-skew duration '{max_future_skew}': {e}"
            ));
        }
    };

    let parse_duration = |flag: &str, value: &str| match rsigma_parser::Timespan::parse(value) {
        Ok(ts) => Ok(ts.seconds),
        Err(e) => Err(format!("Invalid {flag} duration '{value}': {e}")),
    };
    let absence_max_lag_secs = parse_duration("--absence-max-lag", absence_max_lag)?;
    let absence_retract_secs = absence_retract
        .map(|value| parse_duration("--absence-retract", value))
        .transpose()?;
    let reorder_window_secs = parse_duration("--reorder-window", reorder_window)?;

    let action_on_match = action
        .map(|s| s.parse::<CorrelationAction>())
        .transpose()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();

    let event_mode = correlation_event_mode
        .parse::<CorrelationEventMode>()
        .map_err(|e| e.to_string())?;

    let ts_fallback = match timestamp_fallback {
        "skip" => rsigma_eval::TimestampFallback::Skip,
        _ => rsigma_eval::TimestampFallback::WallClock,
    };

    // The default absence cap follows a lower state cap; only a value the
    // operator chose can exceed it, and that is refused below.
    let max_absence_entries = if max_absence_entries == config::defaults::MAX_ABSENCE_ENTRIES {
        max_absence_entries.min(max_state_entries)
    } else {
        max_absence_entries
    };

    let mut config = CorrelationConfig {
        suppress: suppress_secs,
        action_on_match,
        emit_detections,
        correlation_event_mode: event_mode,
        max_correlation_events,
        max_state_entries,
        max_absence_entries,
        max_group_entries,
        max_future_skew,
        timestamp_fallback: ts_fallback,
        absence_max_lag: absence_max_lag_secs,
        absence_retract: absence_retract_secs,
        reorder_window: reorder_window_secs,
        max_reorder_events,
        ..Default::default()
    };

    if !extra_timestamp_fields.is_empty() {
        let mut fields = extra_timestamp_fields;
        fields.extend(config.timestamp_fields);
        config.timestamp_fields = fields;
    }

    config.validate().map_err(|e| e.to_string())?;

    Ok(config)
}

/// Apply the event filter, returning one or more extracted JSON values.
///
/// - `EventFilter::None`: returns the input as-is (single element).
/// - `EventFilter::Jq`: runs the jq filter, which may yield multiple values
///   (e.g., `.records[]`).
/// - `EventFilter::JsonPath`: queries the input, returning all matched nodes.
pub(crate) fn apply_event_filter(
    value: serde_json::Value,
    filter: &EventFilter,
) -> Vec<serde_json::Value> {
    if matches!(filter, EventFilter::None) {
        return vec![value];
    }
    let mut values = Vec::new();
    visit_event_filter(value, filter, |result| match result {
        Ok(payload) => values.push(payload),
        Err(message) => eprintln!("{message}"),
    });
    values
}

/// Yield expanded payloads individually so a single record cannot fill an
/// unbounded vector of owned events before the stream loop gets control.
fn visit_event_filter(
    value: serde_json::Value,
    filter: &EventFilter,
    mut visit: impl FnMut(Result<serde_json::Value, String>),
) {
    match filter {
        EventFilter::None => visit(Ok(value)),

        EventFilter::Jq(f) => {
            let input = json_to_val(value);
            let ctx = Ctx::<data::JustLut<Val>>::new(&f.lut, Vars::new([]));
            for result in f.id.run((ctx, input)) {
                match result {
                    Ok(val) => {
                        if let Some(payload) = val_to_json(&val) {
                            visit(Ok(payload));
                        }
                    }
                    Err(exn) => visit(Err(match exn.get_err() {
                        Ok(e) => format!("jq runtime error: {e}"),
                        Err(_) => "jq runtime error: the filter stopped".to_owned(),
                    })),
                }
            }
        }

        EventFilter::JsonPath(path) => {
            for node in path.query(&value).all() {
                visit(Ok(node.clone()));
            }
        }
    }
}

/// Convert a `serde_json::Value` to a jaq `Val`.
fn json_to_val(v: serde_json::Value) -> Val {
    use jaq_core::ValT;

    match v {
        serde_json::Value::Null => Val::Null,
        serde_json::Value::Bool(b) => Val::Bool(b),
        serde_json::Value::Number(n) => Val::from_num(&n.to_string()).unwrap_or(Val::Null),
        serde_json::Value::String(s) => Val::from(s),
        serde_json::Value::Array(arr) => arr.into_iter().map(json_to_val).collect(),
        serde_json::Value::Object(obj) => Val::obj(
            obj.into_iter()
                .map(|(k, v)| (Val::from(k), json_to_val(v)))
                .collect(),
        ),
    }
}

/// Drift guard: clap's compiled daemon defaults must equal the single-source
/// constants in `config::defaults`, since the resolver treats clap's
/// `DefaultValue` as the lowest layer.
#[cfg(all(test, feature = "daemon"))]
mod config_default_drift {
    use super::*;
    use crate::config::defaults;

    fn daemon_default(id: &str) -> Option<String> {
        let cmd = Cli::command();
        let engine = cmd.find_subcommand("engine")?;
        let daemon = engine.find_subcommand("daemon")?;
        daemon
            .get_arguments()
            .find(|a| a.get_id() == id)?
            .get_default_values()
            .first()
            .map(|s| s.to_string_lossy().into_owned())
    }

    fn backtest_default(id: &str) -> Option<String> {
        let cmd = Cli::command();
        let rule = cmd.find_subcommand("rule")?;
        let backtest = rule.find_subcommand("backtest")?;
        backtest
            .get_arguments()
            .find(|a| a.get_id() == id)?
            .get_default_values()
            .first()
            .map(|s| s.to_string_lossy().into_owned())
    }

    fn scorecard_default(id: &str) -> Option<String> {
        let cmd = Cli::command();
        let rule = cmd.find_subcommand("rule")?;
        let scorecard = rule.find_subcommand("scorecard")?;
        scorecard
            .get_arguments()
            .find(|a| a.get_id() == id)?
            .get_default_values()
            .first()
            .map(|s| s.to_string_lossy().into_owned())
    }

    /// The `rule backtest` input-handling flags share the single-source config
    /// defaults, just like the daemon flags.
    #[test]
    fn clap_backtest_defaults_match_config_defaults() {
        assert_eq!(
            backtest_default("input_format").as_deref(),
            Some(defaults::INPUT_FORMAT)
        );
        assert_eq!(
            backtest_default("syslog_tz").as_deref(),
            Some(defaults::SYSLOG_TZ)
        );
        assert_eq!(
            backtest_default("syslog_strip_bom"),
            Some(defaults::SYSLOG_STRIP_BOM.to_string())
        );
    }

    /// The `rule scorecard` verdict-threshold flags share the single-source
    /// config defaults, just like the daemon and backtest flags.
    #[test]
    fn clap_scorecard_defaults_match_config_defaults() {
        assert_eq!(
            scorecard_default("min_precision"),
            Some(defaults::SCORECARD_MIN_PRECISION.to_string())
        );
        assert_eq!(
            scorecard_default("tune_max_precision"),
            Some(defaults::SCORECARD_TUNE_MAX_PRECISION.to_string())
        );
        assert_eq!(
            scorecard_default("retire_max_precision"),
            Some(defaults::SCORECARD_RETIRE_MAX_PRECISION.to_string())
        );
        assert_eq!(
            scorecard_default("min_volume"),
            Some(defaults::SCORECARD_MIN_VOLUME.to_string())
        );
        assert_eq!(
            scorecard_default("stale_window"),
            Some(defaults::SCORECARD_STALE_WINDOW_DAYS.to_string())
        );
        assert_eq!(
            scorecard_default("max_fp_ratio"),
            Some(defaults::SCORECARD_MAX_FP_RATIO.to_string())
        );
        assert_eq!(
            scorecard_default("fail_on").as_deref(),
            Some(defaults::SCORECARD_FAIL_ON)
        );
    }

    #[test]
    fn clap_daemon_defaults_match_config_defaults() {
        assert_eq!(
            daemon_default("api_addr").as_deref(),
            Some(defaults::API_ADDR)
        );
        assert_eq!(
            daemon_default("stdin_mode").as_deref(),
            Some(defaults::STDIN_MODE)
        );
        assert_eq!(
            daemon_default("input_format").as_deref(),
            Some(defaults::INPUT_FORMAT)
        );
        assert_eq!(
            daemon_default("syslog_tz").as_deref(),
            Some(defaults::SYSLOG_TZ)
        );
        assert_eq!(
            daemon_default("syslog_strip_bom"),
            Some(defaults::SYSLOG_STRIP_BOM.to_string())
        );
        assert_eq!(
            daemon_default("correlation_event_mode").as_deref(),
            Some(defaults::CORRELATION_EVENT_MODE)
        );
        assert_eq!(
            daemon_default("timestamp_fallback").as_deref(),
            Some(defaults::TIMESTAMP_FALLBACK)
        );
        assert_eq!(
            daemon_default("max_future_skew").as_deref(),
            Some(defaults::MAX_FUTURE_SKEW)
        );
        assert_eq!(
            daemon_default("buffer_size"),
            Some(defaults::BUFFER_SIZE.to_string())
        );
        assert_eq!(
            daemon_default("batch_size"),
            Some(defaults::BATCH_SIZE.to_string())
        );
        assert_eq!(
            daemon_default("drain_timeout"),
            Some(defaults::DRAIN_TIMEOUT.to_string())
        );
        assert_eq!(
            daemon_default("retry_max"),
            Some(defaults::SINK_RETRY_MAX.to_string())
        );
        assert_eq!(
            daemon_default("backoff_base_ms"),
            Some(defaults::SINK_BACKOFF_BASE_MS.to_string())
        );
        assert_eq!(
            daemon_default("backoff_max_ms"),
            Some(defaults::SINK_BACKOFF_MAX_MS.to_string())
        );
        assert_eq!(
            daemon_default("batch_max"),
            Some(defaults::SINK_BATCH_MAX.to_string())
        );
        assert_eq!(
            daemon_default("batch_flush_ms"),
            Some(defaults::SINK_BATCH_FLUSH_MS.to_string())
        );
        assert_eq!(
            daemon_default("max_correlation_events"),
            Some(defaults::MAX_CORRELATION_EVENTS.to_string())
        );
        assert_eq!(
            daemon_default("max_state_entries"),
            Some(defaults::MAX_STATE_ENTRIES.to_string())
        );
        assert_eq!(
            daemon_default("max_absence_entries"),
            Some(defaults::MAX_ABSENCE_ENTRIES.to_string())
        );
        assert_eq!(
            daemon_default("state_save_interval"),
            Some(defaults::STATE_SAVE_INTERVAL.to_string())
        );
        assert_eq!(
            daemon_default("observe_fields_max_keys"),
            Some(defaults::OBSERVE_FIELDS_MAX_KEYS.to_string())
        );
    }

    /// The CLI default must match the engine's own `CorrelationConfig`
    /// default; the two are defined in different crates.
    #[test]
    fn max_state_entries_matches_engine_default() {
        assert_eq!(
            defaults::MAX_STATE_ENTRIES,
            CorrelationConfig::default().max_state_entries
        );
    }

    fn caps(max_state_entries: usize, max_absence_entries: usize) -> CorrelationConfig {
        build_correlation_config(
            None,
            None,
            false,
            "none".to_string(),
            10,
            max_state_entries,
            max_absence_entries,
            None,
            "5m",
            Vec::new(),
            "wallclock",
            "0s",
            None,
            "0s",
            100_000,
        )
    }

    #[test]
    fn the_default_absence_cap_follows_a_lower_state_cap() {
        let config = caps(1_000, defaults::MAX_ABSENCE_ENTRIES);
        assert_eq!(config.max_absence_entries, 1_000);
        let config = caps(1_000, 500);
        assert_eq!(config.max_absence_entries, 500);
        let config = caps(defaults::MAX_STATE_ENTRIES, defaults::MAX_ABSENCE_ENTRIES);
        assert_eq!(config.max_absence_entries, defaults::MAX_ABSENCE_ENTRIES);
    }

    #[test]
    fn max_absence_entries_matches_engine_default() {
        assert_eq!(
            defaults::MAX_ABSENCE_ENTRIES,
            CorrelationConfig::default().max_absence_entries
        );
    }

    #[test]
    fn max_future_skew_matches_engine_default() {
        assert_eq!(
            rsigma_parser::Timespan::parse(defaults::MAX_FUTURE_SKEW)
                .unwrap()
                .seconds,
            CorrelationConfig::default().max_future_skew
        );
    }
}

/// Convert a jaq `Val` to a `serde_json::Value`.
///
/// Returns `None` only if the value cannot be represented as JSON at all
/// (currently never; non-finite floats and non-string object keys fall back
/// to their string representation).
fn val_to_json(val: &Val) -> Option<serde_json::Value> {
    use jaq_std::ValT;

    Some(match val {
        Val::Null => serde_json::Value::Null,
        Val::Bool(b) => serde_json::Value::Bool(*b),
        Val::Num(_) => {
            if let Some(i) = val.as_isize() {
                serde_json::Value::Number((i as i64).into())
            } else if let Some(f) = val.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(serde_json::Value::Number)
                    .unwrap_or_else(|| serde_json::Value::String(val.to_string()))
            } else {
                serde_json::Value::String(val.to_string())
            }
        }
        Val::BStr(b) | Val::TStr(b) => {
            serde_json::Value::String(String::from_utf8_lossy(b).into_owned())
        }
        Val::Arr(arr) => {
            let items: Vec<serde_json::Value> = arr.iter().filter_map(val_to_json).collect();
            serde_json::Value::Array(items)
        }
        Val::Obj(obj) => {
            let mut map = serde_json::Map::new();
            for (k, v) in obj.iter() {
                let key = match k {
                    Val::BStr(b) | Val::TStr(b) => String::from_utf8_lossy(b).into_owned(),
                    _ => k.to_string(),
                };
                if let Some(jv) = val_to_json(v) {
                    map.insert(key, jv);
                }
            }
            serde_json::Value::Object(map)
        }
    })
}
