use std::path::PathBuf;
use std::process;

use clap::Args;

use rsigma_ir::encode_document_json;

use crate::output::{OutputCtx, OutputFormat};

/// Arguments for `rsigma rule lower`.
#[derive(Args, Debug)]
pub(crate) struct LowerArgs {
    /// Path(s) to Sigma rule file(s) or directory
    #[arg(required_unless_present = "ruleset", conflicts_with = "ruleset")]
    pub paths: Vec<PathBuf>,

    /// Named ruleset from the configuration to lower instead of rule paths.
    #[arg(long, value_name = "NAME")]
    pub ruleset: Option<String>,

    /// Path to an rsigma config file. Overrides config-file discovery.
    #[arg(long = "config", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Processing pipeline(s) to apply (repeatable). Accepts builtin names (ecs_windows, sysmon) or YAML file paths.
    #[arg(short = 'p', long = "pipeline")]
    pub pipeline: Vec<PathBuf>,

    /// Skip unsupported rules instead of failing
    #[arg(long)]
    pub skip_unsupported: bool,
}

pub(crate) fn cmd_lower(args: LowerArgs, ctx: OutputCtx) {
    let input = crate::ruleset::RuleInput {
        rules: &args.paths,
        ruleset: args.ruleset.as_deref(),
        config: args.config.as_deref(),
    };
    let collection = input.collection_keeping_errors(&ctx);
    let pipelines = crate::load_pipelines(&input.pipelines(&args.pipeline));
    let producer = format!("rsigma {}", env!("CARGO_PKG_VERSION"));
    let parse_errors: Vec<String> = collection
        .errors()
        .map(crate::ruleset::diagnostic_label)
        .collect();

    let lowered =
        rsigma_eval::lower_document(&collection, &pipelines, producer, args.skip_unsupported);
    let output = match lowered {
        Ok(output) if parse_errors.is_empty() || args.skip_unsupported => output,
        result => {
            for error in &parse_errors {
                eprintln!("error: {error}");
            }
            for failure in result.err().unwrap_or_default() {
                eprintln!("error: rule '{}': {}", failure.title, failure.message);
            }
            process::exit(crate::exit_code::RULE_ERROR);
        }
    };

    for error in &parse_errors {
        eprintln!("warning: skipping {error}");
    }
    for failure in &output.skipped {
        let kind = match failure.kind {
            rsigma_eval::LowerFailureKind::Rule => "rule",
            rsigma_eval::LowerFailureKind::Correlation => "correlation",
        };
        eprintln!(
            "warning: skipping {} '{}': {}",
            kind, failure.title, failure.message
        );
    }

    let pretty = match ctx.format {
        OutputFormat::Ndjson => false,
        OutputFormat::Json => ctx.pretty_json(),
        OutputFormat::Table | OutputFormat::Csv | OutputFormat::Tsv => {
            ctx.warn_unsupported("rule lower", "json");
            true
        }
    };
    match encode_document_json(&output.document, pretty) {
        Ok(text) => println!("{text}"),
        Err(error) => {
            eprintln!("error: {error}");
            process::exit(crate::exit_code::RULE_ERROR);
        }
    }
}
