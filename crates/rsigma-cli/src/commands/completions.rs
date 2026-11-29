use std::io::{self, Write};
use std::process;

use clap::{Args, Command};
use clap_complete::Shell;

use crate::exit_code;

/// Arguments for `rsigma completions`.
#[derive(Args, Debug)]
pub(crate) struct CompletionsArgs {
    /// Shell to generate the completion script for. Defaults to the shell
    /// named by the `SHELL` environment variable.
    #[arg(value_enum)]
    pub shell: Option<Shell>,
}

/// Print a completion script for `shell` (or the shell detected from `SHELL`)
/// to stdout.
pub(crate) fn cmd_completions(args: CompletionsArgs, mut cmd: Command) {
    let Some(shell) = args.shell.or_else(Shell::from_env) else {
        eprintln!(
            "completions failed: could not detect the shell from the SHELL environment variable"
        );
        eprintln!("pass one of: bash, elvish, fish, powershell, zsh");
        process::exit(exit_code::CONFIG_ERROR);
    };
    let name = cmd.get_name().to_string();
    // `generate` panics on a write error, so render into memory and treat a
    // closed pipe (`rsigma completions bash | head`) as a normal exit.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut cmd, name, &mut script);
    let mut stdout = io::stdout().lock();
    if let Err(e) = stdout.write_all(&script).and_then(|()| stdout.flush())
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("completions failed: {e}");
        process::exit(exit_code::CONFIG_ERROR);
    }
}
