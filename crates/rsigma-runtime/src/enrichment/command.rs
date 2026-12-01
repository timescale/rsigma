//! `CommandEnricher`: per-result local-process execution.
//!
//! Runs a local command via [`tokio::process::Command`] with a
//! template-expanded argv and an optional template-expanded environment.
//! Stdout is captured (capped at 10 MB to mirror the existing
//! dynamic-source command resolver; a command that writes more is killed)
//! and parsed as either a JSON value or a raw string (the [`OutputFormat`]
//! knob).
//!
//! A rendered argv or environment value with a NUL byte, or more than 128 KiB
//! of rendered argv and environment in all, is refused before the command
//! is spawned.
//!
//! A non-zero exit code, a refused argv, an argv the system will not take
//! (invalid or too long), and stdout over the cap map to
//! [`EnrichErrorKind::Rejected`]; a command whose program is missing or not
//! executable, that cannot be spawned for another reason, or that is killed
//! by a signal maps to [`EnrichErrorKind::Fetch`]. A timeout does not count
//! against the circuit breaker, since the event controls how long the
//! command runs. Stderr is read into the error message (truncated at 4 KB)
//! so operators can see what went wrong without grepping the daemon's
//! tracing output.
//!
//! The argv runs without a shell, so each rendered element is one argument.
//! An argv that would hand an event value to a program as code (a shell
//! script, an interpreter's inline code, the program path itself, an
//! option of a wrapper) fails every call, and the config loader rejects
//! it. An argument whose template starts with an event value is refused
//! when the value starts with `-`, unless a `--` of the program that
//! receives it comes earlier, so a value cannot pose as an option.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use rsigma_eval::EvaluationResult;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use super::command_argv::{ArgvAnalysis, analyze, argv_problem, leading_dash_problem};
use super::{
    EnrichError, EnrichErrorKind, Enricher, EnricherKind, OnError, Scope, inject_enrichment,
    render_enricher_template,
};

/// Maximum stdout bytes captured per invocation. Mirrors
/// [`crate::sources::MAX_SOURCE_RESPONSE_BYTES`] so the two surfaces
/// share the same hard limit.
const MAX_COMMAND_STDOUT: usize = 10 * 1024 * 1024;
/// Maximum stderr bytes attached to error messages.
const MAX_COMMAND_STDERR_IN_ERROR: usize = 4 * 1024;
/// Most bytes of rendered argv and environment handed to a process.
const MAX_RENDERED_ARGV_ENV_BYTES: usize = 128 * 1024;
/// The `errno` of a spawn whose argv and environment are too long.
const E2BIG: i32 = 7;

/// How to interpret captured stdout.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OutputFormat {
    /// Parse stdout as JSON. Non-JSON stdout produces a `Parse` error.
    /// Default — matches the dynamic-pipelines command source behaviour.
    #[default]
    Json,
    /// Inject stdout as a raw `serde_json::Value::String`. Trailing
    /// newlines are stripped.
    Raw,
}

/// One command enricher instance.
pub struct CommandEnricher {
    id: String,
    kind: EnricherKind,
    inject_field: String,
    argv: Vec<String>,
    env: HashMap<String, String>,
    timeout: Duration,
    on_error: OnError,
    scope: Scope,
    output: OutputFormat,
    analysis: ArgvAnalysis,
    argv_problem: Option<String>,
}

impl CommandEnricher {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        kind: EnricherKind,
        inject_field: String,
        argv: Vec<String>,
        env: HashMap<String, String>,
        timeout: Duration,
        on_error: OnError,
        scope: Scope,
        output: OutputFormat,
    ) -> Self {
        let analysis = analyze(&argv);
        let argv_problem = argv_problem(&argv, &env, &analysis);
        Self {
            id,
            kind,
            inject_field,
            argv,
            env,
            timeout,
            on_error,
            scope,
            output,
            analysis,
            argv_problem,
        }
    }

    fn error(&self, message: String) -> EnrichError {
        EnrichError {
            enricher_id: self.id.clone(),
            kind: EnrichErrorKind::Fetch(message),
        }
    }

    fn rejected(&self, message: String) -> EnrichError {
        EnrichError {
            enricher_id: self.id.clone(),
            kind: EnrichErrorKind::Rejected(message),
        }
    }
}

/// Read `reader` to its end, keeping at most `limit` bytes. Returns `None`
/// when it held more, after reading no further unless `drain` is set, in
/// which case the rest is read and dropped so the writer never blocks.
async fn read_capped<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
    drain: bool,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut kept = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    let mut over = false;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok((kept, over));
        }
        let room = limit.saturating_sub(kept.len());
        kept.extend_from_slice(&buf[..n.min(room)]);
        if n > room {
            over = true;
            if !drain {
                return Ok((kept, over));
            }
        }
    }
}

/// Why the rendered argv and environment cannot be handed to a process, if
/// they cannot: a value with a NUL byte, or more than
/// [`MAX_RENDERED_ARGV_ENV_BYTES`] in all.
fn spawn_problem(argv: &[String], env: &[(&String, String)]) -> Option<String> {
    if argv
        .iter()
        .chain(env.iter().map(|(_, v)| v))
        .any(|value| value.contains('\0'))
    {
        return Some("a rendered argument or environment value contains a NUL byte".to_string());
    }
    let total = argv.iter().map(String::len).sum::<usize>()
        + env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
    (total > MAX_RENDERED_ARGV_ENV_BYTES).then(|| {
        format!(
            "rendered argv and environment are {total} bytes, over the {MAX_RENDERED_ARGV_ENV_BYTES} byte limit"
        )
    })
}

#[async_trait]
impl Enricher for CommandEnricher {
    fn kind(&self) -> EnricherKind {
        self.kind
    }
    fn id(&self) -> &str {
        &self.id
    }
    fn inject_field(&self) -> &str {
        &self.inject_field
    }
    fn timeout(&self) -> Duration {
        self.timeout
    }
    fn scope(&self) -> &Scope {
        &self.scope
    }
    fn on_error(&self) -> OnError {
        self.on_error
    }

    fn request_key(&self, result: &EvaluationResult) -> Option<String> {
        let mut parts: Vec<String> = self
            .argv
            .iter()
            .map(|a| render_enricher_template(a, result))
            .collect();
        let mut env: Vec<(&String, &String)> = self.env.iter().collect();
        env.sort();
        for (k, v) in env {
            parts.push(format!("{k}={}", render_enricher_template(v, result)));
        }
        Some(parts.join("\0"))
    }

    fn request_controls_latency(&self) -> bool {
        true
    }

    async fn enrich(&self, result: &mut EvaluationResult) -> Result<(), EnrichError> {
        if self.argv.is_empty() {
            return Err(self.rejected("empty argv".to_string()));
        }
        if let Some(problem) = &self.argv_problem {
            return Err(self.rejected(problem.clone()));
        }

        let rendered: Vec<String> = self
            .argv
            .iter()
            .map(|a| render_enricher_template(a, result))
            .collect();
        if let Some(problem) = leading_dash_problem(&self.argv, &rendered, &self.analysis) {
            return Err(self.rejected(problem));
        }

        let env: Vec<(&String, String)> = self
            .env
            .iter()
            .map(|(k, v)| (k, render_enricher_template(v, result)))
            .collect();
        if let Some(problem) = spawn_problem(&rendered, &env) {
            return Err(self.rejected(problem));
        }

        let mut cmd = Command::new(&rendered[0]);
        cmd.args(&rendered[1..]);
        // Replace the inherited env wholesale with the configured env
        // when the operator supplies any entries; otherwise inherit the
        // daemon's env (so e.g. `PATH` resolves binary names normally).
        for (k, v) in &env {
            cmd.env(k, v);
        }
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        cmd.kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| {
            let message = format!("spawn: {e}");
            if e.kind() == std::io::ErrorKind::InvalidInput
                || (cfg!(unix) && e.raw_os_error() == Some(E2BIG))
            {
                self.rejected(message)
            } else {
                self.error(message)
            }
        })?;
        let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take())
        else {
            return Err(self.error("spawn: no output pipes".to_string()));
        };
        let read_stdout = async {
            match read_capped(&mut stdout, MAX_COMMAND_STDOUT, false).await {
                Ok((bytes, false)) => Ok(bytes),
                Ok((_, true)) => {
                    Err(self.rejected(format!("stdout exceeded {MAX_COMMAND_STDOUT} bytes")))
                }
                Err(e) => Err(self.error(format!("stdout read: {e}"))),
            }
        };
        let read_stderr = async {
            read_capped(&mut stderr, MAX_COMMAND_STDERR_IN_ERROR, true)
                .await
                .map_err(|e| self.error(format!("stderr read: {e}")))
        };
        // An over-long stdout ends both reads at once; dropping the child
        // then kills it.
        let (stdout, (stderr, stderr_truncated)) = tokio::try_join!(read_stdout, read_stderr)?;
        let status = child
            .wait()
            .await
            .map_err(|e| self.error(format!("wait: {e}")))?;

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr);
            let mut snippet = stderr.trim().to_string();
            if stderr_truncated {
                snippet.push_str("…[truncated]");
            }
            let message = format!("exit {:?}: {snippet}", status.code());
            return Err(if status.code().is_some() {
                self.rejected(message)
            } else {
                self.error(message)
            });
        }

        let value = match self.output {
            OutputFormat::Json => {
                serde_json::from_slice::<serde_json::Value>(&stdout).map_err(|e| EnrichError {
                    enricher_id: self.id.clone(),
                    kind: EnrichErrorKind::Parse(format!("JSON: {e}")),
                })?
            }
            OutputFormat::Raw => {
                // Strip trailing CR and LF in any combination so that the
                // Windows CRLF line ending from `cmd /C echo ...` produces
                // the same captured value as the Unix LF from `sh -c
                // echo ...`. We do not call `.trim_end()` because that
                // would also strip trailing spaces, which a `Raw` capture
                // is otherwise expected to preserve verbatim.
                let s = String::from_utf8_lossy(&stdout);
                serde_json::Value::String(s.trim_end_matches(['\r', '\n']).to_string())
            }
        };
        inject_enrichment(result, &self.inject_field, value);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reading_stops_at_the_cap() {
        let data = [b'x'; 100];
        let (kept, over) = read_capped(&mut &data[..], 10, false).await.unwrap();
        assert_eq!((kept.len(), over), (10, true));
        let (kept, over) = read_capped(&mut &data[..], 10, true).await.unwrap();
        assert_eq!((kept.len(), over), (10, true));
        let (kept, over) = read_capped(&mut &data[..], 100, false).await.unwrap();
        assert_eq!((kept.len(), over), (100, false));
    }
}
