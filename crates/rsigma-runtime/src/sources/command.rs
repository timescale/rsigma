//! Command source resolver: runs a local command and captures stdout.

use std::time::{Duration, Instant};

use rsigma_eval::pipeline::sources::{DataFormat, ExtractExpr};
use tokio::io::AsyncReadExt;

use super::extract::apply_extract;
use super::file::{ParseLimits, parse_data_with};
use super::{MAX_SOURCE_RESPONSE_BYTES, ResolvedValue, SourceError, SourceErrorKind};

const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Resolve a command source by executing it and parsing stdout.
pub async fn resolve_command(
    command: &[String],
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
    timeout: Option<Duration>,
) -> Result<ResolvedValue, SourceError> {
    resolve_command_with_limit(
        command,
        format,
        extract_expr,
        timeout,
        MAX_SOURCE_RESPONSE_BYTES,
    )
    .await
}

/// Same as [`resolve_command`] but with a configurable stdout size limit.
pub async fn resolve_command_with_limit(
    command: &[String],
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
    timeout: Option<Duration>,
    max_stdout_bytes: usize,
) -> Result<ResolvedValue, SourceError> {
    if command.is_empty() {
        return Err(SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch("command is empty".into()),
        });
    }

    let mut child = tokio::process::Command::new(&command[0])
        .args(&command[1..])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        // An aborted resolve drops the future, so the child must not outlive it.
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("failed to spawn '{}': {e}", command[0])),
        })?;

    let deadline = timeout.unwrap_or(DEFAULT_COMMAND_TIMEOUT);

    let result = tokio::time::timeout(deadline, async {
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();

        if let Some(mut stdout) = child.stdout.take() {
            let mut tmp = vec![0u8; 8192];
            loop {
                let n = stdout.read(&mut tmp).await.map_err(|e| SourceError {
                    source_id: String::new(),
                    kind: SourceErrorKind::Fetch(format!("failed to read stdout: {e}")),
                })?;
                if n == 0 {
                    break;
                }
                if stdout_buf.len() + n > max_stdout_bytes {
                    let _ = child.kill().await;
                    return Err(SourceError {
                        source_id: String::new(),
                        kind: SourceErrorKind::ResourceLimit(format!(
                            "command stdout exceeds {max_stdout_bytes} byte limit"
                        )),
                    });
                }
                stdout_buf.extend_from_slice(&tmp[..n]);
            }
        }

        if let Some(mut stderr) = child.stderr.take() {
            let cap = 64 * 1024; // 64 KB for error messages
            let mut tmp = vec![0u8; 4096];
            loop {
                let n = stderr.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                if stderr_buf.len() + n > cap {
                    break;
                }
                stderr_buf.extend_from_slice(&tmp[..n]);
            }
        }

        let status = child.wait().await.map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("command execution failed: {e}")),
        })?;

        Ok((status, stdout_buf, stderr_buf))
    })
    .await;

    let (status, stdout_bytes, stderr_bytes) = match result {
        Ok(inner) => inner?,
        Err(_) => {
            let _ = child.kill().await;
            return Err(SourceError {
                source_id: String::new(),
                kind: SourceErrorKind::Timeout,
            });
        }
    };

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!(
                "command exited with {}: {}",
                status,
                stderr.trim()
            )),
        });
    }

    let stdout = String::from_utf8(stdout_bytes).map_err(|e| SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::Parse(format!("command output is not valid UTF-8: {e}")),
    })?;

    let parsed = super::run_blocking(deadline, move |parse_deadline| {
        parse_data_with(
            &stdout,
            format,
            &ParseLimits::new(max_stdout_bytes, parse_deadline),
        )
    })
    .await?;

    let data = if let Some(expr) = extract_expr {
        apply_extract(&parsed, expr)?
    } else {
        parsed
    };

    Ok(ResolvedValue {
        data,
        resolved_at: Instant::now(),
        from_cache: false,
    })
}

#[cfg(test)]
mod tests {
    use super::super::test_payloads::{
        WIDE_CSV_ROWS, is_csv_output_limit, is_yaml_node_limit, wide_csv, yaml_alias_bomb,
    };
    use super::*;

    /// Print `text` from a command and resolve its stdout under a 1 MiB cap.
    async fn resolve_printed(text: &str, format: DataFormat) -> Result<ResolvedValue, SourceError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload");
        std::fs::write(&path, text).unwrap();
        let path = path.to_str().unwrap().to_owned();
        #[cfg(unix)]
        let command = vec!["cat".to_owned(), path];
        #[cfg(windows)]
        let command = vec!["cmd".to_owned(), "/C".to_owned(), format!("type {path}")];
        resolve_command_with_limit(
            &command,
            format,
            None,
            Some(Duration::from_secs(30)),
            1024 * 1024,
        )
        .await
    }

    #[tokio::test]
    async fn long_headers_many_rows_rejected() {
        let err = resolve_printed(&wide_csv(WIDE_CSV_ROWS), DataFormat::Csv)
            .await
            .expect_err("the rows repeat more names than the cap allows");
        assert!(is_csv_output_limit(&err), "{err}");
        assert!(err.to_string().contains("4194304 bytes"), "{err}");
    }

    #[tokio::test]
    async fn yaml_alias_bomb_rejected() {
        let err = resolve_printed(&yaml_alias_bomb(), DataFormat::Yaml)
            .await
            .expect_err("the aliases expand past the value limit");
        assert!(is_yaml_node_limit(&err), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn aborting_a_resolve_kills_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("pid");
        let script = format!("echo $$ > {}; exec sleep 30", pid_path.display());
        let command = vec!["sh".to_owned(), "-c".to_owned(), script];

        let handle = tokio::spawn(async move {
            resolve_command_with_limit(
                &command,
                DataFormat::Json,
                None,
                Some(Duration::from_secs(60)),
                1024,
            )
            .await
        });

        let pid = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(text) = std::fs::read_to_string(&pid_path)
                    && let Ok(pid) = text.trim().parse::<u32>()
                {
                    return pid;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the wrapper wrote its pid");

        handle.abort();
        let _ = handle.await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        let status = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .unwrap();
        assert!(!status.success(), "the child was killed with the future");
    }

    #[tokio::test]
    async fn timed_parse_stops() {
        let (result, finished) = super::super::parse_probe::with_no_parse_time(resolve_printed(
            &wide_csv(10),
            DataFormat::Csv,
        ))
        .await;
        let err = result.expect_err("no time to parse");
        assert!(matches!(err.kind, SourceErrorKind::Timeout), "{err}");
        assert!(finished, "the parse returned before the resolve did");
    }
}
