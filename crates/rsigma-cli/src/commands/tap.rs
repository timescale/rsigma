//! `rsigma engine tap`: stream a bounded, optionally-redacted window of a
//! running daemon's live event stream into a replayable NDJSON fixture.
//!
//! This is a read-only client over `GET /api/v1/tap`. Like `engine status` it
//! reuses the shared `--addr` resolution (`daemon.api.addr`, wildcard binds
//! mapped to loopback) and the synchronous `ureq` transport, so it builds
//! without the `daemon` feature. The server performs redaction; the client
//! only forwards `--redact-fields` and writes the captured events, stripping
//! the trailing summary record (used for the stderr stats line) so the fixture
//! replays cleanly with `rsigma engine eval -e @fixture.ndjson`.

use std::borrow::Cow;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process;

use clap::Args;
use serde_json::Value;

use crate::config;
use crate::exit_code;
use crate::output::{OutputCtx, escape_controls, escape_json_for_terminal, stdout_is_terminal};

#[derive(Args, Debug)]
pub(crate) struct TapArgs {
    /// Daemon API address as `host:port` or a full URL.
    /// Defaults to `daemon.api.addr` from the resolved config.
    #[arg(long)]
    pub addr: Option<String>,

    /// Explicit config file used to resolve the daemon address.
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Capture window (humantime, e.g. `30s`, `2m`).
    /// The server caps this at `daemon.tap.max_duration`.
    #[arg(long, default_value = "30s")]
    pub duration: String,

    /// Stop after N events, before the duration if reached first.
    #[arg(long)]
    pub limit: Option<u64>,

    /// Fixture destination. Defaults to stdout.
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,

    /// Comma-separated dotted field paths to redact (server-side).
    #[arg(long = "redact-fields", value_name = "a,b,...")]
    pub redact_fields: Option<String>,

    /// Capture stage: `decoded` (post-parse, post-filter; the default) or
    /// `raw` (the input line as received).
    #[arg(long, value_parser = ["decoded", "raw"], default_value = "decoded")]
    pub stage: String,
}

pub(crate) fn cmd_tap(args: TapArgs, ctx: OutputCtx) {
    // Fixture must stay line-oriented NDJSON for `engine eval -e @fixture`.
    if ctx.explicit_format && ctx.format != crate::output::OutputFormat::Ndjson {
        ctx.warn_unsupported("engine tap", "NDJSON fixture");
    }
    let addr = config::resolve_daemon_addr(args.addr.clone(), args.config.as_deref());
    let url = build_url(&config::api_url(&addr, "/api/v1/tap"), &args);

    // An agent that surfaces non-2xx as a normal response so the server's JSON
    // error hint (503 disabled, 409 cap, 400 bad params) can be shown.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .tls_config(crate::tls_policy::ureq_tls_config())
        .build()
        .into();

    let resp = match agent.get(&url).call() {
        Ok(resp) => resp,
        Err(e) => {
            eprintln!("tap failed: could not reach {url}: {e}");
            eprintln!("(is the daemon running?)");
            process::exit(exit_code::CONFIG_ERROR);
        }
    };

    let status = resp.status().as_u16();
    if status != 200 {
        let body = resp.into_body().read_to_string().unwrap_or_default();
        eprintln!("tap failed: {url} returned HTTP {status}");
        if !body.trim().is_empty() {
            eprintln!("{}", escape_controls(body.trim()));
        }
        process::exit(exit_code::CONFIG_ERROR);
    }

    let mut writer: Box<dyn Write> = match &args.output {
        Some(path) => match File::create(path) {
            Ok(f) => Box::new(BufWriter::new(f)),
            Err(e) => {
                eprintln!("tap failed: could not create {}: {e}", path.display());
                process::exit(exit_code::CONFIG_ERROR);
            }
        },
        None => Box::new(BufWriter::new(std::io::stdout().lock())),
    };

    let reader = BufReader::new(resp.into_body().into_reader());
    let terminal = args.output.is_none() && stdout_is_terminal();
    let (summary, written) = match copy_events(reader, &mut writer, terminal) {
        Ok(copied) => copied,
        Err(e) => {
            eprintln!("tap failed: {e}");
            process::exit(exit_code::CONFIG_ERROR);
        }
    };

    if let Err(e) = writer.flush() {
        eprintln!("tap failed: error flushing fixture: {e}");
        process::exit(exit_code::CONFIG_ERROR);
    }

    if ctx.show_stats() {
        print_stats(&args, summary.as_ref(), written);
    }
}

/// Copy the captured events from `reader` to `out`, one per line, keeping the
/// trailing summary record out. Returns the summary and the number of events
/// written. With `terminal`, each line is written by [`for_terminal`].
fn copy_events(
    reader: impl BufRead,
    out: &mut impl Write,
    terminal: bool,
) -> Result<(Option<Value>, u64), String> {
    let mut summary = None;
    let mut written: u64 = 0;
    for line in reader.lines() {
        let line = line.map_err(|e| format!("error reading stream: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<Value>(&line).ok();
        // The final line is a summary record; keep it out of the fixture.
        if let Some(value) = parsed.as_ref()
            && value.get("rsigma_tap_summary").is_some()
        {
            summary = parsed;
            continue;
        }
        let shown = if terminal {
            for_terminal(&line, parsed.is_some())
        } else {
            Cow::Borrowed(line.as_str())
        };
        writeln!(out, "{shown}").map_err(|e| format!("error writing fixture: {e}"))?;
        written += 1;
    }
    Ok((summary, written))
}

/// `line` made inert for a terminal. A JSON line keeps its value: the
/// characters JSON leaves raw that a terminal acts on become `\u` escapes, and
/// control characters, which can only be whitespace between its tokens, become
/// spaces. Any other line (a raw capture) has its control characters written as
/// visible escapes.
fn for_terminal(line: &str, is_json: bool) -> Cow<'_, str> {
    if !is_json {
        return escape_controls(line);
    }
    let escaped = escape_json_for_terminal(line);
    if escaped.contains(|c: char| c.is_ascii_control()) {
        Cow::Owned(escaped.replace(|c: char| c.is_ascii_control(), " "))
    } else {
        escaped
    }
}

/// Append the validated query string to the resolved endpoint URL.
fn build_url(base: &str, args: &TapArgs) -> String {
    let mut params = vec![
        format!("duration={}", args.duration),
        format!("stage={}", args.stage),
    ];
    if let Some(limit) = args.limit {
        params.push(format!("limit={limit}"));
    }
    if let Some(redact) = &args.redact_fields
        && !redact.is_empty()
    {
        params.push(format!("redact={redact}"));
    }
    format!("{base}?{}", params.join("&"))
}

/// Print the capture summary (captured / dropped counts, window, stage) and a
/// replay hint to stderr. Gated by the global `--quiet` / `--no-stats` flags.
fn print_stats(args: &TapArgs, summary: Option<&serde_json::Value>, written: u64) {
    let (captured, dropped, duration_ms) = match summary.map(|v| &v["rsigma_tap_summary"]) {
        Some(s) => (
            s["captured"].as_u64().unwrap_or(written),
            s["dropped"].as_u64().unwrap_or(0),
            s["duration_ms"].as_u64().unwrap_or(0),
        ),
        None => (written, 0, 0),
    };

    eprintln!(
        "tap: captured {captured}, dropped {dropped} ({duration_ms}ms, stage: {})",
        args.stage
    );
    if dropped > 0 {
        eprintln!("warning: {dropped} event(s) dropped under load; the fixture has gaps");
    }

    if let Some(path) = &args.output {
        let dest = path.display();
        if args.stage == "raw" {
            eprintln!(
                "replay: rsigma engine eval -r <rules> -e @{dest} (match the daemon's --input-format / --jq / --jsonpath)"
            );
        } else {
            eprintln!("replay: rsigma engine eval -r <rules> -e @{dest}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: &str = concat!(
        "{\"msg\":\"a\u{9b}31m\u{202e}b\u{2028}c\"}\n",
        "{\"msg\":\r\t\"plain\"}\n",
        "\n",
        "<13>Oct 11 host app: \u{1b}]0;pwned\u{7}\u{1b}[2J done\n",
        "{\"rsigma_tap_summary\":{\"captured\":3,\"dropped\":0}}\n",
    );

    fn copy(terminal: bool) -> (String, Option<Value>, u64) {
        let mut out = Vec::new();
        let (summary, written) = copy_events(STREAM.as_bytes(), &mut out, terminal).unwrap();
        (String::from_utf8(out).unwrap(), summary, written)
    }

    #[test]
    fn a_terminal_gets_inert_lines() {
        let (out, summary, written) = copy(true);
        assert_eq!(written, 3);
        assert!(summary.is_some());
        let lines: Vec<&str> = out.lines().collect();
        for line in &lines {
            assert!(
                matches!(escape_controls(line), Cow::Borrowed(_)),
                "{line:?}"
            );
        }
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["msg"], "a\u{9b}31m\u{202e}b\u{2028}c");
        assert_eq!(lines[1], "{\"msg\":  \"plain\"}");
        assert_eq!(
            lines[2],
            "<13>Oct 11 host app: \\x1b]0;pwned\\x07\\x1b[2J done"
        );
    }

    #[test]
    fn a_file_or_pipe_gets_the_lines_unchanged() {
        let (out, _, written) = copy(false);
        assert_eq!(written, 3);
        let expected: String = STREAM
            .lines()
            .filter(|l| !l.is_empty() && !l.contains("rsigma_tap_summary"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(out, expected);
    }
}
