//! Control characters in matched values through `engine eval` and
//! `engine tail` in the table, CSV, and TSV formats: the table writes them as
//! visible escapes so each detection takes one row, and CSV/TSV written to a
//! pipe keep the value exactly.

use crate::common;

use common::{rsigma, temp_file};

const RULE: &str = r#"
title: Control Characters
id: 00000000-0000-0000-0000-0000000000dd
status: test
logsource:
    category: test
detection:
    selection:
        CommandLine|contains: whoami
    condition: selection
level: high
"#;

/// A matched value holding ANSI escapes, LF, CR, a tab, U+2028, a C1 CSI, and
/// a right-to-left override.
const VALUE: &str = "whoami \u{1b}[31mred\u{1b}[0m\nforged row\r\tx\u{2028}y\u{9b}2J\u{202e}txt";

fn event() -> String {
    serde_json::json!({ "CommandLine": VALUE }).to_string()
}

fn assert_inert(text: &str) {
    for c in [
        '\u{1b}', '\r', '\t', '\u{2028}', '\u{9b}', '\u{202e}', '\u{7f}',
    ] {
        assert!(!text.contains(c), "raw {c:?} in output: {text:?}");
    }
}

fn eval(format: &str) -> String {
    let rule = temp_file(".yml", RULE);
    let out = rsigma()
        .args([
            "engine",
            "eval",
            "--rules",
            rule.path().to_str().unwrap(),
            "--event",
            &event(),
            "--output-format",
            format,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn delimited_detail(output: &str, sep: u8) -> String {
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(sep)
        .from_reader(output.as_bytes());
    let headers = reader.headers().unwrap().clone();
    let detail = headers.iter().position(|h| h == "DETAIL").unwrap();
    let rows: Vec<csv::StringRecord> = reader.records().map(Result::unwrap).collect();
    assert_eq!(rows.len(), 1, "{output:?}");
    rows[0][detail].to_string()
}

#[test]
fn eval_table_writes_one_line_per_detection_with_visible_escapes() {
    let stdout = eval("table");
    assert_eq!(stdout.lines().count(), 3, "{stdout:?}");
    assert_inert(&stdout);
    let row = stdout.lines().nth(2).unwrap();
    assert!(
        row.contains(r"whoami \x1b[31mred\x1b[0m\nforged row\r\tx\u{2028}y\u{9b}2J\u{202e}txt"),
        "{row:?}"
    );
}

#[test]
fn eval_csv_and_tsv_keep_values_exact_when_piped() {
    for (format, sep) in [("csv", b','), ("tsv", b'\t')] {
        let stdout = eval(format);
        assert_eq!(
            delimited_detail(&stdout, sep),
            format!("CommandLine={VALUE}"),
            "{format}"
        );
    }
}

#[cfg(feature = "daemon")]
mod tail {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use super::*;
    use crate::common::{DaemonProcess, http_get, http_post, poll_until, rsigma_bin};

    fn tail(format: &str) -> String {
        let rule = temp_file(".yml", RULE);
        let daemon =
            DaemonProcess::spawn_http_with_args(rule.path().to_str().unwrap(), &["--enable-tail"]);
        let child = Command::new(rsigma_bin())
            .args([
                "--output-format",
                format,
                "engine",
                "tail",
                "--addr",
                daemon.api_addr(),
                "--duration",
                "10s",
                "--limit",
                "1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn engine tail");

        let metrics = daemon.url("/metrics");
        poll_until(Duration::from_secs(5), || {
            let (_, body) = http_get(&metrics);
            body.lines()
                .any(|l| l == "rsigma_tail_active_sessions 1")
                .then_some(())
        })
        .expect("tail session did not become active");
        let (status, _) = http_post(&daemon.url("/api/v1/events"), &event());
        assert_eq!(status, 200);

        let output = child.wait_with_output().expect("tail client exits");
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    #[test]
    fn tail_table_writes_one_line_per_detection_with_visible_escapes() {
        let stdout = tail("table");
        assert_eq!(stdout.lines().count(), 3, "{stdout:?}");
        assert_inert(&stdout);
        assert!(
            stdout.contains(r"\x1b[31mred\x1b[0m\nforged row"),
            "{stdout:?}"
        );
    }

    #[test]
    fn tail_csv_and_tsv_keep_values_exact_when_piped() {
        for (format, sep) in [("csv", b','), ("tsv", b'\t')] {
            let stdout = tail(format);
            assert_eq!(
                delimited_detail(&stdout, sep),
                format!("CommandLine={VALUE}"),
                "{format}"
            );
        }
    }
}
