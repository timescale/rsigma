//! Integration tests for the convert, list-targets, and list-formats subcommands.
//!
//! Uses insta inline snapshot testing for full stdout/stderr output verification.

use crate::common;

use common::{rsigma, temp_file};
use insta::assert_snapshot;
use predicates::prelude::*;
use tempfile::TempDir;

const SIMPLE_DETECTION: &str = r#"
title: Detect Whoami
id: 00000000-0000-0000-0000-000000000100
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
level: medium
"#;

const CORRELATION_RULES: &str = r#"
title: Failed Login
id: 00000000-0000-0000-0000-000000000200
status: test
logsource:
    category: auth
    product: generic
detection:
    selection:
        EventType: login_failure
    condition: selection
level: low
---
title: Brute Force
correlation:
    type: event_count
    rules:
        - 00000000-0000-0000-0000-000000000200
    group-by:
        - src_ip
    timespan: 5m
    condition:
        gte: 5
level: high
"#;

// ---------------------------------------------------------------------------
// convert subcommand
// ---------------------------------------------------------------------------

#[test]
fn convert_simple_rule_to_postgres() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'"#);
}

#[test]
fn convert_with_format_view() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
            "--format",
            "view",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"CREATE OR REPLACE VIEW sigma_00000000_0000_0000_0000_000000000100 AS SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'"#);
}

/// Two rule files without IDs whose titles sanitize to the same view name,
/// converted in one run, create two views.
#[test]
fn convert_view_gives_rules_with_alike_titles_their_own_views() {
    let rule = |title: &str| {
        temp_file(
            ".yml",
            &format!(
                "title: {title}\nlogsource:\n    category: process_creation\ndetection:\n    selection:\n        CommandLine: x\n    condition: selection\n"
            ),
        )
    };
    let (first, second) = (rule("Same Name"), rule("same-name"));
    let output = rsigma()
        .args([
            "backend",
            "convert",
            first.path().to_str().unwrap(),
            second.path().to_str().unwrap(),
            "--target",
            "postgres",
            "--format",
            "view",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("CREATE OR REPLACE VIEW sigma_same_name AS "),
        "{stdout}"
    );
    assert!(
        stdout.contains("CREATE OR REPLACE VIEW sigma_same_name_2 AS "),
        "{stdout}"
    );
}

#[test]
fn convert_with_format_timescaledb() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
            "--format",
            "timescaledb",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"SELECT time_bucket('1 hour', time) AS bucket, * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'"#);
}

#[test]
fn convert_simple_rule_to_fibratus_expr_format() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "fibratus",
            "--format",
            "expr",
            "-p",
            "fibratus_windows",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    // `evt.name: CreateProcess` injected by the `fibratus_windows`
    // pipeline is recognized as the `spawn_process` macro under the
    // default `-O use_macros=true`.
    assert!(
        stdout.contains("spawn_process"),
        "stdout missing spawn_process: {stdout}",
    );
    // Sigma `process_creation.CommandLine` maps to `ps.cmdline` (the
    // created process's command line; Fibratus 3.0.0 unified process
    // attributes under the `ps.*` namespace).
    assert!(
        stdout.contains("ps.cmdline icontains 'whoami'"),
        "stdout missing renamed field: {stdout}",
    );
}

#[test]
fn convert_simple_rule_to_fibratus_yaml_envelope() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "fibratus",
            "-p",
            "fibratus_windows",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("name: Detect Whoami\n"));
    assert!(stdout.contains("id: 00000000-0000-0000-0000-000000000100\n"));
    assert!(stdout.contains("condition: "));
    assert!(stdout.contains("min-engine-version: 3.0.0\n"));
}

#[test]
fn convert_fibratus_action_option_appends_action_block() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "fibratus",
            "-p",
            "fibratus_windows",
            "-O",
            "action=kill",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("action:\n  - name: kill\n"),
        "stdout missing action block: {stdout}",
    );
}

#[test]
fn convert_directory_of_rules() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("rule_a.yml"), SIMPLE_DETECTION).unwrap();

    let second_rule = r#"
title: Detect Ipconfig
id: 00000000-0000-0000-0000-000000000101
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'ipconfig'
    condition: selection
level: low
"#;
    std::fs::write(dir.path().join("rule_b.yml"), second_rule).unwrap();

    let output = rsigma()
        .args([
            "backend",
            "convert",
            dir.path().to_str().unwrap(),
            "--target",
            "postgres",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("whoami"), "should contain whoami rule");
    assert!(stdout.contains("ipconfig"), "should contain ipconfig rule");
}

#[test]
fn convert_with_pipeline() {
    let pipeline = temp_file(
        ".yml",
        r#"
name: test-pipeline
priority: 10
transformations:
  - type: field_name_mapping
    mapping:
      CommandLine: process.command_line
"#,
    );
    let rule = temp_file(".yml", SIMPLE_DETECTION);

    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
            "-p",
            pipeline.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"SELECT * FROM security_events WHERE "process.command_line" ILIKE '%whoami%'"#);
}

#[test]
fn convert_skip_unsupported() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
            "--skip-unsupported",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'"#);
}

#[test]
fn convert_requires_pipeline_error() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "test_mandatory_pipeline",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("requires a pipeline"));
}

// A non-native target with no usable sigma-cli (forced via a bogus override)
// fails with install guidance rather than a conversion error.
#[test]
fn convert_invalid_target() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    rsigma()
        .env("RSIGMA_SIGMA_CLI", "/nonexistent/rsigma-test-sigma-cli")
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "nonexistent_backend",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No native rsigma backend for target 'nonexistent_backend'",
        ))
        .stderr(predicate::str::contains("RSIGMA_SIGMA_CLI"));
}

#[test]
fn convert_invalid_format() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
            "--format",
            "nonexistent_format",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stderr), @"
    Unknown format 'nonexistent_format' for backend 'postgres'
    Available: default (Plain PostgreSQL SQL), view (CREATE OR REPLACE VIEW for each rule), timescaledb (TimescaleDB-optimized queries with time_bucket()), continuous_aggregate (CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous)), sliding_window (Correlation queries using window functions for per-row sliding detection)
    ");
}

#[test]
fn convert_correlation_rule() {
    let rule = temp_file(".yml", CORRELATION_RULES);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stdout), @r#"
    WITH combined_events AS (SELECT * FROM security_events WHERE "EventType" ILIKE E'login\\_failure') SELECT src_ip, COUNT(*) AS event_count FROM combined_events GROUP BY src_ip HAVING COUNT(*) >= 5
    "#);
}

#[test]
fn convert_to_file_output() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let dir = TempDir::new().unwrap();
    let out_path = dir.path().join("output.sql");

    rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
            "--output",
            out_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    let content = std::fs::read_to_string(&out_path).unwrap();
    assert_snapshot!(content, @r#"SELECT * FROM security_events WHERE "CommandLine" ILIKE '%whoami%'"#);
}

#[test]
fn convert_split_writes_one_file_per_rule() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("rule_a.yml"), SIMPLE_DETECTION).unwrap();
    let second_rule = r#"
title: Detect Ipconfig
id: 00000000-0000-0000-0000-000000000101
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'ipconfig'
    condition: selection
level: low
"#;
    std::fs::write(dir.path().join("rule_b.yml"), second_rule).unwrap();

    let out_dir = TempDir::new().unwrap();
    rsigma()
        .args([
            "backend",
            "convert",
            dir.path().to_str().unwrap(),
            "--target",
            "fibratus",
            "-p",
            "fibratus_windows",
            "--output",
            out_dir.path().to_str().unwrap(),
        ])
        .assert()
        .success();

    let whoami = std::fs::read_to_string(out_dir.path().join("detect_whoami.yml")).unwrap();
    assert!(whoami.starts_with("name: Detect Whoami\n"));
    assert!(whoami.contains("ps.cmdline icontains 'whoami'"));
    assert!(!whoami.contains("ipconfig"));

    let ipconfig = std::fs::read_to_string(out_dir.path().join("detect_ipconfig.yml")).unwrap();
    assert!(ipconfig.starts_with("name: Detect Ipconfig\n"));
    assert!(ipconfig.contains("ps.cmdline icontains 'ipconfig'"));
    assert!(!ipconfig.contains("whoami"));
}

#[test]
fn convert_split_creates_directory_from_trailing_separator() {
    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let parent = TempDir::new().unwrap();
    // A path with a trailing separator that does not exist yet is treated as a
    // directory and created.
    let out_dir = parent.path().join("Rules");
    let mut out_arg = out_dir.to_str().unwrap().to_string();
    out_arg.push(std::path::MAIN_SEPARATOR);

    rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "fibratus",
            "-p",
            "fibratus_windows",
            "--output",
            &out_arg,
        ])
        .assert()
        .success();

    assert!(out_dir.join("detect_whoami.yml").is_file());
}

// ---------------------------------------------------------------------------
// list-targets / list-formats
// ---------------------------------------------------------------------------

// With sigma-cli forced absent, `backend targets` lists the native targets and
// points the user at sigma-cli for the rest. (The sigma-cli-present path is
// environment-dependent and covered by the gated delegation test.)
#[test]
fn list_targets() {
    rsigma()
        .env("RSIGMA_SIGMA_CLI", "/nonexistent/rsigma-test-sigma-cli")
        .args(["backend", "targets"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Available conversion targets:"))
        .stdout(predicate::str::contains(
            "postgres  - PostgreSQL/TimescaleDB",
        ))
        .stdout(predicate::str::contains("lynxdb"))
        .stdout(predicate::str::contains("fibratus"))
        .stdout(predicate::str::contains(
            "Install sigma-cli for more targets",
        ));
}

#[test]
fn list_formats_postgres() {
    let output = rsigma()
        .args(["backend", "formats", "postgres"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_snapshot!(String::from_utf8_lossy(&output.stdout), @"
    Available formats for 'postgres':
      default  - Plain PostgreSQL SQL
      view  - CREATE OR REPLACE VIEW for each rule
      timescaledb  - TimescaleDB-optimized queries with time_bucket()
      continuous_aggregate  - CREATE MATERIALIZED VIEW ... WITH (timescaledb.continuous)
      sliding_window  - Correlation queries using window functions for per-row sliding detection

    Correlation methods for 'postgres' (select with -O correlation_method=NAME, default: sliding):
      sliding  - Trailing per-event window (default; preserves existing SQL)
      tumbling  - Fixed boundary-aligned buckets (time_bucket/date_bin)
      session  - Gaps-and-islands sessionization (requires a gap)
    ");
}

// A non-native format target with no usable sigma-cli fails with install
// guidance instead of a native unknown-target error.
#[test]
fn list_formats_invalid_target() {
    rsigma()
        .env("RSIGMA_SIGMA_CLI", "/nonexistent/rsigma-test-sigma-cli")
        .args(["backend", "formats", "nonexistent"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No native rsigma backend for target 'nonexistent'",
        ))
        .stderr(predicate::str::contains("RSIGMA_SIGMA_CLI"));
}

// ---------------------------------------------------------------------------
// sigma-cli delegation (runtime-gated)
// ---------------------------------------------------------------------------

/// Probe for a usable sigma-cli that has the `loki` backend installed, honoring
/// the `RSIGMA_SIGMA_CLI` override. Returns `None` so the delegation test skips
/// on machines without sigma-cli; CI never depends on it being present.
fn sigma_cli_with_loki() -> Option<String> {
    let program = std::env::var("RSIGMA_SIGMA_CLI").unwrap_or_else(|_| "sigma".to_string());
    let out = std::process::Command::new(&program)
        .args(["list", "targets"])
        .output()
        .ok()?;
    if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("loki") {
        Some(program)
    } else {
        None
    }
}

// When rsigma has no native backend for a target but sigma-cli does, the
// conversion is delegated and its output relayed.
#[test]
fn delegates_to_sigma_cli_when_no_native_backend() {
    if sigma_cli_with_loki().is_none() {
        eprintln!("skipping: sigma-cli with the loki backend is not installed");
        return;
    }

    let rule = temp_file(".yml", SIMPLE_DETECTION);
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "loki",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "delegated loki conversion failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("whoami"),
        "expected a LogQL query matching the rule value, got: {stdout}"
    );
}

#[test]
fn convert_postgres_explains_an_absence_rejection() {
    let rule = temp_file(
        ".yml",
        r#"
title: Login
id: login-rule
logsource:
    category: auth
detection:
    selection:
        EventType: login
    condition: selection
---
title: MFA
id: mfa-rule
logsource:
    category: auth
detection:
    selection:
        EventType: mfa
    condition: selection
---
title: Login without MFA
correlation:
    type: temporal_ordered
    rules: [login-rule, mfa-rule]
    group-by: [User]
    timespan: 5m
    condition: login-rule and not mfa-rule
"#,
    );
    rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("negated rules"))
        .stderr(predicate::str::contains("deadline"));
}

const RUNTIME_PLACEHOLDER_RULE: &str = r#"
title: Known DCs
id: 00000000-0000-0000-0000-000000000300
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4886
    filter_main:
        Attributes|contains|expand: '%known_cdcs%'
    condition: selection and not 1 of filter_main*
"#;

#[cfg(unix)]
#[cfg(unix)]
const FIELDREF_RULE: &str = r#"
title: Same User
id: 00000000-0000-0000-0000-000000000301
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        User|fieldref: TargetUser
    condition: selection
"#;

#[test]
fn convert_reports_unresolved_placeholders() {
    let rule = temp_file(".yml", RUNTIME_PLACEHOLDER_RULE);
    rsigma()
        .args(["backend", "convert", rule.path().to_str().unwrap(), "-t", "postgres"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "Error: rule 'Known DCs' failed: unresolved placeholder(s) %known_cdcs% in field 'Attributes' in selection 'filter_main'; define them with a value_placeholders or wildcard_placeholders pipeline",
        ));
    rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "-t",
            "postgres",
            "--skip-unsupported",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Warning: rule 'Known DCs' skipped: unresolved placeholder(s) %known_cdcs%",
        ));
}

/// A stand-in sigma-cli that records that it ran and prints one query.
#[cfg(unix)]
fn recording_sigma_cli(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("fake-sigma");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nfor last; do :; done\ncat \"$last\" > \"{}\"\necho 'fake query'\n",
            dir.join("ran").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

#[cfg(unix)]
#[test]
fn delegated_convert_rejects_unresolved_placeholders_before_sigma_cli() {
    let dir = TempDir::new().unwrap();
    let script = recording_sigma_cli(dir.path());
    let rule = temp_file(".yml", RUNTIME_PLACEHOLDER_RULE);
    rsigma()
        .env("RSIGMA_SIGMA_CLI", &script)
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "-t",
            "loki",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "Error: rule 'Known DCs' failed: unresolved placeholder(s) %known_cdcs%",
        ));
    assert!(!dir.path().join("ran").exists(), "sigma-cli must not run");

    let both = temp_file(
        ".yml",
        &format!("{RUNTIME_PLACEHOLDER_RULE}\n---\n{SIMPLE_DETECTION}"),
    );
    rsigma()
        .env("RSIGMA_SIGMA_CLI", &script)
        .args([
            "backend",
            "convert",
            both.path().to_str().unwrap(),
            "-t",
            "loki",
            "--skip-unsupported",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("fake query"))
        .stderr(predicate::str::contains(
            "Warning: rule 'Known DCs' skipped",
        ));
    let staged = std::fs::read_to_string(dir.path().join("ran")).unwrap();
    assert!(staged.contains("Detect Whoami"), "{staged}");
    assert!(!staged.contains("Known DCs"), "{staged}");

    let pipeline = temp_file(".yml", "name: p\ntransformations: []\n");
    std::fs::remove_file(dir.path().join("ran")).unwrap();
    rsigma()
        .env("RSIGMA_SIGMA_CLI", &script)
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "-t",
            "loki",
            "-p",
            pipeline.path().to_str().unwrap(),
        ])
        .assert()
        .success();
    assert!(
        dir.path().join("ran").exists(),
        "with a pipeline, sigma-cli decides"
    );
}

#[cfg(unix)]
#[test]
fn delegated_convert_warns_about_fieldref() {
    let dir = TempDir::new().unwrap();
    let script = recording_sigma_cli(dir.path());
    let rule = temp_file(".yml", FIELDREF_RULE);
    rsigma()
        .env("RSIGMA_SIGMA_CLI", &script)
        .args(["backend", "convert", rule.path().to_str().unwrap(), "-t", "loki"])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "warning: rule 'Same User' uses fieldref; the loki backend's own field comparison applies, which may not match array elements as rsigma does",
        ));
}

#[test]
fn convert_reads_pipeline_state_attribute() {
    let rule = temp_file(
        ".yml",
        r#"
title: State rule
id: 00000000-0000-0000-0000-000000000300
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
custom_attributes:
    rsigma.pipeline_state:
        table: logs
"#,
    );
    let output = rsigma()
        .args([
            "backend",
            "convert",
            rule.path().to_str().unwrap(),
            "--target",
            "postgres",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FROM logs"), "{stdout}");
    assert!(!stdout.contains("security_events"), "{stdout}");
}

#[test]
fn native_convert_from_document_matches_yaml() {
    let yaml = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rule_lower/whoami.yml");
    let lowered = rsigma()
        .args([
            "rule",
            "lower",
            yaml.to_str().unwrap(),
            "--output-format",
            "ndjson",
        ])
        .output()
        .unwrap();
    assert!(lowered.status.success());
    let document = temp_file(".json", &String::from_utf8_lossy(&lowered.stdout));

    let convert = |path: &std::path::Path| {
        rsigma()
            .args([
                "backend",
                "convert",
                path.to_str().unwrap(),
                "--target",
                "test",
            ])
            .output()
            .unwrap()
    };
    let yaml_output = convert(&yaml);
    let document_output = convert(document.path());
    assert!(
        yaml_output.status.success(),
        "{}",
        String::from_utf8_lossy(&yaml_output.stderr)
    );
    assert!(
        document_output.status.success(),
        "{}",
        String::from_utf8_lossy(&document_output.stderr)
    );
    assert_eq!(yaml_output.stdout, document_output.stdout);
}

#[cfg(unix)]
fn lowered_whoami() -> String {
    let yaml = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rule_lower/whoami.yml");
    let lowered = rsigma()
        .args([
            "rule",
            "lower",
            yaml.to_str().unwrap(),
            "--output-format",
            "ndjson",
        ])
        .output()
        .unwrap();
    assert!(
        lowered.status.success(),
        "{}",
        String::from_utf8_lossy(&lowered.stderr)
    );
    String::from_utf8_lossy(&lowered.stdout).into_owned()
}

#[cfg(unix)]
#[test]
fn delegated_convert_stages_documents_as_yaml() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("fake-sigma");
    std::fs::write(
        &fake,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$(dirname \"$0\")/argv.txt\"\nlast=\"\"\nfor a in \"$@\"; do last=\"$a\"; done\ncp \"$last\" \"$(dirname \"$0\")/staged.yml\"\necho 'query one'\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

    let document = temp_file(".json", &lowered_whoami());

    let output = rsigma()
        .env("RSIGMA_SIGMA_CLI", &fake)
        .args([
            "backend",
            "convert",
            document.path().to_str().unwrap(),
            "--target",
            "splunk",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let argv = std::fs::read_to_string(dir.path().join("argv.txt")).unwrap();
    let argv: Vec<&str> = argv.lines().collect();
    assert!(argv.contains(&"-t"), "{argv:?}");
    let staged_path = argv.last().unwrap();
    assert!(
        staged_path.ends_with("rules.yml"),
        "documents are staged as YAML: {argv:?}"
    );
    let staged = std::fs::read_to_string(dir.path().join("staged.yml")).unwrap();
    let collection = rsigma_parser::parse_sigma_yaml(&staged).unwrap();
    assert_eq!(collection.rules.len(), 1);
    assert_eq!(collection.rules[0].title, "Whoami");
    let staged_path = std::path::Path::new(staged_path);
    assert!(
        !staged_path.parent().unwrap().exists(),
        "the staging directory is removed: {}",
        staged_path.display()
    );
}

#[cfg(unix)]
#[test]
fn delegated_convert_rejects_a_broken_document() {
    let dir = TempDir::new().unwrap();
    let script = recording_sigma_cli(dir.path());
    let rules = TempDir::new().unwrap();
    let broken = rules.path().join("broken.json");
    std::fs::write(
        &broken,
        r#"{"format":"rsigma-ir","ir_schema_version":3,"rules":[]}"#,
    )
    .unwrap();
    for path in [rules.path(), broken.as_path()] {
        rsigma()
            .env("RSIGMA_SIGMA_CLI", &script)
            .args(["backend", "convert", path.to_str().unwrap(), "-t", "splunk"])
            .assert()
            .code(2)
            .stderr(
                predicate::str::contains("Error loading rule").and(predicate::str::contains(
                    "IR schema version 3 is not supported",
                )),
            );
        assert!(!dir.path().join("ran").exists(), "sigma-cli must not run");
    }
}

#[cfg(unix)]
#[test]
fn delegated_convert_rejects_broken_yaml_staged_with_a_document() {
    let dir = TempDir::new().unwrap();
    let script = recording_sigma_cli(dir.path());
    let rules = TempDir::new().unwrap();
    std::fs::write(rules.path().join("whoami.json"), lowered_whoami()).unwrap();
    let broken = rules.path().join("broken.yml");
    std::fs::write(
        &broken,
        "title: Broken\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: missing\n",
    )
    .unwrap();
    rsigma()
        .env("RSIGMA_SIGMA_CLI", &script)
        .args([
            "backend",
            "convert",
            rules.path().to_str().unwrap(),
            "-t",
            "splunk",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(format!(
            "Error loading rule {}: Invalid detection",
            broken.display()
        )));
    assert!(!dir.path().join("ran").exists(), "sigma-cli must not run");
}
