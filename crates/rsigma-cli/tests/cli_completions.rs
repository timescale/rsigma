//! Integration tests for `rsigma completions`.

use crate::common;

use common::rsigma;
use predicates::prelude::*;

#[test]
fn generates_a_script_for_every_shell() {
    for (shell, marker) in [
        ("bash", "complete -F _rsigma"),
        ("elvish", "edit:completion:arg-completer[rsigma]"),
        ("fish", "complete -c rsigma"),
        ("powershell", "Register-ArgumentCompleter"),
        ("zsh", "#compdef rsigma"),
    ] {
        rsigma()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains(marker))
            .stdout(predicate::str::contains("engine"))
            .stdout(predicate::str::contains("validate"));
    }
}

#[test]
fn detects_the_shell_from_the_environment() {
    rsigma()
        .arg("completions")
        .env("SHELL", "/usr/bin/zsh")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("#compdef rsigma"));
}

#[test]
fn explicit_shell_overrides_the_environment() {
    rsigma()
        .args(["completions", "fish"])
        .env("SHELL", "/usr/bin/zsh")
        .assert()
        .success()
        .stdout(predicate::str::contains("complete -c rsigma"));
}

#[cfg(target_os = "linux")]
#[test]
fn write_failure_is_a_config_error() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = std::process::Command::new(common::rsigma_bin())
        .args(["completions", "bash"])
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("completions failed"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
}

#[test]
fn undetectable_shell_is_a_config_error() {
    rsigma()
        .arg("completions")
        .env("SHELL", "/usr/bin/nonexistent-shell")
        .assert()
        .code(3)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "pass one of: bash, elvish, fish, powershell, zsh",
        ));
}
