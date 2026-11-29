#![no_main]

//! Fuzz the checks rsigma applies to files a project checkout supplies: the
//! `gitdir:` pointer in a `.git` file, the manifests and lockfiles that mark
//! an earlier build's output, the content checks that recognize an earlier
//! run's results, findings, and scorecard report, version-control directory
//! names, and the SQL normalization the state database check compares
//! definitions with. None may panic; a manifest or lockfile rsigma would
//! write must be recognized; a result stream rsigma would write, and every
//! cut-off prefix of it, must be recognized; and normalizing SQL twice must
//! change nothing.
//!
//! The checks are std-only and live in the CLI binary crate, so they are
//! included here by source path (the `rsigma` crate has no library target).

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/rsigma-cli/src/fsutil/project_files.rs"]
mod project_files;

fuzz_target!(|data: &[u8]| {
    if let Some(target) = project_files::parse_gitdir_pointer(data) {
        assert!(!target.as_os_str().is_empty());
    }
    let _ = project_files::is_manifest(data);
    let _ = project_files::is_lockfile(data);
    let _ = project_files::holds_rsigma_results(data);
    let _ = project_files::holds_scorecard_report(data);

    let text = String::from_utf8_lossy(data);
    let _ = project_files::is_vcs_name(std::ffi::OsStr::new(text.as_ref()));
    let once = project_files::normalize_sql(&text);
    assert_eq!(project_files::normalize_sql(&once), once);

    let (group, output) = text.split_once('\n').unwrap_or((&text, ""));
    let manifest = serde_json::json!({
        "manifest_version": 1,
        "group": group,
        "output": output,
        "rules": [],
    });
    assert!(project_files::is_manifest(
        &serde_json::to_vec_pretty(&manifest).unwrap()
    ));
    let lock = serde_json::json!({ "lock_version": 1, "ruleset": group, "documents": [] });
    assert!(project_files::is_lockfile(
        &serde_json::to_vec_pretty(&lock).unwrap()
    ));

    // Native results serialize `rule_title` first, as the derived writer
    // does; `json!` would sort the keys.
    let string = |value: &str| serde_json::to_string(value).unwrap();
    let pretty = data.first().is_some_and(|byte| byte & 1 == 1);
    let (detection, correlation) = if pretty {
        (
            format!(
                "{{\n  \"rule_title\": {},\n  \"rule_id\": {},\n  \"matched_fields\": [\n    {{\n      \"field\": {},\n      \"value\": {}\n    }}\n  ]\n}}",
                string(group),
                string(output),
                string(group),
                string(output)
            ),
            format!(
                "{{\n  \"rule_title\": {},\n  \"correlation_type\": \"event_count\"\n}}",
                string(output)
            ),
        )
    } else {
        (
            format!(
                "{{\"rule_title\":{},\"rule_id\":{},\"matched_fields\":[{{\"field\":{},\"value\":{}}}]}}",
                string(group),
                string(output),
                string(group),
                string(output)
            ),
            format!(
                "{{\"rule_title\":{},\"correlation_type\":\"event_count\"}}",
                string(output)
            ),
        )
    };
    let stream = format!("{detection}\n{correlation}\n");
    assert!(project_files::holds_rsigma_results(stream.as_bytes()));
    let cut = data.len() % (stream.len() + 1);
    assert!(
        project_files::holds_rsigma_results(&stream.as_bytes()[..cut]),
        "a cut-off result stream was not recognized"
    );
});
