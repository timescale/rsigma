#![no_main]

//! Fuzz the checks rsigma applies to files a project checkout supplies: the
//! `gitdir:` pointer in a `.git` file, the manifests and lockfiles that mark
//! an earlier build's output, version-control directory names, and the SQL
//! normalization the state database check compares definitions with. None
//! may panic; a manifest or lockfile rsigma would write for a group, output,
//! or ruleset must be recognized as naming it; and normalizing SQL twice must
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
    let _ = project_files::manifest_names(data, "g", "build/q.sql");
    let _ = project_files::lockfile_names(data, "local");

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
    let manifest = serde_json::to_vec_pretty(&manifest).unwrap();
    assert!(project_files::manifest_names(&manifest, group, output));
    let lock = serde_json::json!({ "lock_version": 1, "ruleset": group });
    let lock = serde_json::to_vec_pretty(&lock).unwrap();
    assert!(project_files::lockfile_names(&lock, group));
});
