//! Checks on files a project checkout supplies: version-control metadata,
//! `gitdir:` pointers, and the manifests and lockfiles that mark an earlier
//! build's output.
//!
//! Std and `serde_json` only, so the fuzz workspace includes this file by
//! path.

use std::ffi::OsStr;
use std::path::PathBuf;

/// Directory names that hold version-control metadata.
const VCS_DIRS: [&str; 3] = [".git", ".hg", ".svn"];

/// Whether a path component names version-control metadata.
///
/// The comparison ignores ASCII case, as case-insensitive filesystems do.
/// Windows also opens `.git.`, `.git ` and `.git::$INDEX_ALLOCATION` as the
/// `.git` directory, so trailing dots and spaces and anything after a `:`
/// are ignored too.
pub(crate) fn is_vcs_name(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    let name = name.split(':').next().unwrap_or_default();
    let name = name.trim_end_matches(['.', ' ']);
    VCS_DIRS.iter().any(|vcs| name.eq_ignore_ascii_case(vcs))
}

/// The directory a `.git` file names on its first line (`gitdir: <path>`),
/// as written. Worktrees and submodules keep their repository there.
pub(crate) fn parse_gitdir_pointer(contents: &[u8]) -> Option<PathBuf> {
    let line = contents.split(|byte| *byte == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let target = line.strip_prefix("gitdir:")?.trim();
    (!target.is_empty()).then(|| PathBuf::from(target))
}

/// Whether `contents` is the manifest `backend build` writes for `group`
/// when its output is `output`.
pub(crate) fn manifest_names(contents: &[u8], group: &str, output: &str) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(contents) else {
        return false;
    };
    value
        .get("manifest_version")
        .is_some_and(serde_json::Value::is_u64)
        && value.get("group").and_then(serde_json::Value::as_str) == Some(group)
        && value.get("output").and_then(serde_json::Value::as_str) == Some(output)
}

/// Whether `contents` is the lockfile `ruleset build` writes for `ruleset`.
pub(crate) fn lockfile_names(contents: &[u8], ruleset: &str) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(contents) else {
        return false;
    };
    value
        .get("lock_version")
        .is_some_and(serde_json::Value::is_u64)
        && value.get("ruleset").and_then(serde_json::Value::as_str) == Some(ruleset)
}

/// `sql` in a form two statements can be compared in: ASCII lowercase, runs
/// of whitespace collapsed to one space, and no space next to `(`, `)` or
/// `,`. SQLite stores a table's statement as written, and `ALTER TABLE ADD
/// COLUMN` splices `, <column>` in before the closing parenthesis.
pub(crate) fn normalize_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut pending_space = false;
    for ch in sql.chars() {
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        let punctuation = matches!(ch, '(' | ')' | ',');
        if pending_space && !punctuation && !out.is_empty() && !out.ends_with(['(', ',']) {
            out.push(' ');
        }
        pending_space = false;
        out.push(ch.to_ascii_lowercase());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcs_names_match_the_forms_a_filesystem_opens() {
        for name in [
            ".git",
            ".GIT",
            ".Hg",
            ".svn",
            ".git.",
            ".git ",
            ".git::$INDEX_ALLOCATION",
        ] {
            assert!(is_vcs_name(OsStr::new(name)), "{name}");
        }
        for name in ["git", ".github", ".gitignore", "x.git", ".", ".."] {
            assert!(!is_vcs_name(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn gitdir_pointers_name_their_first_line_target() {
        assert_eq!(
            parse_gitdir_pointer(b"gitdir: ../.git/worktrees/x\n"),
            Some(PathBuf::from("../.git/worktrees/x"))
        );
        assert_eq!(
            parse_gitdir_pointer(b"gitdir:/abs/path"),
            Some(PathBuf::from("/abs/path"))
        );
        assert_eq!(parse_gitdir_pointer(b"gitdir:   \n"), None);
        assert_eq!(parse_gitdir_pointer(b"ref: refs/heads/main\n"), None);
        assert_eq!(parse_gitdir_pointer(b""), None);
    }

    #[test]
    fn manifests_and_lockfiles_name_their_owner() {
        let manifest = br#"{"manifest_version":1,"group":"g","output":"build/q.sql"}"#;
        assert!(manifest_names(manifest, "g", "build/q.sql"));
        assert!(!manifest_names(manifest, "h", "build/q.sql"));
        assert!(!manifest_names(manifest, "g", "build/other.sql"));
        assert!(!manifest_names(
            br#"{"group":"g","output":"build/q.sql"}"#,
            "g",
            "build/q.sql"
        ));
        assert!(!manifest_names(b"not json", "g", "build/q.sql"));

        let lock = br#"{"lock_version":1,"ruleset":"local"}"#;
        assert!(lockfile_names(lock, "local"));
        assert!(!lockfile_names(lock, "vendor"));
        assert!(!lockfile_names(b"{}", "local"));
    }

    #[test]
    fn sql_normalizes_layout_and_case() {
        let created = "CREATE TABLE t (\n    id INTEGER PRIMARY KEY,\n    v TEXT NOT NULL\n)";
        let altered =
            "CREATE TABLE t (\n    id INTEGER PRIMARY KEY,\n    v TEXT NOT NULL\n, w TEXT)";
        assert_eq!(
            normalize_sql(created),
            "create table t(id integer primary key,v text not null)"
        );
        assert_eq!(
            normalize_sql(altered),
            "create table t(id integer primary key,v text not null,w text)"
        );
        assert_eq!(
            normalize_sql(&normalize_sql(altered)),
            normalize_sql(altered)
        );
    }
}
