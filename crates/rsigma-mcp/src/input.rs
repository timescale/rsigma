//! Shared input handling for tools that accept inline content xor a file path.

use std::path::{Path, PathBuf};

use crate::confine::Confined;

use rmcp::ErrorData as McpError;

/// Resolve a tool's `yaml` (inline) xor `path` (on-disk) input into a source
/// string plus a label for diagnostics.
///
/// Exactly one of `yaml` / `path` must be set. `path` is resolved relative to
/// `root` when `root` is set and the path is relative, and must stay inside
/// `root`; this lets `mcp serve --rules-dir` scope path-based calls to a rules
/// tree.
pub(crate) fn load_source(
    yaml: Option<&str>,
    path: Option<&str>,
    root: Option<&Path>,
) -> Result<(String, String), McpError> {
    match (yaml, path) {
        (Some(_), Some(_)) => Err(McpError::invalid_params(
            "provide either `yaml` or `path`, not both",
            None,
        )),
        (None, None) => Err(McpError::invalid_params(
            "one of `yaml` or `path` is required",
            None,
        )),
        (Some(text), None) => Ok((text.to_string(), "<inline>".to_string())),
        (None, Some(p)) => {
            let resolved = resolve_confined_path(p, root)?;
            let text = std::fs::read_to_string(&resolved).map_err(|e| {
                McpError::invalid_params(format!("cannot read '{}': {e}", resolved.display()), None)
            })?;
            Ok((text, resolved.display().to_string()))
        }
    }
}

/// Resolve and canonicalize a path, confining it to `root` when configured
/// (see [`confine`](crate::confine::confine)).
pub(crate) fn resolve_confined_path(path: &str, root: Option<&Path>) -> Result<PathBuf, McpError> {
    let Some(root) = root else {
        return Ok(PathBuf::from(path));
    };
    match crate::confine::confine(path, root) {
        Confined::Inside(canonical) => Ok(canonical),
        Confined::Escapes => Err(McpError::invalid_params(
            format!("path '{path}' escapes the configured --rules-dir"),
            None,
        )),
        Confined::Missing => Err(McpError::invalid_params(
            format!("cannot read '{path}': no such file or directory"),
            None,
        )),
        Confined::RootUnreadable(error) => Err(McpError::invalid_params(
            format!("cannot resolve rules dir '{}': {error}", root.display()),
            None,
        )),
    }
}

/// Reject a directory tree that contains symlinks when a root is configured.
///
/// The in-process walkers stay inside the root, but sigma-cli walks a
/// delegated tree itself and would follow a link out of it.
pub(crate) fn ensure_no_symlinks(dir: &Path, root: Option<&Path>) -> Result<(), McpError> {
    if root.is_none() {
        return Ok(());
    }
    let unreadable = |path: &Path, error: std::io::Error| {
        McpError::invalid_params(format!("cannot read '{}': {error}", path.display()), None)
    };
    let mut pending = vec![dir.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).map_err(|e| unreadable(&directory, e))? {
            let entry = entry.map_err(|e| unreadable(&directory, e))?;
            let file_type = entry
                .file_type()
                .map_err(|e| unreadable(&entry.path(), e))?;
            if file_type.is_symlink() {
                return Err(McpError::invalid_params(
                    format!(
                        "directory contains a symlink, which is not allowed with --rules-dir: '{}'",
                        entry.path().display()
                    ),
                    None,
                ));
            }
            if file_type.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(result: Result<PathBuf, McpError>) -> String {
        result.unwrap_err().message.to_string()
    }

    #[test]
    fn a_missing_path_inside_the_root_cannot_be_read_without_os_detail() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        for path in [
            "missing.yml",
            "sub/missing.yml",
            "sub/../missing/deeper.yml",
        ] {
            assert_eq!(
                message(resolve_confined_path(path, Some(root.path()))),
                format!("cannot read '{path}': no such file or directory")
            );
        }
    }

    #[test]
    fn a_missing_path_leaving_the_root_escapes_like_an_existing_one() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(parent.path().join("exists.yml"), "x").unwrap();
        for name in ["exists.yml", "missing.yml"] {
            for path in [
                format!("../{name}"),
                format!("missing/../../{name}"),
                parent.path().join(name).display().to_string(),
            ] {
                assert_eq!(
                    message(resolve_confined_path(&path, Some(&root))),
                    format!("path '{path}' escapes the configured --rules-dir"),
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_root_hides_whether_the_target_exists() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("root");
        let outside = parent.path().join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("exists.yml"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("out")).unwrap();
        std::os::unix::fs::symlink(parent.path(), root.join("sub/up")).unwrap();
        for prefix in ["out", "sub/up/outside"] {
            let error = |name: &str| {
                let path = format!("{prefix}/{name}");
                message(resolve_confined_path(&path, Some(&root))).replace(&path, "PATH")
            };
            assert_eq!(error("exists.yml"), error("missing.yml"), "{prefix}");
            assert_eq!(error("exists.yml"), error("missing/deeper.yml"), "{prefix}");
            assert!(error("missing.yml").contains("escapes"), "{prefix}");
        }
    }
}
