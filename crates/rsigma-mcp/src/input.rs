//! Shared input handling for tools that accept inline content xor a file path.

use std::path::{Component, Path, PathBuf};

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

/// Join a possibly-relative tool path onto the optional server root, without
/// any containment check. Tools must go through [`resolve_confined_path`].
fn resolve_path(path: &str, root: Option<&Path>) -> PathBuf {
    let p = Path::new(path);
    match root {
        Some(root) if p.is_relative() => root.join(p),
        _ => p.to_path_buf(),
    }
}

/// Resolve and canonicalize a path, confining it to `root` when configured.
///
/// Both the root and candidate are canonicalized before containment is checked,
/// so absolute paths and symlink escapes fail closed.
///
/// A path that does not exist is judged by its deepest existing ancestor,
/// with every symlink in that ancestor resolved: when the ancestor, or the
/// missing remainder after it, lies outside the root, the path fails with the
/// same `escapes` error an existing file there would get, so a caller cannot
/// tell which files exist outside the root. Only a missing path that would lie
/// inside the root reports `cannot read`, without the operating system's
/// error.
pub(crate) fn resolve_confined_path(path: &str, root: Option<&Path>) -> Result<PathBuf, McpError> {
    let resolved = resolve_path(path, root);
    let Some(root) = root else {
        return Ok(resolved);
    };
    let canonical_root = root.canonicalize().map_err(|error| {
        McpError::invalid_params(
            format!("cannot resolve rules dir '{}': {error}", root.display()),
            None,
        )
    })?;
    let escapes = || {
        McpError::invalid_params(
            format!("path '{path}' escapes the configured --rules-dir"),
            None,
        )
    };
    match resolved.canonicalize() {
        Ok(canonical) if canonical.starts_with(&canonical_root) => Ok(canonical),
        Ok(_) => Err(escapes()),
        Err(_) => match missing_path_target(&resolved) {
            Some(target) if target.starts_with(&canonical_root) => Err(McpError::invalid_params(
                format!("cannot read '{path}': no such file or directory"),
                None,
            )),
            _ => Err(escapes()),
        },
    }
}

/// Where a path that does not exist would be: its deepest existing ancestor,
/// canonicalized (so every symlink in it is resolved), joined with the missing
/// components and normalized. The missing components hold no symlinks, so
/// collapsing their `.` and `..` without the filesystem is exact.
fn missing_path_target(path: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    let components: Vec<Component<'_>> = absolute.components().collect();
    for split in (1..components.len()).rev() {
        let ancestor: PathBuf = components[..split].iter().collect();
        if let Ok(canonical) = ancestor.canonicalize() {
            let mut target = canonical;
            target.extend(&components[split..]);
            return lexically_normalize(&target);
        }
    }
    None
}

/// Make `path` absolute and collapse `.` and `..` without touching the
/// filesystem.
fn lexically_normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in std::path::absolute(path).ok()?.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    Some(out)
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
