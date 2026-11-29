//! Confining tool paths to the server's `--rules-dir`.
//!
//! Uses only `std`, so the fuzz targets include it by path.

use std::path::{Component, Path, PathBuf};

/// Where a tool path lands relative to the root.
#[derive(Debug)]
pub(crate) enum Confined {
    /// The path exists inside the root; its canonical form.
    Inside(PathBuf),
    /// The path, existing or not, lies outside the root.
    Escapes,
    /// The path does not exist and would lie inside the root.
    Missing,
    /// The root itself could not be canonicalized.
    RootUnreadable(std::io::Error),
}

/// Resolve `path` (relative paths against `root`) and decide whether it stays
/// inside `root`.
///
/// Both the root and the candidate are canonicalized before containment is
/// checked, so absolute paths and symlink escapes fail closed. A path that does
/// not exist is judged by its deepest existing ancestor, with every symlink in
/// that ancestor resolved: when the ancestor, or the missing remainder after
/// it, lies outside the root, the path is [`Confined::Escapes`], as an
/// existing file there would be, so a caller cannot tell which files exist
/// outside the root. Only a missing path that would lie inside the root is
/// [`Confined::Missing`].
pub(crate) fn confine(path: &str, root: &Path) -> Confined {
    let candidate = Path::new(path);
    let resolved = if candidate.is_relative() {
        root.join(candidate)
    } else {
        candidate.to_path_buf()
    };
    let canonical_root = match root.canonicalize() {
        Ok(root) => root,
        Err(error) => return Confined::RootUnreadable(error),
    };
    match resolved.canonicalize() {
        Ok(canonical) if canonical.starts_with(&canonical_root) => Confined::Inside(canonical),
        Ok(_) => Confined::Escapes,
        Err(_) => match missing_path_target(&resolved) {
            Some(target) if target.starts_with(&canonical_root) => Confined::Missing,
            _ => Confined::Escapes,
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
