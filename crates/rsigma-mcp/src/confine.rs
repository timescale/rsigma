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
/// A path that names another machine or another drive by its form alone is
/// [`Confined::Escapes`] before the filesystem is asked about it: resolving a
/// UNC path (`\\host\share`), or a `\\?\` or `\\.\` path other than a
/// `\\?\C:\` drive path, can connect to that host or open a device on
/// Windows. Otherwise both the root and the
/// candidate are canonicalized before containment is checked, so absolute
/// paths and symlink escapes fail closed. A path that does not exist is
/// judged by its deepest existing ancestor, with every symlink in that
/// ancestor resolved: when the ancestor, or the missing remainder after it,
/// lies outside the root, the path is [`Confined::Escapes`], as an existing
/// file there would be, so a caller cannot tell which files exist outside
/// the root. Only a missing path that would lie inside the root is
/// [`Confined::Missing`].
pub(crate) fn confine(path: &str, root: &Path) -> Confined {
    if lexically_foreign(path, root) {
        return Confined::Escapes;
    }
    let candidate = Path::new(path);
    let resolved = if candidate.is_relative() {
        root.join(candidate)
    } else {
        candidate.to_path_buf()
    };
    let canonical_root = match canonicalize(root) {
        Ok(root) => root,
        Err(error) => return Confined::RootUnreadable(error),
    };
    match canonicalize(&resolved) {
        Ok(canonical) if canonical.starts_with(&canonical_root) => Confined::Inside(canonical),
        Ok(_) => Confined::Escapes,
        Err(_) => match missing_path_target(&resolved) {
            Some(target) if target.starts_with(&canonical_root) => Confined::Missing,
            _ => Confined::Escapes,
        },
    }
}

/// Whether `path` lies outside `root` by its form alone: it starts with two
/// slashes of either kind (a UNC, `\\?\`, or `\\.\` path, judged the same
/// way on every platform), or, on Windows, it lands on another drive than
/// `root`. On Windows a `\\?\C:\` path names a local drive, and is the form
/// `canonicalize` returns, so it is judged by its drive instead.
pub(crate) fn lexically_foreign(path: &str, root: &Path) -> bool {
    if path.replace('/', "\\").starts_with("\\\\") && !verbatim_disk(path) {
        return true;
    }
    #[cfg(windows)]
    {
        let root = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
        if drive(&root) != drive(&root.join(path)) {
            return true;
        }
    }
    #[cfg(not(windows))]
    let _ = root;
    false
}

#[cfg(windows)]
fn verbatim_disk(path: &str) -> bool {
    matches!(
        Path::new(path).components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::VerbatimDisk(_))
    )
}

#[cfg(not(windows))]
fn verbatim_disk(_path: &str) -> bool {
    false
}

/// The drive letter or other prefix `path` starts with, in one case, so
/// `C:` and `\\?\c:` compare equal.
#[cfg(windows)]
fn drive(path: &Path) -> Option<String> {
    use std::path::Prefix;
    match path.components().next()? {
        Component::Prefix(prefix) => Some(match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                char::from(letter.to_ascii_uppercase()).to_string()
            }
            _ => prefix.as_os_str().to_string_lossy().to_ascii_uppercase(),
        }),
        _ => None,
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static CANONICALIZE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(test)]
    CANONICALIZE_CALLS.with(|calls| calls.set(calls.get() + 1));
    path.canonicalize()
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
        if let Ok(canonical) = canonicalize(&ancestor) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn escapes_without_the_filesystem(path: &str, root: &Path) {
        CANONICALIZE_CALLS.with(|calls| calls.set(0));
        assert!(
            matches!(confine(path, root), Confined::Escapes),
            "{path} under {}",
            root.display()
        );
        assert_eq!(CANONICALIZE_CALLS.with(|calls| calls.get()), 0, "{path}");
    }

    #[test]
    fn network_and_device_paths_escape_before_any_lookup() {
        let root = tempfile::tempdir().unwrap();
        for path in [
            r"\\host\s\x",
            r"\\?\UNC\h\x",
            r"\\.\pipe\x",
            "//host/s/x",
            r"/\host\s\x",
            r"\\?\GLOBALROOT\Device\x",
            "//?/C:/x",
        ] {
            escapes_without_the_filesystem(path, root.path());
        }
        #[cfg(not(windows))]
        escapes_without_the_filesystem(r"\\?\C:\x", root.path());
    }

    #[test]
    fn local_paths_still_reach_the_filesystem() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("rule.yml"), "x").unwrap();
        CANONICALIZE_CALLS.with(|calls| calls.set(0));
        assert!(matches!(
            confine("rule.yml", root.path()),
            Confined::Inside(_)
        ));
        assert!(CANONICALIZE_CALLS.with(|calls| calls.get()) > 0);
        assert!(!lexically_foreign("rule.yml", root.path()));
        assert!(!lexically_foreign("sub/../rule.yml", root.path()));
    }

    #[cfg(windows)]
    #[test]
    fn another_drive_escapes_before_any_lookup() {
        let root = tempfile::tempdir().unwrap();
        let text = root.path().display().to_string();
        let other = if text.starts_with(['D', 'd']) {
            "E:"
        } else {
            "D:"
        };
        for path in [
            format!(r"{other}\x"),
            format!("{other}x"),
            format!("{other}/x"),
            format!(r"\\?\{other}\x"),
        ] {
            escapes_without_the_filesystem(&path, root.path());
        }
        let same = format!(r"{}\x.yml", text[..2].to_ascii_lowercase());
        assert!(!lexically_foreign(&same, root.path()), "{same}");
        assert!(!lexically_foreign(r"\x.yml", root.path()));
    }

    #[cfg(windows)]
    #[test]
    fn a_canonical_drive_path_inside_the_root_is_inside() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("rule.yml"), "x").unwrap();
        let canonical = root.path().canonicalize().unwrap().join("rule.yml");
        let text = canonical.display().to_string();
        assert!(text.starts_with(r"\\?\"), "{text}");
        assert!(matches!(confine(&text, root.path()), Confined::Inside(_)));
        let missing = canonical.with_file_name("missing.yml");
        assert!(matches!(
            confine(&missing.display().to_string(), root.path()),
            Confined::Missing
        ));
    }
}
