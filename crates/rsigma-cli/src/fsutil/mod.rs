//! Filesystem helpers shared by commands that rewrite files in place.

mod confined;
// The state database check is the only user of the SQL helper.
#[cfg_attr(not(feature = "daemon"), allow(dead_code))]
pub(crate) mod project_files;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) use confined::{ConfinedDir, EntryKind};

/// Unique suffix for sibling temporary files, so concurrent writes in one
/// process cannot collide on the same name.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Replace `path` atomically: write a sibling temporary file, sync it, copy the
/// target's permissions when it already exists, then rename over the target.
pub(crate) fn atomic_write(path: &Path, contents: &str) -> std::io::Result<()> {
    let target = match fs::canonicalize(path) {
        Ok(target) => target,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => path.to_path_buf(),
        Err(error) => return Err(error),
    };
    let permissions = fs::metadata(&target)
        .ok()
        .map(|metadata| metadata.permissions());
    replace(&target, contents, permissions)
}

fn replace(
    target: &Path,
    contents: &str,
    permissions: Option<fs::Permissions>,
) -> std::io::Result<()> {
    let dir = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    let file_name = target
        .file_name()
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
        })?
        .to_string_lossy();
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary = dir.join(format!(
        ".{file_name}.rsigma-{}-{counter}.tmp",
        std::process::id()
    ));

    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        fs::rename(&temporary, target)
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Whether `path` lies inside `dir`. Relative paths resolve against the
/// current directory, as the commands that open them do.
///
/// Each existing component is canonicalized as it is reached, so a symlink
/// (or Windows junction) anywhere along the path is followed, and `..` after
/// a component that does not exist yet folds into its parent, the way the
/// directory will once it is created. On Windows the path is first
/// normalized as Win32 opens it, so trailing dots and spaces, drive-relative
/// forms, and legacy device names such as `NUL` or `COM1` are judged by what
/// they actually name.
pub(crate) fn path_within(path: &Path, dir: &Path) -> bool {
    match (resolve(path), resolve(dir)) {
        (Some(path), Some(dir)) => path.starts_with(dir),
        _ => false,
    }
}

/// Replace `path`, which must stay inside `root`, through a [`ProjectTarget`]:
/// the path may not resolve outside `root`, missing directories are created
/// inside it, and a symlink at `path` itself is replaced rather than
/// followed. This is for files a command found by walking `root` rather than
/// paths a project config named, so version-control metadata is not refused.
pub(crate) fn write_beneath(path: &Path, contents: &str, root: &Path) -> std::io::Result<()> {
    ProjectTarget::open_checked(path, root, false)?.replace(contents.as_bytes())
}

/// Symlinks followed while resolving one path, as the kernel allows.
const MAX_LINKS: usize = 40;

/// The physical location `path` names, as far as the filesystem can tell.
/// `None` when the path cannot be made absolute, or when it goes through a
/// symlink whose target cannot be read or that loops.
///
/// A symlink whose target does not exist yet still counts: it resolves to
/// that target, so creating the file would land there.
pub(crate) fn resolve(path: &Path) -> Option<PathBuf> {
    resolve_following(path, 0)
}

fn resolve_following(path: &Path, links: usize) -> Option<PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    let mut real = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) => real.push(component),
            Component::CurDir => {}
            Component::ParentDir => {
                real.pop();
            }
            Component::RootDir | Component::Normal(_) => {
                real.push(component);
                if let Ok(canonical) = fs::canonicalize(&real) {
                    real = canonical;
                } else if fs::symlink_metadata(&real).is_ok_and(|m| m.file_type().is_symlink()) {
                    if links >= MAX_LINKS {
                        return None;
                    }
                    let target = fs::read_link(&real).ok()?;
                    let base = real.parent()?.to_path_buf();
                    real = resolve_following(&base.join(target), links + 1)?;
                }
            }
        }
    }
    Some(real)
}

/// Why `path`, a file a project config names for rsigma to write, may not be
/// written inside `root`, or `None` when it may. The path is refused when it
/// resolves outside `root`, when any directory or file name on the way down
/// from `root` is version-control metadata (see
/// [`project_files::VCS_NAMES`]), or when
/// it lies inside the repository a `.git` file points at (`gitdir:`, used by
/// worktrees and submodules).
pub(crate) fn project_write_refusal(path: &Path, root: &Path) -> Option<String> {
    let outside = || Some(format!("it resolves outside {}", root.display()));
    let (Some(real), Some(real_root)) = (resolve(path), resolve(root)) else {
        return outside();
    };
    let Ok(rel) = real.strip_prefix(&real_root) else {
        return outside();
    };
    version_control_refusal(&real, rel)
}

fn version_control_refusal(real: &Path, rel: &Path) -> Option<String> {
    if rel
        .components()
        .any(|c| matches!(c, Component::Normal(name) if project_files::is_vcs_name(name)))
    {
        return Some("it is inside version-control metadata".to_string());
    }
    let inside_root = rel.components().count();
    for (depth, dir) in real.ancestors().skip(1).enumerate() {
        if depth < inside_root && is_git_dir(dir) {
            return Some(format!("{} is a Git repository directory", dir.display()));
        }
        let pointer = dir.join(".git");
        if !fs::symlink_metadata(&pointer).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let mut contents = Vec::new();
        let read = fs::File::open(&pointer).and_then(|file| {
            std::io::Read::read_to_end(&mut std::io::Read::take(file, 4096), &mut contents)
        });
        let Some(target) = read
            .ok()
            .and_then(|_| project_files::parse_gitdir_pointer(&contents))
        else {
            continue;
        };
        if resolve(&dir.join(target)).is_some_and(|gitdir| real.starts_with(gitdir)) {
            return Some(format!(
                "it is inside the repository {} points at",
                pointer.display()
            ));
        }
    }
    None
}

/// Whether `dir` holds a Git repository under any name, such as the target of
/// a `gitdir:` pointer: a `HEAD` file next to an `objects` directory, or next
/// to the `commondir` file of a worktree.
fn is_git_dir(dir: &Path) -> bool {
    let is = |name: &str, dir_wanted: bool| {
        fs::symlink_metadata(dir.join(name))
            .is_ok_and(|m| if dir_wanted { m.is_dir() } else { m.is_file() })
    };
    is("HEAD", false) && (is("objects", true) || is("commondir", false))
}

/// A file a project config names for rsigma to write, with the directory it
/// goes in held open (see [`ConfinedDir`]).
pub(crate) struct ProjectTarget {
    dir: ConfinedDir,
    name: OsString,
}

/// What a [`ProjectTarget`] currently holds.
pub(crate) enum Existing {
    Missing,
    /// A symlink, which a write replaces rather than follows.
    Link,
    File(fs::File),
}

impl ProjectTarget {
    /// Open the directory `path` goes in, creating missing directories
    /// inside `root`. Fails when [`project_write_refusal`] refuses the path,
    /// or when a directory on the way down is a symlink by the time it is
    /// opened.
    pub(crate) fn open(path: &Path, root: &Path) -> std::io::Result<Self> {
        Self::open_checked(path, root, true)
    }

    fn open_checked(path: &Path, root: &Path, check_vcs: bool) -> std::io::Result<Self> {
        let refused =
            |reason: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason);
        let name = path
            .file_name()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
            })?
            .to_os_string();
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let outside = || refused(format!("it resolves outside {}", root.display()));
        let real_root = fs::canonicalize(root).map_err(|_| outside())?;
        let real_parent = resolve(parent).ok_or_else(outside)?;
        let rel = real_parent
            .strip_prefix(&real_root)
            .map_err(|_| outside())?;
        if check_vcs
            && let Some(reason) =
                version_control_refusal(&real_parent.join(&name), &rel.join(&name))
        {
            return Err(refused(reason));
        }
        let dir = ConfinedDir::open(&real_root)?.descend(rel, true)?;
        Ok(Self { dir, name })
    }

    /// The physical path the file is written at.
    pub(crate) fn real_path(&self) -> PathBuf {
        self.dir.path().join(&self.name)
    }

    pub(crate) fn name(&self) -> &OsStr {
        &self.name
    }

    /// What is at the target now, without following a link.
    pub(crate) fn existing(&self) -> std::io::Result<Existing> {
        match self.dir.kind(&self.name)? {
            EntryKind::Missing => Ok(Existing::Missing),
            EntryKind::Symlink => Ok(Existing::Link),
            EntryKind::File => match self.dir.open_regular(&self.name)? {
                Some(file) => Ok(Existing::File(file)),
                None => Ok(Existing::Missing),
            },
            EntryKind::Dir | EntryKind::Other => {
                Err(std::io::Error::other("it exists and is not a regular file"))
            }
        }
    }

    /// Replace the target with `contents` (see [`replace_entry`]).
    pub(crate) fn replace(&self, contents: &[u8]) -> std::io::Result<()> {
        if matches!(
            self.dir.kind(&self.name)?,
            EntryKind::Dir | EntryKind::Other
        ) {
            return Err(std::io::Error::other("it exists and is not a regular file"));
        }
        replace_entry(&self.dir, &self.name, contents)
    }

    /// Replace the target with a new, empty file and return it for writing.
    /// The new file takes the target's place before anything is written, so
    /// a link or hard link at the target is never written through.
    pub(crate) fn create(&self) -> std::io::Result<fs::File> {
        let (file, temp) = self.dir.create_temp(&self.name)?;
        if let Err(error) = self.dir.rename(&temp, &self.name) {
            let _ = self.dir.remove_file(&temp);
            return Err(error);
        }
        Ok(file)
    }

    /// Refuse to replace a regular file at the target unless it holds an
    /// earlier rsigma run's output or the operator allowed it. `prior`
    /// recognizes that output from the open file or the files around it,
    /// such as its content or a manifest next to it; the [`artifacts`]
    /// registry recognizes a file whose contents are unchanged since rsigma
    /// wrote them. A missing file or a symlink is always replaced.
    pub(crate) fn check_replace(
        &self,
        allow_overwrite: bool,
        prior: impl FnOnce(&Self, &mut fs::File) -> bool,
    ) -> Result<(), String> {
        let display = self.real_path();
        let mut file = match self.existing() {
            Ok(Existing::Missing | Existing::Link) => return Ok(()),
            Ok(Existing::File(file)) => file,
            Err(error) => return Err(format!("cannot replace {}: {error}", display.display())),
        };
        if allow_overwrite || artifacts::holds_recorded(&display, &mut file) {
            return Ok(());
        }
        if std::io::Seek::rewind(&mut file).is_ok() && prior(self, &mut file) {
            return Ok(());
        }
        Err(format!(
            "refusing to replace {}: it exists and was not written by rsigma; remove it, or set global.allow_project_overwrite: true in --config, the user or system config, or RSIGMA_GLOBAL__ALLOW_PROJECT_OVERWRITE",
            display.display()
        ))
    }

    /// Read the regular file `name` in the target's directory, up to
    /// `limit` bytes. `None` when it is missing, a link, or larger.
    pub(crate) fn read_sibling(&self, name: &OsStr, limit: u64) -> Option<Vec<u8>> {
        let file = self.dir.open_regular(name).ok()??;
        let mut contents = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, limit + 1), &mut contents)
            .ok()?;
        (contents.len() as u64 <= limit).then_some(contents)
    }
}

/// Replace the entry `name` in `dir` with `contents`: write a temporary file
/// in `dir`, keep the permissions of a regular file being replaced, and
/// rename it over the entry. A symlink there is replaced, not followed.
pub(crate) fn replace_entry(
    dir: &ConfinedDir,
    name: &OsStr,
    contents: &[u8],
) -> std::io::Result<()> {
    let permissions = match dir.kind(name)? {
        EntryKind::File => match dir.open_regular(name)? {
            Some(file) => Some(file.metadata()?.permissions()),
            None => None,
        },
        _ => None,
    };
    let (mut file, temp) = dir.create_temp(name)?;
    let result = (|| {
        file.write_all(contents)?;
        file.sync_all()?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        drop(file);
        dir.rename(&temp, name)
    })();
    if result.is_err() {
        let _ = dir.remove_file(&temp);
    }
    result
}

/// Whether the regular file `name` in `dir` holds exactly `contents`. A
/// symlink there never does.
pub(crate) fn entry_holds(dir: &ConfinedDir, name: &OsStr, contents: &[u8]) -> bool {
    let Ok(Some(file)) = dir.open_regular(name) else {
        return false;
    };
    let mut existing = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, contents.len() as u64 + 1),
        &mut existing,
    )
    .is_ok()
        && existing == contents
}

/// Open the directory `dir` for writing, creating it and any missing parents.
/// With `root` (the project a config file named `dir` from), `dir` must stay
/// inside it and out of version-control metadata (see
/// [`project_write_refusal`]), and every directory below `root` is opened
/// without following links; otherwise `dir` is opened where it resolves.
pub(crate) fn open_output_dir(dir: &Path, root: Option<&Path>) -> std::io::Result<ConfinedDir> {
    let Some(root) = root else {
        fs::create_dir_all(dir)?;
        return ConfinedDir::open(&fs::canonicalize(dir)?);
    };
    let refused =
        |reason: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason);
    if let Some(reason) = project_write_refusal(dir, root) {
        return Err(refused(reason));
    }
    let real_root = fs::canonicalize(root)?;
    let real =
        resolve(dir).ok_or_else(|| refused(format!("it resolves outside {}", root.display())))?;
    let rel = real
        .strip_prefix(&real_root)
        .map_err(|_| refused(format!("it resolves outside {}", root.display())))?;
    ConfinedDir::open(&real_root)?.descend(rel, true)
}

/// Files rsigma wrote at paths a project config chose, keyed by path and
/// recorded with a SHA-256 of their contents. A later run may replace such a
/// file while its contents are unchanged. The registry lives in the user's
/// state directory, which a checkout cannot write.
pub(crate) mod artifacts {
    use std::io::Read;
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};

    fn hex(digest: impl AsRef<[u8]>) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = digest.as_ref();
        let mut out = String::with_capacity(digest.len() * 2);
        for byte in digest {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    #[cfg(test)]
    thread_local! {
        pub(crate) static TEST_REGISTRY: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
    }

    /// `$XDG_STATE_HOME/rsigma/artifacts`, or `~/.local/state/rsigma/artifacts`
    /// (the local application data directory on Windows).
    fn registry_dir() -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(dir) = TEST_REGISTRY.with(|dir| dir.borrow().clone()) {
            return Some(dir);
        }
        if let Some(state) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(state).join("rsigma").join("artifacts"));
        }
        #[cfg(windows)]
        {
            dirs::data_local_dir().map(|dir| dir.join("rsigma").join("artifacts"))
        }
        #[cfg(not(windows))]
        {
            dirs::home_dir().map(|home| home.join(".local/state/rsigma/artifacts"))
        }
    }

    fn record_path(real: &Path) -> Option<PathBuf> {
        let key = hex(Sha256::digest(real.as_os_str().as_encoded_bytes()));
        registry_dir().map(|dir| dir.join(key))
    }

    /// A running SHA-256 of what was written to an output.
    #[derive(Default, Clone)]
    pub(crate) struct Hasher(Sha256);

    impl Hasher {
        pub(crate) fn update(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }

        pub(crate) fn finish(self) -> String {
            hex(self.0.finalize())
        }
    }

    /// The SHA-256 of `contents`.
    pub(crate) fn digest(contents: &[u8]) -> String {
        hex(Sha256::digest(contents))
    }

    /// Record that rsigma wrote `digest` at `real`. Best effort: without a
    /// state directory a later run refuses to replace the file instead.
    pub(crate) fn record(real: &Path, digest: &str) {
        let Some(path) = record_path(real) else {
            return;
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = super::atomic_write(&path, &format!("{digest}\n{}\n", real.display()));
    }

    /// Whether `file`, open at `real`, still holds what rsigma recorded
    /// writing there.
    pub(crate) fn holds_recorded(real: &Path, file: &mut std::fs::File) -> bool {
        let Some(recorded) = record_path(real)
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|text| text.lines().next().map(str::to_string))
        else {
            return false;
        };
        let mut hasher = Hasher::default();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => hasher.update(&buffer[..read]),
                Err(_) => return false,
            }
        }
        hasher.finish() == recorded
    }
}
/// `path` with `suffix` appended to its final component, such as the
/// `<output>.manifest.json` written next to a conversion output.
pub(crate) fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_confined(path: &Path, contents: &str, root: &Path) -> std::io::Result<()> {
        ProjectTarget::open(path, root)?.replace(contents.as_bytes())
    }

    #[test]
    fn path_within_folds_dot_segments() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("sub")).unwrap();
        assert!(path_within(root, root));
        assert!(path_within(&root.join("sub/./x"), root));
        assert!(path_within(&root.join("sub/../x"), root));
        assert!(path_within(&root.join("new/dirs/../x"), root));
        assert!(!path_within(&root.join("sub/../../x"), root));
        assert!(!path_within(&root.join("new/../../x"), root));
        assert!(!path_within(root.parent().unwrap(), root));
    }

    #[test]
    fn path_within_rejects_a_sibling_with_a_shared_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        let sibling = dir.path().join("project-evil");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        assert!(!path_within(&sibling.join("x"), &project));
    }

    #[cfg(unix)]
    #[test]
    fn path_within_follows_symlinks_after_a_missing_component() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
        assert!(!path_within(&root.join("link"), root));
        assert!(!path_within(&root.join("link/new/file"), root));
        assert!(!path_within(&root.join("missing/../link/file"), root));
        assert!(!path_within(&root.join("link/missing/../../escaped"), root));

        fs::create_dir(outside.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("sub"), root.join("deep")).unwrap();
        assert!(!path_within(&root.join("deep/../x"), root));
    }

    #[cfg(unix)]
    #[test]
    fn path_within_accepts_a_symlink_that_stays_inside() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
        assert!(path_within(&root.join("alias/file"), root));
        let linked_root = tempfile::tempdir().unwrap();
        let alias_root = linked_root.path().join("alias-root");
        std::os::unix::fs::symlink(root, &alias_root).unwrap();
        assert!(path_within(&root.join("real/file"), &alias_root));
    }

    #[cfg(windows)]
    #[test]
    fn path_within_judges_windows_path_forms() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let text = root.display().to_string();
        assert!(path_within(Path::new(&text.to_uppercase()), root));
        assert!(path_within(
            Path::new(&format!("{}\\NEW\\file.txt", text.to_lowercase())),
            root
        ));
        assert!(path_within(
            Path::new(&format!("{text}/forward/slash")),
            root
        ));
        assert!(path_within(
            Path::new(&format!(r"\\?\{text}\verbatim.txt")),
            root
        ));
        assert!(!path_within(
            Path::new(&format!(r"\\?\{text}\..\verbatim.txt")),
            root
        ));
        assert!(!path_within(
            Path::new(&format!(r"{text}\sub\..\..\x")),
            root
        ));
        assert!(!path_within(Path::new(r"\\.\pipe\rsigma"), root));
        assert!(!path_within(Path::new(r"\rooted\file"), root));
        let other_drive = if text.starts_with(['Z', 'z']) {
            "Y:"
        } else {
            "Z:"
        };
        assert!(!path_within(Path::new(&format!(r"{other_drive}\x")), root));
        assert!(!path_within(Path::new(&format!("{other_drive}x")), root));
    }

    #[test]
    fn write_confined_creates_missing_directories_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b/c.txt");
        write_confined(&path, "x", dir.path()).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), "x");
    }

    #[test]
    fn write_confined_refuses_a_path_outside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let error = write_confined(&root.join("../escape/x.txt"), "x", &root).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!dir.path().join("escape").exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_confined_refuses_a_symlinked_parent_and_replaces_a_symlinked_file() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
        assert!(write_confined(&root.join("link/new/x.txt"), "x", root).is_err());
        assert!(fs::read_dir(outside.path()).unwrap().next().is_none());

        let target = root.join("target.txt");
        fs::write(&target, "kept").unwrap();
        std::os::unix::fs::symlink(&target, root.join("alias.txt")).unwrap();
        write_confined(&root.join("alias.txt"), "new", root).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "kept");
        assert!(
            fs::symlink_metadata(root.join("alias.txt"))
                .unwrap()
                .is_file()
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_confined_keeps_permissions_of_a_regular_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.txt");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        write_confined(&path, "new", dir.path()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_resolves_to_its_missing_target() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::os::unix::fs::symlink(outside.path().join("victim"), root.join("out.ndjson")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("a/b"), root.join("deep")).unwrap();
        std::os::unix::fs::symlink("inside-target", root.join("relative")).unwrap();
        std::os::unix::fs::symlink(root.join("loop-b"), root.join("loop-a")).unwrap();
        std::os::unix::fs::symlink(root.join("loop-a"), root.join("loop-b")).unwrap();
        assert!(!path_within(&root.join("out.ndjson"), root));
        assert!(!path_within(&root.join("deep/x"), root));
        assert!(!path_within(&root.join("deep/../x"), root));
        assert!(path_within(&root.join("relative"), root));
        assert!(!path_within(&root.join("loop-a"), root));
        assert_eq!(
            resolve(&root.join("out.ndjson")),
            Some(fs::canonicalize(outside.path()).unwrap().join("victim"))
        );
        assert!(fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    #[test]
    fn project_writes_into_version_control_metadata_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".git/hooks")).unwrap();
        fs::create_dir_all(root.join("sub")).unwrap();
        for target in [
            ".git/config",
            ".git/hooks/pre-commit",
            "sub/../.git/x",
            ".GIT/x",
            ".git",
            "a/.hg/b",
            "a/.svn",
        ] {
            let reason = project_write_refusal(&root.join(target), root);
            assert_eq!(
                reason.as_deref(),
                Some("it is inside version-control metadata"),
                "{target}"
            );
            assert!(
                ProjectTarget::open(&root.join(target), root).is_err(),
                "{target}"
            );
        }
        assert_eq!(
            project_write_refusal(&root.join("build/.gitignore"), root),
            None
        );
        assert!(
            project_write_refusal(&root.join("../x"), root)
                .is_some_and(|reason| reason.starts_with("it resolves outside"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_into_version_control_metadata_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink(root.join(".git/hooks"), root.join("hooks")).unwrap();
        std::os::unix::fs::symlink(root.join(".git/config"), root.join("config")).unwrap();
        assert!(project_write_refusal(&root.join("hooks/pre-commit"), root).is_some());
        assert!(project_write_refusal(&root.join("config"), root).is_some());
        assert!(write_confined(&root.join("hooks/pre-commit"), "x", root).is_err());
        assert!(!root.join(".git/hooks/pre-commit").exists());
    }

    #[test]
    fn a_gitdir_pointer_protects_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("worktree")).unwrap();
        fs::create_dir_all(root.join("store/hooks")).unwrap();
        fs::write(root.join("worktree/.git"), "gitdir: ../store\n").unwrap();
        let reason = project_write_refusal(&root.join("worktree/../store/hooks/x"), root);
        assert_eq!(reason, None, "no pointer above store/");
        fs::write(root.join(".git"), "gitdir: store\n").unwrap();
        assert!(
            project_write_refusal(&root.join("store/hooks/pre-commit"), root)
                .is_some_and(|reason| reason.contains("points at"))
        );
        assert_eq!(
            project_write_refusal(&root.join("worktree/out.txt"), root),
            None
        );
    }

    #[test]
    fn a_repository_directory_under_another_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("meta/objects")).unwrap();
        fs::create_dir_all(root.join("meta/hooks")).unwrap();
        fs::write(root.join("meta/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(root.join("other")).unwrap();
        fs::write(root.join("other/.git"), "gitdir: ../meta\n").unwrap();
        assert!(
            project_write_refusal(&root.join("meta/hooks/pre-commit"), root)
                .is_some_and(|reason| reason.contains("is a Git repository directory"))
        );
        fs::create_dir_all(root.join("wt")).unwrap();
        fs::write(root.join("wt/HEAD"), "x").unwrap();
        fs::write(root.join("wt/commondir"), "..").unwrap();
        assert!(project_write_refusal(&root.join("wt/config.worktree"), root).is_some());
        assert_eq!(
            project_write_refusal(&root.join("other/out.txt"), root),
            None
        );
    }

    #[test]
    fn project_targets_refuse_to_replace_files_rsigma_did_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        artifacts::TEST_REGISTRY.with(|dir| *dir.borrow_mut() = Some(state.path().to_path_buf()));
        let root = dir.path();
        let path = root.join("notes.txt");
        fs::write(&path, "mine").unwrap();
        let target = ProjectTarget::open(&path, root).unwrap();
        let error = target.check_replace(false, |_, _| false).unwrap_err();
        assert!(error.starts_with("refusing to replace"), "{error}");
        assert!(target.check_replace(true, |_, _| false).is_ok());
        assert!(target.check_replace(false, |_, _| true).is_ok());
        assert_eq!(fs::read_to_string(&path).unwrap(), "mine");

        let fresh = ProjectTarget::open(&root.join("new/out.txt"), root).unwrap();
        assert!(fresh.check_replace(false, |_, _| false).is_ok());
        fresh.replace(b"generated").unwrap();
        artifacts::record(&fresh.real_path(), &artifacts::digest(b"generated"));
        assert!(fresh.check_replace(false, |_, _| false).is_ok());
        fs::write(root.join("new/out.txt"), "edited").unwrap();
        assert!(fresh.check_replace(false, |_, _| false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn project_target_create_replaces_a_hard_link_instead_of_writing_through_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(outside.path().join("victim"), "kept").unwrap();
        fs::hard_link(outside.path().join("victim"), root.join("out.ndjson")).unwrap();
        let target = ProjectTarget::open(&root.join("out.ndjson"), root).unwrap();
        let mut file = target.create().unwrap();
        file.write_all(b"new").unwrap();
        drop(file);
        assert_eq!(
            fs::read_to_string(outside.path().join("victim")).unwrap(),
            "kept"
        );
        assert_eq!(fs::read_to_string(root.join("out.ndjson")).unwrap(), "new");
    }

    #[test]
    fn with_suffix_appends_to_the_file_name() {
        assert_eq!(
            with_suffix(Path::new("build/q.sql"), ".manifest.json"),
            PathBuf::from("build/q.sql.manifest.json")
        );
    }
}
