//! A directory held open while files are written into it.
//!
//! Each directory below the root is opened without following links, and the
//! files inside are created, renamed, and removed relative to that open
//! directory. A directory swapped for a symlink after a path was checked
//! therefore cannot redirect the write. On Unix the operations go through
//! the directory's descriptor (`openat`, `renameat`, `unlinkat`); on Windows
//! every directory on the chain stays open without delete sharing, so none of
//! them can be renamed or replaced until the handles close.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// What a directory entry is, without following it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Missing,
    File,
    Symlink,
    Dir,
    Other,
}

/// An open directory that files are written into.
pub(crate) struct ConfinedDir {
    /// The directory's physical location, for messages and Windows paths.
    path: PathBuf,
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    #[cfg(windows)]
    chain: Vec<std::sync::Arc<File>>,
}

impl ConfinedDir {
    /// Open the directory at `real`, a canonical path. Links in `real` itself
    /// are followed: only the directories opened below it are confined.
    pub(crate) fn open(real: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let fd = sys::open_dir(None, real.as_os_str(), true)?;
            Ok(Self {
                path: real.to_path_buf(),
                fd,
            })
        }
        #[cfg(windows)]
        {
            let handle = sys::open_dir(real, true)?;
            Ok(Self {
                path: real.to_path_buf(),
                chain: vec![std::sync::Arc::new(handle)],
            })
        }
    }

    /// Open `rel`, a relative path of plain names, below this directory,
    /// creating missing directories when `create` is set.
    pub(crate) fn descend(&self, rel: &Path, create: bool) -> io::Result<Self> {
        let mut dir = self.duplicate()?;
        for component in rel.components() {
            match component {
                Component::Normal(name) => dir = dir.child(name, create)?,
                Component::CurDir => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} is not a plain relative path", rel.display()),
                    ));
                }
            }
        }
        Ok(dir)
    }

    fn duplicate(&self) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                path: self.path.clone(),
                fd: self.fd.try_clone()?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                path: self.path.clone(),
                chain: self.chain.clone(),
            })
        }
    }

    /// The directory's physical location.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Open the directory `name` inside this one without following a link
    /// there, creating it first when `create` is set.
    pub(crate) fn child(&self, name: &OsStr, create: bool) -> io::Result<Self> {
        let path = self.path.join(name);
        #[cfg(unix)]
        {
            if create {
                sys::make_dir(&self.fd, name)?;
            }
            let fd = sys::open_dir(Some(&self.fd), name, false)
                .map_err(|error| not_a_directory(&path, error))?;
            Ok(Self { path, fd })
        }
        #[cfg(windows)]
        {
            if create {
                match std::fs::create_dir(&path) {
                    Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                        return Err(error);
                    }
                    _ => {}
                }
            }
            let handle =
                sys::open_dir(&path, false).map_err(|error| not_a_directory(&path, error))?;
            let mut chain = self.chain.clone();
            chain.push(std::sync::Arc::new(handle));
            Ok(Self { path, chain })
        }
    }

    /// What `name` is, without following a link.
    pub(crate) fn kind(&self, name: &OsStr) -> io::Result<EntryKind> {
        #[cfg(unix)]
        {
            sys::kind(&self.fd, name)
        }
        #[cfg(windows)]
        {
            match std::fs::symlink_metadata(self.path.join(name)) {
                Ok(metadata) => Ok(kind_of(metadata.file_type())),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(EntryKind::Missing),
                Err(error) => Err(error),
            }
        }
    }

    /// Open the regular file `name` for reading. `None` when nothing is
    /// there; an error when the entry is a link or not a regular file.
    pub(crate) fn open_regular(&self, name: &OsStr) -> io::Result<Option<File>> {
        #[cfg(unix)]
        {
            sys::open_regular(&self.fd, name)
        }
        #[cfg(windows)]
        {
            sys::open_regular(&self.path.join(name))
        }
    }

    /// Create a new, empty temporary file next to where `name` will go.
    pub(crate) fn create_temp(&self, name: &OsStr) -> io::Result<(File, OsString)> {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut temp = OsString::from(".");
        temp.push(name);
        temp.push(format!(".rsigma-{}-{counter}.tmp", std::process::id()));
        #[cfg(unix)]
        let file = sys::create_new(&self.fd, &temp)?;
        #[cfg(windows)]
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path.join(&temp))?;
        Ok((file, temp))
    }

    /// Rename `from` to `to` inside this directory, replacing whatever entry
    /// `to` names (a link there is replaced, not followed).
    pub(crate) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        #[cfg(unix)]
        {
            sys::rename(&self.fd, from, to)
        }
        #[cfg(windows)]
        {
            std::fs::rename(self.path.join(from), self.path.join(to))
        }
    }

    /// Remove the file or link `name` from this directory.
    pub(crate) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        #[cfg(unix)]
        {
            sys::unlink(&self.fd, name)
        }
        #[cfg(windows)]
        {
            std::fs::remove_file(self.path.join(name))
        }
    }

    /// The names in this directory. Each one is checked again with
    /// [`Self::kind`] before it is acted on.
    pub(crate) fn names(&self) -> io::Result<Vec<OsString>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&self.path)? {
            names.push(entry?.file_name());
        }
        names.sort();
        Ok(names)
    }
}

fn not_a_directory(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "{} is not a directory inside the confined tree ({error})",
            path.display()
        ),
    )
}

#[cfg(windows)]
fn kind_of(file_type: std::fs::FileType) -> EntryKind {
    if file_type.is_symlink() {
        EntryKind::Symlink
    } else if file_type.is_dir() {
        EntryKind::Dir
    } else if file_type.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

#[cfg(unix)]
mod sys {
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    use super::EntryKind;

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
    }

    fn check(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    /// Open a directory relative to `parent` (or the current directory when
    /// `None`). `follow` allows a link at `name`.
    pub(super) fn open_dir(
        parent: Option<&OwnedFd>,
        name: &OsStr,
        follow: bool,
    ) -> io::Result<OwnedFd> {
        let name = c_name(name)?;
        let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        if !follow {
            flags |= libc::O_NOFOLLOW;
        }
        let dirfd = parent.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
        // SAFETY: `name` is NUL-terminated and `dirfd` is open or AT_FDCWD.
        let fd = check(unsafe { libc::openat(dirfd, name.as_ptr(), flags) })?;
        // SAFETY: openat returned a new descriptor this function owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn make_dir(parent: &OwnedFd, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: `name` is NUL-terminated and `parent` is an open directory.
        match check(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o777) }) {
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            other => other.map(drop),
        }
    }

    pub(super) fn kind(parent: &OwnedFd, name: &OsStr) -> io::Result<EntryKind> {
        let name = c_name(name)?;
        // SAFETY: an all-zero stat is a valid value for fstatat to fill.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: every pointer is valid for the call.
        let result = unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::NotFound {
                Ok(EntryKind::Missing)
            } else {
                Err(error)
            };
        }
        Ok(match stat.st_mode & libc::S_IFMT {
            libc::S_IFREG => EntryKind::File,
            libc::S_IFLNK => EntryKind::Symlink,
            libc::S_IFDIR => EntryKind::Dir,
            _ => EntryKind::Other,
        })
    }

    pub(super) fn open_regular(parent: &OwnedFd, name: &OsStr) -> io::Result<Option<File>> {
        let c = c_name(name)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: `c` is NUL-terminated and `parent` is an open directory.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), c.as_ptr(), flags) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::ENOENT) => Ok(None),
                Some(libc::ELOOP) => Err(io::Error::other("it is a symbolic link")),
                _ => Err(error),
            };
        }
        // SAFETY: openat returned a new descriptor this function owns.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("it is not a regular file"));
        }
        Ok(Some(file))
    }

    pub(super) fn create_new(parent: &OwnedFd, name: &OsStr) -> io::Result<File> {
        let name = c_name(name)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `name` is NUL-terminated and `parent` is an open directory.
        let fd = check(unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags,
                0o666 as libc::c_uint,
            )
        })?;
        // SAFETY: openat returned a new descriptor this function owns.
        Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub(super) fn rename(parent: &OwnedFd, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let from = c_name(from)?;
        let to = c_name(to)?;
        let fd = parent.as_raw_fd();
        // SAFETY: both names are NUL-terminated and `fd` is an open directory.
        check(unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) }).map(drop)
    }

    pub(super) fn unlink(parent: &OwnedFd, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: `name` is NUL-terminated and `parent` is an open directory.
        check(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) }).map(drop)
    }
}

#[cfg(windows)]
mod sys {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    /// Open a directory handle that does not share delete access, so the
    /// directory cannot be renamed or removed while it is open. `follow`
    /// allows a link or junction at `path`.
    pub(super) fn open_dir(path: &Path, follow: bool) -> io::Result<File> {
        let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
        if !follow {
            flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        }
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(flags)
            .open(path)?;
        let metadata = handle.metadata()?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(io::Error::other("it is a link or not a directory"));
        }
        Ok(handle)
    }

    pub(super) fn open_regular(path: &Path) -> io::Result<Option<File>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if metadata.file_type().is_symlink() {
            return Err(io::Error::other("it is a symbolic link"));
        }
        if !metadata.is_file() {
            return Err(io::Error::other("it is not a regular file"));
        }
        Ok(Some(file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn files_are_created_renamed_and_removed_inside_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let root = ConfinedDir::open(&real).unwrap();
        let sub = root.descend(Path::new("a/b"), true).unwrap();
        assert_eq!(sub.path(), real.join("a/b"));
        let (mut file, temp) = sub.create_temp(OsStr::new("x.txt")).unwrap();
        file.write_all(b"hello").unwrap();
        drop(file);
        sub.rename(&temp, OsStr::new("x.txt")).unwrap();
        assert_eq!(sub.kind(OsStr::new("x.txt")).unwrap(), EntryKind::File);
        let mut text = String::new();
        sub.open_regular(OsStr::new("x.txt"))
            .unwrap()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "hello");
        assert_eq!(sub.names().unwrap(), [OsString::from("x.txt")]);
        sub.remove_file(OsStr::new("x.txt")).unwrap();
        assert_eq!(sub.kind(OsStr::new("x.txt")).unwrap(), EntryKind::Missing);
        assert!(sub.open_regular(OsStr::new("x.txt")).unwrap().is_none());
    }

    #[test]
    fn descend_refuses_parent_components() {
        let dir = tempfile::tempdir().unwrap();
        let root = ConfinedDir::open(&std::fs::canonicalize(dir.path()).unwrap()).unwrap();
        assert!(root.descend(Path::new("a/../b"), true).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_directory_is_not_entered() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let root = ConfinedDir::open(&std::fs::canonicalize(dir.path()).unwrap()).unwrap();
        assert!(root.descend(Path::new("link/new"), true).is_err());
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
        assert_eq!(root.kind(OsStr::new("link")).unwrap(), EntryKind::Symlink);
        std::fs::write(outside.path().join("f"), "x").unwrap();
        std::os::unix::fs::symlink(outside.path().join("f"), dir.path().join("file")).unwrap();
        assert!(root.open_regular(OsStr::new("file")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_swapped_for_a_link_after_opening_keeps_writes_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let root = ConfinedDir::open(&real).unwrap();
        let build = root.descend(Path::new("build"), true).unwrap();
        std::fs::rename(real.join("build"), real.join("moved")).unwrap();
        std::os::unix::fs::symlink(outside.path(), real.join("build")).unwrap();
        let (file, temp) = build.create_temp(OsStr::new("q.txt")).unwrap();
        drop(file);
        build.rename(&temp, OsStr::new("q.txt")).unwrap();
        assert!(real.join("moved/q.txt").is_file());
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn a_held_directory_cannot_be_renamed() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let root = ConfinedDir::open(&real).unwrap();
        let _build = root.descend(Path::new("build"), true).unwrap();
        assert!(std::fs::rename(real.join("build"), real.join("moved")).is_err());
    }
}
