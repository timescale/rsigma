//! Files rsigma wrote at paths a project config chose, keyed by path and
//! recorded with a SHA-256 of their contents. A later run may replace or
//! remove such a file while its contents are unchanged; nothing the
//! checkout holds, such as a manifest or lockfile, counts as that evidence.
//!
//! The registry lives in the user's state directory, which a checkout cannot
//! write: one record per file, named by the SHA-256 of the file's physical
//! path, so concurrent runs never lose each other's records. Records and
//! their directory are private to the user on Unix.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use super::ConfinedDir;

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

/// Point this thread's registry at `dir` for the rest of a test.
#[cfg(test)]
pub(crate) fn use_test_registry(dir: &Path) {
    TEST_REGISTRY.with(|registry| *registry.borrow_mut() = Some(dir.to_path_buf()));
}

/// Unit tests never touch the developer's state directory: each thread may
/// point the registry somewhere with [`use_test_registry`], and the rest
/// share a scratch directory for the process.
#[cfg(test)]
fn registry_dir() -> Option<PathBuf> {
    Some(
        TEST_REGISTRY
            .with(|dir| dir.borrow().clone())
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("rsigma-test-artifacts-{}", std::process::id()))
            }),
    )
}

/// `$XDG_STATE_HOME/rsigma/artifacts`, or `~/.local/state/rsigma/artifacts`
/// (the local application data directory on Windows).
#[cfg(not(test))]
fn registry_dir() -> Option<PathBuf> {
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

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("record path has no parent"))?;
    create_private_dir(dir)?;
    let temporary = dir.join(format!(
        ".{}.{}-{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Record that rsigma wrote `digest` at `real`, the file's physical path.
/// Best effort: without a state directory a later run refuses to replace
/// the file instead.
pub(crate) fn record(real: &Path, digest: &str) {
    if let Some(path) = record_path(real) {
        let _ = write_private(&path, format!("{digest}\n{}\n", real.display()).as_bytes());
    }
}

/// Drop the record for `real` after rsigma removed the file.
pub(crate) fn forget(real: &Path) {
    if let Some(path) = record_path(real) {
        let _ = fs::remove_file(path);
    }
}

/// Whether `file`, open at `real`, still holds what rsigma recorded
/// writing there.
pub(crate) fn holds_recorded(real: &Path, file: &mut fs::File) -> bool {
    let Some(recorded) = record_path(real)
        .and_then(|path| fs::read_to_string(path).ok())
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

/// Whether the regular file `name` in `dir` still holds what rsigma
/// recorded writing there. A link or anything else there never does.
pub(crate) fn is_ours(dir: &ConfinedDir, name: &std::ffi::OsStr) -> bool {
    match dir.open_regular(name) {
        Ok(Some(mut file)) => holds_recorded(&dir.path().join(name), &mut file),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_matches_only_the_contents_it_was_made_for() {
        let state = tempfile::tempdir().unwrap();
        use_test_registry(state.path());
        let dir = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(dir.path()).unwrap();
        let confined = ConfinedDir::open(&real).unwrap();
        let name = std::ffi::OsStr::new("out.txt");
        fs::write(real.join(name), "generated").unwrap();
        assert!(!is_ours(&confined, name));
        record(&real.join(name), &digest(b"generated"));
        assert!(is_ours(&confined, name));
        fs::write(real.join(name), "edited").unwrap();
        assert!(!is_ours(&confined, name));
        record(&real.join(name), &digest(b"edited"));
        assert!(is_ours(&confined, name));
        forget(&real.join(name));
        assert!(!is_ours(&confined, name));
    }

    #[cfg(unix)]
    #[test]
    fn records_are_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let state = tempfile::tempdir().unwrap();
        let registry = state.path().join("rsigma/artifacts");
        use_test_registry(&registry);
        record(Path::new("/srv/out.txt"), &digest(b"x"));
        let record = record_path(Path::new("/srv/out.txt")).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&record), 0o600);
        assert_eq!(mode(&registry), 0o700);
    }
}
