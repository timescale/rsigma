//! Buffered CLI output files and path identity for those files.
//!
//! Compare existing files by identity and resolve the existing prefix of
//! future outputs so a new file under a corpus directory still counts.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use crate::fsutil::{ProjectTarget, artifacts};

/// Where an output path came from, when a project config file named it.
#[derive(Debug, Clone)]
pub(crate) struct ProjectOutput {
    /// The directory holding that project file.
    pub root: PathBuf,
    /// `global.allow_project_overwrite` from an operator layer.
    pub allow_overwrite: bool,
}

impl ProjectOutput {
    /// The project an output came from, given the root
    /// [`crate::config::RsigmaConfigPartial::origin`] recorded for it.
    pub(crate) fn from_origin(
        root: Option<PathBuf>,
        global: Option<&crate::config::GlobalPartial>,
    ) -> Option<Self> {
        root.map(|root| Self {
            root,
            allow_overwrite: global
                .and_then(|g| g.allow_project_overwrite)
                .unwrap_or(false),
        })
    }
}

/// Buffered destination. A write failure exits with
/// [`crate::exit_code::CONFIG_ERROR`] so a truncated file never looks like a
/// successful run.
pub(crate) struct OutputFile {
    path: PathBuf,
    pub(crate) writer: BufWriter<OutputSink>,
}

/// The file behind an [`OutputFile`]. For a path a project config named, it
/// hashes what is written and records the result in the artifact registry
/// on every flush, so the next run may replace the file.
pub(crate) struct OutputSink {
    file: File,
    record: Option<(PathBuf, artifacts::Hasher)>,
}

impl Write for OutputSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.file.write(buf)?;
        if let Some((_, hasher)) = &mut self.record {
            hasher.update(&buf[..written]);
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()?;
        if let Some((path, hasher)) = &self.record {
            artifacts::record(path, &hasher.clone().finish());
        }
        Ok(())
    }
}

impl OutputFile {
    pub(crate) fn create(path: PathBuf) -> Self {
        match File::create(&path) {
            Ok(file) => Self {
                path,
                writer: BufWriter::new(OutputSink { file, record: None }),
            },
            Err(e) => {
                eprintln!("error: cannot create output file '{}': {e}", path.display());
                std::process::exit(crate::exit_code::CONFIG_ERROR);
            }
        }
    }

    /// Create `path`: through [`Self::create_in_project`] when a project
    /// config file named it, as given otherwise.
    pub(crate) fn open(path: PathBuf, project: Option<&ProjectOutput>) -> Self {
        match project {
            Some(project) => Self::create_in_project(path, &project.root, project.allow_overwrite),
            None => Self::create(path),
        }
    }

    /// Create `path`, which a project config file under `root` named. The
    /// path must stay inside `root` and out of version-control metadata, a
    /// link there is replaced instead of followed, and an existing file is
    /// replaced only when it holds rsigma results (see
    /// [`crate::fsutil::project_files::holds_rsigma_results`]), rsigma
    /// recorded writing it, or `allow_overwrite` is set.
    pub(crate) fn create_in_project(path: PathBuf, root: &Path, allow_overwrite: bool) -> Self {
        let fail = |message: String| -> ! {
            eprintln!(
                "error: cannot create output file '{}': {message}",
                path.display()
            );
            std::process::exit(crate::exit_code::CONFIG_ERROR);
        };
        let target = ProjectTarget::open(&path, root).unwrap_or_else(|e| fail(e.to_string()));
        if let Err(message) = target.check_replace(allow_overwrite, None, |file| {
            crate::fsutil::project_files::holds_rsigma_results(file)
        }) {
            fail(message);
        }
        let file = target.create().unwrap_or_else(|e| fail(e.to_string()));
        let mut sink = OutputSink {
            file,
            record: Some((target.real_path(), artifacts::Hasher::default())),
        };
        if let Err(e) = sink.flush() {
            fail(e.to_string());
        }
        Self {
            path,
            writer: BufWriter::new(sink),
        }
    }

    pub(crate) fn check(&self, result: io::Result<()>) {
        if let Err(e) = result {
            eprintln!(
                "error: failed to write output file '{}': {e}",
                self.path.display()
            );
            std::process::exit(crate::exit_code::CONFIG_ERROR);
        }
    }
}

/// `true` when both paths name the same file, including hard links.
pub(crate) fn same_output_path(a: &Path, b: &Path) -> bool {
    // A handle-based comparison would block on a FIFO or steal its writer.
    #[cfg(unix)]
    if let (Ok(a), Ok(b)) = (a.metadata(), b.metadata()) {
        use std::os::unix::fs::MetadataExt;
        return a.dev() == b.dev() && a.ino() == b.ino();
    }
    #[cfg(not(unix))]
    if a.is_file() && b.is_file() && same_file::is_same_file(a, b).unwrap_or(false) {
        return true;
    }
    resolve_output_path(a) == resolve_output_path(b)
}

/// `true` when `file` is a path inside the directory `dir`.
///
/// A file that does not exist yet still counts, so creating it would add a
/// new file to a directory that is about to be walked.
pub(crate) fn output_path_is_inside(file: &Path, dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let dir = resolve_output_path(dir);
    let target = resolve_output_path(file);
    (target.starts_with(&dir) && target != dir)
        || file
            .parent()
            .is_some_and(|parent| resolve_output_path(parent).starts_with(&dir))
}

fn resolve_output_path(path: &Path) -> PathBuf {
    let mut cursor = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut tail = Vec::new();
    let mut links = 0;
    loop {
        // Resolve links before collapsing `..`: link/.. can be a different
        // directory from the one containing the link.
        if let Ok(mut base) = std::fs::canonicalize(&cursor) {
            base.extend(tail.into_iter().rev());
            return base;
        }
        // File::create follows a dangling link and creates its target.
        if links < 40
            && let Ok(target) = std::fs::read_link(&cursor)
        {
            links += 1;
            cursor.pop();
            cursor.push(target);
            continue;
        }
        let Some(name) = cursor.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        cursor.pop();
    }
    cursor.extend(tail.into_iter().rev());
    lexical_normalize(&cursor)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component);
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_component_names_the_same_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x.ndjson");
        std::fs::write(&file, "keep\n").unwrap();
        let dotted = dir.path().join(".").join("x.ndjson");
        assert!(same_output_path(&file, &dotted));
        let body = std::fs::read_to_string(&file).unwrap();
        assert_eq!(body, "keep\n");
    }

    #[test]
    fn hard_links_name_the_same_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("in");
        let output = dir.path().join("out");
        std::fs::write(&input, "keep").unwrap();
        std::fs::hard_link(&input, &output).unwrap();
        assert!(same_output_path(&input, &output));
    }

    #[cfg(unix)]
    #[test]
    fn missing_outputs_follow_links_before_normalizing_parents() {
        let dir = tempfile::tempdir().unwrap();
        let corpus = dir.path().join("corpus");
        let nested = corpus.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&nested, &link).unwrap();
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink("link/../new", &dangling).unwrap();
        assert!(output_path_is_inside(&link.join("../new"), &corpus));
        assert!(output_path_is_inside(&dangling, &corpus));
        assert!(same_output_path(&dangling, &corpus.join("new")));
    }

    #[test]
    fn a_missing_file_inside_a_directory_is_inside_that_directory() {
        let dir = tempfile::tempdir().unwrap();
        let corpus = dir.path().join("c");
        std::fs::create_dir(&corpus).unwrap();
        let findings = corpus.join("out.ndjson");
        assert!(output_path_is_inside(&findings, &corpus));
        assert!(!output_path_is_inside(
            &dir.path().join("out.ndjson"),
            &corpus
        ));
        let lookalike = dir.path().join("c-extra").join("out.ndjson");
        assert!(!output_path_is_inside(&lookalike, &corpus));
    }
}
