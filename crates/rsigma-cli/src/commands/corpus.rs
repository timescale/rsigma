//! File discovery and extension dispatch shared by eval and backtest.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CorpusKind {
    /// `.ndjson`/`.jsonl`: forced JSON parsing.
    Ndjson,
    /// `.evtx`: the feature-gated Windows Event Log adapter.
    Evtx,
    /// Anything else: parsed through `--input-format`.
    Other,
}

#[derive(Debug, Clone)]
pub(crate) struct CorpusFile {
    /// Relative to the input root, with `/` separators on every platform.
    pub(crate) key: String,
    pub(crate) path: PathBuf,
    pub(crate) kind: CorpusKind,
}

impl CorpusFile {
    pub(crate) fn single(path: &Path) -> Self {
        Self {
            key: path
                .file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy()
                .into_owned(),
            path: path.to_path_buf(),
            kind: classify(path),
        }
    }
}

fn classify(path: &Path) -> CorpusKind {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("ndjson" | "jsonl") => CorpusKind::Ndjson,
        Some("evtx") => CorpusKind::Evtx,
        _ => CorpusKind::Other,
    }
}

/// Append files without sorting. Backtest sorts across all roots, eval only
/// within each directory so repeated arguments retain their order.
pub(crate) fn walk_dir(root: &Path, out: &mut Vec<CorpusFile>) -> Result<(), String> {
    let options = crate::walk_options().accept(rsigma_parser::walk::any_file);
    let walk = rsigma_parser::walk::walk_files(root, &options)
        .map_err(|e| format!("could not read corpus directory {}: {e}", root.display()))?;
    for skipped in &walk.skipped {
        eprintln!("Warning: {skipped}");
    }
    for file in walk.files {
        let rel = file.path.strip_prefix(root).unwrap_or(&file.path);
        let key = rel
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        out.push(CorpusFile {
            key,
            kind: classify(&file.path),
            path: file.real_path,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_by_extension() {
        assert_eq!(classify(Path::new("a.ndjson")), CorpusKind::Ndjson);
        assert_eq!(classify(Path::new("a.JSONL")), CorpusKind::Ndjson);
        assert_eq!(classify(Path::new("a.Evtx")), CorpusKind::Evtx);
        assert_eq!(classify(Path::new("a.log")), CorpusKind::Other);
        assert_eq!(classify(Path::new("noext")), CorpusKind::Other);
    }
}
