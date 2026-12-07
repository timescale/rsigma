//! File-level wrapper around the shared string-level fix applier.
//!
//! The fix machinery itself lives in [`rsigma_parser::lint::fix`] so the CLI,
//! LSP, and MCP server share one implementation. This module is the CLI's thin
//! disk layer: it groups fixable warnings by file, reads each file, delegates
//! to [`apply_fixes_to_source`], and writes the result back when it changed.

use std::collections::HashMap;
use std::path::Path;

use rsigma_parser::lint::fix::apply_fixes_to_source;
use rsigma_parser::lint::{FileLintResult, LintConfig, LintWarning};

use crate::output::escape_controls;

/// Result of applying fixes to a set of files.
pub struct FixResult {
    pub applied: usize,
    pub failed: usize,
    pub files_modified: usize,
    /// Files left alone because they resolve outside the linted path.
    pub files_skipped: usize,
}

/// Collect fixable warnings from lint results, grouped by file path.
fn collect_fixable_warnings(results: &[FileLintResult]) -> HashMap<&Path, Vec<&LintWarning>> {
    let mut by_file: HashMap<&Path, Vec<&LintWarning>> = HashMap::new();
    for result in results {
        for w in &result.warnings {
            if w.fix.is_some() {
                by_file.entry(&result.path).or_default().push(w);
            }
        }
    }
    by_file
}

/// Apply all safe fixes from lint results to the files on disk.
///
/// For each file with fixable warnings:
/// 1. Skips it when it resolves outside `root`, the linted file or
///    directory, so a symlink in the tree cannot redirect the write, and
///    writes it through directories held open below `root`, so one swapped
///    for a symlink during the run cannot either.
/// 2. Reads the file source.
/// 3. Applies all safe fixes via [`apply_fixes_to_source`].
/// 4. Writes the modified source back only if it actually changed.
pub fn apply_fixes(results: &[FileLintResult], root: &Path, config: &LintConfig) -> FixResult {
    let by_file = collect_fixable_warnings(results);
    let real_root = std::fs::canonicalize(root).ok();

    let mut total_applied = 0usize;
    let mut total_failed = 0usize;
    let mut files_modified = 0usize;
    let mut files_skipped = 0usize;

    let mut by_file: Vec<_> = by_file.into_iter().collect();
    by_file.sort_by_key(|(path, _)| *path);
    for (file_path, warnings) in &by_file {
        let inside = real_root.as_ref().and_then(|real_root| {
            std::fs::canonicalize(file_path)
                .ok()
                .filter(|real| real.starts_with(real_root))
                .map(|real| (real, real_root))
        });
        let Some((real, real_root)) = inside else {
            eprintln!(
                "  not fixing {}: it resolves outside {}",
                escape_controls(&file_path.display().to_string()),
                escape_controls(&root.display().to_string())
            );
            files_skipped += 1;
            continue;
        };
        let source = match std::fs::read_to_string(&real) {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "  cannot read {}: {e}",
                    escape_controls(&file_path.display().to_string())
                );
                total_failed += warnings.len();
                continue;
            }
        };

        if rsigma_ir::document::looks_like_ir_document(Some(&real), &source) {
            let fixed = match rsigma_ir::document::fix_document(&source, config) {
                Ok(fixed) => fixed,
                Err(error) => {
                    eprintln!(
                        "  cannot fix {}: {error}",
                        escape_controls(&file_path.display().to_string())
                    );
                    total_failed += warnings.len();
                    continue;
                }
            };
            total_failed += fixed.failed;
            if fixed.applied > 0 && fixed.text != source {
                let beneath = if real_root.is_file() {
                    real_root.parent().unwrap_or(real_root)
                } else {
                    real_root.as_path()
                };
                if let Err(e) = crate::fsutil::write_beneath(&real, &fixed.text, beneath) {
                    eprintln!(
                        "  cannot write {}: {e}",
                        escape_controls(&file_path.display().to_string())
                    );
                    total_failed += fixed.applied;
                } else {
                    total_applied += fixed.applied;
                    files_modified += 1;
                }
            }
            continue;
        }

        let outcome = apply_fixes_to_source(&source, warnings);
        total_failed += outcome.failed;

        if outcome.fixed_source != source {
            let beneath = if real_root.is_file() {
                real_root.parent().unwrap_or(real_root)
            } else {
                real_root.as_path()
            };
            if let Err(e) = crate::fsutil::write_beneath(&real, &outcome.fixed_source, beneath) {
                eprintln!(
                    "  cannot write {}: {e}",
                    escape_controls(&file_path.display().to_string())
                );
                total_failed += outcome.applied;
            } else {
                total_applied += outcome.applied;
                files_modified += 1;
            }
        }
    }

    FixResult {
        applied: total_applied,
        failed: total_failed,
        files_modified,
        files_skipped,
    }
}
