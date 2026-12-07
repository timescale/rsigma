//! Pluggable rule file reading for directory walks, rulesets, and linting.
//!
//! [`RuleFileReader`] decides which files a directory walk reads, how it parses
//! them, and what text the linter sees. The default reads Sigma YAML; a caller
//! that accepts another format supplies its own reader, so this crate does not
//! need to depend on that format's parser.

use std::fmt;
use std::path::Path;

use crate::lint::LintSource;
use crate::parser::parse_yaml_text;
use crate::walk::{WalkOptions, WalkedFile, any_walked_file, has_yaml_extension};
use crate::{Result, SigmaCollection};

/// Reads the Sigma text to lint in place of a file, or why it cannot.
pub type LintSourceFn = fn(Option<&Path>, &str) -> Option<std::result::Result<LintSource, String>>;

/// How a rule file is recognized, parsed, and presented to the linter.
///
/// The function pointers keep the reader copyable so it can be a field of
/// [`ResolveOptions`](crate::ruleset::ResolveOptions) and a constant.
///
/// A walk recognizes a file in two steps: `accept` judges the path before the
/// walk checks that the file lies inside its boundary, and `sniff` may read
/// the file once that check passed. A file outside the boundary is therefore
/// never read to decide whether it is a rule file.
///
/// # Example
///
/// ```rust
/// use std::path::Path;
/// use rsigma_parser::{RuleFileReader, SigmaCollection, walk::WalkOptions};
///
/// fn accept_sigma(path: &Path) -> bool {
///     path.extension()
///         .is_some_and(|ext| ext.eq_ignore_ascii_case("sigma"))
/// }
///
/// fn parse_sigma(
///     path: Option<&Path>,
///     text: &str,
/// ) -> rsigma_parser::Result<SigmaCollection> {
///     let mut collection = rsigma_parser::parse_sigma_yaml(text)?;
///     if let Some(path) = path {
///         for diagnostic in &mut collection.diagnostics {
///             diagnostic.path = Some(path.to_path_buf());
///         }
///     }
///     Ok(collection)
/// }
///
/// let reader = RuleFileReader {
///     accept: accept_sigma,
///     sniff: rsigma_parser::walk::any_walked_file,
///     parse: parse_sigma,
///     lint_source: |_, _| None,
/// };
/// let dir = std::env::temp_dir().join(format!("rsigma-reader-doc-{}", std::process::id()));
/// std::fs::create_dir_all(&dir).unwrap();
/// std::fs::write(
///     dir.join("rule.sigma"),
///     "title: Doc\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n",
/// )
/// .unwrap();
/// let collection =
///     rsigma_parser::parse_rules_directory_with(&dir, &WalkOptions::default(), &reader).unwrap();
/// assert_eq!(collection.rules.len(), 1);
/// std::fs::remove_dir_all(&dir).unwrap();
/// ```
#[derive(Clone, Copy)]
pub struct RuleFileReader {
    /// Whether a walked path may be a rule file this reader handles, judged
    /// by the path alone. It runs before the boundary check, so it must not
    /// read the file.
    pub accept: fn(&Path) -> bool,
    /// Whether an accepted file is a rule file this reader handles. It runs
    /// only on files inside the walk's boundary (or on every accepted file
    /// when external links are followed), so it may read the file at
    /// [`WalkedFile::real_path`].
    pub sniff: fn(&WalkedFile) -> bool,
    /// Parse one file's text. `path` is the display path stamped on every
    /// diagnostic, or `None` for inline text.
    pub parse: fn(Option<&Path>, &str) -> Result<SigmaCollection>,
    /// Return the Sigma YAML to lint in place of the file's text, with a
    /// function that maps each finding back to the file. `None` lints the text
    /// as it is.
    pub lint_source: LintSourceFn,
}

impl RuleFileReader {
    /// Read Sigma YAML files with the default parser.
    pub const YAML: Self = Self {
        accept: has_yaml_extension,
        sniff: any_walked_file,
        parse: parse_yaml_text,
        lint_source: |_, _| None,
    };

    /// `options` with this reader's [`accept`](Self::accept) and
    /// [`sniff`](Self::sniff), so a walk returns exactly the files this reader
    /// handles.
    pub fn walk_options<'a>(&self, options: WalkOptions<'a>) -> WalkOptions<'a> {
        options.accept(self.accept).sniff(self.sniff)
    }
}

impl Default for RuleFileReader {
    fn default() -> Self {
        Self::YAML
    }
}

impl fmt::Debug for RuleFileReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleFileReader").finish_non_exhaustive()
    }
}
