//! Ruleset build planning, writing, and drift checks.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use rsigma_parser::ruleset::{Decision, DocumentKind, ResolvedRuleset, RulesetError, RulesetSpec};
use rsigma_parser::{emit_correlation_yaml, emit_filter_yaml, emit_rule_yaml};
use serde::Serialize;

use super::lock::{
    LOCK_VERSION, LockedDocument, LockedOverlayFile, LockedSource, Lockfile, content_sha256,
    lock_path, sha256_hex, source_digest, spec_digest,
};
use crate::fsutil::{
    ConfinedDir, EntryKind, artifacts, entry_holds, open_output_dir, replace_entry,
    untracked_refusal,
};
use crate::output::ProjectOutput;

/// One file a build would write, relative to the output directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedFile {
    pub rel: PathBuf,
    pub contents: String,
}

/// What a build actually changed.
#[derive(Debug, Serialize)]
pub(crate) struct WriteSummary {
    pub written: usize,
    pub unchanged: usize,
    pub removed: usize,
    pub documents: usize,
}

enum DocumentRef<'a> {
    Detection(&'a rsigma_parser::SigmaRule),
    Correlation(&'a rsigma_parser::CorrelationRule),
    Filter(&'a rsigma_parser::FilterRule),
}

impl DocumentRef<'_> {
    fn yaml(&self) -> String {
        match self {
            Self::Detection(rule) => emit_rule_yaml(rule),
            Self::Correlation(rule) => emit_correlation_yaml(rule),
            Self::Filter(rule) => emit_filter_yaml(rule),
        }
    }

    fn kind(&self) -> DocumentKind {
        match self {
            Self::Detection(_) => DocumentKind::Detection,
            Self::Correlation(_) => DocumentKind::Correlation,
            Self::Filter(_) => DocumentKind::Filter,
        }
    }

    fn id(&self) -> Option<&str> {
        match self {
            Self::Detection(rule) => rule.id.as_deref(),
            Self::Correlation(rule) => rule.id.as_deref(),
            Self::Filter(rule) => rule.id.as_deref(),
        }
    }

    fn title(&self) -> &str {
        match self {
            Self::Detection(rule) => &rule.title,
            Self::Correlation(rule) => &rule.title,
            Self::Filter(rule) => &rule.title,
        }
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Detection(rule) => rule.name.as_deref(),
            Self::Correlation(rule) => rule.name.as_deref(),
            Self::Filter(rule) => rule.name.as_deref(),
        }
    }

    fn custom_attributes(&self) -> &std::collections::HashMap<String, yaml_serde::Value> {
        match self {
            Self::Detection(rule) => &rule.custom_attributes,
            Self::Correlation(rule) => &rule.custom_attributes,
            Self::Filter(rule) => &rule.custom_attributes,
        }
    }

    /// Check that `yaml`, this document's emitted text, parses back as one
    /// document of the same kind with the same id, name, title, and custom
    /// attributes.
    fn verify(&self, yaml: &str) -> Result<(), String> {
        rsigma_parser::verify_emitted(
            self.kind(),
            self.id(),
            self.name(),
            self.title(),
            self.custom_attributes(),
            yaml,
        )
    }
}

fn is_kept(decision: &Decision) -> bool {
    matches!(
        decision,
        Decision::Included { .. } | Decision::PulledIn { .. } | Decision::FilterKept
    )
}

/// Pair every kept entry with its document, in candidate order.
fn kept_documents(
    resolved: &ResolvedRuleset,
) -> Vec<(&rsigma_parser::ruleset::RuleEntry, DocumentRef<'_>)> {
    let mut rules = resolved.collection.rules.iter();
    let mut correlations = resolved.collection.correlations.iter();
    let mut filters = resolved.collection.filters.iter();
    let mut out = Vec::new();
    for entry in &resolved.entries {
        if !is_kept(&entry.decision) {
            continue;
        }
        let document = match entry.kind {
            DocumentKind::Detection => rules.next().map(DocumentRef::Detection),
            DocumentKind::Correlation => correlations.next().map(DocumentRef::Correlation),
            DocumentKind::Filter => filters.next().map(DocumentRef::Filter),
        };
        if let Some(document) = document {
            out.push((entry, document));
        }
    }
    out
}

/// One kept document's manifest identity and canonical hash.
#[derive(Debug, Clone)]
pub(crate) struct ManifestDocument {
    pub kind: &'static str,
    pub id: Option<String>,
    pub title: String,
    pub sha256: String,
}

/// Every kept document with its kind, id, title, and canonical hash. The hash
/// matches the one the build lockfile records.
pub(crate) fn manifest_documents(resolved: &ResolvedRuleset) -> Vec<ManifestDocument> {
    let mut documents: Vec<ManifestDocument> = kept_documents(resolved)
        .into_iter()
        .filter(|(_, document)| document.kind() != DocumentKind::Filter)
        .map(|(entry, document)| {
            let yaml = document.yaml();
            ManifestDocument {
                kind: document.kind().as_str(),
                id: entry.id.clone(),
                title: document.title().to_string(),
                sha256: sha256_hex(yaml.as_bytes()),
            }
        })
        .collect();
    documents.sort_by(|a, b| {
        (a.kind, a.id.as_deref().unwrap_or(""), &a.title).cmp(&(
            b.kind,
            b.id.as_deref().unwrap_or(""),
            &b.title,
        ))
    });
    documents
}

/// Reject two id-less documents whose canonical text is identical: they would
/// map to the same hash-derived file name.
pub(crate) fn ensure_unique(resolved: &ResolvedRuleset) -> Result<(), RulesetError> {
    let mut seen: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (entry, document) in kept_documents(resolved) {
        if entry.id.is_none() {
            seen.entry(document.yaml())
                .or_default()
                .push(document.title().to_string());
        }
    }
    for (_, titles) in seen {
        if titles.len() > 1 {
            return Err(RulesetError::Duplicate(format!(
                "id-less documents with identical canonical text: {}",
                titles.join(", ")
            )));
        }
    }
    Ok(())
}

fn valid_stem(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn stem_for(id: Option<&str>, sha256: &str) -> String {
    match id {
        Some(id) if valid_stem(id) => id.to_ascii_lowercase(),
        _ => sha256[..16].to_string(),
    }
}

fn subdir(kind: DocumentKind) -> &'static str {
    match kind {
        DocumentKind::Detection => "rules",
        DocumentKind::Correlation => "correlations",
        DocumentKind::Filter => "filters",
    }
}

/// A path with `/` separators, for lockfiles and reports.
pub(crate) fn portable_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Compute every file and lockfile entry a build would produce. Fails when a
/// kept document's emitted YAML does not read back as the same document.
pub(crate) fn plan_output(
    resolved: &ResolvedRuleset,
    spec: &RulesetSpec,
) -> Result<(Vec<PlannedFile>, Lockfile), String> {
    let mut files = Vec::new();
    let mut documents = Vec::new();
    for (entry, document) in kept_documents(resolved) {
        let yaml = document.yaml();
        document.verify(&yaml)?;
        let sha256 = sha256_hex(yaml.as_bytes());
        let stem = stem_for(entry.id.as_deref(), &sha256);
        let rel = Path::new(subdir(document.kind())).join(format!("{stem}.yml"));
        files.push(PlannedFile {
            rel: rel.clone(),
            contents: yaml,
        });
        documents.push(LockedDocument {
            kind: document.kind().as_str().to_string(),
            id: document.id().map(str::to_string),
            title: document.title().to_string(),
            file: portable_path(&rel),
            origin: portable_path(&entry.origin.root.join(&entry.origin.file)),
            decision: entry.decision.as_str().to_string(),
            sha256,
            overlays: entry
                .overlays
                .iter()
                .map(|overlay| overlay.origin.to_string())
                .collect(),
        });
    }

    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    documents.sort_by(|a, b| {
        (a.kind.as_str(), a.file.as_str()).cmp(&(b.kind.as_str(), b.file.as_str()))
    });

    let sources: Vec<LockedSource> = spec
        .sources
        .iter()
        .enumerate()
        .map(|(index, path)| LockedSource {
            path: portable_path(path),
            files: resolved
                .files
                .iter()
                .filter(|file| file.source == index)
                .count(),
            sha256: source_digest(&resolved.files, index),
        })
        .collect();

    let mut overlay_files: Vec<LockedOverlayFile> = resolved
        .overlay_files
        .iter()
        .map(|file| LockedOverlayFile {
            path: portable_path(&file.path),
            sha256: content_sha256(&file.sha256_input),
        })
        .collect();
    overlay_files.sort_by(|a, b| a.path.cmp(&b.path));

    let lock = Lockfile {
        lock_version: LOCK_VERSION,
        ruleset: resolved.name.clone(),
        generator: format!("rsigma {}", env!("CARGO_PKG_VERSION")),
        spec_sha256: spec_digest(spec),
        sources,
        overlay_files,
        pipelines: spec.pipelines.clone(),
        documents,
    };
    Ok((files, lock))
}

fn lockfile_contents(lock: &Lockfile) -> String {
    let mut text = serde_json::to_string_pretty(lock).unwrap_or_default();
    text.push('\n');
    text
}

/// The generated `.yml` files in `dir` (one of [`GENERATED_DIRS`], named
/// `name`) that the plan no longer lists, relative to the output directory.
fn stale_in(dir: &ConfinedDir, name: &str, desired: &BTreeSet<PathBuf>) -> Vec<OsString> {
    let Ok(entries) = dir.names() else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter(|entry| Path::new(entry).extension().and_then(|e| e.to_str()) == Some("yml"))
        .filter(|entry| matches!(dir.kind(entry), Ok(EntryKind::File | EntryKind::Symlink)))
        .filter(|entry| !desired.contains(&Path::new(name).join(entry)))
        .collect()
}

fn stale_outputs(dir: &Path, desired: &BTreeSet<PathBuf>) -> Vec<PathBuf> {
    let mut stale = Vec::new();
    for name in GENERATED_DIRS {
        let sub = dir.join(name);
        if is_symlink(&sub) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&sub) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !(file_type.is_file() || file_type.is_symlink())
                || path.extension().and_then(|e| e.to_str()) != Some("yml")
            {
                continue;
            }
            let rel = Path::new(name).join(entry.file_name());
            if !desired.contains(&rel) {
                stale.push(rel);
            }
        }
    }
    stale.sort();
    stale
}

/// The subdirectories a build generates documents into.
const GENERATED_DIRS: [&str; 3] = ["rules", "correlations", "filters"];

/// The lockfile's name inside the output directory.
const LOCK_FILE: &str = "ruleset.lock.json";

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Whether `path` is a regular file (not a symlink to one) holding `contents`.
fn holds(path: &Path, contents: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
        && fs::read(path).is_ok_and(|existing| existing == contents.as_bytes())
}

/// Write the planned files and lockfile into `dir`.
///
/// Refuses a non-empty directory without a lockfile unless `force` is set, and
/// only deletes stale `.yml` files inside the three generated subdirectories.
/// The directory and its generated subdirectories are held open while they
/// are written (see [`ConfinedDir`]), so every entry the build touches is
/// physically inside `dir` even if the tree changes during the build: a
/// generated subdirectory that is a symlink is refused, and a symlink where a
/// file goes is replaced rather than followed.
///
/// With `project` (a project config file named `dir`), `dir` must also stay
/// inside that project and out of version-control metadata at the moment it
/// is opened. Unless `force` is set or the operator allowed overwrites, a
/// non-empty `dir` is written into only when its lockfile is one rsigma
/// recorded writing (see [`artifacts`]), and every existing file the build
/// would replace or remove must be one too: a lockfile in the checkout
/// proves nothing, since the checkout can hold any file. Every file is
/// checked before any is touched, and every file written is recorded.
pub(crate) fn write_output(
    dir: &Path,
    plan: &[PlannedFile],
    lock: &Lockfile,
    force: bool,
    project: Option<&ProjectOutput>,
) -> Result<WriteSummary, String> {
    let out = open_output_dir(dir, project.map(|p| p.root.as_path()))
        .map_err(|error| format!("cannot write {}: {error}", dir.display()))?;
    let lock_name = OsStr::new(LOCK_FILE);
    let non_empty = !out
        .names()
        .map_err(|error| format!("cannot read {}: {error}", dir.display()))?
        .is_empty();
    let has_lock = matches!(out.kind(lock_name), Ok(EntryKind::File));
    let allowed = force || project.is_some_and(|p| p.allow_overwrite);
    let tracked = project.is_some() && !allowed;
    let lock_matches = has_lock && (!tracked || artifacts::is_ours(&out, lock_name));
    if non_empty && !lock_matches && !allowed {
        return Err(if has_lock {
            format!(
                "{} holds a ruleset.lock.json that ruleset build did not write; pass --force to write into it",
                dir.display()
            )
        } else {
            format!(
                "{} is not empty and has no ruleset.lock.json; pass --force to write into it",
                dir.display()
            )
        });
    }

    let mut subdirs: BTreeMap<&str, ConfinedDir> = BTreeMap::new();
    for name in GENERATED_DIRS {
        if matches!(out.kind(OsStr::new(name)), Ok(EntryKind::Symlink)) {
            return Err(format!(
                "refusing to write through {}: it is a symlink",
                dir.join(name).display()
            ));
        }
        let sub = out
            .child(OsStr::new(name), true)
            .map_err(|error| format!("cannot create {}: {error}", dir.join(name).display()))?;
        subdirs.insert(name, sub);
    }

    let mut summary = WriteSummary {
        written: 0,
        unchanged: 0,
        removed: 0,
        documents: plan.len(),
    };

    let mut targets = Vec::with_capacity(plan.len());
    for file in plan {
        let (Some(sub), Some(name)) = (
            file.rel
                .parent()
                .and_then(|parent| parent.to_str())
                .and_then(|parent| subdirs.get(parent)),
            file.rel.file_name(),
        ) else {
            return Err(format!(
                "cannot write {}: not in a generated directory",
                dir.join(&file.rel).display()
            ));
        };
        targets.push((sub, name, file.contents.as_bytes(), dir.join(&file.rel)));
    }
    let contents = lockfile_contents(lock);
    let lock_target = (&out, lock_name, contents.as_bytes(), lock_path(dir));

    let desired: BTreeSet<PathBuf> = plan.iter().map(|file| file.rel.clone()).collect();
    let stale: Vec<(&ConfinedDir, OsString, PathBuf)> = subdirs
        .iter()
        .flat_map(|(name, sub)| {
            stale_in(sub, name, &desired)
                .into_iter()
                .map(move |entry| (sub, entry.clone(), dir.join(name).join(entry)))
        })
        .collect();

    if tracked {
        let untracked = |sub: &ConfinedDir, name: &OsStr| {
            matches!(sub.kind(name), Ok(EntryKind::File)) && !artifacts::is_ours(sub, name)
        };
        for (sub, name, contents, display) in targets.iter().chain([&lock_target]) {
            if !entry_holds(sub, name, contents) && untracked(sub, name) {
                return Err(untracked_refusal("replace", display, Some("--force")));
            }
        }
        for (sub, name, display) in &stale {
            if untracked(sub, name) {
                return Err(untracked_refusal("remove", display, Some("--force")));
            }
        }
    }

    let write = |(sub, name, contents, display): &(&ConfinedDir, &OsStr, &[u8], PathBuf)| {
        let written = !entry_holds(sub, name, contents);
        if written {
            replace_entry(sub, name, contents)
                .map_err(|error| format!("cannot write {}: {error}", display.display()))?;
        }
        if project.is_some() {
            artifacts::record(&sub.path().join(name), &artifacts::digest(contents));
        }
        Ok::<bool, String>(written)
    };
    let mut count = |written: bool| {
        if written {
            summary.written += 1;
        } else {
            summary.unchanged += 1;
        }
    };
    for target in &targets {
        count(write(target)?);
    }
    let mut removed = 0;
    for (sub, name, display) in &stale {
        sub.remove_file(name)
            .map_err(|error| format!("cannot remove {}: {error}", display.display()))?;
        if project.is_some() {
            artifacts::forget(&sub.path().join(name));
        }
        removed += 1;
    }
    count(write(&lock_target)?);
    summary.removed = removed;

    Ok(summary)
}

/// Paths whose contents differ from what a build would write, including stale
/// generated files, generated directories that are symlinks, and the lockfile.
pub(crate) fn check_output(dir: &Path, plan: &[PlannedFile], lock: &Lockfile) -> Vec<PathBuf> {
    let mut drifted: Vec<PathBuf> = GENERATED_DIRS
        .into_iter()
        .filter(|name| is_symlink(&dir.join(name)))
        .map(PathBuf::from)
        .collect();
    for file in plan {
        if !holds(&dir.join(&file.rel), &file.contents) {
            drifted.push(file.rel.clone());
        }
    }

    let desired: BTreeSet<PathBuf> = plan.iter().map(|file| file.rel.clone()).collect();
    drifted.extend(stale_outputs(dir, &desired));

    let lock_file = lock_path(dir);
    let contents = lockfile_contents(lock);
    if !holds(&lock_file, &contents) {
        drifted.push(PathBuf::from("ruleset.lock.json"));
    }

    drifted.sort();
    drifted.dedup();
    drifted
}

/// Write a resolved ruleset into a fresh temporary directory.
pub(crate) fn materialize_temp(
    resolved: &ResolvedRuleset,
    spec: &RulesetSpec,
) -> Result<tempfile::TempDir, String> {
    ensure_unique(resolved).map_err(|error| error.to_string())?;
    let dir = tempfile::tempdir()
        .map_err(|error| format!("cannot create a temporary directory: {error}"))?;
    let (plan, lock) = plan_output(resolved, spec)?;
    write_output(dir.path(), &plan, &lock, true, None)?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsigma_parser::ruleset::{ResolveOptions, resolve_ruleset};

    #[test]
    fn stem_uses_a_valid_id_lowercased() {
        assert_eq!(stem_for(Some("ABC-1.2_x"), "sha"), "abc-1.2_x");
    }

    #[test]
    fn stem_hashes_an_invalid_id() {
        let sha = sha256_hex(b"canonical");
        assert_eq!(stem_for(Some("a/b"), &sha), sha[..16]);
    }

    #[test]
    fn stem_hashes_a_missing_id() {
        let sha = sha256_hex(b"canonical");
        assert_eq!(stem_for(None, &sha), sha[..16]);
    }

    #[test]
    fn plan_output_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("rule.yml"),
            "title: Whoami\nid: aaaaaaaa-0000-4000-8000-000000000001\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image|endswith: '\\\\whoami.exe'\n    condition: selection\n",
        )
        .unwrap();
        let spec = RulesetSpec {
            sources: vec![dir.path().to_path_buf()],
            ..Default::default()
        };
        let resolved = resolve_ruleset("test", &spec, &ResolveOptions::default()).unwrap();
        ensure_unique(&resolved).unwrap();
        let (first_files, first_lock) = plan_output(&resolved, &spec).unwrap();
        let (second_files, second_lock) = plan_output(&resolved, &spec).unwrap();
        assert_eq!(first_files, second_files);
        assert_eq!(
            serde_json::to_string(&first_lock).unwrap(),
            serde_json::to_string(&second_lock).unwrap()
        );
        assert_eq!(first_files.len(), 1);
        assert!(
            first_files[0]
                .rel
                .ends_with("aaaaaaaa-0000-4000-8000-000000000001.yml")
        );
    }

    fn resolve_one(contents: &str) -> (tempfile::TempDir, ResolvedRuleset, RulesetSpec) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rule.yml"), contents).unwrap();
        let spec = RulesetSpec {
            sources: vec![dir.path().to_path_buf()],
            ..Default::default()
        };
        let resolved = resolve_ruleset("test", &spec, &ResolveOptions::default()).unwrap();
        (dir, resolved, spec)
    }

    #[test]
    fn reserved_custom_attributes_build_under_their_block() {
        let (_dir, resolved, spec) = resolve_one(
            "title: Whoami\nid: aaaaaaaa-0000-4000-8000-000000000002\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image: x\n    condition: selection\ncustom_attributes:\n    correlation: c\n    action: reset\n    title: t\n",
        );
        let (files, _) = plan_output(&resolved, &spec).unwrap();
        assert_eq!(files.len(), 1);
        assert!(
            files[0].contents.contains(
                "custom_attributes:\n    action: reset\n    correlation: c\n    title: t\n"
            ),
            "{}",
            files[0].contents
        );
    }

    fn resolve_plan(contents: &str) -> (tempfile::TempDir, Vec<PlannedFile>, Lockfile) {
        let (dir, resolved, spec) = resolve_one(contents);
        let (plan, lock) = plan_output(&resolved, &spec).unwrap();
        (dir, plan, lock)
    }

    fn one_rule_plan() -> (tempfile::TempDir, Vec<PlannedFile>, Lockfile) {
        resolve_plan(
            "title: Whoami\nid: aaaaaaaa-0000-4000-8000-000000000004\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image: x\n    condition: selection\n",
        )
    }

    fn project(root: &Path) -> ProjectOutput {
        ProjectOutput {
            root: root.to_path_buf(),
            allow_overwrite: false,
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_project_output_linked_outside_after_loading_is_refused() {
        let (_rules, plan, lock) = one_rule_plan();
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("build")).unwrap();
        let project = project(root.path());
        let error = write_output(
            &root.path().join("build"),
            &plan,
            &lock,
            true,
            Some(&project),
        )
        .unwrap_err();
        assert!(error.contains("resolves outside"), "{error}");
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    #[test]
    fn a_project_output_in_version_control_metadata_is_refused() {
        let (_rules, plan, lock) = one_rule_plan();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git")).unwrap();
        let project = project(root.path());
        let error = write_output(
            &root.path().join(".git/build"),
            &plan,
            &lock,
            true,
            Some(&project),
        )
        .unwrap_err();
        assert!(error.contains("version-control metadata"), "{error}");
        assert!(!root.path().join(".git/build").exists());
    }

    #[test]
    fn a_project_output_needs_a_lockfile_ruleset_build_wrote() {
        let state = tempfile::tempdir().unwrap();
        artifacts::use_test_registry(state.path());
        let (_rules, plan, lock) = one_rule_plan();
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("build");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("ruleset.lock.json"), r#"{"name":"package"}"#).unwrap();
        let project = project(root.path());
        let error = write_output(&out, &plan, &lock, false, Some(&project)).unwrap_err();
        assert!(
            error.contains("that ruleset build did not write"),
            "{error}"
        );
        assert!(write_output(&out, &plan, &lock, false, None).is_ok());
        let error = write_output(&out, &plan, &lock, false, Some(&project)).unwrap_err();
        assert!(
            error.contains("that ruleset build did not write"),
            "an operator build records nothing: {error}"
        );
        assert!(write_output(&out, &plan, &lock, true, Some(&project)).is_ok());
        assert!(write_output(&out, &plan, &lock, false, Some(&project)).is_ok());

        let allowed = ProjectOutput {
            allow_overwrite: true,
            ..project
        };
        std::fs::write(out.join("ruleset.lock.json"), "{}").unwrap();
        assert!(write_output(&out, &plan, &lock, false, Some(&allowed)).is_ok());
    }

    #[test]
    fn handwritten_lockfile_does_not_unlock_delete() {
        let state = tempfile::tempdir().unwrap();
        artifacts::use_test_registry(state.path());
        let (_rules, plan, lock) = one_rule_plan();
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("src");
        std::fs::create_dir_all(out.join("rules")).unwrap();
        std::fs::write(out.join("rules/keep.yml"), "user: data\n").unwrap();
        std::fs::write(
            out.join("rules/aaaaaaaa-0000-4000-8000-000000000004.yml"),
            "user: data\n",
        )
        .unwrap();
        std::fs::write(
            out.join("ruleset.lock.json"),
            r#"{"lock_version":1,"ruleset":"local","documents":[]}"#,
        )
        .unwrap();
        let project = project(root.path());
        let error = write_output(&out, &plan, &lock, false, Some(&project)).unwrap_err();
        assert!(
            error.contains("holds a ruleset.lock.json that ruleset build did not write"),
            "{error}"
        );
        for name in ["keep.yml", "aaaaaaaa-0000-4000-8000-000000000004.yml"] {
            assert_eq!(
                std::fs::read_to_string(out.join("rules").join(name)).unwrap(),
                "user: data\n"
            );
        }
    }

    #[test]
    fn genuine_rebuild_replaces_and_removes_stale() {
        let state = tempfile::tempdir().unwrap();
        artifacts::use_test_registry(state.path());
        let (_rules, plan, lock) = one_rule_plan();
        let (_other, other_plan, other_lock) = resolve_plan(
            "title: Hostname\nid: aaaaaaaa-0000-4000-8000-000000000005\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image: y\n    condition: selection\n",
        );
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("build");
        let project = project(root.path());
        let first = write_output(&out, &plan, &lock, false, Some(&project)).unwrap();
        assert_eq!(first.written, 2);
        let rebuilt = write_output(&out, &other_plan, &other_lock, false, Some(&project)).unwrap();
        assert_eq!((rebuilt.written, rebuilt.removed), (2, 1), "{rebuilt:?}");
        assert!(
            !out.join("rules/aaaaaaaa-0000-4000-8000-000000000004.yml")
                .exists()
        );

        let generated = out.join("rules/aaaaaaaa-0000-4000-8000-000000000005.yml");
        std::fs::write(&generated, "edited by hand\n").unwrap();
        let error = write_output(&out, &plan, &lock, false, Some(&project)).unwrap_err();
        assert!(error.starts_with("refusing to remove"), "{error}");
        assert!(error.contains("pass --force"), "{error}");
        assert_eq!(
            std::fs::read_to_string(&generated).unwrap(),
            "edited by hand\n"
        );
        assert!(
            !out.join("rules/aaaaaaaa-0000-4000-8000-000000000004.yml")
                .exists(),
            "a refused build writes nothing"
        );
        let error =
            write_output(&out, &other_plan, &other_lock, false, Some(&project)).unwrap_err();
        assert!(error.starts_with("refusing to replace"), "{error}");
        assert!(write_output(&out, &plan, &lock, true, Some(&project)).is_ok());
        assert!(!generated.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_tree_changing_during_builds_never_receives_writes_outside() {
        let (_rules, plan, lock) = one_rule_plan();
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let out = root.path().join("build");
        let project = project(root.path());
        write_output(&out, &plan, &lock, false, Some(&project)).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let (rules, parked, outside) = (
                out.join("rules"),
                out.join("parked"),
                outside.path().to_path_buf(),
            );
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if std::fs::rename(&rules, &parked).is_ok() {
                        let _ = std::os::unix::fs::symlink(&outside, &rules);
                        std::thread::yield_now();
                        let _ = std::fs::remove_file(&rules);
                        let _ = std::fs::rename(&parked, &rules);
                    }
                }
            })
        };
        for _ in 0..300 {
            let _ =
                std::fs::remove_file(out.join("rules/aaaaaaaa-0000-4000-8000-000000000004.yml"));
            let _ = write_output(&out, &plan, &lock, false, Some(&project));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        swapper.join().unwrap();
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    #[test]
    fn emitted_text_that_reads_back_differently_fails_the_build() {
        let (_dir, resolved, _) = resolve_one(
            "title: Whoami\nid: aaaaaaaa-0000-4000-8000-000000000003\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image: x\n    condition: selection\npriority: high\n",
        );
        let documents = kept_documents(&resolved);
        let (_, document) = &documents[0];
        let yaml = document.yaml();
        document.verify(&yaml).expect("untouched output verifies");
        for tampered in [
            format!("{yaml}---\n{yaml}"),
            yaml.replace("title: Whoami", "title: Other"),
            yaml.replace("id: aaaaaaaa", "id: bbbbbbbb"),
            yaml.replace("priority: high", "priority: low"),
            yaml.replace("priority: high", "correlation: high"),
            yaml.replace(
                "logsource:",
                "filter:\n    selection:\n        a: b\n    condition: selection\nlogsource:",
            ),
            yaml.replace("condition: selection", "condition: missing"),
        ] {
            assert_ne!(tampered, yaml);
            assert!(document.verify(&tampered).is_err(), "{tampered}");
        }
    }

    #[test]
    fn verify_stops_at_malformed_yaml() {
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (_dir, resolved, _) = resolve_one(
                "title: Whoami\nid: aaaaaaaa-0000-4000-8000-000000000003\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Image: x\n    condition: selection\n",
            );
            let documents = kept_documents(&resolved);
            let _ = done.send(documents[0].1.verify("a: [unclosed\n"));
        });
        let error = result
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("finishes within five seconds")
            .unwrap_err();
        assert!(error.contains("YAML parse error"), "{error}");
    }
}
