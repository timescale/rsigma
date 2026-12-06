//! Loading rules from IR documents wherever rule files are read.

use std::path::{Path, PathBuf};

use rsigma_parser::{LintSource, RuleFileReader, SigmaCollection, walk::WalkOptions};

use super::sniff::{has_rule_file_extension, ir_document_at, is_walked_rule_file};
use super::source::RuleSources;
use super::{DocumentError, decode_document_stream, json_extension, looks_like_ir_document};

/// The rule file reader that reads Sigma YAML and IR documents.
///
/// Use it in [`rsigma_parser::ruleset::ResolveOptions`], and pass walk options
/// through [`RuleFileReader::walk_options`], so directories, rulesets, and lint
/// walks accept documents next to YAML. A walk accepts `.yml`, `.yaml`, and
/// `.json` paths before its boundary check, and reads a `.json` file to see
/// whether it is a document only after that check. Lint findings on a document
/// name its entry, such as `/rules/1`.
pub const RULE_FILE_READER: RuleFileReader = RuleFileReader {
    accept: has_rule_file_extension,
    sniff: is_walked_rule_file,
    parse: parse_reader_text,
    lint_source: lint_reader_source,
};

fn parse_reader_text(path: Option<&Path>, text: &str) -> rsigma_parser::Result<SigmaCollection> {
    parse_rules_text(text, path).map_err(DocumentError::into_parser_error)
}

fn lint_reader_source(
    path: Option<&Path>,
    text: &str,
) -> Option<std::result::Result<LintSource, String>> {
    if !looks_like_ir_document(path, text) {
        return None;
    }
    Some(
        RuleSources::from_text(text)
            .map(|sources| LintSource {
                documents: sources.entry_texts().map(str::to_string).collect(),
                remap: Box::new(move |index, warning| sources.remap_entry(index, warning)),
            })
            .map_err(|error| error.to_string()),
    )
}

/// Parse rule text: an IR document when it looks like one, else Sigma YAML.
///
/// A document that fails to decode or raise is a [`DocumentError`]. YAML
/// diagnostics carry `path` when given.
pub fn parse_rules_text(text: &str, path: Option<&Path>) -> Result<SigmaCollection, DocumentError> {
    if looks_like_ir_document(path, text) {
        return decode_document_stream(text)?.into_collection();
    }
    let mut collection = rsigma_parser::parse_sigma_yaml(text)?;
    if let Some(path) = path {
        for diagnostic in &mut collection.diagnostics {
            diagnostic.path = Some(path.to_path_buf());
        }
    }
    Ok(collection)
}

/// Parse one rule file: Sigma YAML, or an IR document for a `json` path.
///
/// A non-`json` path goes through the YAML parser unchanged, so a Sigma rule
/// written as YAML still loads as before. A `json` path is read once; a Sigma
/// rule written as JSON still parses as YAML, and an empty file still yields an
/// empty collection.
pub fn parse_rules_file(path: &Path) -> Result<SigmaCollection, DocumentError> {
    if !json_extension(path) {
        return Ok(rsigma_parser::parse_sigma_file(path)?);
    }
    let text = std::fs::read_to_string(path)?;
    parse_rules_text(&text, Some(path))
}

/// Parse the rule files under `dir` with `options`, accepting documents.
pub fn parse_rules_directory(
    dir: &Path,
    options: &WalkOptions<'_>,
) -> rsigma_parser::Result<SigmaCollection> {
    rsigma_parser::parse_rules_directory_with(dir, options, &RULE_FILE_READER)
}

/// Whether any of `paths` is an IR document, or any directory holds one.
///
/// Directory files are read only once the walk found them inside its
/// boundary.
pub fn contains_ir_documents(
    paths: &[PathBuf],
    options: &WalkOptions<'_>,
) -> std::io::Result<bool> {
    let options = options
        .accept(json_extension)
        .sniff(rsigma_parser::walk::any_walked_file);
    for path in paths {
        let metadata = std::fs::metadata(path)?;
        if metadata.is_dir() {
            let walk = rsigma_parser::walk::walk_files(path, &options)?;
            for file in walk.files {
                if ir_document_at(&file.path, &file.real_path)? {
                    return Ok(true);
                }
            }
        } else if ir_document_at(path, path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IrDocument, LowerOptions, encode_document_json, lower_rule};
    use rsigma_parser::{DiagnosticKind, SigmaParserErrorKind, parse_sigma_yaml};

    fn document_text(title: &str) -> String {
        let yaml = format!(
            "title: {title}\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"
        );
        let collection = parse_sigma_yaml(&yaml).unwrap();
        let rule = lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap();
        encode_document_json(&IrDocument::new(vec![rule], vec![], None), false).unwrap()
    }

    const YAML_RULE: &str = "title: YAML rule\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";

    #[test]
    fn parse_rules_file_falls_through_to_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rule.yml");
        std::fs::write(&path, YAML_RULE).unwrap();
        let collection = parse_rules_file(&path).unwrap();
        assert_eq!(collection.rules.len(), 1);
        assert_eq!(collection.rules[0].title, "YAML rule");
    }

    #[test]
    fn parse_rules_file_loads_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(&path, document_text("Document rule")).unwrap();
        let collection = parse_rules_file(&path).unwrap();
        assert_eq!(collection.rules.len(), 1);
        assert_eq!(collection.rules[0].title, "Document rule");
    }

    #[test]
    fn parse_rules_file_empty_json_is_empty_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.json");
        std::fs::write(&path, "").unwrap();
        let collection = parse_rules_file(&path).unwrap();
        assert!(collection.rules.is_empty());
        assert!(collection.correlations.is_empty());
    }

    #[test]
    fn parse_rules_text_inline_document() {
        let collection = parse_rules_text(&document_text("Inline"), None).unwrap();
        assert_eq!(collection.rules.len(), 1);
        assert_eq!(collection.rules[0].title, "Inline");
    }

    #[test]
    fn directory_loads_yaml_and_documents_and_ignores_other_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.yml"), YAML_RULE).unwrap();
        std::fs::write(dir.path().join("b.json"), document_text("Document rule")).unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"not a rule"}"#).unwrap();
        let collection = parse_rules_directory(dir.path(), &WalkOptions::default()).unwrap();
        assert_eq!(collection.rules.len(), 2);
        assert!(
            collection.diagnostics.is_empty(),
            "{:?}",
            collection.diagnostics
        );
    }

    #[test]
    fn broken_document_in_directory_is_a_file_diagnostic() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("broken.json"),
            r#"{"format":"rsigma-ir","ir_schema_version":3}"#,
        )
        .unwrap();
        let collection = parse_rules_directory(dir.path(), &WalkOptions::default()).unwrap();
        let [diagnostic] = collection.diagnostics.as_slice() else {
            panic!("expected one diagnostic: {:?}", collection.diagnostics);
        };
        assert_eq!(
            diagnostic.kind,
            DiagnosticKind::File(SigmaParserErrorKind::IrDocument)
        );
        assert!(
            diagnostic
                .to_string()
                .contains("IR schema version 3 is not supported"),
            "{diagnostic}"
        );
        assert!(
            diagnostic
                .path
                .as_deref()
                .is_some_and(|path| path.file_name().is_some_and(|name| name == "broken.json"))
        );
    }

    #[test]
    fn contains_ir_documents_cases() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = dir.path().join("rules");
        std::fs::create_dir_all(&yaml).unwrap();
        std::fs::write(yaml.join("a.yml"), YAML_RULE).unwrap();
        assert!(
            !contains_ir_documents(std::slice::from_ref(&yaml), &WalkOptions::default()).unwrap()
        );

        let mixed = dir.path().join("mixed");
        std::fs::create_dir_all(&mixed).unwrap();
        std::fs::write(mixed.join("b.json"), document_text("Doc")).unwrap();
        assert!(contains_ir_documents(&[mixed], &WalkOptions::default()).unwrap());

        let file = dir.path().join("single.json");
        std::fs::write(&file, document_text("Doc")).unwrap();
        assert!(contains_ir_documents(&[file], &WalkOptions::default()).unwrap());
        assert!(!contains_ir_documents(&[yaml.join("a.yml")], &WalkOptions::default()).unwrap());
    }

    /// A document whose first rule is clean and whose second rule has no
    /// description and a duplicate tag, at a path the first rule also has.
    fn second_rule_has_findings() -> String {
        let clean = "title: Clean\ndescription: Clean rule\nauthor: Tester\nlevel: low\ntags:\n    - attack.t1110\n    - attack.t1059\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";
        let flawed = "title: Flawed\nauthor: Tester\nlevel: low\ntags:\n    - attack.t1110\n    - attack.t1110\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 2\n    condition: selection\n";
        let rules = [clean, flawed]
            .iter()
            .map(|yaml| {
                let collection = parse_sigma_yaml(yaml).unwrap();
                lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap()
            })
            .collect();
        encode_document_json(&IrDocument::new(rules, vec![], None), true).unwrap()
    }

    fn assert_findings_on_second_rule(warnings: &[rsigma_parser::LintWarning]) {
        let path_of = |rule: rsigma_parser::LintRule| {
            warnings
                .iter()
                .find(|warning| warning.rule == rule)
                .map(|warning| warning.path.clone())
                .unwrap_or_else(|| panic!("no {rule:?} finding: {warnings:?}"))
        };
        assert_eq!(
            path_of(rsigma_parser::LintRule::MissingDescription),
            "/rules/1/description"
        );
        assert!(
            path_of(rsigma_parser::LintRule::DuplicateTags).starts_with("/rules/1/tags"),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .all(|warning| !warning.path.starts_with("/rules/0")),
            "{warnings:?}"
        );
    }

    #[test]
    fn lint_findings_name_the_entry_they_belong_to() {
        let text = second_rule_has_findings();
        let warnings = rsigma_parser::lint_str_with_reader(
            &text,
            Some(Path::new("rules.json")),
            &rsigma_parser::LintConfig::default(),
            &RULE_FILE_READER,
        );
        assert_findings_on_second_rule(&warnings);

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rules.json"), &text).unwrap();
        let results = rsigma_parser::lint_yaml_directory_with_reader(
            dir.path(),
            &rsigma_parser::LintConfig::default(),
            WalkOptions::default(),
            &RULE_FILE_READER,
        )
        .unwrap();
        let [result] = results.as_slice() else {
            panic!("expected one result: {results:?}");
        };
        assert_findings_on_second_rule(&result.warnings);
    }

    #[cfg(unix)]
    #[test]
    fn json_link_outside_the_boundary_is_skipped_unread() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("rules");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("a.yml"), YAML_RULE).unwrap();
        std::fs::write(outside.join("plain.json"), r#"{"name":"not a document"}"#).unwrap();
        std::fs::write(outside.join("document.json"), document_text("Outside")).unwrap();
        std::os::unix::fs::symlink(outside.join("plain.json"), root.join("plain.json")).unwrap();
        std::os::unix::fs::symlink(outside.join("document.json"), root.join("document.json"))
            .unwrap();

        let options = WalkOptions::new().confine_to(&root);
        let walk = rsigma_parser::walk::walk_files(&root, &RULE_FILE_READER.walk_options(options))
            .unwrap();
        let mut skipped: Vec<_> = walk
            .skipped
            .iter()
            .map(|entry| {
                assert_eq!(entry.reason, rsigma_parser::walk::SkipReason::OutsideRoot);
                entry.path.file_name().unwrap().to_owned()
            })
            .collect();
        skipped.sort();
        assert_eq!(skipped, ["document.json", "plain.json"]);

        let collection = parse_rules_directory(&root, &options).unwrap();
        assert_eq!(collection.rules.len(), 1);
        assert!(
            collection
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.kind == DiagnosticKind::SkippedPath),
            "{:?}",
            collection.diagnostics
        );
        assert_eq!(collection.diagnostics.len(), 2);
        assert!(!contains_ir_documents(std::slice::from_ref(&root), &options).unwrap());
    }

    #[test]
    fn unreadable_document_in_directory_is_a_file_diagnostic() {
        let dir = tempfile::tempdir().unwrap();
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(
            document_text("Wide")
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        std::fs::write(dir.path().join("wide.json"), utf16).unwrap();
        let collection = parse_rules_directory(dir.path(), &WalkOptions::default()).unwrap();
        let [diagnostic] = collection.diagnostics.as_slice() else {
            panic!("expected one diagnostic: {:?}", collection.diagnostics);
        };
        assert_eq!(
            diagnostic.kind,
            DiagnosticKind::File(SigmaParserErrorKind::Io)
        );
    }

    #[test]
    fn into_parser_error_keeps_json_location() {
        let error = DocumentError::Json(
            serde_json::from_str::<serde_json::Value>("{\n  \"a\": }").unwrap_err(),
        );
        let parser_error = error.into_parser_error();
        assert_eq!(parser_error.kind(), SigmaParserErrorKind::IrDocument);
        let location = parser_error.location().expect("JSON position");
        assert_eq!(location.line, 2);
        assert!(
            parser_error
                .to_string()
                .contains("invalid IR document JSON")
        );
    }
}
