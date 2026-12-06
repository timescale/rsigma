//! Linting through a [`RuleFileReader`] that substitutes Sigma text for a
//! file and maps findings back.

use std::path::Path;

use rsigma_parser::{
    FileLintResult, LintConfig, LintRule, LintSource, LintWarning, RuleFileReader, SigmaCollection,
    lint_str_with_reader, lint_yaml_directory_with_options, lint_yaml_directory_with_reader,
    walk::{WalkOptions, any_walked_file},
};

const DOC_RULE: &str = "title: Doc rule\nname: doc_rule\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";

const DESCRIBED_RULE: &str = "title: Described\ndescription: Has a description\nauthor: Tester\nlevel: low\ntags:\n    - attack.t1110\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";

const DUPLICATE_TAG_RULE: &str = "title: Duplicated\ndescription: Has a duplicate tag\nauthor: Tester\nlevel: low\ntags:\n    - attack.t1110\n    - attack.t1110\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";

fn is_json(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

fn accept_mixed(path: &Path) -> bool {
    path.extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("yml")
            || ext.eq_ignore_ascii_case("yaml")
            || ext.eq_ignore_ascii_case("json")
    })
}

fn accept_sigma(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("sigma"))
}

fn parse_text(_: Option<&Path>, text: &str) -> rsigma_parser::Result<SigmaCollection> {
    rsigma_parser::parse_sigma_yaml(text)
}

fn prefix_document(index: usize, mut warning: LintWarning) -> LintWarning {
    warning.path = format!("/doc/{index}{}", warning.path);
    warning
}

fn lint_doc(_: Option<&Path>, _: &str) -> Option<std::result::Result<LintSource, String>> {
    Some(Ok(LintSource {
        documents: vec![DOC_RULE.to_string()],
        remap: Box::new(prefix_document),
    }))
}

fn lint_two_docs(_: Option<&Path>, _: &str) -> Option<std::result::Result<LintSource, String>> {
    Some(Ok(LintSource {
        documents: vec![DESCRIBED_RULE.to_string(), DUPLICATE_TAG_RULE.to_string()],
        remap: Box::new(prefix_document),
    }))
}

fn lint_doc_or_yaml(
    path: Option<&Path>,
    _text: &str,
) -> Option<std::result::Result<LintSource, String>> {
    path.filter(|path| is_json(path)).map(|_| {
        Ok(LintSource {
            documents: vec![DOC_RULE.to_string()],
            remap: Box::new(|_, warning| warning),
        })
    })
}

fn failing_source(_: Option<&Path>, _: &str) -> Option<std::result::Result<LintSource, String>> {
    Some(Err("cannot decode the rule document".to_string()))
}

fn reader(accept: fn(&Path) -> bool, lint_source: rsigma_parser::LintSourceFn) -> RuleFileReader {
    RuleFileReader {
        accept,
        sniff: any_walked_file,
        parse: parse_text,
        lint_source,
    }
}

fn result_for<'a>(results: &'a [FileLintResult], name: &str) -> &'a FileLintResult {
    results
        .iter()
        .find(|result| result.path.file_name().is_some_and(|n| n == name))
        .unwrap_or_else(|| panic!("no result for {name}: {results:?}"))
}

#[test]
fn lint_source_text_is_linted_and_remapped() {
    let warnings = lint_str_with_reader(
        "{}",
        Some(Path::new("rules.json")),
        &LintConfig::default(),
        &reader(is_json, lint_doc),
    );
    let finding = warnings
        .iter()
        .find(|warning| warning.rule == LintRule::MissingDescription)
        .unwrap_or_else(|| panic!("expected a missing-description finding: {warnings:?}"));
    assert!(
        finding.path.starts_with("/doc/0"),
        "finding path was {}",
        finding.path
    );
}

#[test]
fn findings_name_the_document_they_belong_to() {
    let warnings = lint_str_with_reader(
        "{}",
        Some(Path::new("rules.json")),
        &LintConfig::default(),
        &reader(is_json, lint_two_docs),
    );
    let duplicate = warnings
        .iter()
        .find(|warning| warning.rule == LintRule::DuplicateTags)
        .unwrap_or_else(|| panic!("expected a duplicate-tags finding: {warnings:?}"));
    assert!(
        duplicate.path.starts_with("/doc/1/"),
        "finding path was {}",
        duplicate.path
    );
    let span = duplicate.span.as_ref().expect("span within the document");
    let lines: Vec<&str> = DUPLICATE_TAG_RULE.lines().collect();
    assert!(
        lines[span.start_line as usize].contains("attack.t1110"),
        "{span:?}"
    );
    assert!(
        warnings
            .iter()
            .all(|warning| !warning.path.starts_with("/doc/0")),
        "{warnings:?}"
    );
}

#[test]
fn lint_source_error_is_ir_document_error() {
    let warnings = lint_str_with_reader(
        "{}",
        Some(Path::new("broken.json")),
        &LintConfig::default(),
        &reader(is_json, failing_source),
    );
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].rule, LintRule::IrDocumentError);
    assert!(
        warnings[0]
            .message
            .contains("cannot decode the rule document"),
        "{}",
        warnings[0].message
    );
}

fn correlation_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("correlation.yml"),
        "title: Corr\ncorrelation:\n    type: event_count\n    rules: [doc_rule]\n    timespan: 1m\n    condition:\n        gte: 2\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("document.json"), "{}").unwrap();
    dir
}

fn has_unknown_reference(results: &[FileLintResult]) -> bool {
    result_for(results, "correlation.yml")
        .warnings
        .iter()
        .any(|warning| warning.rule == LintRule::UnknownRuleReference)
}

#[test]
fn cross_file_index_sees_lint_source_rules() {
    let dir = correlation_dir();
    let results = lint_yaml_directory_with_reader(
        dir.path(),
        &LintConfig::default(),
        WalkOptions::default(),
        &reader(accept_mixed, lint_doc_or_yaml),
    )
    .unwrap();
    assert!(
        !has_unknown_reference(&results),
        "the rule from the document should be indexed: {results:?}"
    );

    let plain = lint_yaml_directory_with_reader(
        dir.path(),
        &LintConfig::default(),
        WalkOptions::default(),
        &reader(accept_mixed, |_, _| None),
    )
    .unwrap();
    assert!(
        has_unknown_reference(&plain),
        "without the substituted source the reference is unknown: {plain:?}"
    );
}

#[test]
fn lint_directory_with_options_keeps_the_callers_filter() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rule.sigma"), DOC_RULE).unwrap();
    std::fs::write(dir.path().join("rule.yml"), DOC_RULE).unwrap();
    let results = lint_yaml_directory_with_options(
        dir.path(),
        &LintConfig::default(),
        WalkOptions::default().accept(accept_sigma),
    )
    .unwrap();
    let names: Vec<_> = results
        .iter()
        .filter_map(|result| result.path.file_name())
        .collect();
    assert_eq!(names, ["rule.sigma"]);
}
