//! Convert rsigma-parser lint warnings and parse/compile errors into LSP
//! `Diagnostic` objects with resolved source positions.

use rsigma_parser::lint::{
    LintConfig, LintWarning, Severity as LintSeverity, lint_yaml_str_with_config,
};
use std::path::{Path, PathBuf};

use tower_lsp_server::ls_types::*;

use crate::position::{LineIndex, resolve_path};

/// Produce LSP diagnostics with lint config suppression. `root` is the
/// workspace folder holding the lint config, which its pipeline files must
/// stay inside.
pub fn diagnose_with_config(
    text: &str,
    config: &LintConfig,
    root: Option<&Path>,
    path: Option<&Path>,
) -> Vec<Diagnostic> {
    if let Some(path) = path
        && path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        if rsigma_ir::document::looks_like_ir_document(Some(path), text) {
            return diagnose_ir_document(text, config, Some(path));
        }
        return Vec::new();
    }
    let index = LineIndex::new(text);
    let mut diagnostics = Vec::new();

    // ── Layer 1: Lint (includes YAML parse errors) ──────────────────────
    let mut warnings = lint_yaml_str_with_config(text, config);
    if !config.pipelines.is_empty() {
        let pipelines = lint_pipelines(&config.pipelines, root);
        let found = rsigma_eval::lint::unresolved_placeholders(text, &pipelines);
        warnings.extend(rsigma_parser::finalize_external_warnings(
            text, found, config,
        ));
    }
    for w in &warnings {
        diagnostics.push(lint_warning_to_diagnostic(w, text, &index));
    }

    // ── Layer 2: AST parse errors ───────────────────────────────────────
    match rsigma_parser::parse_sigma_yaml(text) {
        Ok(collection) => {
            // ── Layer 3: Compile errors ─────────────────────────────
            for rule in &collection.rules {
                if let Err(e) = rsigma_eval::compile_rule(rule) {
                    diagnostics.push(compile_error_to_diagnostic(&e.to_string(), text, &index));
                }
            }
        }
        Err(e) => {
            diagnostics.push(parse_error_to_diagnostic(&e.to_string(), text, &index));
        }
    }

    diagnostics
}

/// Diagnostics for an rsigma IR document.
///
/// Decode errors use the JSON line and column, or the entry a key or load error
/// names. Lint findings and compile errors land on the entry they belong to.
pub fn diagnose_ir_document(
    text: &str,
    config: &LintConfig,
    path: Option<&Path>,
) -> Vec<Diagnostic> {
    use rsigma_ir::document::{DocumentError, decode_document_stream, document_entry_ranges};

    let index = LineIndex::new(text);
    let ranges = document_entry_ranges(text);
    let entry_range = |pointer: &str| -> Range {
        ranges
            .iter()
            .find(|(found, _)| found == pointer)
            .map(|(_, range)| {
                Range::new(index.position_of(range.start), index.position_of(range.end))
            })
            .unwrap_or_else(|| first_line_range(text, &index))
    };
    let pointer_of = |path: &str| -> Option<String> {
        let parts: Vec<&str> = path
            .trim_start_matches('/')
            .split(['/', '.'])
            .filter(|part| !part.is_empty())
            .collect();
        let kind = parts.first()?;
        let index = parts.get(1)?;
        Some(format!("/{kind}/{index}"))
    };

    let document = match decode_document_stream(text) {
        Ok(document) => document,
        Err(error) => {
            let range = match &error {
                DocumentError::Json(json) => {
                    let line = json.line().saturating_sub(1) as u32;
                    let col = json.column().saturating_sub(1) as u32;
                    Range::new(Position::new(line, col), Position::new(line, col + 1))
                }
                DocumentError::UnknownKey { path } => pointer_of(path)
                    .map_or_else(|| first_line_range(text, &index), |p| entry_range(&p)),
                _ => first_line_range(text, &index),
            };
            return vec![Diagnostic {
                range,
                severity: Some(DiagnosticSeverity::ERROR),
                code: Some(NumberOrString::String("ir_document_error".to_string())),
                source: Some("rsigma".to_string()),
                message: error.to_string(),
                ..Default::default()
            }];
        }
    };

    let collection = match document.into_collection() {
        Ok(collection) => collection,
        Err(error) => {
            if let DocumentError::Raise { pointer, .. } = &error {
                return vec![Diagnostic {
                    range: entry_range(pointer),
                    severity: Some(DiagnosticSeverity::ERROR),
                    code: Some(NumberOrString::String("ir_document_error".to_string())),
                    source: Some("rsigma".to_string()),
                    message: error.to_string(),
                    ..Default::default()
                }];
            }
            return Vec::new();
        }
    };

    let mut diagnostics = Vec::new();
    let warnings = rsigma_parser::lint_str_with_reader(
        text,
        path,
        config,
        &rsigma_ir::document::RULE_FILE_READER,
    );
    for warning in &warnings {
        let range = pointer_of(&warning.path)
            .map_or_else(|| first_line_range(text, &index), |p| entry_range(&p));
        diagnostics.push(Diagnostic {
            range,
            severity: Some(lint_severity_to_lsp(warning.severity)),
            code: Some(NumberOrString::String(warning.rule.to_string())),
            source: Some("rsigma".to_string()),
            message: warning.message.clone(),
            ..Default::default()
        });
    }

    for (index_of_rule, rule) in collection.rules.iter().enumerate() {
        if let Err(error) = rsigma_eval::compile_rule(rule) {
            diagnostics.push(Diagnostic {
                range: entry_range(&format!("/rules/{index_of_rule}")),
                severity: Some(DiagnosticSeverity::ERROR),
                code: Some(NumberOrString::String("compile_error".to_string())),
                source: Some("rsigma".to_string()),
                message: error.to_string(),
                ..Default::default()
            });
        }
    }
    diagnostics
}

fn first_line_range(text: &str, index: &LineIndex) -> Range {
    let (start, end) = index.line_range(0);
    Range::new(
        index.position_of(start),
        index.position_of(end.min(text.len())),
    )
}

fn lint_severity_to_lsp(severity: LintSeverity) -> DiagnosticSeverity {
    match severity {
        LintSeverity::Error => DiagnosticSeverity::ERROR,
        LintSeverity::Warning => DiagnosticSeverity::WARNING,
        LintSeverity::Info => DiagnosticSeverity::INFORMATION,
        LintSeverity::Hint => DiagnosticSeverity::HINT,
    }
}

/// The pipelines a lint config's `pipelines:` list names, skipping (and
/// logging) any that fail to load. A pipeline file must lie inside `root`
/// (relative paths resolve against it); one outside is skipped without
/// being opened.
fn lint_pipelines(specs: &[String], root: Option<&Path>) -> Vec<rsigma_eval::Pipeline> {
    let mut pipelines = Vec::new();
    for spec in specs {
        let loaded = match rsigma_eval::resolve_builtin_pipeline(spec) {
            Some(result) => result.map_err(|e| e.to_string()),
            None => match root.and_then(|root| confined(spec, root)) {
                Some(path) => rsigma_eval::parse_pipeline_file(&path).map_err(|e| e.to_string()),
                None => Err("it is outside the workspace folder".to_string()),
            },
        };
        match loaded {
            Ok(pipeline) => pipelines.push(pipeline),
            Err(error) => log::warn!("lint config pipeline '{spec}' failed to load: {error}"),
        }
    }
    pipelines.sort_by_key(|p| p.priority);
    pipelines
}

/// The file `spec` names inside `root`, a canonical workspace folder, or
/// `None` when it lies outside or does not exist. A network or device path
/// (two leading slashes of either kind), or on Windows a path on another
/// drive, is outside before the filesystem is asked: resolving one can
/// connect to another machine.
fn confined(spec: &str, root: &Path) -> Option<PathBuf> {
    if spec.replace('/', "\\").starts_with("\\\\") {
        return None;
    }
    let path = root.join(spec);
    #[cfg(windows)]
    if drive(&path) != drive(root) {
        return None;
    }
    let real = std::fs::canonicalize(&path).ok()?;
    real.starts_with(root).then_some(real)
}

/// The drive letter or other prefix `path` starts with, in one case.
#[cfg(windows)]
fn drive(path: &Path) -> Option<String> {
    use std::path::{Component, Prefix};
    match path.components().next()? {
        Component::Prefix(prefix) => Some(match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                char::from(letter.to_ascii_uppercase()).to_string()
            }
            _ => prefix.as_os_str().to_string_lossy().to_ascii_uppercase(),
        }),
        _ => None,
    }
}

/// Convert a `LintWarning` to an LSP `Diagnostic`.
///
/// Uses the pre-resolved `span` if available, otherwise falls back to
/// resolving the JSON-pointer `path` against the raw text.
fn lint_warning_to_diagnostic(warning: &LintWarning, text: &str, index: &LineIndex) -> Diagnostic {
    let range = if let Some(span) = &warning.span {
        Range::new(
            Position::new(span.start_line, span.start_col),
            Position::new(span.end_line, span.end_col),
        )
    } else {
        resolve_path(text, index, &warning.path)
    };

    let severity = match warning.severity {
        LintSeverity::Error => DiagnosticSeverity::ERROR,
        LintSeverity::Warning => DiagnosticSeverity::WARNING,
        LintSeverity::Info => DiagnosticSeverity::INFORMATION,
        LintSeverity::Hint => DiagnosticSeverity::HINT,
    };

    Diagnostic {
        range,
        severity: Some(severity),
        code: Some(NumberOrString::String(warning.rule.to_string())),
        source: Some("rsigma".to_string()),
        message: warning.message.clone(),
        ..Default::default()
    }
}

/// Convert a parse error string to an LSP `Diagnostic`.
fn parse_error_to_diagnostic(message: &str, text: &str, index: &LineIndex) -> Diagnostic {
    let range =
        extract_range_from_error(message, index).unwrap_or_else(|| resolve_path(text, index, "/"));

    Diagnostic {
        range,
        severity: Some(DiagnosticSeverity::ERROR),
        code: Some(NumberOrString::String("parse_error".to_string())),
        source: Some("rsigma".to_string()),
        message: message.to_string(),
        ..Default::default()
    }
}

/// Convert a compile error string to an LSP `Diagnostic`.
///
/// Attempts to resolve a more precise location when the error message contains
/// enough information (e.g. highlighting the unknown identifier within the
/// condition line for "unknown detection identifier" errors).
fn compile_error_to_diagnostic(message: &str, text: &str, index: &LineIndex) -> Diagnostic {
    let range = resolve_compile_error_range(message, text, index);

    Diagnostic {
        range,
        severity: Some(DiagnosticSeverity::ERROR),
        code: Some(NumberOrString::String("compile_error".to_string())),
        source: Some("rsigma".to_string()),
        message: message.to_string(),
        ..Default::default()
    }
}

/// Resolve a more precise location for compile errors when possible.
fn resolve_compile_error_range(message: &str, text: &str, index: &LineIndex) -> Range {
    // "unknown detection identifier: X" — highlight X in the condition line
    if let Some(name) = message.strip_prefix("unknown detection identifier: ") {
        let name = name.trim();
        if !name.is_empty() {
            for (i, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                let indent = line.len() - trimmed.len();
                if indent > 0
                    && trimmed.starts_with("condition:")
                    && let Some(offset) = line.find(name)
                {
                    return Range::new(
                        Position::new(i as u32, offset as u32),
                        Position::new(i as u32, (offset + name.len()) as u32),
                    );
                }
            }
        }
    }

    // Default: point to the condition line
    resolve_path(text, index, "/detection/condition")
}

/// Try to extract line/column from error messages like "at line 5 column 3".
fn extract_range_from_error(message: &str, index: &LineIndex) -> Option<Range> {
    let line_idx = message.find("line ")?;
    let after_line = &message[line_idx + 5..];
    let line_end = after_line
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after_line.len());
    let line: u32 = after_line[..line_end].parse().ok()?;
    let line = line.saturating_sub(1); // 1-indexed -> 0-indexed

    let col = if let Some(col_idx) = message.find("column ") {
        let after_col = &message[col_idx + 7..];
        let col_end = after_col
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_col.len());
        after_col[..col_end].parse::<u32>().unwrap_or(0)
    } else {
        0
    };

    let (_, line_end_offset) = index.line_range(line as usize);
    Some(Range::new(
        Position::new(line, col),
        index.position_of(line_end_offset),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_pipelines_enable_the_placeholder_check() {
        let text = "title: T\nlogsource:\n  category: test\ndetection:\n  sel:\n    F|contains|expand: '%x%'\n  condition: sel\n";
        let code = |d: &Diagnostic| match &d.code {
            Some(NumberOrString::String(code)) => code.clone(),
            _ => String::new(),
        };
        let plain = diagnose_with_config(text, &LintConfig::default(), None, None);
        assert!(!plain.iter().any(|d| code(d) == "unresolved_placeholder"));
        let config = LintConfig {
            pipelines: vec!["ecs_windows".to_string()],
            ..Default::default()
        };
        let diags = diagnose_with_config(text, &config, None, None);
        let finding = diags
            .iter()
            .find(|d| code(d) == "unresolved_placeholder")
            .expect("finding");
        assert_eq!(finding.range.start.line, 5);
    }

    #[test]
    fn lint_pipelines_stay_inside_the_workspace_folder() {
        let dir = std::env::temp_dir().join(format!("rsigma-lsp-pipelines-{}", std::process::id()));
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let pipeline = "name: P\nvars:\n  x: [y]\ntransformations: []\n";
        std::fs::write(workspace.join("inside.yml"), pipeline).unwrap();
        std::fs::write(dir.join("outside.yml"), pipeline).unwrap();
        let root = std::fs::canonicalize(&workspace).unwrap();
        let outside = dir.join("outside.yml").display().to_string();
        let specs = |spec: &str| vec![spec.to_string()];

        assert_eq!(lint_pipelines(&specs("inside.yml"), Some(&root)).len(), 1);
        let absolute = workspace.join("inside.yml").display().to_string();
        assert_eq!(lint_pipelines(&specs(&absolute), Some(&root)).len(), 1);
        for spec in [
            outside.as_str(),
            "../outside.yml",
            "missing.yml",
            r"\\host\share\p.yml",
            "//host/share/p.yml",
            r"\\.\pipe\p",
        ] {
            assert!(
                lint_pipelines(&specs(spec), Some(&root)).is_empty(),
                "{spec}"
            );
        }
        assert!(lint_pipelines(&specs("inside.yml"), None).is_empty());
        assert_eq!(lint_pipelines(&specs("ecs_windows"), None).len(), 1);
        #[cfg(unix)]
        assert!(lint_pipelines(&specs("/dev/zero"), Some(Path::new("/dev"))).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn extract_range_from_yaml_error() {
        // yaml_serde typical error format
        let msg = "invalid type: string \"foo\", expected a mapping at line 5 column 3";
        let text = "title: Test\nstatus: test\nlevel: high\nlogsource:\n  foo\n";
        let index = LineIndex::new(text);
        let range = extract_range_from_error(msg, &index).unwrap();
        assert_eq!(range.start.line, 4); // line 5 -> 0-indexed line 4
        assert_eq!(range.start.character, 3);
    }

    #[test]
    fn extract_range_line_only() {
        let msg = "unexpected character at line 2";
        let text = "title: Test\nbad\n";
        let index = LineIndex::new(text);
        let range = extract_range_from_error(msg, &index).unwrap();
        assert_eq!(range.start.line, 1); // line 2 -> 0-indexed line 1
        assert_eq!(range.start.character, 0); // no column
    }

    #[test]
    fn extract_range_no_match() {
        let msg = "something went wrong";
        let text = "title: Test\n";
        let index = LineIndex::new(text);
        assert!(extract_range_from_error(msg, &index).is_none());
    }

    #[test]
    fn compile_error_unknown_detection_highlights_name() {
        let text = "\
title: Test
detection:
    selection:
        User: admin
    condition: selecton
";
        let index = LineIndex::new(text);
        let range =
            resolve_compile_error_range("unknown detection identifier: selecton", text, &index);
        // Should point to "selecton" in the condition line (line 4)
        assert_eq!(range.start.line, 4);
        let line = text.lines().nth(4).unwrap();
        let offset = line.find("selecton").unwrap();
        assert_eq!(range.start.character, offset as u32);
        assert_eq!(range.end.character, (offset + "selecton".len()) as u32);
    }

    #[test]
    fn compile_error_fallback_to_condition_line() {
        let text = "\
title: Test
detection:
    selection:
        User: admin
    condition: selection
";
        let index = LineIndex::new(text);
        let range =
            resolve_compile_error_range("invalid modifier combination: something", text, &index);
        // Should point to the condition line (line 4)
        assert_eq!(range.start.line, 4);
    }
}

#[cfg(test)]
mod ir_document_tests {
    use super::*;
    use rsigma_ir::document::document_entry_ranges;
    use rsigma_ir::lower::lower_correlation;
    use rsigma_ir::{
        IrDetection, IrDetectionItem, IrDocument, IrMatcher, LowerOptions, lower_rule,
    };
    use rsigma_parser::parse_sigma_yaml;

    fn rule(title: &str, extra: &str) -> rsigma_ir::IrRule {
        let yaml = format!(
            "title: {title}\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n{extra}"
        );
        let collection = parse_sigma_yaml(&yaml).unwrap();
        lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap()
    }

    fn document(rules: Vec<rsigma_ir::IrRule>) -> String {
        rsigma_ir::encode_document_json(&IrDocument::new(rules, Vec::new(), None), true).unwrap()
    }

    fn entry_line(text: &str, pointer: &str) -> u32 {
        let ranges = document_entry_ranges(text);
        let range = ranges
            .iter()
            .find(|(found, _)| found == pointer)
            .map(|(_, range)| range)
            .unwrap();
        LineIndex::new(text).position_of(range.start).line
    }

    #[test]
    fn ir_decode_error_has_json_position() {
        let text =
            "{\n  \"format\": \"rsigma-ir\",\n  \"ir_schema_version\": 4,\n  \"rules\": [}\n";
        let diagnostics = diagnose_ir_document(text, &LintConfig::default(), None);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].range.start.line, 3, "{diagnostics:?}");
    }

    #[test]
    fn ir_unknown_key_lands_on_its_rule() {
        let text = document(vec![rule("One", ""), rule("Two", "")]).replacen(
            "\"matcher\":",
            "\"matchr\":",
            1,
        );
        let expected = entry_line(&text, "/rules/0");
        let diagnostics = diagnose_ir_document(&text, &LintConfig::default(), None);
        let diagnostic = diagnostics
            .iter()
            .find(|d| d.code == Some(NumberOrString::String("ir_document_error".into())))
            .unwrap();
        assert_eq!(diagnostic.range.start.line, expected, "{diagnostics:?}");
    }

    #[test]
    fn ir_raise_error_lands_on_its_rule() {
        let yaml = "title: Corr\nid: corr\ncorrelation:\n    type: temporal\n    rules: [a, b]\n    group-by: [User]\n    timespan: 5m\n    condition: a and b\n";
        let collection = parse_sigma_yaml(yaml).unwrap();
        let mut correlation = lower_correlation(&collection.correlations[0]).unwrap();
        correlation.timespan.seconds = 60;
        let text = rsigma_ir::encode_document_json(
            &IrDocument::new(Vec::new(), vec![correlation], None),
            true,
        )
        .unwrap();
        let expected = entry_line(&text, "/correlations/0");
        let diagnostics = diagnose_ir_document(&text, &LintConfig::default(), None);
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].range.start.line, expected);
        assert!(
            diagnostics[0].message.contains("timespan"),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn ir_lint_finding_lands_on_its_rule() {
        let text = document(vec![rule("No description", "")]);
        let expected = entry_line(&text, "/rules/0");
        let diagnostics = diagnose_ir_document(&text, &LintConfig::default(), None);
        let finding = diagnostics
            .iter()
            .find(|d| d.code == Some(NumberOrString::String("missing_description".into())))
            .unwrap();
        assert_eq!(finding.range.start.line, expected);
    }

    #[test]
    fn ir_compile_error_lands_on_its_rule() {
        let mut rule = rule("Bad regex", "");
        rule.detections.insert(
            "selection".to_string(),
            IrDetection::AllOf(vec![IrDetectionItem {
                field: Some("Field".to_string()),
                matcher: IrMatcher::Regex {
                    pattern: "(".to_string(),
                    case_insensitive: false,
                    multiline: false,
                    dotall: false,
                    cased: false,
                },
                exists: None,
            }]),
        );
        let text = document(vec![rule]);
        let expected = entry_line(&text, "/rules/0");
        let diagnostics = diagnose_ir_document(&text, &LintConfig::default(), None);
        let compile = diagnostics
            .iter()
            .find(|d| d.code == Some(NumberOrString::String("compile_error".into())))
            .unwrap();
        assert_eq!(compile.range.start.line, expected);
    }

    #[test]
    fn plain_json_gets_no_diagnostics() {
        let diagnostics = diagnose_with_config(
            "{\"name\":\"not a rule\"}",
            &LintConfig::default(),
            None,
            Some(Path::new("package.json")),
        );
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }
}
