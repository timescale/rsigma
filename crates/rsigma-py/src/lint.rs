//! Lint, format, and fix rules and IR documents.

use std::path::PathBuf;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rsigma_parser::lint::{FixDisposition, LintConfig, LintWarning, lint_yaml_str_with_config};
use rsigma_parser::{
    CollectionDiagnostic, DiagnosticKind, FormatError, SigmaParserError, SigmaParserErrorKind,
    SourceLocation, format_yaml, lint_file_with_reader, lint_str_with_reader,
    lint_yaml_directory_with_reader,
};

use crate::errors::{document_error, parse_error, parser_error};

fn config(path: Option<PathBuf>) -> PyResult<LintConfig> {
    let Some(path) = path else {
        return Ok(LintConfig::default());
    };
    LintConfig::load(&path).map_err(|error| match error {
        SigmaParserError::Io(error) => PyErr::from(error),
        other => PyValueError::new_err(format!("invalid lint config {}: {other}", path.display())),
    })
}

fn format_error(error: FormatError) -> PyErr {
    let diagnostic = match &error {
        FormatError::Yaml { line, column, .. } => {
            CollectionDiagnostic::error(DiagnosticKind::YamlSyntax, error.to_string())
                .with_location(Some(SourceLocation {
                    line: u32::try_from(*line).unwrap_or(u32::MAX),
                    col: u32::try_from(*column).unwrap_or(u32::MAX),
                }))
        }
        _ => CollectionDiagnostic::error(
            DiagnosticKind::Document(SigmaParserErrorKind::InvalidRule),
            error.to_string(),
        ),
    };
    parse_error(error.to_string(), &[diagnostic])
}

fn severity_label(severity: rsigma_parser::Severity) -> &'static str {
    match severity {
        rsigma_parser::Severity::Error => "error",
        rsigma_parser::Severity::Warning => "warning",
        rsigma_parser::Severity::Info => "info",
        rsigma_parser::Severity::Hint => "hint",
    }
}

fn warning_value(warning: &LintWarning) -> serde_json::Value {
    serde_json::json!({
        "rule": warning.rule.to_string(),
        "severity": severity_label(warning.severity),
        "message": warning.message,
        "path": warning.path,
        "line": warning.span.as_ref().map(|span| span.start_line + 1),
        "fix": warning.fix.as_ref().map(|fix| serde_json::json!({
            "title": fix.title,
            "disposition": match fix.disposition {
                FixDisposition::Safe => "safe",
                FixDisposition::Unsafe => "unsafe",
            },
        })),
    })
}

fn warning_list(py: Python<'_>, warnings: &[LintWarning]) -> PyResult<Py<PyAny>> {
    let values: Vec<serde_json::Value> = warnings.iter().map(warning_value).collect();
    pythonize::pythonize(py, &values)
        .map(Bound::unbind)
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

#[pyfunction]
#[pyo3(signature = (text, config=None))]
pub(crate) fn lint(py: Python<'_>, text: &str, config: Option<PathBuf>) -> PyResult<Py<PyAny>> {
    let cfg = self::config(config)?;
    let found = lint_str_with_reader(text, None, &cfg, &rsigma_ir::document::RULE_FILE_READER);
    warning_list(py, &found)
}

#[pyfunction]
#[pyo3(signature = (path, config=None))]
pub(crate) fn lint_file(
    py: Python<'_>,
    path: PathBuf,
    config: Option<PathBuf>,
) -> PyResult<Py<PyAny>> {
    let cfg = self::config(config)?;
    let result = lint_file_with_reader(&path, &cfg, &rsigma_ir::document::RULE_FILE_READER)
        .map_err(|error| parser_error(&error, Some(&path)))?;
    warning_list(py, &result.warnings)
}

#[pyfunction]
#[pyo3(signature = (path, config=None))]
pub(crate) fn lint_directory(
    py: Python<'_>,
    path: PathBuf,
    config: Option<PathBuf>,
) -> PyResult<Py<PyAny>> {
    let cfg = self::config(config)?;
    let results = lint_yaml_directory_with_reader(
        &path,
        &cfg,
        rsigma_parser::walk::WalkOptions::default(),
        &rsigma_ir::document::RULE_FILE_READER,
    )
    .map_err(|error| parser_error(&error, Some(&path)))?;
    let all: Vec<LintWarning> = results
        .into_iter()
        .flat_map(|result| result.warnings)
        .collect();
    warning_list(py, &all)
}

#[pyfunction]
pub(crate) fn lint_rules(py: Python<'_>) -> PyResult<Py<PyAny>> {
    pythonize::pythonize(py, &rsigma_parser::catalogue())
        .map(Bound::unbind)
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

#[pyfunction]
pub(crate) fn fmt(text: &str) -> PyResult<String> {
    if rsigma_ir::document::looks_like_ir_document(None, text) {
        return rsigma_ir::document::format_document(text)
            .map(|outcome| outcome.text)
            .map_err(|error| document_error(error, None));
    }
    format_yaml(text)
        .map(|outcome| outcome.formatted)
        .map_err(format_error)
}

#[pyclass(frozen)]
pub struct FixResult {
    #[pyo3(get)]
    pub text: String,
    #[pyo3(get)]
    pub applied: usize,
    #[pyo3(get)]
    pub failed: usize,
}

#[pyfunction]
#[pyo3(signature = (text, config=None))]
pub(crate) fn fix(text: &str, config: Option<PathBuf>) -> PyResult<FixResult> {
    let cfg = self::config(config)?;
    if rsigma_ir::document::looks_like_ir_document(None, text) {
        let fixed = rsigma_ir::document::fix_document(text, &cfg)
            .map_err(|error| document_error(error, None))?;
        return Ok(FixResult {
            text: fixed.text,
            applied: fixed.applied,
            failed: fixed.failed,
        });
    }
    let warnings = lint_yaml_str_with_config(text, &cfg);
    let safe: Vec<&LintWarning> = warnings
        .iter()
        .filter(|warning| {
            warning
                .fix
                .as_ref()
                .is_some_and(|fix| fix.disposition == FixDisposition::Safe)
        })
        .collect();
    if safe.is_empty() {
        return Ok(FixResult {
            text: text.to_string(),
            applied: 0,
            failed: 0,
        });
    }
    let outcome = rsigma_parser::apply_fixes_to_source(text, &safe);
    Ok(FixResult {
        text: outcome.fixed_source,
        applied: outcome.applied,
        failed: outcome.failed,
    })
}
