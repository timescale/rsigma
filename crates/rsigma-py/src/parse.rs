//! Parse YAML and IR documents into a collection.

use std::path::PathBuf;

use pyo3::prelude::*;

use crate::errors::{ParseError, check_collection, document_error, parser_error};

#[pyclass(frozen)]
pub struct ParseResult {
    collection: Py<PyAny>,
    diagnostics: Py<PyAny>,
}

#[pymethods]
impl ParseResult {
    #[getter]
    fn collection(&self, py: Python<'_>) -> Py<PyAny> {
        self.collection.clone_ref(py)
    }

    #[getter]
    fn diagnostics(&self, py: Python<'_>) -> Py<PyAny> {
        self.diagnostics.clone_ref(py)
    }
}

fn result(py: Python<'_>, collection: &rsigma_parser::SigmaCollection) -> PyResult<ParseResult> {
    Ok(ParseResult {
        collection: pythonize::pythonize(py, collection)
            .map(Bound::unbind)
            .map_err(|error| ParseError::new_err(error.to_string()))?,
        diagnostics: pythonize::pythonize(py, &collection.diagnostics)
            .map(Bound::unbind)
            .map_err(|error| ParseError::new_err(error.to_string()))?,
    })
}

fn finish(
    py: Python<'_>,
    collection: rsigma_parser::SigmaCollection,
    strict: bool,
) -> PyResult<ParseResult> {
    if strict {
        check_collection(&collection)?;
    }
    result(py, &collection)
}

#[pyfunction]
#[pyo3(signature = (text, strict=true))]
pub(crate) fn parse(py: Python<'_>, text: &str, strict: bool) -> PyResult<ParseResult> {
    let collection = rsigma_ir::document::parse_rules_text(text, None)
        .map_err(|error| document_error(error, None))?;
    finish(py, collection, strict)
}

#[pyfunction]
#[pyo3(signature = (path, strict=true))]
pub(crate) fn parse_file(py: Python<'_>, path: PathBuf, strict: bool) -> PyResult<ParseResult> {
    let collection = rsigma_ir::document::parse_rules_file(&path)
        .map_err(|error| document_error(error, Some(&path)))?;
    finish(py, collection, strict)
}

#[pyfunction]
#[pyo3(signature = (path, strict=true))]
pub(crate) fn parse_directory(
    py: Python<'_>,
    path: PathBuf,
    strict: bool,
) -> PyResult<ParseResult> {
    let options = rsigma_parser::walk::WalkOptions::default();
    let collection = rsigma_ir::document::parse_rules_directory(&path, &options)
        .map_err(|error| parser_error(&error, Some(&path)))?;
    finish(py, collection, strict)
}
