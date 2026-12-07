//! The Python exception hierarchy.

use std::path::Path;

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use rsigma_ir::document::DocumentError;
use rsigma_parser::{CollectionDiagnostic, SigmaCollection, SigmaParserError};

create_exception!(_rsigma, RSigmaError, PyException);
create_exception!(_rsigma, ParseError, RSigmaError);
create_exception!(_rsigma, PipelineError, RSigmaError);
create_exception!(_rsigma, EvalError, RSigmaError);
create_exception!(_rsigma, StateError, RSigmaError);
create_exception!(_rsigma, ConvertError, RSigmaError);
create_exception!(_rsigma, DaemonError, RSigmaError);

/// A `ParseError` whose `diagnostics` attribute lists `diagnostics`.
pub(crate) fn parse_error(message: String, diagnostics: &[CollectionDiagnostic]) -> PyErr {
    Python::attach(|py| {
        let error = ParseError::new_err(message);
        let attached = pythonize::pythonize(py, diagnostics)
            .map_err(|error| ParseError::new_err(error.to_string()))
            .and_then(|value| error.value(py).setattr("diagnostics", value));
        match attached {
            Ok(()) => error,
            Err(failure) => failure,
        }
    })
}

/// Raise `ParseError` with every diagnostic when `collection` has an error.
pub(crate) fn check_collection(collection: &SigmaCollection) -> PyResult<()> {
    if !collection.has_errors() {
        return Ok(());
    }
    let message = collection
        .errors()
        .map(|diagnostic| diagnostic.message.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    Err(parse_error(message, &collection.diagnostics))
}

/// A `ParseError` for a rule source that could not be read or parsed at all.
pub(crate) fn parser_error(error: &SigmaParserError, path: Option<&Path>) -> PyErr {
    let diagnostic = match path {
        Some(path) => CollectionDiagnostic::file(path, error),
        None => CollectionDiagnostic::document(error),
    };
    parse_error(error.to_string(), &[diagnostic])
}

/// A `ParseError` for an IR document or rule source that could not be read or
/// decoded.
pub(crate) fn document_error(error: DocumentError, path: Option<&Path>) -> PyErr {
    let message = error.to_string();
    let parser = error.into_parser_error();
    let diagnostic = match path {
        Some(path) => CollectionDiagnostic::file(path, &parser),
        None => CollectionDiagnostic::document(&parser),
    };
    parse_error(message, &[diagnostic])
}
