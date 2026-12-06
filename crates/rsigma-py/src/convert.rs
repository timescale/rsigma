//! Convert rules and IR documents with rsigma's native backends.

use std::collections::HashMap;

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};
use rsigma_convert::backends::{NATIVE_TARGETS, native_backend};
use rsigma_convert::convert_collection;

use crate::convert_py::text;
use crate::engine::decode_ir;
use crate::errors::{ConvertError, check_collection, document_error};
use crate::pipelines::resolve_pipelines;

#[pyclass(frozen)]
pub struct ConversionResult {
    #[pyo3(get)]
    pub queries: Py<PyAny>,
    #[pyo3(get)]
    pub warnings: Vec<String>,
}

#[pyfunction]
pub(crate) fn backends() -> Vec<String> {
    NATIVE_TARGETS
        .iter()
        .map(|target| (*target).to_string())
        .collect()
}

fn options(value: Option<&Bound<'_, PyAny>>) -> PyResult<HashMap<String, String>> {
    let mut map = HashMap::new();
    let Some(value) = value else {
        return Ok(map);
    };
    let not_strings = || PyTypeError::new_err("options must be a dict of str to str");
    let dict = value.cast::<PyDict>().map_err(|_| not_strings())?;
    for (key, item) in dict.iter() {
        let (Ok(key), Ok(item)) = (key.cast::<PyString>(), item.cast::<PyString>()) else {
            return Err(not_strings());
        };
        map.insert(key.to_cow()?.into_owned(), item.to_cow()?.into_owned());
    }
    Ok(map)
}

fn convert_collection_to_result(
    py: Python<'_>,
    collection: &rsigma_parser::SigmaCollection,
    target: &str,
    pipelines: Option<&Bound<'_, PyAny>>,
    output_format: Option<&str>,
    options_value: Option<&Bound<'_, PyAny>>,
) -> PyResult<ConversionResult> {
    let options = options(options_value)?;
    let backend = native_backend(target, &options).ok_or_else(|| {
        ConvertError::new_err(format!(
            "unknown target '{target}'; available: {}",
            NATIVE_TARGETS.join(", ")
        ))
    })?;
    let pipelines = resolve_pipelines(pipelines)?;
    let format = output_format.unwrap_or("default");
    let output = convert_collection(backend.as_ref(), collection, &pipelines, format)
        .map_err(|error| ConvertError::new_err(error.to_string()))?;
    if !output.errors.is_empty() {
        let message = output
            .errors
            .iter()
            .map(|(title, error)| format!("rule '{title}': {error}"))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(ConvertError::new_err(message));
    }
    let mut queries = Vec::new();
    let mut warnings = Vec::new();
    for result in &output.queries {
        for query in &result.queries {
            queries.push(serde_json::json!({
                "rule_id": result.rule_id,
                "rule_title": result.rule_title,
                "query": query,
            }));
        }
        for warning in &result.warnings {
            warnings.push(format!("rule '{}': {warning}", result.rule_title));
        }
    }
    Ok(ConversionResult {
        queries: pythonize::pythonize(py, &queries)
            .map(Bound::unbind)
            .map_err(|error| ConvertError::new_err(error.to_string()))?,
        warnings,
    })
}

#[pyfunction]
#[pyo3(signature = (text, target, pipelines=None, output_format=None, options=None))]
pub(crate) fn convert(
    py: Python<'_>,
    text: &str,
    target: &str,
    pipelines: Option<&Bound<'_, PyAny>>,
    output_format: Option<&str>,
    options: Option<&Bound<'_, PyAny>>,
) -> PyResult<ConversionResult> {
    let collection = rsigma_ir::document::parse_rules_text(text, None)
        .map_err(|error| document_error(error, None))?;
    check_collection(&collection)?;
    convert_collection_to_result(py, &collection, target, pipelines, output_format, options)
}

#[pyfunction]
#[pyo3(signature = (document, target, pipelines=None, output_format=None, options=None))]
pub(crate) fn convert_ir(
    py: Python<'_>,
    document: &Bound<'_, PyAny>,
    target: &str,
    pipelines: Option<&Bound<'_, PyAny>>,
    output_format: Option<&str>,
    options: Option<&Bound<'_, PyAny>>,
) -> PyResult<ConversionResult> {
    let collection = decode_ir(&text(document, "document")?)?;
    convert_collection_to_result(py, &collection, target, pipelines, output_format, options)
}
