//! Lower rules to an IR document.

use pyo3::prelude::*;
use rsigma_ir::encode_document_json;

use crate::errors::{ConvertError, check_collection, document_error};
use crate::pipelines::resolve_pipelines;

#[pyclass(frozen)]
pub struct LowerResult {
    #[pyo3(get)]
    pub document: String,
    skipped: Py<PyAny>,
}

#[pymethods]
impl LowerResult {
    #[getter]
    fn skipped(&self, py: Python<'_>) -> Py<PyAny> {
        self.skipped.clone_ref(py)
    }
}

#[pyfunction]
#[pyo3(signature = (text, pipelines=None, skip_unsupported=false))]
pub(crate) fn lower(
    py: Python<'_>,
    text: &str,
    pipelines: Option<&Bound<'_, PyAny>>,
    skip_unsupported: bool,
) -> PyResult<LowerResult> {
    let collection = rsigma_ir::document::parse_rules_text(text, None)
        .map_err(|error| document_error(error, None))?;
    check_collection(&collection)?;
    let pipelines = resolve_pipelines(pipelines)?;
    let producer = format!("rsigma-py {}", env!("CARGO_PKG_VERSION"));
    match rsigma_eval::lower_document(&collection, &pipelines, producer, skip_unsupported) {
        Ok(output) => {
            let mut document = encode_document_json(&output.document, true)
                .map_err(|error| ConvertError::new_err(error.to_string()))?;
            document.push('\n');
            Ok(LowerResult {
                document,
                skipped: {
                    let skipped: Vec<serde_json::Value> = output
                        .skipped
                        .iter()
                        .map(|failure| {
                            serde_json::json!({
                                "kind": match failure.kind {
                                    rsigma_eval::LowerFailureKind::Rule => "rule",
                                    rsigma_eval::LowerFailureKind::Correlation => "correlation",
                                },
                                "title": failure.title,
                                "message": failure.message,
                            })
                        })
                        .collect();
                    pythonize::pythonize(py, &skipped)
                        .map(Bound::unbind)
                        .map_err(|error| ConvertError::new_err(error.to_string()))?
                },
            })
        }
        Err(failures) => {
            let message = failures
                .iter()
                .map(|failure| format!("error: rule '{}': {}", failure.title, failure.message))
                .collect::<Vec<_>>()
                .join("\n");
            Err(ConvertError::new_err(message))
        }
    }
}
