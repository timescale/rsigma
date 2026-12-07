//! Builtin pipeline access and pipeline resolution.

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyList, PyString};
use rsigma_eval::Pipeline;

use crate::errors::PipelineError;

pub(crate) fn resolve_pipelines(specs: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<Pipeline>> {
    let Some(specs) = specs else {
        return Ok(Vec::new());
    };
    let list = specs.cast::<PyList>().map_err(|_| {
        PyTypeError::new_err("pipelines must be a list of YAML strings or builtin names")
    })?;
    let mut pipelines = Vec::with_capacity(list.len());
    for item in list.iter() {
        let spec = item
            .cast::<PyString>()
            .map_err(|_| PyTypeError::new_err("each pipeline must be a string"))?
            .extract::<String>()?;
        let pipeline = match rsigma_eval::resolve_builtin_pipeline(&spec) {
            Some(result) => result.map_err(|error| {
                PipelineError::new_err(format!("builtin pipeline '{spec}': {error}"))
            })?,
            None => rsigma_eval::parse_pipeline(&spec).map_err(|error| {
                PipelineError::new_err(format!("pipeline parse error: {error}"))
            })?,
        };
        pipelines.push(pipeline);
    }
    pipelines.sort_by_key(|pipeline| pipeline.priority);
    Ok(pipelines)
}

#[pyfunction]
pub(crate) fn builtin_pipelines() -> Vec<String> {
    rsigma_eval::builtin_pipeline_names()
        .iter()
        .map(|name| (*name).to_string())
        .collect()
}

#[pyfunction]
pub(crate) fn builtin_pipeline_yaml(name: &str) -> PyResult<String> {
    rsigma_eval::builtin_yaml(name)
        .map(str::to_string)
        .ok_or_else(|| PipelineError::new_err(format!("unknown builtin pipeline '{name}'")))
}
