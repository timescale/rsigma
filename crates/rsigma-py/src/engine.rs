//! The `rsigma.Engine` binding.

use std::path::PathBuf;

use pyo3::exceptions::{PyIndexError, PyKeyError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyInt, PyIterator, PyList, PyString};
use rsigma_eval::{Engine as RustEngine, MatchDetailLevel};
use rsigma_parser::SigmaCollection;
use serde_json::Value;

use crate::convert_py::{ndjson_values, py_to_value, str_or_bytes, text};
use crate::errors::{EvalError, PipelineError, check_collection, document_error, parser_error};
use crate::logsource::{CallerLogSource, LogSourceMode, PyEvent, parse_fields, parse_logsource};
use crate::pipelines::resolve_pipelines;

#[pyclass]
pub struct Engine {
    inner: RustEngine<CallerLogSource>,
    pool: Option<rayon::ThreadPool>,
}

#[pymethods]
impl Engine {
    #[new]
    #[pyo3(signature = (pipelines=None, logsource_fields=None, logsource_defaults=None,
                      logsource_mode="conflict", match_detail=None, include_event=false,
                      workers=None))]
    fn new(
        pipelines: Option<&Bound<'_, PyAny>>,
        logsource_fields: Option<&Bound<'_, PyAny>>,
        logsource_defaults: Option<&Bound<'_, PyAny>>,
        logsource_mode: &str,
        match_detail: Option<&str>,
        include_event: bool,
        workers: Option<i64>,
    ) -> PyResult<Self> {
        let mode = match logsource_mode {
            "conflict" => LogSourceMode::Conflict,
            "strict" => LogSourceMode::Strict,
            other => {
                return Err(PyValueError::new_err(format!(
                    "logsource_mode must be 'conflict' or 'strict', not '{other}'"
                )));
            }
        };
        let fields = parse_fields(logsource_fields)?;
        let defaults = parse_logsource(logsource_defaults)?.unwrap_or_default();
        let mut inner =
            RustEngine::with_logsource_extractor(CallerLogSource::new(fields, defaults, mode));
        if let Some(level) = match_detail {
            inner.set_match_detail(parse_match_detail(level)?);
        }
        inner.set_include_event(include_event);
        for pipeline in resolve_pipelines(pipelines)? {
            inner.add_pipeline(pipeline);
        }
        let pool = workers.map(worker_pool).transpose()?;
        Ok(Engine { inner, pool })
    }

    fn add_yaml(&mut self, text: &str) -> PyResult<()> {
        let collection = rsigma_ir::document::parse_rules_text(text, None)
            .map_err(|error| document_error(error, None))?;
        self.add_checked(&collection)
    }

    fn add_file(&mut self, path: PathBuf) -> PyResult<()> {
        let collection = rsigma_ir::document::parse_rules_file(&path)
            .map_err(|error| document_error(error, Some(&path)))?;
        self.add_checked(&collection)
    }

    fn add_directory(&mut self, path: PathBuf) -> PyResult<()> {
        let collection = rsigma_ir::document::parse_rules_directory(
            &path,
            &rsigma_parser::walk::WalkOptions::default(),
        )
        .map_err(|error| parser_error(&error, Some(&path)))?;
        self.add_checked(&collection)
    }

    fn add_ir(&mut self, document: &Bound<'_, PyAny>) -> PyResult<()> {
        let collection = decode_ir(&text(document, "document")?)?;
        self.add_checked(&collection)
    }

    fn add_pipeline(&mut self, yaml: &str) -> PyResult<()> {
        let pipeline = rsigma_eval::parse_pipeline(yaml)
            .map_err(|error| PipelineError::new_err(error.to_string()))?;
        self.inner.add_pipeline(pipeline);
        Ok(())
    }

    fn add_builtin_pipeline(&mut self, name: &str) -> PyResult<()> {
        let pipeline = rsigma_eval::resolve_builtin_pipeline(name)
            .ok_or_else(|| PipelineError::new_err(format!("unknown builtin pipeline '{name}'")))?
            .map_err(|error| PipelineError::new_err(error.to_string()))?;
        self.inner.add_pipeline(pipeline);
        Ok(())
    }

    fn rule_count(&self) -> usize {
        self.inner.rule_count()
    }

    fn rules(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let rules: Vec<Value> = self
            .inner
            .rules()
            .iter()
            .map(|rule| {
                serde_json::json!({
                    "title": rule.title,
                    "id": rule.id,
                    "name": rule.name,
                    "logsource": rule.logsource,
                    "level": rule.level,
                })
            })
            .collect();
        pythonize::pythonize(py, &rules)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    #[pyo3(signature = (event, logsource=None))]
    fn evaluate(
        &self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
        logsource: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let value = py_to_value(event)?;
        let logsource = parse_logsource(logsource)?;
        let results = py.detach(|| {
            let event = PyEvent::new(&value, logsource, None);
            self.evaluate_inner(&event)
        });
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    #[pyo3(signature = (events, logsources=None))]
    fn evaluate_batch(
        &self,
        py: Python<'_>,
        events: &Bound<'_, PyAny>,
        logsources: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let values = py_list(events)?;
        let logsources = match logsources {
            Some(items) => {
                let items = items
                    .cast::<PyList>()
                    .map_err(|_| PyTypeError::new_err("logsources must be a list or None"))?;
                if items.len() != values.len() {
                    return Err(PyValueError::new_err(
                        "logsources must match events in length",
                    ));
                }
                let mut parsed = Vec::with_capacity(items.len());
                for item in items.iter() {
                    parsed.push(parse_logsource(Some(&item))?);
                }
                Some(parsed)
            }
            None => None,
        };
        let results = py.detach(|| {
            let borrowed: Vec<PyEvent<'_>> = values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    let logsource = logsources
                        .as_ref()
                        .and_then(|logsources| logsources[index].clone());
                    PyEvent::new(value, logsource, None)
                })
                .collect();
            let handles: Vec<&PyEvent<'_>> = borrowed.iter().collect();
            self.evaluate_batch_inner(&handles)
        });
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    fn evaluate_ndjson(&self, py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let data = str_or_bytes(data, "data")?;
        let results = py.detach(|| {
            let values = ndjson_values(&data)?;
            let borrowed: Vec<PyEvent<'_>> = values
                .iter()
                .map(|value| PyEvent::new(value, None, None))
                .collect();
            let handles: Vec<&PyEvent<'_>> = borrowed.iter().collect();
            PyResult::Ok(self.evaluate_batch_inner(&handles))
        })?;
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    #[pyo3(signature = (events, on_results, *, batch_size=1000, logsources=None))]
    fn evaluate_stream(
        &self,
        py: Python<'_>,
        events: &Bound<'_, PyAny>,
        on_results: &Bound<'_, PyAny>,
        batch_size: i64,
        logsources: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<usize> {
        let batch_size = batch_size_arg(batch_size)?;
        let mut iterator = PyIterator::from_object(events)?;
        let mut logsources_iter = logsources.map(PyIterator::from_object).transpose()?;
        let mut total = 0usize;
        loop {
            let mut batch = Vec::with_capacity(batch_size);
            let mut sources = Vec::with_capacity(batch_size);
            for _ in 0..batch_size {
                let Some(item) = iterator.next() else {
                    break;
                };
                let item = item?;
                batch.push(py_to_value(&item)?);
                if let Some(iter) = logsources_iter.as_mut() {
                    let Some(source) = iter.next() else {
                        return Err(PyValueError::new_err(
                            "logsources must match events in length",
                        ));
                    };
                    sources.push(parse_logsource(Some(&source?))?);
                }
            }
            if batch.is_empty() {
                break;
            }
            if logsources.is_some() && sources.len() != batch.len() {
                return Err(PyValueError::new_err(
                    "logsources must match events in length",
                ));
            }
            let has_logsources = logsources.is_some();
            let results = py.detach(move || {
                let borrowed: Vec<PyEvent<'_>> = batch
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        let logsource = if has_logsources {
                            sources[index].clone()
                        } else {
                            None
                        };
                        PyEvent::new(value, logsource, None)
                    })
                    .collect();
                let handles: Vec<&PyEvent<'_>> = borrowed.iter().collect();
                self.evaluate_batch_inner(&handles)
            });
            let flat: Vec<rsigma_eval::EvaluationResult> = results.into_iter().flatten().collect();
            total += flat.len();
            if !flat.is_empty() {
                on_results.call1((pythonize::pythonize(py, &flat)?,))?;
            }
        }
        if let Some(iter) = logsources_iter.as_mut()
            && iter.next().is_some()
        {
            return Err(PyValueError::new_err(
                "logsources must match events in length",
            ));
        }
        Ok(total)
    }

    fn explain(
        &self,
        py: Python<'_>,
        rule: &Bound<'_, PyAny>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let rules = self.inner.rules();
        let compiled = if rule.is_instance_of::<PyInt>() && !rule.is_instance_of::<PyBool>() {
            let out_of_range =
                || PyIndexError::new_err(format!("rule index {rule} is out of range"));
            let index = rule.extract::<usize>().map_err(|_| out_of_range())?;
            rules.get(index).ok_or_else(out_of_range)?
        } else if let Ok(key) = rule.cast::<PyString>() {
            let key = key.to_cow()?;
            let key = key.as_ref();
            rules
                .iter()
                .find(|candidate| candidate.id.as_deref() == Some(key))
                .or_else(|| {
                    rules
                        .iter()
                        .find(|candidate| candidate.name.as_deref() == Some(key))
                })
                .or_else(|| rules.iter().find(|candidate| candidate.title == key))
                .ok_or_else(|| PyKeyError::new_err(format!("no rule matches '{key}'")))?
        } else {
            return Err(PyTypeError::new_err(
                "rule must be an int index or a str id, name, or title",
            ));
        };
        let value = py_to_value(event)?;
        let explanation = py.detach(|| {
            let event = PyEvent::new(&value, None, None);
            rsigma_eval::explain::explain_rule(compiled, &event)
        });
        pythonize::pythonize(py, &explanation)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }
}

impl Engine {
    fn add_checked(&mut self, collection: &SigmaCollection) -> PyResult<()> {
        check_collection(collection)?;
        self.inner
            .add_collection(collection)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    fn evaluate_inner(&self, event: &PyEvent<'_>) -> Vec<rsigma_eval::EvaluationResult> {
        match &self.pool {
            Some(pool) => pool.install(|| self.inner.evaluate(event)),
            None => self.inner.evaluate(event),
        }
    }

    fn evaluate_batch_inner(
        &self,
        events: &[&PyEvent<'_>],
    ) -> Vec<Vec<rsigma_eval::EvaluationResult>> {
        match &self.pool {
            Some(pool) => pool.install(|| self.inner.evaluate_batch(events)),
            None => self.inner.evaluate_batch(events),
        }
    }
}

fn parse_match_detail(value: &str) -> PyResult<MatchDetailLevel> {
    match value {
        "off" => Ok(MatchDetailLevel::Off),
        "summary" => Ok(MatchDetailLevel::Summary),
        "full" => Ok(MatchDetailLevel::Full),
        other => Err(PyValueError::new_err(format!(
            "match_detail must be 'off', 'summary', or 'full', not '{other}'"
        ))),
    }
}

/// Decode one or more concatenated IR documents into a collection.
pub(crate) fn decode_ir(document: &str) -> PyResult<SigmaCollection> {
    rsigma_ir::document::decode_document_stream(document)
        .and_then(|decoded| decoded.into_collection())
        .map_err(|error| document_error(error, None))
}

/// A private rayon pool with `workers` threads.
pub(crate) fn worker_pool(workers: i64) -> PyResult<rayon::ThreadPool> {
    let workers = usize::try_from(workers)
        .ok()
        .filter(|workers| *workers >= 1)
        .ok_or_else(|| PyValueError::new_err("workers must be at least 1"))?;
    rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .map_err(|error| EvalError::new_err(format!("cannot start {workers} workers: {error}")))
}

/// A `batch_size` argument, which must be at least 1.
pub(crate) fn batch_size_arg(batch_size: i64) -> PyResult<usize> {
    usize::try_from(batch_size)
        .ok()
        .filter(|size| *size >= 1)
        .ok_or_else(|| PyValueError::new_err("batch_size must be at least 1"))
}

fn py_list(value: &Bound<'_, PyAny>) -> PyResult<Vec<Value>> {
    let list = value
        .cast::<PyList>()
        .map_err(|_| PyTypeError::new_err("events must be a list"))?;
    let mut values = Vec::with_capacity(list.len());
    for item in list.iter() {
        values.push(py_to_value(&item)?);
    }
    Ok(values)
}
