//! The `rsigma.CorrelationEngine` binding.

use std::path::PathBuf;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyInt, PyIterator, PyList, PyString};
use rsigma_eval::{CorrelationConfig, CorrelationEngine as RustCorrelationEngine};
use rsigma_parser::SigmaCollection;
use serde_json::Value;

use crate::convert_py::{ndjson_values, py_to_value, str_or_bytes, text};
use crate::engine::{batch_size_arg, decode_ir, worker_pool};
use crate::errors::{
    EvalError, PipelineError, StateError, check_collection, document_error, parser_error,
};
use crate::logsource::{CallerLogSource, LogSourceMode, PyEvent, parse_fields, parse_logsource};

#[pyclass]
pub struct CorrelationEngine {
    inner: RustCorrelationEngine<CallerLogSource>,
    pool: Option<rayon::ThreadPool>,
}

#[pymethods]
impl CorrelationEngine {
    #[new]
    #[pyo3(signature = (config=None, logsource_fields=None, logsource_defaults=None,
                      logsource_mode="conflict", workers=None, **config_overrides))]
    fn new(
        config: Option<&Bound<'_, PyAny>>,
        logsource_fields: Option<&Bound<'_, PyAny>>,
        logsource_defaults: Option<&Bound<'_, PyAny>>,
        logsource_mode: &str,
        workers: Option<i64>,
        config_overrides: Option<&Bound<'_, PyDict>>,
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
        let mut map = match config {
            Some(config) if !config.is_none() => {
                let not_a_dict = || PyTypeError::new_err("config must be a dict or None");
                if !config.is_instance_of::<PyDict>() {
                    return Err(not_a_dict());
                }
                let Value::Object(map) = py_to_value(config)? else {
                    return Err(not_a_dict());
                };
                map
            }
            _ => Default::default(),
        };
        if let Some(overrides) = config_overrides {
            for (key, item) in overrides.iter() {
                map.insert(key.extract::<String>()?, py_to_value(&item)?);
            }
        }
        let value = Value::Object(map);
        let config: CorrelationConfig = serde_json::from_value(value).map_err(|error| {
            PyValueError::new_err(format!("invalid correlation config: {error}"))
        })?;
        let fields = parse_fields(logsource_fields)?;
        let defaults = parse_logsource(logsource_defaults)?.unwrap_or_default();
        let inner = RustCorrelationEngine::with_logsource_extractor(
            config,
            CallerLogSource::new(fields, defaults, mode),
        );
        let pool = workers.map(worker_pool).transpose()?;
        Ok(CorrelationEngine { inner, pool })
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

    #[pyo3(signature = (event, logsource=None, event_id=None))]
    fn process(
        &mut self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
        logsource: Option<&Bound<'_, PyAny>>,
        event_id: Option<String>,
    ) -> PyResult<Py<PyAny>> {
        let value = py_to_value(event)?;
        let logsource = parse_logsource(logsource)?;
        let results = py.detach(|| {
            let event = PyEvent::new(&value, logsource, event_id);
            self.process_inner(&event)
        });
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    #[pyo3(signature = (event, timestamp, logsource=None, event_id=None))]
    fn process_at(
        &mut self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
        timestamp: &Bound<'_, PyAny>,
        logsource: Option<&Bound<'_, PyAny>>,
        event_id: Option<String>,
    ) -> PyResult<Py<PyAny>> {
        let value = py_to_value(event)?;
        let logsource = parse_logsource(logsource)?;
        let ts = timestamp_secs(timestamp)?;
        let results = py.detach(|| {
            let event = PyEvent::new(&value, logsource, event_id);
            self.inner.process_event_at(&event, ts)
        });
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    #[pyo3(signature = (events, timestamps=None, logsources=None, event_ids=None))]
    fn process_batch(
        &mut self,
        py: Python<'_>,
        events: &Bound<'_, PyAny>,
        timestamps: Option<&Bound<'_, PyAny>>,
        logsources: Option<&Bound<'_, PyAny>>,
        event_ids: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let values = py_list(events)?;
        let logsources = optional_list(logsources, values.len(), "logsources")?;
        let event_ids = optional_strings(event_ids, values.len(), "event_ids")?;
        let timestamps = match timestamps {
            Some(items) => {
                let items = items
                    .cast::<PyList>()
                    .map_err(|_| PyTypeError::new_err("timestamps must be a list"))?;
                if items.len() != values.len() {
                    return Err(PyValueError::new_err(
                        "timestamps must match events in length",
                    ));
                }
                Some(
                    items
                        .iter()
                        .map(|item| timestamp_secs(&item))
                        .collect::<PyResult<Vec<_>>>()?,
                )
            }
            None => None,
        };
        let results = py.detach(|| {
            let borrowed: Vec<PyEvent<'_>> = values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    PyEvent::new(
                        value,
                        logsources
                            .as_ref()
                            .and_then(|logsources| logsources[index].clone()),
                        event_ids.as_ref().and_then(|ids| ids[index].clone()),
                    )
                })
                .collect();
            let handles: Vec<&PyEvent<'_>> = borrowed.iter().collect();
            match timestamps.as_ref() {
                Some(timestamps) => self.process_batch_at_inner(&handles, timestamps),
                None => self.process_batch_inner(&handles),
            }
        });
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    fn process_ndjson(&mut self, py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let data = str_or_bytes(data, "data")?;
        let results = py.detach(|| {
            let values = ndjson_values(&data)?;
            let borrowed: Vec<PyEvent<'_>> = values
                .iter()
                .map(|value| PyEvent::new(value, None, None))
                .collect();
            let handles: Vec<&PyEvent<'_>> = borrowed.iter().collect();
            PyResult::Ok(self.process_batch_inner(&handles))
        })?;
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    #[pyo3(signature = (events, on_results, *, batch_size=1000, timestamps=None,
                      logsources=None, event_ids=None))]
    fn process_stream(
        &mut self,
        events: &Bound<'_, PyAny>,
        on_results: &Bound<'_, PyAny>,
        batch_size: i64,
        timestamps: Option<&Bound<'_, PyAny>>,
        logsources: Option<&Bound<'_, PyAny>>,
        event_ids: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<usize> {
        let py = events.py();
        let batch_size = batch_size_arg(batch_size)?;
        let mut iterator = PyIterator::from_object(events)?;
        let mut timestamps_iter = timestamps.map(PyIterator::from_object).transpose()?;
        let mut logsources_iter = logsources.map(PyIterator::from_object).transpose()?;
        let mut event_ids_iter = event_ids.map(PyIterator::from_object).transpose()?;
        let mut total = 0usize;
        loop {
            let mut values = Vec::with_capacity(batch_size);
            let mut ts = Vec::with_capacity(batch_size);
            let mut sources = Vec::with_capacity(batch_size);
            let mut ids = Vec::with_capacity(batch_size);
            for _ in 0..batch_size {
                let Some(item) = iterator.next() else {
                    break;
                };
                values.push(py_to_value(&item?)?);
                if let Some(iter) = timestamps_iter.as_mut() {
                    let Some(item) = iter.next() else {
                        return Err(PyValueError::new_err(
                            "timestamps must match events in length",
                        ));
                    };
                    ts.push(timestamp_secs(&item?)?);
                }
                if let Some(iter) = logsources_iter.as_mut() {
                    let Some(item) = iter.next() else {
                        return Err(PyValueError::new_err(
                            "logsources must match events in length",
                        ));
                    };
                    sources.push(parse_logsource(Some(&item?))?);
                }
                if let Some(iter) = event_ids_iter.as_mut() {
                    let Some(item) = iter.next() else {
                        return Err(PyValueError::new_err(
                            "event_ids must match events in length",
                        ));
                    };
                    ids.push(event_id(&item?)?);
                }
            }
            if values.is_empty() {
                break;
            }
            let with_timestamps = timestamps.is_some();
            let with_sources = logsources.is_some();
            let with_ids = event_ids.is_some();
            let results = py.detach(|| {
                let borrowed: Vec<PyEvent<'_>> = values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        PyEvent::new(
                            value,
                            if with_sources {
                                sources[index].clone()
                            } else {
                                None
                            },
                            if with_ids { ids[index].clone() } else { None },
                        )
                    })
                    .collect();
                let handles: Vec<&PyEvent<'_>> = borrowed.iter().collect();
                if with_timestamps {
                    self.process_batch_at_inner(&handles, &ts)
                } else {
                    self.process_batch_inner(&handles)
                }
            });
            let flat: Vec<rsigma_eval::EvaluationResult> = results.into_iter().flatten().collect();
            total += flat.len();
            if !flat.is_empty() {
                on_results.call1((pythonize::pythonize(py, &flat)?,))?;
            }
        }
        for (name, iter) in [
            ("timestamps", timestamps_iter.as_mut()),
            ("logsources", logsources_iter.as_mut()),
            ("event_ids", event_ids_iter.as_mut()),
        ] {
            if let Some(iter) = iter
                && iter.next().transpose()?.is_some()
            {
                return Err(PyValueError::new_err(format!(
                    "{name} must match events in length"
                )));
            }
        }
        Ok(total)
    }

    fn advance_clock(
        &mut self,
        py: Python<'_>,
        timestamp: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let ts = timestamp_secs(timestamp)?;
        let results = py.detach(|| self.inner.advance_clock(None, ts));
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    fn finalize(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let results = py.detach(|| self.inner.finalize());
        pythonize::pythonize(py, &results)
            .map(Bound::unbind)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    fn rules(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let rules: Vec<Value> = self
            .inner
            .engine()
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

    fn export_state(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        pythonize::pythonize(py, &self.inner.export_state())
            .map(Bound::unbind)
            .map_err(|error| StateError::new_err(error.to_string()))
    }

    fn import_state(&mut self, state: &Bound<'_, PyAny>) -> PyResult<()> {
        let value = py_to_value(state)?;
        let snapshot: rsigma_eval::CorrelationSnapshot =
            serde_json::from_value(value).map_err(|error| {
                StateError::new_err(format!("invalid correlation snapshot: {error}"))
            })?;
        self.inner
            .import_state_detailed(snapshot)
            .map(|_| ())
            .ok_or_else(|| StateError::new_err("the snapshot was rejected"))
    }
}

impl CorrelationEngine {
    fn add_checked(&mut self, collection: &SigmaCollection) -> PyResult<()> {
        check_collection(collection)?;
        self.inner
            .add_collection(collection)
            .map_err(|error| EvalError::new_err(error.to_string()))
    }

    fn process_inner(&mut self, event: &PyEvent<'_>) -> Vec<rsigma_eval::EvaluationResult> {
        match &self.pool {
            Some(pool) => pool.install(|| self.inner.process_event(event)),
            None => self.inner.process_event(event),
        }
    }

    fn process_batch_inner(
        &mut self,
        events: &[&PyEvent<'_>],
    ) -> Vec<Vec<rsigma_eval::EvaluationResult>> {
        match &self.pool {
            Some(pool) => pool.install(|| self.inner.process_batch(events)),
            None => self.inner.process_batch(events),
        }
    }

    fn process_batch_at_inner(
        &mut self,
        events: &[&PyEvent<'_>],
        timestamps: &[i64],
    ) -> Vec<Vec<rsigma_eval::EvaluationResult>> {
        match &self.pool {
            Some(pool) => pool.install(|| self.inner.process_batch_at(events, timestamps)),
            None => self.inner.process_batch_at(events, timestamps),
        }
    }
}

fn timestamp_secs(value: &Bound<'_, PyAny>) -> PyResult<i64> {
    if value.is_instance_of::<PyInt>() {
        return value
            .extract::<i64>()
            .map_err(|_| PyValueError::new_err("timestamp is outside the i64 range"));
    }
    if value.hasattr("timestamp")? {
        let tzinfo = value.getattr("tzinfo")?;
        let utc = value
            .py()
            .import("datetime")?
            .getattr("timezone")?
            .getattr("utc")?;
        let value = if tzinfo.is_none() {
            let kwargs = PyDict::new(value.py());
            kwargs.set_item("tzinfo", utc)?;
            value.call_method("replace", (), Some(&kwargs))?
        } else {
            value.clone()
        };
        let seconds: f64 = value.call_method0("timestamp")?.extract()?;
        return Ok(seconds.floor() as i64);
    }
    Err(PyTypeError::new_err(
        "timestamp must be an int or a datetime",
    ))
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

fn optional_list(
    value: Option<&Bound<'_, PyAny>>,
    len: usize,
    name: &str,
) -> PyResult<Option<Vec<Option<rsigma_parser::LogSource>>>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let list = value
        .cast::<PyList>()
        .map_err(|_| PyTypeError::new_err(format!("{name} must be a list")))?;
    if list.len() != len {
        return Err(PyValueError::new_err(format!(
            "{name} must match events in length"
        )));
    }
    let mut parsed = Vec::with_capacity(len);
    for item in list.iter() {
        parsed.push(parse_logsource(Some(&item))?);
    }
    Ok(Some(parsed))
}

fn optional_strings(
    value: Option<&Bound<'_, PyAny>>,
    len: usize,
    name: &str,
) -> PyResult<Option<Vec<Option<String>>>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let list = value
        .cast::<PyList>()
        .map_err(|_| PyTypeError::new_err(format!("{name} must be a list")))?;
    if list.len() != len {
        return Err(PyValueError::new_err(format!(
            "{name} must match events in length"
        )));
    }
    let mut parsed = Vec::with_capacity(len);
    for item in list.iter() {
        parsed.push(event_id(&item)?);
    }
    Ok(Some(parsed))
}

/// An event id: a `str`, or `None` for an event without one.
fn event_id(value: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    if value.is_none() {
        return Ok(None);
    }
    value
        .cast::<PyString>()
        .map_err(|_| PyTypeError::new_err("event ids must be str or None"))?
        .to_cow()
        .map(|id| Some(id.into_owned()))
}
