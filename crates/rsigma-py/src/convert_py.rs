//! Convert Python objects into JSON with the documented input limits.

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use serde_json::{Map, Number, Value};

const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 1_000_000;

struct Budget {
    nodes: usize,
}

pub(crate) fn py_to_value(value: &Bound<'_, PyAny>) -> PyResult<Value> {
    let mut budget = Budget { nodes: 0 };
    convert(value, 0, &mut budget)
}

fn convert(value: &Bound<'_, PyAny>, depth: usize, budget: &mut Budget) -> PyResult<Value> {
    if depth > MAX_DEPTH {
        return Err(PyValueError::new_err(format!(
            "event nests deeper than {MAX_DEPTH} levels"
        )));
    }
    budget.nodes += 1;
    if budget.nodes > MAX_NODES {
        return Err(PyValueError::new_err(format!(
            "event has more than {MAX_NODES} nodes"
        )));
    }

    if value.is_none() {
        return Ok(Value::Null);
    }
    if value.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(value.extract::<bool>()?));
    }
    if value.is_instance_of::<PyString>() {
        return Ok(Value::String(value.extract::<String>()?));
    }
    if value.is_instance_of::<PyInt>() {
        if let Ok(n) = value.extract::<i64>() {
            return Ok(Value::Number(Number::from(n)));
        }
        if let Ok(n) = value.extract::<u64>() {
            return Ok(Value::Number(Number::from(n)));
        }
        return Err(PyValueError::new_err(
            "integer is outside the i64 and u64 ranges",
        ));
    }
    if value.is_instance_of::<PyFloat>() {
        let number = value.extract::<f64>()?;
        if !number.is_finite() {
            return Err(PyValueError::new_err(
                "float must be finite, not NaN or infinity",
            ));
        }
        return Ok(Value::Number(
            Number::from_f64(number).expect("finite float"),
        ));
    }
    if let Ok(dict) = value.cast::<PyDict>() {
        let mut map = Map::new();
        for (key, item) in dict.iter() {
            let key = key
                .cast::<PyString>()
                .map_err(|_| PyValueError::new_err("event dict keys must be strings"))?
                .extract::<String>()?;
            map.insert(key, convert(&item, depth + 1, budget)?);
        }
        return Ok(Value::Object(map));
    }
    if let Ok(list) = value.cast::<PyList>() {
        let mut items = Vec::with_capacity(list.len());
        for item in list.iter() {
            items.push(convert(&item, depth + 1, budget)?);
        }
        return Ok(Value::Array(items));
    }
    if let Ok(tuple) = value.cast::<PyTuple>() {
        let mut items = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            items.push(convert(&item, depth + 1, budget)?);
        }
        return Ok(Value::Array(items));
    }

    Err(PyTypeError::new_err(format!(
        "unsupported event value type: {}",
        value.get_type().name()?
    )))
}

/// The bytes of a `str` (UTF-8 encoded) or `bytes` argument named `name`.
pub(crate) fn str_or_bytes(value: &Bound<'_, PyAny>, name: &str) -> PyResult<Vec<u8>> {
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(text.to_cow()?.into_owned().into_bytes());
    }
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(bytes.as_bytes().to_vec());
    }
    Err(PyTypeError::new_err(format!(
        "{name} must be str or bytes, not {}",
        value.get_type().name()?
    )))
}

/// The text of a `str` or UTF-8 `bytes` argument named `name`.
pub(crate) fn text(value: &Bound<'_, PyAny>, name: &str) -> PyResult<String> {
    String::from_utf8(str_or_bytes(value, name)?)
        .map_err(|_| PyValueError::new_err(format!("{name} is not valid UTF-8")))
}

/// Decode each non-blank line of `data` as a JSON event. An invalid line is an
/// `EvalError` naming its 1-based line number.
pub(crate) fn ndjson_values(data: &[u8]) -> PyResult<Vec<Value>> {
    data.split(|byte| *byte == b'\n')
        .enumerate()
        .filter(|(_, line)| !line.iter().all(u8::is_ascii_whitespace))
        .map(|(index, line)| {
            serde_json::from_slice(line).map_err(|error| {
                crate::errors::EvalError::new_err(format!(
                    "invalid JSON on line {}: {error}",
                    index + 1
                ))
            })
        })
        .collect()
}
