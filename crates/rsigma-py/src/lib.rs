//! Python bindings for rsigma.

use pyo3::prelude::*;
use pyo3::types::PyFrozenSet;

mod convert;
mod convert_py;
mod correlation;
#[cfg(feature = "daemon")]
mod daemon;
mod engine;
mod errors;
mod lint;
mod logsource;
mod lower;
mod parse;
mod pipelines;

use errors::{
    ConvertError, DaemonError, EvalError, ParseError, PipelineError, RSigmaError, StateError,
};

/// Convert a Python value with the documented input limits. Internal.
#[pyfunction]
fn _to_json(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    pythonize::pythonize(py, &convert_py::py_to_value(value)?)
        .map(Bound::unbind)
        .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))
}

#[pymodule]
fn _rsigma(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    #[cfg(feature = "daemon")]
    let features = PyFrozenSet::new(py, ["daemon"])?;
    #[cfg(not(feature = "daemon"))]
    let features = PyFrozenSet::new(py, std::iter::empty::<&str>())?;
    m.add("__features__", features)?;

    m.add("RSigmaError", py.get_type::<RSigmaError>())?;
    m.add("ParseError", py.get_type::<ParseError>())?;
    m.add("PipelineError", py.get_type::<PipelineError>())?;
    m.add("EvalError", py.get_type::<EvalError>())?;
    m.add("StateError", py.get_type::<StateError>())?;
    m.add("ConvertError", py.get_type::<ConvertError>())?;
    m.add("DaemonError", py.get_type::<DaemonError>())?;

    m.add_function(wrap_pyfunction!(parse::parse, m)?)?;
    m.add_function(wrap_pyfunction!(parse::parse_file, m)?)?;
    m.add_function(wrap_pyfunction!(parse::parse_directory, m)?)?;
    m.add_function(wrap_pyfunction!(lint::lint, m)?)?;
    m.add_function(wrap_pyfunction!(lint::lint_file, m)?)?;
    m.add_function(wrap_pyfunction!(lint::lint_directory, m)?)?;
    m.add_function(wrap_pyfunction!(lint::lint_rules, m)?)?;
    m.add_function(wrap_pyfunction!(lint::fmt, m)?)?;
    m.add_function(wrap_pyfunction!(lint::fix, m)?)?;
    m.add_function(wrap_pyfunction!(lower::lower, m)?)?;
    m.add_function(wrap_pyfunction!(pipelines::builtin_pipelines, m)?)?;
    m.add_function(wrap_pyfunction!(pipelines::builtin_pipeline_yaml, m)?)?;
    m.add_function(wrap_pyfunction!(_to_json, m)?)?;

    m.add_class::<parse::ParseResult>()?;
    m.add_class::<lint::FixResult>()?;
    m.add_class::<lower::LowerResult>()?;
    m.add_class::<engine::Engine>()?;
    m.add_class::<correlation::CorrelationEngine>()?;
    m.add_class::<convert::ConversionResult>()?;
    m.add_function(wrap_pyfunction!(convert::backends, m)?)?;
    m.add_function(wrap_pyfunction!(convert::convert, m)?)?;
    m.add_function(wrap_pyfunction!(convert::convert_ir, m)?)?;
    #[cfg(feature = "daemon")]
    m.add_class::<daemon::_DaemonCore>()?;
    Ok(())
}
