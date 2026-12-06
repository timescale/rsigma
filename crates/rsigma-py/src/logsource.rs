//! Per-event logsource extraction for caller-supplied events.

use std::borrow::Cow;
use std::collections::HashMap;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};
use rsigma_eval::event::{Event, EventValue, JsonEvent};
use rsigma_eval::{ExtractLogSource, LogSourceExtractor};
use rsigma_parser::LogSource;
use serde_json::Value;

pub(crate) const UNSET: &str = "\u{0}rsigma-unset";

/// A caller event with an optional logsource and event id.
pub(crate) struct PyEvent<'a> {
    pub(crate) inner: JsonEvent<'a>,
    pub(crate) logsource: Option<LogSource>,
    pub(crate) event_id: Option<String>,
}

impl<'a> PyEvent<'a> {
    pub(crate) fn new(
        value: &'a Value,
        logsource: Option<LogSource>,
        event_id: Option<String>,
    ) -> Self {
        PyEvent {
            inner: JsonEvent::borrow(value),
            logsource,
            event_id,
        }
    }
}

impl Event for PyEvent<'_> {
    fn get_field(&self, path: &str) -> Option<EventValue<'_>> {
        self.inner.get_field(path)
    }

    fn any_string_value(&self, pred: &dyn Fn(&str) -> bool) -> bool {
        self.inner.any_string_value(pred)
    }

    fn all_string_values(&self) -> Vec<Cow<'_, str>> {
        self.inner.all_string_values()
    }

    fn visit_string_values(&self, visit: &mut dyn FnMut(&str)) {
        self.inner.visit_string_values(visit);
    }

    fn to_json(&self) -> Value {
        self.inner.to_json()
    }

    fn event_id(&self) -> Option<String> {
        self.event_id.clone().or_else(|| self.inner.event_id())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogSourceMode {
    Conflict,
    Strict,
}

/// Resolve each event's logsource from its explicit argument, then the
/// configured fields and defaults.
pub(crate) struct CallerLogSource {
    fields: Option<LogSourceExtractor>,
    defaults: LogSource,
    mode: LogSourceMode,
}

impl CallerLogSource {
    pub(crate) fn new(
        fields: Option<HashMap<String, String>>,
        defaults: LogSource,
        mode: LogSourceMode,
    ) -> Self {
        let fields = fields.map(|fields| {
            let field = |dimension: &str| {
                fields
                    .get(dimension)
                    .cloned()
                    .unwrap_or_else(|| dimension.to_string())
            };
            let custom: Vec<(String, String)> = fields
                .iter()
                .filter(|(key, _)| !matches!(key.as_str(), "product" | "service" | "category"))
                .map(|(key, field)| (key.clone(), field.clone()))
                .collect();
            LogSourceExtractor::new()
                .with_field_names(field("product"), field("service"), field("category"))
                .with_custom_fields(custom)
                .with_defaults(defaults.clone())
        });
        CallerLogSource {
            fields,
            defaults,
            mode,
        }
    }
}

impl ExtractLogSource<PyEvent<'_>> for CallerLogSource {
    fn extract(&self, event: &PyEvent<'_>) -> LogSource {
        let explicit = event.logsource.clone().unwrap_or_default();
        let configured = match &self.fields {
            Some(extractor) => extractor.extract(&event.inner),
            None => self.defaults.clone(),
        };
        let mut logsource = LogSource {
            category: explicit.category.or(configured.category),
            product: explicit.product.or(configured.product),
            service: explicit.service.or(configured.service),
            definition: explicit.definition.or(configured.definition),
            custom: explicit.custom,
        };
        for (key, value) in configured.custom {
            logsource.custom.entry(key).or_insert(value);
        }
        if self.mode == LogSourceMode::Strict {
            logsource.category.get_or_insert_with(|| UNSET.to_string());
            logsource.product.get_or_insert_with(|| UNSET.to_string());
            logsource.service.get_or_insert_with(|| UNSET.to_string());
        }
        logsource
    }
}

const DIMENSIONS: [&str; 3] = ["category", "product", "service"];

/// Read a logsource from `None`, a dict with `category`, `product`, and
/// `service` keys, or an object with those three attributes. Each value is a
/// `str` or `None`.
pub(crate) fn parse_logsource(value: Option<&Bound<'_, PyAny>>) -> PyResult<Option<LogSource>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_none() {
        return Ok(None);
    }
    let mut values: [Option<String>; 3] = Default::default();
    if let Ok(dict) = value.cast::<PyDict>() {
        for (key, item) in dict.iter() {
            let key = key
                .cast::<PyString>()
                .map_err(|_| PyTypeError::new_err("logsource keys must be strings"))?
                .to_cow()?
                .into_owned();
            let Some(index) = DIMENSIONS.iter().position(|dimension| *dimension == key) else {
                return Err(PyValueError::new_err(format!(
                    "unknown logsource key '{key}'; expected category, product, or service"
                )));
            };
            values[index] = dimension_value(&key, &item)?;
        }
    } else {
        for (index, dimension) in DIMENSIONS.iter().enumerate() {
            let item = value.getattr(*dimension).map_err(|_| {
                PyTypeError::new_err(format!(
                    "logsource must be None, a dict, or an object with category, product, and service attributes, not {}",
                    type_name(value)
                ))
            })?;
            values[index] = dimension_value(dimension, &item)?;
        }
    }
    let [category, product, service] = values;
    Ok(Some(LogSource {
        category,
        product,
        service,
        ..LogSource::default()
    }))
}

fn dimension_value(dimension: &str, value: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    if value.is_none() {
        return Ok(None);
    }
    value
        .cast::<PyString>()
        .map_err(|_| {
            PyTypeError::new_err(format!(
                "logsource {dimension} must be a str or None, not {}",
                type_name(value)
            ))
        })
        .and_then(|text| Ok(text.to_cow()?.into_owned()))
        .map(Some)
}

fn type_name(value: &Bound<'_, PyAny>) -> String {
    value
        .get_type()
        .name()
        .map(|name| name.to_string())
        .unwrap_or_else(|_| "object".to_string())
}

pub(crate) fn parse_fields(
    value: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<HashMap<String, String>>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_none() {
        return Ok(None);
    }
    let dict = value
        .cast::<PyDict>()
        .map_err(|_| PyTypeError::new_err("logsource_fields must be a dict of str to str"))?;
    let mut fields = HashMap::new();
    for (key, item) in dict.iter() {
        let (Ok(key), Ok(item)) = (key.cast::<PyString>(), item.cast::<PyString>()) else {
            return Err(PyTypeError::new_err(
                "logsource_fields must be a dict of str to str",
            ));
        };
        fields.insert(key.to_cow()?.into_owned(), item.to_cow()?.into_owned());
    }
    Ok(Some(fields))
}
