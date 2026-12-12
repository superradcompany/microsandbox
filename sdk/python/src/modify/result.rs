//! Convert modification plans into Python result dictionaries.

use microsandbox::MicrosandboxResult;
use microsandbox::sandbox::ResourceResizeStatus;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use serde_json::Value;

use crate::conversion::json_value_to_py;
use crate::error::to_py_err;
use crate::helpers::str_enum_member;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Convert a serialized modification plan while restoring its closed domain types.
///
/// The public shape intentionally remains a dictionary, but known discriminators
/// must not degrade back into raw strings at the native boundary.
pub(crate) fn modification_plan_to_py(py: Python<'_>, value: Value) -> PyResult<Py<PyAny>> {
    let Value::Object(values) = value else {
        return Err(PyRuntimeError::new_err(
            "serialized modification plan must be an object",
        ));
    };

    let dict = PyDict::new(py);
    for (key, value) in values {
        let value = match key.as_str() {
            "status" => serialized_enum_to_py(py, value, "SandboxStatus", "plan.status")?,
            "policy" => serialized_enum_to_py(py, value, "ModificationPolicy", "plan.policy")?,
            "changes" => planned_changes_to_py(py, value)?,
            "resize_status" => resize_statuses_to_py(py, value)?,
            _ => json_value_to_py(py, value)?,
        };
        dict.set_item(key, value)?;
    }
    Ok(dict.unbind().into())
}

/// Convert planned changes, selecting the correct change enum from `kind`.
fn planned_changes_to_py(py: Python<'_>, value: Value) -> PyResult<Py<PyAny>> {
    let Value::Array(changes) = value else {
        return Err(PyRuntimeError::new_err(
            "serialized modification plan changes must be an array",
        ));
    };

    let changes = changes
        .into_iter()
        .map(|change| planned_change_to_py(py, change))
        .collect::<PyResult<Vec<_>>>()?;
    Ok(PyList::new(py, changes)?.unbind().into())
}

fn planned_change_to_py(py: Python<'_>, value: Value) -> PyResult<Py<PyAny>> {
    let Value::Object(values) = value else {
        return Err(PyRuntimeError::new_err(
            "serialized planned change must be an object",
        ));
    };
    let kind = values
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| PyRuntimeError::new_err("serialized planned change must have a kind"))?;
    let change_enum = match kind {
        "config" => "ChangeKind",
        "secret" => "SecretChangeKind",
        other => {
            return Err(PyRuntimeError::new_err(format!(
                "unknown serialized planned change kind: {other}"
            )));
        }
    };

    let dict = PyDict::new(py);
    for (key, value) in values {
        let value = match key.as_str() {
            "kind" => serialized_enum_to_py(py, value, "PlannedChangeKind", "change.kind")?,
            "change" => serialized_enum_to_py(py, value, change_enum, "change.change")?,
            "disposition" => {
                serialized_enum_to_py(py, value, "ModificationDisposition", "change.disposition")?
            }
            _ => json_value_to_py(py, value)?,
        };
        dict.set_item(key, value)?;
    }
    Ok(dict.unbind().into())
}

pub(crate) fn resize_status_result_to_py(
    status: MicrosandboxResult<Vec<ResourceResizeStatus>>,
) -> PyResult<Py<PyAny>> {
    let value = serde_json::to_value(status.map_err(to_py_err)?)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    Python::attach(|py| resize_statuses_to_py(py, value))
}

pub(crate) fn resize_statuses_to_py(py: Python<'_>, value: Value) -> PyResult<Py<PyAny>> {
    let Value::Array(statuses) = value else {
        return Err(PyRuntimeError::new_err(
            "serialized modification resize_status must be an array",
        ));
    };

    let statuses = statuses
        .into_iter()
        .map(|status| resize_status_to_py(py, status))
        .collect::<PyResult<Vec<_>>>()?;
    Ok(PyList::new(py, statuses)?.unbind().into())
}

pub(crate) fn resize_status_to_py(py: Python<'_>, value: Value) -> PyResult<Py<PyAny>> {
    let Value::Object(values) = value else {
        return Err(PyRuntimeError::new_err(
            "serialized resource resize status must be an object",
        ));
    };

    let dict = PyDict::new(py);
    for (key, value) in values {
        let value = match key.as_str() {
            "resource" => {
                serialized_enum_to_py(py, value, "ResourceKind", "resize_status.resource")?
            }
            "state" => {
                serialized_enum_to_py(py, value, "ResourceConvergenceState", "resize_status.state")?
            }
            _ => json_value_to_py(py, value)?,
        };
        dict.set_item(key, value)?;
    }
    Ok(dict.unbind().into())
}

fn serialized_enum_to_py(
    py: Python<'_>,
    value: Value,
    enum_name: &str,
    field: &str,
) -> PyResult<Py<PyAny>> {
    let Value::String(value) = value else {
        return Err(PyRuntimeError::new_err(format!(
            "serialized {field} must be a string"
        )));
    };
    str_enum_member(py, enum_name, &value)
}
