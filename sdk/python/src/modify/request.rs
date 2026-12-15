//! Python modification arguments and application.

use std::collections::HashMap;

use microsandbox::sandbox::{
    EnvVar, ModificationPolicy, SandboxModificationBuilder, SandboxModificationPatch,
    SecretModificationPatch, VolumeMount,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

use super::result::modification_plan_to_py;
use crate::error::to_py_err;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Build the canonical modification patch from `modify(...)` kwargs.
///
/// Mapping keys are sorted so repeated calls with the same arguments produce
/// the same patch (and therefore the same plan ordering).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_modify_patch(
    cpus: Option<u8>,
    max_cpus: Option<u8>,
    memory: Option<u32>,
    max_memory: Option<u32>,
    root_disk_size: Option<u32>,
    env: Option<HashMap<String, String>>,
    env_rm: Option<Vec<String>>,
    labels: Option<HashMap<String, String>>,
    labels_rm: Option<Vec<String>>,
    workdir: Option<String>,
    secrets: Vec<SecretModificationPatch>,
    secrets_rm: Option<Vec<String>>,
    mounts: Vec<VolumeMount>,
    mounts_rm: Option<Vec<String>>,
) -> SandboxModificationPatch {
    let mut env_pairs: Vec<_> = env.unwrap_or_default().into_iter().collect();
    env_pairs.sort();
    let mut label_pairs: Vec<_> = labels.unwrap_or_default().into_iter().collect();
    label_pairs.sort();

    SandboxModificationPatch {
        network: None,
        ports: Vec::new(),
        ports_remove: Vec::new(),
        cpus,
        max_cpus,
        memory_mib: memory,
        max_memory_mib: max_memory,
        root_disk_size_mib: root_disk_size,
        env: env_pairs
            .into_iter()
            .map(|(key, value)| EnvVar::new(key, value))
            .collect(),
        env_remove: env_rm.unwrap_or_default(),
        labels: label_pairs,
        labels_remove: labels_rm.unwrap_or_default(),
        workdir,
        secrets,
        secrets_remove: secrets_rm.unwrap_or_default(),
        mounts,
        mounts_remove: mounts_rm.unwrap_or_default(),
    }
}

/// Parse the `policy=` kwarg into the core modification policy.
pub(crate) fn parse_modify_policy(policy: Option<&str>) -> PyResult<ModificationPolicy> {
    match policy.unwrap_or("no_restart") {
        "no_restart" => Ok(ModificationPolicy::NoRestart),
        "next_start" => Ok(ModificationPolicy::NextStart),
        "restart" => Ok(ModificationPolicy::Restart),
        other => Err(PyValueError::new_err(format!(
            "unknown policy {other:?}; expected \"no_restart\", \"next_start\", or \"restart\""
        ))),
    }
}

pub(crate) fn apply_modify_policy(
    builder: SandboxModificationBuilder,
    policy: ModificationPolicy,
) -> SandboxModificationBuilder {
    match policy {
        ModificationPolicy::NoRestart => builder,
        ModificationPolicy::NextStart => builder.next_start(),
        ModificationPolicy::Restart => builder.restart(),
    }
}

/// Drive dry-run or apply and convert the resulting plan into a Python dict.
pub(crate) async fn run_modify(
    builder: SandboxModificationBuilder,
    dry_run: bool,
) -> PyResult<Py<PyAny>> {
    let plan = if dry_run {
        builder.dry_run().await
    } else {
        builder.apply().await
    }
    .map_err(to_py_err)?;

    let value = serde_json::to_value(&plan).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    Python::attach(|py| modification_plan_to_py(py, value))
}
