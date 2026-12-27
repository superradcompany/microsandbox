use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use microsandbox::sandbox::VolumeMount;
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyList};
use tokio::sync::Mutex;

use crate::error::to_py_err;
use crate::exec::{PyExecHandle, PyExecOutput};
use crate::fs::PySandboxFs;
use crate::helpers::{
    apply_fork_volumes, extract_str_enum, is_exact_sdk_type, parse_event_categories,
    parse_mount_patches, parse_violation_action_obj, prepare_fork_volumes,
    restore_builder_from_args, sandbox_builder_from_args, str_enum_member,
};
use crate::metrics::PyMetricsStream;
use crate::metrics::convert_metrics;
use crate::ssh::PySandboxSsh;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A running sandbox instance.
///
/// Sandbox names are limited to 128 UTF-8 bytes.
#[pyclass(skip_from_py_object, name = "Sandbox")]
#[derive(Clone)]
pub struct PySandbox {
    inner: Arc<Mutex<Option<microsandbox::sandbox::Sandbox>>>,
    // Immutable identity is available even while a consuming operation holds the wrapper lock.
    stop_name: String,
    stop_identity: String,
    local_backend: bool,
}

/// A completed stopped-sandbox storage recovery with original inputs retained.
#[pyclass(name = "StorageRecovery", get_all, frozen)]
pub struct PyStorageRecovery {
    name: String,
    ready: bool,
    originals_retained: bool,
}

/// One child outcome from a capture-once batch.
#[pyclass(name = "ForkOutcome", get_all, frozen)]
pub struct PyForkOutcome {
    name: String,
    sandbox: Option<Py<PySandbox>>,
    error: Option<Py<PyAny>>,
}

/// Result of observing a sandbox in a terminal non-running state.
#[pyclass(name = "SandboxStopResult")]
pub struct PySandboxStopResult {
    name: String,
    status: String,
    exit_code: Option<i32>,
    signal: Option<i32>,
    observed_at: f64,
    source: Option<String>,
}

/// Result returned by Sandbox.ping().
#[pyclass(name = "SandboxPingResult")]
pub struct PySandboxPingResult {
    name: String,
    latency_ms: f64,
}

/// Result returned by Sandbox.touch().
#[pyclass(name = "SandboxTouchResult")]
pub struct PySandboxTouchResult {
    name: String,
    activity_seq: u64,
}

/// An unmapped external filesystem or a mismatch accepted during relaxed restore.
#[pyclass(name = "ExternalMountWarning", get_all, frozen)]
pub struct PyExternalMountWarning {
    guest_path: String,
    reason: String,
    stale_inodes: Vec<u64>,
}

/// One page returned by Sandbox.list() / Sandbox.list_with().
#[pyclass(name = "SandboxPage")]
pub struct PySandboxPage {
    sandboxes: Vec<PySandbox>,
    next_cursor: Option<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PySandbox {
    pub fn from_rust(inner: microsandbox::sandbox::Sandbox) -> Self {
        Self {
            stop_name: inner.name().to_string(),
            stop_identity: inner.id().to_string(),
            local_backend: inner.context_kind().as_str() == "local",
            inner: Arc::new(Mutex::new(Some(inner))),
        }
    }

    async fn clone_sandbox(
        inner: &Arc<Mutex<Option<microsandbox::sandbox::Sandbox>>>,
    ) -> PyResult<microsandbox::sandbox::Sandbox> {
        let guard = inner.lock().await;
        let sb = guard.as_ref().ok_or_else(crate::error::consumed)?;
        Ok(sb.clone())
    }

    async fn with_sandbox<F, R>(
        inner: &Arc<Mutex<Option<microsandbox::sandbox::Sandbox>>>,
        f: F,
    ) -> PyResult<R>
    where
        F: FnOnce(&microsandbox::sandbox::Sandbox) -> R,
    {
        let guard = inner.lock().await;
        let sb = guard.as_ref().ok_or_else(crate::error::consumed)?;
        Ok(f(sb))
    }
}

impl PySandboxStopResult {
    pub fn from_rust(inner: microsandbox::sandbox::SandboxStopResult) -> Self {
        Self {
            name: inner.name,
            status: format!("{:?}", inner.status).to_lowercase(),
            exit_code: inner.exit_code,
            signal: inner.signal,
            observed_at: inner.observed_at.timestamp_millis() as f64,
            source: inner.source,
        }
    }
}

impl PySandboxPingResult {
    pub fn from_rust(inner: microsandbox::sandbox::SandboxPingResult) -> Self {
        Self {
            name: inner.name,
            latency_ms: inner.latency.as_secs_f64() * 1000.0,
        }
    }
}

impl PySandboxTouchResult {
    pub fn from_rust(inner: microsandbox::sandbox::SandboxTouchResult) -> Self {
        Self {
            name: inner.name,
            activity_seq: inner.activity_seq,
        }
    }
}

impl PySandboxPage {
    pub(crate) fn from_rust(page: microsandbox::sandbox::SandboxPage) -> Self {
        Self {
            sandboxes: page
                .sandboxes
                .into_iter()
                .map(PySandbox::from_rust)
                .collect(),
            next_cursor: page.next_cursor,
        }
    }
}

#[pymethods]
impl PySandboxPage {
    #[getter]
    fn sandboxes(&self) -> Vec<PySandbox> {
        self.sandboxes.clone()
    }

    #[getter]
    fn next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

#[pymethods]
impl PySandboxStopResult {
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    #[getter]
    fn status(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        str_enum_member(py, "SandboxStatus", &self.status)
    }

    #[getter]
    fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    #[getter]
    fn signal(&self) -> Option<i32> {
        self.signal
    }

    #[getter]
    fn observed_at(&self) -> f64 {
        self.observed_at
    }

    #[getter]
    fn source(&self) -> Option<String> {
        self.source.clone()
    }
}

#[pymethods]
impl PySandboxPingResult {
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    #[getter]
    fn latency_ms(&self) -> f64 {
        self.latency_ms
    }
}

#[pymethods]
impl PySandboxTouchResult {
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    #[getter]
    fn activity_seq(&self) -> u64 {
        self.activity_seq
    }
}

#[pymethods]
impl PySandbox {
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (name, *, initial_checkpoint = None, dest_dir = None, labels = None, full = false, record_integrity = false, guest_flush = None))]
    fn snapshot<'py>(
        &self,
        py: Python<'py>,
        name: String,
        initial_checkpoint: Option<String>,
        dest_dir: Option<std::path::PathBuf>,
        labels: Option<std::collections::HashMap<String, String>>,
        full: bool,
        record_integrity: bool,
        guest_flush: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let handle = self.inner.clone();
        let options = crate::snapshot_group::capture_options(
            initial_checkpoint,
            dest_dir,
            self.local_backend,
            labels,
            full,
            record_integrity,
            guest_flush,
        )?;
        crate::runtime::future_into_py(py, async move {
            let handle = Self::clone_sandbox(&handle).await?;
            let result = handle
                .snapshot_with(&name, |_| options)
                .await
                .map_err(to_py_err)?;
            Ok(crate::snapshot_group::PySnapshotCreateResult::from_rust(
                result,
            ))
        })
    }
    /// Capture a local destination without consulting remote selection variables.
    #[staticmethod]
    fn local() -> crate::context::PySandboxes {
        crate::context::PySandboxes {
            inner: microsandbox::context::default_local_context(),
        }
    }

    /// Capture remote environment settings before any deferred operation.
    #[staticmethod]
    fn remote() -> PyResult<crate::context::PySandboxes> {
        Ok(crate::context::PySandboxes {
            inner: microsandbox::context::remote_from_env().map_err(to_py_err)?,
        })
    }

    #[staticmethod]
    fn ctx(context: PyRef<'_, crate::context::PyContext>) -> crate::context::PySandboxes {
        crate::context::PySandboxes {
            inner: context.inner.clone(),
        }
    }

    #[getter]
    fn context(&self) -> PyResult<crate::context::PyContext> {
        Ok(crate::context::PyContext {
            inner: self
                .inner
                .try_lock()
                .map_err(|_| PyRuntimeError::new_err("sandbox is busy"))?
                .as_ref()
                .ok_or_else(crate::error::consumed)?
                .context()
                .clone_shared(),
        })
    }

    fn get_job<'py>(&self, py: Python<'py>, id: String) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            Ok(crate::jobs::PyJob {
                inner: sandbox.get_job(id).await.map_err(crate::jobs::job_error)?,
            })
        })
    }
    #[pyo3(signature = (*, all = false, limit = 50, cursor = None))]
    fn list_jobs<'py>(
        &self,
        py: Python<'py>,
        all: bool,
        limit: usize,
        cursor: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = crate::jobs::list_options(all, limit, cursor)?;
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let page = sandbox
                .list_jobs_with(|_| options)
                .await
                .map_err(crate::jobs::job_error)?;
            crate::jobs::decode(
                "page",
                serde_json::to_value(page).map_err(crate::jobs::invalid)?,
            )
        })
    }

    //----------------------------------------------------------------------------------------------
    // Static Methods — Creation
    //----------------------------------------------------------------------------------------------

    /// Context retained by this sandbox (`"local"` or `"remote"`).
    #[getter]
    fn context_kind(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        crate::helpers::str_enum_member(
            py,
            "ContextKind",
            if self.local_backend {
                "local"
            } else {
                "remote"
            },
        )
    }

    /// Import or recover stopped storage without booting or stopping a VM.
    #[staticmethod]
    #[pyo3(signature = (name, *, selections = None, accept_selected_view = false, legacy_writers_stopped = false))]
    fn recover_storage<'py>(
        py: Python<'py>,
        name: String,
        selections: Option<HashMap<String, String>>,
        accept_selected_view: bool,
        legacy_writers_stopped: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = microsandbox::sandbox::StorageRecoveryOptions {
            selections: selections
                .unwrap_or_default()
                .into_iter()
                .map(
                    |(disk_id, candidate_id)| microsandbox::sandbox::StorageRecoverySelection {
                        disk_id,
                        candidate_id,
                    },
                )
                .collect(),
            accept_selected_view,
            legacy_writers_stopped,
        };
        crate::runtime::future_into_py(py, async move {
            let result = microsandbox::Sandbox::recover_storage(&name, options)
                .await
                .map_err(to_py_err)?;
            Ok(PyStorageRecovery {
                name: result.name,
                ready: result.ready,
                originals_retained: result.originals_retained,
            })
        })
    }

    /// Restore an installed snapshot or archive into a detached sandbox.
    #[staticmethod]
    #[pyo3(signature = (snapshot, *, name, **kwargs))]
    fn restore<'py>(
        py: Python<'py>,
        snapshot: &Bound<'py, PyAny>,
        name: String,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let builder = restore_builder_from_args(snapshot, name, kwargs)?;
        crate::runtime::future_into_py(py, async move {
            Ok(PySandbox::from_rust(
                builder.restore().await.map_err(to_py_err)?,
            ))
        })
    }

    /// Restore with preparation and activation progress; await the session's result.
    #[staticmethod]
    #[pyo3(signature = (snapshot, *, name, **kwargs))]
    fn restore_with_progress<'py>(
        snapshot: &Bound<'py, PyAny>,
        name: String,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<PyPullSession> {
        let builder = restore_builder_from_args(snapshot, name, kwargs)?;
        let runtime = crate::runtime::get_runtime()?;
        let _guard = runtime.enter();
        let (progress, task) = builder.restore_with_progress().map_err(to_py_err)?;
        Ok(PyPullSession::new(progress, task))
    }

    /// Create a sandbox from a name and keyword-only configuration.
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[staticmethod]
    #[pyo3(signature = (name, **kwargs))]
    fn create<'py>(
        py: Python<'py>,
        name: String,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let builder = sandbox_builder_from_args(name, kwargs)?;
        let detached = kwargs
            .and_then(|kw| kw.get_item("detached").ok().flatten())
            .and_then(|v| v.extract::<bool>().ok())
            .unwrap_or(false);

        crate::runtime::future_into_py(py, async move {
            let sb = if detached {
                builder.create_detached().await.map_err(to_py_err)?
            } else {
                builder.create().await.map_err(to_py_err)?
            };
            Ok(PySandbox::from_rust(sb))
        })
    }

    /// Connect to and run the persisted sandbox with this name, or create it if absent.
    ///
    /// Keyword arguments are used only when creation is necessary. An existing
    /// sandbox retains its persisted configuration, and concurrent callers
    /// converge on the winning identity.
    #[staticmethod]
    #[pyo3(signature = (name, **kwargs))]
    fn connect_or_create<'py>(
        py: Python<'py>,
        name: String,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let builder = sandbox_builder_from_args(name, kwargs)?;
        crate::runtime::future_into_py(py, async move {
            let sandbox = builder.connect_or_create().await.map_err(to_py_err)?;
            Ok(PySandbox::from_rust(sandbox))
        })
    }

    /// Start an existing stopped sandbox.
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[staticmethod]
    #[pyo3(signature = (name, *, detached = false))]
    fn start<'py>(py: Python<'py>, name: String, detached: bool) -> PyResult<Bound<'py, PyAny>> {
        crate::runtime::future_into_py(py, async move {
            let sb = if detached {
                microsandbox::sandbox::Sandbox::start_detached(&name)
                    .await
                    .map_err(to_py_err)?
            } else {
                microsandbox::sandbox::Sandbox::start(&name)
                    .await
                    .map_err(to_py_err)?
            };
            Ok(PySandbox::from_rust(sb))
        })
    }

    /// Create a sandbox with pull progress reporting.
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    /// Returns a PullSession async context manager.
    #[staticmethod]
    #[pyo3(signature = (name, **kwargs))]
    fn create_with_progress<'py>(
        _py: Python<'py>,
        name: String,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<PyPullSession> {
        let builder = sandbox_builder_from_args(name, kwargs)?;
        let detached = kwargs
            .and_then(|kw| kw.get_item("detached").ok().flatten())
            .and_then(|v| v.extract::<bool>().ok())
            .unwrap_or(false);

        // `create_with_progress()` is intentionally synchronous from Python, but
        // the Rust builder spawns the creation task immediately. Enter the
        // SDK-owned Tokio runtime so that spawn has a reactor even before the
        // caller reaches `async with session`.
        let runtime = crate::runtime::get_runtime()?;
        let _runtime_guard = runtime.enter();

        let (progress, task) = if detached {
            builder.create_detached_with_progress().map_err(to_py_err)?
        } else {
            builder.create_with_progress().map_err(to_py_err)?
        };

        Ok(PyPullSession::new(progress, task))
    }

    //----------------------------------------------------------------------------------------------
    // Static Methods — Lookup
    //----------------------------------------------------------------------------------------------

    /// Look up an existing Sandbox without preparing its runtime.
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[staticmethod]
    fn get<'py>(py: Python<'py>, name: String) -> PyResult<Bound<'py, PyAny>> {
        crate::runtime::future_into_py(py, async move {
            let handle = microsandbox::sandbox::Sandbox::get(&name)
                .await
                .map_err(to_py_err)?;
            Ok(PySandbox::from_rust(handle))
        })
    }

    /// Get an existing sandbox, connecting or starting it without creating it.
    #[staticmethod]
    fn get_running<'py>(py: Python<'py>, name: String) -> PyResult<Bound<'py, PyAny>> {
        // Retain the selected context before the future reaches the runtime.
        let context = microsandbox::context::configured_context();
        let sandboxes = microsandbox::Sandbox::ctx(context.as_ref());
        crate::runtime::future_into_py(py, async move {
            let sandbox = sandboxes.get_running(&name).await.map_err(to_py_err)?;
            Ok(PySandbox::from_rust(sandbox))
        })
    }

    /// List the first page of sandboxes.
    #[staticmethod]
    fn list<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        crate::runtime::future_into_py(py, async move {
            let page = microsandbox::sandbox::Sandbox::list()
                .await
                .map_err(to_py_err)?;
            Ok(PySandboxPage::from_rust(page))
        })
    }

    /// List a configured page of sandboxes.
    #[staticmethod]
    #[pyo3(signature = (*, cursor = None, limit = None, labels = None))]
    fn list_with<'py>(
        py: Python<'py>,
        cursor: Option<String>,
        limit: Option<u32>,
        labels: Option<HashMap<String, String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        crate::runtime::future_into_py(py, async move {
            let page = microsandbox::sandbox::Sandbox::list_with(|list| {
                let mut list = list;
                if let Some(limit) = limit {
                    list = list.limit(limit);
                }
                if let Some(cursor) = cursor {
                    list = list.cursor(cursor);
                }
                if let Some(labels) = labels {
                    list = list.labels(labels);
                }
                list
            })
            .await
            .map_err(to_py_err)?;
            Ok(PySandboxPage::from_rust(page))
        })
    }

    /// Remove a stopped sandbox.
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[staticmethod]
    fn remove<'py>(py: Python<'py>, name: String) -> PyResult<Bound<'py, PyAny>> {
        crate::runtime::future_into_py(py, async move {
            microsandbox::sandbox::Sandbox::remove(&name)
                .await
                .map_err(to_py_err)?;
            Ok(())
        })
    }

    //----------------------------------------------------------------------------------------------
    // Properties
    //----------------------------------------------------------------------------------------------

    /// Captured sandbox name, available without I/O or a live runtime.
    #[getter]
    fn name(&self) -> &str {
        // Identity must remain readable while an operation owns the native slot.
        &self.stop_name
    }

    /// Stable identity that changes when this name is removed and recreated.
    #[getter]
    fn id(&self) -> &str {
        &self.stop_identity
    }

    /// Whether this handle owns the sandbox lifecycle.
    #[getter]
    fn owns_lifecycle<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let owns = Self::with_sandbox(&inner, |sb| sb.owns_lifecycle()).await?;
            Ok(owns)
        })
    }

    /// Construct an idle, identity-bound filesystem facade without retaining its run.
    #[getter]
    fn fs(&self) -> PyResult<PySandboxFs> {
        let guard = self
            .inner
            .try_lock()
            .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("sandbox is busy"))?;
        let sb = guard.as_ref().ok_or_else(crate::error::consumed)?;
        Ok(PySandboxFs::new(sb.fs()))
    }

    //----------------------------------------------------------------------------------------------
    // Execution
    //----------------------------------------------------------------------------------------------

    /// Execute the sandbox's effective OCI entrypoint and CMD.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        *,
        cwd = None,
        user = None,
        env = None,
        timeout = None,
        stdin = None,
        tty = false,
        rlimits = None,
    ))]
    fn exec_default<'py>(
        &self,
        py: Python<'py>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        timeout: Option<&Bound<'_, PyAny>>,
        stdin: Option<&Bound<'py, PyAny>>,
        tty: bool,
        rlimits: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let opts = parse_shell_call(cwd, user, env, timeout, stdin, tty, rlimits)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let output = sandbox
                .exec_default_with(|e| apply_exec_options(e, Vec::new(), opts))
                .await
                .map_err(to_py_err)?;
            Ok(PyExecOutput::from_rust(output))
        })
    }

    /// Execute the sandbox's effective OCI entrypoint and CMD with streaming I/O.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        *,
        cwd = None,
        user = None,
        env = None,
        timeout = None,
        stdin = None,
        tty = false,
        rlimits = None,
    ))]
    fn exec_default_stream<'py>(
        &self,
        py: Python<'py>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        timeout: Option<&Bound<'_, PyAny>>,
        stdin: Option<&Bound<'py, PyAny>>,
        tty: bool,
        rlimits: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let opts = parse_shell_call(cwd, user, env, timeout, stdin, tty, rlimits)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let handle = sandbox
                .exec_default_stream_with(|e| apply_exec_options(e, Vec::new(), opts))
                .await
                .map_err(to_py_err)?;
            Ok(PyExecHandle::from_rust(handle))
        })
    }

    /// Execute a command and wait for completion.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        cmd,
        args = None,
        *,
        cwd = None,
        user = None,
        env = None,
        timeout = None,
        stdin = None,
        tty = false,
        rlimits = None,
    ))]
    fn exec<'py>(
        &self,
        py: Python<'py>,
        cmd: String,
        args: Option<&Bound<'py, PyAny>>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        timeout: Option<&Bound<'_, PyAny>>,
        stdin: Option<&Bound<'py, PyAny>>,
        tty: bool,
        rlimits: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let (args, opts) = parse_exec_call(args, cwd, user, env, timeout, stdin, tty, rlimits)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let output = sandbox
                .exec_with(&cmd, |e| apply_exec_options(e, args, opts))
                .await
                .map_err(to_py_err)?;
            Ok(PyExecOutput::from_rust(output))
        })
    }

    /// Execute a command with runtime-owned I/O.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        cmd,
        args = None,
        *,
        cwd = None,
        user = None,
        env = None,
        timeout = None,
        stdin = None,
        tty = false,
        rlimits = None,
    ))]
    fn exec_detached<'py>(
        &self,
        py: Python<'py>,
        cmd: String,
        args: Option<&Bound<'py, PyAny>>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        timeout: Option<&Bound<'_, PyAny>>,
        stdin: Option<&Bound<'py, PyAny>>,
        tty: bool,
        rlimits: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let (args, opts) = parse_exec_call(args, cwd, user, env, timeout, stdin, tty, rlimits)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let handle = sandbox
                .exec_detached_with(&cmd, |e| apply_exec_options(e, args, opts))
                .await
                .map_err(crate::jobs::job_error)?;
            Ok(crate::jobs::PyJob { inner: handle })
        })
    }

    /// Execute a command with streaming I/O.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        cmd,
        args = None,
        *,
        cwd = None,
        user = None,
        env = None,
        timeout = None,
        stdin = None,
        tty = false,
        rlimits = None,
    ))]
    fn exec_stream<'py>(
        &self,
        py: Python<'py>,
        cmd: String,
        args: Option<&Bound<'py, PyAny>>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        timeout: Option<&Bound<'_, PyAny>>,
        stdin: Option<&Bound<'py, PyAny>>,
        tty: bool,
        rlimits: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let (args, opts) = parse_exec_call(args, cwd, user, env, timeout, stdin, tty, rlimits)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let handle = sandbox
                .exec_stream_with(&cmd, |e| apply_exec_options(e, args, opts))
                .await
                .map_err(to_py_err)?;
            Ok(PyExecHandle::from_rust(handle))
        })
    }

    /// Execute a shell command.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        script,
        *,
        cwd = None,
        user = None,
        env = None,
        timeout = None,
        stdin = None,
        tty = false,
        rlimits = None,
    ))]
    fn shell<'py>(
        &self,
        py: Python<'py>,
        script: String,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        timeout: Option<&Bound<'_, PyAny>>,
        stdin: Option<&Bound<'py, PyAny>>,
        tty: bool,
        rlimits: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let opts = parse_shell_call(cwd, user, env, timeout, stdin, tty, rlimits)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let output = sandbox
                .shell_with(&script, |e| apply_exec_options(e, Vec::new(), opts))
                .await
                .map_err(to_py_err)?;
            Ok(PyExecOutput::from_rust(output))
        })
    }

    /// Execute a shell command with streaming I/O.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        script,
        *,
        cwd = None,
        user = None,
        env = None,
        timeout = None,
        stdin = None,
        tty = false,
        rlimits = None,
    ))]
    fn shell_stream<'py>(
        &self,
        py: Python<'py>,
        script: String,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        timeout: Option<&Bound<'_, PyAny>>,
        stdin: Option<&Bound<'py, PyAny>>,
        tty: bool,
        rlimits: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let opts = parse_shell_call(cwd, user, env, timeout, stdin, tty, rlimits)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let handle = sandbox
                .shell_stream_with(&script, |e| apply_exec_options(e, Vec::new(), opts))
                .await
                .map_err(to_py_err)?;
            Ok(PyExecHandle::from_rust(handle))
        })
    }

    //----------------------------------------------------------------------------------------------
    // SSH
    //----------------------------------------------------------------------------------------------

    /// Return the SSH namespace for this sandbox.
    fn ssh(&self) -> PyResult<PySandboxSsh> {
        let guard = self
            .inner
            .try_lock()
            .map_err(|_| PyRuntimeError::new_err("sandbox is busy"))?;
        let sandbox = guard.as_ref().ok_or_else(crate::error::consumed)?;
        Ok(PySandboxSsh::new(sandbox.ssh()))
    }

    //----------------------------------------------------------------------------------------------
    // Attach
    //----------------------------------------------------------------------------------------------

    /// Attach to the sandbox's effective OCI entrypoint and CMD.
    #[pyo3(signature = (
        *,
        cwd = None,
        user = None,
        env = None,
        detach_keys = None,
    ))]
    fn attach_default<'py>(
        &self,
        py: Python<'py>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        detach_keys: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let (args, opts) = parse_attach_call(None, cwd, user, env, detach_keys)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let exit_code = sandbox
                .attach_default_with(|a| apply_attach_options(a, args, opts))
                .await
                .map_err(to_py_err)?;
            Ok(exit_code)
        })
    }

    /// Attach to the sandbox with an interactive terminal session.
    /// Note: attach requires a real terminal (PTY) and blocks the calling thread.
    /// This is primarily useful for CLI tools, not library usage.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        cmd,
        args = None,
        *,
        cwd = None,
        user = None,
        env = None,
        detach_keys = None,
    ))]
    fn attach<'py>(
        &self,
        py: Python<'py>,
        cmd: String,
        args: Option<&Bound<'py, PyAny>>,
        cwd: Option<String>,
        user: Option<String>,
        env: Option<HashMap<String, String>>,
        detach_keys: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let (args, opts) = parse_attach_call(args, cwd, user, env, detach_keys)?;

        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let exit_code = sandbox
                .attach_with(&cmd, |a| apply_attach_options(a, args, opts))
                .await
                .map_err(to_py_err)?;
            Ok(exit_code)
        })
    }

    /// Attach to the sandbox's default shell.
    fn attach_shell<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let exit_code = sandbox.attach_shell().await.map_err(to_py_err)?;
            Ok(exit_code)
        })
    }

    //----------------------------------------------------------------------------------------------
    // Metrics
    //----------------------------------------------------------------------------------------------

    /// Get point-in-time resource metrics.
    fn metrics<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let m = sandbox.metrics().await.map_err(to_py_err)?;
            Ok(convert_metrics(&m))
        })
    }

    //----------------------------------------------------------------------------------------------
    // Health
    //----------------------------------------------------------------------------------------------

    /// Check whether agentd is reachable without refreshing idle activity.
    fn ping<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let result = sandbox.ping().await.map_err(to_py_err)?;
            Ok(PySandboxPingResult::from_rust(result))
        })
    }

    /// Explicitly refresh this sandbox's idle activity timer.
    fn touch<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let result = sandbox.touch().await.map_err(to_py_err)?;
            Ok(PySandboxTouchResult::from_rust(result))
        })
    }

    /// Compact root and owned-data disks; layers limits the oldest sealed prefix per disk.
    #[pyo3(signature = (*, layers = None, dry_run = false, disk = None, root_disk_only = false))]
    fn compact<'py>(
        &self,
        py: Python<'py>,
        layers: Option<usize>,
        dry_run: bool,
        disk: Option<String>,
        root_disk_only: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            run_compact(sandbox.compact(), layers, dry_run, disk, root_disk_only).await
        })
    }

    /// Plan or apply a sandbox modification. Returns the plan as a dict.
    ///
    /// `memory` / `max_memory` / `root_disk_size` are in MiB. `policy` is a
    /// `ModificationPolicy`; with `dry_run=True` the plan is computed without
    /// applying anything.
    ///
    /// `secrets` maps secret names to spec dicts with at most one of
    /// `"env"` / `"value"` / `"store"`, plus optional placeholder, allowed
    /// hosts, substitution, violation action, TLS identity requirement, and
    /// `"allow_placeholder_for"` hosts. `secrets_rm` removes secrets by name.
    ///
    /// `mounts` maps guest paths to `MountConfig` values and replaces any
    /// mount already at that path; `mounts_rm` removes mounts by guest path.
    /// Mount changes take effect on the next start.
    ///
    /// `volume_sizes` maps the guest path of a sandbox-owned disk volume to
    /// its new capacity in MiB. Grow-only; the image grows while the sandbox
    /// is stopped, so a running sandbox needs the restart policy.
    #[pyo3(signature = (
        *,
        cpus = None,
        max_cpus = None,
        memory = None,
        max_memory = None,
        root_disk_size = None,
        env = None,
        env_rm = None,
        labels = None,
        labels_rm = None,
        workdir = None,
        secrets = None,
        secrets_rm = None,
        mounts = None,
        mounts_rm = None,
        volume_sizes = None,
        ports = None,
        ports_rm = None,
        policy = None,
        dry_run = false,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn modify<'py>(
        &self,
        py: Python<'py>,
        cpus: Option<u8>,
        max_cpus: Option<u8>,
        memory: Option<Bound<'py, PyAny>>,
        max_memory: Option<Bound<'py, PyAny>>,
        root_disk_size: Option<u32>,
        env: Option<HashMap<String, String>>,
        env_rm: Option<Vec<String>>,
        labels: Option<HashMap<String, String>>,
        labels_rm: Option<Vec<String>>,
        workdir: Option<String>,
        secrets: Option<HashMap<String, HashMap<String, Py<PyAny>>>>,
        secrets_rm: Option<Vec<String>>,
        mounts: Option<Py<PyAny>>,
        mounts_rm: Option<Vec<String>>,
        volume_sizes: Option<HashMap<String, u32>>,
        ports: Option<Py<PyAny>>,
        ports_rm: Option<Py<PyAny>>,
        policy: Option<Py<PyAny>>,
        dry_run: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let memory = memory
            .as_ref()
            .map(crate::helpers::memory_mib)
            .transpose()?;
        let max_memory = max_memory
            .as_ref()
            .map(crate::helpers::memory_mib)
            .transpose()?;
        let inner = self.inner.clone();
        let secrets = build_secret_patches(py, secrets)?;
        let mounts = parse_mount_patches(mounts.as_ref().map(|m| m.bind(py)), self.local_backend)?;
        let mut patch = build_modify_patch(
            cpus,
            max_cpus,
            memory,
            max_memory,
            root_disk_size,
            env,
            env_rm,
            labels,
            labels_rm,
            workdir,
            secrets,
            secrets_rm,
            mounts,
            mounts_rm,
        );
        patch.volume_sizes = volume_size_patches(volume_sizes);
        patch.ports = crate::helpers::modify_ports(ports.as_ref().map(|value| value.bind(py)))?;
        patch.ports_remove =
            crate::helpers::modify_ports_remove(ports_rm.as_ref().map(|value| value.bind(py)))?;
        let policy = policy
            .as_ref()
            .map(|value| extract_str_enum(value.bind(py), "ModificationPolicy"))
            .transpose()?;
        let policy = parse_modify_policy(policy.as_deref())?;
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let builder = apply_modify_policy(sandbox.modify().with_patch(patch), policy);
            run_modify(builder, dry_run).await
        })
    }

    /// Apply a modification and return the exact operations accepted by that call.
    /// Missing tracking on older runtimes is None; no mutation is retried.
    #[pyo3(signature = (
        *,
        cpus = None,
        max_cpus = None,
        memory = None,
        max_memory = None,
        root_disk_size = None,
        env = None,
        env_rm = None,
        labels = None,
        labels_rm = None,
        workdir = None,
        secrets = None,
        secrets_rm = None,
        mounts = None,
        mounts_rm = None,
        volume_sizes = None,
        ports = None,
        ports_rm = None,
        policy = None,
        dry_run = false,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn modify_with_resize_tracking<'py>(
        &self,
        py: Python<'py>,
        cpus: Option<u8>,
        max_cpus: Option<u8>,
        memory: Option<Bound<'py, PyAny>>,
        max_memory: Option<Bound<'py, PyAny>>,
        root_disk_size: Option<u32>,
        env: Option<HashMap<String, String>>,
        env_rm: Option<Vec<String>>,
        labels: Option<HashMap<String, String>>,
        labels_rm: Option<Vec<String>>,
        workdir: Option<String>,
        secrets: Option<HashMap<String, HashMap<String, Py<PyAny>>>>,
        secrets_rm: Option<Vec<String>>,
        mounts: Option<Py<PyAny>>,
        mounts_rm: Option<Vec<String>>,
        volume_sizes: Option<HashMap<String, u32>>,
        ports: Option<Py<PyAny>>,
        ports_rm: Option<Py<PyAny>>,
        policy: Option<Py<PyAny>>,
        dry_run: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let memory = memory
            .as_ref()
            .map(crate::helpers::memory_mib)
            .transpose()?;
        let max_memory = max_memory
            .as_ref()
            .map(crate::helpers::memory_mib)
            .transpose()?;
        let inner = self.inner.clone();
        let secrets = build_secret_patches(py, secrets)?;
        let mounts = parse_mount_patches(mounts.as_ref().map(|m| m.bind(py)), self.local_backend)?;
        let mut patch = build_modify_patch(
            cpus,
            max_cpus,
            memory,
            max_memory,
            root_disk_size,
            env,
            env_rm,
            labels,
            labels_rm,
            workdir,
            secrets,
            secrets_rm,
            mounts,
            mounts_rm,
        );
        patch.volume_sizes = volume_size_patches(volume_sizes);
        patch.ports = crate::helpers::modify_ports(ports.as_ref().map(|value| value.bind(py)))?;
        patch.ports_remove =
            crate::helpers::modify_ports_remove(ports_rm.as_ref().map(|value| value.bind(py)))?;
        let policy = policy
            .as_ref()
            .map(|value| extract_str_enum(value.bind(py), "ModificationPolicy"))
            .transpose()?;
        let policy = parse_modify_policy(policy.as_deref())?;
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let builder = apply_modify_policy(sandbox.modify().with_patch(patch), policy);
            crate::resize::run_modify_tracked(builder, dry_run).await
        })
    }

    /// Read the current live CPU and memory resize status.
    fn resize_status<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            resize_status_result_to_py(sandbox.resize_status().await)
        })
    }

    /// Read current per-resource operation identities and evidence.
    fn resize_operations<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            crate::resize::operations_result_to_py(sandbox.resize_operations().await)
        })
    }

    /// Wait for these exact operations; a later same-target request cannot replace them.
    #[pyo3(signature = (operations, *, timeout = None))]
    fn wait_for_resize_operations<'py>(
        &self,
        py: Python<'py>,
        operations: &Bound<'_, PyAny>,
        timeout: Option<f64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let operations = crate::resize::parse_operations(py, operations)?;
        let timeout = crate::sandbox::optional_duration(timeout)?;
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            crate::sandbox::resize_status_result_to_py(
                sandbox
                    .wait_for_resize_operations(&operations, timeout)
                    .await,
            )
        })
    }

    /// Wait for the operations selected at the first read to be guest-confirmed.
    ///
    /// Raises an error when the sandbox is not running. Without a timeout
    /// it keeps polling while a guest never converges. Expiry raises
    /// `ResizeTimeoutError` whose `status` is empty if no read completed.
    #[pyo3(signature = (*, timeout = None))]
    fn wait_until_resized<'py>(
        &self,
        py: Python<'py>,
        timeout: Option<f64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let timeout = optional_duration(timeout)?;
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            resize_status_result_to_py(match timeout {
                Some(timeout) => sandbox.wait_until_resized_with_timeout(timeout).await,
                None => sandbox.wait_until_resized().await,
            })
        })
    }

    //----------------------------------------------------------------------------------------------
    // Logs
    //----------------------------------------------------------------------------------------------

    /// Read captured output from `exec.log`.
    ///
    /// File-backed; works on running and stopped sandboxes alike.
    /// Defaults to `stdout + stderr` sources when `sources` is `None`.
    #[pyo3(signature = (tail = None, since_ms = None, until_ms = None, sources = None))]
    fn logs<'py>(
        &self,
        py: Python<'py>,
        tail: Option<usize>,
        since_ms: Option<f64>,
        until_ms: Option<f64>,
        sources: Option<Vec<Py<PyAny>>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let opts = crate::logs::parse_log_options(py, tail, since_ms, until_ms, sources)?;
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let entries = sandbox.logs(&opts).await.map_err(to_py_err)?;
            Ok(entries
                .into_iter()
                .map(crate::logs::convert_entry)
                .collect::<Vec<_>>())
        })
    }

    /// Stream metrics at a fixed interval. Returns an async iterator.
    #[pyo3(signature = (interval = 1.0))]
    fn metrics_stream<'py>(&self, py: Python<'py>, interval: f64) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let interval_dur = optional_duration(Some(interval))?.unwrap();
        if interval_dur.is_zero() {
            return Err(PyValueError::new_err("metrics interval must be positive"));
        }
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let stream = sandbox.metrics_stream(interval_dur);
            Ok(PyMetricsStream::new(stream))
        })
    }

    /// Stream captured output as it appears, with optional follow.
    ///
    /// Returns an async iterator of `LogEntry`. Each entry carries
    /// an opaque `cursor` string suitable for passing back via
    /// `from_cursor` on a later call to resume exactly after that
    /// entry. `since_ms` and `from_cursor` are mutually exclusive.
    #[pyo3(signature = (
        sources = None,
        since_ms = None,
        from_cursor = None,
        until_ms = None,
        follow = false,
    ))]
    fn log_stream<'py>(
        &self,
        py: Python<'py>,
        sources: Option<Vec<Py<PyAny>>>,
        since_ms: Option<f64>,
        from_cursor: Option<String>,
        until_ms: Option<f64>,
        follow: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let opts = crate::logs::parse_log_stream_options(
            py,
            sources,
            since_ms,
            from_cursor,
            until_ms,
            follow,
        )?;
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let stream = sandbox.log_stream(&opts).await.map_err(to_py_err)?;
            Ok(crate::logs::PyLogStream::new(stream))
        })
    }

    /// Stream structured policy events recorded by a local sandbox.
    #[pyo3(signature = (*, categories=None, since_ms=None, from_cursor=None, until_ms=None, follow=false))]
    fn event_stream<'py>(
        &self,
        py: Python<'py>,
        categories: Option<Vec<String>>,
        since_ms: Option<f64>,
        from_cursor: Option<String>,
        until_ms: Option<f64>,
        follow: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let opts =
            crate::logs::parse_event_stream_options(since_ms, from_cursor, until_ms, follow)?
                .categories(parse_event_categories(categories.unwrap_or_default())?);
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let stream = sandbox.event_stream(&opts).await.map_err(to_py_err)?;
            Ok(crate::logs::PyEventStream::new(stream))
        })
    }

    //----------------------------------------------------------------------------------------------
    // Lifecycle
    //----------------------------------------------------------------------------------------------

    /// Warnings for unmapped external filesystems and accepted restore mismatches.
    fn restore_warnings<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let warnings = sandbox.restore_warnings().await.map_err(to_py_err)?;
            Ok(warnings
                .into_iter()
                .map(|warning| PyExternalMountWarning {
                    guest_path: warning.guest_path,
                    reason: warning.reason,
                    stale_inodes: warning.stale_inodes,
                })
                .collect::<Vec<_>>())
        })
    }

    /// Wait indefinitely for graceful completion and runtime ownership release.
    #[pyo3(signature = (timeout = None))]
    fn stop<'py>(
        &self,
        py: Python<'py>,
        timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let timeout = crate::helpers::timeout_input(timeout)?;
        let inner = self.inner.clone();
        let name = self.stop_name.clone();
        let identity = self.stop_identity.clone();
        crate::runtime::future_into_py(py, async move {
            let operation = async {
                let sandbox = Self::clone_sandbox(&inner).await?;
                sandbox.stop().await.map_err(to_py_err)
            };
            let Some(timeout) = timeout else {
                return operation.await;
            };
            let expired = || {
                to_py_err(microsandbox::MicrosandboxError::StopTimeout {
                    name: name.clone(),
                    identity: identity.clone(),
                    timeout,
                })
            };
            // One wrapper-level budget includes lock acquisition as well as Rust Stop.
            // Tokio may poll a zero-timeout future once, so reject zero before polling it.
            if timeout.is_zero() {
                return Err(expired());
            }
            tokio::time::timeout(timeout, operation)
                .await
                .map_err(|_| expired())?
        })
    }

    /// Wait for graceful completion within one seconds budget; expiry never kills.
    fn stop_with_timeout<'py>(
        &self,
        py: Python<'py>,
        timeout: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.stop(py, Some(timeout))
    }

    /// Deprecated: use fork for live execution duplication.
    #[pyo3(signature = (name, *, record_integrity = false, guest_flush = None, volumes = None))]
    fn branch<'py>(
        &self,
        py: Python<'py>,
        name: String,
        record_integrity: bool,
        guest_flush: Option<String>,
        volumes: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        PyModule::import(py, "warnings")?.call_method1(
            "warn",
            (
                "branch is deprecated; use fork",
                py.get_type::<pyo3::exceptions::PyDeprecationWarning>(),
                2,
            ),
        )?;
        self.fork(py, name, record_integrity, guest_flush, volumes)
    }

    /// Deprecated: use fork_many for live execution duplication.
    #[pyo3(signature = (names, *, record_integrity = false, guest_flush = None, volumes = None))]
    fn branch_many<'py>(
        &self,
        py: Python<'py>,
        names: Vec<String>,
        record_integrity: bool,
        guest_flush: Option<String>,
        volumes: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        PyModule::import(py, "warnings")?.call_method1(
            "warn",
            (
                "branch_many is deprecated; use fork_many",
                py.get_type::<pyo3::exceptions::PyDeprecationWarning>(),
                2,
            ),
        )?;
        self.fork_many(py, names, record_integrity, guest_flush, volumes)
    }

    /// Create an independent local CoW child without a durable full snapshot.
    #[pyo3(signature = (name, *, record_integrity = false, guest_flush = None, volumes = None))]
    fn fork<'py>(
        &self,
        py: Python<'py>,
        name: String,
        record_integrity: bool,
        guest_flush: Option<String>,
        volumes: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let volumes =
            prepare_fork_volumes(volumes.as_ref().map(|v| v.bind(py)), self.local_backend)?;
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let mut builder = sandbox
                .fork(name)
                .guest_flush(crate::snapshot::guest_flush_policy(guest_flush)?);
            if record_integrity {
                builder = builder.record_integrity();
            }
            builder = apply_fork_volumes(builder, &volumes)?;
            Ok(PySandbox::from_rust(
                builder.fork().await.map_err(to_py_err)?,
            ))
        })
    }

    /// Capture once for all names; return an outcome for each child in input order.
    #[pyo3(signature = (names, *, record_integrity = false, guest_flush = None, volumes = None))]
    fn fork_many<'py>(
        &self,
        py: Python<'py>,
        names: Vec<String>,
        record_integrity: bool,
        guest_flush: Option<String>,
        volumes: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let volumes =
            prepare_fork_volumes(volumes.as_ref().map(|v| v.bind(py)), self.local_backend)?;
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let mut builder = sandbox
                .fork_many(names)
                .guest_flush(crate::snapshot::guest_flush_policy(guest_flush)?);
            if record_integrity {
                builder = builder.record_integrity();
            }
            builder = apply_fork_volumes(builder, &volumes)?;
            branch_outcomes(builder.fork().await.map_err(to_py_err)?)
        })
    }

    /// Suspend this resident VM without releasing RAM.
    #[pyo3(signature = (*, guest_flush = None))]
    fn pause<'py>(
        &self,
        py: Python<'py>,
        guest_flush: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            if let Some(policy) = guest_flush {
                sandbox
                    .pause_with_guest_flush(crate::snapshot::guest_flush_policy(Some(policy))?)
                    .await
                    .map_err(to_py_err)?;
            } else {
                sandbox.pause().await.map_err(to_py_err)?;
            }
            Ok(())
        })
    }

    /// Resume the same resident VM and its workloads.
    fn resume<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.resume().await.map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Request graceful shutdown without waiting.
    fn request_stop<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.request_stop().await.map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Stop and wait for exit, returning (code, success).
    fn stop_and_wait<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let status = sandbox.stop_and_wait().await.map_err(to_py_err)?;
            Ok((status.code().unwrap_or(-1), status.success()))
        })
    }

    /// Kill the sandbox and wait until stopped.
    #[pyo3(signature = (timeout = None))]
    fn kill<'py>(
        &self,
        py: Python<'py>,
        timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let timeout = crate::helpers::timeout_input(timeout)?;
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            match timeout {
                Some(timeout) => sandbox
                    .kill_with_timeout(timeout)
                    .await
                    .map_err(to_py_err)?,
                None => sandbox.kill().await.map_err(to_py_err)?,
            }
            Ok(())
        })
    }

    /// Request force termination without waiting.
    fn request_kill<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.request_kill().await.map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Drain the sandbox (SIGUSR1).
    fn drain<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.drain().await.map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Request drain without waiting.
    fn request_drain<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.request_drain().await.map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Capture a snapshot of this retained sandbox identity.
    fn checkpoint<'py>(&self, py: Python<'py>, name: String) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            Ok(crate::snapshot::PySnapshot::from_rust(
                sandbox.checkpoint(&name).await.map_err(to_py_err)?,
            ))
        })
    }

    /// Fetch current storage usage without starting this sandbox.
    fn storage_usage<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            Ok(crate::storage::PyStorageItemUsage::from_rust(
                sandbox.storage_usage().await.map_err(to_py_err)?,
            ))
        })
    }

    /// Fetch a fresh inspection observation.
    fn info<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let info = Self::clone_sandbox(&inner)
                .await?
                .info()
                .await
                .map_err(to_py_err)?;
            let value = serde_json::to_value(&info).map_err(|error| to_py_err(error.into()))?;
            Python::attach(|py| {
                let result = crate::conversion::json_value_to_py(py, value)?;
                let dict = result.bind(py).cast::<PyDict>()?;
                dict.set_item("status", sandbox_status_member(py, info.status)?)?;
                let datetime = py.import("datetime")?.getattr("datetime")?;
                for field in ["created_at", "updated_at"] {
                    if let Some(timestamp) = dict.get_item(field)?
                        && !timestamp.is_none()
                    {
                        // Python 3.10 requires an explicit UTC offset, not the Z suffix.
                        let text = timestamp.extract::<String>()?.replace('Z', "+00:00");
                        dict.set_item(field, datetime.call_method1("fromisoformat", (text,))?)?;
                    }
                }
                Ok::<_, PyErr>(result)
            })
        })
    }

    /// Latest persisted settings, not necessarily those applied to a running VM.
    fn config<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let config = Self::clone_sandbox(&inner)
                .await?
                .config()
                .await
                .map_err(to_py_err)?;
            let value = serde_json::to_value(config).map_err(|error| to_py_err(error.into()))?;
            Python::attach(|py| {
                let inspection =
                    py.import(crate::provider::public_module("inspection").as_str())?;
                let value = crate::conversion::json_value_to_py(py, value)?;
                Ok::<_, PyErr>(
                    inspection
                        .call_method1("_decode_config", (value,))?
                        .unbind(),
                )
            })
        })
    }

    fn status<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let status = Self::clone_sandbox(&inner)
                .await?
                .status()
                .await
                .map_err(to_py_err)?;
            Python::attach(|py| sandbox_status_member(py, status))
        })
    }

    fn last_failure_message<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            Self::clone_sandbox(&inner)
                .await?
                .last_failure_message()
                .await
                .map_err(to_py_err)
        })
    }

    /// Prepare this receiver, retaining any newly started local run.
    fn ensure_running<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            Self::clone_sandbox(&inner)
                .await?
                .ensure_running()
                .await
                .map_err(to_py_err)?;
            // PyO3 converts Rust unit to an empty tuple; this completion-only
            // Python method explicitly promises None.
            Ok(Python::attach(|py| py.None()))
        })
    }

    /// Wait until this exact sandbox reaches `status` with no built-in timeout.
    ///
    /// A same-name replacement is rejected instead of silently redirecting the
    /// wait to the new persisted identity.
    fn wait_for_status<'py>(&self, py: Python<'py>, status: String) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let status = crate::conversion::parse_sandbox_status(&status)?;
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.wait_for_status(status).await.map_err(to_py_err)?;
            // Return explicit None at the binding boundary rather than relying
            // on Rust unit conversion for the completion-only contract.
            Ok(Python::attach(|py| py.None()))
        })
    }

    /// Stop and start this exact sandbox.
    ///
    /// Graceful shutdown and a ten-second convergence timeout are the defaults.
    /// A created, stopped, or crashed sandbox starts directly.
    #[pyo3(signature = (*, force = false, timeout = None, detached = false))]
    fn restart<'py>(
        &self,
        py: Python<'py>,
        force: bool,
        timeout: Option<&Bound<'_, PyAny>>,
        detached: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let mut options = microsandbox::sandbox::RestartOptions {
            force,
            detached,
            ..Default::default()
        };
        if let Some(timeout) = crate::helpers::timeout_input(timeout)? {
            options.timeout = timeout;
        }
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let restarted = sandbox.restart_with(options).await.map_err(to_py_err)?;
            Ok(PySandbox::from_rust(restarted))
        })
    }

    /// Stop and remove this exact sandbox.
    ///
    /// Graceful shutdown and a ten-second convergence timeout are the defaults.
    /// The identity check refuses to remove a same-name replacement.
    #[pyo3(signature = (*, force = false, timeout = None))]
    fn destroy<'py>(
        &self,
        py: Python<'py>,
        force: bool,
        timeout: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let mut options = microsandbox::sandbox::DestroyOptions {
            force,
            ..Default::default()
        };
        if let Some(timeout) = crate::helpers::timeout_input(timeout)? {
            options.timeout = timeout;
        }
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.destroy_with(options).await.map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Wait until the sandbox is observed in a terminal non-running state.
    fn wait_until_stopped<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let result = sandbox.wait_until_stopped().await.map_err(to_py_err)?;
            Ok(PySandboxStopResult::from_rust(result))
        })
    }

    /// Wait for the sandbox process to exit.
    fn wait<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            let status = sandbox.wait().await.map_err(to_py_err)?;
            Ok((status.code().unwrap_or(-1), status.success()))
        })
    }

    /// Detach from the sandbox (it continues running).
    fn detach<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            sandbox.detach().await.map_err(to_py_err)?;
            Ok(())
        })
    }

    /// Remove the persisted database record.
    fn remove_persisted<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        crate::runtime::future_into_py(py, async move {
            let mut guard = inner.lock().await;
            if let Some(sb) = guard.take() {
                sb.remove_persisted().await.map_err(to_py_err)?;
            }
            Ok(())
        })
    }

    //----------------------------------------------------------------------------------------------
    // Context Manager
    //----------------------------------------------------------------------------------------------

    fn __aenter__<'py>(slf: Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        let obj: Py<PyAny> = slf.into();
        crate::runtime::future_into_py(py, async move { Ok(obj) })
    }

    fn __aexit__<'py>(
        &self,
        py: Python<'py>,
        _exc_type: &Bound<'py, PyAny>,
        exc_val: &Bound<'py, PyAny>,
        _exc_tb: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let body_error = exc_val.clone().unbind();
        crate::runtime::future_into_py(py, async move {
            let sandbox = Self::clone_sandbox(&inner).await?;
            if let Err(error) = sandbox.shutdown_owned().await {
                return Err(scope_cleanup_error(to_py_err(error), body_error));
            }
            Ok(false) // don't suppress exceptions
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Modification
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
    secrets: Vec<microsandbox::sandbox::SecretModificationPatch>,
    secrets_rm: Option<Vec<String>>,
    mounts: Vec<VolumeMount>,
    mounts_rm: Option<Vec<String>>,
) -> microsandbox::sandbox::SandboxModificationPatch {
    let mut env_pairs: Vec<_> = env.unwrap_or_default().into_iter().collect();
    env_pairs.sort();
    let mut label_pairs: Vec<_> = labels.unwrap_or_default().into_iter().collect();
    label_pairs.sort();

    microsandbox::sandbox::SandboxModificationPatch {
        cpus,
        max_cpus,
        memory_mib: memory,
        max_memory_mib: max_memory,
        root_disk_size_mib: root_disk_size,
        env: env_pairs
            .into_iter()
            .map(|(key, value)| microsandbox::sandbox::EnvVar::new(key, value))
            .collect(),
        env_remove: env_rm.unwrap_or_default(),
        labels: label_pairs,
        labels_remove: labels_rm.unwrap_or_default(),
        workdir,
        secrets,
        secrets_remove: secrets_rm.unwrap_or_default(),
        mounts,
        mounts_remove: mounts_rm.unwrap_or_default(),
        ..Default::default()
    }
}

/// Convert the `volume_sizes=` kwarg into canonical volume size patches,
/// sorted by guest path for deterministic patch (and plan) ordering.
pub(crate) fn volume_size_patches(
    sizes: Option<HashMap<String, u32>>,
) -> Vec<microsandbox::sandbox::VolumeSizePatch> {
    let mut patches: Vec<_> = sizes
        .unwrap_or_default()
        .into_iter()
        .map(|(guest, size_mib)| microsandbox::sandbox::VolumeSizePatch { guest, size_mib })
        .collect();
    patches.sort_by(|a, b| a.guest.cmp(&b.guest));
    patches
}

/// Convert the `secrets=` kwarg into canonical secret patches, sorted by
/// name for deterministic patch (and plan) ordering.
///
/// The raw value moves straight from the extracted Python string into the
/// patch's `Zeroizing` field; no error path ever echoes secret material.
pub(crate) fn build_secret_patches(
    py: Python<'_>,
    secrets: Option<HashMap<String, HashMap<String, Py<PyAny>>>>,
) -> PyResult<Vec<microsandbox::sandbox::SecretModificationPatch>> {
    use microsandbox::sandbox::{SecretModificationPatch, SecretSource};

    let mut entries: Vec<_> = secrets.unwrap_or_default().into_iter().collect();
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut patches = Vec::with_capacity(entries.len());
    for (name, spec) in entries {
        let mut env = None;
        let mut value: Option<String> = None;
        let mut store = None;
        let mut placeholder = None;
        let mut allowed_hosts = Vec::new();
        let mut substitution = None;
        let mut violation_action = None;
        let mut require_tls_identity = None;
        let mut allow_placeholder_for = Vec::new();
        let mut passthrough = Vec::new();
        for (key, obj) in spec {
            let obj = obj.bind(py);
            match key.as_str() {
                "env" => env = Some(extract_secret_str(&name, "env", obj)?),
                "value" => value = Some(extract_secret_str(&name, "value", obj)?),
                "store" => store = Some(extract_secret_str(&name, "store", obj)?),
                "placeholder" => placeholder = Some(extract_secret_str(&name, "placeholder", obj)?),
                "allowed_hosts" => {
                    allowed_hosts = obj.extract().map_err(|_| {
                        PyValueError::new_err(format!(
                            "secret {name:?}: \"allowed_hosts\" must be a list of strings"
                        ))
                    })?
                }
                "substitution" => {
                    if !is_exact_sdk_type(obj, "SecretSubstitution")? {
                        return Err(PyTypeError::new_err(format!(
                            "secret {name:?}: \"substitution\" must be SecretSubstitution"
                        )));
                    }
                    substitution =
                        Some(microsandbox_network::secrets::config::SecretSubstitution {
                            headers: extract_secret_bool(
                                &name,
                                "substitution.headers",
                                &obj.getattr("headers")?,
                            )?,
                            header_fields: obj.getattr("header_fields")?.extract().map_err(|_| {
                                PyValueError::new_err(format!(
                                    "secret {name:?}: \"substitution.header_fields\" must be a sequence of strings"
                                ))
                            })?,
                            query: extract_secret_bool(
                                &name,
                                "substitution.query",
                                &obj.getattr("query")?,
                            )?,
                            body: extract_secret_bool(
                                &name,
                                "substitution.body",
                                &obj.getattr("body")?,
                            )?,
                        });
                }
                "violation_action" => violation_action = Some(parse_violation_action_obj(obj)?),
                "require_tls_identity" => {
                    require_tls_identity = Some(extract_secret_bool(&name, &key, obj)?);
                }
                "allow_placeholder_for" | "passthrough" => {
                    let hosts: Vec<String> = obj.extract().map_err(|_| {
                        PyValueError::new_err(format!(
                            "secret {name:?}: {key:?} must be a sequence of strings"
                        ))
                    })?;
                    if key == "passthrough" {
                        if !hosts.is_empty() {
                            let kwargs = PyDict::new(py);
                            kwargs.set_item("stacklevel", 2)?;
                            py.import("warnings")?.call_method(
                                "warn",
                                (
                                    "passthrough is deprecated; use allow_placeholder_for instead",
                                    py.get_type::<pyo3::exceptions::PyDeprecationWarning>(),
                                ),
                                Some(&kwargs),
                            )?;
                        }
                        passthrough = hosts;
                    } else {
                        allow_placeholder_for = hosts;
                    }
                }
                other => {
                    return Err(PyValueError::new_err(format!(
                        "secret {name:?}: unknown key {other:?}; expected \"env\", \"value\", \
                         \"store\", \"placeholder\", \"allowed_hosts\", \"substitution\", \
                         \"violation_action\", \"require_tls_identity\", \
                         \"allow_placeholder_for\", or \"passthrough\""
                    )));
                }
            }
        }

        validate_secret_source_exclusivity(&name, env.is_some(), value.is_some(), store.is_some())
            .map_err(PyValueError::new_err)?;

        let source = match (env, store) {
            (Some(var), _) => Some(SecretSource::Env { var }),
            (_, Some(reference)) => Some(SecretSource::Store { reference }),
            _ => None,
        };
        allow_placeholder_for.extend(passthrough);
        patches.push(SecretModificationPatch {
            name,
            source,
            value: value.unwrap_or_default().into(),
            placeholder,
            allowed_hosts,
            substitution,
            violation_action,
            require_tls_identity,
            passthrough_hosts: allow_placeholder_for,
        });
    }
    Ok(patches)
}

/// Reject specs that set more than one of `env` / `value` / `store`. The
/// error names only the conflicting keys, never the secret material.
pub(crate) fn validate_secret_source_exclusivity(
    name: &str,
    has_env: bool,
    has_value: bool,
    has_store: bool,
) -> Result<(), String> {
    let set: Vec<_> = [("env", has_env), ("value", has_value), ("store", has_store)]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(key, _)| format!("{key:?}"))
        .collect();
    if set.len() > 1 {
        return Err(format!(
            "secret {name:?}: {} are mutually exclusive; set at most one",
            set.join(" and ")
        ));
    }
    Ok(())
}

fn extract_secret_str(name: &str, key: &str, obj: &Bound<'_, PyAny>) -> PyResult<String> {
    obj.extract()
        .map_err(|_| PyValueError::new_err(format!("secret {name:?}: {key:?} must be a string")))
}

fn extract_secret_bool(name: &str, key: &str, obj: &Bound<'_, PyAny>) -> PyResult<bool> {
    if !obj.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "secret {name:?}: {key:?} must be a bool"
        )));
    }
    obj.extract()
}

/// Parse the `policy=` kwarg into the core modification policy.
pub(crate) fn parse_modify_policy(
    policy: Option<&str>,
) -> PyResult<microsandbox::sandbox::ModificationPolicy> {
    use microsandbox::sandbox::ModificationPolicy;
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
    builder: microsandbox::sandbox::SandboxModificationBuilder,
    policy: microsandbox::sandbox::ModificationPolicy,
) -> microsandbox::sandbox::SandboxModificationBuilder {
    use microsandbox::sandbox::ModificationPolicy;
    match policy {
        ModificationPolicy::NoRestart => builder,
        ModificationPolicy::NextStart => builder.next_start(),
        ModificationPolicy::Restart => builder.restart(),
    }
}

/// Drive dry-run or apply and convert the resulting plan into a Python dict.
pub(crate) async fn run_modify(
    builder: microsandbox::sandbox::SandboxModificationBuilder,
    dry_run: bool,
) -> PyResult<Py<PyAny>> {
    let plan = if dry_run {
        builder.dry_run().await
    } else {
        builder.apply().await
    }
    .map_err(to_py_err)?;
    let value = serde_json::to_value(&plan)
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
    Python::attach(|py| modification_plan_to_py(py, value))
}

/// Drive the shared compaction builder and return its measured result as a Python dictionary.
pub(crate) async fn run_compact(
    mut builder: microsandbox::sandbox::DiskCompactionBuilder,
    layers: Option<usize>,
    dry_run: bool,
    disk: Option<String>,
    root_disk_only: bool,
) -> PyResult<Py<PyAny>> {
    if let Some(layers) = layers {
        builder = builder.layers(layers);
    }
    if let Some(disk) = disk {
        builder = builder.disk(disk);
    }
    if root_disk_only {
        builder = builder.root_disk_only();
    }
    let result = if dry_run {
        builder.dry_run().await
    } else {
        builder.apply().await
    }
    .map_err(to_py_err)?;
    let value =
        serde_json::to_value(result).map_err(|error| PyRuntimeError::new_err(error.to_string()))?;
    Python::attach(|py| modification_plan_to_py(py, value))
}

/// Convert a serialized modification plan while restoring its closed domain types.
///
/// The public shape intentionally remains a dictionary, but known discriminators
/// must not degrade back into raw strings at the native boundary.
pub(crate) fn modification_plan_to_py(
    py: Python<'_>,
    value: serde_json::Value,
) -> PyResult<Py<PyAny>> {
    let serde_json::Value::Object(values) = value else {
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
            _ => crate::conversion::json_value_to_py(py, value)?,
        };
        dict.set_item(key, value)?;
    }
    Ok(dict.unbind().into())
}

/// Convert planned changes, selecting the correct change enum from `kind`.
fn planned_changes_to_py(py: Python<'_>, value: serde_json::Value) -> PyResult<Py<PyAny>> {
    let serde_json::Value::Array(changes) = value else {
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

fn planned_change_to_py(py: Python<'_>, value: serde_json::Value) -> PyResult<Py<PyAny>> {
    let serde_json::Value::Object(values) = value else {
        return Err(PyRuntimeError::new_err(
            "serialized planned change must be an object",
        ));
    };
    let kind = values
        .get("kind")
        .and_then(serde_json::Value::as_str)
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
            _ => crate::conversion::json_value_to_py(py, value)?,
        };
        dict.set_item(key, value)?;
    }
    Ok(dict.unbind().into())
}

pub(crate) fn resize_status_result_to_py(
    status: microsandbox::MicrosandboxResult<Vec<microsandbox::sandbox::ResourceResizeStatus>>,
) -> PyResult<Py<PyAny>> {
    let value = serde_json::to_value(status.map_err(to_py_err)?)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    Python::attach(|py| resize_statuses_to_py(py, value))
}

pub(crate) fn resize_statuses_to_py(
    py: Python<'_>,
    value: serde_json::Value,
) -> PyResult<Py<PyAny>> {
    let serde_json::Value::Array(statuses) = value else {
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

pub(crate) fn resize_status_to_py(py: Python<'_>, value: serde_json::Value) -> PyResult<Py<PyAny>> {
    let serde_json::Value::Object(values) = value else {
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
            _ => crate::conversion::json_value_to_py(py, value)?,
        };
        dict.set_item(key, value)?;
    }
    Ok(dict.unbind().into())
}

fn serialized_enum_to_py(
    py: Python<'_>,
    value: serde_json::Value,
    enum_name: &str,
    field: &str,
) -> PyResult<Py<PyAny>> {
    let serde_json::Value::String(value) = value else {
        return Err(PyRuntimeError::new_err(format!(
            "serialized {field} must be a string"
        )));
    };
    str_enum_member(py, enum_name, &value)
}

//--------------------------------------------------------------------------------------------------
// Functions: Execution Options
//--------------------------------------------------------------------------------------------------

#[derive(Default)]
struct ExecOpts {
    cwd: Option<String>,
    user: Option<String>,
    env: Vec<(String, String)>,
    timeout: Option<Duration>,
    tty: bool,
    stdin_mode: Option<String>,
    stdin_data: Option<Vec<u8>>,
    rlimits: Vec<(String, u64, u64)>,
}

#[derive(Default)]
struct AttachOpts {
    cwd: Option<String>,
    user: Option<String>,
    env: Vec<(String, String)>,
    detach_keys: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn parse_exec_call(
    args: Option<&Bound<'_, PyAny>>,
    cwd: Option<String>,
    user: Option<String>,
    env: Option<HashMap<String, String>>,
    timeout: Option<&Bound<'_, PyAny>>,
    stdin: Option<&Bound<'_, PyAny>>,
    tty: bool,
    rlimits: Option<&Bound<'_, PyAny>>,
) -> PyResult<(Vec<String>, ExecOpts)> {
    let (stdin_mode, stdin_data) = parse_stdin(stdin)?;
    let mut parsed_args = Vec::new();
    let mut opts = ExecOpts {
        cwd,
        user,
        env: env_to_pairs(env),
        timeout: None,
        tty,
        stdin_mode,
        stdin_data,
        rlimits: parse_rlimits(rlimits)?,
    };

    if let Some(args_or_options) = args {
        if let Ok(dict) = args_or_options.cast::<PyDict>() {
            validate_exec_options_keys(dict)?;
            parsed_args = parse_options_args(dict)?;
            apply_exec_options_dict(&mut opts, dict)?;
        } else {
            parsed_args = parse_args(Some(args_or_options))?;
        }
    }

    // As with cwd and env, an explicit options-dict value wins over the keyword.
    if opts.timeout.is_none() {
        opts.timeout = crate::helpers::timeout_input(timeout)?;
    }
    Ok((parsed_args, opts))
}

fn validate_exec_options_keys(dict: &Bound<'_, PyDict>) -> PyResult<()> {
    for (key, _) in dict.iter() {
        let key = key.extract::<String>().map_err(|_| {
            pyo3::exceptions::PyTypeError::new_err("exec option keys must be strings")
        })?;
        match key.as_str() {
            "args" | "cwd" | "user" | "env" | "timeout" | "tty" | "stdin" | "stdin_data"
            | "rlimits" => {}
            other => {
                return Err(pyo3::exceptions::PyTypeError::new_err(format!(
                    "unknown exec option: {other}",
                )));
            }
        }
    }
    Ok(())
}

fn parse_options_args(dict: &Bound<'_, PyDict>) -> PyResult<Vec<String>> {
    match dict.get_item("args")? {
        Some(args) if !args.is_none() => parse_args(Some(&args)),
        _ => Ok(Vec::new()),
    }
}

fn apply_exec_options_dict(opts: &mut ExecOpts, dict: &Bound<'_, PyDict>) -> PyResult<()> {
    if let Some(cwd) = extract_optional_dict_value::<String>(dict, "cwd")? {
        opts.cwd = Some(cwd);
    }
    if let Some(user) = extract_optional_dict_value::<String>(dict, "user")? {
        opts.user = Some(user);
    }
    if let Some(env) = extract_optional_dict_value::<HashMap<String, String>>(dict, "env")? {
        opts.env = env_to_pairs(Some(env));
    }
    if let Some(timeout) = dict.get_item("timeout")?.filter(|value| !value.is_none()) {
        opts.timeout = crate::helpers::timeout_input(Some(&timeout))?;
    }
    if let Some(tty) = extract_optional_dict_value::<bool>(dict, "tty")? {
        opts.tty = tty;
    }
    if let Some(stdin) = dict.get_item("stdin")?
        && !stdin.is_none()
    {
        let (mode, data) = parse_stdin(Some(&stdin))?;
        opts.stdin_mode = mode;
        opts.stdin_data = data;
    } else if let Some(stdin_data) = extract_optional_dict_value::<Vec<u8>>(dict, "stdin_data")? {
        opts.stdin_mode = Some("bytes".to_string());
        opts.stdin_data = Some(stdin_data);
    }
    if let Some(rlimits) = dict.get_item("rlimits")? {
        opts.rlimits = if rlimits.is_none() {
            Vec::new()
        } else {
            parse_rlimits(Some(&rlimits))?
        };
    }
    Ok(())
}

fn extract_optional_dict_value<'py, T: for<'a> FromPyObject<'a, 'py, Error = PyErr>>(
    dict: &Bound<'py, PyDict>,
    key: &str,
) -> PyResult<Option<T>> {
    dict.get_item(key)?
        .filter(|value| !value.is_none())
        .map(|value| value.extract::<T>())
        .transpose()
}

#[allow(clippy::too_many_arguments)]
fn parse_shell_call(
    cwd: Option<String>,
    user: Option<String>,
    env: Option<HashMap<String, String>>,
    timeout: Option<&Bound<'_, PyAny>>,
    stdin: Option<&Bound<'_, PyAny>>,
    tty: bool,
    rlimits: Option<&Bound<'_, PyAny>>,
) -> PyResult<ExecOpts> {
    let (stdin_mode, stdin_data) = parse_stdin(stdin)?;
    Ok(ExecOpts {
        cwd,
        user,
        env: env_to_pairs(env),
        timeout: crate::helpers::timeout_input(timeout)?,
        tty,
        stdin_mode,
        stdin_data,
        rlimits: parse_rlimits(rlimits)?,
    })
}

fn parse_attach_call(
    args: Option<&Bound<'_, PyAny>>,
    cwd: Option<String>,
    user: Option<String>,
    env: Option<HashMap<String, String>>,
    detach_keys: Option<String>,
) -> PyResult<(Vec<String>, AttachOpts)> {
    Ok((
        parse_args(args)?,
        AttachOpts {
            cwd,
            user,
            env: env_to_pairs(env),
            detach_keys,
        },
    ))
}

fn parse_args(args: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<String>> {
    let Some(args) = args else {
        return Ok(Vec::new());
    };
    if args.cast::<PyDict>().is_ok() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "args must be a list of strings",
        ));
    }
    if args.cast::<PyBytes>().is_ok() || args.extract::<String>().is_ok() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "args must be a list of strings, not a string",
        ));
    }
    let list = args
        .cast::<PyList>()
        .map_err(|_| pyo3::exceptions::PyTypeError::new_err("args must be a list of strings"))?;
    list.iter().map(|item| item.extract::<String>()).collect()
}

fn env_to_pairs(env: Option<HashMap<String, String>>) -> Vec<(String, String)> {
    env.unwrap_or_default().into_iter().collect()
}

fn parse_stdin(stdin: Option<&Bound<'_, PyAny>>) -> PyResult<(Option<String>, Option<Vec<u8>>)> {
    let Some(stdin) = stdin else {
        return Ok((None, None));
    };

    if let Ok(bytes) = stdin.cast::<PyBytes>() {
        return Ok((Some("bytes".to_string()), Some(bytes.as_bytes().to_vec())));
    }

    require_sdk_type(stdin, "Stdin", "stdin")?;

    let mode_obj = stdin
        .getattr("_mode")
        .map_err(|_| PyTypeError::new_err("stdin must be Stdin, bytes, or None"))?;
    let mode = extract_str_enum(&mode_obj, "StdinMode")?;
    let data = stdin
        .getattr("_data")
        .ok()
        .filter(|v| !v.is_none())
        .map(|v| v.extract::<Vec<u8>>())
        .transpose()?;
    normalize_stdin(mode, data)
}

fn normalize_stdin(
    mode: String,
    data: Option<Vec<u8>>,
) -> PyResult<(Option<String>, Option<Vec<u8>>)> {
    match mode.as_str() {
        // Absence keeps the caller's builder default; explicit null must override a retained
        // detached pipe, just as it overrides any other explicitly configured stdin mode.
        "null" => Ok((Some(mode), None)),
        "pipe" => Ok((Some(mode), None)),
        "bytes" => Ok((Some(mode), Some(data.unwrap_or_default()))),
        _ => Err(PyValueError::new_err(format!(
            "unknown stdin mode: {mode}. Expected: null, pipe, bytes"
        ))),
    }
}

fn parse_rlimits(rlimits: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<(String, u64, u64)>> {
    let Some(rlimits) = rlimits else {
        return Ok(Vec::new());
    };
    parse_rlimits_iter(rlimits)
}

fn parse_rlimits_iter(obj: &Bound<'_, PyAny>) -> PyResult<Vec<(String, u64, u64)>> {
    obj.try_iter()
        .map_err(|_| pyo3::exceptions::PyTypeError::new_err("rlimits must be a sequence"))?
        .map(|item| parse_rlimit(&item?))
        .collect()
}

fn parse_rlimit(obj: &Bound<'_, PyAny>) -> PyResult<(String, u64, u64)> {
    require_sdk_type(obj, "Rlimit", "rlimit")?;
    // Rlimit._to_dict validates that `resource` is the exact RlimitResource
    // enum before exposing its wire value to the native execution builder.
    let dict = obj.call_method0("_to_dict")?;
    let dict = dict
        .cast::<PyDict>()
        .map_err(|_| PyRuntimeError::new_err("Rlimit._to_dict() must return a dict"))?;
    let resource = required_string_from_dict(dict, "resource")?;
    let soft = required_from_dict(dict, "soft")?;
    let hard = required_from_dict(dict, "hard")?;

    validate_rlimit_resource(&resource)?;
    Ok((resource, soft, hard))
}

/// Require the exact public SDK config class at a native API boundary.
fn require_sdk_type(obj: &Bound<'_, PyAny>, class_name: &str, label: &str) -> PyResult<()> {
    if is_exact_sdk_type(obj, class_name)? {
        return Ok(());
    }
    Err(PyTypeError::new_err(format!(
        "{label} must be {class_name}, got {}",
        obj.get_type().name()?
    )))
}

fn validate_rlimit_resource(resource: &str) -> PyResult<()> {
    if matches!(
        resource,
        "cpu"
            | "fsize"
            | "data"
            | "stack"
            | "core"
            | "rss"
            | "nproc"
            | "nofile"
            | "memlock"
            | "as"
            | "locks"
            | "sigpending"
            | "msgqueue"
            | "nice"
            | "rtprio"
            | "rttime"
    ) {
        Ok(())
    } else {
        Err(PyValueError::new_err(format!(
            "unknown rlimit resource: {resource}"
        )))
    }
}

fn required_from_dict<'py, T: for<'a> FromPyObject<'a, 'py, Error = PyErr>>(
    dict: &Bound<'py, PyDict>,
    key: &str,
) -> PyResult<T> {
    dict.get_item(key)?
        .ok_or_else(|| PyValueError::new_err(format!("{key} is required")))?
        .extract()
}

fn required_string_from_dict(dict: &Bound<'_, PyDict>, key: &str) -> PyResult<String> {
    let value = dict
        .get_item(key)?
        .ok_or_else(|| PyValueError::new_err(format!("{key} is required")))?;
    py_value_to_string(&value)
}

fn py_value_to_string(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(s) = value.extract::<String>() {
        return Ok(s);
    }
    Ok(value.str()?.to_str()?.to_string())
}

fn apply_exec_options(
    mut builder: microsandbox::sandbox::exec::ExecOptionsBuilder,
    args: Vec<String>,
    opts: ExecOpts,
) -> microsandbox::sandbox::exec::ExecOptionsBuilder {
    if !opts.env.is_empty() {
        builder = builder.envs(opts.env);
    }
    if let Some(cwd) = opts.cwd {
        builder = builder.cwd(cwd);
    }
    if let Some(user) = opts.user {
        builder = builder.user(user);
    }
    if let Some(timeout) = opts.timeout {
        builder = builder.timeout(timeout);
    }
    if opts.tty {
        builder = builder.tty(true);
    }
    // Stdin mode.
    match opts.stdin_mode.as_deref() {
        Some("null") => builder = builder.stdin_null(),
        Some("pipe") => builder = builder.stdin_pipe(),
        Some("bytes") => {
            if let Some(data) = opts.stdin_data {
                builder = builder.stdin_bytes(data);
            }
        }
        _ => {}
    }
    // Rlimits.
    for (resource, soft, hard) in &opts.rlimits {
        let res = match resource.as_str() {
            "cpu" => microsandbox::sandbox::RlimitResource::Cpu,
            "fsize" => microsandbox::sandbox::RlimitResource::Fsize,
            "data" => microsandbox::sandbox::RlimitResource::Data,
            "stack" => microsandbox::sandbox::RlimitResource::Stack,
            "core" => microsandbox::sandbox::RlimitResource::Core,
            "rss" => microsandbox::sandbox::RlimitResource::Rss,
            "nproc" => microsandbox::sandbox::RlimitResource::Nproc,
            "nofile" => microsandbox::sandbox::RlimitResource::Nofile,
            "memlock" => microsandbox::sandbox::RlimitResource::Memlock,
            "as" => microsandbox::sandbox::RlimitResource::As,
            "locks" => microsandbox::sandbox::RlimitResource::Locks,
            "sigpending" => microsandbox::sandbox::RlimitResource::Sigpending,
            "msgqueue" => microsandbox::sandbox::RlimitResource::Msgqueue,
            "nice" => microsandbox::sandbox::RlimitResource::Nice,
            "rtprio" => microsandbox::sandbox::RlimitResource::Rtprio,
            "rttime" => microsandbox::sandbox::RlimitResource::Rttime,
            _ => continue,
        };
        builder = builder.rlimit_range(res, *soft, *hard);
    }
    builder.args(args)
}

fn apply_attach_options(
    mut builder: microsandbox::sandbox::AttachOptionsBuilder,
    args: Vec<String>,
    opts: AttachOpts,
) -> microsandbox::sandbox::AttachOptionsBuilder {
    builder = builder.args(args);
    if !opts.env.is_empty() {
        builder = builder.envs(opts.env);
    }
    if let Some(cwd) = opts.cwd {
        builder = builder.cwd(cwd);
    }
    if let Some(user) = opts.user {
        builder = builder.user(user);
    }
    if let Some(keys) = opts.detach_keys {
        builder = builder.detach_keys(keys);
    }
    builder
}

//--------------------------------------------------------------------------------------------------
// Types: Pull Progress
//--------------------------------------------------------------------------------------------------

/// Context manager for sandbox creation with image and startup progress.
#[pyclass(name = "PullSession")]
pub struct PyPullSession {
    abort: tokio::task::AbortHandle,
    progress: Arc<Mutex<Option<microsandbox::CreationProgressHandle>>>,
    state: Arc<Mutex<PullSessionState>>,
}

enum PullSessionState {
    Creating(
        tokio::task::JoinHandle<microsandbox::MicrosandboxResult<microsandbox::sandbox::Sandbox>>,
    ),
    Ready(PySandbox),
    Consumed,
}

/// Async iterator over image and startup progress events.
#[pyclass(name = "PullProgressIter")]
pub(crate) struct PyPullProgressIter {
    handle: Arc<Mutex<Option<microsandbox::CreationProgressHandle>>>,
}

/// Pull-progress event exposed to Python.
#[pyclass(name = "PullEvent")]
#[derive(Default)]
pub struct PyPullEvent {
    event_type: &'static str,
    #[pyo3(get)]
    phase: Option<&'static str>,
    #[pyo3(get)]
    completed_bytes: Option<u64>,
    #[pyo3(get)]
    reference: Option<String>,
    #[pyo3(get)]
    manifest_digest: Option<String>,
    #[pyo3(get)]
    layer_count: Option<u32>,
    #[pyo3(get)]
    total_download_bytes: Option<i64>,
    #[pyo3(get)]
    layer_index: Option<u32>,
    #[pyo3(get)]
    digest: Option<String>,
    #[pyo3(get)]
    diff_id: Option<String>,
    #[pyo3(get)]
    downloaded_bytes: Option<i64>,
    #[pyo3(get)]
    total_bytes: Option<i64>,
    #[pyo3(get)]
    bytes_read: Option<i64>,
}

//--------------------------------------------------------------------------------------------------
// Methods: PullSession
//--------------------------------------------------------------------------------------------------

impl PullSessionState {
    async fn finish(&mut self) -> PyResult<()> {
        if let Self::Creating(task) = self {
            // Borrow the join handle so cancelling a pending observer leaves it in the session.
            let outcome = task.await;
            *self = Self::Consumed;
            let sandbox = outcome
                .map_err(|err| PyRuntimeError::new_err(err.to_string()))?
                .map_err(to_py_err)?;
            *self = Self::Ready(PySandbox::from_rust(sandbox));
        }
        Ok(())
    }
}

impl PyPullSession {
    pub fn new(
        progress: microsandbox::CreationProgressHandle,
        task: tokio::task::JoinHandle<
            microsandbox::MicrosandboxResult<microsandbox::sandbox::Sandbox>,
        >,
    ) -> Self {
        Self {
            abort: task.abort_handle(),
            progress: Arc::new(Mutex::new(Some(progress))),
            state: Arc::new(Mutex::new(PullSessionState::Creating(task))),
        }
    }
}

#[pymethods]
impl PyPullSession {
    /// Cancel creation. Await result() to observe cancellation.
    fn cancel(&self) {
        self.abort.abort();
    }

    /// Async iterator over image and startup progress events.
    #[getter]
    fn progress(&self) -> PyPullProgressIter {
        PyPullProgressIter {
            handle: self.progress.clone(),
        }
    }

    fn __aenter__<'py>(slf: Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        let obj: Py<PyAny> = slf.into();
        crate::runtime::future_into_py(py, async move { Ok(obj) })
    }

    fn __aexit__<'py>(
        &self,
        py: Python<'py>,
        _exc_type: &Bound<'py, PyAny>,
        _exc_val: &Bound<'py, PyAny>,
        _exc_tb: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let body_failed = !_exc_type.is_none();
        if body_failed {
            self.abort.abort();
        }
        let state = self.state.clone();
        crate::runtime::future_into_py(py, async move {
            let mut state = state.lock().await;
            if body_failed {
                // Join cancelled work and release any unclaimed sandbox. The body error takes precedence.
                if let PullSessionState::Creating(task) = &mut *state {
                    let _ = task.await;
                }
                *state = PullSessionState::Consumed;
            } else {
                state.finish().await?;
            }
            Ok(false)
        })
    }

    /// Claim the sandbox once, inside or after a successful progress scope.
    fn result<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        crate::runtime::future_into_py(py, async move {
            let mut state = state.lock().await;
            state.finish().await?;
            match std::mem::replace(&mut *state, PullSessionState::Consumed) {
                PullSessionState::Ready(sandbox) => Ok(sandbox),
                _ => Err(PyRuntimeError::new_err("result() already consumed")),
            }
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: PullProgressIter
//--------------------------------------------------------------------------------------------------

#[pymethods]
impl PyPullProgressIter {
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __anext__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let handle = self.handle.clone();
        crate::runtime::future_into_py(py, async move {
            let mut guard = handle.lock().await;
            let progress = guard
                .as_mut()
                .ok_or_else(|| pyo3::exceptions::PyStopAsyncIteration::new_err(()))?;
            match progress.recv().await {
                Some(microsandbox::CreationProgress::Pull(event)) => {
                    Ok(convert_pull_progress(event))
                }
                Some(microsandbox::CreationProgress::Startup(event)) => Ok(PyPullEvent {
                    event_type: "startup",
                    phase: Some(event.phase.as_str()),
                    completed_bytes: Some(event.completed_bytes),
                    total_bytes: event.total_bytes.map(|bytes| bytes as i64),
                    ..Default::default()
                }),
                None => {
                    // Stream ended.
                    *guard = None;
                    Err(pyo3::exceptions::PyStopAsyncIteration::new_err(()))
                }
            }
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: PullEvent
//--------------------------------------------------------------------------------------------------

#[pymethods]
impl PyPullEvent {
    /// Canonical kind of pull-progress event.
    #[getter]
    fn event_type(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        str_enum_member(py, "PullEventType", self.event_type)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Pull Progress
//--------------------------------------------------------------------------------------------------

/// Convert a Rust pull-progress event to its Python object.
fn convert_pull_progress(event: microsandbox::sandbox::PullProgress) -> PyPullEvent {
    use microsandbox::sandbox::PullProgress;
    match event {
        PullProgress::Resolving { reference } => PyPullEvent {
            event_type: "resolving",
            reference: Some(reference.to_string()),
            ..Default::default()
        },
        PullProgress::Resolved {
            reference,
            manifest_digest,
            layer_count,
            total_download_bytes,
        } => PyPullEvent {
            event_type: "resolved",
            reference: Some(reference.to_string()),
            manifest_digest: Some(manifest_digest.to_string()),
            layer_count: Some(layer_count as u32),
            total_download_bytes: total_download_bytes.map(|b| b as i64),
            ..Default::default()
        },
        PullProgress::LayerDownloadProgress {
            layer_index,
            digest,
            downloaded_bytes,
            total_bytes,
        } => PyPullEvent {
            event_type: "layer_download_progress",
            layer_index: Some(layer_index as u32),
            digest: Some(digest.to_string()),
            downloaded_bytes: Some(downloaded_bytes as i64),
            total_bytes: total_bytes.map(|b| b as i64),
            ..Default::default()
        },
        PullProgress::LayerDownloadComplete {
            layer_index,
            digest,
            downloaded_bytes,
        } => PyPullEvent {
            event_type: "layer_download_complete",
            layer_index: Some(layer_index as u32),
            digest: Some(digest.to_string()),
            downloaded_bytes: Some(downloaded_bytes as i64),
            ..Default::default()
        },
        PullProgress::LayerDownloadVerifying {
            layer_index,
            digest,
        } => PyPullEvent {
            event_type: "layer_download_verifying",
            layer_index: Some(layer_index as u32),
            digest: Some(digest.to_string()),
            ..Default::default()
        },
        PullProgress::LayerMaterializeStarted {
            layer_index,
            diff_id,
        } => PyPullEvent {
            event_type: "layer_materialize_started",
            layer_index: Some(layer_index as u32),
            diff_id: Some(diff_id.to_string()),
            ..Default::default()
        },
        PullProgress::LayerMaterializeProgress {
            layer_index,
            bytes_read,
            total_bytes,
        } => PyPullEvent {
            event_type: "layer_materialize_progress",
            layer_index: Some(layer_index as u32),
            bytes_read: Some(bytes_read as i64),
            total_bytes: Some(total_bytes as i64),
            ..Default::default()
        },
        PullProgress::LayerMaterializeWriting { layer_index } => PyPullEvent {
            event_type: "layer_materialize_writing",
            layer_index: Some(layer_index as u32),
            ..Default::default()
        },
        PullProgress::LayerMaterializeComplete {
            layer_index,
            diff_id,
        } => PyPullEvent {
            event_type: "layer_materialize_complete",
            layer_index: Some(layer_index as u32),
            diff_id: Some(diff_id.to_string()),
            ..Default::default()
        },
        PullProgress::StitchMergingTrees { layer_count } => PyPullEvent {
            event_type: "stitch_merging_trees",
            layer_count: Some(layer_count as u32),
            ..Default::default()
        },
        PullProgress::StitchWritingFsmeta => PyPullEvent {
            event_type: "stitch_writing_fsmeta",
            ..Default::default()
        },
        PullProgress::StitchWritingVmdk => PyPullEvent {
            event_type: "stitch_writing_vmdk",
            ..Default::default()
        },
        PullProgress::StitchComplete => PyPullEvent {
            event_type: "stitch_complete",
            ..Default::default()
        },
        PullProgress::Complete {
            reference,
            layer_count,
        } => PyPullEvent {
            event_type: "complete",
            reference: Some(reference.to_string()),
            layer_count: Some(layer_count as u32),
            ..Default::default()
        },
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn sandbox_status_member(
    py: Python<'_>,
    status: microsandbox::sandbox::SandboxStatus,
) -> PyResult<Py<PyAny>> {
    str_enum_member(py, "SandboxStatus", &format!("{status:?}").to_lowercase())
}

pub(crate) fn branch_outcomes(
    outcomes: Vec<microsandbox::sandbox::ForkOutcome>,
) -> PyResult<Vec<PyForkOutcome>> {
    Python::attach(|py| {
        outcomes
            .into_iter()
            .map(|outcome| {
                let (sandbox, error) = match outcome.result {
                    Ok(child) => (Some(Py::new(py, PySandbox::from_rust(child))?), None),
                    Err(error) => (None, Some(to_py_err(error).into_value(py).into_any())),
                };
                Ok(PyForkOutcome {
                    name: outcome.name,
                    sandbox,
                    error,
                })
            })
            .collect()
    })
}

/// Preserve both failures without requiring ExceptionGroup (Python 3.11+).
fn scope_cleanup_error(cleanup: PyErr, body: Py<PyAny>) -> PyErr {
    Python::attach(|py| {
        if !body.is_none(py) {
            cleanup.set_cause(py, Some(PyErr::from_value(body.into_bound(py))));
        }
    });
    cleanup
}

pub fn optional_duration(value: Option<f64>) -> PyResult<Option<std::time::Duration>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if !value.is_finite() || value < 0.0 {
        return Err(PyValueError::new_err(
            "timeout must be a non-negative finite number of seconds",
        ));
    }
    std::time::Duration::try_from_secs_f64(value)
        .map(Some)
        .map_err(|_| PyValueError::new_err("timeout exceeds the supported duration range"))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox::sandbox::{MountBuilder, SecretModificationPatch, SecretSource};

    use super::*;

    #[test]
    fn scope_failure_preserves_both_errors() {
        Python::initialize();
        Python::attach(|py| {
            let body = PyValueError::new_err("body failed")
                .into_value(py)
                .into_any();
            let cleanup = scope_cleanup_error(
                PyRuntimeError::new_err("cleanup failed"),
                body.clone_ref(py),
            );
            assert!(cleanup.is_instance_of::<PyRuntimeError>(py));
            assert!(cleanup.cause(py).unwrap().value(py).is(body.bind(py)));
        });
    }

    #[test]
    fn scope_failure_without_body_still_reports_cleanup() {
        Python::initialize();
        Python::attach(|py| {
            let cleanup = scope_cleanup_error(PyRuntimeError::new_err("cleanup failed"), py.None());
            assert!(cleanup.is_instance_of::<PyRuntimeError>(py));
            assert!(cleanup.cause(py).is_none());
        });
    }

    #[test]
    fn identity_properties_remain_synchronous_without_native_slot_access() {
        Python::initialize();
        let inner = Arc::new(Mutex::new(None));
        // Holding the empty native slot covers both busy and disposed resources.
        // These properties must neither lock it nor need an asyncio event loop.
        let _guard = inner.try_lock().unwrap();
        Python::attach(|py| {
            let sandbox = Py::new(
                py,
                PySandbox {
                    inner: inner.clone(),
                    stop_name: "captured-name".into(),
                    stop_identity: "persisted-id".into(),
                    local_backend: true,
                },
            )
            .unwrap();
            let sandbox = sandbox.bind(py);
            assert_eq!(
                sandbox
                    .getattr("name")
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "captured-name"
            );
            assert_eq!(
                sandbox.getattr("id").unwrap().extract::<String>().unwrap(),
                "persisted-id"
            );
        });
    }

    #[test]
    fn stdin_omission_preserves_defaults_but_explicit_null_overrides_a_pipe() {
        use microsandbox::sandbox::ExecOptionsBuilder;
        use microsandbox::sandbox::exec::StdinMode;

        for builder in [
            ExecOptionsBuilder::default(),
            ExecOptionsBuilder::default().stdin_pipe(),
        ] {
            let (stdin_mode, stdin_data) = normalize_stdin("null".into(), None).unwrap();
            let options = apply_exec_options(
                builder,
                vec![],
                ExecOpts {
                    stdin_mode,
                    stdin_data,
                    ..Default::default()
                },
            )
            .build()
            .unwrap();
            assert!(matches!(options.stdin, StdinMode::Null));
        }
        let ordinary =
            apply_exec_options(ExecOptionsBuilder::default(), vec![], ExecOpts::default())
                .build()
                .unwrap();
        assert!(matches!(ordinary.stdin, StdinMode::Null));
        let detached = apply_exec_options(
            ExecOptionsBuilder::default().stdin_pipe(),
            vec![],
            ExecOpts::default(),
        )
        .build()
        .unwrap();
        assert!(matches!(detached.stdin, StdinMode::Pipe));
        for (mode, data) in [
            ("pipe", None),
            ("bytes", Some(vec![])),
            ("bytes", Some(b"finite".to_vec())),
        ] {
            let (stdin_mode, stdin_data) = normalize_stdin(mode.into(), data.clone()).unwrap();
            let options = apply_exec_options(
                ExecOptionsBuilder::default(),
                vec![],
                ExecOpts {
                    stdin_mode,
                    stdin_data,
                    ..Default::default()
                },
            )
            .build()
            .unwrap();
            match options.stdin {
                StdinMode::Pipe => assert_eq!(mode, "pipe"),
                StdinMode::Bytes(bytes) => assert_eq!(Some(bytes), data),
                StdinMode::Null => panic!("explicit pipe/bytes became null"),
            }
        }
    }

    #[test]
    fn execution_timeouts_reject_non_finite_and_overflowing_values() {
        Python::initialize();
        Python::attach(|py| {
            for seconds in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, f64::MAX] {
                let value = pyo3::types::PyFloat::new(py, seconds);
                assert!(crate::helpers::timeout_input(Some(&value)).is_err());
            }
            assert_eq!(crate::helpers::timeout_input(None).unwrap(), None);
            for seconds in [0.0, 0.125] {
                let value = pyo3::types::PyFloat::new(py, seconds);
                assert_eq!(
                    crate::helpers::timeout_input(Some(&value)).unwrap(),
                    Some(Duration::from_secs_f64(seconds))
                );
            }
        });
    }

    fn secret_patch(
        name: &str,
        source: Option<SecretSource>,
        value: &str,
    ) -> SecretModificationPatch {
        SecretModificationPatch {
            name: name.to_string(),
            source,
            value: value.to_string().into(),
            ..Default::default()
        }
    }

    #[test]
    fn modify_patch_serializes_each_secret_source_kind() {
        let patch = build_modify_patch(
            None,
            None,
            None,
            None,
            Some(8192),
            None,
            None,
            None,
            None,
            None,
            vec![
                SecretModificationPatch {
                    name: "API_KEY".to_string(),
                    source: Some(SecretSource::Env {
                        var: "HOST_API_KEY".to_string(),
                    }),
                    placeholder: Some("$API_KEY".to_string()),
                    allowed_hosts: vec!["api.example.com".to_string()],
                    ..Default::default()
                },
                secret_patch(
                    "DB_PASS",
                    Some(SecretSource::Store {
                        reference: "vault://prod/db".to_string(),
                    }),
                    "",
                ),
                secret_patch("STRIPE_KEY", None, "sk_test_123"),
            ],
            Some(vec!["OLD".to_string()]),
            vec![
                MountBuilder::new("/data")
                    .bind("/srv/data")
                    .readonly()
                    .build()
                    .expect("build mount"),
            ],
            Some(vec!["/old".to_string()]),
        );

        let json = serde_json::to_value(&patch).expect("serialize patch");
        assert_eq!(json["mounts"][0]["type"], "Bind");
        assert_eq!(json["mounts"][0]["guest"], "/data");
        assert_eq!(json["mounts_remove"][0], "/old");
        assert_eq!(json["root_disk_size_mib"], 8192);
        let secrets = json["secrets"].as_array().expect("secrets array");
        assert_eq!(secrets.len(), 3);

        assert_eq!(secrets[0]["name"], "API_KEY");
        assert_eq!(secrets[0]["source"]["kind"], "env");
        assert_eq!(secrets[0]["source"]["var"], "HOST_API_KEY");
        assert_eq!(secrets[0]["placeholder"], "$API_KEY");
        assert_eq!(secrets[0]["allowed_hosts"][0], "api.example.com");
        assert!(
            secrets[0].get("value").is_none(),
            "empty value must be omitted"
        );

        assert_eq!(secrets[1]["source"]["kind"], "store");
        assert_eq!(secrets[1]["source"]["reference"], "vault://prod/db");

        assert!(secrets[2].get("source").is_none());
        assert!(secrets[2]["value"] == "sk_test_123", "value field mismatch");

        assert_eq!(json["secrets_remove"][0], "OLD");
    }

    #[test]
    fn volume_sizes_are_sorted_by_guest_path() {
        let sizes = HashMap::from([("/work".to_string(), 4096), ("/data".to_string(), 20480)]);

        let patches = volume_size_patches(Some(sizes));

        let json = serde_json::to_value(&patches).expect("serialize patches");
        assert_eq!(
            json,
            serde_json::json!([
                { "guest": "/data", "size_mib": 20480 },
                { "guest": "/work", "size_mib": 4096 },
            ])
        );
        assert!(volume_size_patches(None).is_empty());
    }

    #[test]
    fn secret_patch_debug_redacts_value() {
        let patch = secret_patch("STRIPE_KEY", None, "sk_test_123");
        let debug = format!("{patch:?}");
        assert!(!debug.contains("sk_test_123"), "debug output leaks value");
    }

    #[test]
    fn python_secret_modify_options_reach_rust_patch() {
        let _guard = crate::helpers::tests::PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();
        Python::attach(|py| {
            // Load the public Python types without requiring a built extension or VM.
            let modules = py.import("sys").unwrap().getattr("modules").unwrap();
            let previous_package = modules.get_item("microsandbox").ok();
            let previous_types = modules.get_item("microsandbox.types").ok();
            let package = PyModule::new(py, "microsandbox").unwrap();
            modules.set_item("microsandbox", &package).unwrap();
            let types = PyModule::from_code(
                py,
                &std::ffi::CString::new(include_str!("../microsandbox/types.py")).unwrap(),
                pyo3::ffi::c_str!("microsandbox/types.py"),
                pyo3::ffi::c_str!("microsandbox.types"),
            )
            .unwrap();
            package.setattr("types", &types).unwrap();
            let parse = |expression: &str| {
                let expression = std::ffi::CString::new(expression).unwrap();
                let spec = py.eval(&expression, Some(&types.dict()), None).unwrap();
                let secrets = PyDict::new(py);
                secrets.set_item("KEY", spec).unwrap();
                build_secret_patches(py, Some(secrets.extract().unwrap()))
            };

            let patches = parse(
                "dict(value='private-material', allowed_hosts=['api.example.com'], \
                 substitution=SecretSubstitution(headers=False, query=True, body=True), \
                 violation_action=ViolationAction.BLOCK_AND_TERMINATE, \
                 require_tls_identity=False, allow_placeholder_for=('logs.example.com',))",
            )
            .unwrap();
            let patch = &patches[0];
            let substitution = patch.substitution.as_ref().unwrap();
            assert!(!substitution.headers);
            assert!(substitution.query);
            assert!(substitution.body);
            let wire = serde_json::to_value(patch).unwrap();
            assert_eq!(wire["require_tls_identity"], false);
            assert_eq!(wire["violation_action"], "block-and-terminate");
            assert_eq!(wire["passthrough_hosts"][0], "logs.example.com");
            assert_eq!(wire["allowed_hosts"][0], "api.example.com");
            assert!(!format!("{patch:?}").contains("private-material"));

            for action in ["BLOCK", "BLOCK_AND_LOG", "BLOCK_AND_TERMINATE"] {
                let patches =
                    parse(&format!("dict(violation_action=ViolationAction.{action})")).unwrap();
                assert!(patches[0].violation_action.is_some());
            }
            for required in ["True", "False"] {
                let patches = parse(&format!("dict(require_tls_identity={required})")).unwrap();
                assert_eq!(patches[0].require_tls_identity, Some(required == "True"));
            }
            let patches = parse("dict(substitution=SecretSubstitution())").unwrap();
            let substitution = patches[0].substitution.as_ref().unwrap();
            assert!(substitution.headers);
            assert!(substitution.header_fields.is_empty());
            assert!(!substitution.query);
            assert!(!substitution.body);

            let patches = parse(
                "dict(substitution=SecretSubstitution(header_fields=('authorization', 'x-api-key')))",
            )
            .unwrap();
            let wire = serde_json::to_value(&patches[0]).unwrap();
            assert_eq!(
                wire["substitution"]["header_fields"],
                serde_json::json!(["authorization", "x-api-key"])
            );

            for expression in ["{}", "dict(value='private-material')"] {
                let patches = parse(expression).unwrap();
                let patch = &patches[0];
                assert!(patch.substitution.is_none());
                assert!(patch.violation_action.is_none());
                assert!(patch.require_tls_identity.is_none());
                assert!(patch.passthrough_hosts.is_empty());
                let wire = serde_json::to_value(patch).unwrap();
                for key in [
                    "substitution",
                    "violation_action",
                    "require_tls_identity",
                    "passthrough_hosts",
                ] {
                    assert!(wire.get(key).is_none());
                }
            }

            let warnings = py.import("warnings").unwrap();
            let kwargs = PyDict::new(py);
            kwargs.set_item("record", true).unwrap();
            let context = warnings
                .call_method("catch_warnings", (), Some(&kwargs))
                .unwrap();
            let recorded = context.call_method0("__enter__").unwrap();
            warnings.call_method1("simplefilter", ("always",)).unwrap();
            for expression in [
                "dict(passthrough=['legacy.example'])",
                "dict(allow_placeholder_for=['new.example'], passthrough=['legacy.example'])",
            ] {
                let patches = parse(expression).unwrap();
                assert_eq!(
                    patches[0].passthrough_hosts.last().unwrap(),
                    "legacy.example"
                );
                if expression.contains("allow_placeholder_for") {
                    assert_eq!(patches[0].passthrough_hosts[0], "new.example");
                }
            }
            assert_eq!(recorded.len().unwrap(), 2);
            let warning = recorded.get_item(0).unwrap();
            assert!(
                warning
                    .getattr("category")
                    .unwrap()
                    .is(py.get_type::<pyo3::exceptions::PyDeprecationWarning>())
            );
            assert!(
                warning
                    .getattr("message")
                    .unwrap()
                    .str()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("allow_placeholder_for")
            );
            assert!(
                parse("dict(passthrough=[])").unwrap()[0]
                    .passthrough_hosts
                    .is_empty()
            );
            assert_eq!(recorded.len().unwrap(), 2);
            context
                .call_method1("__exit__", (py.None(), py.None(), py.None()))
                .unwrap();

            for expression in [
                "dict(substitution={})",
                "dict(substitution=None)",
                "dict(substitution=SecretSubstitution(headers='private-material'))",
                "dict(substitution=SecretSubstitution(query=1))",
                "dict(substitution=SecretSubstitution(body=None))",
                "dict(require_tls_identity=1)",
                "dict(require_tls_identity='private-material')",
                "dict(require_tls_identity=None)",
                "dict(violation_action='private-material')",
                "dict(violation_action=None)",
                "dict(allow_placeholder_for='private-material')",
                "dict(allow_placeholder_for=[1])",
                "dict(passthrough=[None])",
                "dict(unknown='private-material')",
                "dict(env='HOST_KEY', value='private-material')",
            ] {
                let error = match parse(expression) {
                    Ok(_) => panic!("malformed spec accepted: {expression}"),
                    Err(error) => error,
                };
                assert!(!error.to_string().contains("private-material"));
            }
            for (name, previous) in [
                ("microsandbox", previous_package),
                ("microsandbox.types", previous_types),
            ] {
                if let Some(previous) = previous {
                    modules.set_item(name, previous).unwrap();
                } else {
                    modules.del_item(name).unwrap();
                }
            }
        });
    }

    /// Repeated removals reach the Rust patch as given, so the Rust planner
    /// refuses them; configured secrets are keyed by name, one spec each.
    #[test]
    fn python_secret_names_reach_rust_patch_without_dedup() {
        Python::initialize();
        Python::attach(|py| {
            let secrets = HashMap::from([
                ("API_KEY".to_string(), HashMap::new()),
                ("DB_PASS".to_string(), HashMap::new()),
            ]);
            let secrets = build_secret_patches(py, Some(secrets)).unwrap();
            let names: Vec<_> = secrets.iter().map(|patch| patch.name.as_str()).collect();
            assert_eq!(names, ["API_KEY", "DB_PASS"]);

            let patch = build_modify_patch(
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                secrets,
                Some(vec!["OLD".to_string(), "OLD".to_string()]),
                Vec::new(),
                None,
            );
            assert_eq!(patch.secrets_remove, ["OLD", "OLD"]);
        });
    }

    #[test]
    fn secret_source_exclusivity_rejects_combinations() {
        for (env, value, store) in [
            (true, true, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let err = validate_secret_source_exclusivity("STRIPE_KEY", env, value, store)
                .expect_err("combination must be rejected");
            assert!(err.contains("\"STRIPE_KEY\""), "error must name the secret");
            assert!(err.contains("mutually exclusive"));
            assert!(!err.contains("sk_test_123"), "error message leaks value");
        }
    }

    #[test]
    fn secret_source_exclusivity_allows_single_or_none() {
        for (env, value, store) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            validate_secret_source_exclusivity("API_KEY", env, value, store)
                .expect("single source must be accepted");
        }
    }
}
