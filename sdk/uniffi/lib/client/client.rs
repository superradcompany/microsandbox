//! [`NativeBridgeClient`] struct definition and thin UniFFI-exported entry points.

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use microsandbox::{BridgeContext, Context, Sandbox};
use tokio::runtime::Runtime;

use crate::error::NativeBridgeError;
use crate::transport::{ForeignBridgeAdapter, NativeBridgeTransport};
use crate::validation::build_portable_runtime;

use super::context::{build_cloud_context, build_local_context, build_native_runtime};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Rust-backed [`Context`] client exported to Swift, Kotlin, and Dart.
///
/// Backed by [`BridgeContext`] on mobile Wasm/WebView targets, [`LocalContext`](microsandbox::LocalContext)
/// on desktop targets (`--features local`), or [`RemoteContext`](microsandbox::RemoteContext)
/// for Managed Cloud (`--features cloud`).
#[derive(uniffi::Object)]
pub struct NativeBridgeClient {
    pub(super) runtime: Runtime,
    pub(super) context: Arc<dyn Context>,
    pub(super) sandboxes: Mutex<HashMap<String, Sandbox>>,
    pub(super) next_handle_id: AtomicU64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[uniffi::export]
impl NativeBridgeClient {
    /// Construct a new Rust [`BridgeContext`] client backed by a mobile host transport.
    #[uniffi::constructor]
    pub fn new(transport: Arc<dyn NativeBridgeTransport>) -> Result<Arc<Self>, NativeBridgeError> {
        Self::from_transport(transport, false)
    }

    /// Construct a desktop [`LocalContext`](microsandbox::LocalContext) client
    /// backed by `msb` (`vm` KVM/HVF/WHP by default, or `wasm`).
    #[uniffi::constructor]
    pub fn new_local(options_json: Option<String>) -> Result<Arc<Self>, NativeBridgeError> {
        let context = build_local_context(options_json.as_deref())?;
        let runtime = build_native_runtime()?;
        Ok(Self::from_context(runtime, context))
    }

    /// Construct a Managed Cloud [`RemoteContext`](microsandbox::RemoteContext) client.
    #[uniffi::constructor]
    pub fn new_cloud(options_json: Option<String>) -> Result<Arc<Self>, NativeBridgeError> {
        let context = build_cloud_context(options_json.as_deref())?;
        let runtime = build_native_runtime()?;
        Ok(Self::from_context(runtime, context))
    }

    /// Build, validate, and create a sandbox through `sdk/rust`.
    pub fn create_sandbox(&self, spec_json: String) -> Result<String, NativeBridgeError> {
        self.create_sandbox_inner(&spec_json)
    }

    /// Look up a sandbox by name via `sdk/rust`, returning a unique per-handle `sandboxId`,
    /// `name`, and `info` from that single backend observation.
    pub fn get_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        self.get_sandbox_inner(&name)
    }

    /// List sandboxes via `sdk/rust`, returning `{ "items": [SandboxInfo, ...], "nextCursor": ... }`.
    pub fn list_sandboxes(&self) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.list_sandboxes_inner())
    }

    /// Inspect a sandbox by name or handle token and return JSON `SandboxInfo`.
    pub fn sandbox_info(&self, name: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.sandbox_info_inner(&name))
    }

    /// Inspect a sandbox's persisted/active configuration and return portable JSON `SandboxConfig`.
    pub fn sandbox_config(&self, name: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.sandbox_config_inner(&name))
    }

    /// Start an existing stopped sandbox by name.
    pub fn start_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        self.start_sandbox_inner(&name)
    }

    /// Restart an existing sandbox using its retained identity when given a handle token.
    pub fn restart_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        self.restart_sandbox_inner(&name)
    }

    /// Release a retained per-handle sandbox token when discarded or deallocated by the host SDK.
    pub fn release_sandbox_handle(&self, handle_id: String) {
        self.release_sandbox_handle_inner(&handle_id);
    }

    /// Gracefully stop a sandbox by name.
    pub fn stop_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.stop_sandbox_inner(&name))
    }

    /// Force-kill a sandbox by name.
    pub fn kill_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.kill_sandbox_inner(&name))
    }

    /// Stop and remove a sandbox in one operation.
    pub fn destroy_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.destroy_sandbox_inner(&name))
    }

    /// Remove a sandbox by name.
    pub fn remove_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.remove_sandbox_inner(&name))
    }

    /// Execute a command inside a sandbox and return JSON `{ status, stdoutBase64, stderrBase64 }`.
    pub fn exec_sandbox(
        &self,
        name: String,
        cmd: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.exec_sandbox_inner(&name, Some(&cmd), options_json.as_deref()))
    }

    /// Execute the sandbox's default OCI entrypoint/CMD and return JSON output.
    pub fn exec_default_sandbox(
        &self,
        name: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.exec_sandbox_inner(&name, None, options_json.as_deref()))
    }

    /// Execute a shell script inside a sandbox and return JSON output.
    pub fn shell_sandbox(&self, name: String, script: String) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.shell_sandbox_inner(&name, &script))
    }

    /// Execute a command inside a sandbox over a native in-process SSH session.
    ///
    /// Pass `inactivity_timeout_secs: Some(0)` to disable the inactivity timeout.
    pub fn ssh_exec(
        &self,
        name: String,
        command: String,
        inactivity_timeout_secs: Option<u64>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.ssh_exec_inner(&name, &command, inactivity_timeout_secs))
    }

    /// Read a guest file and return `{ "dataBase64": "..." }`.
    pub fn fs_read(&self, name: String, path: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.fs_read_inner(&name, &path))
    }

    /// Write base64-encoded bytes to a guest file.
    pub fn fs_write(
        &self,
        name: String,
        path: String,
        data_base64: String,
    ) -> Result<(), NativeBridgeError> {
        self.runtime
            .block_on(self.fs_write_inner(&name, &path, &data_base64))
    }

    /// List a guest directory and return a JSON array of entries.
    pub fn fs_list(&self, name: String, path: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.fs_list_inner(&name, &path))
    }

    /// Create a guest directory.
    pub fn fs_mkdir(&self, name: String, path: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.fs_mkdir_inner(&name, &path))
    }

    /// Remove a guest file.
    pub fn fs_remove(&self, name: String, path: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.fs_remove_inner(&name, &path))
    }

    /// Remove a guest directory.
    pub fn fs_remove_dir(&self, name: String, path: String) -> Result<(), NativeBridgeError> {
        self.runtime
            .block_on(self.fs_remove_dir_inner(&name, &path))
    }

    /// Copy a file within the guest.
    pub fn fs_copy(&self, name: String, from: String, to: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.fs_copy_inner(&name, &from, &to))
    }

    /// Rename a file or directory within the guest.
    pub fn fs_rename(
        &self,
        name: String,
        from: String,
        to: String,
    ) -> Result<(), NativeBridgeError> {
        self.runtime
            .block_on(self.fs_rename_inner(&name, &from, &to))
    }

    /// Stat a guest path and return JSON metadata.
    pub fn fs_stat(&self, name: String, path: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.fs_stat_inner(&name, &path))
    }

    /// Check whether a guest path exists.
    pub fn fs_exists(&self, name: String, path: String) -> Result<bool, NativeBridgeError> {
        self.runtime.block_on(self.fs_exists_inner(&name, &path))
    }

    /// Copy a host file into the guest.
    pub fn fs_copy_from_host(
        &self,
        name: String,
        host_path: String,
        guest_path: String,
    ) -> Result<(), NativeBridgeError> {
        self.runtime
            .block_on(self.fs_copy_from_host_inner(&name, &host_path, &guest_path))
    }

    /// Copy a guest file to the host.
    pub fn fs_copy_to_host(
        &self,
        name: String,
        guest_path: String,
        host_path: String,
    ) -> Result<(), NativeBridgeError> {
        self.runtime
            .block_on(self.fs_copy_to_host_inner(&name, &guest_path, &host_path))
    }

    /// Return the live sandbox status string (e.g. `"running"`, `"stopped"`).
    pub fn sandbox_status(&self, name: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.sandbox_status_inner(&name))
    }

    /// Ping a running sandbox and return JSON `{ latencyMs }`.
    pub fn sandbox_ping(&self, name: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.sandbox_ping_inner(&name))
    }

    /// Reset a running sandbox's idle timer.
    pub fn sandbox_touch(&self, name: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.sandbox_touch_inner(&name))
    }

    /// Fetch live sandbox metrics via `sdk/rust`.
    pub fn sandbox_metrics(&self, name: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.sandbox_metrics_inner(&name))
    }

    /// Fetch sandbox log entries via `sdk/rust`.
    pub fn sandbox_logs(
        &self,
        name: String,
        tail: Option<u32>,
        since_ms: Option<i64>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.sandbox_logs_inner(&name, tail, since_ms))
    }

    /// Validate and create a named volume via `sdk/rust`.
    pub fn create_volume(&self, spec_json: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.create_volume_inner(&spec_json))
    }

    /// Look up a named volume via `sdk/rust`.
    pub fn get_volume(&self, name: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.get_volume_inner(&name))
    }

    /// List named volumes via `sdk/rust`.
    pub fn list_volumes(&self) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.list_volumes_inner())
    }

    /// Remove a named volume via `sdk/rust`.
    pub fn remove_volume(&self, name: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.remove_volume_inner(&name))
    }

    /// Apply a live or next-start modification patch to a sandbox.
    pub fn sandbox_modify(
        &self,
        name: String,
        options_json: String,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.sandbox_modify_inner(&name, &options_json))
    }

    /// Capture a named snapshot for a sandbox and return JSON `SnapshotMetadata`.
    pub fn sandbox_snapshot(
        &self,
        name: String,
        group: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.sandbox_snapshot_inner(&name, &group, options_json.as_deref()))
    }

    /// Fork a sandbox into a new independent sibling sandbox.
    pub fn sandbox_fork(
        &self,
        name: String,
        new_name: String,
    ) -> Result<String, NativeBridgeError> {
        self.sandbox_fork_inner(&name, &new_name)
    }

    /// Capture a full snapshot and stop the sandbox (suspend).
    pub fn sandbox_suspend(
        &self,
        name: String,
        snapshot_id: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.sandbox_suspend_inner(&name, snapshot_id.as_deref())
    }

    /// List snapshot histories and return `{ "items": [SnapshotMetadata, ...] }`.
    pub fn list_snapshots(&self) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.list_snapshots_inner())
    }

    /// Look up a named snapshot history and return JSON `SnapshotMetadata`.
    pub fn get_snapshot(&self, name: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.get_snapshot_inner(&name))
    }

    /// Remove a named snapshot history.
    pub fn remove_snapshot(&self, name: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.remove_snapshot_inner(&name))
    }

    /// Remove a snapshot strictly by its backend ID (never falling back to name lookup on Cloud).
    pub fn remove_snapshot_by_id(&self, id: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.remove_snapshot_by_id_inner(&id))
    }

    /// Restore a sandbox from a snapshot name, ID, or path with optional JSON overrides.
    pub fn restore_snapshot(
        &self,
        snapshot: String,
        overrides_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.restore_snapshot_inner(&snapshot, overrides_json.as_deref())
    }

    /// Create a Cloud Service targeting `sandbox:port` and return JSON `ServiceInfo`.
    pub fn create_service(
        &self,
        slug: String,
        sandbox: String,
        port: u16,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.create_service_inner(&slug, &sandbox, port))
    }

    /// Look up a Cloud Service by slug and return JSON `ServiceInfo`.
    pub fn get_service(&self, slug: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.get_service_inner(&slug))
    }

    /// List one page of Cloud Services and return `{ "services": [...], "nextCursor": ... }`.
    pub fn list_services(&self, options_json: Option<String>) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.list_services_inner(options_json.as_deref()))
    }

    /// Update a Cloud Service's target to `sandbox:port` and return JSON `ServiceInfo`.
    pub fn update_service(
        &self,
        slug: String,
        sandbox: String,
        port: u16,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.update_service_inner(&slug, &sandbox, port))
    }

    /// Enable a disabled Cloud Service and return JSON `ServiceInfo`.
    pub fn enable_service(&self, slug: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.enable_service_inner(&slug))
    }

    /// Disable a Cloud Service while retaining its target and return JSON `ServiceInfo`.
    pub fn disable_service(&self, slug: String) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.disable_service_inner(&slug))
    }

    /// Remove a Cloud Service and release its slug.
    pub fn remove_service(&self, slug: String) -> Result<(), NativeBridgeError> {
        self.runtime.block_on(self.remove_service_inner(&slug))
    }

    /// Start a detached background job inside a sandbox and return JSON `JobInfo`.
    pub fn start_job(
        &self,
        sandbox_name: String,
        cmd: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.start_job_inner(&sandbox_name, &cmd, options_json.as_deref()))
    }

    /// List detached jobs inside a sandbox and return JSON `JobPage`.
    pub fn list_jobs(
        &self,
        sandbox_name: String,
        include_all: bool,
        limit: u32,
        cursor: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime.block_on(self.list_jobs_inner(
            &sandbox_name,
            include_all,
            limit,
            cursor.as_deref(),
        ))
    }

    /// Inspect a detached job and return JSON `JobInfo`.
    pub fn inspect_job(
        &self,
        sandbox_name: String,
        job_id: String,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.inspect_job_inner(&sandbox_name, &job_id))
    }

    /// Wait for a detached job to finish and return JSON `JobExit`.
    pub fn wait_job(
        &self,
        sandbox_name: String,
        job_id: String,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.wait_job_inner(&sandbox_name, &job_id))
    }

    /// Send a POSIX signal to a detached job.
    pub fn signal_job(
        &self,
        sandbox_name: String,
        job_id: String,
        signal: i32,
    ) -> Result<(), NativeBridgeError> {
        self.runtime
            .block_on(self.signal_job_inner(&sandbox_name, &job_id, signal))
    }

    /// Send SIGKILL to a detached job.
    pub fn kill_job(&self, sandbox_name: String, job_id: String) -> Result<(), NativeBridgeError> {
        self.runtime
            .block_on(self.kill_job_inner(&sandbox_name, &job_id))
    }

    /// Read retained logs for a detached job and return a JSON array of `JobLogEntry`.
    pub fn job_logs(
        &self,
        sandbox_name: String,
        job_id: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        self.runtime
            .block_on(self.job_logs_inner(&sandbox_name, &job_id, options_json.as_deref()))
    }
}

impl NativeBridgeClient {
    /// Construct a client that invokes `transport.call` inline on the caller's
    /// thread rather than on a Tokio worker thread (required by `dart:ffi`
    /// `NativeCallable.isolateLocal`).
    pub(crate) fn new_inline(
        transport: Arc<dyn NativeBridgeTransport>,
    ) -> Result<Arc<Self>, NativeBridgeError> {
        Self::from_transport(transport, true)
    }

    fn from_transport(
        transport: Arc<dyn NativeBridgeTransport>,
        inline: bool,
    ) -> Result<Arc<Self>, NativeBridgeError> {
        let runtime = build_portable_runtime()?;
        let adapter = Arc::new(ForeignBridgeAdapter {
            foreign: transport,
            inline,
        });
        Ok(Self::from_context(
            runtime,
            BridgeContext::new(adapter) as Arc<dyn Context>,
        ))
    }

    fn from_context(runtime: Runtime, context: Arc<dyn Context>) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            context,
            sandboxes: Mutex::new(HashMap::new()),
            next_handle_id: AtomicU64::new(0),
        })
    }
}
