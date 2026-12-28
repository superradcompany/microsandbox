use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use microsandbox::logs::{
    EventCursorParseError, EventStream, EventStreamOptions, EventStreamStart,
    NetworkEventDetails as RustNetworkEventDetails, SandboxEvent, SandboxEventData,
};
use napi::bindgen_prelude::*;
use napi_derive::napi;
use tokio::sync::{Mutex, watch};

use crate::jobs::{JsJob, job_error, json, list_options};

use crate::attach_options_builder::JsAttachOptionsBuilder;
use crate::error::to_napi_error;
use crate::exec::{ExecOutput, JsExecHandle};
use crate::exec_options_builder::JsExecOptionsBuilder;
use crate::fs::JsSandboxFsOps;
use crate::lifecycle::{
    SandboxDestroyOptions, SandboxRestartOptions, destroy_options, restart_options,
};
use crate::mount_builder::JsMountBuilder;
use crate::shared_handle::SharedHandle;
use crate::types::*;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A running sandbox instance.
///
/// Created via `Sandbox.create()` or `Sandbox.start()`. Holds a live connection
/// to the guest VM and can execute commands, access the filesystem, and query metrics.
#[napi]
pub struct Sandbox {
    inner: Arc<SharedHandle<microsandbox::sandbox::Sandbox>>,
    backend_kind: &'static str,
    id: String,
    stop_name: String,
}

/// One child result from a capture-once batch, in caller order.
#[napi(object, object_from_js = false)]
pub struct JsBranchOutcome {
    pub name: String,
    pub sandbox: Option<Sandbox>,
    pub error: Option<String>,
}

/// One page returned by `Sandbox.list` / `Sandbox.listWith`.
#[napi(object, object_from_js = false)]
pub struct JsSandboxPage {
    pub sandboxes: Vec<Sandbox>,
    pub next_cursor: Option<String>,
}

/// An unmapped external filesystem or a mismatch accepted during relaxed restore.
#[napi(object, object_from_js = false)]
pub struct ExternalMountWarning {
    pub guest_path: String,
    pub reason: String,
    pub stale_inodes: Vec<BigInt>,
}

/// A streaming subscription for sandbox metrics at a regular interval.
///
/// Supports both manual `recv()` calls and `for await...of` iteration:
/// ```js
/// const stream = await sb.metricsStream(1000);
/// for await (const m of stream) {
///   console.log(`CPU: ${m.cpuPercent.toFixed(1)}%`);
/// }
/// ```
#[napi(async_iterator, js_name = "MetricsStream")]
pub struct JsMetricsStream {
    rx: Arc<Mutex<tokio::sync::mpsc::Receiver<napi::Result<SandboxMetrics>>>>,
}

/// A streaming subscription for sandbox log entries.
///
/// Supports both manual `recv()` calls and `for await...of` iteration:
/// ```js
/// const stream = await sb.logStream({ follow: true });
/// for await (const entry of stream) {
///   process.stdout.write(entry.data);
/// }
/// ```
#[napi(async_iterator, js_name = "LogStream")]
pub struct JsLogStream {
    rx: Arc<Mutex<tokio::sync::mpsc::Receiver<napi::Result<LogEntry>>>>,
}

/// Recorded sandbox event with category-specific details.
#[napi(object, object_from_js = false, js_name = "SandboxEvent")]
pub struct JsSandboxEvent {
    pub version: u32,
    pub sandbox: String,
    pub run_id: Option<i32>,
    pub category: String,
    pub kind: String,
    #[napi(
        ts_type = "\"allowed\" | \"denied\" | \"substituted\" | \"blocked\" | \"blocked_and_logged\" | \"blocked_and_terminated\" | \"passthrough\""
    )]
    pub outcome: String,
    pub details: NetworkEventDetails,
    pub cursor: String,
    pub timestamp_ms: f64,
}

/// Details of a network policy decision.
#[napi(object, object_from_js = false, js_name = "NetworkEventDetails")]
pub struct NetworkEventDetails {
    pub destination: String,
    pub direction: String,
    pub protocol: String,
    pub reason: Option<String>,
    pub peer: Option<String>,
    pub guest_dst: Option<String>,
    pub secret_env_var: Option<String>,
    pub location: Option<String>,
    pub field: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub http2_stream_id: Option<u32>,
}

/// Stream of recorded sandbox events.
#[napi(js_name = "EventStream")]
pub struct JsEventStream {
    stream: Mutex<Option<EventStream>>,
    closed: watch::Sender<bool>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Sandbox {
    pub fn from_rust(inner: microsandbox::sandbox::Sandbox) -> Self {
        let backend_kind = inner.context_kind().as_str();
        let id = inner.id().to_string();
        let stop_name = inner.name().to_string();
        Sandbox {
            inner: Arc::new(SharedHandle::new(inner)),
            backend_kind,
            id,
            stop_name,
        }
    }
}

#[napi]
impl Sandbox {
    /// Create a new history from this exact sandbox incarnation.
    #[napi(
        ts_args_type = "name: string, options?: SnapshotCaptureOptions",
        ts_return_type = "Promise<SnapshotCreateResult>"
    )]
    pub fn snapshot<'env>(
        &self,
        env: &'env Env,
        name: String,
        options: Option<crate::snapshot_group::JsSnapshotCaptureOptions>,
    ) -> Result<PromiseRaw<'env, crate::snapshot_group::JsSnapshotCreateResult>> {
        let options = crate::snapshot_group::capture_options_for_backend(
            options.unwrap_or_default(),
            self.backend_kind == "local",
        );
        let inner = self.inner.clone();
        // Keep errors as promise rejections while taking caller-relative inputs synchronously.
        env.spawn_future(async move {
            let options = options?;
            let sandbox = inner.get().await.ok_or_else(consumed_error)?;
            Ok(crate::snapshot_group::JsSnapshotCreateResult::from_rust(
                sandbox
                    .snapshot_with(&name, |_| options)
                    .await
                    .map_err(to_napi_error)?,
            ))
        })
    }

    /// Capture this retained identity without resolving a replacement by name.
    #[napi]
    pub async fn checkpoint(&self, name: String) -> Result<crate::snapshot::JsSnapshot> {
        let sandbox = self.inner.get().await.ok_or_else(consumed_error)?;
        Ok(crate::snapshot::JsSnapshot::from_rust(
            sandbox.checkpoint(&name).await.map_err(to_napi_error)?,
        ))
    }

    /// Fetch storage usage through this resource's retained destination.
    #[napi]
    pub async fn storage_usage(&self) -> Result<crate::storage::StorageItemUsageJs> {
        let sandbox = self.inner.get().await.ok_or_else(consumed_error)?;
        Ok(crate::storage::item_to_js(
            sandbox.storage_usage().await.map_err(to_napi_error)?,
        ))
    }

    /// Return the retained destination without selecting a new one.
    #[napi]
    pub fn context(&self) -> Result<crate::context::JsContext> {
        Ok(crate::context::JsContext {
            inner: self
                .inner
                .get_now()
                .ok_or_else(consumed_error)?
                .context()
                .clone_shared(),
        })
    }

    /// Retrieve a retained managed job in this sandbox.
    #[napi]
    pub async fn get_job(&self, id: String) -> Result<JsJob> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        Ok(JsJob {
            inner: sb.get_job(id).await.map_err(job_error)?,
        })
    }

    /// List bounded managed-job metadata without creating processes.
    #[napi]
    pub async fn list_jobs(&self, all: bool, limit: u32, cursor: Option<String>) -> Result<String> {
        let options = list_options(all, limit, cursor)?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        json(sb.list_jobs_with(|_| options).await.map_err(job_error)?)
    }

    /// Launch with runtime-owned I/O, retaining pipe input by default.
    #[napi]
    pub async fn exec_detached(&self, cmd: String, args: Option<Vec<String>>) -> Result<JsJob> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        Ok(JsJob {
            inner: sb
                .exec_detached(cmd, args.unwrap_or_default())
                .await
                .map_err(job_error)?,
        })
    }

    #[napi(js_name = "execDetachedWithBuilder")]
    pub async unsafe fn exec_detached_with_builder(
        &self,
        cmd: String,
        builder: &mut JsExecOptionsBuilder,
    ) -> Result<JsJob> {
        let options = builder.take_inner_builder()?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        Ok(JsJob {
            inner: sb
                .exec_detached_with(cmd, |_| options)
                .await
                .map_err(job_error)?,
        })
    }

    //----------------------------------------------------------------------------------------------
    // Static Methods — Creation
    //----------------------------------------------------------------------------------------------

    /// Start an existing stopped sandbox (attached mode).
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[napi(factory)]
    pub async fn start(name: String) -> Result<Sandbox> {
        let inner = microsandbox::sandbox::Sandbox::start(&name)
            .await
            .map_err(to_napi_error)?;
        Ok(Sandbox::from_rust(inner))
    }

    /// Start an existing stopped sandbox (detached mode).
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[napi(factory)]
    pub async fn start_detached(name: String) -> Result<Sandbox> {
        let inner = microsandbox::sandbox::Sandbox::start_detached(&name)
            .await
            .map_err(to_napi_error)?;
        Ok(Sandbox::from_rust(inner))
    }

    //----------------------------------------------------------------------------------------------
    // Static Methods — Lookup
    //----------------------------------------------------------------------------------------------

    /// Look up an existing Sandbox without preparing its runtime.
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[napi]
    pub async fn get(name: String) -> Result<Sandbox> {
        let handle = microsandbox::sandbox::Sandbox::get(&name)
            .await
            .map_err(to_napi_error)?;
        Ok(Sandbox::from_rust(handle))
    }

    /// Get an existing sandbox, connecting or starting it without creating it.
    #[napi(ts_return_type = "Promise<Sandbox>")]
    pub fn get_running<'env>(env: &'env Env, name: String) -> Result<PromiseRaw<'env, Sandbox>> {
        // Select the destination before scheduling work on the native runtime.
        let context = microsandbox::context::configured_context();
        let sandboxes = microsandbox::Sandbox::ctx(context.as_ref());
        env.spawn_future(async move {
            let sandbox = sandboxes.get_running(&name).await.map_err(to_napi_error)?;
            Ok(Sandbox::from_rust(sandbox))
        })
    }

    /// Import or recover stopped storage without starting a VM.
    #[napi]
    pub async fn recover_storage(name: String, options_json: String) -> Result<String> {
        let options: microsandbox::sandbox::StorageRecoveryOptions =
            serde_json::from_str(&options_json)
                .map_err(|error| napi::Error::from_reason(error.to_string()))?;
        let result = microsandbox::Sandbox::recover_storage(&name, options)
            .await
            .map_err(to_napi_error)?;
        serde_json::to_string(&result).map_err(|error| napi::Error::from_reason(error.to_string()))
    }

    /// List the first page of sandboxes.
    #[napi]
    pub async fn list() -> Result<JsSandboxPage> {
        let page = microsandbox::sandbox::Sandbox::list()
            .await
            .map_err(to_napi_error)?;
        Ok(sandbox_page_to_js(page))
    }

    /// List a configured page of sandboxes.
    #[napi(js_name = "listWith")]
    pub async fn list_with(options: SandboxListOptions) -> Result<JsSandboxPage> {
        let page = microsandbox::sandbox::Sandbox::list_with(|list| {
            let mut list = list;
            if let Some(limit) = options.limit {
                list = list.limit(limit);
            }
            if let Some(cursor) = options.cursor {
                list = list.cursor(cursor);
            }
            if let Some(labels) = options.labels {
                list = list.labels(labels);
            }
            list
        })
        .await
        .map_err(to_napi_error)?;
        Ok(sandbox_page_to_js(page))
    }

    /// Remove a stopped sandbox from the database.
    ///
    /// Sandbox names are limited to 128 UTF-8 bytes.
    #[napi(js_name = "remove")]
    pub async fn remove_static(name: String) -> Result<()> {
        microsandbox::sandbox::Sandbox::remove(&name)
            .await
            .map_err(to_napi_error)
    }

    //----------------------------------------------------------------------------------------------
    // Properties
    //----------------------------------------------------------------------------------------------

    /// Context retained by this sandbox (`"local"` or `"cloud"`).
    #[napi(getter)]
    pub fn backend_kind(&self) -> &'static str {
        self.backend_kind
    }

    /// Captured sandbox name, available without I/O or a live runtime.
    #[napi(getter)]
    pub fn name(&self) -> String {
        // Do not acquire the native slot: identity survives busy/disposed state.
        self.stop_name.clone()
    }

    /// Stable backend-assigned identity for this persisted sandbox.
    #[napi(getter)]
    pub fn id(&self) -> String {
        self.id.clone()
    }

    /// Whether this handle owns the sandbox lifecycle (attached mode).
    #[napi(getter)]
    pub fn owns_lifecycle(&self) -> bool {
        self.inner
            .get_now()
            .is_some_and(|sandbox| sandbox.owns_lifecycle())
    }

    /// Prepare this receiver and retain a newly started local run.
    #[napi]
    pub async fn ensure_running(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.ensure_running().await.map_err(to_napi_error)
    }

    /// Fetch a single live observation without preparing or starting the resource.
    #[napi]
    pub async fn info_json(&self) -> Result<String> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        serde_json::to_string(&sb.info().await.map_err(to_napi_error)?)
            .map_err(|error| napi::Error::from_reason(error.to_string()))
    }

    /// Fetch the latest persisted configuration as a JSON string.
    /// The TS layer parses + camelCase-remaps this into a plain object.
    #[napi(js_name = "configJson")]
    pub async fn config_json(&self) -> Result<String> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        serde_json::to_string(&sb.config().await.map_err(to_napi_error)?)
            .map_err(|e| napi::Error::from_reason(format!("failed to serialize config: {e}")))
    }

    //----------------------------------------------------------------------------------------------
    // Execution
    //----------------------------------------------------------------------------------------------

    /// Execute the sandbox's effective OCI entrypoint and CMD.
    #[napi]
    pub async fn exec_default(&self) -> Result<ExecOutput> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let output = sb.exec_default().await.map_err(to_napi_error)?;
        Ok(ExecOutput::from_rust(output))
    }

    /// Execute the sandbox's effective OCI entrypoint and CMD using a populated options builder.
    #[napi(js_name = "execDefaultWithBuilder")]
    pub async unsafe fn exec_default_with_builder(
        &self,
        builder: &mut JsExecOptionsBuilder,
    ) -> Result<ExecOutput> {
        let opts_builder = builder.take_inner_builder()?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let output = sb
            .exec_default_with(|_default| opts_builder)
            .await
            .map_err(to_napi_error)?;
        Ok(ExecOutput::from_rust(output))
    }

    /// Execute the sandbox's effective OCI entrypoint and CMD with streaming I/O.
    #[napi]
    pub async fn exec_default_stream(&self) -> Result<JsExecHandle> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let handle = sb.exec_default_stream().await.map_err(to_napi_error)?;
        Ok(JsExecHandle::from_rust(handle))
    }

    /// Stream the sandbox's effective OCI entrypoint and CMD using a populated options builder.
    #[napi(js_name = "execDefaultStreamWithBuilder")]
    pub async unsafe fn exec_default_stream_with_builder(
        &self,
        builder: &mut JsExecOptionsBuilder,
    ) -> Result<JsExecHandle> {
        let opts_builder = builder.take_inner_builder()?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let handle = sb
            .exec_default_stream_with(|_default| opts_builder)
            .await
            .map_err(to_napi_error)?;
        Ok(JsExecHandle::from_rust(handle))
    }

    /// Execute a command and wait for completion.
    #[napi]
    pub async fn exec(&self, cmd: String, args: Option<Vec<String>>) -> Result<ExecOutput> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let args_owned = args.unwrap_or_default();
        let output = sb.exec(&cmd, args_owned).await.map_err(to_napi_error)?;
        Ok(ExecOutput::from_rust(output))
    }

    /// Execute a command using a populated `ExecOptionsBuilder`. The TS
    /// layer wraps this in a closure-callback API (`execWith(cmd, b => …)`).
    #[napi(js_name = "execWithBuilder")]
    pub async unsafe fn exec_with_builder(
        &self,
        cmd: String,
        builder: &mut JsExecOptionsBuilder,
    ) -> Result<ExecOutput> {
        let opts_builder = builder.take_inner_builder()?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let output = sb
            .exec_with(&cmd, |_default| opts_builder)
            .await
            .map_err(to_napi_error)?;
        Ok(ExecOutput::from_rust(output))
    }

    /// Execute a command with streaming I/O.
    #[napi]
    pub async fn exec_stream(
        &self,
        cmd: String,
        args: Option<Vec<String>>,
    ) -> Result<JsExecHandle> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let args_owned = args.unwrap_or_default();
        let handle = sb
            .exec_stream(&cmd, args_owned)
            .await
            .map_err(to_napi_error)?;
        Ok(JsExecHandle::from_rust(handle))
    }

    /// Execute a command with streaming I/O using a populated
    /// `ExecOptionsBuilder`. The TS layer wraps this in a closure-callback
    /// API (`execStreamWith(cmd, b => …)`). Set `b.stdinPipe()` on the
    /// builder for bidirectional streams.
    #[napi(js_name = "execStreamWithBuilder")]
    pub async unsafe fn exec_stream_with_builder(
        &self,
        cmd: String,
        builder: &mut JsExecOptionsBuilder,
    ) -> Result<JsExecHandle> {
        let opts_builder = builder.take_inner_builder()?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let handle = sb
            .exec_stream_with(&cmd, |_default| opts_builder)
            .await
            .map_err(to_napi_error)?;
        Ok(JsExecHandle::from_rust(handle))
    }

    /// Execute a shell command using the sandbox's configured shell.
    #[napi]
    pub async fn shell(&self, script: String) -> Result<ExecOutput> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let output = sb.shell(&script).await.map_err(to_napi_error)?;
        Ok(ExecOutput::from_rust(output))
    }

    /// Execute a shell command with streaming I/O.
    #[napi]
    pub async fn shell_stream(&self, script: String) -> Result<JsExecHandle> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let handle = sb.shell_stream(&script).await.map_err(to_napi_error)?;
        Ok(JsExecHandle::from_rust(handle))
    }

    //----------------------------------------------------------------------------------------------
    // Filesystem
    //----------------------------------------------------------------------------------------------

    /// Get a filesystem handle for operations on the running sandbox.
    #[napi]
    pub fn fs(&self) -> Result<JsSandboxFsOps> {
        let sandbox = self.inner.get_now().ok_or_else(consumed_error)?;
        Ok(JsSandboxFsOps::new(sandbox.fs()))
    }

    //----------------------------------------------------------------------------------------------
    // SSH
    //----------------------------------------------------------------------------------------------

    /// Return an idle SSH facade without retaining a local shutdown owner.
    #[napi]
    pub fn ssh(&self) -> Result<crate::ssh::JsSandboxSshOps> {
        let sandbox = self.inner.get_now().ok_or_else(consumed_error)?;
        Ok(crate::ssh::JsSandboxSshOps::new(sandbox.ssh()))
    }

    //----------------------------------------------------------------------------------------------
    // Metrics
    //----------------------------------------------------------------------------------------------

    /// Get point-in-time resource metrics.
    #[napi]
    pub async fn metrics(&self) -> Result<SandboxMetrics> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let m = sb.metrics().await.map_err(to_napi_error)?;
        Ok(metrics_to_js(&m))
    }

    //----------------------------------------------------------------------------------------------
    // Health
    //----------------------------------------------------------------------------------------------

    /// Check whether agentd is reachable without refreshing idle activity.
    #[napi]
    pub async fn ping(&self) -> Result<SandboxPingResult> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let result = sb.ping().await.map_err(to_napi_error)?;
        Ok(sandbox_ping_result_to_js(result))
    }

    /// Explicitly refresh this sandbox's idle activity timer.
    #[napi]
    pub async fn touch(&self) -> Result<SandboxTouchResult> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let result = sb.touch().await.map_err(to_napi_error)?;
        Ok(sandbox_touch_result_to_js(result))
    }

    /// Plan or apply a sandbox modification. Returns the plan as a JSON
    /// string; the TS wrapper parses it into a `SandboxModificationPlan`.
    #[napi(ts_return_type = "Promise<string>")]
    pub fn modify<'env>(
        &self,
        env: &'env Env,
        mut options: Option<SandboxModifyOptions>,
    ) -> Result<PromiseRaw<'env, String>> {
        // Capture local mount paths before the async operation starts.
        capture_modify_host_paths(&mut options, self.backend_kind == "local")?;
        let inner = self.inner.clone();

        env.spawn_future(async move {
            let builder = {
                let sb = inner.get().await.ok_or_else(consumed_error)?;
                configure_modify(sb.modify(), options.as_ref())?
            };
            run_modify(builder, modify_dry_run(options.as_ref())).await
        })
    }

    /// Apply once and retain exact operation identities; older runtimes return no tracking.
    #[napi(ts_return_type = "Promise<string>")]
    pub fn modify_with_resize_tracking<'env>(
        &self,
        env: &'env Env,
        mut options: Option<SandboxModifyOptions>,
    ) -> Result<PromiseRaw<'env, String>> {
        capture_modify_host_paths(&mut options, self.backend_kind == "local")?;
        let inner = self.inner.clone();

        env.spawn_future(async move {
            let builder = {
                let sb = inner.get().await.ok_or_else(consumed_error)?;
                configure_modify(sb.modify(), options.as_ref())?
            };
            crate::resize::run_modify_tracked(builder, modify_dry_run(options.as_ref())).await
        })
    }

    /// Read current operation identities without changing targets.
    #[napi]
    pub async fn resize_operations(&self) -> Result<String> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        crate::resize::operations_json(sb.resize_operations().await)
    }

    /// Wait on supplied operation identities without following later requests.
    #[napi]
    pub async fn wait_for_resize_operations(
        &self,
        operations_json: String,
        timeout_ms: Option<f64>,
    ) -> Result<String> {
        let operations = crate::resize::parse_operations(&operations_json)?;
        let timeout = resize_wait_timeout(timeout_ms)?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        resize_status_json(sb.wait_for_resize_operations(&operations, timeout).await)
    }

    /// Read the current live resize status as a JSON array.
    #[napi]
    pub async fn resize_status(&self) -> Result<String> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        resize_status_json(sb.resize_status().await)
    }

    /// Wait for live resizes to settle. Omitted waits without a deadline; `0` checks once.
    #[napi]
    pub async fn wait_until_resized(&self, timeout_ms: Option<f64>) -> Result<String> {
        let timeout = resize_wait_timeout(timeout_ms)?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        resize_status_json(match timeout {
            Some(timeout) => sb.wait_until_resized_with_timeout(timeout).await,
            None => sb.wait_until_resized().await,
        })
    }

    /// Compact root and owned-data disk prefixes; the limit includes the base, not the writable head.
    #[napi]
    pub async fn compact(
        &self,
        layers: Option<f64>,
        dry_run: Option<bool>,
        disk: Option<String>,
        root_disk_only: Option<bool>,
    ) -> Result<String> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let builder = sb.compact();
        run_compact(
            builder,
            layers,
            dry_run.unwrap_or(false),
            disk,
            root_disk_only.unwrap_or(false),
        )
        .await
    }

    /// Stream metrics snapshots at the requested interval (in milliseconds).
    #[napi]
    pub async fn metrics_stream(&self, interval_ms: f64) -> Result<JsMetricsStream> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let interval = Duration::from_millis(interval_ms as u64);
        let mut stream = Box::pin(sb.metrics_stream(interval));

        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            while let Some(result) = stream.next().await {
                let item = result.map(|m| metrics_to_js(&m)).map_err(to_napi_error);
                if tx.send(item).await.is_err() {
                    break;
                }
            }
        });

        Ok(JsMetricsStream {
            rx: Arc::new(Mutex::new(rx)),
        })
    }

    //----------------------------------------------------------------------------------------------
    // Attach
    //----------------------------------------------------------------------------------------------

    /// Attach to the sandbox's effective OCI entrypoint and CMD.
    #[napi]
    pub async fn attach_default(&self) -> Result<i32> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.attach_default().await.map_err(to_napi_error)
    }

    /// Attach to the sandbox's effective OCI entrypoint and CMD using a populated options builder.
    #[napi(js_name = "attachDefaultWithBuilder")]
    pub async unsafe fn attach_default_with_builder(
        &self,
        builder: &mut JsAttachOptionsBuilder,
    ) -> Result<i32> {
        let opts_builder = builder.take_inner_builder()?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.attach_default_with(|_default| opts_builder)
            .await
            .map_err(to_napi_error)
    }

    /// Attach to an interactive PTY session inside the sandbox.
    ///
    /// Bridges the host terminal to the guest process. Returns the exit code.
    #[napi]
    pub async fn attach(&self, cmd: String, args: Option<Vec<String>>) -> Result<i32> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let args_owned = args.unwrap_or_default();
        sb.attach(&cmd, args_owned).await.map_err(to_napi_error)
    }

    /// Attach using a populated `AttachOptionsBuilder`. The TS layer
    /// wraps this in a closure-callback API (`attachWith(cmd, b => …)`).
    #[napi(js_name = "attachWithBuilder")]
    pub async unsafe fn attach_with_builder(
        &self,
        cmd: String,
        builder: &mut JsAttachOptionsBuilder,
    ) -> Result<i32> {
        let opts_builder = builder.take_inner_builder()?;
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.attach_with(&cmd, |_default| opts_builder)
            .await
            .map_err(to_napi_error)
    }

    /// Attach to the sandbox's default shell.
    #[napi]
    pub async fn attach_shell(&self) -> Result<i32> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.attach_shell().await.map_err(to_napi_error)
    }

    //----------------------------------------------------------------------------------------------
    // Lifecycle
    //----------------------------------------------------------------------------------------------

    /// Stop the sandbox gracefully and wait for it to exit.
    #[napi]
    pub async fn stop(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.stop().await.map_err(to_napi_error)
    }

    /// Warnings for unmapped external filesystems and accepted restore mismatches.
    #[napi]
    pub async fn restore_warnings(&self) -> Result<Vec<ExternalMountWarning>> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        Ok(sb
            .restore_warnings()
            .await
            .map_err(to_napi_error)?
            .into_iter()
            .map(|warning| ExternalMountWarning {
                guest_path: warning.guest_path,
                reason: warning.reason,
                stale_inodes: warning.stale_inodes.into_iter().map(BigInt::from).collect(),
            })
            .collect())
    }

    /// @deprecated Use fork for live execution duplication.
    #[napi(ts_return_type = "Promise<Sandbox>")]
    pub fn branch<'env>(
        &self,
        env: &'env Env,
        name: String,
        record_integrity: Option<bool>,
        guest_flush: Option<String>,
        volumes: Option<Vec<&mut JsMountBuilder>>,
    ) -> Result<PromiseRaw<'env, Sandbox>> {
        self.fork(env, name, record_integrity, guest_flush, volumes)
    }

    /// @deprecated Use forkMany for live execution duplication.
    #[napi(ts_return_type = "Promise<Array<JsBranchOutcome>>")]
    pub fn branch_many<'env>(
        &self,
        env: &'env Env,
        names: Vec<String>,
        record_integrity: Option<bool>,
        guest_flush: Option<String>,
        volumes: Option<Vec<&mut JsMountBuilder>>,
    ) -> Result<PromiseRaw<'env, Vec<JsBranchOutcome>>> {
        self.fork_many(env, names, record_integrity, guest_flush, volumes)
    }

    /// Create an independent local CoW child without a durable full snapshot.
    #[napi(ts_return_type = "Promise<Sandbox>")]
    pub fn fork<'env>(
        &self,
        env: &'env Env,
        name: String,
        record_integrity: Option<bool>,
        guest_flush: Option<String>,
        volumes: Option<Vec<&mut JsMountBuilder>>,
    ) -> Result<PromiseRaw<'env, Sandbox>> {
        // Capture mounts and local paths before the async operation starts.
        let volumes = JsMountBuilder::take_fork_volumes(
            volumes.unwrap_or_default(),
            self.backend_kind == "local",
        );
        let inner = self.inner.clone();

        env.spawn_future(async move {
            let volumes = volumes?;
            let sb = inner.get().await.ok_or_else(consumed_error)?;
            let mut builder = sb.fork(name);
            builder =
                builder.guest_flush(crate::snapshot_builder::guest_flush_policy(guest_flush)?);
            if record_integrity.unwrap_or(false) {
                builder = builder.record_integrity();
            }
            for (guest, mount) in volumes {
                builder = builder.volume(guest, |_| mount);
            }
            Ok(Sandbox::from_rust(
                builder.fork().await.map_err(to_napi_error)?,
            ))
        })
    }

    /// Capture once and return individual child startup outcomes.
    #[napi(ts_return_type = "Promise<Array<JsBranchOutcome>>")]
    pub fn fork_many<'env>(
        &self,
        env: &'env Env,
        names: Vec<String>,
        record_integrity: Option<bool>,
        guest_flush: Option<String>,
        volumes: Option<Vec<&mut JsMountBuilder>>,
    ) -> Result<PromiseRaw<'env, Vec<JsBranchOutcome>>> {
        // Capture mounts and local paths before the async operation starts.
        let volumes = JsMountBuilder::take_fork_volumes(
            volumes.unwrap_or_default(),
            self.backend_kind == "local",
        );
        let inner = self.inner.clone();

        env.spawn_future(async move {
            let volumes = volumes?;
            let sb = inner.get().await.ok_or_else(consumed_error)?;
            let mut builder = sb.fork_many(names);
            builder =
                builder.guest_flush(crate::snapshot_builder::guest_flush_policy(guest_flush)?);
            if record_integrity.unwrap_or(false) {
                builder = builder.record_integrity();
            }
            for (guest, mount) in volumes {
                builder = builder.volume(guest, |_| mount);
            }
            Ok(branch_outcomes(
                builder.fork().await.map_err(to_napi_error)?,
            ))
        })
    }

    /// Explicit resident pause through host control.
    #[napi]
    pub async fn pause(&self, guest_flush: Option<String>) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        if guest_flush.is_some() {
            return sb
                .pause_with_guest_flush(crate::snapshot_builder::guest_flush_policy(guest_flush)?)
                .await
                .map_err(to_napi_error);
        }
        sb.pause().await.map_err(to_napi_error)
    }

    /// Explicit resident resume through host control.
    #[napi]
    pub async fn resume(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.resume().await.map_err(to_napi_error)
    }

    /// Stop and wait for exit, returning the exit status.
    #[napi]
    pub async fn stop_and_wait(&self) -> Result<ExitStatus> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let status = sb.stop_and_wait().await.map_err(to_napi_error)?;
        Ok(exit_status_to_js(status))
    }

    /// Request graceful shutdown without waiting for observed exit.
    #[napi]
    pub async fn request_stop(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.request_stop().await.map_err(to_napi_error)
    }

    /// One graceful-completion budget; expiry rejects without killing, including zero.
    #[napi]
    pub async fn stop_with_timeout(&self, timeout_ms: u32) -> Result<()> {
        let timeout = Duration::from_millis(timeout_ms.into());
        let expired = || {
            to_napi_error(microsandbox::MicrosandboxError::StopTimeout {
                name: self.stop_name.clone(),
                identity: self.id.clone(),
                timeout,
            })
        };
        // Include admission in the same budget and reject zero before polling any work.
        if timeout.is_zero() {
            return Err(expired());
        }
        tokio::time::timeout(timeout, async {
            let sb = self.inner.get().await.ok_or_else(consumed_error)?;
            sb.stop().await.map_err(to_napi_error)
        })
        .await
        .map_err(|_| expired())?
    }

    /// Kill the sandbox immediately and wait for observed exit.
    #[napi]
    pub async fn kill(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.kill().await.map_err(to_napi_error)
    }

    /// Request force termination without waiting for observed exit.
    #[napi]
    pub async fn request_kill(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.request_kill().await.map_err(to_napi_error)
    }

    /// Force-kill the sandbox with an explicit observation timeout.
    #[napi]
    pub async fn kill_with_timeout(&self, timeout_ms: u32) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let timeout = Duration::from_millis(timeout_ms.into());
        sb.kill_with_timeout(timeout).await.map_err(to_napi_error)
    }

    /// Graceful drain (SIGUSR1 — for load balancing).
    #[napi]
    pub async fn drain(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.drain().await.map_err(to_napi_error)
    }

    /// Request graceful drain without waiting for observed exit.
    #[napi]
    pub async fn request_drain(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.request_drain().await.map_err(to_napi_error)
    }

    /// Wait until this exact sandbox reaches the requested status.
    #[napi(js_name = "waitForStatus")]
    pub async fn wait_for_status(&self, status: String) -> Result<()> {
        let sandbox = self.inner.get().await.ok_or_else(consumed_error)?;
        let status = match status.as_str() {
            "created" => microsandbox::sandbox::SandboxStatus::Created,
            "starting" => microsandbox::sandbox::SandboxStatus::Starting,
            "running" => microsandbox::sandbox::SandboxStatus::Running,
            "draining" => microsandbox::sandbox::SandboxStatus::Draining,
            "paused" => microsandbox::sandbox::SandboxStatus::Paused,
            "stopped" => microsandbox::sandbox::SandboxStatus::Stopped,
            "crashed" => microsandbox::sandbox::SandboxStatus::Crashed,
            other => {
                return Err(napi::Error::from_reason(format!(
                    "invalid sandbox status {other:?}"
                )));
            }
        };
        sandbox.wait_for_status(status).await.map_err(to_napi_error)
    }

    /// Stop and start this exact sandbox.
    #[napi]
    pub async fn restart(&self, options: Option<SandboxRestartOptions>) -> Result<Sandbox> {
        let sandbox = self.inner.get().await.ok_or_else(consumed_error)?;
        let restarted = sandbox
            .restart_with(restart_options(options))
            .await
            .map_err(to_napi_error)?;
        Ok(Sandbox::from_rust(restarted))
    }

    /// Stop and remove this exact sandbox.
    #[napi]
    pub async fn destroy(&self, options: Option<SandboxDestroyOptions>) -> Result<()> {
        let sandbox = self.inner.get().await.ok_or_else(consumed_error)?;
        sandbox
            .destroy_with(destroy_options(options))
            .await
            .map_err(to_napi_error)
    }

    /// Wait until the sandbox is observed in a terminal non-running state.
    #[napi]
    pub async fn wait_until_stopped(&self) -> Result<SandboxStopResult> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let result = sb.wait_until_stopped().await.map_err(to_napi_error)?;
        Ok(sandbox_stop_result_to_js(result))
    }

    /// Wait for the sandbox process to exit.
    #[napi(js_name = "wait")]
    pub async fn wait_for_exit(&self) -> Result<ExitStatus> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let status = sb.wait().await.map_err(to_napi_error)?;
        Ok(exit_status_to_js(status))
    }

    /// Disarm shared automatic cleanup, keeping this sandbox usable.
    #[napi]
    pub async fn detach(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.detach().await.map_err(to_napi_error)
    }

    /// Native implementation of ownership-aware language scope cleanup.
    #[napi]
    pub async fn shutdown_owned(&self) -> Result<()> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        sb.shutdown_owned().await.map_err(to_napi_error)
    }

    /// Remove the persisted database record after stopping.
    /// Consumes this wrapper even on failure. Already admitted operations may finish or
    /// fail at the runtime boundary; removal does not wait for guest operations to drain.
    #[napi]
    pub async fn remove_persisted(&self) -> Result<()> {
        let sb = self.inner.take().await.ok_or_else(consumed_error)?;
        sb.remove_persisted().await.map_err(to_napi_error)
    }

    /// Read captured output from `exec.log` for this sandbox.
    ///
    /// Reads the on-disk JSON Lines file the runtime writes via the
    /// relay tap. Works on running and stopped sandboxes alike — no
    /// protocol traffic.
    #[napi]
    pub async fn logs(&self, opts: Option<LogOptions>) -> Result<Vec<LogEntry>> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let rust_opts = log_options_from_js(opts).map_err(napi::Error::from_reason)?;
        let entries = sb.logs(&rust_opts).await.map_err(to_napi_error)?;
        Ok(entries.into_iter().map(log_entry_to_js).collect())
    }

    /// Stream captured output as it appears, with optional follow.
    ///
    /// Returns an async iterable of `LogEntry`. Each entry carries
    /// an opaque `cursor` token suitable for passing back via
    /// `fromCursor` on a later call to resume exactly after that
    /// entry.
    #[napi]
    pub async fn log_stream(&self, opts: Option<LogStreamOptions>) -> Result<JsLogStream> {
        let sb = self.inner.get().await.ok_or_else(consumed_error)?;
        let rust_opts = log_stream_options_from_js(opts).map_err(napi::Error::from_reason)?;
        let stream = sb.log_stream(&rust_opts).await.map_err(to_napi_error)?;
        spawn_log_stream_from_stream(stream).await
    }

    /// Stream structured policy events recorded by a local sandbox.
    #[napi]
    pub async fn event_stream(
        &self,
        opts: Option<LogStreamOptions>,
        categories: Option<Vec<String>>,
    ) -> Result<JsEventStream> {
        let sandbox = self.inner.get().await.ok_or_else(consumed_error)?;
        let (start, until, follow) = match opts {
            Some(opts) => {
                if opts.since_ms.is_some() && opts.from_cursor.is_some() {
                    return Err(napi::Error::from_reason(
                        "sinceMs and fromCursor are mutually exclusive",
                    ));
                }
                let start = if let Some(ms) = opts.since_ms {
                    EventStreamStart::Since(ms_to_datetime(ms).ok_or_else(|| {
                        napi::Error::from_reason(format!("invalid sinceMs value {ms}"))
                    })?)
                } else if let Some(cursor) = opts.from_cursor {
                    EventStreamStart::From(cursor.parse().map_err(
                        |error: EventCursorParseError| {
                            napi::Error::from_reason(format!("invalid fromCursor: {error}"))
                        },
                    )?)
                } else {
                    EventStreamStart::Beginning
                };
                log_stream_sources(opts.sources).map_err(napi::Error::from_reason)?;
                (
                    start,
                    opts.until_ms
                        .map(|ms| {
                            ms_to_datetime(ms).ok_or_else(|| {
                                napi::Error::from_reason(format!("invalid untilMs value {ms}"))
                            })
                        })
                        .transpose()?,
                    opts.follow.unwrap_or(false),
                )
            }
            None => (EventStreamStart::Beginning, None, false),
        };
        let categories = categories
            .unwrap_or_default()
            .iter()
            .map(|category| category.parse())
            .collect::<microsandbox::MicrosandboxResult<Vec<_>>>()
            .map_err(to_napi_error)?;
        let opts = EventStreamOptions::new(start, until, follow).categories(categories);
        let stream = sandbox.event_stream(&opts).await.map_err(to_napi_error)?;
        Ok(JsEventStream {
            stream: Mutex::new(Some(stream)),
            closed: watch::Sender::new(false),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl TryFrom<SandboxEvent> for JsSandboxEvent {
    type Error = napi::Error;

    fn try_from(event: SandboxEvent) -> Result<Self> {
        let category = event.category().as_str().to_owned();
        let kind = event.kind().to_owned();
        let outcome = event.outcome().to_owned();

        let SandboxEventData::Network { event: details, .. } = event.event else {
            return Err(napi::Error::from_reason("unsupported event category"));
        };

        Ok(Self {
            version: u32::from(event.version),
            category,
            kind,
            outcome,
            sandbox: event.sandbox,
            run_id: event.run_id,
            details: details.try_into()?,
            cursor: event.cursor.to_string(),
            timestamp_ms: event.timestamp_ms as f64,
        })
    }
}

impl TryFrom<RustNetworkEventDetails> for NetworkEventDetails {
    type Error = napi::Error;

    fn try_from(event: RustNetworkEventDetails) -> Result<Self> {
        let (common, peer, guest_dst, secret) = match event {
            RustNetworkEventDetails::Dns(common) => (common, None, None, None),
            RustNetworkEventDetails::Connection {
                common,
                peer,
                guest_dst,
            } => (common, peer, guest_dst, None),
            RustNetworkEventDetails::Secret {
                common,
                guest_dst,
                secret,
            } => (common, None, guest_dst, secret),
            _ => return Err(napi::Error::from_reason("unsupported network event kind")),
        };
        let mut details = Self {
            destination: common.destination,
            direction: common.direction.as_str().to_owned(),
            protocol: common.protocol,
            reason: common.reason,
            peer: peer.map(|addr| addr.to_string()),
            guest_dst: guest_dst.map(|addr| addr.to_string()),
            secret_env_var: None,
            location: None,
            field: None,
            method: None,
            path: None,
            http2_stream_id: None,
        };
        if let Some(secret) = secret {
            details.secret_env_var = Some(secret.secret_env_var);
            details.location = Some(secret.location);
            details.field = secret.field;
            details.method = secret.method;
            details.path = secret.path;
            details.http2_stream_id = secret.http2_stream_id;
        }

        Ok(details)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn branch_outcomes(
    outcomes: Vec<microsandbox::sandbox::ForkOutcome>,
) -> Vec<JsBranchOutcome> {
    outcomes
        .into_iter()
        .map(|outcome| {
            let (sandbox, error) = match outcome.result {
                Ok(child) => (Some(Sandbox::from_rust(child)), None),
                Err(error) => (None, Some(to_napi_error(error).reason)),
            };
            JsBranchOutcome {
                name: outcome.name,
                sandbox,
                error,
            }
        })
        .collect()
}

pub(crate) fn sandbox_page_to_js(page: microsandbox::sandbox::SandboxPage) -> JsSandboxPage {
    JsSandboxPage {
        sandboxes: page.sandboxes.into_iter().map(Sandbox::from_rust).collect(),
        next_cursor: page.next_cursor,
    }
}

#[napi]
impl JsMetricsStream {
    /// Receive the next metrics snapshot. Returns `null` when the stream ends.
    #[napi]
    pub async fn recv(&self) -> Result<Option<SandboxMetrics>> {
        let mut guard = self.rx.lock().await;
        match guard.recv().await {
            Some(result) => Ok(Some(result?)),
            None => Ok(None),
        }
    }
}

#[napi]
impl AsyncGenerator for JsMetricsStream {
    type Yield = SandboxMetrics;
    type Next = ();
    type Return = ();

    fn next(
        &mut self,
        _value: Option<Self::Next>,
    ) -> impl std::future::Future<Output = Result<Option<Self::Yield>>> + Send + 'static {
        let rx = Arc::clone(&self.rx);
        async move {
            let mut guard = rx.lock().await;
            match guard.recv().await {
                Some(result) => Ok(Some(result?)),
                None => Ok(None),
            }
        }
    }
}

#[napi]
impl JsLogStream {
    /// Receive the next entry. Returns `null` when the stream ends
    /// (snapshot drained, `until` reached, or fatal stream error
    /// already surfaced).
    #[napi]
    pub async fn recv(&self) -> Result<Option<LogEntry>> {
        let mut guard = self.rx.lock().await;
        match guard.recv().await {
            Some(result) => Ok(Some(result?)),
            None => Ok(None),
        }
    }
}

#[napi]
impl AsyncGenerator for JsLogStream {
    type Yield = LogEntry;
    type Next = ();
    type Return = ();

    fn next(
        &mut self,
        _value: Option<Self::Next>,
    ) -> impl std::future::Future<Output = Result<Option<Self::Yield>>> + Send + 'static {
        let rx = Arc::clone(&self.rx);
        async move {
            let mut guard = rx.lock().await;
            match guard.recv().await {
                Some(result) => Ok(Some(result?)),
                None => Ok(None),
            }
        }
    }
}

#[napi]
impl JsEventStream {
    /// Receive the next event, or null after the stream ends or closes.
    #[napi]
    pub async fn recv(&self) -> Result<Option<JsSandboxEvent>> {
        let mut guard = self.stream.lock().await;
        let Some(stream) = guard.as_mut() else {
            return Ok(None);
        };
        let mut closed = self.closed.subscribe();
        let event = tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => None,
            event = stream.next() => event,
        };
        if event.is_none() {
            guard.take();
        }
        let event = event.transpose().map_err(to_napi_error)?;
        event.map(JsSandboxEvent::try_from).transpose()
    }

    /// Close this stream and wake any pending reads.
    #[napi]
    pub async fn close(&self) {
        self.closed.send_replace(true);
        self.stream.lock().await.take();
    }
}

/// Open a log stream against the given sandbox name and bridge it
/// onto a JS-side mpsc channel. Shared between `Sandbox::log_stream`
/// and `Sandbox::log_stream`.
pub async fn spawn_log_stream_from_stream(
    mut stream: Pin<
        Box<
            dyn futures::Stream<
                    Item = microsandbox::MicrosandboxResult<microsandbox::logs::LogEntry>,
                > + Send
                + 'static,
        >,
    >,
) -> Result<JsLogStream> {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        while let Some(result) = stream.next().await {
            let item = result.map(log_entry_to_js).map_err(to_napi_error);
            if tx.send(item).await.is_err() {
                break;
            }
        }
    });
    Ok(JsLogStream {
        rx: Arc::new(Mutex::new(rx)),
    })
}

pub fn log_entry_to_js(entry: microsandbox::logs::LogEntry) -> LogEntry {
    let source = match entry.source {
        microsandbox::logs::LogSource::Stdout => "stdout",
        microsandbox::logs::LogSource::Stderr => "stderr",
        microsandbox::logs::LogSource::Output => "output",
        microsandbox::logs::LogSource::System => "system",
    };
    LogEntry {
        timestamp_ms: entry.timestamp.timestamp_millis() as f64,
        source: source.to_string(),
        session_id: entry.session_id.map(|id| id as f64),
        data: entry.data.to_vec().into(),
        cursor: entry.cursor.to_string(),
    }
}

pub fn log_options_from_js(
    opts: Option<LogOptions>,
) -> std::result::Result<microsandbox::logs::LogOptions, String> {
    let Some(o) = opts else {
        return Ok(microsandbox::logs::LogOptions::default());
    };
    let mut out = microsandbox::logs::LogOptions {
        tail: o.tail.map(|n| n as usize),
        since: o
            .since_ms
            .map(|ms| ms_to_datetime(ms).ok_or_else(|| format!("invalid sinceMs value {ms}")))
            .transpose()?,
        until: o
            .until_ms
            .map(|ms| ms_to_datetime(ms).ok_or_else(|| format!("invalid untilMs value {ms}")))
            .transpose()?,
        sources: Vec::new(),
    };
    if let Some(srcs) = o.sources {
        for s in srcs {
            match s.as_str() {
                "stdout" => out.sources.push(microsandbox::logs::LogSource::Stdout),
                "stderr" => out.sources.push(microsandbox::logs::LogSource::Stderr),
                "output" => out.sources.push(microsandbox::logs::LogSource::Output),
                "system" => out.sources.push(microsandbox::logs::LogSource::System),
                "all" => {
                    out.sources = vec![
                        microsandbox::logs::LogSource::Stdout,
                        microsandbox::logs::LogSource::Stderr,
                        microsandbox::logs::LogSource::Output,
                        microsandbox::logs::LogSource::System,
                    ];
                }
                other => return Err(format!("unknown log source {other:?}")),
            }
        }
    }
    Ok(out)
}

pub fn log_stream_options_from_js(
    opts: Option<LogStreamOptions>,
) -> std::result::Result<microsandbox::logs::LogStreamOptions, String> {
    let Some(o) = opts else {
        return Ok(microsandbox::logs::LogStreamOptions::default());
    };
    if o.since_ms.is_some() && o.from_cursor.is_some() {
        return Err("sinceMs and fromCursor are mutually exclusive".into());
    }
    let start = if let Some(ms) = o.since_ms {
        let ts = ms_to_datetime(ms).ok_or_else(|| format!("invalid sinceMs value {ms}"))?;
        microsandbox::logs::LogStreamStart::Since(ts)
    } else if let Some(token) = o.from_cursor.as_deref() {
        let cursor: microsandbox::logs::LogCursor =
            token
                .parse()
                .map_err(|e: microsandbox::logs::LogCursorParseError| {
                    format!("invalid fromCursor: {e}")
                })?;
        microsandbox::logs::LogStreamStart::From(cursor)
    } else {
        microsandbox::logs::LogStreamStart::Beginning
    };
    let sources = log_stream_sources(o.sources)?;
    Ok(microsandbox::logs::LogStreamOptions {
        sources,
        start,
        until: o
            .until_ms
            .map(|ms| ms_to_datetime(ms).ok_or_else(|| format!("invalid untilMs value {ms}")))
            .transpose()?,
        follow: o.follow.unwrap_or(false),
    })
}

fn log_stream_sources(
    input: Option<Vec<String>>,
) -> std::result::Result<Vec<microsandbox::logs::LogSource>, String> {
    let mut sources = Vec::new();
    if let Some(srcs) = input {
        for s in srcs {
            match s.as_str() {
                "stdout" => sources.push(microsandbox::logs::LogSource::Stdout),
                "stderr" => sources.push(microsandbox::logs::LogSource::Stderr),
                "output" => sources.push(microsandbox::logs::LogSource::Output),
                "system" => sources.push(microsandbox::logs::LogSource::System),
                "all" => {
                    sources = vec![
                        microsandbox::logs::LogSource::Stdout,
                        microsandbox::logs::LogSource::Stderr,
                        microsandbox::logs::LogSource::Output,
                        microsandbox::logs::LogSource::System,
                    ];
                }
                other => return Err(format!("unknown log source {other:?}")),
            }
        }
    }
    Ok(sources)
}

fn ms_to_datetime(ms: f64) -> Option<chrono::DateTime<chrono::Utc>> {
    if !ms.is_finite() || ms.fract() != 0.0 {
        return None;
    }

    chrono::DateTime::from_timestamp_millis(ms as i64)
}

pub fn metrics_to_js(m: &microsandbox::sandbox::SandboxMetrics) -> SandboxMetrics {
    SandboxMetrics {
        cpu_percent: m.cpu_percent as f64,
        vcpu_time_ns: m.vcpu_time_ns as f64,
        memory_bytes: m.memory_bytes as f64,
        memory_available_bytes: m.memory_available_bytes.map(|v| v as f64),
        memory_host_resident_bytes: m.memory_host_resident_bytes.map(|v| v as f64),
        memory_limit_bytes: m.memory_limit_bytes as f64,
        disk_read_bytes: m.disk_read_bytes as f64,
        disk_write_bytes: m.disk_write_bytes as f64,
        net_rx_bytes: m.net_rx_bytes as f64,
        net_tx_bytes: m.net_tx_bytes as f64,
        upper_used_bytes: m.upper_used_bytes.map(|bytes| bytes as f64),
        upper_free_bytes: m.upper_free_bytes.map(|bytes| bytes as f64),
        upper_host_allocated_bytes: m.upper_host_allocated_bytes.map(|bytes| bytes as f64),
        uptime_ms: m.uptime.as_millis() as f64,
        timestamp_ms: datetime_to_ms(&m.timestamp),
    }
}

pub fn sandbox_stop_result_to_js(
    result: microsandbox::sandbox::SandboxStopResult,
) -> SandboxStopResult {
    SandboxStopResult {
        name: result.name,
        status: format!("{:?}", result.status).to_lowercase(),
        exit_code: result.exit_code,
        signal: result.signal,
        observed_at: datetime_to_ms(&result.observed_at),
        source: result.source,
    }
}

pub fn sandbox_ping_result_to_js(
    result: microsandbox::sandbox::SandboxPingResult,
) -> SandboxPingResult {
    SandboxPingResult {
        name: result.name,
        latency_ms: result.latency.as_secs_f64() * 1000.0,
    }
}

pub fn sandbox_touch_result_to_js(
    result: microsandbox::sandbox::SandboxTouchResult,
) -> SandboxTouchResult {
    SandboxTouchResult {
        name: result.name,
        activity_seq: result.activity_seq as f64,
    }
}

/// Anchor relative `bind` and `disk` mount paths for a local backend while still
/// on the calling thread, before the modification runs on the async runtime.
pub(crate) fn capture_modify_host_paths(
    options: &mut Option<SandboxModifyOptions>,
    local: bool,
) -> Result<()> {
    if !local {
        return Ok(());
    }
    let mounts = options.as_mut().and_then(|options| options.mounts.as_mut());
    for mount in mounts.into_iter().flatten() {
        mount.capture_local_host_path()?;
    }
    Ok(())
}

/// Inject the modify options into a core modification builder.
///
/// Map entries are sorted so repeated calls with the same options produce the
/// same patch (and therefore the same plan ordering).
pub(crate) fn configure_modify(
    builder: microsandbox::sandbox::SandboxModificationBuilder,
    options: Option<&SandboxModifyOptions>,
) -> Result<microsandbox::sandbox::SandboxModificationBuilder> {
    use microsandbox::sandbox::{EnvVar, SandboxModificationPatch};

    let Some(options) = options else {
        return Ok(builder);
    };

    let mut env_pairs: Vec<_> = options
        .env
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    env_pairs.sort();
    let mut label_pairs: Vec<_> = options
        .labels
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    label_pairs.sort();

    // Secret names are sorted so identical options always produce the same
    // patch (and plan ordering), matching the env/labels handling above.
    let mut secret_entries: Vec<_> = options
        .secrets
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    secret_entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    let secrets = secret_entries
        .into_iter()
        .map(|(name, spec)| secret_patch_from_spec(name, spec))
        .collect::<Result<Vec<_>>>()?;

    let mounts = options
        .mounts
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|mount| mount.into_core())
        .collect::<Result<Vec<_>>>()?;

    let patch = SandboxModificationPatch {
        cpus: options.cpus.map(cpu_count_u8).transpose()?,
        max_cpus: options.max_cpus.map(cpu_count_u8).transpose()?,
        memory_mib: options.memory_mib,
        max_memory_mib: options.max_memory_mib,
        root_disk_size_mib: options.root_disk_size_mib,
        env: env_pairs
            .into_iter()
            .map(|(key, value)| EnvVar::new(key, value))
            .collect(),
        env_remove: options.env_remove.clone().unwrap_or_default(),
        labels: label_pairs,
        labels_remove: options.labels_remove.clone().unwrap_or_default(),
        workdir: options.workdir.clone(),
        secrets,
        secrets_remove: options.secrets_remove.clone().unwrap_or_default(),
        mounts,
        mounts_remove: options.mounts_remove.clone().unwrap_or_default(),
        ports: options
            .ports
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|port| {
                Ok(microsandbox::sandbox::PublishedPortSpec {
                    host_port: modify_port_number(port.host_port, "hostPort")?,
                    guest_port: modify_port_number(port.guest_port, "guestPort")?,
                    host_bind: port.host_bind.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    protocol: modify_port_protocol(port.protocol.as_deref())?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
        ports_remove: options
            .ports_remove
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|port| {
                Ok(microsandbox::sandbox::PublishedPortKey {
                    host_port: modify_port_number(port.host_port, "hostPort")?,
                    host_bind: port.host_bind.clone().unwrap_or_else(|| "127.0.0.1".into()),
                    protocol: modify_port_protocol(port.protocol.as_deref())?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    };

    let builder = builder.with_patch(patch);
    Ok(match options.policy.as_deref().unwrap_or("no_restart") {
        "no_restart" => builder,
        "next_start" => builder.next_start(),
        "restart" => builder.restart(),
        other => {
            return Err(Error::from_reason(format!(
                "unknown policy {other:?}; expected \"no_restart\", \"next_start\", or \"restart\""
            )));
        }
    })
}

fn modify_port_number(value: f64, name: &str) -> Result<u16> {
    u16::try_from(crate::numeric::safe_integer(value, name)?)
        .map_err(|_| Error::from_reason(format!("{name} must be between 1 and 65535")))
}

fn modify_port_protocol(protocol: Option<&str>) -> Result<microsandbox::sandbox::PortProtocol> {
    match protocol.unwrap_or("tcp") {
        "tcp" => Ok(microsandbox::sandbox::PortProtocol::Tcp),
        "udp" => Ok(microsandbox::sandbox::PortProtocol::Udp),
        value => Err(Error::from_reason(format!(
            "invalid port protocol: {value}"
        ))),
    }
}

/// Whether this native library understands published-port modification.
#[napi]
pub fn supports_port_modification() -> bool {
    true
}

/// Whether this native library applies secret policy fields in modify specs.
#[napi]
pub fn supports_secret_policy_modification() -> bool {
    true
}

pub(crate) fn modify_dry_run(options: Option<&SandboxModifyOptions>) -> bool {
    options.and_then(|options| options.dry_run).unwrap_or(false)
}

pub(crate) async fn run_compact(
    mut builder: microsandbox::sandbox::DiskCompactionBuilder,
    layers: Option<f64>,
    dry_run: bool,
    disk: Option<String>,
    root_disk_only: bool,
) -> Result<String> {
    if let Some(layers) = checked_layer_count(layers)? {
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
    .map_err(to_napi_error)?;
    serde_json::to_string(&result).map_err(|error| napi::Error::from_reason(error.to_string()))
}

pub(crate) fn checked_layer_count(layers: Option<f64>) -> Result<Option<usize>> {
    // N-API integer conversion otherwise truncates fractions or wraps negative JS numbers.
    layers
        .map(|value| {
            if !value.is_finite()
                || value.fract() != 0.0
                || !(0.0..=u32::MAX as f64).contains(&value)
            {
                return Err(Error::from_reason(
                    "layer count must be a non-negative integer",
                ));
            }
            Ok(value as usize)
        })
        .transpose()
}

/// Convert one `secrets` entry into the canonical secret patch, rejecting
/// specs that set more than one of `env` / `value` / `store` or an unknown
/// `violationAction`. Errors name only the secret and the field, never the
/// secret material; the raw value
/// moves straight into the patch's `Zeroizing` field.
fn secret_patch_from_spec(
    name: String,
    spec: SecretModifySpec,
) -> Result<microsandbox::sandbox::SecretModificationPatch> {
    use microsandbox::sandbox::{SecretModificationPatch, SecretSource};

    let set: Vec<_> = [
        ("env", spec.env.is_some()),
        ("value", spec.value.is_some()),
        ("store", spec.store.is_some()),
    ]
    .into_iter()
    .filter(|(_, present)| *present)
    .map(|(key, _)| format!("{key:?}"))
    .collect();
    if set.len() > 1 {
        return Err(Error::from_reason(format!(
            "secret {name:?}: {} are mutually exclusive; set at most one",
            set.join(" and ")
        )));
    }

    let violation_action = spec
        .violation_action
        .as_deref()
        .map(crate::secret_builder::parse_violation_action)
        .transpose()
        .map_err(|error| Error::from_reason(format!("secret {name:?}: {}", error.reason)))?;
    let source = match (spec.env, spec.store) {
        (Some(var), _) => Some(SecretSource::Env { var }),
        (_, Some(reference)) => Some(SecretSource::Store { reference }),
        _ => None,
    };
    Ok(SecretModificationPatch {
        name,
        source,
        value: spec.value.unwrap_or_default().into(),
        placeholder: spec.placeholder,
        allowed_hosts: spec.allowed_hosts.unwrap_or_default(),
        substitution: spec.substitution.map(substitution_from_spec),
        passthrough_hosts: spec.allow_placeholder_for.unwrap_or_default(),
        violation_action,
        require_tls_identity: spec.require_tls_identity,
    })
}

/// A supplied substitution replaces the whole stored rule, so omitted
/// locations take the create defaults rather than the stored values.
fn substitution_from_spec(
    spec: SecretModifySubstitution,
) -> microsandbox::sandbox::SecretSubstitution {
    let defaults = microsandbox::sandbox::SecretSubstitution::default();
    microsandbox::sandbox::SecretSubstitution {
        headers: spec.headers.unwrap_or(defaults.headers),
        header_fields: spec.header_fields.unwrap_or(defaults.header_fields),
        query: spec.query.unwrap_or(defaults.query),
        body: spec.body.unwrap_or(defaults.body),
    }
}

/// Drive dry-run or apply and serialize the resulting plan to JSON.
pub(crate) async fn run_modify(
    builder: microsandbox::sandbox::SandboxModificationBuilder,
    dry_run: bool,
) -> Result<String> {
    let plan = if dry_run {
        builder.dry_run().await
    } else {
        builder.apply().await
    }
    .map_err(to_napi_error)?;
    serde_json::to_string(&plan).map_err(|e| Error::from_reason(e.to_string()))
}

pub(crate) fn resize_status_json(
    status: microsandbox::MicrosandboxResult<Vec<microsandbox::sandbox::ResourceResizeStatus>>,
) -> Result<String> {
    let status = status.map_err(to_napi_error)?;
    serde_json::to_string(&status).map_err(|e| Error::from_reason(e.to_string()))
}

pub(crate) fn resize_wait_timeout(timeout_ms: Option<f64>) -> Result<Option<Duration>> {
    match timeout_ms {
        Some(ms) if !ms.is_finite() || ms < 0.0 => Err(Error::from_reason(format!(
            "resize wait timeout must be a non-negative finite number of milliseconds, got {ms}"
        ))),
        Some(ms) => Duration::try_from_secs_f64(ms / 1000.0)
            .map(Some)
            .map_err(|_| Error::from_reason("resize wait timeout is out of range")),
        None => Ok(None),
    }
}

fn cpu_count_u8(cpus: u32) -> Result<u8> {
    u8::try_from(cpus).map_err(|_| Error::from_reason(format!("cpu count {cpus} exceeds 255")))
}

pub(crate) fn exit_status_to_js(status: std::process::ExitStatus) -> ExitStatus {
    #[cfg(unix)]
    let code = {
        use std::os::unix::process::ExitStatusExt;

        status.code().unwrap_or_else(|| {
            // If no code exists on Unix, the process was killed by a signal.
            status.signal().map(|s| 128 + s).unwrap_or(-1)
        })
    };

    #[cfg(not(unix))]
    let code = status.code().unwrap_or(-1);

    ExitStatus {
        code,
        success: status.success(),
    }
}

fn consumed_error() -> napi::Error {
    napi::Error::from_reason("Sandbox handle has been consumed (removed or disposed)")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox::sandbox::{SecretSource, SecretSubstitution, SecretViolationAction};

    use super::*;

    #[test]
    fn log_date_filters_preserve_pre_epoch_milliseconds_and_reject_invalid_dates() {
        assert_eq!(
            ms_to_datetime(-1.0),
            chrono::DateTime::from_timestamp_millis(-1)
        );
        assert!(ms_to_datetime(f64::NAN).is_none());
        assert!(ms_to_datetime(f64::INFINITY).is_none());

        let read = LogOptions {
            tail: None,
            since_ms: Some(f64::NAN),
            until_ms: None,
            sources: None,
        };
        assert!(log_options_from_js(Some(read)).is_err());

        let stream = LogStreamOptions {
            sources: None,
            since_ms: None,
            from_cursor: None,
            until_ms: Some(f64::NAN),
            follow: None,
        };
        assert!(log_stream_options_from_js(Some(stream)).is_err());
    }

    fn spec() -> SecretModifySpec {
        SecretModifySpec::default()
    }

    fn locations(substitution: Option<SecretSubstitution>) -> (bool, Vec<String>, bool, bool) {
        let substitution = substitution.expect("substitution should be set");
        (
            substitution.headers,
            substitution.header_fields,
            substitution.query,
            substitution.body,
        )
    }

    #[test]
    fn partial_substitution_takes_create_defaults() {
        let patch = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                substitution: Some(SecretModifySubstitution {
                    header_fields: Some(vec!["authorization".into()]),
                    ..SecretModifySubstitution::default()
                }),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(
            locations(patch.substitution),
            (true, vec!["authorization".into()], false, false)
        );

        let patch = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                substitution: Some(SecretModifySubstitution {
                    query: Some(true),
                    ..SecretModifySubstitution::default()
                }),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(locations(patch.substitution), (true, vec![], true, false));
    }

    #[test]
    fn omitted_policy_fields_leave_the_stored_policy_alone() {
        let patch = secret_patch_from_spec("API_KEY".into(), spec()).unwrap();
        assert!(patch.substitution.is_none());
        assert_eq!(patch.violation_action, None);
        assert_eq!(patch.require_tls_identity, None);
        assert!(patch.passthrough_hosts.is_empty());
    }

    #[test]
    fn violation_action_parses_and_rejects_unknown_values() {
        let patch = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                violation_action: Some("block-and-terminate".into()),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(
            patch.violation_action,
            Some(SecretViolationAction::BlockAndTerminate)
        );

        let error = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                violation_action: Some("explode".into()),
                ..spec()
            },
        )
        .unwrap_err();
        assert_eq!(
            error.reason,
            "secret \"API_KEY\": invalid secret violation action: explode"
        );
    }

    #[test]
    fn explicit_false_tls_identity_is_kept() {
        let patch = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                require_tls_identity: Some(false),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(patch.require_tls_identity, Some(false));
    }

    #[test]
    fn allow_placeholder_for_maps_to_passthrough_hosts() {
        let patch = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                allow_placeholder_for: Some(vec!["api.anthropic.com".into()]),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(patch.passthrough_hosts, vec!["api.anthropic.com"]);
    }

    #[test]
    fn secret_sources_stay_mutually_exclusive() {
        let error = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                env: Some("HOST_KEY".into()),
                value: Some("dummy".into()),
                substitution: Some(SecretModifySubstitution::default()),
                ..spec()
            },
        )
        .unwrap_err();
        assert_eq!(
            error.reason,
            "secret \"API_KEY\": \"env\" and \"value\" are mutually exclusive; set at most one"
        );

        let patch = secret_patch_from_spec(
            "API_KEY".into(),
            SecretModifySpec {
                env: Some("HOST_KEY".into()),
                ..spec()
            },
        )
        .unwrap();
        assert_eq!(
            patch.source,
            Some(SecretSource::Env {
                var: "HOST_KEY".into()
            })
        );
    }
}
